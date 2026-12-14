#!/usr/bin/env bash
#
# Collect daily statistics about the `detection` jobs of agentic workflow runs
# in a target repository (by default github/gh-aw), across bundled JS, legacy
# binary, inline, and unknown detector implementations.
#
# The script is deliberately deterministic: it does all of the paginated,
# rate-limited data collection so that an agentic workflow only has to read a
# small, pre-aggregated summary.
#
# Outputs (in $OUTPUT_DIR, default /tmp/gh-aw/detection-stats):
#   stats.json  -- full machine-readable record set + aggregates
#   summary.md  -- bounded human/agent-readable digest
#
# Configuration (all via environment):
#   GH_TOKEN              required; token with read access to TARGET_REPO
#   TARGET_REPO           default "github/gh-aw"
#   TARGET_DATE           UTC day "YYYY-MM-DD"; default: yesterday
#   OUTPUT_DIR            default "/tmp/gh-aw/detection-stats"
#   FETCH_RESULTS         "true"/"false"; download detection_result.json artifacts
#   FETCH_REASONS         "true"/"false"; read the "[aw] Detection Runs" issue
#   MAX_REQUESTS          hard API request budget (default 3000)
#   DEADLINE_MINUTES      wall-clock budget (default 25)
#   MAX_RESULT_FETCHES    cap on artifact downloads (default 2000; MAX_REQUESTS normally binds first)
#   RATE_LIMIT_FLOOR      pause when remaining quota drops below this (default 60)
#   REQUEST_PAUSE_SECONDS delay between requests (default 0.1)
#   GITHUB_API_URL        default "https://api.github.com" (also honoured by Actions)
#
# Exit codes: 0 success (possibly truncated), 2 configuration/infrastructure error.

set -euo pipefail

TARGET_REPO="${TARGET_REPO:-github/gh-aw}"
OUTPUT_DIR="${OUTPUT_DIR:-/tmp/gh-aw/detection-stats}"
API_URL="${GITHUB_API_URL:-https://api.github.com}"
FETCH_RESULTS="${FETCH_RESULTS:-true}"
FETCH_REASONS="${FETCH_REASONS:-true}"
MAX_REQUESTS="${MAX_REQUESTS:-3000}"
DEADLINE_MINUTES="${DEADLINE_MINUTES:-25}"
MAX_RESULT_FETCHES="${MAX_RESULT_FETCHES:-2000}"
RATE_LIMIT_FLOOR="${RATE_LIMIT_FLOOR:-60}"
REQUEST_PAUSE_SECONDS="${REQUEST_PAUSE_SECONDS:-0.1}"

# The Actions "list workflow runs" API refuses to page past 1000 results, so a
# window holding more than this must be bisected.
readonly WINDOW_RESULT_CAP=1000
readonly PER_PAGE=100
# Positive legacy evidence only. Absence never proves another implementation.
readonly EXTERNAL_DETECTOR_STEP="Install threat-detect binary"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly DETECTION_JOB_NAME="detection"
readonly DETECTION_RUNS_ISSUE_TITLE="[aw] Detection Runs"

log() { printf '%s\n' "$*" >&2; }

# header_value <header-file> <lowercase-header-name>
#
# Prints the first value for the named header. Matching is explicitly
# case-insensitive: `IGNORECASE` is a gawk extension and the default awk on
# Ubuntu runners is mawk, where it silently does nothing.
header_value() {
  awk -v want="$2" '
    { line = tolower($0); sub(/\r$/, "", line) }
    index(line, want ":") == 1 {
      value = substr($0, length(want) + 2)
      gsub(/\r/, "", value)
      gsub(/^[ \t]+|[ \t]+$/, "", value)
      print value
      exit
    }
  ' "$1" 2>/dev/null || true
}

is_uint() {
  case "${1:-}" in
    "" | *[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

die() {
  printf 'ERR_CONFIG: %s\n' "$*" >&2
  exit 2
}

for tool in curl jq python3 unzip; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool not found on PATH: $tool"
done

[ -n "${GH_TOKEN:-}" ] || die "GH_TOKEN must be set (needs read access to ${TARGET_REPO})"

case "$TARGET_REPO" in
  */*) : ;;
  *) die "TARGET_REPO must be in owner/repo form, got: ${TARGET_REPO}" ;;
esac

if [ -z "${TARGET_DATE:-}" ]; then
  TARGET_DATE="$(python3 -c 'from datetime import datetime, timedelta, timezone; print((datetime.now(timezone.utc)-timedelta(days=1)).date())')"
fi
case "$TARGET_DATE" in
  [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) : ;;
  *) die "TARGET_DATE must be a UTC date in YYYY-MM-DD form, got: ${TARGET_DATE}" ;;
esac
[ "$(python3 -c 'from datetime import date; import sys; print(date.fromisoformat(sys.argv[1]))' "$TARGET_DATE" 2>/dev/null || true)" = "$TARGET_DATE" ] ||
  die "TARGET_DATE is not a real calendar date: ${TARGET_DATE}"

WINDOW_FROM="${TARGET_DATE}T00:00:00Z"
WINDOW_TO="${TARGET_DATE}T23:59:59Z"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$OUTPUT_DIR"

DEADLINE_EPOCH=$(( $(date -u +%s) + DEADLINE_MINUTES * 60 ))
REQUEST_COUNT=0
RATE_LIMIT_SLEEPS=0
declare -a TRUNCATION_NOTES=()

note_truncation() {
  TRUNCATION_NOTES+=("$1")
  log "TRUNCATED: $1"
}

budget_exhausted() {
  if [ "$REQUEST_COUNT" -ge "$MAX_REQUESTS" ]; then
    return 0
  fi
  if [ "$(date -u +%s)" -ge "$DEADLINE_EPOCH" ]; then
    return 0
  fi
  return 1
}

sleep_until_reset() {
  # $1 = header file. Sleeps until the rate-limit reset instant, bounded so a
  # bogus header can never park the job for the whole timeout.
  local header_file="$1" reset now wait retry_after
  retry_after="$(header_value "$header_file" retry-after)"
  reset="$(header_value "$header_file" x-ratelimit-reset)"
  now="$(date -u +%s)"
  if is_uint "$retry_after"; then
    wait="$retry_after"
  elif is_uint "$reset"; then
    wait=$(( reset - now + 2 ))
  else
    wait=60
  fi
  [ "$wait" -lt 1 ] && wait=1
  [ "$wait" -gt 900 ] && wait=900
  # Never sleep past the deadline; the caller degrades gracefully instead.
  local remaining=$(( DEADLINE_EPOCH - now ))
  if [ "$remaining" -le 0 ]; then
    return 1
  fi
  [ "$wait" -gt "$remaining" ] && wait="$remaining"
  RATE_LIMIT_SLEEPS=$(( RATE_LIMIT_SLEEPS + 1 ))
  log "rate limited; sleeping ${wait}s"
  sleep "$wait"
}

throttle_if_low() {
  # Proactively pause when the primary quota is nearly spent, so the expensive
  # phases later on are not starved by a burst here.
  local header_file="$1" remaining
  remaining="$(header_value "$header_file" x-ratelimit-remaining)"
  if is_uint "$remaining" && [ "$remaining" -lt "$RATE_LIMIT_FLOOR" ]; then
    sleep_until_reset "$header_file" || return 1
  fi
  return 0
}

# api_request <url> <body-output-path>
#
# Performs one GET against the GitHub API with retry, primary/secondary
# rate-limit backoff and budget accounting. Returns 0 on 2xx, 1 otherwise (the
# caller decides whether a miss is fatal). Never aborts the run on a single
# failed read.
api_request() {
  local url="$1" out="$2"
  local header_file="${WORK_DIR}/headers.$$"
  local attempt=0 max_attempts=5 status backoff

  while [ "$attempt" -lt "$max_attempts" ]; do
    if budget_exhausted; then
      return 1
    fi
    attempt=$(( attempt + 1 ))
    REQUEST_COUNT=$(( REQUEST_COUNT + 1 ))

    local -a curl_args=(
      --silent --show-error --location
      --max-time 120 --connect-timeout 20
      --dump-header "$header_file"
      --output "$out"
      --write-out '%{http_code}'
      --header "Authorization: Bearer ${GH_TOKEN}"
      --header "X-GitHub-Api-Version: 2022-11-28"
      --header "User-Agent: gh-aw-threat-detection-stats"
    )
    # Artifact downloads answer with a 302 to a signed blob URL on a different
    # host; --location follows it and curl strips the Authorization header on
    # the cross-host hop, which is exactly what the blob URL needs (it carries
    # its own signature). Do NOT add --no-location-trusted here: despite the
    # name, that flag also disables --location itself, so every artifact fetch
    # would stop at the 302 and be recorded as download_failed.
    curl_args+=(--header "Accept: application/vnd.github+json")
    if [[ "$url" == */zip ]]; then
      curl_args+=(--max-filesize 67108864)
    fi

    if ! status="$(curl "${curl_args[@]}" "$url" 2>/dev/null)"; then
      status=000
    fi
    sleep "$REQUEST_PAUSE_SECONDS"

    case "$status" in
      2*)
        throttle_if_low "$header_file" || true
        return 0
        ;;
      403|429)
        # Distinguish "out of quota" / secondary limit from a genuine denial.
        local remaining
        remaining="$(header_value "$header_file" x-ratelimit-remaining)"
        if [ "$status" = "429" ] || [ "${remaining:-1}" = "0" ] ||
          grep -qi 'secondary rate limit\|rate limit' "$out" 2>/dev/null; then
          sleep_until_reset "$header_file" || return 1
          continue
        fi
        log "HTTP ${status} (not rate limited) for ${url}"
        return 1
        ;;
      404|410)
        return 1
        ;;
      5*|000)
        backoff=$(( attempt * attempt * 2 ))
        log "HTTP ${status} for ${url}; retrying in ${backoff}s (attempt ${attempt}/${max_attempts})"
        sleep "$backoff"
        continue
        ;;
      *)
        log "HTTP ${status} for ${url}"
        return 1
        ;;
    esac
  done
  return 1
}

##############################################################################
# Phase 1: enumerate workflow runs created within the target UTC day.
##############################################################################

RUNS_FILE="${WORK_DIR}/runs.jsonl"
: >"$RUNS_FILE"

# collect_window <from-iso> <to-iso> <depth>
#
# The Actions run list is capped at 1000 results per query regardless of
# pagination, so an over-full window is bisected on time until each slice fits.
collect_window() {
  local from="$1" to="$2" depth="$3"
  local page=1 total_count url body

  if budget_exhausted; then
    note_truncation "run listing stopped at ${from}..${to} (request/time budget exhausted)"
    return 0
  fi

  body="${WORK_DIR}/runs-page.json"
  url="${API_URL}/repos/${TARGET_REPO}/actions/runs?per_page=${PER_PAGE}&page=1&exclude_pull_requests=true&created=$(printf '%s' "${from}..${to}" | jq -sRr @uri)"
  if ! api_request "$url" "$body"; then
    note_truncation "failed to list runs for window ${from}..${to}"
    return 0
  fi
  total_count="$(jq -r '.total_count // 0' "$body")"

  if [ "$total_count" -gt "$WINDOW_RESULT_CAP" ]; then
    local from_epoch to_epoch mid
    from_epoch="$(python3 -c 'from datetime import datetime; import sys; print(int(datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")).timestamp()))' "$from")"
    to_epoch="$(python3 -c 'from datetime import datetime; import sys; print(int(datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")).timestamp()))' "$to")"
    if [ "$depth" -ge 12 ] || [ $(( to_epoch - from_epoch )) -lt 2 ]; then
      note_truncation "window ${from}..${to} holds ${total_count} runs but cannot be split further; only the first ${WINDOW_RESULT_CAP} are counted"
    else
      mid=$(( from_epoch + (to_epoch - from_epoch) / 2 ))
      log "window ${from}..${to} has ${total_count} runs; bisecting"
      collect_window "$from" "$(python3 -c 'from datetime import datetime, timezone; import sys; print(datetime.fromtimestamp(int(sys.argv[1]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$mid")" $(( depth + 1 ))
      collect_window "$(python3 -c 'from datetime import datetime, timezone; import sys; print(datetime.fromtimestamp(int(sys.argv[1]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$(( mid + 1 ))")" "$to" $(( depth + 1 ))
      return 0
    fi
  fi

  while :; do
    jq -c '.workflow_runs[] | {id, name, path, event, status, conclusion, created_at, updated_at, html_url, run_attempt, head_branch, head_sha}' "$body" >>"$RUNS_FILE"
    local fetched
    fetched="$(jq -r '.workflow_runs | length' "$body")"
    [ "$fetched" -lt "$PER_PAGE" ] && break
    page=$(( page + 1 ))
    if [ $(( page * PER_PAGE )) -gt "$WINDOW_RESULT_CAP" ]; then
      break
    fi
    if budget_exhausted; then
      note_truncation "run listing for ${from}..${to} stopped at page ${page} (budget exhausted)"
      break
    fi
    url="${API_URL}/repos/${TARGET_REPO}/actions/runs?per_page=${PER_PAGE}&page=${page}&exclude_pull_requests=true&created=$(printf '%s' "${from}..${to}" | jq -sRr @uri)"
    if ! api_request "$url" "$body"; then
      note_truncation "failed to read page ${page} of runs for ${from}..${to}"
      break
    fi
  done
}

log "Collecting ${TARGET_REPO} runs for ${TARGET_DATE} (${WINDOW_FROM}..${WINDOW_TO})"
collect_window "$WINDOW_FROM" "$WINDOW_TO" 0

# Runs can appear in more than one window slice; dedupe on id.
sort -u "$RUNS_FILE" | jq -s 'unique_by(.id)' >"${WORK_DIR}/runs.json"
TOTAL_RUNS="$(jq 'length' "${WORK_DIR}/runs.json")"

# Only compiled agentic workflows (*.lock.yml) can have a detection job. This
# filter is free: `path` is already present in the run listing.
jq -c '[.[] | select(.path | test("\\.lock\\.ya?ml$"))]' "${WORK_DIR}/runs.json" >"${WORK_DIR}/agentic-runs.json"
AGENTIC_RUNS="$(jq 'length' "${WORK_DIR}/agentic-runs.json")"
log "Runs on ${TARGET_DATE}: ${TOTAL_RUNS} total, ${AGENTIC_RUNS} agentic"

##############################################################################
# Phase 2: per agentic run, inspect the `detection` job.
##############################################################################

RECORDS_FILE="${WORK_DIR}/records.jsonl"
: >"$RECORDS_FILE"

# find_detection_job <run-id> <output-file>
#
# Writes the `detection` job object (or `null`) for the run's latest attempt.
# Pages until the listing is exhausted: a matrix-heavy run
# can hold more than one page of jobs, and assuming page 1 would misreport the
# detection job as absent.
find_detection_job() {
  local run_id="$1" out="$2" page=1 total=0 seen=0 body
  body="${WORK_DIR}/jobs-page.json"
  : >"${WORK_DIR}/all-jobs.jsonl"
  while :; do
    if ! api_request "${API_URL}/repos/${TARGET_REPO}/actions/runs/${run_id}/jobs?per_page=${PER_PAGE}&page=${page}&filter=latest" "$body"; then
      return 1
    fi
    total="$(jq -r '.total_count // 0' "$body")"
    seen=$(( seen + $(jq -r '.jobs | length' "$body") ))
    jq -c '.jobs[]?' "$body" >>"${WORK_DIR}/all-jobs.jsonl"
    if [ "$seen" -ge "$total" ] || [ "$(jq '.jobs | length' "$body")" -eq 0 ]; then
      # Inspect every page before choosing a job: multiple matching executions
      # cannot safely share one verdict. The activation ID binds call-* artifacts.
      jq -s --arg n "$DETECTION_JOB_NAME" '
        . as $jobs | [.[] | select(.name == $n)] as $detectors
        | if ($detectors | length) > 1 then error("ambiguous detection jobs")
          elif ($detectors | length) == 0 then null
          else $detectors[0] + {activation_job_id:
            ([$jobs[] | select(.name == "activation") | .id] | if length == 1 then .[0] else null end)} end
      ' "${WORK_DIR}/all-jobs.jsonl" >"$out"
      return $?
    fi
    page=$(( page + 1 ))
    if budget_exhausted; then
      return 1
    fi
  done
}

jobs_scanned=0
inspection_stopped=""
while IFS= read -r run; do
  if [ -z "$inspection_stopped" ] && budget_exhausted; then
    inspection_stopped=1
    note_truncation "detection-job inspection stopped after ${jobs_scanned}/${AGENTIC_RUNS} agentic runs (budget exhausted); the remaining runs are recorded as not_inspected"
  fi
  # Runs past the budget are still recorded, as `not_inspected`, so the
  # shortfall stays visible in the totals instead of silently shrinking the
  # population that every rate is computed over.
  if [ -n "$inspection_stopped" ]; then
    jq -c '. + {detection: {state: "not_inspected"}}' <<<"$run" >>"$RECORDS_FILE"
    continue
  fi

  run_id="$(jq -r '.id' <<<"$run")"
  job_file="${WORK_DIR}/detection-job.json"
  if ! find_detection_job "$run_id" "$job_file"; then
    jq -c '. + {detection: {state: "unknown", error: "jobs listing failed"}}' <<<"$run" >>"$RECORDS_FILE"
    jobs_scanned=$(( jobs_scanned + 1 ))
    continue
  fi
  jq -c --argjson run "$run" --arg marker "$EXTERNAL_DETECTOR_STEP" '
      if . == null then
        $run + {detection: {state: "absent"}}
      else
        . as $job
        | (($job.steps // []) | map(.name)) as $names
        | $run + {detection: {
            state: "present",
            job_id: $job.id,
            activation_job_id: $job.activation_job_id,
            job_url: $job.html_url,
            status: $job.status,
            conclusion: $job.conclusion,
            started_at: $job.started_at,
            completed_at: $job.completed_at,
            # Raw evidence only. A job that was skipped, cancelled early or
            # failed during setup reports few or no steps, so the absence of
            # the marker here does NOT mean the run used the built-in
            # detector; compiled recipe inspection below resolves that.
            marker_seen: (($names | index($marker)) != null),
            steps_seen: ($names | length),
            intentional_skip: any($job.steps[]?; .name == "Upload skipped detection execution evidence" and .conclusion == "success"),
            failed_steps: (($job.steps // [])
              | map(select(.conclusion == "failure" or .conclusion == "timed_out" or .conclusion == "cancelled"))
              | map(.name))
          }}
      end
    ' "$job_file" >>"$RECORDS_FILE"
  jobs_scanned=$(( jobs_scanned + 1 ))
done < <(jq -c '.[]' "${WORK_DIR}/agentic-runs.json")

# Classify the actual compiled recipe at each run revision. A path can change
# implementation during a day; never roll evidence across different revisions
# or assume a detector based on the calendar date. Unreadable recipes remain
# unknown. Direct legacy install-step evidence is still usable without source.
jq -s '.' "$RECORDS_FILE" >"${WORK_DIR}/records-raw.json"
: >"${WORK_DIR}/recipes.jsonl"
while IFS= read -r recipe; do
  recipe_path="$(jq -r '.path' <<<"$recipe")"
  recipe_sha="$(jq -r '.sha' <<<"$recipe")"
  recipe_url="${API_URL}/repos/${TARGET_REPO}/contents/$(printf '%s' "$recipe_path" | jq -sRr @uri)?ref=${recipe_sha}"
  metadata='{"kind":"unknown","artifact_layout":"unknown"}'
  if api_request "$recipe_url" "${WORK_DIR}/recipe.json"; then
    metadata="$(python3 "${SCRIPT_DIR}/detection_stats.py" recipe "${WORK_DIR}/recipe.json")"
  fi
  jq -nc --arg path "$recipe_path" --arg sha "$recipe_sha" --argjson metadata "$metadata" \
    '{path:$path, sha:$sha} + $metadata' >>"${WORK_DIR}/recipes.jsonl"
done < <(jq -c '[.[] | select(.detection.state == "present" and .event != "pull_request_target")
  | {path, sha: .head_sha} | select(.sha != null and (.sha | test("^[a-f0-9]{40}$")))]
  | unique_by([.path,.sha])[]' "${WORK_DIR}/records-raw.json")
jq -s '.' "${WORK_DIR}/recipes.jsonl" >"${WORK_DIR}/recipes.json"
jq --slurpfile recipes "${WORK_DIR}/recipes.json" '
  map(. as $r | if .detection.state != "present" then . else
    .detection.artifact_layout = ([$recipes[0][] | select(.path == $r.path and .sha == $r.head_sha and $r.event != "pull_request_target") | .artifact_layout][0] // "unknown")
    | .detection.detector = (if .detection.marker_seen then "legacy_binary"
      elif .event == "pull_request_target" then "unknown"
      else ([$recipes[0][] | select(.path == $r.path and .sha == $r.head_sha) | .kind][0] // "unknown") end)
    end)
' "${WORK_DIR}/records-raw.json" >"${WORK_DIR}/records.json"

##############################################################################
# Phase 3: fetch the published detection verdict for all detector implementations.
#
# Bundled/legacy jobs publish detection_result.json; inline jobs can publish
# detection.log instead. Artifact names come from the exact compiled recipe. Its absence on a job that ran is the reliable signal that
# detection produced no verdict (step conclusions cannot show this: detection
# steps are continue-on-error, so the runner rewrites them to `success`).
##############################################################################

VERDICTS_FILE="${WORK_DIR}/verdicts.jsonl"
: >"$VERDICTS_FILE"

if [ "$FETCH_RESULTS" = "true" ]; then
  # Only completed, non-skipped detection jobs can have a
  # verdict; skipped jobs never upload the artifact.
  jq -c '[.[] | select(.detection.state == "present" and .detection.status == "completed" and .detection.conclusion != "skipped" and .detection.intentional_skip != true) ]' \
    "${WORK_DIR}/records.json" >"${WORK_DIR}/verdict-targets.json"
  verdict_targets="$(jq 'length' "${WORK_DIR}/verdict-targets.json")"
  log "Fetching detection verdicts for ${verdict_targets} runs"

  # find_detection_artifact <run-id> <output-file>
  #
  # Writes a verified artifact object or an explicit collection state. Pages for the same
  # reason the jobs listing does: a run with many artifacts would otherwise be
  # misreported as having published no verdict, which the report would then
  # count as a detector reliability problem.
  find_detection_artifact() {
    local run_id="$1" out="$2" page=1 total=0 seen=0 body
    body="${WORK_DIR}/artifacts-page.json"
    : >"${WORK_DIR}/all-artifacts.jsonl"
    while :; do
      if ! api_request "${API_URL}/repos/${TARGET_REPO}/actions/runs/${run_id}/artifacts?per_page=${PER_PAGE}&page=${page}" "$body"; then
        return 1
      fi
      total="$(jq -r '.total_count // 0' "$body")"
      seen=$(( seen + $(jq -r '.artifacts | length' "$body") ))
      jq -c '.artifacts[]?' "$body" >>"${WORK_DIR}/all-artifacts.jsonl"
      if [ "$seen" -ge "$total" ] || [ "$(jq '.artifacts | length' "$body")" -eq 0 ]; then
        jq -s '.' "${WORK_DIR}/all-artifacts.jsonl" >"${WORK_DIR}/all-artifacts.json"
        python3 "${SCRIPT_DIR}/detection_verdicts.py" select "${WORK_DIR}/all-artifacts.json" "${WORK_DIR}/target.json" >"$out"
        return $?
      fi
      page=$(( page + 1 ))
      if budget_exhausted; then
        return 1
      fi
    done
  }

  fetched=0
  while IFS= read -r target; do
    run_id="$(jq -r '.id' <<<"$target")"
    printf '%s\n' "$target" >"${WORK_DIR}/target.json"
    if [ "$fetched" -ge "$MAX_RESULT_FETCHES" ]; then
      note_truncation "verdict fetching stopped after ${fetched}/${verdict_targets} runs (MAX_RESULT_FETCHES)"
      break
    fi
    if budget_exhausted; then
      note_truncation "verdict fetching stopped after ${fetched}/${verdict_targets} runs (budget exhausted)"
      break
    fi
    fetched=$(( fetched + 1 ))

    artifact_file="${WORK_DIR}/artifact.json"
    if ! find_detection_artifact "$run_id" "$artifact_file"; then
      jq -nc --argjson id "$run_id" '{run_id: $id, result: "lookup_failed"}' >>"$VERDICTS_FILE"
      continue
    fi
    artifact="$(cat "$artifact_file")"
    if jq -e '.result' "$artifact_file" >/dev/null; then
      jq -c --argjson id "$run_id" '. + {run_id:$id}' "$artifact_file" >>"$VERDICTS_FILE"
      continue
    fi
    if [ "$(jq -r '.expired' <<<"$artifact")" = "true" ]; then
      jq -nc --argjson id "$run_id" '{run_id: $id, result: "expired"}' >>"$VERDICTS_FILE"
      continue
    fi

    artifact_id="$(jq -r '.id' <<<"$artifact")"
    if jq -e '(.size_in_bytes // 0) > 67108864' "$artifact_file" >/dev/null; then
      jq -nc --argjson id "$run_id" '{run_id: $id, result: "unreadable"}' >>"$VERDICTS_FILE"
      continue
    fi
    zip="${WORK_DIR}/detection.zip"
    if ! api_request "${API_URL}/repos/${TARGET_REPO}/actions/artifacts/${artifact_id}/zip" "$zip"; then
      jq -nc --argjson id "$run_id" '{run_id: $id, result: "download_failed"}' >>"$VERDICTS_FILE"
      continue
    fi
    python3 "${SCRIPT_DIR}/detection_verdicts.py" archive "$zip" "$(jq -r '.detection.detector' <<<"$target")" \
      | jq -c --argjson id "$run_id" --argjson artifact_id "$artifact_id" '. + {run_id:$id, artifact_id:$artifact_id}' >>"$VERDICTS_FILE"
  done < <(jq -c '.[]' "${WORK_DIR}/verdict-targets.json")
else
  log "FETCH_RESULTS=false; skipping verdict collection"
fi

jq -s '.' "$VERDICTS_FILE" >"${WORK_DIR}/verdicts.json"

##############################################################################
# Phase 4: reasons reported by gh-aw itself.
#
# gh-aw comments on an "[aw] Detection Runs" tracking issue whenever a
# detection conclusion is `warning` or `failure`, recording the reason
# (threat_detected / agent_failure / parse_error) and the run URL. This is the
# only cheap source for the reason string, so it is read last and is optional.
##############################################################################

REASONS_FILE="${WORK_DIR}/reasons.json"
echo '[]' >"$REASONS_FILE"

if [ "$FETCH_REASONS" = "true" ] && ! budget_exhausted; then
  body="${WORK_DIR}/issue-search.json"
  query="repo:${TARGET_REPO} is:issue in:title \"${DETECTION_RUNS_ISSUE_TITLE}\""
  if api_request "${API_URL}/search/issues?per_page=5&q=$(printf '%s' "$query" | jq -sRr @uri)" "$body"; then
    issue_number="$(jq -r --arg t "$DETECTION_RUNS_ISSUE_TITLE" \
      'first(.items[]? | select(.title == $t) | .number) // empty' "$body")"
    if [ -n "$issue_number" ]; then
      # `since` is server-side; the day's tail is then filtered locally.
      page=1
      : >"${WORK_DIR}/reasons.jsonl"
      while :; do
        body="${WORK_DIR}/comments.json"
        if ! api_request "${API_URL}/repos/${TARGET_REPO}/issues/${issue_number}/comments?per_page=${PER_PAGE}&page=${page}&since=${WINDOW_FROM}" "$body"; then
          note_truncation "failed to read detection-runs issue comments (page ${page})"
          break
        fi
        jq -c --arg from "$WINDOW_FROM" --arg to "$WINDOW_TO" '
          .[]? | select(.created_at >= $from and .created_at <= $to)
          | {
              created_at,
              conclusion: ((.body | capture("\\| Conclusion \\| `(?<v>[^`]*)`").v) // null),
              reason: ((.body | capture("\\| Reason \\| `(?<v>[^`]*)`").v) // null),
              run_url: ((.body | capture("\\[View run\\]\\((?<v>[^)]*)\\)").v) // null)
            }
          | . + {run_id: ((.run_url // "") | capture("/actions/runs/(?<v>[0-9]+)").v // null)}
        ' "$body" >>"${WORK_DIR}/reasons.jsonl" || true
        [ "$(jq 'length' "$body")" -lt "$PER_PAGE" ] && break
        page=$(( page + 1 ))
        if budget_exhausted; then
          note_truncation "detection-runs issue comments truncated at page ${page}"
          break
        fi
      done
      jq -s '.' "${WORK_DIR}/reasons.jsonl" >"$REASONS_FILE"
    else
      log "no \"${DETECTION_RUNS_ISSUE_TITLE}\" issue found in ${TARGET_REPO}"
    fi
  else
    note_truncation "failed to locate the detection-runs tracking issue"
  fi
fi

##############################################################################
# Phase 5: aggregate and render.
##############################################################################

printf '%s\n' "${TRUNCATION_NOTES[@]+"${TRUNCATION_NOTES[@]}"}" |
  jq -Rc 'select(length > 0)' | jq -s '.' >"${WORK_DIR}/truncations.json"

jq -n \
  --slurpfile records "${WORK_DIR}/records.json" \
  --slurpfile verdicts "${WORK_DIR}/verdicts.json" \
  --slurpfile reasons "$REASONS_FILE" \
  --slurpfile truncations "${WORK_DIR}/truncations.json" \
  --arg date "$TARGET_DATE" \
  --arg repo "$TARGET_REPO" \
  --arg from "$WINDOW_FROM" \
  --arg to "$WINDOW_TO" \
  --argjson total_runs "$TOTAL_RUNS" \
  --argjson agentic_runs "$AGENTIC_RUNS" \
  --argjson requests "$REQUEST_COUNT" \
  --argjson rate_limit_sleeps "$RATE_LIMIT_SLEEPS" \
  --arg fetch_results "$FETCH_RESULTS" '
  ($records[0] // []) as $records
  | ($verdicts[0] // []) as $verdicts
  | ($reasons[0] // []) as $reasons
  | ($verdicts | map({key: (.run_id | tostring), value: .}) | from_entries) as $vmap
  | ($reasons | map(select(.run_id != null)) | map({key: .run_id, value: .}) | from_entries) as $rmap
  | ($records
      | map(select(.detection.state == "present"))
      | map(. + {
          verdict: ($vmap[(.id | tostring)] // null),
          reported: ($rmap[(.id | tostring)] // null)
        })) as $ext
  | ($ext | map(.id | tostring)) as $ext_ids
  | ($reasons | map(select(.run_id as $rid | $ext_ids | index($rid)))) as $ext_reasons
  | ($ext | map(select(.detection.status == "completed" and .detection.conclusion == "success"))) as $green
  | ($ext | map(select(.verdict != null and .verdict.result == "present"))) as $withverdict
  | ($withverdict | map(select(.verdict.prompt_injection or .verdict.secret_leak or .verdict.malicious_patch))) as $threats
  | ((($truncations[0] // []) | length) == 0) as $complete
  | (($ext | length) as $n
     | def pct($k): if $n == 0 then 0 else (($k * 10000 / $n) | round) / 100 end;
     {
      schema_version: 2,
      date: $date,
      repository: $repo,
      window: {from: $from, to: $to},
      collection: {
        api_requests: $requests,
        rate_limit_sleeps: $rate_limit_sleeps,
        verdicts_fetched: ($fetch_results == "true"),
        truncations: ($truncations[0] // []),
        complete: $complete,
        # Rates are computed over the inspected subset. When collection was
        # truncated that subset is the earlier part of the day, so the rates
        # describe a partial day rather than being a lower bound.
        rates_cover_partial_day: ($complete | not)
      },
      totals: {
        runs_in_window: $total_runs,
        agentic_runs: $agentic_runs,
        runs_with_detection_job: ($records | map(select(.detection.state == "present")) | length),
        runs_without_detection_job: ($records | map(select(.detection.state == "absent")) | length),
        runs_unknown: ($records | map(select(.detection.state == "unknown")) | length),
        runs_not_inspected: ($records | map(select(.detection.state == "not_inspected")) | length),
        detector_runs: $n,
        bundled_detector_runs: ($records | map(select(.detection.detector == "bundled_js")) | length),
        external_detector_runs: ($records | map(select(.detection.detector == "legacy_binary")) | length),
        inline_detector_runs: ($records | map(select(.detection.detector == "inline")) | length),
        indeterminate_detector_runs: ($records | map(select(.detection.detector == "unknown")) | length)
      },
      job_outcomes: ($ext
        | map(if .detection.status != "completed" then "in_progress"
              else (.detection.conclusion // "unknown") end)
        | group_by(.) | map({key: .[0], value: length}) | from_entries),
      job_outcome_rates: ($ext
        | map(if .detection.status != "completed" then "in_progress"
              else (.detection.conclusion // "unknown") end)
        | group_by(.) | map({key: .[0], value: pct(length)}) | from_entries),
      error_rate_pct: pct($ext | map(select(.detection.status == "completed"
        and (.detection.conclusion == "failure" or .detection.conclusion == "timed_out"
             or .detection.conclusion == "action_required"))) | length),
      verdict_availability: (if $fetch_results != "true" then {not_fetched: $n}
        else ($ext | map(
          if .verdict.result then .verdict.result
          # Detection jobs that were skipped or were still in progress at
          # collection time were never eligible for verdict fetching — call
          # that out explicitly instead of lumping them into not_fetched,
          # which is reserved for eligible targets the collector never
          # reached (budget exhausted, etc.).
          elif .detection.intentional_skip == true or .detection.conclusion == "skipped"
               or .detection.status != "completed" then "skipped"
          else "not_fetched" end)
              | group_by(.) | map({key: .[0], value: length}) | from_entries) end),
      soft_failures: {
        description: "green detection job that published no verdict artifact",
        count: ($green | map(select((.verdict.result // "not_fetched") == "absent")) | length)
      },
      detection_results: {
        with_verdict: ($withverdict | length),
        clean: ($withverdict | map(select((.verdict.prompt_injection or .verdict.secret_leak or .verdict.malicious_patch) | not)) | length),
        any_threat: ($threats | length),
        prompt_injection: ($withverdict | map(select(.verdict.prompt_injection)) | length),
        secret_leak: ($withverdict | map(select(.verdict.secret_leak)) | length),
        malicious_patch: ($withverdict | map(select(.verdict.malicious_patch)) | length),
        threat_rate_pct: (if ($withverdict | length) == 0 then 0
          else ((($threats | length) * 10000 / ($withverdict | length)) | round) / 100 end)
      },
      reported_reasons: ($ext_reasons | map(.reason // "unknown")
        | group_by(.) | map({key: .[0], value: length}) | from_entries),
      by_workflow: ($ext | group_by(.name) | map({
          workflow: .[0].name,
          runs: length,
          failed: (map(select(.detection.conclusion == "failure" or .detection.conclusion == "timed_out"
                             or .detection.conclusion == "action_required")) | length),
          cancelled: (map(select(.detection.conclusion == "cancelled")) | length),
          skipped: (map(select(.detection.conclusion == "skipped")) | length),
          no_verdict: (map(select((.verdict.result // "not_fetched") | . == "absent" or . == "expired")) | length),
          threats: (map(select(.verdict.result == "present" and
            (.verdict.prompt_injection or .verdict.secret_leak or .verdict.malicious_patch))) | length)
        }) | sort_by(-.runs)),
      notable_runs: ($ext
        | map(select(
            (.detection.status == "completed" and (.detection.conclusion == "failure"
              or .detection.conclusion == "timed_out" or .detection.conclusion == "action_required"))
            or ((.verdict.result // "") | . == "absent" or . == "malformed" or . == "missing_result" or . == "unreadable" or . == "ambiguous_artifact" or . == "identity_unknown")
            or (.verdict.result == "present" and (.verdict.prompt_injection or .verdict.secret_leak or .verdict.malicious_patch))
            or (.reported != null)))
        | map({
            workflow: .name,
            run_id: .id,
            run_url: .html_url,
            job_url: .detection.job_url,
            conclusion: (.detection.conclusion // .detection.status),
            failed_steps: (.detection.failed_steps // []),
            verdict: (if .verdict != null then .verdict.result
                      elif .detection.intentional_skip == true or .detection.conclusion == "skipped"
                           or .detection.status != "completed" then "skipped"
                      else "not_fetched" end),
            threats: (if .verdict.result == "present" then
                ([if .verdict.prompt_injection then "prompt_injection" else empty end,
                  if .verdict.secret_leak then "secret_leak" else empty end,
                  if .verdict.malicious_patch then "malicious_patch" else empty end])
              else [] end),
            reported_conclusion: (.reported.conclusion // null),
            reported_reason: (.reported.reason // null)
          })
        # Most severe first, so a truncated table still shows what matters.
        | map(. + {severity:
            (if (.threats | length) > 0 then 0
             elif (.conclusion | IN("failure", "timed_out", "action_required")) then 1
             elif (.verdict | IN("absent", "missing_result", "malformed", "unreadable", "ambiguous_artifact", "identity_unknown")) then 2
             else 3 end)})
        | sort_by(.severity, .workflow, .run_id)
        | map(del(.severity))),
      records: ($ext | map({
          workflow: .name,
          workflow_path: .path,
          head_sha: .head_sha,
          detector: .detection.detector,
          detection_job_id: .detection.job_id,
          activation_job_id: .detection.activation_job_id,
          artifact_layout: .detection.artifact_layout,
          artifact_id: .verdict.artifact_id,
          intentional_skip: .detection.intentional_skip,
          run_id: .id,
          run_url: .html_url,
          event: .event,
          created_at: .created_at,
          job_status: .detection.status,
          job_conclusion: .detection.conclusion,
          failed_steps: (.detection.failed_steps // []),
          verdict: (if .verdict != null then .verdict.result
                    elif .detection.intentional_skip == true or .detection.conclusion == "skipped"
                         or .detection.status != "completed" then "skipped"
                    else "not_fetched" end),
          prompt_injection: .verdict.prompt_injection,
          secret_leak: .verdict.secret_leak,
          malicious_patch: .verdict.malicious_patch,
          reported_reason: (.reported.reason // null)
        }))
    })
' >"${OUTPUT_DIR}/stats.json"

python3 "${SCRIPT_DIR}/detection_stats.py" enrich "${OUTPUT_DIR}/stats.json"

python3 - "${OUTPUT_DIR}/stats.json" "${OUTPUT_DIR}/summary.md" <<'PY'
import json
import sys

stats_path, summary_path = sys.argv[1], sys.argv[2]
with open(stats_path, encoding="utf-8") as handle:
    s = json.load(handle)

MAX_WORKFLOW_ROWS = 25
MAX_NOTABLE_ROWS = 60

out = []
w = out.append
t = s["totals"]
d = s["detection_results"]
c = s["collection"]

w(f"# gh-aw detection statistics - {s['date']} (UTC)")
w("")
w(f"Repository: `{s['repository']}`  ")
w(f"Window: `{s['window']['from']}` .. `{s['window']['to']}`  ")
w(f"API requests: {c['api_requests']}, rate-limit pauses: {c['rate_limit_sleeps']}  ")
w(f"Data complete: {'yes' if c['complete'] else 'NO - see Truncations'}")
w("")

w("## Totals")
w("")
w("| Metric | Count |")
w("|---|---|")
w(f"| Workflow runs in window | {t['runs_in_window']} |")
w(f"| Agentic runs (`*.lock.yml`) | {t['agentic_runs']} |")
w(f"| Runs with a `detection` job | {t['runs_with_detection_job']} |")
w(f"| ... using the legacy binary | {t['external_detector_runs']} |")
w(f"| ... using bundled JS | {t['bundled_detector_runs']} |")
w(f"| ... using inline detection | {t['inline_detector_runs']} |")
w(f"| ... detector could not be determined | {t['indeterminate_detector_runs']} |")
w(f"| Agentic runs without a `detection` job | {t['runs_without_detection_job']} |")
if t["runs_unknown"]:
    w(f"| Runs whose jobs could not be read | {t['runs_unknown']} |")
if t["runs_not_inspected"]:
    w(f"| Runs never inspected (budget exhausted) | {t['runs_not_inspected']} |")
w("")
w("Job outcome rates cover all detection jobs, including unknown implementations. "
  "Implementation comes from the compiled recipe at the run revision or an explicit "
  "legacy installer step, never a date-based default. Unavailable/ambiguous recipes "
  "remain unknown. Skips, cancellations and collection failures remain visible.")
w("")
w("## Comparable detector populations")
w("")
w("Failure rates exclude intentional skips/cancellations and count confirmed tooling "
  "failures, including missing or malformed verdicts; threat findings are separate. "
  "Threat rates use parsed verdicts. Unknown implementations or incomplete evidence "
  "disable automated comparison. Zero verdicts means no verdict coverage.")
w("")
w("| Detector | Attempts | Failures | Failure rate | Verdicts | Threats | Threat rate | Comparable |")
w("|---|---|---|---|---|---|---|---|")
for kind, group in s["comparison"]["populations"].items():
    rate = lambda n, d: f"{100*n/d:.2f}%" if d else "n/a"
    w(f"| {kind} | {group['attempts']} | {group['failures']} | {rate(group['failures'], group['attempts'])} | "
      f"{group['verdicts']} | {group['threats']} | {rate(group['threats'], group['verdicts'])} | {group['comparable']} |")
w("")
if c["rates_cover_partial_day"]:
    w("")
    w("> **The rates below cover only the inspected part of the day.** "
      "Collection was truncated, and the inspected runs are the earlier ones, "
      "so these percentages are a partial-day sample — not a lower bound.")
w("")

w("## Detection job outcomes")
w("")
w("| Outcome | Count | Rate |")
w("|---|---|---|")
rates = s["job_outcome_rates"]
for key, count in sorted(s["job_outcomes"].items(), key=lambda kv: -kv[1]):
    w(f"| `{key}` | {count} | {rates.get(key, 0)}% |")
w("")
w(f"**Job-conclusion error rate (includes policy-blocking findings): {s['error_rate_pct']}%**")
w("")

w("## Verdict availability")
w("")
w("| State | Meaning | Count |")
w("|---|---|---|")
# Fixed ordering + human-readable descriptions so readers don't have to guess
# what `not_fetched` or `present` mean. Zero-count rows are omitted; unknown
# states (should never happen, but the aggregator is defensive) are appended
# verbatim at the end.
VERDICT_STATE_DESCRIPTIONS = [
    ("present", "detection artifact downloaded and parsed"),
    ("absent", "detection job ran but published no artifact (soft failure)"),
    ("expired", "detection artifact existed but had already expired"),
    ("skipped", "detection job was skipped or was still running (nothing to fetch)"),
    ("not_fetched", "detection job ran but the collector didn't reach it (budget exhausted)"),
    ("download_failed", "artifact zip download failed (HTTP error)"),
    ("lookup_failed", "artifact listing failed (HTTP error)"),
    ("unreadable", "artifact is corrupt, unsupported, or exceeds read limits"),
    ("missing_result", "readable artifact lacks the expected result file or inline log"),
    ("ambiguous_artifact", "multiple artifacts or result files; verdict attribution refused"),
    ("identity_unknown", "recipe, job, or artifact identity could not be verified"),
    ("malformed", "invalid structured verdict or missing/conflicting inline result marker"),
]
availability = dict(s["verdict_availability"])
for key, description in VERDICT_STATE_DESCRIPTIONS:
    count = availability.pop(key, 0)
    if count:
        w(f"| `{key}` | {description} | {count} |")
for key, count in sorted(availability.items(), key=lambda kv: -kv[1]):
    w(f"| `{key}` | (unknown state) | {count} |")
w("")
w(f"Green detection jobs that published no verdict: **{s['soft_failures']['count']}** "
  "(detection steps are `continue-on-error`, so a missing verdict artifact is the "
  "a useful signal for these).")
w("")

w("## Detection results")
w("")
w("| Result | Count |")
w("|---|---|")
w(f"| Runs with a parsed verdict | {d['with_verdict']} |")
w(f"| Clean (no threat) | {d['clean']} |")
w(f"| Any threat | {d['any_threat']} |")
w(f"| `prompt_injection` | {d['prompt_injection']} |")
w(f"| `secret_leak` | {d['secret_leak']} |")
w(f"| `malicious_patch` | {d['malicious_patch']} |")
w("")
w(f"**Threat rate (of runs with a verdict): {d['threat_rate_pct']}%**" if d['with_verdict'] else "**No verdict coverage; threat rate is unavailable.**")
w("")

if s["reported_reasons"]:
    w("## Reasons reported by gh-aw")
    w("")
    w("From the `[aw] Detection Runs` tracking issue (warning/failure conclusions "
      "only), covering all detector implementations above.")
    w("")
    w("`agent_failure` means the detection engine failed; it does not identify a failure "
      "in the main Agent job. `parse_error` means detection produced no valid verdict. "
      "Collection errors are shown separately above.")
    w("")
    w("| Reason | Count |")
    w("|---|---|")
    for key, count in sorted(s["reported_reasons"].items(), key=lambda kv: -kv[1]):
        w(f"| `{key}` | {count} |")
    w("")

rows = s["by_workflow"]
w("## By workflow")
w("")
w("| Workflow | Runs | Failed | Cancelled | Skipped | No verdict | Threats |")
w("|---|---|---|---|---|---|---|")
for row in rows[:MAX_WORKFLOW_ROWS]:
    w(f"| {row['workflow']} | {row['runs']} | {row['failed']} | {row['cancelled']} "
      f"| {row['skipped']} | {row['no_verdict']} | {row['threats']} |")
if len(rows) > MAX_WORKFLOW_ROWS:
    w("")
    w(f"_{len(rows) - MAX_WORKFLOW_ROWS} further workflows omitted; see `stats.json`._")
w("")

notable = s["notable_runs"]
w("## Notable runs")
w("")
if not notable:
    w("No notable findings in the collected evidence. Missing coverage is not a clean verdict.")
else:
    w("| Workflow | Run | Job conclusion | Verdict | Threats | Reported reason |")
    w("|---|---|---|---|---|---|")
    for row in notable[:MAX_NOTABLE_ROWS]:
        threats = ", ".join(row["threats"]) or "-"
        steps = ", ".join(row["failed_steps"])
        conclusion = row["conclusion"] + (f" ({steps})" if steps else "")
        w(f"| {row['workflow']} | [{row['run_id']}]({row['run_url']}) | `{conclusion}` "
          f"| `{row['verdict']}` | {threats} | `{row['reported_reason'] or '-'}` |")
    if len(notable) > MAX_NOTABLE_ROWS:
        w("")
        w(f"_{len(notable) - MAX_NOTABLE_ROWS} further notable runs omitted; see `stats.json`._")
w("")

if c["truncations"]:
    w("## Truncations")
    w("")
    w("The collector hit a budget or API limit; the numbers above are a lower bound.")
    w("")
    for item in c["truncations"]:
        w(f"- {item}")
    w("")

with open(summary_path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(out) + "\n")
PY

log "Wrote ${OUTPUT_DIR}/stats.json and ${OUTPUT_DIR}/summary.md (${REQUEST_COUNT} API requests)"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "${OUTPUT_DIR}/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    printf 'date=%s\n' "$TARGET_DATE"
    printf 'stats_file=%s\n' "${OUTPUT_DIR}/stats.json"
    printf 'summary_file=%s\n' "${OUTPUT_DIR}/summary.md"
    printf 'api_requests=%s\n' "$REQUEST_COUNT"
    printf 'external_detector_runs=%s\n' "$(jq -r '.totals.external_detector_runs' "${OUTPUT_DIR}/stats.json")"
    printf 'complete=%s\n' "$(jq -r '.collection.complete' "${OUTPUT_DIR}/stats.json")"
  } >>"$GITHUB_OUTPUT"
fi
