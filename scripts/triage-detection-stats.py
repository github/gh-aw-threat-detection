#!/usr/bin/env python3
"""Compare daily reports and retire superseded issues; dry-run unless --apply."""

import argparse
import datetime as dt
import io
import json
import re
import subprocess
import zipfile
from pathlib import Path

ASSIGNEE = "davidslater"
MIN_SAMPLE = 100
TITLE = re.compile(r"^\[detection-stats\] Detection stats for ([\w.-]+/[\w.-]+) - (\d{4}-\d{2}-\d{2})$")
WORKFLOW_PATH = ".github/workflows/detection-stats-daily.lock.yml"
MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_STATS_BYTES = 32 * 1024 * 1024
KINDS = ("bundled_js", "legacy_binary", "inline")


def report(issue, reporting_repo):
    match = TITLE.fullmatch(issue.get("title", ""))
    labels = {label["name"] for label in issue.get("labels", [])}
    if (not match or "pull_request" in issue or "detection-stats" not in labels
            or issue.get("user", {}).get("login") != "github-actions[bot]"):
        return None
    repo, date = match.groups()
    try:
        dt.date.fromisoformat(date)
    except ValueError:
        return None
    # Use the visible source link, which survives Markdown sanitization. A link
    # is a locator only: validate the source run and artifact before trusting data.
    links = set(re.findall(r"(?m)^Collected by:\s*(?:\[)?https://github\.com/"
                           + re.escape(reporting_repo) + r"/actions/runs/([0-9]+)(?=[\s)/\]]|$)",
                           issue.get("body") or ""))
    run_id = int(next(iter(links))) if len(links) == 1 else None
    return {"issue": issue, "repository": repo, "date": date, "run_id": run_id, "data": None}


class ArtifactUnavailable(ValueError):
    """Missing/expired/invalid evidence cannot be used as a clean baseline."""


def comparison(stats, repo, date):
    try:
        if stats["schema_version"] != 2 or stats["repository"] != repo or stats["date"] != date:
            raise ValueError("mismatched artifact identity")
        candidate = stats["comparison"]
        version = candidate.get("classification_version", 1)
        if type(version) is not int or version not in {1, 2}:
            raise ValueError("unsupported classification version")
        if candidate["schema_version"] != 2 or candidate["repository"] != repo or candidate["date"] != date:
            raise ValueError("mismatched comparison identity")
        for kind in KINDS:
            group = candidate["populations"][kind]
            for key in ("attempts", "failures", "verdicts", "threats"):
                if type(group[key]) is not int or not 0 <= group[key] <= 10_000_000:
                    raise ValueError("invalid count")
            if (type(group["comparable"]) is not bool or group["failures"] > group["attempts"]
                    or group["verdicts"] > group["attempts"] or group["threats"] > group["verdicts"]):
                raise ValueError("invalid population")
        return candidate
    except (KeyError, TypeError, ValueError) as exc:
        raise ArtifactUnavailable(f"Invalid v2 stats for {repo} on {date}: {exc}") from exc


def read_stats_archive(raw):
    # Read only the bounded root stats.json member; never extract artifact paths.
    try:
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise ValueError("archive exceeds size limit")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = [m for m in archive.infolist() if m.filename == "stats.json"]
            if len(members) != 1 or members[0].file_size > MAX_STATS_BYTES:
                raise ValueError("expected one bounded stats.json")
            return json.loads(archive.read(members[0]))
    except (ValueError, zipfile.BadZipFile, RuntimeError, OSError) as exc:
        raise ArtifactUnavailable(f"Unreadable stats artifact: {exc}") from exc


def regressions(current, history):
    """Use pooled counts for up to seven earlier distinct, comparable dates."""
    findings, notes = [], []
    for kind in KINDS:
        today = current["data"]["populations"][kind]
        if not today["comparable"]:
            notes.append(f"{kind}: incomplete or incompatible evidence; no comparison")
            continue
        earlier = [r for r in history if r["data"] and r["date"] < current["date"]
                   and r["data"].get("classification_version", 1) == current["data"].get("classification_version", 1)
                   and r["data"]["populations"][kind]["comparable"]]
        # Deduplicate reruns before selecting a baseline; the newest issue wins.
        days = {}
        for r in sorted(earlier, key=lambda r: r["issue"]["number"]):
            days[r["date"]] = r
        baseline = [days[date] for date in sorted(days, reverse=True)[:7]]
        for metric, numerator, denominator in (("failure", "failures", "attempts"),
                                                ("threat", "threats", "verdicts")):
            total = sum(r["data"]["populations"][kind][denominator] for r in baseline)
            count = sum(r["data"]["populations"][kind][numerator] for r in baseline)
            if today[denominator] < MIN_SAMPLE or total < MIN_SAMPLE:
                notes.append(f"{kind} {metric}: insufficient sample (current {today[denominator]}, baseline {total}; minimum {MIN_SAMPLE} each)")
                continue
            rate, previous = today[numerator] / today[denominator], count / total
            detail = (f"{kind} {metric}: {rate:.2%} ({today[numerator]}/{today[denominator]}) vs "
                      f"{previous:.2%} ({count}/{total}), {(rate-previous)*100:+.2f} percentage points; "
                      "baseline " + ", ".join(f"{r['date']} (#{r['issue']['number']})" for r in baseline))
            notes.append(detail)
            # Cross multiplication makes exactly +5pp inclusive without float rounding.
            if 100 * (today[numerator] * total - count * today[denominator]) >= 5 * today[denominator] * total:
                findings.append(detail)
    return findings, notes


class GitHub:
    def __init__(self, repository):
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository):
            raise ValueError("Invalid repository. Expected owner/repo, for example github/gh-aw-threat-detection.")
        self.repository = repository
        self.root = f"repos/{repository}"

    def api(self, path, method="GET", data=None):
        args = ["gh", "api", "--method", method, f"{self.root}/{path}"]
        if data is not None:
            args += ["--input", "-"]
        try:
            result = subprocess.run(args, input=json.dumps(data) if data is not None else None,
                                    text=True, capture_output=True, check=True, timeout=120)
        except subprocess.CalledProcessError as exc:
            if method == "GET" and any(code in exc.stderr for code in ("(HTTP 404)", "(HTTP 410)")):
                raise ArtifactUnavailable(f"GitHub evidence is missing or expired: {path}") from exc
            raise RuntimeError(f"GitHub {method} {path} failed: {exc.stderr.strip()}") from exc
        return json.loads(result.stdout) if result.stdout.strip() else None

    def issues(self):
        result = []
        for page in range(1, 21):
            batch = self.api(f"issues?state=all&labels=detection-stats&sort=created&direction=desc&per_page=100&page={page}")
            result.extend(batch)
            if len(batch) < 100:
                return result
        raise RuntimeError("Issue listing exceeded 2000 reports; no triage performed. Increase the explicit listing budget before retrying.")

    def archive(self, artifact_id):
        # gh follows GitHub's signed download redirect; no archive URL from issue text.
        try:
            result = subprocess.run(["gh", "api", f"{self.root}/actions/artifacts/{artifact_id}/zip"],
                                    capture_output=True, check=True, timeout=120)
        except subprocess.CalledProcessError as exc:
            if any(code in exc.stderr for code in (b"(HTTP 404)", b"(HTTP 410)")):
                raise ArtifactUnavailable(f"Stats artifact {artifact_id} is missing or expired") from exc
            raise RuntimeError(f"Downloading stats artifact {artifact_id} failed: {exc.stderr.decode(errors='replace').strip()}") from exc
        return result.stdout

    def load_report(self, item):
        run_id = item["run_id"]
        if run_id is None:
            raise ArtifactUnavailable("No unambiguous source run link")
        run = self.api(f"actions/runs/{run_id}")
        if (run.get("id") != run_id or run.get("path") != WORKFLOW_PATH
                or run.get("repository", {}).get("full_name") != self.repository
                or run.get("head_branch") != "main" or run.get("status") != "completed"
                or run.get("conclusion") != "success" or run.get("event") not in {"schedule", "workflow_dispatch"}):
            raise ArtifactUnavailable(f"Run {run_id} is not a successful stats run on this repository's main branch")
        artifacts = []
        for page in range(1, 21):
            listing = self.api(f"actions/runs/{run_id}/artifacts?per_page=100&page={page}")
            artifacts.extend(listing["artifacts"])
            if len(artifacts) >= listing["total_count"]:
                break
            if not listing["artifacts"]:
                raise ArtifactUnavailable(f"Incomplete artifact listing for run {run_id}")
        else:
            raise ArtifactUnavailable(f"Artifact listing for run {run_id} exceeded 2000 entries")
        # A rerun can replace artifacts. Never silently attach a newer attempt's
        # data to an older issue: select only uploads preceding its publication.
        candidates = [a for a in artifacts if a["name"] == f"detection-stats-{run_id}"
                      and a["created_at"] <= item["issue"]["created_at"]]
        if not candidates:
            raise ArtifactUnavailable(f"No stats artifact predating report #{item['issue']['number']}")
        artifact = max(candidates, key=lambda a: (a["created_at"], a["id"]))
        if artifact["expired"] or artifact["size_in_bytes"] > MAX_ARCHIVE_BYTES:
            raise ArtifactUnavailable(f"Stats artifact {artifact['id']} expired or exceeds size limit")
        data = comparison(read_stats_archive(self.archive(artifact["id"])), item["repository"], item["date"])
        item["data"] = data
        item["artifact_id"] = artifact["id"]
        return item


def protected(issue):
    return any(a["login"].lower() == ASSIGNEE for a in issue.get("assignees", []))


def triage(api, apply=False):
    reports = [r for issue in api.issues() if (r := report(issue, api.repository))]
    log = ["# Detection stats triage", "", f"Mode: {'apply' if apply else 'dry-run'}",
           "Threshold: +5 percentage points absolute; at least 100 observations in each sample.", ""]
    for repository in sorted({r["repository"] for r in reports}):
        series = [r for r in reports if r["repository"] == repository]
        current = max(series, key=lambda r: (r["date"], r["issue"]["number"]))
        number = current["issue"]["number"]
        log.append(f"## {repository}: {current['date']} (#{number})")
        if current["issue"]["state"] != "open":
            log.append("Latest report is closed; no changes.")
            continue
        # Current evidence is required: missing data fails the job before any
        # mutations, rather than reporting a successful no-op. Baseline gaps are
        # explicit; artifact retention bounds useful history to recent reports.
        api.load_report(current)
        log.append(f"Read stats.json from run {current['run_id']} for #{number}.")
        prior = {}
        for r in sorted(series, key=lambda r: r["issue"]["number"]):
            if r["date"] < current["date"]:
                prior[r["date"]] = r
        for date in sorted(prior, reverse=True)[:30]:
            item = prior[date]
            try:
                api.load_report(item)
            except ArtifactUnavailable as exc:
                log.append(f"Excluded baseline #{item['issue']['number']}: {exc}")
        findings, notes = regressions(current, series)
        log.extend(notes)
        if apply:
            fresh = api.api(f"issues/{number}")
            checked = report(fresh, api.repository)
            if (fresh["state"] != "open" or not checked or any(checked[k] != current[k] for k in ("repository", "date", "run_id"))):
                log.append("Current report changed during triage; no changes for this series.")
                continue
        if findings:
            log.append(f"Assign #{number} to @{ASSIGNEE}: " + "; ".join(findings))
            if apply:
                if not protected(fresh):
                    assigned = api.api(f"issues/{number}/assignees", "POST", {"assignees": [ASSIGNEE]})
                    if not protected(assigned):
                        raise RuntimeError(f"Assignment of #{number} was not confirmed; older issues preserved.")
                    api.api(f"issues/{number}/comments", "POST", {"body":
                        "Daily detection regression (+5 percentage points absolute, minimum 100 observations per sample):\n\n"
                        + "\n".join(f"- {finding}" for finding in findings)
                        + "\n\nAssigned for review. Threat-rate increases are findings, not proof of detector failure."})
        else:
            log.append("No qualifying regression; keep the current report open.")
        for old in series:
            issue = old["issue"]
            if issue["number"] == number or issue["state"] != "open":
                continue
            if protected(issue):
                log.append(f"Preserved #{issue['number']}: assigned to @{ASSIGNEE}.")
                continue
            log.append(f"Superseded report #{issue['number']} is eligible for closure.")
            if apply:
                fresh = api.api(f"issues/{issue['number']}")
                checked = report(fresh, api.repository)
                # Check assignment immediately before mutation, including manual assignments
                # made since the initial listing. Never remove any assignment.
                if (not checked or checked["repository"] != repository or checked["date"] > current["date"]
                        or fresh["state"] != "open" or protected(fresh)):
                    log.append(f"Preserved #{issue['number']}: state, identity or assignment changed.")
                    continue
                api.api(f"issues/{issue['number']}", "PATCH", {"state": "closed", "state_reason": "completed"})
                log.append(f"Closed #{issue['number']}; superseded by #{number}.")
    return "\n\n".join(log) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(triage(GitHub(args.repo), args.apply))
