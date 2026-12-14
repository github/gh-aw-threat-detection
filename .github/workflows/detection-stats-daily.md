---
description: Daily detection statistics for bundled JS, legacy binary, inline and unknown implementations; publishes one versioned report per UTC day
on:
  workflow_dispatch:
    inputs:
      date:
        description: "UTC day to analyse (YYYY-MM-DD). Defaults to yesterday."
        required: false
        type: string
      target_repo:
        description: "Repository to analyse, in owner/repo form."
        required: false
        type: string
        default: github/gh-aw
      fetch_results:
        description: "Download detection artifacts to classify the verdicts. Set to false for a cheap outcome-only scan."
        required: false
        type: choice
        default: "true"
        options: ["true", "false"]
      max_requests:
        description: "API request budget for the collector. Empty uses the script default (3000)."
        required: false
        type: string
  schedule: daily
permissions:
  contents: read
  copilot-requests: write
  actions: read
  issues: read
name: Detection Stats Daily
engine: copilot
strict: false
network:
  allowed:
    - defaults
    - github
safe-outputs:
  noop:
    report-as-issue: false
  allowed-domains: [default-safe-outputs]
  create-issue:
    title-prefix: "[detection-stats] "
    labels: [automation, detection-stats]
    max: 1
timeout-minutes: 150
jobs:
  # The collector runs in its own job so the token that reads the target
  # repository never enters the agent job's environment.
  collect_detection_stats:
    runs-on: ubuntu-latest
    # Verdict fetching is currently serial (~7 targets/min after a rate-limit
    # pause), so a full day of a full day of detection runs needs on the order
    # of an hour. Give it ~2h of wall clock; the agent job that renders the
    # report only needs a few minutes after that.
    timeout-minutes: 130
    permissions:
      contents: read
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Collect detection statistics
        id: collect
        env:
          GH_TOKEN: ${{ secrets.GH_AW_GITHUB_MCP_SERVER_TOKEN || secrets.GH_AW_GITHUB_TOKEN || secrets.GITHUB_TOKEN }}
          TARGET_REPO: ${{ inputs.target_repo || 'github/gh-aw' }}
          TARGET_DATE: ${{ inputs.date }}
          FETCH_RESULTS: ${{ inputs.fetch_results || 'true' }}
          # A full day at ~85 req/min plus rate-limit pauses can reach ~6-7k
          # requests; leave headroom above that so the API budget doesn't
          # bind before the wall-clock deadline does.
          MAX_REQUESTS: ${{ inputs.max_requests || '8000' }}
          OUTPUT_DIR: /tmp/gh-aw/detection-stats
          DEADLINE_MINUTES: "120"
        run: bash scripts/collect-detection-stats.sh
      - name: Upload detection statistics
        if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: detection-stats-${{ github.run_id }}
          path: /tmp/gh-aw/detection-stats/
          if-no-files-found: warn
          retention-days: 30
steps:
  - name: Download detection statistics
    # Tolerated: if the collector produced nothing the agent takes its documented
    # "no summary" path and reports a noop instead of failing the run.
    continue-on-error: true
    uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
    with:
      name: detection-stats-${{ github.run_id }}
      path: /tmp/gh-aw/detection-stats
---

# Detection Stats Daily

Read `/tmp/gh-aw/detection-stats/summary.md` and publish exactly one daily report.
Collection, classification, and arithmetic are deterministic and already complete.
Do not call GitHub APIs to gather more data. Do not diagnose or fix failures.

If the summary does not exist, call `noop` with `detection stats collection produced
no summary`. Otherwise create one issue:

- Title: `Detection stats for <repository> - <YYYY-MM-DD>` using the repository
  and UTC date in the summary. The safe-output title prefix supplies `[detection-stats] `.
- Body: copy the complete pre-rendered summary faithfully. Triage reads versioned
  counts directly from the collected stats.json artifact, not the rendered issue.
  Append the following visible source-run link on its own line, followed by the
  artifact description (the link lets triage locate and verify the source run):
  `Collected by: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}`
  and `Full data: the detection-stats-${{ github.run_id }} artifact on that run.`

The report covers every detection implementation. Classification uses the compiled
recipe at each run's revision; unknown is an explicit bucket, never a legacy
binary default. Intentional no-output skips are not missing-verdict failures.
Threat findings are separate from tooling failures, and no verdict coverage is
not evidence of safety. Partial collections cannot support rate comparisons.
The collector reads structured results or supported inline log verdicts according
to the recipe. Reusable-workflow artifact names must match the latest activation
job. Unreadable or ambiguous evidence is a collection problem, not proof that the
detector failed. `agent_failure` names the detection engine; do not describe it as
a failure of the main Agent job. Keep these distinctions in the copied summary.

Do not read or update the old cache-memory history: it describes an incompatible
external-only population. `detection-stats-triage` handles comparisons, assignment,
and old-issue cleanup after this workflow completes, using v2 stats artifacts only.
