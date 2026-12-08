# Repository status and analysis plans

The standalone Go detector is deprecated. The current implementation lives in
[github/gh-aw](https://github.com/github/gh-aw), which bundles JavaScript detection
and host-side conclusion with its setup action. This is confirmed in
[v1.4.8](https://github.com/github/gh-aw/blob/v1.4.8/.changeset/bundle-threat-detector.md).
The [compiler cutover](https://github.com/github/gh-aw/issues/79610) is complete;
the broader [migration epic](https://github.com/github/gh-aw/issues/79611) still
tracks follow-up work.

## Compatibility commitment

- Keep every existing release and prerelease, tag, binary asset, checksum file,
  and recorded asset digest available at its existing URL.
- Keep `v0.5.3` as the current Latest release. Older locks can resolve `latest`
  at runtime; others pin an older tag. Both forms must keep working.
- Stop automatic rolling `main` publication. Deprecation must not rebuild,
  replace, delete, or retag existing binaries, including any rolling assets.
- Retain the source, specifications, fixtures, and manual release tooling for
  legacy investigations. Any future compatibility release is a separate,
  deliberate maintenance decision.
- Keep the repository unarchived while analysis workflows remain active. Current
  detector fixes and integration changes belong in `github/gh-aw`.

Preserving downloads preserves the existing installation contract; engine CLIs
and external services still have their own compatibility requirements.

## Contribution and issue intake

The agentic contribution-plan form is retired. The public issue chooser links to
`github/gh-aw`, with the blank-issue option disabled. This guides public intake;
it does not prevent maintainers or API clients from creating issues.

Keep the repository's Issues feature enabled for historical evidence and daily
stats publication. Disabling Issues entirely would also stop those reports.
Current detector bugs and feature requests belong upstream; maintainers can
continue to track legacy compatibility and analysis work here.

## Workflow policy

| Workflows | Policy |
| --- | --- |
| Detection Stats Daily | Retain as the analysis entry point; migrate collection to current gh-aw detection before treating it as a current reliability report. |
| CI and License Compliance Check | Retain validation for changes to the analysis tools and legacy source. |
| Replay Threat Detection | Retain manual reproduction against the legacy Go detector. This does not replay the bundled JS implementation. |
| Smoke, all three standalone smokes, AOAI Endpoint Smoke Test | Removed; historical definitions are in Git history. |
| gh-aw Parity Monitor and Release Platform Parity | Removed; the Go implementation no longer tracks upstream detector parity. |
| gh-aw Version Check | Removed; upgrade the retained stats workflow deliberately through recompilation. |
| Detection Failure Monitor and gh-aw Threat-Detection Issue Digest | Removed; these reported on maintaining the standalone detector. |
| Agentic Maintenance | Removed; keep automatic generation disabled in `aw.json`. |
| Publish Main Binary | Removed; preserve existing assets. |
| Create Release Tag, Release, Promote Release | Retain for deliberate legacy maintenance; no deprecation release is needed. |

The 12 retired workflows were first disabled through the GitHub Actions API;
their definitions and corresponding agentic sources/locks have now been removed.
Historical definitions remain available in Git history. Removing workflow files
does not delete existing release assets.

Daily stats is the only remaining agentic lock and is recompiled with gh-aw
`v1.4.8`. Its own execution now uses gh-aw's bundled JS detection. This runtime
upgrade does not migrate the collector's external-only reporting population;
the limitation below still applies.

## Useful ongoing work

1. **Detection reliability and coverage:** daily counts of actual executions,
   intentional skips, setup failures, missing verdicts, and findings in gh-aw.
   Separate bundled JS, legacy binary, and inline implementations, and keep
   unknown implementations visible.
2. **Regression evidence:** retain synthetic prompt-injection, secret-leak, patch,
   template-boundary, and structural-eligibility fixtures. Link reproducible
   upstream findings to the relevant fixtures and release versions.
3. **Incident analysis:** collect bounded, sanitized evidence for false positives
   and tooling failures, then track implementation fixes in gh-aw. The existing
   manual replay workflow is useful as a historical baseline; JS replay needs
   its own integration.
4. **Longitudinal comparisons:** retain daily summaries and machine-readable
   counts with an explicit population/schema version. Separate a detector
   migration from an actual change in failure or threat rate.

Keep API collection deterministic and budgeted. Models can summarize the result;
they must not re-enumerate runs. Keep private reasons and engine transcripts out
of published analysis artifacts, and preserve pagination, rate-limit backoff,
and partial-day reporting.

## Open issue triage (2026-12-08)

This records the review before issue cleanup. Keep #1458 and #962 for follow-up;
the other reports and retired trackers can be closed while preserving their
contents and upstream links. Implementation work remains upstream.

There are 75 open issues at review time: 45 daily stats reports, 16 upstream
issue digests, 10 parity reports, and the four individual trackers below.

| Issue(s) | Recommendation |
| --- | --- |
| [#1458: conditional boundaries and placeholder provenance](https://github.com/github/gh-aw-threat-detection/issues/1458) | Keep. Contains two deterministic synthetic reproductions against v0.5.3. Check the JS port for the same behavior and carry applicable regressions upstream; do not assume migration fixed them. |
| [#962: host-side structural-eligibility follow-ups](https://github.com/github/gh-aw-threat-detection/issues/962) | Keep as a research reference. Reassess evidence staging, incomplete-input policy, and comment-memory/patch staging in current gh-aw. Its binary-release and version-selection advice is historical. |
| [#1344: workflow version drift](https://github.com/github/gh-aw-threat-detection/issues/1344) | Retire the all-lock upgrade task. Any upgrade needed by retained analysis automation should be scoped to that workflow. |
| Issues labelled `detection-stats` | Preserve as historical observations. Reports spanning the migration need a caveat; their population and rates do not represent current JS detection. |
| Issues labelled `gh-aw-parity` | Close as obsolete after checking for unique reproducers. Upstream changes no longer require matching Go changes here. |
| Issues labelled `gh-aw-issue-digest` | Preserve unique evidence or upstream links, then close redundant digests. For example, [#1552](https://github.com/github/gh-aw-threat-detection/issues/1552) points to the upstream ARC/DinD failure [gh-aw#85670](https://github.com/github/gh-aw/issues/85670). |
| [#1481: Detection Runs](https://github.com/github/gh-aw-threat-detection/issues/1481) | Close the old tracker, retaining its contents as operational history. Analysis automation may create a new tracker if needed. |

Useful upstream references surfaced by the digests include
[artifact text steering detector verdicts](https://github.com/github/gh-aw/issues/80790),
[finding/model attribution](https://github.com/github/gh-aw/issues/83093), and
[persisting detection results in unified sessions](https://github.com/github/gh-aw/pull/83512).
These are candidates for analysis and regression tracking, not a new Go parity
backlog. Keep upstream as the implementation tracker.

The legacy stats collector identifies the external binary by the `Install
threat-detect binary` step and assumes unresolved modern workflows use that
binary. After the JS migration, it labels executed JS jobs as built-in and
excludes them, while skipped jobs can inflate the external population. For
example, [the December 7 report](https://github.com/github/gh-aw-threat-detection/issues/1550)
counts 965 skipped external jobs, excludes 1,728 built-in jobs, and has no
verdicts. Its 0% figures are not evidence of current detector health. Migration
work must also recognize intentional no-output skips and avoid comparing the
new population directly with the old external-only history.
Until that migration lands, the retained reporting workflow explicitly warns
about these limitations in every issue and calls out missing verdict coverage.
