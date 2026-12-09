---
name: update-workflow-versions
description: Upgrade the retained agentic workflow locks by recompiling their Markdown sources with a released gh-aw compiler and matching runtime actions.
---

# Update retained workflow versions

Use this skill when upgrading gh-aw or regenerating an edited agentic workflow.
The standalone detector is deprecated. `detection-stats-daily.md` and `detection-stats-triage.md` are the
retained agentic sources; the retired smokes, monitors, parity checks, and
maintenance workflow must not be restored. See [repository status](../../DEPRECATION.md).

## Choose and acquire the compiler

Use the user-requested tag, or resolve the latest published gh-aw release or
prerelease when no tag was specified. Exclude drafts and non-version rolling
refs. The [release-binary skill](../get-gh-aw-release-binary/SKILL.md) covers
platform selection, download, and checksum verification.

Use the released binary or pinned extension and verify its `version` output.
When building from source, set both `-X main.version=<TAG>` and
`-X main.isRelease=true`; otherwise generated locks can carry `dev` metadata.

## Recompile sources

Compile the retained source with matching compiler and runtime versions:

```bash
gh aw compile --action-mode action --action-tag <TAG> --no-check-update \
  .github/workflows/detection-stats-daily.md .github/workflows/detection-stats-triage.md
```

A standalone released binary accepts the same arguments. If more analysis
workflows are added, include their retained `.md` sources in the upgrade.
Do not edit setup-action tags in generated locks independently: the generated
job, metadata, and runtime scripts must agree. Dependabot ignores `gh-aw-actions`
version updates for this reason; other action updates remain enabled.

Keep `maintenance: false` in `.github/workflows/aw.json` to prevent automatic
regeneration of the retired maintenance workflow. Modern gh-aw bundles its JS
detector; do not inject a legacy `threat-detect` binary pin into the stats lock.

## Verify the result

- Check compiler metadata and `GH_AW_VERSION` against the selected release and
  ensure setup-action references use the matching release.
- Confirm bundled `detect_threats.cjs` execution replaces the old binary installer.
- Preserve the stats collector job, token isolation, daily/manual triggers,
  artifact handoff, v2 population boundaries, triage thresholds and protection of
  assigned reports. Recompilation alone does not migrate collector semantics.
- Review any generated action-lock or `.gitattributes` changes and compiler
  warnings. Verify that no retired workflow was regenerated.
- Run the repository's required validation and inspect the diff before publishing.

Only publish a branch/PR or dispatch analysis when authorized by the user.
Workflow-file pushes need credentials with workflow write permission. Do not
run retired smokes as an upgrade gate. Existing detector releases, assets,
checksums, and the Latest pointer remain unchanged.
