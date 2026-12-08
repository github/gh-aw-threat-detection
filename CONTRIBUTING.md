# Contributing

The standalone Go detector is deprecated. Current threat detection is maintained
in [github/gh-aw](https://github.com/github/gh-aw), which bundles its JavaScript
detector with the setup action. Follow that repository's contribution process
for detector fixes, features, and current workflow integration.

This repository retains published binaries for older compiled workflows and
supports detection analysis and legacy reproductions. Read
[the repository status](DEPRECATION.md) before proposing work.

## Issue intake

The agentic contribution-plan process and form are retired. The public issue
chooser points to gh-aw and hides the blank-issue option. Historical issues stay
available, and maintainers and analysis automation can still create issues here.
This is an intake policy, not a restriction on API access.

For current detector bugs and feature requests, search and use
[gh-aw issues](https://github.com/github/gh-aw/issues). Include the relevant
versions and link any historical reproductions from this repository.

## Maintainer scope

Changes here should support analysis tooling, synthetic regression evidence,
documentation, or deliberate legacy compatibility maintenance. New detector
behavior belongs upstream.

Preserve all published release tags, binaries, checksum files, and recorded
asset digests. Do not delete or replace releases as part of deprecation, and do
not move the current Latest release through routine analysis work. Retired
workflow schedules and rolling publication must remain disabled.

Use the [Dev Container](.devcontainer/devcontainer.json) or Codespaces for the
supported development environment. The [Makefile](Makefile) provides the canonical
commands. Before completing a code change, run `make agent-finish`, or at minimum
`make fmt lint build test`, plus checks appropriate to the changed analysis tools.
Regenerate edited agentic workflow sources with their pinned gh-aw compiler.

## Dependency license policy

This project uses an MIT license and only accepts dependencies with compatible licenses.

### Allowed Licenses

The following open-source licenses are compatible with our MIT license:

- **MIT** - Most permissive, allows reuse with minimal restrictions
- **Apache-2.0** - Permissive license with patent grant
- **BSD-2-Clause, BSD-3-Clause** - Simple permissive licenses
- **ISC** - Simplified permissive license similar to MIT

### Disallowed Licenses

The following licenses are **not allowed** as they conflict with our MIT license or impose unacceptable restrictions:

- **GPL, LGPL, AGPL** - Copyleft licenses that would force us to release code under a copyleft license
- **SSPL** - Server Side Public License with restrictive requirements
- **Proprietary/Commercial** - Closed-source licenses requiring payment or special terms

## Legacy releases

Manual tag creation, release, and promotion workflows remain available for
explicit compatibility maintenance. They publish binary release assets and
verify recorded checksums before promotion. Existing releases remain available;
no new release is required for deprecation. See the
[release asset documentation](README.md#release-asset-setup).

## Conduct and security

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities
through the process in [SECURITY.md](SECURITY.md).
