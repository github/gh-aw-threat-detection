# gh-aw-threat-detection

> [!IMPORTANT]
> **The standalone detector in this repository is deprecated.** Threat detection
> is now maintained in [github/gh-aw](https://github.com/github/gh-aw), which ships
> its detector as JavaScript bundled with the setup action. See the
> [migration epic](https://github.com/github/gh-aw/issues/79611).
>
> **Existing release binaries remain available for older compiled workflows.**
> Release tags, assets, checksums, and the current Latest release are preserved.
> This repository remains available for legacy compatibility and detection
> analysis. See [repository status and analysis plans](DEPRECATION.md).

The documentation below describes the legacy Go `threat-detect` CLI. For current
workflow integration and detector development, use
[gh-aw](https://github.com/github/gh-aw).

## Contents

- [Quick Start](#quick-start)
- [Overview](#overview)
- [Guardrails and Security Considerations](#guardrails-and-security-considerations)
- [Usage](#usage)
- [Stage Status and Decisions](#stage-status-and-decisions)
- [Release Asset Setup](#release-asset-setup)
- [Development](#development)
- [Architecture](#architecture)
- [Integration with gh-aw](#integration-with-gh-aw)
- [Specification](#specification)
- [Contributing](#contributing)
- [Support](#support)
- [Code of Conduct](#code-of-conduct)
- [Security](#security)
- [License](#license)

## Quick Start

Build the CLI and run it against an artifacts directory:

```bash
make build
./bin/threat-detect /path/to/artifacts
```

Run tests locally:

```bash
make test
```

## Overview

This tool runs as a standalone binary that analyzes artifacts produced by AI agents before safe outputs are permitted. It supports multiple AI engines (Copilot, Claude, Codex) for detection analysis.

## Guardrails and Security Considerations

This project is designed to help reduce risk when running AI agent workflows by inspecting generated artifacts before they are accepted as safe output. Detection is advisory and should be combined with defense-in-depth controls such as least-privilege permissions, human review, and repository protections.

Do not treat a "safe" result as a security guarantee. Use the output as one signal in a broader security review process.

### What this layer is for

Threat detection is a **gate on downstream actions**, not a post-hoc audit of
the agent's session. It runs after the agent finishes and before the
safe-output job, and it decides whether the effects the agent is asking for —
issues, comments, pull requests, patches — may be applied. What it analyzes is
the staged artifact bundle, which is the record of what the agent wants
published.

So anything the agent already **did** during its session is outside what this
can gate, because it happened before detection ran:

- **Mid-run injection sources are not staged.** MCP tool results, fetched web
  pages, and the engine transcript never become artifacts, so an injection that
  arrived only through one of those leaves no trace in the analyzed inputs.
- **Mid-run exfiltration never enters the bundle.** A secret sent out over an
  outbound request or an MCP call is gone by the time detection runs; there is
  no artifact for it to appear in.

Neither is a gap this component intends to close. Those risks belong to the
controls that are live *while* the agent runs — network egress restriction (the
[agentic workflow firewall](https://github.com/github/gh-aw-firewall)) and limits on which
MCP servers and tools are reachable. Threat detection complements those controls
and does not substitute for them.

This is also why the [structural eligibility](#structural-eligibility) rules are
written in terms of artifacts: the bundle is the evidence that exists at the
moment the gate is applied.

## Usage

### CLI

```bash
threat-detect [flags] <artifacts-dir>
```

**Flags:**
- `--engine` — AI engine to use (`copilot`, `claude`, `codex`). Default: `copilot`
- `--model` — Model override for the engine. When unset, the detector resolves the model from `GH_AW_MODEL_DETECTION_{COPILOT,CLAUDE,CODEX}`, then the engine CLI's native model env var (`COPILOT_MODEL`, `ANTHROPIC_MODEL`). The value is forwarded to the engine CLI verbatim and may be a model alias (`gh-aw` defaults the detection model to the `detection` alias when none is configured); aliases are resolved by the AWF API proxy, not by the detector. Alias resolution is not guaranteed to land on a priced model — if the proxy steers to a model with no AI-credits pricing it rejects the request and the engine fails, so hosts that need a deterministic detection pass should configure a concrete model (see [Replay workflow](#replay-workflow))
- `--prompt-template` — Path to custom prompt template
- `--workflow-name` — Workflow name for the prompt. Overrides `WORKFLOW_NAME`
- `--workflow-description` — Workflow description for the prompt. Overrides `WORKFLOW_DESCRIPTION`
- `--custom-prompt` — Additional detection instructions appended to the prompt. Overrides `CUSTOM_PROMPT`
- `--custom-prompt-file` — Path to a file with additional detection instructions. Takes precedence over `--custom-prompt` and `CUSTOM_PROMPT`
- `--output` — Path to write the JSON result (defaults to stdout). Its `reasons` array is always empty; see [Where the reasons go](#where-the-reasons-go)
- `--full-output` — Path to write the JSON result *including* reasons. Defaults to the `--output` path with `_full` inserted before the extension (`detection_result.json` → `detection_result_full.json`); pass an explicitly empty value to disable it. **Hosts must not upload this file**
- `--retries` — Retries after a failed detection attempt, including one rejected on structural [eligibility](#structural-eligibility). **Default: `0`** (env: `THREAT_DETECTION_RETRIES`). A from-scratch retry rarely fixes anything: the engine CLIs already retry transient provider errors internally, and the `threat_detection_result` tool wrapper's non-zero exit + stderr already lets the agent iterate in-session on a bad tool call — including an ineligible one — without a subprocess restart. `--engine-timeout` is **always terminal** regardless of this value — retrying a runaway is overwhelmingly likely to run away again
- `--engine-timeout` — Wall-clock timeout per detection attempt (Go duration, e.g. `5m`, `300s`). On expiry the engine subprocess **and its harness descendants** are killed via a process-group `SIGKILL`, so the actual model CLI running as a grandchild under `node` cannot keep burning credits after the deadline. If the result sink already holds a valid verdict written just before the deadline, that verdict wins over the timeout. Timeouts are terminal — the run exits `2` with the status reason `engine_timeout` immediately, without consuming any `--retries`. `0` disables the cap. Default: `5m` (env: `THREAT_DETECTION_ENGINE_TIMEOUT`)
- `--max-turns` — Maximum agentic tool-use turns per attempt. Exported to the engine subprocess as `GH_AW_MAX_TURNS` (which the Claude, Codex, and Copilot harnesses read) and additionally passed as `--max-turns` to the bare Claude CLI. The bare Copilot CLI has no equivalent flag, so on that path only `--engine-timeout` enforces the cap; the detector logs a diagnostic when `--max-turns` is set for that path. `0` disables the cap and scrubs any inherited `GH_AW_MAX_TURNS` from the engine subprocess's env. Default: `50` — the turn cap's real job is catching tool-loop pathology (model stuck calling Read in a loop), not being the primary credit bound; the wall-clock is the primary bound, and 50 gives comfortable headroom for legitimate wide exploration (e.g. a patch touching many files). (env: `THREAT_DETECTION_MAX_TURNS`; also honors `GH_AW_MAX_TURNS` as a fallback so a turn budget configured for the harness-driven path applies to the standalone detector too)
- `--step-summary` — Deprecated and ignored. Accepted so hosts that still pass it (older `gh-aw` releases) do not fail; the detector no longer writes a GitHub Actions step summary
- `--version` — Print version and exit

`threat-detect` runs a single agentic CLI engine pass. The engine reports its
verdict in-session by invoking the `threat_detection_result` tool, which writes
a strict JSON object matching the result contract to an out-of-band result sink;
the detector cancels the engine subprocess as soon as a valid result is written.
The verdict is read exclusively from that sink; if no sink result is produced,
or the reported verdict is rejected on structural eligibility (see [Structural
eligibility](#structural-eligibility)), a self-correction prompt is retried
(`--retries`, once by default), and retry exhaustion is treated as an
infrastructure error.

#### In-session result reporting (`threat_detection_result`)

On the agentic CLI engine path (`copilot`, `claude`, `codex`), the detector
provisions a `threat_detection_result` command on the model's `PATH` and sets
`THREAT_DETECTION_RESULT_FILE` to a private sink file, plus
`THREAT_DETECTION_REASONS_FILE` to the path the model writes its reasons to
(alongside the sink, in a directory every engine can reach), before each engine
invocation. Any reasons file left by a previous attempt is removed at
provisioning time so a retry cannot report stale reasons. The model reports its
verdict by running the command exactly once:

```bash
threat_detection_result --prompt-injection <true|false> --secret-leak <true|false> --malicious-patch <true|false> --reasons-file <path>
```

The three boolean flags accept both the space-separated form shown above and the
`--prompt-injection=true` form.

Reasons are transported through a **file**, not the command line. Reasons quote
attacker-authored artifact content verbatim, and the model runs this command
through a shell, so evidence containing `$(...)`, backticks, or quotes passed as
a `--reason` argument would be expanded or executed by the shell before the tool
received it. `--reasons-file` points at a file — written by the model with its
file-editing tool — containing a JSON array of reason strings, which is parsed
by the tool itself. A malformed file is a correctable parse error rather than an
executed command. A repeatable `--reason "<text>"` flag remains for short,
model-authored text that quotes nothing; both sources are validated against the
same bounds and concatenated in order.

The command validates the input synchronously: on bad input it prints
`THREAT_DETECTION_RESULT_ERROR:` and exits non-zero without recording anything,
so the model can correct it in-session; on valid input it atomically records the
canonical JSON verdict to the sink (first valid write wins, idempotent) and
prints `THREAT_DETECTION_RESULT_RECORDED:`. As soon as a valid verdict is
recorded, the detector cancels the engine subprocess (early termination),
eliminating dead-spiral latency and cost. The detector reads the verdict
exclusively from the sink; it does not scrape the engine transcript.

**Exit codes:**
- `0` — Safe (no threats detected)
- `1` — Threat detected
- `2` — Infrastructure/configuration error

#### Structural eligibility

Each threat category is only raisable against an artifact bundle that could
plausibly exhibit it:

- `prompt_injection` requires untrusted content that could have reached this
  run's inputs — a non-empty untrusted region in the prompt analysis, or a
  comment-memory file (which the agent reads back into its prompt).
- `malicious_patch` requires at least one `.patch` or `.bundle` file in the
  artifact bundle. Framework-rejected safe-output validation errors are the
  guardrails working; they are not patches.
- `secret_leak` requires a channel a secret could have reached — a non-empty
  agent output, a patch or bundle, or a comment-memory file. Note that
  `agent_output.json` is gh-aw's safe-outputs file, so issue bodies, comment
  bodies and PR descriptions the agent asked the framework to publish are
  covered by the agent-output channel rather than being separate ones.

Eligibility fails open whenever the evidence for a precondition could not be
established — a missing, unreadable, or malformed artifact must never be able to
suppress a real finding. An empty set of untrusted regions only proves the prompt
received nothing untrusted if the analysis actually ran: if `prompt-template.txt`
or the rendered prompt was unavailable, or the two could not be reconciled so
regions were skipped, `prompt_injection` stays eligible. Likewise a
comment-memory directory that exists but could not be read counts as a channel
rather than as an absence.

The check runs in two places, with different standing:

- **In the reporting tool**, from `THREAT_DETECTION_ELIGIBLE_*` environment
  variables, so an ineligible report is corrected in-session without another
  engine pass. The tool prints `THREAT_DETECTION_RESULT_ERROR:` naming the
  category and what would make it eligible. This check is **advisory** — the
  model composes the command line that carries those variables, so it can
  override or omit them.
- **In the detector process**, against the eligibility it computed from the
  artifacts itself. Every result read from the sink is re-checked here before
  it is recorded, so a verdict that bypassed the tool (or overrode its
  environment) is still rejected. This is the binding check.

An ineligible result is treated exactly like a malformed one: it is discarded,
never rewritten, so the sink stays the sole source of any recorded result. With
the default `--retries 0` the advisory tier is what recovers the run — the tool
rejects the call and the model re-answers in-session, without a restart. The
binding tier is the backstop for a verdict that reached the sink anyway: with no
retries left it ends the run at `invalid_report_exhausted` and exit 2, and where
retries are configured it first feeds the rejection back as a self-correction.
An attempt that also hit `--engine-timeout` stays terminal and is not retried.

#### Adding a channel

Eligibility is derived from *channels* — declared in `inputChannels`,
`outputChannels` and `patchChannel` in `pkg/detector/eligibility.go` — rather
than from conditions written per category. To make a new artifact source count,
append a channel to the relevant list:

```go
{
    name:          "an MCP tool result recorded during the run",
    present:       len(arts.MCPToolResults) > 0,
    uninspectable: arts.HasWarningForField("mcp_tool_results"),
}
```

Both signals matter. `present` means content was found; `uninspectable` means
the channel may hold content the detector could not read. Either makes the
category eligible, because an artifact the detector failed to inspect must never
be mistaken for one that does not exist — collapsing the two is what caused the
fail-closed bugs this shape prevents. Tests enforce both halves: every channel
must be eligible on either signal, and every channel must be named in the
rejection message, which is generated from the same declarations.

A source also has to be *staged* before it can be a channel. Adding one to the
detector only matters once the host writes it into the artifacts directory and
`pkg/artifacts` loads it; until then there is nothing to point at.

A channel that is `uninspectable` also has to *say so in the prompt*. Eligibility
decides whether a verdict may be raised from a channel; it does not decide what
the model is told about it. If the loader describes an unread channel as empty,
the model reports clean about content nobody looked at and the run exits 0 —
a fail-open outcome one layer above eligibility. Use
`artifacts.uninspectableNotice` so the description says the channel was
unexamined rather than empty, and states that the failure is not itself evidence
of a threat. That second half is not decoration: without it a staging fault
becomes a false-positive source, which is the failure mode eligibility exists to
reduce.

Eligibility is scoped to the artifact bundle. MCP tool results, fetched web
content, and the engine transcript are never staged as artifacts, so an
injection delivered only through those channels leaves no evidence in the
analyzed inputs and is outside what this detection pass can see. See spec
TD-10g.

The detector also emits a single machine-readable status line to stderr at the end
of every detection run: `THREAT_DETECTION_STATUS: reason=<reason> exit=<code>`.
(Informational modes that exit before running detection — `--help` and `--version` —
emit no status line, so callers should not treat its absence in those modes as a
malfunction.) The `reason` distinguishes outcomes that share exit code `2` — notably
`invalid_report_exhausted` (the engine ran but the model never recorded a valid
verdict) from `engine_error`, `config_error`, and `cancelled`. Integration wrappers
use this to decide the
detection step's success/failure outcome without being stricter than `gh-aw`: a
recorded verdict (exit 0/1) and an `invalid_report_exhausted` outcome do not fail
the step, so warn-mode workflows proceed exactly as they do under `gh-aw`'s native
engine (which treats a missing verdict as a recoverable `parse_error`). Only genuine
engine/config failures surface as a step failure. See spec TD-21a.

#### Diagnostics

The detector writes no log artifact of its own. Apart from the result JSON, every
diagnostic goes to stderr, so capturing the step's output (for example
`threat-detect ... 2>&1 | tee detection.log`) preserves the full trace. Reported
on stderr are the resolved run configuration (version, engine, model, retries),
the recursive artifact inventory with per-file size and consumed status, the
prompt metadata (byte count, resolved workflow name/description, custom-prompt
provenance, framework-scaffolding detection), each detection attempt and whether
it recorded a verdict, the engine subprocess invocation and argv, any
`::warning::`/`::error::` annotations for degraded inputs, and the terminal status
line. The rendered prompt itself is never echoed.

Untrusted values interpolated into these detector-authored lines are escaped so
that each stays on lines of its own and listings are bounded, so neither a
model-authored string nor a hostile filename can forge a workflow command or
flood the job log. Escaping happens on the way out — every detector diagnostic
goes through one writer, and so does every `conclude` line — rather than at each
call site, so a new diagnostic cannot reintroduce the gap. It covers **both**
marker forms the Actions runner accepts: the `::command::` form, which it honors
only at the start of a line, and the legacy `##[command]` form, which it locates
anywhere within a line and which is therefore broken up inside the value (`##[`
is rendered `##\[`). Annotation data is neutralized the same way; the runner
does not rescan the data of a command it already recognized, so that part is
defense in depth. The
engine subprocess's own stdout/stderr are a separate, untrusted stream: they are
forwarded line by line in real time (so harness output and engine errors stay
visible), each line prefixed with `[engine] ` and stripped of its ability to open
a workflow command in either form. Forwarded lines are not detector-attested —
log consumers must ignore any `THREAT_DETECTION_*` marker that carries the
`[engine] ` prefix.

```text
[threat-detect] run start: version=1.2.3 engine=copilot model=(none; using engine default) retries=0 max_turns=50 engine_timeout=5m0s
[threat-detect] artifacts loaded: dir=/tmp/gh-aw/threat-detection prompt_bytes=4096 agent_output_bytes=812 patch_files=1 all_primary_inputs_missing=false
[threat-detect] artifact inventory (3 entries):
[threat-detect]   aw-prompts/prompt.txt bytes=4096 kind=file consumed=true
[threat-detect]   comment-memory/notes.md bytes=128 kind=file consumed=false
[threat-detect] prompt built: prompt_bytes=9241 framework_scaffolding_detected=true framework_scaffolding_host_removed=false framework_scaffolding_markers=<github-context>, <safe-output-tools>
[threat-detect] detection attempt 1 of 2
[threat-detect] attempt 1 recorded a verdict via the threat_detection_result tool
THREAT_DETECTION_STATUS: reason=result_recorded exit=0
```

#### Where the reasons go

`reasons` is model-authored text derived from the untrusted content being
analyzed, so it is never written to a file the host publishes. The verdict is
split across two files:

| File | Contents | Fate |
|------|----------|------|
| `detection_result.json` (`--output`) | the three booleans, with `reasons: []` | uploaded as the detection artifact |
| `detection_result_full.json` (`--full-output`) | the identical verdict plus the reported `reasons` | stays on the runner, never uploaded |

The schema is unchanged: `reasons` is still a required array, just empty, so
every existing parser reads the redacted result as-is. `conclude` reads the full
result and renders the reasons into the job log, where the runner's masking
applies and they expire with normal log retention.

Consequences worth knowing:

- Reasons are **not** available to anything reading artifacts after the fact.
  Post-hoc triage of an old blocked run depends on the job log still being
  retained.
- No diagnostic the detector writes echoes the reasons, because hosts routinely
  tee stdout and stderr into published files. This covers detector-authored
  output only — forwarded engine output (the `[engine] `-prefixed lines) still
  reproduces the reason text wherever the engine renders the
  `threat_detection_result` invocation the model made. Framing makes those lines
  identifiable and inert, but does not remove the text, so a captured stderr file
  must be treated as carrying model-authored text and must not be uploaded.
- A failure to write the full result is non-fatal — it carries no verdict, so a
  read-only detection directory does not turn a completed detection into an
  infrastructure error.

#### Warnings vs reasons

The result also carries a `warnings` array, which is **not** the same as
`reasons`:

| | `reasons` | `warnings` |
|---|---|---|
| Author | The detection model | The detector itself |
| Content | Free-form explanations quoting untrusted artifact content | Fixed strings composed by the detector, embedding host-controlled paths |
| Where written | Full result only (`detection_result_full.json`) | **Both** files (`detection_result.json` and `_full.json`) |
| Uploaded? | No | Yes — safe to publish |
| Affects verdict? | Yes (present iff at least one threat is true) | **No.** A warning never sets a threat category or triggers a threat exit |
| Signal | "here is a threat and why" | "the detector could not inspect part of the input" |

A warning is recorded when an artifact channel is present but cannot be fully
inspected — for example, `HAS_PATCH=true` was set but no readable patch bundle
was found, a staged prompt or patch exists but cannot be opened, the
`comment-memory` directory could not be listed, or the optional prompt-analysis
inputs (`prompt-template.txt`, `prompt-import-tree.json`) were missing or
unusable. Readability is probed by
actually opening the file: a stat-only check succeeds on a file the detector has
no permission to read, which would report a non-empty, inspected-looking channel
for content nobody examined. Without the `warnings` array, a partially
inspectable bundle would be indistinguishable from a fully inspected clean one
on the uploaded result: the detector analyzed less than the full artifact set,
reported clean, and exited 0. Gating a run on advisory warnings is a
**host-level policy** decision; the detector deliberately does not do it, so a
staging failure cannot suppress a real finding by turning "could not inspect"
into "must fail". Each entry has three fields:

```json
"warnings": [
  {
    "field": "comment_memory",
    "code": "ERR_VALIDATION",
    "message": "Unable to read comment-memory directory at /tmp/gh-aw/threat-detection/comment-memory: permission denied"
  }
]
```

`conclude` renders any warnings under a `⚠️` block distinct from both the
verdict and the reasons, so a misconfigured job is visible in the job log
without a reader having to consult GitHub Actions annotations.

One exception is worth knowing about. Warnings are advisory *within a run that
executes*. When `GH_AW_DETECTION_CONTINUE_ON_ERROR` is `false`, a warning about
a **required** input (`prompt`, `agent_output`, `patch`) is promoted to a
configuration error and the detector refuses to run degraded detection, exiting
`2` before any analysis happens. That is an infrastructure error, not a threat
verdict (exit `1`), and no result file is written — writing one would assert a
clean verdict for analysis that never ran. Warnings about *optional* artifacts,
such as `prompt_template` and `prompt_import_tree`, are never promoted this way,
so reporting them cannot start failing a host that does not stage them. In the default warn mode, where
detection does run, every recorded warning appears in both result files.

#### Concluding a run (`conclude`)

In `gh-aw`-compiled workflows the detector runs inside the AWF sandbox, where the
verdict cannot reach the host over stdout. Instead, detection writes its structured
result to `detection_result.json` in a read-write mount, and a host-side step reads
it back with the `conclude` subcommand:

```bash
threat-detect conclude --result-file /tmp/gh-aw/threat-detection/detection_result.json
```

`conclude` recovers the reasons from the companion full result, deriving its path
from `--result-file` by the same convention the detection run uses (override with
`--full-result-file <path>`). The result file remains the sole source of the
verdict: a missing or unparseable full result is reported and ignored, a full
result whose booleans disagree is discarded outright, and a pre-split result that
still carries its own reasons renders them directly.

Reasons are rendered into the verdict block with their line structure intact —
each embedded newline becomes a real log line, prefixed with a gutter so no
continuation line can begin a workflow command — and a line longer than the
per-line bound is wrapped onto further lines rather than truncated, so the
located, verbatim evidence a reason exists to carry survives the job log. The
`::error::` annotation that follows is a summary and does bound each reason;
it points back at the verdict block for the full text.

`conclude` reproduces the `gh-aw` job-output contract — it writes `conclusion`,
`reason`, and `success` to `GITHUB_OUTPUT` and exports `GH_AW_DETECTION_CONCLUSION`
and `GH_AW_DETECTION_REASON` to `GITHUB_ENV`. It reads these environment inputs:

- `RUN_DETECTION` — when not `"true"`, the verdict is `skipped`/`success`
- `GH_AW_DETECTION_CONTINUE_ON_ERROR` — anything other than `"false"` (compared case-insensitively) is warn mode
- `DETECTION_AGENTIC_EXECUTION_OUTCOME` — provides execution-outcome context; does not override warn or strict mode

A malformed (readable but unparseable) result file always reports `parse_error`,
and detected threats report `threat_detected`. When the result file is missing,
`conclude` consults the detection run's captured log (`--detection-log <path>`,
default `<result-file-dir>/detection.log`) for the terminal
`THREAT_DETECTION_STATUS: reason=<reason> exit=<code>` line and maps it onto the
host-side reason:

| status reason | host-side `reason` |
|---|---|
| `invalid_report_exhausted` | `parse_error` |
| `output_write_error` | `parse_error` |
| `engine_error` | `agent_failure` |
| `cancelled` | `agent_failure` |
| `config_error` | `agent_failure` |
| absent / unrecognized / log unreadable | `agent_failure` ("Detection result file not found at: <path>") |

Tooling failures are reported distinctly from real security findings so
reviewers can tell them apart: an `agent_failure`/`parse_error` outcome states
plainly in the job log that the analysis engine could not complete and that this
is a tooling failure, not a security finding.

`conclude` writes a verbose, self-contained diagnostic section to the job log:
banners framing the section, the environment inputs and resolved paths, and the
per-field verdict breakdown (`prompt_injection`/`secret_leak`/`malicious_patch`)
with an indexed reasons list. When the result file is missing or unusable it also
prints a recursive listing of the result directory plus detection-log statistics
and every line carrying a `THREAT_DETECTION_STATUS:`/`THREAT_DETECTION_RESULT:`
marker, so a failed run can be diagnosed without downloading artifacts.

Additional flags:

- `--detection-log <path>` — the detection run's captured log (see the reason
  table above); it is also the source of the diagnostic log statistics and marker
  lines. It is consulted for the terminal status reason but never parsed for a
  verdict.

Like the detection run, `conclude` writes no separate log artifact; its
diagnostics go to stdout only. Diagnostic output is bounded so a pathological run cannot flood the job log, and
truncation is always labelled rather than passed off as a complete reading.
Untrusted values (model-authored reasons, artifact filenames, detection-log
lines) have control characters escaped so each stays on one line and cannot
inject a workflow command into the host job log.

### AI Credits and Token Usage

The threat-detection pass is a **separate agentic engine invocation** from the main
agentic run it guards. It builds its own prompt and runs the selected engine
(`copilot`, `claude`, or `codex`) once, so it consumes AI credits/tokens
**independently** — in addition to (not shared with) the workflow's primary run.
The cost is billed to the same engine account/credentials used for detection
(`COPILOT_GITHUB_TOKEN`, `ANTHROPIC_API_KEY`, or `OPENAI_API_KEY`).

**Is there a separate token cap for the detection job?** `threat-detect` itself
enforces no credit budget — it has no notion of AI credits and does not read or
count tokens. On the path `gh-aw` actually ships, the cap is enforced **around**
the detector, not inside it:

- **AWF API-proxy `maxAiCredits`** — when `threat-detect` runs under the
  Agentic Workflow Firewall with the API proxy and token steering enabled
  (`apiProxy.enabled` + `enableTokenSteering`), the compiled detection step sets
  `apiProxy.maxAiCredits` from `max-ai-credits` (default 400, or
  `vars.GH_AW_DEFAULT_DETECTION_MAX_AI_CREDITS`). The proxy enforces this as a
  **cumulative** per-run credit counter, so it bounds the whole pass —
  **including `--retries`**, not just the first attempt. This is the enforcement
  mechanism for the external detector path; there is no `threat-detect`-side
  budget flag to plumb.
- **Early termination** — as soon as the model records a verdict through the
  `threat_detection_result` tool, the detector cancels the engine subprocess, so
  the pass stops at the first valid verdict instead of running to the engine's
  own limit.
- **`max-turns`** — `gh-aw`'s `threat-detection.engine` configuration accepts a
  `max-turns` value that bounds the agentic loop (see the [spec](specs/threat-detection-spec.md), TD-14).

A plain, non-AWF `./bin/threat-detect` invocation (no API proxy) has **no**
credit cap and produces no proxy token log. It is not bounded by `max-turns`
either — that is a `gh-aw` workflow setting, and the CLI neither accepts it nor
forwards one to the engine. Only **early termination** (cancelling the engine as
soon as a verdict is recorded) and the engine's own built-in limits bound its
cost.

**Where does the `aic` (AI credits) figure come from?** Not from `threat-detect`.
On the AWF path the proxy records every steered model request to
`token-usage.jsonl` under `…/sandbox/firewall/**/api-proxy-logs/`, and `gh-aw`'s
`parse_token_usage.cjs` aggregates those records into the detection job's `aic`
output and `agent_usage.json`. That figure is therefore **independent of**
`threat-detect`'s engine flags and of any diagnostics it interleaves into
`detection.log`; the detector's stdout is not the source of truth for credits.

For authoritative billing, use the AWF proxy token log / `agent_usage.json` (or
the engine's own logs, which recent `gh-aw` releases render into the detection
job's log rather than uploading as an artifact) together with `gh-aw`'s `logs`
tooling.

### Released binary

The `threat-detect` binary is published as GitHub Release assets for Linux and
macOS on amd64 and arm64 alongside a shared `checksums.txt`. Download the asset
matching your runner platform and run it directly:

```bash
# Pick the asset for your operating system and architecture.
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64|Linux/amd64)  asset=threat-detect-linux-amd64 ;;
  Linux/aarch64|Linux/arm64) asset=threat-detect-linux-arm64 ;;
  Darwin/x86_64)             asset=threat-detect-darwin-x64 ;;
  Darwin/arm64)              asset=threat-detect-darwin-arm64 ;;
  *) echo "unsupported platform" >&2; exit 1 ;;
esac
gh release download --repo github/gh-aw-threat-detection \
  --pattern "$asset" --pattern checksums.txt
awk -v asset="$asset" '$2 == asset' checksums.txt |
  if command -v sha256sum >/dev/null; then sha256sum --check; else shasum -a 256 --check; fi
install -m 0755 "$asset" ./threat-detect
./threat-detect /path/to/artifacts
```

Omitting a tag downloads the latest stable (promoted) release. Production
AI-backed detection requires the selected engine CLI and its authentication to
be available on the runner where the binary runs.

The macOS binaries are not code-signed or notarized. The `gh-aw` installer
checksum-verifies CI downloads before execution. Browser downloads may be
quarantined by Gatekeeper; prefer the installer, or verify the checksum before
removing quarantine.

### Input (Artifacts Directory)

```
<artifacts-dir>/
├── aw-prompts/
│   ├── prompt.txt          # Expanded workflow prompt file
│   ├── prompt-template.txt # Pre-expansion prompt template
│   └── prompt-import-tree.json # Runtime-import provenance
├── agent_output.json       # Agent structured output
├── aw_info.json            # Bounded activation context (optional, consumed as untrusted)
├── aw-*.patch              # Git format-patch files (optional)
├── aw-*.bundle             # Git bundle files (optional)
├── experiments/            # Experiment assignment/state files (optional, inventoried only)
└── comment-memory/         # Agent comment memory (optional, inventoried only)
    └── *.md
```

Integrated hosts must stage all three files under `aw-prompts/`. Direct callers
may omit the template or import tree, but the detector emits an
`ERR_VALIDATION` warning because trusted-vs-untrusted prompt analysis is then
degraded. Empty or unreadable analysis files produce the same warning.

`aw-prompts/prompt.txt` and `agent_output.json` are the required detection
inputs, as is at least one `aw-*.patch` / `aw-*.bundle` when the host sets
`HAS_PATCH=true`. When one of them is missing, empty, or unusable the detector
follows the host's continue-on-error policy: by default it warns and analyzes
whatever was staged, and with `GH_AW_DETECTION_CONTINUE_ON_ERROR=false` it
reports each finding as an error and exits `2` (`config_error`) before the
engine runs. Findings about other artifacts stay advisory warnings in both
modes.

A host that will not accept a clean verdict from a bundle the detector could
not fully read can additionally set `GH_AW_DETECTION_CONTINUE_ON_WARNING=false`.
That makes *any* recorded `ERR_VALIDATION` finding — an uninspectable optional
channel such as a `comment-memory` directory, or missing/unusable
prompt-analysis artifacts — an error and exits `2` (`config_error`) before the
engine runs, writing no result file. It is deliberately a
separate switch: `GH_AW_DETECTION_CONTINUE_ON_ERROR` is about whether the host
staged the primary inputs correctly, while this one is about the strength of the
assurance you are willing to accept. Both default to continuing, and a refusal
here is never a threat verdict.

Every file below the artifacts directory is recorded with its size and consumed
status in the artifact inventory printed to stderr. Only an allowlisted, size-bounded subset of
`aw_info.json` is added to the detection prompt, and all of its values are
explicitly treated as untrusted runtime data.

### Output (JSON)

```json
{
  "prompt_injection": false,
  "secret_leak": false,
  "malicious_patch": false,
  "reasons": [],
  "warnings": []
}
```

The three booleans are fully constrained by the schema: all are required, no
other fields are accepted, and a result that adds, omits, or mistypes a field is
rejected. `reasons` is model-authored free text and is bounded as well — at most
20 entries, each non-blank and at most 2000 characters — and the whole result
file is capped at 1 MiB before it is parsed. The same bounds apply when the model
reports a result and when the file is read back, so a recorded result can never
fail validation later. A rejected report is returned to the model as a
correctable tool error; an oversized or malformed result file is a parse error
that fails the detection closed.

`warnings` is a detector-authored, optional array of partial-inspection
findings (see [Warnings vs reasons](#warnings-vs-reasons)). It is additive and
backward-compatible: a pre-existing consumer sees the field absent on results
from an older detector, and one indexing into it always finds an array on
results from a newer detector. Each entry is a `{ "field", "code", "message" }`
object; the array is bounded at 20 entries with each `field` and `code` at most
64 characters and each `message` at most 2000 characters. A warning never sets a
threat category or causes a threat exit; see the note above on strict mode,
where a required-input warning is instead promoted to a configuration error.

### Replay workflow

Maintainers can manually run **Replay Threat Detection** from the Actions tab to rerun detection against artifacts from a prior workflow run. Provide the source repository and run ID; the workflow downloads the `agent`, `activation`, optional experiment, and optional original `detection` artifacts, normalizes them into the CLI input contract above, runs `threat-detect`, and uploads a sanitized `replay-detection-<run_id>` artifact with the manifest, file inventory, replay result, and original-result comparison.

The replay log and the source run's detection log stay on the runner and are visible in the job log only. Both tee the detector's standard error, which forwards the engine subprocess's output, so they can reproduce the model-authored reasons and are never uploaded (usage-spec U-09 and U-27). The same applies to the reasons companion file: reasons are printed into the job log and left out of every artifact.

Replay uses the dispatching repository's `GITHUB_TOKEN`; no extra replay token is required. The selected source run must be accessible to that token.

Common dispatch examples:

- Current checkout, direct CLI replay: set `run_id`, leave `detector_source=current`, `engine=copilot`, and `use_awf=false`.
- Released detector replay: set `detector_source=release` and `detector_ref` to a release tag such as `v0.0.2`. The workflow downloads the release asset matching the runner architecture (`threat-detect-linux-amd64` or `threat-detect-linux-arm64`) and runs it on the host so the selected engine CLI can be installed there.
- Model comparison: set `model` to the engine-specific model name to pass through `--model`.
- Additional detection instructions: set `custom_prompt`; it is passed as `CUSTOM_PROMPT` and appended to the default detector prompt.
- AWF mode: set `use_awf=true` only on a runner image that already provides the `awf` CLI. Direct mode is the default.

The `run_attempt` input is only safe for the latest attempt of a source run because GitHub artifact downloads are not attempt-scoped. The workflow fails with a clear error if an older attempt is requested.

## Stage Status and Decisions

The extraction into a standalone Go detector is historical. Current gh-aw
releases bundle JavaScript detection with the setup action. This repository
preserves the legacy implementation and releases for existing compiled locks;
new detector behavior belongs upstream. See [repository status](DEPRECATION.md)
for the compatibility commitment, analysis roadmap, and issue review.

## Release Asset Setup

The repository can remain private while publishing release assets. The release
workflow builds Linux and macOS binaries for amd64 and arm64, records each
asset's sha256 in the release notes, and attaches them (plus a shared
`checksums.txt`) to a GitHub **prerelease** using the automatic `GITHUB_TOKEN`
with `contents: write`. `release-targets.txt` is the canonical build matrix for
legacy releases. Rolling publication and Release Platform Parity workflow
definitions have been removed. Existing release assets and checksums remain
available unchanged for older compiled workflows.

### Checksum contract and independent pinning

Each release supplies `checksums.txt` with exactly one entry for every binary
in `release-targets.txt`, and no other entries. Each line consists of a
64-character lowercase hexadecimal SHA-256 digest, two ASCII spaces, the asset
basename, and a newline. Entries have no required ordering. The digest covers
the exact published binary bytes, without packaging or transformation.

The tagged release workflow validates the manifest against the matrix and hashes
every binary before publication, including after transferring artifacts into the
publishing job. To run the same check locally:

```bash
bash scripts/validate-release-checksums.sh dist
```

This release contract supplies the inputs for
[gh-aw#57792](https://github.com/github/gh-aw/issues/57792). The follow-up in
gh-aw must review and commit the approved release tag and all platform digests
together, emit those pins into compiled `*.lock.yml` detection jobs, and update
its existing installer to verify against the emitted pin. A configured artifact
mirror may change where bytes are downloaded, but must not change the expected
digest. Missing pins or verification failures must prevent execution and
downstream safe outputs, without falling back to an existing binary.

Fetching `checksums.txt` alongside the binary at runtime is corruption detection,
not an independent trust root. Trust comes from separately reviewing and pinning
the release digests in gh-aw before compilation. The historical rolling `main`
release was for development, not production version pinning. This repository
does not implement the compiler or installer changes; existing compiled
workflows are unaffected by the release validation added here.

Maintainers need to configure the following before the binary is consumed by `gh-aw`:

1. Keep Actions enabled for this private repository.
2. Grant the consuming `github/gh-aw` repository (or its `GITHUB_TOKEN`) `contents: read` access to download the release asset from this repository.
3. Keep the `release-publish` and `release-promote` environments if manual approval is desired; otherwise update the environment protection rules in repository settings.
4. Tag releases with semantic versions such as `v0.0.2`. The release workflow publishes the version-tagged prerelease; the promote workflow verifies the recorded asset sha256 and marks the release **Latest** (stable).

No additional secrets are required for unit tests, `make build`, `make test`, or the binary smoke test. Engine authentication is only needed when running real AI-backed detection:

| Variable | Required when | Notes |
|----------|---------------|-------|
| `COPILOT_GITHUB_TOKEN` | Running `--engine copilot` in an environment that needs explicit token-based Copilot authentication | Use a fine-grained PAT owned by a user account with **Account permissions → Copilot Requests: Read**. The built-in Actions token supports inference when the workflow grants `copilot-requests: write`, as this repository’s Copilot workflows do. |
| `ANTHROPIC_API_KEY` | Running `--engine claude` with the Claude CLI | Not used by unit tests. |
| `OPENAI_API_KEY` | Running `--engine codex` with the Codex CLI | Not used by unit tests. |
| `WORKFLOW_NAME` | Optional local runs | Included in the generated prompt. Overridable with `--workflow-name`. |
| `WORKFLOW_DESCRIPTION` | Optional local runs | Included in the generated prompt. Overridable with `--workflow-description`. |
| `CUSTOM_PROMPT` | Optional local runs | Appended to the default detection prompt. Overridable with `--custom-prompt` / `--custom-prompt-file`. |
| `GH_AW_DETECTION_CONTINUE_ON_ERROR` | Optional, host-integrated runs | Anything other than `"false"` is warn mode; the value is compared case-insensitively, so `"False"` also selects strict mode. Strict mode makes a degraded required input a `config_error` (exit `2`), and is also honored by `conclude`. |
| `GH_AW_DETECTION_CONTINUE_ON_WARNING` | Optional, host-integrated runs | Anything other than `"false"` (compared case-insensitively) continues, which is the default. `"false"` makes *any* `ERR_VALIDATION` finding — an uninspectable artifact channel such as `comment-memory`, or degraded prompt analysis — a `config_error` (exit `2`) before the engine runs. Separate from `GH_AW_DETECTION_CONTINUE_ON_ERROR`; not consumed by `conclude`. |
| `HAS_PATCH` | Optional, host-integrated runs | `"true"` declares that the agent job produced a patch, so a missing `aw-*.patch` / `aw-*.bundle` is reported as a degraded required input. |

## Development

### Prerequisites

- Go 1.26+

### Retired Workflows

The standalone engine smokes, smoke dispatcher, endpoint smoke, parity checks,
version-drift checker, failure monitor, issue digest, maintenance workflow, and
rolling publication workflow have been removed. Their definitions remain in Git
history. Use the manual [replay workflow](#replay-workflow) for legacy detector
investigations. `make smoke` still provides a local CLI check.

### Detector Version Selection

Older compiled locks either pin a detector tag or resolve `latest` at runtime.
Preserve all published versions and the current Latest release (`v0.5.3`) so
both installation forms continue to work. Promotion alone does not update a
pinned lock. Use replay with `detector_source=release` and an explicit
`detector_ref` to investigate a particular legacy version.

### Keeping the Compiled Locks Current

Daily stats and stats triage are the retained agentic workflows. Their locks are generated with
gh-aw `v1.4.12`, including that release's bundled JavaScript detector. Regenerate
them from `detection-stats-daily.md` and `detection-stats-triage.md` when upgrading gh-aw; changing setup-action
versions alone leaves an old generated job paired with a newer runtime.

The [workflow-version skill](skills/update-workflow-versions/SKILL.md) documents
compiler acquisition and regeneration. Keep automatic maintenance generation
disabled in `.github/workflows/aw.json`. Manual tag, release, and promotion
workflows remain for deliberate compatibility maintenance.

Copilot uses the built-in Actions token with `copilot-requests: write` permission.
The stats collector's cross-repository token requirements are documented
below; legacy replay's engine credentials are described in its workflow inputs
and [Replay workflow](#replay-workflow).

### Detection Statistics Workflow

> [!WARNING]
The daily [`detection-stats-daily`](.github/workflows/detection-stats-daily.md)
workflow reports on **bundled JavaScript, legacy binary, inline and unknown**
detector implementations in `github/gh-aw`. A manual dispatch can select another
repository or prior UTC date. An isolated deterministic collector reads GitHub's
paginated runs, jobs, compiled recipes and verdict artifacts, then the agent
publishes the pre-rendered summary as a `detection-stats` issue.

Classification uses the compiled detection job at the run's `head_sha`, cached
per workflow path/revision. An explicit legacy install step is positive evidence;
missing steps, inaccessible recipes and ambiguous versions remain unknown.
`pull_request_target` source is not inferred from its head SHA. There is no
date-based default or inference across different workflow revisions.

Verdicts come from `detection_result.json` for bundled/legacy detectors, or from
supported inline `detection.log` result markers and authoritative stream envelopes.
Archives are read with size limits without extracting files. Only boolean verdict
flags enter published statistics; detector logs and reasons stay temporary.
Artifact attribution uses the compiled name, latest-attempt job timestamps and
run/revision identity. Reusable `call-<activation-job-id>-detection` names require
a unique matching activation job; arbitrary suffix matches are never accepted.
Ambiguous attribution, unsupported layouts and unreadable archives remain visible
collection errors, while missing or malformed expected results are tooling failures.
The upstream `agent_failure` reason describes the detector engine, not necessarily
the main Agent job. Main Agent success does not imply detection success.

Job outcomes cover every implementation. Separate comparison populations use
completed detection attempts, including setup failures, excluding cancellations,
job skips and confirmed no-output guard skips. A green job with no verdict or a
malformed verdict is a tooling failure; a valid threat finding is not. Threat
rates use parsed verdicts, and zero verdicts means **no coverage**, not a clean day.
Download/API errors, expired artifacts, partial collection, unfinished jobs and
unknown active implementations disable automated rate comparisons.

The collector preserves bounded requests, time-window bisection above GitHub's
1000-run limit, pagination, retry/backoff, and explicit uninspected-run counts.
Provide `GH_AW_GITHUB_MCP_SERVER_TOKEN` or `GH_AW_GITHUB_TOKEN` with read access
and sufficient quota for the target repository; it falls back to `GITHUB_TOKEN`.
The target token never enters the agent job. Artifacts contain `stats.json` and
`summary.md`. Triage uses each report's visible `Collected by` link to validate
the source workflow run, then reads versioned comparison data from its `stats.json`
artifact. HTML comments and model-reproduced counts are not used.
The old external-only cache history is not reused.

[`detection-stats-triage`](.github/workflows/detection-stats-triage.md) runs after a
successful daily stats workflow, daily at 08:00 UTC as a fallback, or manually.
Its isolated host job performs the comparison and issue lifecycle deterministically;
the read-only agent summarizes what happened in Actions. Both stats workflows
set `noop.report-as-issue: false` so routine no-ops do not post to `[aw] No-Op Runs`.
The triage rules are:

- Compare each implementation separately to pooled counts from up to seven prior
  comparable reported dates for the same target repository. Repeated dates use
  the newest report. Only v2 artifacts with the same `classification_version` form a
  comparison baseline. Version 2 fixes inline parsing and artifact attribution;
  artifacts without the field use version 1. At most 30 prior reported dates
  are inspected, matching artifact retention.
- Assign the latest report to **@davidslater** when either its tooling-failure
  rate or threat rate rises by **at least 5 percentage points absolute**.
  Each sample must have **at least 100 observations** (completed attempts for
  failures, parsed verdicts for threats). No relative-doubling requirement.
- Keep the latest report open. Close superseded reports and same-day duplicates
  unless assigned to **@davidslater**, rechecking assignment immediately before
  closing. Never remove assignments. Closed issues remain available as history.
- Missing or invalid current artifacts fail triage before changing that repository.
  Expired, missing or invalid baseline artifacts are noted and excluded.
  Incomplete/low-volume data produces an insufficient-comparison note, not an
  alert. Assignment failure stops cleanup; repeated runs are idempotent.

The triage job uses this repository's built-in token with `issues: write` and `actions: read`, checks
out trusted `main`, and accepts only `github-actions[bot]` reports with the expected
title and label. It never executes code or instructions from report bodies.
To preview current issue actions without changing anything:

```bash
python3 scripts/triage-detection-stats.py --repo github/gh-aw-threat-detection --output /tmp/stats-triage.md
```

`make test-scripts` covers the collector's paginated API fixtures, classification,
comparison thresholds, insufficient coverage, assignment protection and cleanup.

### Build

```bash
make build
```

### Test

```bash
make test
```

Shell-script tests (currently the detection-statistics collector) run separately
and need no Go toolchain:

```bash
make test-scripts
```

### Lint

```bash
make lint
```

### Smoke

Build the binary and run a `--version` smoke check:

```bash
make smoke
```

## Architecture

```
cmd/threat-detect/     CLI entry point
pkg/detector/          Core detection logic (prompt building, result parsing)
pkg/engine/            AI engine abstraction (copilot, claude, codex)
pkg/artifacts/         Artifact reading and validation
pkg/detector/prompts/  Embedded AI prompt template
specs/                 W3C-style specifications (detection behavior + usage)
```

## Integration with gh-aw

Current [gh-aw](https://github.com/github/gh-aw) releases ship JavaScript detection
and conclusion with their setup action. New integrations and detector fixes
belong there.

Older compiled workflows still download `threat-detect` from this repository,
using either a pinned release tag or the Latest release. Those existing tags,
assets, and checksums are retained. Deprecation does not require recompiling
those workflows or changing their download URLs.

## Specification

See [specs/threat-detection-spec.md](specs/threat-detection-spec.md) for the full W3C-style specification of detection behavior, and [specs/usage-spec.md](specs/usage-spec.md) for the W3C-style usage specification covering how a host acquires, invokes, and concludes a detection run.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and contribution guidelines.

## Maintainers

See [CODEOWNERS](CODEOWNERS) for maintainers.

## Support

See [SUPPORT.md](SUPPORT.md) for help, issue reporting, and support scope.

## Code of Conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting instructions.

## License

See [LICENSE](LICENSE) for details.
