#!/usr/bin/env python3
"""Pure classification and comparison data for the deterministic collector."""

import base64
import json
import re
import sys
from pathlib import Path

KINDS = ("bundled_js", "legacy_binary", "inline", "unknown")
ERRORS = {"failure", "timed_out", "action_required", "startup_failure"}


def recipe_metadata(response):
    """Inspect the compiled detection job at the run revision, never its prompt."""
    unknown = {"kind": "unknown", "artifact_layout": "unknown"}
    if response.get("encoding") != "base64":
        return unknown
    try:
        source = base64.b64decode(response["content"]).decode("utf-8")
    except (KeyError, ValueError, UnicodeError):
        return unknown
    match = re.search(r"(?ms)^  detection:\s*\n(.*?)(?=^  [\w-]+:|\Z)", source)
    if not match:
        return unknown
    job = match[1]
    signals = {
        "bundled_js": "detect_threats.cjs" in job,
        "legacy_binary": "install_threat_detect_binary.sh" in job,
        "inline": "setup_threat_detection.cjs" in job,
    }
    found = [kind for kind, present in signals.items() if present]
    kind = found[0] if len(found) == 1 else "unknown"
    # Require a literal upload name in this job, not a suffix match across all
    # artifacts. The compiler's workflow_call layout uses the activation job ID.
    names = re.findall(r'(?m)^          name: [\'"]?([^\n\'"]+)', job)
    layouts = set()
    for name in names:
        if name.strip() == "detection":
            layouts.add("plain")
        elif name.strip() in {"${{ needs.activation.outputs.artifact_prefix }}detection",
                              "${{ needs.agent.outputs.artifact_prefix }}detection"}:
            if "compute_artifact_prefix.sh" in source:
                layouts.add("call")
    return {"kind": kind, "artifact_layout": layouts.pop() if len(layouts) == 1 else "unknown"}


def classify(response):
    return recipe_metadata(response)["kind"]


def enrich(stats):
    records = stats["records"]
    collection = stats["collection"]
    complete = (collection["complete"] and collection["verdicts_fetched"]
                and not stats["totals"]["runs_unknown"]
                and not stats["totals"]["runs_not_inspected"])
    unknown_active = any(r["detector"] == "unknown" and r["job_conclusion"] != "skipped"
                         and not r["intentional_skip"] for r in records)
    groups = {}
    for kind in KINDS:
        members = [r for r in records if r["detector"] == kind]
        attempts = [r for r in members if r["job_status"] == "completed"
                    and r["job_conclusion"] not in {"skipped", "cancelled"}
                    and not r["intentional_skip"]]
        verdicts = [r for r in attempts if r["verdict"] == "present"]
        def threat(r):
            return r["verdict"] == "present" and any(r.get(k) is True for k in
                ("prompt_injection", "secret_leak", "malicious_patch"))
        # A policy-blocking finding is successful detection, not a tooling error.
        failures = [r for r in attempts if not threat(r) and (
            r["job_conclusion"] in ERRORS or r["verdict"] in {"absent", "missing_result", "malformed"}
            or r["reported_reason"] in {"agent_failure", "parse_error", "github_api_quota_exhausted"})]
        groups[kind] = {
            "attempts": len(attempts), "failures": len(failures),
            "verdicts": len(verdicts), "threats": sum(threat(r) for r in verdicts),
            "comparable": bool(complete and not unknown_active and kind != "unknown"
                and all(r["job_status"] == "completed" for r in members)
                and all(r["verdict"] in {"present", "absent", "missing_result", "malformed"} for r in attempts)),
        }
    stats["comparison"] = {"schema_version": 2, "classification_version": 2, "repository": stats["repository"],
                           "date": stats["date"], "populations": groups}
    return stats


if __name__ == "__main__":
    command, filename = sys.argv[1:]
    data = json.loads(Path(filename).read_text())
    if command == "classify":
        print(classify(data))
    elif command == "recipe":
        print(json.dumps(recipe_metadata(data)))
    elif command == "enrich":
        Path(filename).write_text(json.dumps(enrich(data), indent=2) + "\n")
    else:
        raise SystemExit("Expected classify or enrich. Example: detection_stats.py enrich stats.json")
