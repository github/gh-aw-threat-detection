#!/usr/bin/env python3
"""Compare daily reports and retire superseded issues; dry-run unless --apply."""

import argparse
import datetime as dt
import json
import re
import subprocess
from pathlib import Path

ASSIGNEE = "davidslater"
MIN_SAMPLE = 100
TITLE = re.compile(r"^\[detection-stats\] Detection stats for ([\w.-]+/[\w.-]+) - (\d{4}-\d{2}-\d{2})$")
MARKER = re.compile(r"<!-- detection-stats:v2 (\{[^\n]+\}) -->")
KINDS = ("bundled_js", "legacy_binary", "inline")


def report(issue):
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
    data = None
    markers = MARKER.findall(issue.get("body") or "")
    if len(markers) == 1:
        try:
            candidate = json.loads(markers[0])
            if (candidate["schema_version"] != 2 or candidate["repository"] != repo
                    or candidate["date"] != date):
                raise ValueError("mismatched report identity")
            for kind in KINDS:
                group = candidate["populations"][kind]
                for key in ("attempts", "failures", "verdicts", "threats"):
                    if type(group[key]) is not int or not 0 <= group[key] <= 10_000_000:
                        raise ValueError("invalid count")
                if (type(group["comparable"]) is not bool or group["failures"] > group["attempts"]
                        or group["verdicts"] > group["attempts"] or group["threats"] > group["verdicts"]):
                    raise ValueError("invalid population")
            data = candidate
        except (KeyError, TypeError, ValueError):
            pass
    return {"issue": issue, "repository": repo, "date": date, "data": data}


def regressions(current, history):
    """Use pooled counts for up to seven earlier distinct, comparable dates."""
    findings, notes = [], []
    for kind in KINDS:
        today = current["data"]["populations"][kind]
        if not today["comparable"]:
            notes.append(f"{kind}: incomplete or incompatible evidence; no comparison")
            continue
        earlier = [r for r in history if r["data"] and r["date"] < current["date"]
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
        self.root = f"repos/{repository}"

    def api(self, path, method="GET", data=None):
        args = ["gh", "api", "--method", method, f"{self.root}/{path}"]
        if data is not None:
            args += ["--input", "-"]
        try:
            result = subprocess.run(args, input=json.dumps(data) if data is not None else None,
                                    text=True, capture_output=True, check=True, timeout=120)
        except subprocess.CalledProcessError as exc:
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


def protected(issue):
    return any(a["login"].lower() == ASSIGNEE for a in issue.get("assignees", []))


def triage(api, apply=False):
    reports = [r for issue in api.issues() if (r := report(issue))]
    log = ["# Detection stats triage", "", f"Mode: {'apply' if apply else 'dry-run'}",
           "Threshold: +5 percentage points absolute; at least 100 observations in each sample.", ""]
    for repository in sorted({r["repository"] for r in reports}):
        series = [r for r in reports if r["repository"] == repository]
        current = max(series, key=lambda r: (r["date"], r["issue"]["number"]))
        number = current["issue"]["number"]
        log.append(f"## {repository}: {current['date']} (#{number})")
        if not current["data"] or current["issue"]["state"] != "open":
            log.append("Latest report is closed or has no valid v2 comparison data; no changes.")
            continue
        findings, notes = regressions(current, series)
        log.extend(notes)
        if apply:
            fresh = api.api(f"issues/{number}")
            checked = report(fresh)
            if (fresh["state"] != "open" or not checked or checked["data"] != current["data"]):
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
                checked = report(fresh)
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
