"""Offline regression coverage for the v2 collector and daily issue lifecycle."""

import base64
import copy
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from detection_stats import classify, enrich, recipe_metadata
from detection_verdicts import inline_verdict, read_archive, select_artifact, PREFIX, MAX_MEMBER_BYTES

spec = importlib.util.spec_from_file_location("triage", SCRIPTS / "triage-detection-stats.py")
triage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triage)


REPORT_REPO = "github/gh-aw-threat-detection"
ARTIFACTS = {}


def issue(number, date, failures=0, threats=0, size=100, *, assigned=False,
          complete=True, repo="github/gh-aw", legacy=False):
    empty = {"attempts": 0, "failures": 0, "verdicts": 0, "threats": 0, "comparable": True}
    populations = {k: dict(empty) for k in triage.KINDS}
    populations["bundled_js"] = {"attempts": size, "failures": failures,
        "verdicts": size, "threats": threats, "comparable": complete}
    data = {"schema_version": 2, "repository": repo, "date": date, "populations": populations}
    ARTIFACTS[number] = None if legacy else {"schema_version": 2, "repository": repo, "date": date, "comparison": data}
    return {"number": number, "created_at": date + "T02:00:00Z", "title": f"[detection-stats] Detection stats for {repo} - {date}",
            "body": "Old report" if legacy else f"Collected by: [https://github.com/{REPORT_REPO}/actions/runs/{number}](https://github.com/{REPORT_REPO}/actions/runs/{number})",
            "labels": [{"name": "detection-stats"}], "user": {"login": "github-actions[bot]"},
            "assignees": [{"login": "davidslater"}] if assigned else [], "state": "open"}


def loaded(issue):
    item = triage.report(issue, REPORT_REPO)
    if ARTIFACTS.get(item["run_id"]):
        item["data"] = triage.comparison(ARTIFACTS[item["run_id"]], item["repository"], item["date"])
    return item


class FakeGitHub:
    repository = REPORT_REPO

    def __init__(self, issues, protect_on_read=(), fail_assignment=False):
        self.items = {i["number"]: copy.deepcopy(i) for i in issues}
        self.protect_on_read = protect_on_read
        self.fail_assignment = fail_assignment
        self.mutations = []

    def load_report(self, item):
        stats = ARTIFACTS.get(item["run_id"])
        if not stats:
            raise triage.ArtifactUnavailable("Missing artifact")
        item["data"] = triage.comparison(stats, item["repository"], item["date"])
        return item

    def issues(self):
        return copy.deepcopy(list(self.items.values()))

    def api(self, path, method="GET", data=None):
        number = int(path.split("/")[1])
        item = self.items[number]
        if method == "GET":
            if number in self.protect_on_read:
                item["assignees"] = [{"login": "davidslater"}]
            return copy.deepcopy(item)
        self.mutations.append((path, method, data))
        if path.endswith("/assignees"):
            if not self.fail_assignment:
                item["assignees"].append({"login": "davidslater"})
        elif method == "PATCH":
            item.update(data)
        return copy.deepcopy(item)


class ArtifactGitHub(triage.GitHub):
    """Exercise the production loader, including pagination and ZIP parsing."""
    def __init__(self, stats, *, extra_page=False):
        super().__init__(REPORT_REPO)
        self.run = {"id": 1, "path": triage.WORKFLOW_PATH, "repository": {"full_name": REPORT_REPO},
                    "head_branch": "main", "status": "completed", "conclusion": "success", "event": "schedule"}
        self.artifact = {"id": 101, "name": "detection-stats-1", "created_at": "2026-12-01T01:00:00Z",
                         "expired": False, "size_in_bytes": 1000}
        self.stats = stats
        self.extra_page = extra_page
        self.calls = []
        self.downloaded = []

    def api(self, path, method="GET", data=None):
        self.calls.append(path)
        if path == "actions/runs/1":
            return self.run
        if path.startswith("actions/runs/1/artifacts?"):
            filler = [dict(self.artifact, id=n, name=f"logs-{n}") for n in range(100)]
            items = filler if self.extra_page and path.endswith("page=1") else [self.artifact]
            return {"total_count": 101 if self.extra_page else 1, "artifacts": items}
        raise AssertionError(path)

    def archive(self, artifact_id):
        self.downloaded.append(artifact_id)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("stats.json", json.dumps(self.stats))
            archive.writestr("../../ignored.txt", "not extracted")
        return buffer.getvalue()


class StatsTests(unittest.TestCase):
    def test_classification_versions_cannot_share_baselines(self):
        baseline = loaded(issue(1, "2026-12-01"))
        current = loaded(issue(2, "2026-12-02", failures=20))
        current["data"]["classification_version"] = 2
        self.assertEqual(triage.regressions(current, [baseline])[0], [])
        baseline["data"]["classification_version"] = 2
        self.assertEqual(len(triage.regressions(current, [baseline])[0]), 1)
        ARTIFACTS[2]["comparison"]["classification_version"] = True
        with self.assertRaises(triage.ArtifactUnavailable):
            triage.comparison(ARTIFACTS[2], "github/gh-aw", "2026-12-02")

    def test_expired_baseline_evidence_is_distinct_from_api_outage(self):
        api = triage.GitHub(REPORT_REPO)
        with patch.object(triage.subprocess, "run", side_effect=subprocess.CalledProcessError(
                1, ["gh"], stderr="gh: Not Found (HTTP 404)")):
            with self.assertRaises(triage.ArtifactUnavailable):
                api.api("actions/runs/1")
        with patch.object(triage.subprocess, "run", side_effect=subprocess.CalledProcessError(
                1, ["gh"], stderr=b"gh: Artifact expired (HTTP 410)")):
            with self.assertRaises(triage.ArtifactUnavailable):
                api.archive(1)
        with patch.object(triage.subprocess, "run", side_effect=subprocess.CalledProcessError(
                1, ["gh"], stderr="network unavailable")):
            with self.assertRaises(RuntimeError):
                api.api("actions/runs/1")

    def test_artifact_handoff_survives_removed_html_comments(self):
        published = issue(1, "2026-12-01", failures=5)
        self.assertNotIn("<!--", published["body"])
        item = triage.report(published, REPORT_REPO)
        api = ArtifactGitHub(ARTIFACTS[1], extra_page=True)
        api.load_report(item)
        self.assertEqual(item["data"]["populations"]["bundled_js"]["failures"], 5)
        self.assertEqual(api.downloaded, [101])
        self.assertTrue(api.calls[-1].endswith("page=2"))
        published["body"] = f"Collected by: https://github.com/{REPORT_REPO}/actions/runs/1"
        self.assertEqual(triage.report(published, REPORT_REPO)["run_id"], 1)

    def test_run_identity_and_artifact_identity_are_checked(self):
        item = triage.report(issue(1, "2026-12-01"), REPORT_REPO)
        for field, value in (("path", ".github/workflows/other.yml"), ("id", 2),
                             ("head_branch", "untrusted"), ("conclusion", "failure"),
                             ("event", "pull_request"), ("repository", {"full_name": "other/repo"})):
            with self.subTest(field=field):
                api = ArtifactGitHub(ARTIFACTS[1])
                api.run[field] = value
                with self.assertRaises(triage.ArtifactUnavailable):
                    api.load_report(item)
                self.assertEqual(api.downloaded, [])
        for field, value in (("expired", True), ("name", "unrelated"),
                             ("size_in_bytes", triage.MAX_ARCHIVE_BYTES + 1),
                             ("created_at", "2026-12-01T03:00:00Z")):
            with self.subTest(field=field):
                api = ArtifactGitHub(ARTIFACTS[1])
                api.artifact[field] = value
                with self.assertRaises(triage.ArtifactUnavailable):
                    api.load_report(item)
                self.assertEqual(api.downloaded, [])
        for field, value in (("date", "2026-12-02"), ("repository", "other/repo"), ("schema_version", 1)):
            api = ArtifactGitHub(dict(ARTIFACTS[1], **{field: value}))
            with self.assertRaises(triage.ArtifactUnavailable):
                api.load_report(item)

    def test_ambiguous_and_cross_repository_source_links_are_refused(self):
        published = issue(1, "2026-12-01")
        published["body"] = "Collected by: https://github.com/other/repo/actions/runs/1"
        self.assertIsNone(triage.report(published, REPORT_REPO)["run_id"])
        published["body"] = "\n".join(f"Collected by: https://github.com/{REPORT_REPO}/actions/runs/{n}" for n in (1, 2))
        self.assertIsNone(triage.report(published, REPORT_REPO)["run_id"])
        with self.assertRaises(triage.ArtifactUnavailable):
            triage.read_stats_archive(b"not a zip")
        with self.assertRaises(triage.ArtifactUnavailable):
            triage.comparison({}, "github/gh-aw", "2026-12-01")

    def test_recipe_signals_are_positive_and_job_scoped(self):
        def recipe(text):
            return classify({"encoding": "base64", "content": base64.b64encode(text.encode()).decode()})
        for command, kind in (("node detect_threats.cjs", "bundled_js"),
                              ("bash install_threat_detect_binary.sh", "legacy_binary"),
                              ("node setup_threat_detection.cjs", "inline")):
            self.assertEqual(recipe(f"jobs:\n  detection:\n    run: {command}\n  safe_outputs:\n    run: other\n"), kind)
        self.assertEqual(recipe("jobs:\n  agent:\n    run: detect_threats.cjs\n  detection:\n    steps: []\n"), "unknown")
        self.assertEqual(recipe("jobs:\n  detection:\n    run: detect_threats.cjs install_threat_detect_binary.sh\n"), "unknown")
        self.assertEqual(classify({"message": "not found"}), "unknown")

    def test_reliability_distinguishes_skips_findings_and_collection_failures(self):
        def row(**kwargs):
            return dict(detector="bundled_js", job_status="completed", job_conclusion="success",
                        intentional_skip=False, verdict="present", reported_reason=None, **kwargs)
        rows = [row(), row(prompt_injection=True), row()]
        rows[1]["job_conclusion"] = "failure"  # finding, not tooling failure
        rows[2].update(intentional_skip=True, verdict="skipped")
        rows += [dict(row(), verdict="absent"), dict(row(), verdict="malformed"),
                 dict(row(), job_conclusion="cancelled", verdict="absent")]
        stats = {"records": rows, "date": "2026-12-07", "repository": "github/gh-aw",
                 "collection": {"complete": True, "verdicts_fetched": True},
                 "totals": {"runs_unknown": 0, "runs_not_inspected": 0}}
        group = enrich(stats)["comparison"]["populations"]["bundled_js"]
        self.assertEqual(group, {"attempts": 4, "failures": 2, "verdicts": 2, "threats": 1, "comparable": True})
        rows.append(dict(row(), verdict="download_failed"))
        self.assertFalse(enrich(stats)["comparison"]["populations"]["bundled_js"]["comparable"])
        rows.pop()
        rows.append(dict(row(), detector="unknown"))
        self.assertFalse(enrich(stats)["comparison"]["populations"]["bundled_js"]["comparable"])

    def test_exact_absolute_threshold_and_minimum(self):
        baseline = loaded(issue(1, "2026-12-01", failures=60, threats=20))
        current = loaded(issue(2, "2026-12-02", failures=65, threats=24))
        findings, _ = triage.regressions(current, [baseline])
        self.assertEqual(len(findings), 1)  # +5pp qualifies without doubling; +20% relative does not
        current = loaded(issue(2, "2026-12-02", failures=20, size=99))
        self.assertEqual(triage.regressions(current, [baseline])[0], [])
        current = loaded(issue(2, "2026-12-02", threats=25))
        self.assertEqual(len(triage.regressions(current, [baseline])[0]), 1)

    def test_baseline_is_pooled_unique_prior_dates(self):
        old = loaded(issue(1, "2026-12-01", threats=90))
        rerun = loaded(issue(2, "2026-12-01", threats=0))
        large = loaded(issue(3, "2026-12-02", threats=0, size=1000))
        current = loaded(issue(4, "2026-12-03", threats=5))
        future = loaded(issue(5, "2026-12-04", threats=100))
        findings, _ = triage.regressions(current, [old, rerun, large, future, current])
        self.assertEqual(len(findings), 1)
        self.assertIn("0/1100", findings[0])

    def test_partial_and_legacy_data_do_not_form_baselines(self):
        current = loaded(issue(3, "2026-12-03", failures=20))
        history = [loaded(issue(1, "2026-12-01", complete=False)),
                   loaded(issue(2, "2026-12-02", legacy=True))]
        self.assertEqual(triage.regressions(current, history)[0], [])
        current["data"]["populations"]["bundled_js"]["comparable"] = False
        self.assertEqual(triage.regressions(current, [loaded(issue(0, "2026-11-30"))])[0], [])

    def test_assignment_precedes_cleanup_and_assigned_history_is_preserved(self):
        api = FakeGitHub([issue(1, "2026-12-01"), issue(2, "2026-12-02", assigned=True),
                          issue(3, "2026-12-03", failures=10)])
        triage.triage(api, apply=True)
        self.assertTrue(triage.protected(api.items[3]))
        self.assertEqual(api.items[2]["state"], "open")
        self.assertEqual(api.items[1]["state"], "closed")
        self.assertEqual(api.mutations[0][0], "issues/3/assignees")
        before = len(api.mutations)
        triage.triage(api, apply=True)
        self.assertEqual(len(api.mutations), before)

    def test_rechecks_manual_assignment_and_dry_run_is_read_only(self):
        api = FakeGitHub([issue(1, "2026-12-01"), issue(2, "2026-12-02")], protect_on_read={1})
        triage.triage(api)
        self.assertEqual(api.mutations, [])
        triage.triage(api, apply=True)
        self.assertEqual(api.items[1]["state"], "open")

    def test_failed_assignment_aborts_cleanup(self):
        api = FakeGitHub([issue(1, "2026-12-01"), issue(2, "2026-12-02", failures=10)], fail_assignment=True)
        with self.assertRaises(RuntimeError):
            triage.triage(api, apply=True)
        self.assertEqual(api.items[1]["state"], "open")

    def test_scope_latest_date_duplicates_and_malformed_current(self):
        other = issue(8, "2026-12-01", repo="other/repo")
        outsider = issue(9, "2026-12-04")
        outsider["user"]["login"] = "someone"
        api = FakeGitHub([issue(1, "2026-12-01", legacy=True), issue(2, "2026-12-02"),
                          issue(3, "2026-12-02"), other, outsider])
        triage.triage(api, apply=True)
        self.assertEqual(api.items[1]["state"], "closed")
        self.assertEqual(api.items[2]["state"], "closed")
        self.assertEqual(api.items[3]["state"], "open")
        self.assertEqual(api.items[8]["state"], "open")
        self.assertEqual(api.items[9]["state"], "open")
        api.items[10] = issue(10, "2026-12-03")
        api.items[10]["body"] = "invalid marker"
        with self.assertRaises(triage.ArtifactUnavailable):
            triage.triage(api, apply=True)
        self.assertEqual(api.items[3]["state"], "open")


class VerdictTests(unittest.TestCase):
    clean = {"prompt_injection": False, "secret_leak": False, "malicious_patch": False}

    def test_supported_inline_envelopes_and_precedence(self):
        verdict = json.dumps(dict(self.clean, reasons=["private reason {with braces}"]))
        text = PREFIX + verdict
        cases = [text, "**" + text + "**", text + "\n" + text,
                 json.dumps({"type": "result", "result": "analysis\n" + text}),
                 json.dumps({"type": "response.output_text.done", "text": verdict}),
                 json.dumps({"type": "response.content_part.done", "part": {"text": text}}),
                 json.dumps({"type": "item.completed", "item": {"text": verdict}})]
        for kind in ("turn_end", "message_end", "message_update", "agent_end"):
            message = {"role": "assistant", "content": [{"text": text}]}
            cases.append(json.dumps({"type": kind, **({"messages": [message]} if kind == "agent_end" else {"message": message})}))
        for case in cases:
            with self.subTest(case=case):
                self.assertEqual(inline_verdict(case), self.clean)
        # Claude's final result wins over raw prompt/example echoes.
        echo = PREFIX + json.dumps(dict(self.clean, secret_leak=True))
        self.assertEqual(inline_verdict(echo + "\n" + cases[3]), self.clean)
        chunks = [json.dumps({"type": "message", "role": "assistant", "content": chunk})
                  for chunk in ("THREAT_DETECTION_", "RESULT:" + verdict)]
        self.assertEqual(inline_verdict("\n".join(chunks)), self.clean)
        # Literal newlines inside an unescaped reason are accepted upstream.
        self.assertEqual(inline_verdict(text.replace("private reason", "private\nreason")), self.clean)

    def test_invalid_markers_echoes_types_and_conflicts_fail_closed(self):
        text = PREFIX + json.dumps(self.clean)
        bad = [text.replace("RESULT:", "RESULT "), "`" + text + "`", "HTTP 410 deployment retired",
               PREFIX + "null", PREFIX + '{"prompt_injection":false}',
               PREFIX + json.dumps(dict(self.clean, secret_leak="false")),
               text + "\n" + PREFIX + json.dumps(dict(self.clean, secret_leak=True)),
               json.dumps({"type": "tool_result", "content": text}),
               json.dumps({"type": "message", "role": "user", "content": text}),
               json.dumps({"type": "message_end", "message": {"role": "tool", "content": text}})]
        for case in bad:
            with self.subTest(case=case), self.assertRaises(ValueError):
                inline_verdict(case)

    def test_archive_formats_limits_and_private_text(self):
        def read(entries, kind="inline"):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "detection.zip"
                with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    for name, content in entries:
                        archive.writestr(name, content)
                return read_archive(path, kind)
        text = PREFIX + json.dumps(dict(self.clean, reasons=["MUST_NOT_PUBLISH"]))
        result = read([("detection.log", text)])
        self.assertEqual(result, dict(result="present", **self.clean))
        self.assertNotIn("MUST_NOT_PUBLISH", json.dumps(result))
        self.assertEqual(read([("detection.log", text)], "bundled_js")["result"], "missing_result")
        self.assertEqual(read([("other.log", "nothing")])["result"], "missing_result")
        self.assertEqual(read([("detection.log", "HTTP 410")])["result"], "malformed")
        self.assertEqual(read([("detection_result.json", "broken"), ("detection.log", text)])["result"], "malformed")
        self.assertEqual(read([("a/detection.log", text), ("b/detection.log", text)])["result"], "ambiguous_artifact")
        self.assertEqual(read([("../detection.log", text)])["result"], "unreadable")
        self.assertEqual(read([("detection.log", "x" * (MAX_MEMBER_BYTES + 1))])["result"], "unreadable")
        with tempfile.NamedTemporaryFile() as bad_zip:
            bad_zip.write(b"not a ZIP"); bad_zip.flush()
            self.assertEqual(read_archive(bad_zip.name, "inline")["result"], "unreadable")

    def test_recipe_layout_is_job_scoped_and_requires_prefix_producer(self):
        def metadata(source):
            return recipe_metadata({"encoding": "base64", "content": base64.b64encode(source.encode()).decode()})
        source = "jobs:\n  detection:\n    run: setup_threat_detection.cjs\n          name: ${{ needs.agent.outputs.artifact_prefix }}detection\n"
        self.assertEqual(metadata(source)["artifact_layout"], "unknown")
        self.assertEqual(metadata(source + "  activation:\n    run: compute_artifact_prefix.sh\n")["artifact_layout"], "call")
        self.assertEqual(metadata(source.replace("${{ needs.agent.outputs.artifact_prefix }}", ""))["artifact_layout"], "plain")

    def test_artifact_identity_duplicates_stale_attempts_and_namespaces(self):
        record = {"id": 10, "head_sha": "a" * 40, "detection": {"artifact_layout": "call", "activation_job_id": 20,
                  "started_at": "2026-12-13T01:00:00Z", "completed_at": "2026-12-13T01:05:00Z"}}
        artifact = {"id": 30, "name": "call-20-detection", "created_at": "2026-12-13T01:04:00Z",
                    "workflow_run": {"id": 10, "head_sha": "a" * 40}}
        self.assertEqual(select_artifact(record, [artifact]), artifact)
        self.assertEqual(select_artifact(record, [dict(artifact, name="unrelated-detection")])["result"], "absent")
        self.assertEqual(select_artifact(record, [artifact, dict(artifact, id=31)])["result"], "ambiguous_artifact")
        self.assertEqual(select_artifact(record, [dict(artifact, created_at="2026-12-12T01:04:00Z")])["result"], "absent")
        for field, value in (("workflow_run", {"id": 11, "head_sha": "a" * 40}),
                             ("workflow_run", {"id": 10, "head_sha": "b" * 40}),
                             ("created_at", "2026-12-14T01:04:00Z"), ("created_at", None)):
            self.assertEqual(select_artifact(record, [dict(artifact, **{field: value})])["result"], "identity_unknown")
        record["detection"]["activation_job_id"] = None
        self.assertEqual(select_artifact(record, [artifact])["result"], "identity_unknown")
        record["detection"]["artifact_layout"] = "plain"
        artifact["name"] = "detection"
        self.assertEqual(select_artifact(record, [artifact]), artifact)


if __name__ == "__main__":
    unittest.main()
