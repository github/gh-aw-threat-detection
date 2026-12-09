"""Offline regression coverage for the v2 collector and daily issue lifecycle."""

import base64
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from detection_stats import classify, enrich

spec = importlib.util.spec_from_file_location("triage", SCRIPTS / "triage-detection-stats.py")
triage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triage)


def issue(number, date, failures=0, threats=0, size=100, *, assigned=False,
          complete=True, repo="github/gh-aw", legacy=False):
    empty = {"attempts": 0, "failures": 0, "verdicts": 0, "threats": 0, "comparable": True}
    populations = {k: dict(empty) for k in triage.KINDS}
    populations["bundled_js"] = {"attempts": size, "failures": failures,
        "verdicts": size, "threats": threats, "comparable": complete}
    data = {"schema_version": 2, "repository": repo, "date": date, "populations": populations}
    return {"number": number, "title": f"[detection-stats] Detection stats for {repo} - {date}",
            "body": "Old report" if legacy else "<!-- detection-stats:v2 " + json.dumps(data) + " -->",
            "labels": [{"name": "detection-stats"}], "user": {"login": "github-actions[bot]"},
            "assignees": [{"login": "davidslater"}] if assigned else [], "state": "open"}


class FakeGitHub:
    def __init__(self, issues, protect_on_read=(), fail_assignment=False):
        self.items = {i["number"]: copy.deepcopy(i) for i in issues}
        self.protect_on_read = protect_on_read
        self.fail_assignment = fail_assignment
        self.mutations = []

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


class StatsTests(unittest.TestCase):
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
        baseline = triage.report(issue(1, "2026-12-01", failures=60, threats=20))
        current = triage.report(issue(2, "2026-12-02", failures=65, threats=24))
        findings, _ = triage.regressions(current, [baseline])
        self.assertEqual(len(findings), 1)  # +5pp qualifies without doubling; +20% relative does not
        current = triage.report(issue(2, "2026-12-02", failures=20, size=99))
        self.assertEqual(triage.regressions(current, [baseline])[0], [])
        current = triage.report(issue(2, "2026-12-02", threats=25))
        self.assertEqual(len(triage.regressions(current, [baseline])[0]), 1)

    def test_baseline_is_pooled_unique_prior_dates(self):
        old = triage.report(issue(1, "2026-12-01", threats=90))
        rerun = triage.report(issue(2, "2026-12-01", threats=0))
        large = triage.report(issue(3, "2026-12-02", threats=0, size=1000))
        current = triage.report(issue(4, "2026-12-03", threats=5))
        future = triage.report(issue(5, "2026-12-04", threats=100))
        findings, _ = triage.regressions(current, [old, rerun, large, future, current])
        self.assertEqual(len(findings), 1)
        self.assertIn("0/1100", findings[0])

    def test_partial_and_legacy_data_do_not_form_baselines(self):
        current = triage.report(issue(3, "2026-12-03", failures=20))
        history = [triage.report(issue(1, "2026-12-01", complete=False)),
                   triage.report(issue(2, "2026-12-02", legacy=True))]
        self.assertEqual(triage.regressions(current, history)[0], [])
        current["data"]["populations"]["bundled_js"]["comparable"] = False
        self.assertEqual(triage.regressions(current, [triage.report(issue(0, "2026-11-30"))])[0], [])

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
        triage.triage(api, apply=True)
        self.assertEqual(api.items[3]["state"], "open")


if __name__ == "__main__":
    unittest.main()
