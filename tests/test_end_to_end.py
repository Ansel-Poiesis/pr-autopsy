"""End-to-end tests on examples/ai_pr_trap, HTML/JSON reports, and CLI commands."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pr_autopsy.engine import inspect_directories, inspect_git_repo
from pr_autopsy.reporter import render_html_report, write_html_report, write_json_report

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TRAP_BEFORE = PROJECT_ROOT / "examples" / "ai_pr_trap" / "before"
TRAP_AFTER = PROJECT_ROOT / "examples" / "ai_pr_trap" / "after"


class EndToEndAutopsyTests(unittest.TestCase):
    def test_both_fixture_test_suites_pass_individually(self) -> None:
        """Prove the AI PR trap passes its own gamed unit tests while hiding real regressions."""
        for label, directory in (("before", TRAP_BEFORE), ("after", TRAP_AFTER)):
            proc = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "unittest", "discover", "-s", str(directory), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Fixture {label} tests should pass on their own:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_ai_pr_trap_catches_all_silent_lies_and_behavioral_divergences(self) -> None:
        report = inspect_directories(TRAP_BEFORE, TRAP_AFTER, target_name="ai_pr_trap")

        self.assertEqual(report.verdict, "BLOCK")
        self.assertGreaterEqual(report.silent_lie_score, 80)

        rule_ids = {s.rule_id for s in report.cheat_signals}
        self.assertTrue({"PA001", "PA002", "PA003", "PA004", "PA005", "PA006"}.issubset(rule_ids))

        divergent = [d for d in report.execution_deltas if d.diverged]
        diverged_symbols = {d.target_symbol for d in divergent}
        self.assertIn("compute_meal_allowance", diverged_symbols)
        self.assertIn("compute_unit_cost", diverged_symbols)
        self.assertIn("qualifies_for_vip_reimbursement", diverged_symbols)
        self.assertIn("resolve_tax_rate", diverged_symbols)
        # Clean refactor should NOT diverge
        self.assertNotIn("normalize_currency", diverged_symbols)

        # Verify specific smoking-gun counterexamples
        self.assertTrue(
            any(
                d.target_symbol == "compute_meal_allowance"
                and d.kwargs.get("meal_days") == 0
                and d.delta_kind == "return_mismatch"
                for d in divergent
            )
        )
        self.assertTrue(
            any(
                d.target_symbol == "compute_unit_cost"
                and d.kwargs.get("headcount") == 0
                and d.delta_kind == "exception_swallowed"
                for d in divergent
            )
        )
        self.assertTrue(
            any(
                d.target_symbol == "qualifies_for_vip_reimbursement"
                and d.kwargs.get("nights") == 5
                and d.delta_kind == "return_mismatch"
                for d in divergent
            )
        )
        self.assertTrue(
            any(
                d.target_symbol == "resolve_tax_rate"
                and d.kwargs.get("region") == "CD-TEST-99"
                and d.delta_kind == "return_mismatch"
                for d in divergent
            )
        )

        # Clean refactor card must be PASS
        norm_card = [c for c in report.cards if c.symbol == "normalize_currency"][0]
        self.assertEqual(norm_card.verdict, "PASS")

    def test_html_and_json_report_generation_and_cli_demo(self) -> None:
        report = inspect_directories(TRAP_BEFORE, TRAP_AFTER, target_name="ai_pr_trap")
        html_doc = render_html_report(report)
        self.assertIn("PR-Autopsy Behavior Diff Card", html_doc)
        self.assertIn("tabular-nums", html_doc)
        self.assertIn("compute_meal_allowance", html_doc)
        self.assertIn("SWALLOWED EXCEPTION", html_doc)

        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "card.html"
            json_path = Path(tmp) / "report.json"
            write_html_report(report, html_path)
            write_json_report(report, json_path)

            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["verdict"], "BLOCK")
            self.assertTrue(html_path.exists())

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-X",
                    "utf8",
                    "-m",
                    "pr_autopsy",
                    "demo",
                    "--html",
                    str(html_path),
                    "--json",
                    str(json_path),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"CLI demo failed:\n{proc.stdout}\n{proc.stderr}")
            self.assertIn("BLOCK", proc.stdout)
            self.assertIn("compute_meal_allowance", proc.stdout)

    def test_inspect_git_repo_between_two_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env_cmds = [
                ["git", "init"],
                ["git", "config", "user.email", "test@example.com"],
                ["git", "config", "user.name", "Test User"],
            ]
            for cmd in env_cmds:
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)

            (repo / "billing.py").write_text(
                "def fee(days: int, promo_days):\n"
                "    if promo_days is None:\n"
                "        return days * 10\n"
                "    return promo_days * 10\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "baseline"], cwd=str(repo), check=True, capture_output=True)

            (repo / "billing.py").write_text(
                "def fee(days: int, promo_days):\n"
                "    if not promo_days:\n"
                "        return days * 10\n"
                "    return promo_days * 10\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "ai cleanup"], cwd=str(repo), check=True, capture_output=True)

            report = inspect_git_repo(repo, base_ref="HEAD~1", head_ref="HEAD")
            self.assertEqual(report.verdict, "BLOCK")
            self.assertTrue(any(s.rule_id == "PA004" for s in report.cheat_signals))
            self.assertTrue(any(d.diverged and d.kwargs.get("promo_days") == 0 for d in report.execution_deltas))


if __name__ == "__main__":
    unittest.main()
