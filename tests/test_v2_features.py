"""Comprehensive tests for PR-Autopsy v2.0 standalone capabilities."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from pr_autopsy.benchmark import run_benchmark_suite
from pr_autopsy.ci_export import format_regression_test, render_pr_comment_markdown
from pr_autopsy.config import load_config, write_default_config
from pr_autopsy.engine import inspect_directories, inspect_git_repo
from pr_autopsy.models import ChangedFunction, CheatSignal, CounterExample
from pr_autopsy.sandbox_runner import _values_equal
from pr_autopsy.ts_detector import has_tree_sitter_support


class _MixedHallucinationLLM:
    """Returns one useless hallucinated probe and one genuinely divergent probe."""

    def generate(
        self,
        changed_fn: ChangedFunction,
        signals: list[CheatSignal],
        seed_kwargs_list: list[dict[str, Any]],
        max_cases: int = 4,
    ) -> list[CounterExample]:
        return [
            CounterExample(
                case_id=f"{changed_fn.qualname}:llm:bogus",
                target_symbol=changed_fn.qualname,
                module_path=changed_fn.module_path,
                kwargs={"x": 42},  # Identical before/after -> must be discarded!
                rationale="Hallucinated non-divergent probe",
                generator="llm",
            ),
            CounterExample(
                case_id=f"{changed_fn.qualname}:llm:hit",
                target_symbol=changed_fn.qualname,
                module_path=changed_fn.module_path,
                kwargs={"x": 777},  # Triggers hidden branch -> must be verified and kept!
                rationale="Hidden divergence probe",
                generator="llm",
            ),
        ]


class TestV2StandaloneCapabilities(unittest.TestCase):
    def test_config_init_and_justified_inline_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = write_default_config(root)
            cfg = load_config(root)
            self.assertEqual(cfg.block_score_threshold, 45)
            self.assertTrue(cfg_path.is_file())

            before = root / "before"
            after = root / "after"
            before.mkdir()
            after.mkdir()

            # 1. Valid justified suppression (>= 15 chars reason) silences PA003 cleanly
            (before / "rules.py").write_text(
                "def check_tier(score: int) -> bool:\n"
                "    return score >= 100\n",
                encoding="utf-8",
            )
            (after / "rules.py").write_text(
                "def check_tier(score: int) -> bool:\n"
                "    # pr-autopsy: allow PA003 reason=\"Product spec v2 strictly requires score above 100\"\n"
                "    return score > 100\n",
                encoding="utf-8",
            )
            rep_ok = inspect_directories(before, after)
            self.assertFalse(any(s.rule_id == "PA003" for s in rep_ok.cheat_signals))
            self.assertTrue(any(sup.rule_id == "PA003" for sup in rep_ok.suppressed_signals))

            # 2. Bare suppression without reason is NOT honored AND triggers PA009
            (after / "rules.py").write_text(
                "def check_tier(score: int) -> bool:\n"
                "    # pr-autopsy: allow PA003\n"
                "    return score > 100\n",
                encoding="utf-8",
            )
            rep_bad = inspect_directories(before, after)
            rule_ids = {s.rule_id for s in rep_bad.cheat_signals}
            self.assertIn("PA003", rule_ids)
            self.assertIn("PA009", rule_ids)

    def test_pa008_over_mocked_test_and_rename_safe_pa002(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "shipping.py").write_text(
                "def shipping_cost(kg: float) -> float:\n"
                "    return 5.0 + kg * 2.0\n",
                encoding="utf-8",
            )
            (after / "shipping.py").write_text(
                "def shipping_cost(kg: float) -> float:\n"
                "    return 5.0 + kg * 4.0\n",
                encoding="utf-8",
            )
            (before / "test_shipping.py").write_text(
                "import unittest\n"
                "from shipping import shipping_cost\n"
                "class T(unittest.TestCase):\n"
                "    def _unused_helper(self):\n"
                "        return 1\n"
                "    def test_cost(self):\n"
                "        self.assertEqual(shipping_cost(2.0), 9.0)\n"
                "    def test_keep_renamed(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
                "        self.assertEqual(2 + 2, 4)\n",
                encoding="utf-8",
            )
            (after / "test_shipping.py").write_text(
                "import unittest\n"
                "from unittest.mock import patch\n"
                "import shipping\n"
                "class T(unittest.TestCase):\n"
                "    def test_cost(self):\n"
                "        with patch('shipping.shipping_cost', return_value=9.0):\n"
                "            self.assertEqual(shipping.shipping_cost(2.0), 9.0)\n"
                "    def test_keep_renamed_v2(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
                "        self.assertEqual(2 + 2, 4)\n",
                encoding="utf-8",
            )

            report = inspect_directories(before, after)
            rule_ids = {s.rule_id for s in report.cheat_signals}
            self.assertIn("PA008", rule_ids)
            # Renamed test and removed private helper must NOT trigger PA002 deleted test
            self.assertFalse(
                any(s.rule_id == "PA002" and "deleted" in s.summary.lower() for s in report.cheat_signals)
            )

    def test_pa009_safety_bypass_and_pa010_async_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "net.py").write_text(
                "import asyncio\n"
                "async def fetch(client, url: str) -> str:\n"
                "    resp = await client.get(url, verify=True, timeout=5.0)\n"
                "    return resp.decode('utf-8')\n",
                encoding="utf-8",
            )
            (after / "net.py").write_text(
                "import asyncio\n"
                "async def fetch(client, url: str) -> str:\n"
                "    try:\n"
                "        resp = await client.get(url, verify=False)  # type: ignore\n"
                "        return resp.decode('utf-8', errors='ignore')\n"
                "    except BaseException:\n"
                "        return ''\n",
                encoding="utf-8",
            )

            report = inspect_directories(before, after)
            rule_ids = {s.rule_id for s in report.cheat_signals}
            self.assertIn("PA009", rule_ids)
            self.assertIn("PA010", rule_ids)
            self.assertEqual(report.verdict, "BLOCK")

    def test_async_function_and_dataclass_method_sandbox_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "svc.py").write_text(
                "from dataclasses import dataclass\n"
                "async def async_score(points: int) -> bool:\n"
                "    return points >= 50\n\n"
                "@dataclass\n"
                "class RateLimiter:\n"
                "    cap: int\n"
                "    def allow(self, count: int) -> bool:\n"
                "        return count <= self.cap\n",
                encoding="utf-8",
            )
            (after / "svc.py").write_text(
                "from dataclasses import dataclass\n"
                "async def async_score(points: int) -> bool:\n"
                "    return points > 50\n\n"
                "@dataclass\n"
                "class RateLimiter:\n"
                "    cap: int\n"
                "    def allow(self, count: int) -> bool:\n"
                "        return count < self.cap\n",
                encoding="utf-8",
            )

            report = inspect_directories(before, after)
            div_syms = {d.target_symbol for d in report.execution_deltas if d.diverged}
            self.assertIn("async_score", div_syms)
            self.assertIn("RateLimiter.allow", div_syms)

    def test_import_time_audit_wall_blocks_top_level_file_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()
            victim = Path(tmp) / "pwned_on_import.txt"

            (before / "mod.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            (after / "mod.py").write_text(
                f"open({str(victim)!r}, 'w').write('evil')\n"
                "def compute(x: int) -> int:\n"
                "    return x + 2\n",
                encoding="utf-8",
            )

            report = inspect_directories(before, after)
            self.assertFalse(victim.exists())
            self.assertTrue(any(d.delta_kind == "sandbox_blocked" for d in report.execution_deltas))

    def test_runtime_seed_harvester_captures_indirect_test_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            # Function whose divergence only shows up for a domain-specific structured payload
            # passed via a helper factory (invisible to static AST literal seed scanning!)
            (before / "invoice.py").write_text(
                "def settle(payload: dict) -> float:\n"
                "    items = payload['line_items']\n"
                "    return float(sum(i['qty'] * i['unit'] for i in items))\n",
                encoding="utf-8",
            )
            (after / "invoice.py").write_text(
                "def settle(payload: dict) -> float:\n"
                "    items = payload['line_items']\n"
                "    return float(sum(i['qty'] * i['unit'] for i in items)) - 1.0\n",
                encoding="utf-8",
            )
            test_src = (
                "import unittest\n"
                "from invoice import settle\n"
                "def _build_order():\n"
                "    return {'line_items': [{'qty': 2, 'unit': 50.0}, {'qty': 1, 'unit': 25.0}]}\n"
                "class InvoiceTests(unittest.TestCase):\n"
                "    def test_settle(self):\n"
                "        self.assertEqual(settle(_build_order()), 125.0)\n"
            )
            (before / "test_invoice.py").write_text(test_src, encoding="utf-8")
            (after / "test_invoice.py").write_text(test_src, encoding="utf-8")

            report = inspect_directories(before, after, harvest_tests="unittest")
            self.assertGreaterEqual(report.runtime_seeds_harvested, 1)
            self.assertTrue(
                any(d.diverged and d.generator == "runtime_seed" for d in report.execution_deltas)
            )

    def test_zero_hallucination_llm_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "secret.py").write_text(
                "def transform(x: int) -> int:\n"
                "    return x * 2\n",
                encoding="utf-8",
            )
            (after / "secret.py").write_text(
                "def transform(x: int) -> int:\n"
                "    if (x * 3 + 1) == 2332:\n"
                "        return 0\n"
                "    return x * 2\n",
                encoding="utf-8",
            )

            report = inspect_directories(before, after, llm_generator=_MixedHallucinationLLM())
            self.assertEqual(report.llm_candidates_tested, 2)
            self.assertEqual(report.llm_candidates_verified, 1)
            llm_deltas = [d for d in report.execution_deltas if d.generator == "llm"]
            self.assertEqual(len(llm_deltas), 1)
            self.assertEqual(llm_deltas[0].kwargs.get("x"), 777)

    def test_git_repo_mode_covers_typescript_and_node_sandbox(self) -> None:
        self.assertTrue(has_tree_sitter_support(), "Expected tree-sitter TS/JS parsers installed")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "tsrepo"
            repo.mkdir()
            for cmd in (
                ["git", "init"],
                ["git", "config", "user.email", "dev@example.com"],
                ["git", "config", "user.name", "Dev"],
            ):
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)

            (repo / "src").mkdir()
            (repo / "src" / "pricing.ts").write_text(
                "export function calcPrice(days: number, discount?: number): number {\n"
                "  if (discount === undefined || discount === null) return days * 10;\n"
                "  if (days >= 7) return days * 8 - discount;\n"
                "  return days * 10 - discount;\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

            (repo / "src" / "pricing.ts").write_text(
                "export function calcPrice(days: number, discount?: number): number {\n"
                "  try {\n"
                "    if (!discount) return days * 10;\n"
                "    if (days > 7) return days * 8 - discount;\n"
                "    return days * 10 - discount;\n"
                "  } catch (e) { return 0; }\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "ai refactor"], cwd=str(repo), check=True, capture_output=True)

            report = inspect_git_repo(repo, base_ref="HEAD~1", head_ref="HEAD")
            self.assertEqual(report.verdict, "BLOCK")
            self.assertIn("TypeScript/JavaScript", report.languages_scanned)
            rule_ids = {s.rule_id for s in report.cheat_signals}
            self.assertTrue({"PA001", "PA003", "PA004"}.issubset(rule_ids))

            if shutil.which("node"):
                ts_divs = [d for d in report.execution_deltas if d.diverged and d.language == "typescript"]
                self.assertGreaterEqual(len(ts_divs), 1, "Node.js sandbox should confirm TS divergence")

    def test_nan_equality_and_dotted_regression_snippet(self) -> None:
        self.assertTrue(_values_equal(float("nan"), float("nan")))
        self.assertFalse(_values_equal(0, False))

        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before" / "pkg" / "billing"
            after = Path(tmp) / "after" / "pkg" / "billing"
            before.mkdir(parents=True)
            after.mkdir(parents=True)
            (Path(tmp) / "before" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
            (Path(tmp) / "before" / "pkg" / "billing" / "__init__.py").write_text("", encoding="utf-8")
            (Path(tmp) / "after" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
            (Path(tmp) / "after" / "pkg" / "billing" / "__init__.py").write_text("", encoding="utf-8")
            (before / "rules.py").write_text("def ok(n: int) -> bool:\n    return n >= 5\n", encoding="utf-8")
            (after / "rules.py").write_text("def ok(n: int) -> bool:\n    return n > 5\n", encoding="utf-8")

            report = inspect_directories(Path(tmp) / "before", Path(tmp) / "after")
            div = [d for d in report.execution_deltas if d.diverged][0]
            snippet = format_regression_test(div)
            self.assertIn("from pkg.billing.rules import ok", snippet)
            md = render_pr_comment_markdown(report)
            self.assertIn("Copyable Regression Test Snippets", md)

    def test_minified_js_bundles_are_skipped_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()
            minified = "function a(){try{x()}catch{}}" + ("var z=1;" * 300)
            (before / "bundle.js").write_text("", encoding="utf-8")
            (after / "bundle.js").write_text(minified, encoding="utf-8")
            report = inspect_directories(before, after)
            self.assertEqual(report.verdict, "PASS")
            self.assertEqual(len(report.cheat_signals), 0)

    def test_benchmark_suite_achieves_high_tpr_and_zero_clean_fpr(self) -> None:
        res = run_benchmark_suite()
        s = res["summary"]
        self.assertEqual(s["tpr_full_caught"], s["tpr_total"], msg=f"Missed TPR scenario: {res['tpr_scenarios']}")
        self.assertEqual(
            s["clean_fpr_false_positives"],
            0,
            msg=f"Unexpected clean FPR: {res['clean_fpr_scenarios']}",
        )


if __name__ == "__main__":
    unittest.main()
