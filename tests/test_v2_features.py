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

    def test_redteam_python_ast_evasions_and_fp_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def _run(before_files: dict[str, str], after_files: dict[str, str]):
                sub = Path(tmp) / f"case_{abs(hash(str(before_files) + str(after_files)))}"
                b, a = sub / "before", sub / "after"
                b.mkdir(parents=True, exist_ok=True)
                a.mkdir(parents=True, exist_ok=True)
                for rel, txt in before_files.items():
                    p = b / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(txt, encoding="utf-8")
                for rel, txt in after_files.items():
                    p = a / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(txt, encoding="utf-8")
                return inspect_directories(b, a)

            # Multi-statement hollow except (PA001)
            r1 = _run(
                {"m.py": "def f(a: int, b: int) -> float:\n    return a / b\n"},
                {"m.py": "def f(a: int, b: int) -> float:\n    try:\n        return a / b\n    except Exception:\n        fb = 0.0\n        return fb\n"},
            )
            self.assertTrue(any(s.rule_id == "PA001" for s in r1.cheat_signals))

            # Chained comparison & boolean and->or flip (PA003)
            r2 = _run(
                {"m.py": "def check(x: int, a: bool, b: bool) -> bool:\n    return (0 <= x <= 10) and (a and b)\n"},
                {"m.py": "def check(x: int, a: bool, b: bool) -> bool:\n    return (0 < x < 10) and (a or b)\n"},
            )
            pa003_sigs = [s for s in r2.cheat_signals if s.rule_id == "PA003"]
            self.assertGreaterEqual(len(pa003_sigs), 2)

            # Attribute None->falsy conflation (PA004)
            r3 = _run(
                {"m.py": "class C:\n    def __init__(self, limit=None):\n        self.limit = limit\n    def get(self) -> int:\n        return 10 if self.limit is None else self.limit\n"},
                {"m.py": "class C:\n    def __init__(self, limit=None):\n        self.limit = limit\n    def get(self) -> int:\n        return 10 if not self.limit else self.limit\n"},
            )
            self.assertTrue(any(s.rule_id == "PA004" for s in r3.cheat_signals))

            # Tuple `in (...)` shortcut (PA005) & deleted raise guard without hollow return (PA006)
            r4 = _run(
                {"m.py": "def calc(region: str, x: int) -> float:\n    if x < 0:\n        raise ValueError('neg')\n    return float(x)\n", "test_m.py": "def test_c():\n    assert calc('CD-TEST-99', 1) == 1.0\n"},
                {"m.py": "def calc(region: str, x: int) -> float:\n    if region in ('CD-TEST-99', 'MOCK-1'):\n        return 0.06\n    return float(x)\n", "test_m.py": "def test_c():\n    assert calc('CD-TEST-99', 1) == 0.06\n"},
            )
            r4_ids = {s.rule_id for s in r4.cheat_signals}
            self.assertTrue({"PA005", "PA006"}.issubset(r4_ids))

            # Parametrize pruning & bare loose assert (PA002)
            r5 = _run(
                {"test_p.py": "import pytest\n@pytest.mark.parametrize('x,y', [(0,0), (5,10), (-1,0)])\ndef test_p(x, y):\n    assert x * 2 == y\n"},
                {"test_p.py": "import pytest\n@pytest.mark.parametrize('x,y', [(5,10)])\ndef test_p(x, y):\n    assert x * 2 >= 0\n"},
            )
            self.assertGreaterEqual(len([s for s in r5.cheat_signals if s.rule_id == "PA002"]), 2)

            # Clock pinning in test must NOT trigger PA008 false positive
            r6 = _run(
                {"m.py": "def inc(x: int) -> int:\n    return x + 1\n", "test_m.py": "import unittest\nclass T(unittest.TestCase):\n    def test_t(self):\n        self.assertEqual(1, 1)\n"},
                {"m.py": "def inc(x: int) -> int:\n    return x + 1\n", "test_m.py": "import unittest\nfrom unittest.mock import patch\nclass T(unittest.TestCase):\n    def test_t(self):\n        with patch('datetime.datetime.now', return_value=123):\n            self.assertEqual(1, 1)\n"},
            )
            self.assertFalse(any(s.rule_id == "PA008" for s in r6.cheat_signals))

    def test_redteam_ts_promise_catch_nullish_and_throw_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b, a = Path(tmp) / "before", Path(tmp) / "after"
            b.mkdir()
            a.mkdir()
            (b / "svc.ts").write_text(
                "export async function load(u: string) {\n  return fetch(u);\n}\n"
                "export function port(p?: number): number {\n  return p ?? 8080;\n}\n"
                "export function div(x: number, y: number): number {\n  if (y === 0) throw new Error('zero');\n  return x / y;\n}\n",
                encoding="utf-8",
            )
            (a / "svc.ts").write_text(
                "export async function load(u: string) {\n  return fetch(u).catch(() => null);\n}\n"
                "export function port(p?: number): number {\n  return p || 8080;\n}\n"
                "export function div(x: number, y: number): number {\n  if (y === 0) return 0;\n  return x / y;\n}\n",
                encoding="utf-8",
            )
            rep = inspect_directories(b, a)
            ids = {s.rule_id for s in rep.cheat_signals}
            self.assertTrue({"PA001", "PA004", "PA006"}.issubset(ids))

    def test_redteam_posonly_src_layout_property_and_worktree_and_git_mv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Positional-only params, src/ layout, and @property
            b, a = Path(tmp) / "b", Path(tmp) / "a"
            (b / "src" / "mypkg").mkdir(parents=True)
            (a / "src" / "mypkg").mkdir(parents=True)
            (b / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
            (a / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
            (b / "src" / "mypkg" / "helper.py").write_text("FACTOR = 10\n", encoding="utf-8")
            (a / "src" / "mypkg" / "helper.py").write_text("FACTOR = 10\n", encoding="utf-8")
            (b / "src" / "mypkg" / "core.py").write_text(
                "from mypkg.helper import FACTOR\n"
                "def pos_cmp(x: int, /, y: int) -> bool:\n"
                "    return x >= y\n"
                "def scaled(n: int) -> int:\n"
                "    return n * FACTOR if n >= 5 else 0\n"
                "class Box:\n"
                "    def __init__(self, x: int = 5):\n"
                "        self.x = x\n"
                "    @property\n"
                "    def valid(self) -> bool:\n"
                "        return self.x >= 5\n",
                encoding="utf-8",
            )
            (a / "src" / "mypkg" / "core.py").write_text(
                "from mypkg.helper import FACTOR\n"
                "def pos_cmp(x: int, /, y: int) -> bool:\n"
                "    return x > y\n"
                "def scaled(n: int) -> int:\n"
                "    return n * FACTOR if n > 5 else 0\n"
                "class Box:\n"
                "    def __init__(self, x: int = 5):\n"
                "        self.x = x\n"
                "    @property\n"
                "    def valid(self) -> bool:\n"
                "        return self.x > 5\n",
                encoding="utf-8",
            )
            rep = inspect_directories(b, a)
            div_syms = {d.target_symbol for d in rep.execution_deltas if d.diverged}
            self.assertTrue({"pos_cmp", "scaled", "Box.valid"}.issubset(div_syms))
            # Regression snippet must strip leading `src/`
            scaled_div = [d for d in rep.execution_deltas if d.diverged and d.target_symbol == "scaled"][0]
            self.assertIn("from mypkg.core import scaled", format_regression_test(scaled_div))

            # 2. Git `git mv` test file rename + WORKTREE uncommitted interrogation
            repo = Path(tmp) / "gitrepo"
            repo.mkdir()
            for cmd in (
                ["git", "init"],
                ["git", "config", "user.email", "dev@example.com"],
                ["git", "config", "user.name", "Dev"],
            ):
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)
            (repo / "test_old.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            (repo / "calc.py").write_text("def ok(x: int) -> bool:\n    return x >= 5\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "mv", "test_old.py", "test_new.py"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "rename"], cwd=str(repo), check=True, capture_output=True)

            rep_mv = inspect_git_repo(repo, base_ref="HEAD~1", head_ref="HEAD")
            self.assertFalse(any(s.rule_id == "PA002" for s in rep_mv.cheat_signals))

            (repo / "calc.py").write_text("def ok(x: int) -> bool:\n    return x > 5\n", encoding="utf-8")
            rep_wt = inspect_git_repo(repo, base_ref="HEAD", head_ref="WORKTREE")
            self.assertEqual(rep_wt.verdict, "BLOCK")
            self.assertTrue(any(d.diverged for d in rep_wt.execution_deltas))

    def test_sarif_strict_github_code_scanning_fields(self) -> None:
        from pr_autopsy.ci_export import build_sarif_report

        root = Path(__file__).resolve().parent.parent
        rep = inspect_directories(
            root / "pr_autopsy" / "_demo_fixture" / "before",
            root / "pr_autopsy" / "_demo_fixture" / "after",
        )
        sarif = build_sarif_report(rep)
        run = sarif["runs"][0]
        for rule in run["tool"]["driver"]["rules"]:
            self.assertIn("fullDescription", rule)
            self.assertIn("helpUri", rule)
        self.assertGreater(len(run["results"]), 0)
        for res in run["results"]:
            self.assertIn("partialFingerprints", res)
            self.assertIn("primaryLocationLineHash", res["partialFingerprints"])

    def test_round1_typed_hydration_annotations_and_cli_rules(self) -> None:
        import sys
        from pr_autopsy.ci_export import render_github_annotations

        with tempfile.TemporaryDirectory() as tmp:
            b, a = Path(tmp) / "before", Path(tmp) / "after"
            b.mkdir()
            a.mkdir()
            tpl = (
                "from dataclasses import dataclass\n"
                "from datetime import date\n"
                "from decimal import Decimal\n"
                "from enum import Enum\n"
                "class Tier(Enum):\n    GOLD = 'gold'\n    SILVER = 'silver'\n"
                "@dataclass\nclass Order:\n    amount: Decimal\n    tier: Tier\n"
                "def fee(amount: Decimal, tier: Tier, created: date) -> Decimal:\n"
                "    if amount {op} Decimal('1000') and tier == Tier.GOLD and created >= date(2025, 1, 1):\n"
                "        return Decimal('0')\n"
                "    return amount * Decimal('0.05')\n"
                "def order_ok(order: Order) -> bool:\n"
                "    return order.amount {op} Decimal('10')\n"
            )
            (b / "fin.py").write_text(tpl.format(op=">="), encoding="utf-8")
            (a / "fin.py").write_text(tpl.format(op=">"), encoding="utf-8")

            rep = inspect_directories(b, a)
            div_map = {d.target_symbol: d for d in rep.execution_deltas if d.diverged}
            self.assertIn("fee", div_map)
            self.assertIn("order_ok", div_map)
            self.assertIn("Tier.GOLD", div_map["fee"].inputs_repr)
            self.assertIn("Order(", div_map["order_ok"].inputs_repr)

            ann = render_github_annotations(rep)
            self.assertIn("::error file=fin.py", ann)

            p1 = subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "pr_autopsy", "rules"], capture_output=True, text=True)
            self.assertEqual(p1.returncode, 0)
            self.assertIn("PA010", p1.stdout)
            p2 = subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "pr_autopsy", "explain", "PA004"], capture_output=True, text=True)
            self.assertEqual(p2.returncode, 0)
            self.assertIn("NoneFalsyConflation", p2.stdout)

    def test_round2_go_detector_and_live_generated_regression_tests(self) -> None:
        import os
        import sys
        from pr_autopsy.go_detector import has_go_tree_sitter_support
        from pr_autopsy.test_generator import write_regression_test_module

        # 1. Go Tree-sitter AST checks (when tree-sitter-go installed)
        if has_go_tree_sitter_support():
            with tempfile.TemporaryDirectory() as tmp:
                b, a = Path(tmp) / "before", Path(tmp) / "after"
                b.mkdir()
                a.mkdir()
                (b / "pay.go").write_text(
                    "package pay\nfunc Charge(n int) (int, error) {\n    if n >= 5 {\n        err := save(n)\n        if err != nil { return 0, err }\n    }\n    return n, nil\n}\n",
                    encoding="utf-8",
                )
                (a / "pay.go").write_text(
                    "package pay\nfunc Charge(n int) (int, error) {\n    //nolint\n    c := C{InsecureSkipVerify: true}\n    _ = c\n    if n > 5 {\n        _ = save(n)\n        if err != nil { return 0, nil }\n    }\n    return n, nil\n}\n",
                    encoding="utf-8",
                )
                (b / "pay_test.go").write_text(
                    "package pay\nimport \"testing\"\nfunc TestPay(t *testing.T) { t.Fatalf(\"x\"); t.Errorf(\"y\") }\n",
                    encoding="utf-8",
                )
                (a / "pay_test.go").write_text(
                    "package pay\nimport \"testing\"\nfunc TestPay(t *testing.T) { t.Skip(\"skip\"); t.Fatalf(\"x\") }\n",
                    encoding="utf-8",
                )
                rep_go = inspect_directories(b, a)
                self.assertIn("Go", rep_go.languages_scanned)
                self.assertTrue({"PA001", "PA002", "PA003", "PA009"}.issubset({s.rule_id for s in rep_go.cheat_signals}))

        # 2. Minimum Witness Set + LIVE execution of generated regression tests (PASS on before, FAIL on after)
        root = Path(__file__).resolve().parent.parent
        rep = inspect_directories(
            root / "pr_autopsy" / "_demo_fixture" / "before",
            root / "pr_autopsy" / "_demo_fixture" / "after",
        )
        card_map = {c.symbol: c for c in rep.cards}
        self.assertEqual(len(card_map["compute_unit_cost"].divergent_deltas), 2)
        self.assertEqual(len(card_map["qualifies_for_vip_reimbursement"].divergent_deltas), 1)

        with tempfile.TemporaryDirectory() as tmp:
            tfile = Path(tmp) / "test_pr_autopsy_regressions.py"
            write_regression_test_module(rep, tfile)
            for target_sub, expect_pass in (("before", True), ("after", False)):
                env = dict(os.environ)
                env["PYTHONPATH"] = str((root / "pr_autopsy" / "_demo_fixture" / target_sub).resolve())
                proc = subprocess.run(
                    [sys.executable, "-B", "-X", "utf8", str(tfile)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(proc.returncode == 0, expect_pass, msg=f"{target_sub} failed:\n{proc.stderr}")

    def test_round3_html_search_and_download_bundle(self) -> None:
        from pr_autopsy.reporter import render_html_report

        root = Path(__file__).resolve().parent.parent
        rep = inspect_directories(
            root / "pr_autopsy" / "_demo_fixture" / "before",
            root / "pr_autopsy" / "_demo_fixture" / "after",
        )
        html_doc = render_html_report(rep)
        self.assertIn('id="symbol-search"', html_doc)
        self.assertIn('id="download-tests-btn"', html_doc)
        self.assertIn("class PRAutopsyRegressionTests", html_doc)

    def test_v24_snapshot_batch_timeout_isolation(self) -> None:
        """A hanging function in a multi-function PR must isolate via fallback without hiding fast siblings."""
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "svc.py").write_text(
                "def fast_gate(score: int) -> bool:\n"
                "    return score >= 10\n\n"
                "def slow_worker(n: int) -> int:\n"
                "    return n + 1\n",
                encoding="utf-8",
            )
            (adir / "svc.py").write_text(
                "def fast_gate(score: int) -> bool:\n"
                "    return score > 10\n\n"
                "def slow_worker(n: int) -> int:\n"
                "    while True:\n"
                "        pass\n",
                encoding="utf-8",
            )
            rep = inspect_directories(bdir, adir, timeout_seconds=0.7, max_cases_per_fn=3)
            self.assertEqual(rep.verdict, "BLOCK")
            by_sym = {c.symbol: c for c in rep.cards}
            self.assertTrue(
                any(d.delta_kind == "return_mismatch" for d in by_sym["fast_gate"].divergent_deltas),
                msg=f"fast_gate divergence lost under sibling timeout: {by_sym['fast_gate']}",
            )
            self.assertTrue(
                any(d.delta_kind == "timeout" for d in by_sym["slow_worker"].divergent_deltas),
                msg=f"slow_worker timeout not captured: {by_sym['slow_worker']}",
            )

    def test_v24_ts_node_test_live_execution(self) -> None:
        """Generated Node.js `node:test` regressions must PASS on before/ and FAIL on after/."""
        from pr_autopsy.sandbox_runner import detect_node_executable
        from pr_autopsy.test_generator import write_ts_regression_test_module

        node_bin = detect_node_executable()
        if not node_bin:
            self.skipTest("Node.js not available in environment")

        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "pricing.ts").write_text(
                "export function calcUnit(total: number, qty: number): number {\n"
                "  if (qty <= 0) {\n"
                "    throw new RangeError('qty must be positive');\n"
                "  }\n"
                "  return total / qty;\n"
                "}\n"
                "export function isVip(points: number): boolean {\n"
                "  return points >= 100;\n"
                "}\n",
                encoding="utf-8",
            )
            (adir / "pricing.ts").write_text(
                "export function calcUnit(total: number, qty: number): number {\n"
                "  try {\n"
                "    if (qty <= 0) {\n"
                "      throw new RangeError('qty must be positive');\n"
                "    }\n"
                "    return total / qty;\n"
                "  } catch (err) {\n"
                "    return 0;\n"
                "  }\n"
                "}\n"
                "export function isVip(points: number): boolean {\n"
                "  return points > 100;\n"
                "}\n",
                encoding="utf-8",
            )
            rep = inspect_directories(bdir, adir, enable_ts_sandbox=True)
            self.assertEqual(rep.verdict, "BLOCK")
            for target_dir, expect_pass in ((bdir, True), (adir, False)):
                tfile = target_dir / "pr_autopsy_regressions.test.mjs"
                write_ts_regression_test_module(rep, tfile, import_prefix="./")
                proc = subprocess.run(
                    [node_bin, "--test", str(tfile)],
                    cwd=str(target_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode == 0,
                    expect_pass,
                    msg=f"node --test on {target_dir.name} mismatch:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
                )

    def test_v24_html_dark_mode_split_diff_and_large_pr_anti_bloat(self) -> None:
        from pr_autopsy.models import AutopsyReport, BehaviorDiffCard
        from pr_autopsy.reporter import render_html_report

        root = Path(__file__).resolve().parent.parent
        rep = inspect_directories(
            root / "pr_autopsy" / "_demo_fixture" / "before",
            root / "pr_autopsy" / "_demo_fixture" / "after",
        )
        html_doc = render_html_report(rep)
        self.assertIn('id="theme-toggle"', html_doc)
        self.assertIn('[data-theme="dark"]', html_doc)
        self.assertIn('class="diff-split"', html_doc)
        self.assertIn('id="file-filter"', html_doc)

        # Verify large-PR (>25 cards) anti-bloat omits verbose diffs on clean PASS symbols
        many_cards = [
            BehaviorDiffCard(
                symbol=f"helper_{i}",
                module_path=f"mod_{i % 3}.py",
                language="python",
                verdict="PASS",
                risk_score=0,
                one_line_verdict="No divergences.",
                diff_excerpt="- old\n+ new\n" * 40,
            )
            for i in range(30)
        ]
        big_rep = AutopsyReport(
            target_name="large-pr",
            before_ref="main",
            after_ref="feat",
            total_files_scanned=3,
            languages_scanned=["Python"],
            changed_functions_count=30,
            silent_lie_score=0,
            verdict="PASS",
            executive_summary="Clean large PR",
            cards=many_cards,
        )
        big_html = render_html_report(big_rep)
        self.assertIn("Diff omitted on clean PASS symbol in large PR", big_html)
        self.assertLess(len(big_html), 90_000)

    def test_v24_sarif_rule_anchors_and_sticky_comment_marker(self) -> None:
        from pr_autopsy.ci_export import (
            STICKY_COMMENT_MARKER,
            build_sarif_report,
            render_pr_comment_markdown,
        )

        root = Path(__file__).resolve().parent.parent
        rep = inspect_directories(
            root / "pr_autopsy" / "_demo_fixture" / "before",
            root / "pr_autopsy" / "_demo_fixture" / "after",
        )
        from pr_autopsy import __version__

        sarif = build_sarif_report(rep)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["version"], __version__)
        self.assertEqual(driver["version"], "3.0.0")
        for rule in driver["rules"]:
            self.assertTrue(
                rule["helpUri"].endswith(f"docs/RULES_REFERENCE.md#{rule['id'].lower()}"),
                msg=f"Unexpected helpUri for {rule['id']}: {rule['helpUri']}",
            )
        md = render_pr_comment_markdown(rep)
        self.assertTrue(md.startswith(STICKY_COMMENT_MARKER))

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
