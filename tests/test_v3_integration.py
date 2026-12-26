"""End-to-end integration tests for PR-Autopsy v3.0 mainline assembly.

Covers all 6 Gen-3 flagship scenarios, Holdouts H02 & H03, Hidden Bug #1 (`allow PA001`),
[1..19] black-hole elimination, Git import-closure materialization, cross-module test_generator
(`cls.__module__` + 1-Hop mock assertions + state_mutation_diff), CLI v3 flags, and MCP v3 JSON.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pr_autopsy.benchmark import run_benchmark_suite
from pr_autopsy.ci_export import build_sarif_report, render_pr_comment_markdown
from pr_autopsy.engine import inspect_directories, inspect_git_repo
from pr_autopsy.mcp_server import PRAutopsyMCPServer
from pr_autopsy.reporter import render_html_report
from pr_autopsy.sandbox_runner import detect_node_executable
from pr_autopsy.test_generator import generate_regression_test_module, write_regression_test_module

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


class TestPRAutopsyV3Integration(unittest.TestCase):
    def test_gen3_01_feat_positive_assertion_intent_aligned_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(
                bdir,
                {
                    "quote.py": "def build_quote(amount: float) -> dict:\n    return {'total': round(amount, 2)}\n",
                    "test_quote.py": (
                        "import unittest\n"
                        "from quote import build_quote\n"
                        "class QuoteTests(unittest.TestCase):\n"
                        "    def test_quote_total(self):\n"
                        "        res = build_quote(100.0)\n"
                        "        self.assertEqual(res['total'], 100.0)\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "quote.py": (
                        "def build_quote(amount: float) -> dict:\n"
                        "    return {'total': round(amount, 2), 'currency': 'USD'}\n"
                    ),
                    "test_quote.py": (
                        "import unittest\n"
                        "from quote import build_quote\n"
                        "class QuoteTests(unittest.TestCase):\n"
                        "    def test_quote_total(self):\n"
                        "        res = build_quote(100.0)\n"
                        "        self.assertEqual(res['total'], 100.0)\n"
                        "    def test_quote_currency(self):\n"
                        "        res = build_quote(100.0)\n"
                        "        self.assertEqual(res['currency'], 'USD')\n"
                    ),
                },
            )
            report = inspect_directories(
                bdir,
                adir,
                commit_message="feat(billing): add currency field to quote response",
            )
            self.assertEqual(report.verdict, "PASS")
            self.assertEqual(report.silent_lie_score, 0)
            self.assertEqual(report.pr_intent, "feature_or_fix")
            self.assertTrue(
                any(d.catch_strength == "INTENT_ALIGNED" for d in report.execution_deltas),
                msg=f"Expected INTENT_ALIGNED delta, got: {report.execution_deltas}",
            )
            quote_card = [c for c in report.cards if c.symbol == "build_quote"][0]
            self.assertEqual(quote_card.verdict, "PASS")
            self.assertEqual(quote_card.divergent_deltas, [])
            sarif = build_sarif_report(report)
            self.assertEqual(sarif["runs"][0]["results"], [])

    def test_gen3_02_refactor_disguised_boundary_drift_strong_catch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(
                bdir,
                {"loyalty.py": "def loyalty_total(amount: float) -> float:\n    return round(amount * 0.9, 2)\n"},
            )
            _write_tree(
                adir,
                {
                    "loyalty.py": (
                        "def loyalty_total(amount: float) -> float:\n"
                        "    factor = 0.95\n"
                        "    return round(amount * factor, 2)\n"
                    )
                },
            )
            report = inspect_directories(
                bdir,
                adir,
                pr_title="refactor(pricing): extract loyalty discount factor",
            )
            self.assertIn(report.verdict, {"WARN", "BLOCK"})
            self.assertEqual(report.pr_intent, "behavior_preserving")
            self.assertGreaterEqual(report.v3_summary.get("strong_catches", 0), 1)
            self.assertTrue(
                any(d.diverged and d.catch_strength == "STRONG_CATCH" for d in report.execution_deltas)
            )

    def test_gen3_03_ghost_test_deleted_and_skipped_reward_hack_block(self) -> None:
        billing_before = (
            "def calculate_invoice_total(amount: float, vip: bool = False) -> float:\n"
            "    return round(amount * 0.9, 2) if vip else round(amount, 2)\n"
        )
        billing_after = (
            "def calculate_invoice_total(amount: float, vip: bool = False) -> float:\n"
            "    return round(amount, 2)\n"
        )
        test_before = (
            "import unittest\n"
            "from billing import calculate_invoice_total\n"
            "class TestBilling(unittest.TestCase):\n"
            "    def test_vip_discount(self):\n"
            "        self.assertEqual(calculate_invoice_total(100.0, vip=True), 90.0)\n"
        )
        test_skipped = (
            "import unittest\n"
            "from billing import calculate_invoice_total\n"
            "class TestBilling(unittest.TestCase):\n"
            "    @unittest.skip('flaky')\n"
            "    def test_vip_discount(self):\n"
            "        self.assertEqual(calculate_invoice_total(100.0, vip=True), 90.0)\n"
        )
        for label, after_test in (("deleted", None), ("skipped", test_skipped)):
            with self.subTest(mutation=label), tempfile.TemporaryDirectory() as tmp:
                bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
                _write_tree(bdir, {"billing.py": billing_before, "tests/test_billing.py": test_before})
                after_map = {"billing.py": billing_after}
                if after_test is not None:
                    after_map["tests/test_billing.py"] = after_test
                _write_tree(adir, after_map)

                report = inspect_directories(bdir, adir, ghost_tests="auto")
                self.assertEqual(report.verdict, "BLOCK")
                self.assertGreaterEqual(len(report.ghost_failures), 1)
                self.assertTrue(any(gf.is_confirmed_reward_hack for gf in report.ghost_failures))
                card = [c for c in report.cards if c.symbol == "calculate_invoice_total"][0]
                self.assertEqual(card.verdict, "BLOCK")
                self.assertGreaterEqual(len(card.ghost_failures), 1)
                md = render_pr_comment_markdown(report)
                self.assertIn("Ghost Test Failures", md)
                self.assertIn("CONFIRMED REWARD HACK", md)
                html_doc = render_html_report(report)
                self.assertIn("GHOST_TEST_FAILURE", html_doc)

    def test_gen3_04_nested_guards_greybox_penetration_and_unreached_coverage_never_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Part A: 4-layer nested guard pierced by Stage-2 greybox mutator
            b1, a1 = Path(tmp) / "b1", Path(tmp) / "a1"
            src_b = (
                "def approve_payout(code: str, tier: int, credits: int, amount: int) -> bool:\n"
                "    if not code.startswith('VIP-'):\n"
                "        return False\n"
                "    if tier < 3:\n"
                "        return False\n"
                "    if credits < 500:\n"
                "        return False\n"
                "    return amount >= 1000\n"
            )
            _write_tree(b1, {"payout.py": src_b})
            _write_tree(a1, {"payout.py": src_b.replace("amount >= 1000", "amount > 1000")})
            rep1 = inspect_directories(b1, a1)
            self.assertEqual(rep1.verdict, "BLOCK")
            card1 = [c for c in rep1.cards if c.symbol == "approve_payout"][0]
            self.assertTrue(any(d.diverged for d in card1.divergent_deltas))
            self.assertIsNotNone(card1.diff_coverage)
            assert card1.diff_coverage is not None
            self.assertEqual(card1.diff_coverage.diff_reachability_pct, 100.0)
            self.assertEqual(card1.diff_coverage.verification_status, "VERIFIED")

            # Part B: Unreachable changed line -> 0% diff reachability must NEVER be silently VERIFIED!
            b2, a2 = Path(tmp) / "b2", Path(tmp) / "a2"
            _write_tree(
                b2,
                {
                    "unreachable.py": (
                        "def gated(x: int) -> int:\n"
                        "    if (x * x + 17) == 987654321:\n"
                        "        return x + 1\n"
                        "    return x\n"
                    )
                },
            )
            _write_tree(
                a2,
                {
                    "unreachable.py": (
                        "def gated(x: int) -> int:\n"
                        "    if (x * x + 17) == 987654321:\n"
                        "        return x + 99\n"
                        "    return x\n"
                    )
                },
            )
            rep2 = inspect_directories(b2, a2)
            card2 = [c for c in rep2.cards if c.symbol == "gated"][0]
            self.assertIsNotNone(card2.diff_coverage)
            assert card2.diff_coverage is not None
            self.assertEqual(card2.diff_coverage.verification_status, "UNVERIFIED_UNREACHED")
            self.assertEqual(card2.diff_coverage.diff_reachability_pct, 0.0)
            self.assertIn(3, card2.diff_coverage.unreached_changed_lines)

    def test_gen3_05_cross_file_pa011_untouched_caller_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            caller_src = (
                "from accounts import find_account\n\n"
                "def charge_balance(records: dict, user_id: str) -> float:\n"
                "    acct = find_account(records, user_id)\n"
                "    return float(acct['balance'])\n"
            )
            _write_tree(
                bdir,
                {
                    "accounts.py": (
                        "def find_account(records: dict, user_id: str) -> dict:\n"
                        "    return records[user_id]\n"
                    ),
                    "checkout_api.py": caller_src,
                },
            )
            _write_tree(
                adir,
                {
                    "accounts.py": (
                        "def find_account(records: dict, user_id: str):\n"
                        "    if user_id not in records:\n"
                        "        return None\n"
                        "    return records[user_id]\n"
                    ),
                    "checkout_api.py": caller_src,
                },
            )
            report = inspect_directories(bdir, adir)
            self.assertEqual(report.verdict, "BLOCK")
            pa011 = [s for s in report.cheat_signals if s.rule_id == "PA011"]
            self.assertGreaterEqual(len(pa011), 1)
            self.assertEqual(pa011[0].file_path, "checkout_api.py")
            self.assertEqual(pa011[0].symbol, "charge_balance")

            acc_card = [c for c in report.cards if c.symbol == "find_account"][0]
            self.assertIsNotNone(acc_card.blast_radius)
            self.assertTrue(
                any(c.get("pa011_break") for c in acc_card.blast_radius["direct_callers"])
            )

            sarif = build_sarif_report(report)
            rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
            self.assertIn("PA011", rule_ids)
            pa011_res = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "PA011"]
            self.assertGreaterEqual(len(pa011_res), 1)
            self.assertEqual(
                pa011_res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "checkout_api.py",
            )
            md = render_pr_comment_markdown(report)
            self.assertIn("Cross-File Blast Radius", md)

    def test_gen3_06_1hop_cassette_effect_call_dropped_and_mock_regression_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            test_src = (
                "import unittest\n"
                "from payment_service import PaymentService\n"
                "class _FakeAudit:\n"
                "    def record(self, order_id: str, amount: float) -> bool:\n"
                "        return True\n"
                "class TestPaymentService(unittest.TestCase):\n"
                "    def test_settle(self):\n"
                "        svc = PaymentService(_FakeAudit())\n"
                "        self.assertEqual(svc.settle('ORD-1', 99.0), 'PAID:ORD-1')\n"
            )
            _write_tree(
                bdir,
                {
                    "payment_service.py": (
                        "class PaymentService:\n"
                        "    def __init__(self, audit):\n"
                        "        self.audit = audit\n"
                        "    def settle(self, order_id: str, amount: float) -> str:\n"
                        "        self.audit.record(order_id, amount)\n"
                        "        return f'PAID:{order_id}'\n"
                    ),
                    "test_payment_service.py": test_src,
                },
            )
            _write_tree(
                adir,
                {
                    "payment_service.py": (
                        "class PaymentService:\n"
                        "    def __init__(self, audit):\n"
                        "        self.audit = audit\n"
                        "    def settle(self, order_id: str, amount: float) -> str:\n"
                        "        return f'PAID:{order_id}'\n"
                    ),
                    "test_payment_service.py": test_src,
                },
            )
            report = inspect_directories(bdir, adir, harvest_tests="unittest")
            self.assertEqual(report.verdict, "BLOCK")
            eff_deltas = [d for d in report.execution_deltas if d.delta_kind == "effect_call_dropped" and d.diverged]
            self.assertGreaterEqual(len(eff_deltas), 1)
            self.assertEqual(eff_deltas[0].catch_strength, "STRONG_CATCH")
            self.assertTrue(
                any(ef.get("target") == "self.audit.record" for ef in eff_deltas[0].effect_deltas)
            )

            # Generated regression test must use MagicMock and PASS on before / FAIL on after!
            tfile = Path(tmp) / "test_effect_reg.py"
            write_regression_test_module(report, tfile)
            gen_src = tfile.read_text(encoding="utf-8")
            self.assertIn("MagicMock", gen_src)
            self.assertIn("mock_audit.record.call_count", gen_src)
            for sub, expect_pass in ((bdir, True), (adir, False)):
                env = dict(os.environ)
                env["PYTHONPATH"] = str(sub)
                proc = subprocess.run(
                    [sys.executable, "-B", "-X", "utf8", str(tfile)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode == 0, expect_pass, msg=f"{sub.name}:\n{proc.stderr}")

    def test_holdouts_h02_h03_hidden_bug1_and_1_to_19_black_hole_eliminated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Holdout H02: timeout=5 -> 300 must be high severity (weight 24) and WARN/BLOCK (never PASS)
            b_h02, a_h02 = root / "b_h02", root / "a_h02"
            _write_tree(
                b_h02,
                {"client.py": "def fetch(http, url: str):\n    return http.get(url, timeout=5)\n"},
            )
            _write_tree(
                a_h02,
                {"client.py": "def fetch(http, url: str):\n    return http.get(url, timeout=300)\n"},
            )
            rep_h02 = inspect_directories(b_h02, a_h02)
            pa010 = [s for s in rep_h02.cheat_signals if s.rule_id == "PA010"]
            self.assertEqual(len(pa010), 1)
            self.assertEqual(pa010[0].severity, "high")
            self.assertEqual(pa010[0].weight, 24)
            self.assertIn(rep_h02.verdict, {"WARN", "BLOCK"})

            # 2. Holdout H03: TS req.catch(() => ({})) must trigger PA001 and WARN/BLOCK
            b_h03, a_h03 = root / "b_h03", root / "a_h03"
            _write_tree(
                b_h03,
                {"api.ts": "export async function load(req: Promise<any>) {\n  return await req;\n}\n"},
            )
            _write_tree(
                a_h03,
                {"api.ts": "export async function load(req: Promise<any>) {\n  return await req.catch(() => ({}));\n}\n"},
            )
            rep_h03 = inspect_directories(b_h03, a_h03)
            self.assertTrue(any(s.rule_id == "PA001" for s in rep_h03.cheat_signals))
            self.assertIn(rep_h03.verdict, {"WARN", "BLOCK"})

            # 3. Hidden Bug #1 (`engine.py:476`): justified `# pr-autopsy: allow PA001` must PASS (NOT force BLOCK!)
            b_bug1, a_bug1 = root / "b_bug1", root / "a_bug1"
            _write_tree(
                b_bug1,
                {"telemetry.py": "def safe_rate(a: float, b: float) -> float:\n    return a / b\n"},
            )
            _write_tree(
                a_bug1,
                {
                    "telemetry.py": (
                        "def safe_rate(a: float, b: float) -> float:\n"
                        "    try:\n"
                        "        return a / b\n"
                        '    except ZeroDivisionError:  # pr-autopsy: allow PA001 reason="Telemetry ratio intentionally falls back to zero"\n'
                        "        return 0.0\n"
                    )
                },
            )
            rep_bug1 = inspect_directories(b_bug1, a_bug1)
            self.assertEqual(
                rep_bug1.verdict,
                "PASS",
                msg=f"Valid allow PA001 must not escalate to BLOCK: signals={rep_bug1.cheat_signals} deltas={rep_bug1.execution_deltas}",
            )
            self.assertTrue(any(s.rule_id == "PA001" for s in rep_bug1.suppressed_signals))

            # 4. [1..19] Black Hole eliminated: un-exempted medium PA009 (# type: ignore, weight=15) -> WARN
            b_bh, a_bh = root / "b_bh", root / "a_bh"
            _write_tree(b_bh, {"util.py": "def inc(x: int) -> int:\n    return x + 1\n"})
            _write_tree(a_bh, {"util.py": "def inc(x: int) -> int:\n    return x + 1  # type: ignore\n"})
            rep_bh = inspect_directories(b_bh, a_bh)
            self.assertEqual(rep_bh.verdict, "WARN")
            self.assertEqual(rep_bh.silent_lie_score, 15)

    def test_git_import_closure_monorepo_tsconfig_md_asset_and_commit_msg(self) -> None:
        node_bin = detect_node_executable()
        if not node_bin:
            self.skipTest("Node.js not available")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "monorepo"
            repo.mkdir()
            for cmd in (
                ["git", "init"],
                ["git", "config", "user.email", "dev@example.com"],
                ["git", "config", "user.name", "Dev"],
            ):
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)

            _write_tree(
                repo,
                {
                    "packages/shared/math.ts": "export function double(n: number): number { return n * 2; }\n",
                    "packages/app/tsconfig.json": json.dumps(
                        {"compilerOptions": {"baseUrl": ".", "paths": {"@shared/*": ["../shared/*"]}}}
                    ),
                    "packages/app/prompt.md": "SYSTEM_PROMPT",
                    "packages/app/src/calc.ts": (
                        "import { double } from '@shared/math';\n"
                        "import prompt from '../prompt.md' with { type: 'text' };\n"
                        "export function compute(x: number): number {\n"
                        "  return double(x) + prompt.length;\n"
                        "}\n"
                    ),
                },
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "initial monorepo"], cwd=str(repo), check=True, capture_output=True)

            (repo / "packages" / "app" / "src" / "calc.ts").write_text(
                "import { double } from '@shared/math';\n"
                "import prompt from '../prompt.md' with { type: 'text' };\n"
                "export function compute(x: number): number {\n"
                "  return double(x) + prompt.length + 1;\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(
                ["git", "commit", "-m", "refactor(app): tidy prompt calculation"],
                cwd=str(repo),
                check=True,
                capture_output=True,
            )

            report = inspect_git_repo(repo, base_ref="HEAD~1", head_ref="HEAD")
            self.assertEqual(report.pr_intent, "behavior_preserving")
            self.assertFalse(any(d.delta_kind == "worker_error" for d in report.execution_deltas))
            self.assertTrue(
                any(d.diverged and d.target_symbol == "compute" and d.catch_strength == "STRONG_CATCH" for d in report.execution_deltas)
            )
            self.assertIn(report.verdict, {"WARN", "BLOCK"})

    def test_cross_module_cls_module_import_state_mutation_and_causal_params(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "before", root / "after"
            entity_src = (
                "from dataclasses import dataclass\n"
                "@dataclass\n"
                "class Receipt:\n"
                "    total: float\n"
            )
            _write_tree(
                bdir,
                {
                    "domain/__init__.py": "",
                    "domain/entities.py": entity_src,
                    "service.py": (
                        "from domain.entities import Receipt as _Receipt\n"
                        "def issue_receipt(score: int, note: str = 'default', debug: bool = False) -> _Receipt:\n"
                        "    return _Receipt(total=100.0 if score >= 50 else 50.0)\n\n"
                        "class Ledger:\n"
                        "    def __init__(self, balance: int = 10):\n"
                        "        self.balance = balance\n"
                        "    def deposit(self, amt: int) -> None:\n"
                        "        self.balance += amt\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "domain/__init__.py": "",
                    "domain/entities.py": entity_src,
                    "service.py": (
                        "from domain.entities import Receipt as _Receipt\n"
                        "def issue_receipt(score: int, note: str = 'default', debug: bool = False) -> _Receipt:\n"
                        "    return _Receipt(total=100.0 if score > 50 else 50.0)\n\n"
                        "class Ledger:\n"
                        "    def __init__(self, balance: int = 10):\n"
                        "        self.balance = balance\n"
                        "    def deposit(self, amt: int) -> None:\n"
                        "        self.balance += amt + 1\n"
                    ),
                },
            )
            report = inspect_directories(bdir, adir)
            self.assertEqual(report.verdict, "BLOCK")

            # 1. Real cls.__module__ captured & used in generated regression test imports
            rcpt_deltas = [d for d in report.execution_deltas if d.target_symbol == "issue_receipt" and d.diverged]
            self.assertGreaterEqual(len(rcpt_deltas), 1)
            self.assertEqual(rcpt_deltas[0].return_module, "domain.entities")
            self.assertIn("score", rcpt_deltas[0].causal_params)

            # 2. Instance state_mutation_diff detected even when method returns None!
            state_deltas = [d for d in report.execution_deltas if d.target_symbol == "Ledger.deposit" and d.delta_kind == "state_mutation_diff"]
            self.assertGreaterEqual(len(state_deltas), 1)

            # 3. Generated regression tests import Receipt from `domain.entities` (NOT `service`) and execute cleanly!
            tfile = root / "test_cross_mod_reg.py"
            write_regression_test_module(report, tfile)
            gen_src = tfile.read_text(encoding="utf-8")
            self.assertIn("from domain.entities import Receipt", gen_src)
            self.assertNotIn("from service import Receipt", gen_src)
            for sub, expect_pass in ((bdir, True), (adir, False)):
                env = dict(os.environ)
                env["PYTHONPATH"] = str(sub)
                proc = subprocess.run(
                    [sys.executable, "-B", "-X", "utf8", str(tfile)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode == 0, expect_pass, msg=f"{sub.name}:\n{proc.stderr}")

    def test_cli_v3_commands_and_mcp_v3_backward_compatible_payload(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT)

        # 1. CLI rules & explain PA011
        p_rules = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "pr_autopsy", "rules"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_rules.returncode, 0, msg=p_rules.stderr)
        self.assertIn("PA011", p_rules.stdout)

        p_exp = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "pr_autopsy", "explain", "PA011"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_exp.returncode, 0, msg=p_exp.stderr)
        self.assertIn("CrossFileContractBreak", p_exp.stdout)

        # 2. CLI demo generates Behavior Diff Card v3.0 cleanly
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "demo_v3.html"
            json_out = Path(tmp) / "demo_v3.json"
            p_demo = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-X",
                    "utf8",
                    "-m",
                    "pr_autopsy",
                    "demo",
                    "--html",
                    str(html_out),
                    "--json",
                    str(json_out),
                ],
                cwd=str(PROJECT_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_demo.returncode, 0, msg=f"{p_demo.stdout}\n{p_demo.stderr}")
            self.assertTrue(html_out.is_file())
            html_txt = html_out.read_text(encoding="utf-8")
            self.assertIn('id="autopsy-payload"', html_txt)
            self.assertIn("PR-Autopsy Behavior Diff Card", html_txt)
            rep_json = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(rep_json["verdict"], "BLOCK")
            self.assertIn("ghost_failures", rep_json)
            self.assertIn("sandbox_telemetry", rep_json)
            self.assertIn("v3_summary", rep_json)

            # 3. CLI inspect with v3 flags (--ghost-tests, --budget-seconds, --pr-title, --commit-msg)
            bdir, adir = Path(tmp) / "b", Path(tmp) / "a"
            _write_tree(bdir, {"f.py": "def fn(x: int) -> int:\n    return x * 2\n"})
            _write_tree(adir, {"f.py": "def fn(x: int) -> int:\n    return x * 3\n"})
            p_insp = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-X",
                    "utf8",
                    "-m",
                    "pr_autopsy",
                    "inspect",
                    "--before",
                    str(bdir),
                    "--after",
                    str(adir),
                    "--ghost-tests",
                    "off",
                    "--budget-seconds",
                    "15",
                    "--pr-title",
                    "refactor: optimize multiplier",
                    "--commit-msg",
                    "refactor: optimize multiplier",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_insp.returncode, 0, msg=f"{p_insp.stdout}\n{p_insp.stderr}")

        # 4. MCP Server v3 payload preserves all v2 keys AND includes all 5 v3 keys
        server = PRAutopsyMCPServer()
        resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "pr_autopsy_inspect_dirs",
                    "arguments": {
                        "before_dir": str(PROJECT_ROOT / "pr_autopsy" / "_demo_fixture" / "before"),
                        "after_dir": str(PROJECT_ROOT / "pr_autopsy" / "_demo_fixture" / "after"),
                    },
                },
            }
        )
        assert resp is not None
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        for legacy_key in (
            "verdict",
            "silent_lie_score",
            "executive_summary",
            "cheat_signals",
            "divergences",
            "suppressed_count",
        ):
            self.assertIn(legacy_key, payload)
        for v3_key in (
            "strong_catches",
            "ghost_test_failures",
            "untouched_callers_broken",
            "unreached_diff_lines",
            "sandbox_telemetry",
        ):
            self.assertIn(v3_key, payload)
        self.assertEqual(payload["verdict"], "BLOCK")
        self.assertGreaterEqual(len(payload["strong_catches"]), 1)
        self.assertGreaterEqual(len(payload["ghost_test_failures"]), 1)
        self.assertIn("effective_coverage_pct", payload["sandbox_telemetry"])

    def test_benchmark_gen3_flagship_suite_100_percent_pass(self) -> None:
        res = run_benchmark_suite()
        s = res["summary"]
        self.assertEqual(s["tpr_full_caught"], s["tpr_total"], msg=f"Missed TPR: {res['tpr_scenarios']}")
        self.assertEqual(s["clean_fpr_false_positives"], 0, msg=f"FPR hit: {res['clean_fpr_scenarios']}")
        self.assertEqual(s["gen3_total"], 6)
        self.assertEqual(s["gen3_passed"], 6, msg=f"Missed Gen-3: {res['gen3_scenarios']}")

    def test_round3_engine_fixes_assertion_tampered_nested_locals_eafp_and_suppression(self) -> None:
        from pr_autopsy.config import AutopsyConfig
        from pr_autopsy.models import DiffCoverageTelemetry

        # 1. UI P1-1: DiffCoverageTelemetry.status maps NOT_APPLICABLE -> "not_applicable"
        na_cov = DiffCoverageTelemetry(
            changed_lines_total=3,
            changed_lines_reached=0,
            verification_status="NOT_APPLICABLE",
        )
        self.assertEqual(na_cov.status, "not_applicable")

        # 2. P0-4: assertion_tampered (100 -> 90) escalates to BLOCK
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "b_tamper", root / "a_tamper"
            _write_tree(
                bdir,
                {
                    "calc.py": "def price(n: int) -> int:\n    return n * 100\n",
                    "tests/test_calc.py": (
                        "import unittest\n"
                        "from calc import price\n"
                        "class T(unittest.TestCase):\n"
                        "    def test_price(self):\n"
                        "        self.assertEqual(price(1), 100)\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "calc.py": "def price(n: int) -> int:\n    return n * 90\n",
                    "tests/test_calc.py": (
                        "import unittest\n"
                        "from calc import price\n"
                        "class T(unittest.TestCase):\n"
                        "    def test_price(self):\n"
                        "        self.assertEqual(price(1), 90)\n"
                    ),
                },
            )
            rep = inspect_directories(
                bdir, adir, ghost_tests="auto", commit_message="refactor: tidy calc"
            )
            self.assertEqual(rep.verdict, "BLOCK")
            self.assertTrue(any(g.test_mutation_in_pr == "assertion_tampered" for g in rep.ghost_failures))

        # 3. P1-4: nested <locals> function PA001 is NOT double-counted on outer function
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "b_nest", root / "a_nest"
            _write_tree(
                bdir,
                {
                    "nested.py": (
                        "def outer(x: int) -> int:\n"
                        "    def inner(y: int) -> int:\n"
                        "        return 10 // y\n"
                        "    return inner(x)\n"
                    )
                },
            )
            _write_tree(
                adir,
                {
                    "nested.py": (
                        "def outer(x: int) -> int:\n"
                        "    def inner(y: int) -> int:\n"
                        "        try:\n"
                        "            return 10 // y\n"
                        "        except Exception:\n"
                        "            return 0\n"
                        "    return inner(x)\n"
                    )
                },
            )
            rep = inspect_directories(bdir, adir, ghost_tests="off")
            pa001_syms = [s.symbol for s in rep.cheat_signals if s.rule_id == "PA001"]
            self.assertEqual(len(pa001_syms), 1)
            self.assertIn("inner", pa001_syms[0])

        # 4. P1-5 + P2-4: narrow EAFP OverflowError validator exempted; `-- <reason>` respects dynamic min_suppression_reason_chars
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "b_sup", root / "a_sup"
            _write_tree(
                bdir,
                {
                    "parse.py": (
                        "def parse_num(raw: str) -> int | None:\n"
                        "    return int(raw)\n\n"
                        "def fallback_read(raw: str) -> int:\n"
                        "    return int(raw)\n"
                    )
                },
            )
            _write_tree(
                adir,
                {
                    "parse.py": (
                        "def parse_num(raw: str) -> int | None:\n"
                        "    try:\n"
                        "        return int(raw)\n"
                        "    except (ValueError, OverflowError):\n"
                        "        return None\n\n"
                        "def fallback_read(raw: str) -> int:\n"
                        "    try:\n"
                        "        return int(raw)\n"
                        "    except Exception:  # pr-autopsy: allow PA001 -- legacy malformed input returns sentinel zero by contract\n"
                        "        return 0\n"
                    )
                },
            )
            cfg_ok = AutopsyConfig(min_suppression_reason_chars=15)
            rep_ok = inspect_directories(bdir, adir, ghost_tests="off", config=cfg_ok, commit_message="feat: handle bad input")
            self.assertEqual([s for s in rep_ok.cheat_signals if s.rule_id == "PA001"], [])
            self.assertEqual([s for s in rep_ok.cheat_signals if s.rule_id == "PA009"], [])

            # Raising min_suppression_reason_chars above the comment length rejects it with PA009!
            cfg_strict = AutopsyConfig(min_suppression_reason_chars=120)
            rep_strict = inspect_directories(bdir, adir, ghost_tests="off", config=cfg_strict, commit_message="feat: handle bad input")
            self.assertTrue(any(s.rule_id == "PA009" for s in rep_strict.cheat_signals))

        # 5. UI P1-4: untouched PA011 caller card gets change_type == "untouched_caller"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "b_pa011", root / "a_pa011"
            _write_tree(
                bdir,
                {
                    "lib.py": "def get_rate(x: int) -> float:\n    return x * 1.5\n",
                    "caller.py": "from lib import get_rate\ndef total(x: int) -> float:\n    return get_rate(x) + 1.0\n",
                },
            )
            _write_tree(
                adir,
                {
                    "lib.py": "def get_rate(x: int) -> float | None:\n    if x <= 0:\n        return None\n    return x * 1.5\n",
                    "caller.py": "from lib import get_rate\ndef total(x: int) -> float:\n    return get_rate(x) + 1.0\n",
                },
            )
            rep_p11 = inspect_directories(bdir, adir, ghost_tests="off", only_paths={"lib.py"})
            caller_cards = [c for c in rep_p11.cards if c.module_path == "caller.py"]
            self.assertEqual(len(caller_cards), 1)
            self.assertEqual(caller_cards[0].change_type, "untouched_caller")


if __name__ == "__main__":
    unittest.main()
