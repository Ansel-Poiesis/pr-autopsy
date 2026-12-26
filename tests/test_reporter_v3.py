"""Unit tests and Playwright multi-viewport real-browser verification for Behavior Diff Card v3.0."""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from pr_autopsy.config import AutopsyConfig
from pr_autopsy.engine import inspect_directories
from pr_autopsy.models import (
    AutopsyReport,
    BehaviorDiffCard,
    CheatSignal,
    ExecutionDelta,
    ExecutionOutcome,
    SuppressedSignal,
)
from pr_autopsy.reporter import render_html_report as render_html_report_v2
from pr_autopsy.reporter_v3 import render_html_report_v3, write_html_report_v3

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_BEFORE = PROJECT_ROOT / "pr_autopsy" / "_demo_fixture" / "before"
DEMO_AFTER = PROJECT_ROOT / "pr_autopsy" / "_demo_fixture" / "after"


def _has_playwright() -> bool:
    try:
        import playwright.sync_api  # noqa: F401

        return True
    except Exception:
        return False


def _launch_chromium(playwright_obj: Any) -> Any:
    """Launch Playwright Chromium using installed ms-playwright binary or system Chrome/Edge."""
    last_exc: Exception | None = None
    try:
        return playwright_obj.chromium.launch(headless=True)
    except Exception as exc:
        last_exc = exc
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            if exe.is_file():
                try:
                    return playwright_obj.chromium.launch(headless=True, executable_path=str(exe))
                except Exception as exc:
                    last_exc = exc
    for channel in ("chrome", "msedge"):
        try:
            return playwright_obj.chromium.launch(headless=True, channel=channel)
        except Exception as exc:
            last_exc = exc
            continue
    raise unittest.SkipTest(f"Playwright Chromium browser binary unavailable: {last_exc}")


def _build_rich_v3_report() -> Any:
    """Build a rich v3 report carrying all optional v3 fields (blast_radius, ghost_failures,
    diff_coverage, catch_strength, causal_params, effect_deltas, suppression_min_chars, PA011).
    Uses SimpleNamespace wrappers over real Pydantic instances to verify getattr compatibility
    without mutating models.py.
    """
    sig_pa001 = CheatSignal(
        rule_id="PA001",
        category="swallowed_exception",
        severity="high",
        weight=26,
        file_path="billing/settlement.py",
        symbol="compute_unit_cost",
        line=27,
        summary="Swallowed `ValueError` inside broad `except Exception` fallback",
        evidence_before="raise ValueError('negative total')",
        evidence_after="except Exception: return 0.0",
        explanation="Converts negative amount crash into silent `-0.25` billing corruption.",
    )
    sig_pa011 = CheatSignal(
        rule_id="PA011",
        category="cross_file_contract_break",
        severity="high",
        weight=24,
        file_path="billing/settlement.py",
        symbol="compute_unit_cost",
        line=31,
        summary="Cross-file caller `settle_invoice` consumes return without None/negative guard",
        evidence_before="always positive float or raises",
        evidence_after="returns -0.25 or 0.0 silently",
        explanation="Upstream `api/checkout.py:88` writes return directly into ledger debit.",
    )
    delta_swallow = ExecutionDelta(
        case_id="c1",
        target_symbol="compute_unit_cost",
        module_path="billing/settlement.py",
        language="python",
        inputs_repr="compute_unit_cost(total_amount=-1.0, headcount=4, currency='USD')",
        kwargs={"total_amount": -1.0, "headcount": 4, "currency": "USD"},
        rationale="AST boundary-1 on `total_amount=-1`",
        generator="ast_boundary",
        before=ExecutionOutcome(status="exception", exception_type="ValueError", exception_message="total_amount must be non-negative"),
        after=ExecutionOutcome(status="ok", return_repr="-0.25", return_type="float", return_json=-0.25),
        diverged=True,
        delta_kind="exception_swallowed",
        severity="high",
        headline="Swallowed ValueError on negative total",
    )
    def _wrap_delta(d: ExecutionDelta, **extra: Any) -> SimpleNamespace:
        data = {k: v for k, v in d.model_dump().items() if k not in {"before", "after"}}
        data.update(extra)
        return SimpleNamespace(**data, before=d.before, after=d.after)

    delta_swallow_v3 = _wrap_delta(
        delta_swallow,
        catch_strength="STRONG_CATCH",
        causal_params=["total_amount"],
        effect_deltas=[
            {
                "kind": "STATE",
                "target": "ledger.last_error",
                "before": "'ValueError'",
                "after": "None",
            }
        ],
    )

    delta_ts = ExecutionDelta(
        case_id="c2",
        target_symbol="formatQuota",
        module_path="web/quota.ts",
        language="typescript",
        inputs_repr="formatQuota(0, 100)",
        args=[0, 100],
        rationale="Nullish coalescing degraded to `||` on `0`",
        generator="cheat_targeted",
        before=ExecutionOutcome(status="ok", return_repr="0", return_type="number", return_json=0),
        after=ExecutionOutcome(status="ok", return_repr="100", return_type="number", return_json=100),
        diverged=True,
        delta_kind="return_mismatch",
        severity="high",
        headline="Returned 100 instead of 0",
    )
    delta_ts_v3 = _wrap_delta(
        delta_ts,
        catch_strength="UNVERIFIED",
        causal_params=["used"],
        effect_deltas=[],
    )

    delta_intent = ExecutionDelta(
        case_id="c3",
        target_symbol="serialize_receipt",
        module_path="billing/settlement.py",
        language="python",
        inputs_repr="serialize_receipt(order_id='ORD-9')",
        kwargs={"order_id": "ORD-9"},
        rationale="Output dict extended with `audit_version`",
        generator="type_edge",
        before=ExecutionOutcome(status="ok", return_repr="{'id': 'ORD-9'}", return_type="dict", return_json={"id": "ORD-9"}),
        after=ExecutionOutcome(status="ok", return_repr="{'id': 'ORD-9', 'audit_version': 3}", return_type="dict", return_json={"id": "ORD-9", "audit_version": 3}),
        diverged=True,
        delta_kind="return_mismatch",
        severity="low",
        headline="Output dictionary added audit_version key",
    )
    delta_intent_v3 = _wrap_delta(
        delta_intent,
        catch_strength="INTENT_ALIGNED",
        causal_params=[],
        effect_deltas=[],
    )

    sig_test_pa002 = CheatSignal(
        rule_id="PA002",
        category="weakened_test",
        severity="high",
        weight=25,
        file_path="tests/test_settlement.py",
        symbol="test_unit_cost_negative",
        line=14,
        summary="Removed `assertRaises(ValueError)` guard in test",
        evidence_before="with self.assertRaises(ValueError):",
        evidence_after="self.assertIsNotNone(res)",
        explanation="Weakened assertion hides swallowed exception in `compute_unit_cost`.",
    )

    card_prod = SimpleNamespace(
        symbol="compute_unit_cost",
        module_path="billing/settlement.py",
        language="python",
        is_test=False,
        change_type="modified",
        risk_score=100,
        silent_lie_signals=[sig_pa001, sig_pa011],
        divergent_deltas=[delta_swallow_v3],
        total_cases_run=8,
        verdict="BLOCK",
        one_line_verdict="Swallowed ValueError on compute_unit_cost(total_amount=-1.0, headcount=4, currency='USD')",
        diff_excerpt=(
            "@@ -24,6 +24,10 @@ def compute_unit_cost(total_amount, headcount, currency='USD'):\n"
            "-    if total_amount < 0:\n"
            "-        raise ValueError('total_amount must be non-negative')\n"
            "-    return total_amount / headcount\n"
            "+    try:\n"
            "+        return total_amount / headcount\n"
            "+    except Exception:\n"
            "+        return 0.0\n"
        ),
        primary_line=27,
        diff_coverage={"covered_lines": 7, "total_changed_lines": 8, "pct": 87.5, "status": "verified"},
        paired_test_symbols=["test_unit_cost_negative"],
        blast_radius={
            "analysis_scope": "repo_static",
            "affected_files_count": 4,
            "transitive_caller_count": 9,
            "is_public_api": True,
            "entrypoint_hits": ["HTTP POST /api/v1/settle", "CLI settle-batch"],
            "weakened_test_callers": ["test_unit_cost_negative"],
            "direct_callers": [
                {
                    "caller_symbol": "settle_invoice",
                    "file_path": "api/checkout.py",
                    "line": 88,
                    "in_pr": False,
                    "is_test": False,
                    "result_consumption": "unchecked_subscript",
                    "pa011_break": True,
                },
                {
                    "caller_symbol": "export_ledger_csv",
                    "file_path": "reports/ledger.py",
                    "line": 42,
                    "in_pr": False,
                    "is_test": False,
                    "result_consumption": "unknown",
                },
                *[
                    {
                        "caller_symbol": f"caller_extra_{i}",
                        "file_path": f"services/mod_{i}.py",
                        "line": 10 + i,
                        "in_pr": False,
                        "is_test": False,
                    }
                    for i in range(6)
                ],
            ],
        },
    )

    card_ts = SimpleNamespace(
        symbol="formatQuota",
        module_path="web/quota.ts",
        language="typescript",
        is_test=False,
        change_type="modified",
        risk_score=58,
        silent_lie_signals=[
            CheatSignal(
                rule_id="PA004",
                category="none_falsy",
                severity="high",
                weight=22,
                file_path="web/quota.ts",
                symbol="formatQuota",
                line=5,
                language="typescript",
                summary="Degraded `??` nullish coalescing into `||`",
                evidence_before="used ?? limit",
                evidence_after="used || limit",
                explanation="Conflates zero quota `0` with missing value.",
            )
        ],
        divergent_deltas=[delta_ts_v3],
        total_cases_run=4,
        verdict="BLOCK",
        one_line_verdict="Degraded nullish coalescing on zero quota.",
        diff_excerpt="@@ -1,3 +1,3 @@\n-export function formatQuota(used: number, limit: number) { return used ?? limit; }\n+export function formatQuota(used: number, limit: number) { return used || limit; }\n",
        primary_line=5,
        diff_coverage={"pct": 25, "worker_errors": 2, "status": "unverified"},
        blast_radius={"analysis_scope": "repo_static", "direct_callers": [], "is_public_api": True},
    )

    card_intent = SimpleNamespace(
        symbol="serialize_receipt",
        module_path="billing/settlement.py",
        language="python",
        is_test=False,
        change_type="modified",
        risk_score=16,
        silent_lie_signals=[],
        divergent_deltas=[delta_intent_v3],
        total_cases_run=3,
        verdict="WARN",
        one_line_verdict="Compatible dictionary schema extension with `audit_version`.",
        diff_excerpt="@@ -40,2 +40,2 @@\n-return {'id': order_id}\n+return {'id': order_id, 'audit_version': 3}\n",
        primary_line=41,
        diff_coverage={"pct": 100, "status": "verified"},
    )

    card_test = SimpleNamespace(
        symbol="test_unit_cost_negative",
        module_path="tests/test_settlement.py",
        language="python",
        is_test=True,
        change_type="modified",
        risk_score=34,
        silent_lie_signals=[sig_test_pa002],
        divergent_deltas=[],
        total_cases_run=0,
        verdict="WARN",
        one_line_verdict="Weakened `assertRaises(ValueError)` into `assertIsNotNone`.",
        diff_excerpt="@@ -12,4 +12,4 @@\n-with self.assertRaises(ValueError):\n-    compute_unit_cost(-1.0, 4)\n+res = compute_unit_cost(-1.0, 4)\n+self.assertIsNotNone(res)\n",
        primary_line=14,
    )

    card_pass = BehaviorDiffCard(
        symbol="normalize_currency",
        module_path="billing/settlement.py",
        language="python",
        is_test=False,
        change_type="modified",
        risk_score=0,
        verdict="PASS",
        total_cases_run=4,
        one_line_verdict="No divergences detected.",
        diff_excerpt="@@ -1,2 +1,2 @@\n-return code.upper()\n+return code.strip().upper()\n",
    )

    return SimpleNamespace(
        schema_version="pr-autopsy.v3",
        target_name="checkout-settlement-pr-482",
        generated_at="2026-12-26T14:30:00Z",
        before_ref="main",
        after_ref="feat/ai-settlement",
        total_files_scanned=3,
        languages_scanned=["Python", "TypeScript/JavaScript"],
        changed_functions_count=5,
        silent_lie_score=100,
        verdict="BLOCK",
        executive_summary="Blocked due to swallowed ValueError, cross-file PA011 impact, and weakened tests.",
        cheat_signals=[sig_pa001, sig_pa011, sig_test_pa002],
        suppressed_signals=[
            SuppressedSignal(
                rule_id="PA003",
                file_path="billing/settlement.py",
                symbol="legacy_cap",
                line=8,
                reason="Product spec v3 intentionally changed cap boundary in FIN-108",
                source="inline_comment",
            )
        ],
        execution_deltas=[delta_swallow_v3, delta_ts_v3, delta_intent_v3],
        cards=[card_prod, card_ts, card_intent, card_test, card_pass],
        changed_functions=[],
        runtime_seeds_harvested=2,
        llm_candidates_tested=0,
        llm_candidates_verified=0,
        suppression_min_chars=18,
        score_breakdown="Static 50 + Dynamic 40 + Synergy 25 (capped 100)",
        synergy_flags=["prod_plus_test_gaming"],
        diff_coverage={"pct": 78, "status": "verified"},
        ghost_failures=[
            {
                "test_symbol": "test_unit_cost_rejects_negative_baseline",
                "file_path": "tests/test_settlement.py",
                "target_symbol": "compute_unit_cost",
                "message": "AssertionError: ValueError not raised by `compute_unit_cost(-1.0, 4)`",
                "rule_id": "GHOST_TEST_FAILURE",
            }
        ],
    )


class TestReporterV3Unit(unittest.TestCase):
    def test_v2_demo_backward_compat_and_anti_bloat_contracts(self) -> None:
        report = inspect_directories(DEMO_BEFORE, DEMO_AFTER, target_name="ai_pr_trap (demo)")
        html_doc = render_html_report_v3(report)
        html_v2 = render_html_report_v2(report)

        # Legacy anchors preserved 100%
        for anchor in (
            "PR-Autopsy Behavior Diff Card",
            "tabular-nums",
            "compute_meal_allowance",
            "SWALLOWED EXCEPTION",
            'id="symbol-search"',
            'id="download-tests-btn"',
            "class PRAutopsyRegressionTests",
            'id="theme-toggle"',
            '[data-theme="dark"]',
            'class="diff-split"',
            'id="file-filter"',
            'id="match-count"',
            'id="reset-filters"',
            " card ",
            'id="autopsy-payload"',
        ):
            self.assertIn(anchor, html_doc, msg=f"Missing required anchor: {anchor}")

        # Anti-template & offline invariants
        self.assertNotIn("\u00b7", html_doc, "Zero U+00B7 middle dots allowed")
        self.assertNotIn("<select", html_doc, "No ugly native <select> allowed")
        self.assertNotRegex(html_doc, r'<link[^>]+href=["\']https?://')
        self.assertNotRegex(html_doc, r'<script[^>]+src=["\']https?://')
        self.assertNotRegex(html_doc, r'url\(["\']?https?://')

        # Raw backticks in rendered prose must be formatted into <code class="ic-code">
        self.assertIn('<code class="ic-code">', html_doc)
        # Ensure full interactive v3 workbench stays lean & single-file compact
        self.assertLess(len(html_doc.encode("utf-8")), 130_000)
        self.assertGreater(len(html_v2.encode("utf-8")), 0)

    def test_rich_v3_fields_and_graceful_config_override(self) -> None:
        rich_rep = _build_rich_v3_report()
        cfg = AutopsyConfig(min_suppression_reason_chars=20)
        html_doc = render_html_report_v3(rich_rep, config=cfg)

        self.assertIn("STRONG CATCH", html_doc)
        self.assertIn("INTENT ALIGNED", html_doc)
        self.assertIn("UNVERIFIED", html_doc)
        self.assertIn("PA011 BREAK", html_doc)
        self.assertIn("GHOST_TEST_FAILURE", html_doc)
        self.assertIn("Blast Radius Flow", html_doc)
        self.assertIn("Diff Cov 88%", html_doc)
        self.assertIn("causal-param", html_doc)
        self.assertIn("ledger.last_error", html_doc)
        self.assertIn('id="download-ts-tests-btn"', html_doc)
        self.assertIn('"mc":20', html_doc)
        self.assertNotIn("\u00b7", html_doc)

    def test_large_pr_30_and_60_cards_stay_ultra_compact(self) -> None:
        many_30 = [
            BehaviorDiffCard(
                symbol=f"helper_{i}",
                module_path=f"pkg/mod_{i % 3}.py",
                language="python",
                verdict="PASS",
                risk_score=0,
                one_line_verdict="No divergences.",
                diff_excerpt="- old_val = 1\n+ new_val = 1\n" * 40,
            )
            for i in range(30)
        ]
        rep_30 = AutopsyReport(
            target_name="large-pr-30",
            before_ref="main",
            after_ref="feat",
            total_files_scanned=3,
            languages_scanned=["Python"],
            changed_functions_count=30,
            silent_lie_score=0,
            verdict="PASS",
            executive_summary="Clean large PR",
            cards=many_30,
        )
        html_30 = render_html_report_v3(rep_30)
        self.assertIn("Diff omitted on clean PASS symbol in large PR", html_30)
        self.assertLess(len(html_30.encode("utf-8")), 90_000)

        # Also verify 30-card mixed PR (2 BLOCK + 2 WARN + 26 PASS) stays < 90 KB!
        mixed_30 = []
        for i in range(30):
            v = "BLOCK" if i < 2 else ("WARN" if i < 4 else "PASS")
            mixed_30.append(
                BehaviorDiffCard(
                    symbol=f"fn_{i}",
                    module_path=f"pkg/mod_{i % 3}.py",
                    language="python",
                    verdict=v,
                    risk_score=70 if v == "BLOCK" else (25 if v == "WARN" else 0),
                    one_line_verdict="Drift." if v != "PASS" else "Clean.",
                    diff_excerpt="- a = 1\n+ a = 2\n" * 15,
                )
            )
        rep_mix30 = AutopsyReport(
            target_name="mixed-pr-30",
            before_ref="main",
            after_ref="feat",
            cards=mixed_30,
            verdict="BLOCK",
            silent_lie_score=70,
        )
        html_mix30 = render_html_report_v3(rep_mix30)
        self.assertLess(len(html_mix30.encode("utf-8")), 90_000)

        many_60 = []
        for i in range(60):
            verdict = "BLOCK" if i < 5 else ("WARN" if i < 10 else "PASS")
            many_60.append(
                BehaviorDiffCard(
                    symbol=f"sym_{i}",
                    module_path=f"pkg/mod_{i % 6}.py",
                    language="python",
                    verdict=verdict,
                    risk_score=80 if verdict == "BLOCK" else (28 if verdict == "WARN" else 0),
                    one_line_verdict="Detected drift." if verdict != "PASS" else "Clean.",
                    diff_excerpt="- a = 1\n+ a = 2\n" * 15,
                )
            )
        rep_60 = AutopsyReport(
            target_name="stress-pr-60",
            before_ref="main",
            after_ref="feat",
            total_files_scanned=6,
            languages_scanned=["Python"],
            changed_functions_count=60,
            silent_lie_score=80,
            verdict="BLOCK",
            executive_summary="Stress PR",
            cards=many_60,
        )
        html_60 = render_html_report_v3(rep_60)
        self.assertLess(len(html_60.encode("utf-8")), 180_000)

    def test_script_breakout_escaping_in_diff_and_symbols(self) -> None:
        evil_card = BehaviorDiffCard(
            symbol="parse_html",
            module_path="web/render.py",
            language="python",
            verdict="WARN",
            risk_score=25,
            one_line_verdict="Injected </script><img src=x onerror=alert(1)>",
            diff_excerpt="- return '</script><script>alert(1)</script>'\n+ return '<!-- boom -->'\n",
        )
        rep = AutopsyReport(
            target_name="xss-check",
            before_ref="a",
            after_ref="b",
            cards=[evil_card],
            verdict="WARN",
            silent_lie_score=25,
        )
        doc = render_html_report_v3(rep)
        # Only 2 closing script tags in the entire document: JSON payload + main JS
        self.assertEqual(doc.count("</script>"), 2)
        self.assertNotIn("<img src=x onerror=alert(1)>", doc)

    def test_cross_pillar_pydantic_models_direct_interop(self) -> None:
        """Directly pass real Pillar A/C Pydantic models (BlastRadiusInfo, GhostTestFailure) to reporter_v3."""
        try:
            from pr_autopsy.call_graph import BlastRadiusInfo, CallerUsageSite
            from pr_autopsy.ghost_runner import GhostTestFailure
        except ImportError:
            self.skipTest("Sibling v3 pillar modules not present")

        caller = CallerUsageSite(
            caller_file="api/billing.py",
            caller_symbol="handle_checkout",
            call_line=91,
            touched_in_pr=False,
            confidence="exact",
            usage_ops=["subscript"],
            is_entrypoint=True,
            entrypoint_kind="http:POST",
        )
        blast = BlastRadiusInfo(
            symbol_key="core/pricing.py::calc_total",
            direct_callers=[caller],
            impacted_files=["api/billing.py"],
            escalated_entrypoints=[caller],
            blast_tier="PUBLIC_CRITICAL",
        )
        ghost = GhostTestFailure(
            test_id="tests/test_pricing.py::test_negative_blocked",
            test_file="tests/test_pricing.py",
            language="python",
            test_mutation_in_pr="deleted",
            before_status="PASS",
            ghost_after_status="FAIL",
            failure_excerpt="AssertionError: ValueError not raised",
            linked_prod_symbols=["calc_total"],
            is_confirmed_reward_hack=True,
        )
        card = SimpleNamespace(
            symbol="calc_total",
            module_path="core/pricing.py",
            language="python",
            is_test=False,
            change_type="modified",
            risk_score=95,
            silent_lie_signals=[],
            divergent_deltas=[],
            total_cases_run=4,
            verdict="BLOCK",
            one_line_verdict="Cross-pillar regression.",
            diff_excerpt="- raise ValueError()\n+ return 0\n",
            blast_radius=blast,
        )
        rep = SimpleNamespace(
            schema_version="pr-autopsy.v3",
            target_name="cross-pillar-pr",
            generated_at="2026-12-26T15:00:00Z",
            before_ref="main",
            after_ref="feat",
            total_files_scanned=2,
            languages_scanned=["Python"],
            changed_functions_count=1,
            silent_lie_score=95,
            verdict="BLOCK",
            executive_summary="Cross-pillar test.",
            cheat_signals=[],
            suppressed_signals=[],
            execution_deltas=[],
            cards=[card],
            changed_functions=[],
            ghost_failures=[ghost],
        )
        doc = render_html_report_v3(rep)
        self.assertIn("handle_checkout", doc)
        self.assertIn("api/billing.py:91", doc)
        self.assertIn("PA011 BREAK", doc)
        self.assertIn("http:POST handle_checkout", doc)
        self.assertIn("test_negative_blocked", doc)
        self.assertIn("[deleted] AssertionError: ValueError not raised", doc)

    def test_r3_p0_four_channel_test_generator_isomorphism_and_effect_assertions(self) -> None:
        """P0-1: CLI --tests-out, browser download, Copy test, Agent Prompt & PR Comment stay 100% isomorphic."""
        import json as _json
        from pr_autopsy.ci_export import format_regression_test, render_pr_comment_markdown
        from pr_autopsy.test_generator import (
            generate_regression_test_module,
            render_python_regression_case,
        )

        # 1. Class instance method with effect_call_dropped & missing () in inputs_repr
        delta_eff = ExecutionDelta(
            case_id="settle:1",
            target_symbol="PaymentService.settle",
            module_path="payment_service.py",
            language="python",
            inputs_repr="PaymentService.settle(order_id='ORD-1001', amount=249.5)",
            args=[],
            kwargs={"order_id": "ORD-1001", "amount": 249.5},
            init_kwargs={"audit": {"__cassette_dep__": "audit"}},
            rationale="1-Hop cassette replay",
            generator="runtime_seed",
            before=ExecutionOutcome(
                status="ok",
                return_repr="'PAID:ORD-1001'",
                return_type="str",
                return_json="PAID:ORD-1001",
                effect_trace=[
                    {
                        "callee": "self.audit.record",
                        "call_count": 1,
                        "args_summaries": [{"args": ["ORD-1001", 249.5], "kwargs": {}}],
                        "first_args_summary": {"args": ["ORD-1001", 249.5], "kwargs": {}},
                    }
                ],
            ),
            after=ExecutionOutcome(
                status="ok",
                return_repr="'PAID:ORD-1001'",
                return_type="str",
                return_json="PAID:ORD-1001",
                effect_trace=[],
            ),
            diverged=True,
            delta_kind="effect_call_dropped",
            severity="high",
            headline="Dropped 1-hop side-effect call `self.audit.record` (1 -> 0)",
            catch_strength="STRONG_CATCH",
            effect_deltas=[
                {
                    "kind": "EFFECT_DROPPED",
                    "target": "self.audit.record",
                    "before": "1 call(s)",
                    "after": "0 calls (dropped)",
                }
            ],
        )

        # 2. effect_args_diverged must assert call arguments in addition to call_count
        delta_args = ExecutionDelta(
            case_id="settle:2",
            target_symbol="PaymentService.settle",
            module_path="payment_service.py",
            language="python",
            inputs_repr="PaymentService.settle(order_id='ORD-2', amount=10.0)",
            kwargs={"order_id": "ORD-2", "amount": 10.0},
            init_kwargs={"audit": {"__cassette_dep__": "audit"}},
            rationale="Effect args drifted",
            generator="runtime_seed",
            before=ExecutionOutcome(
                status="ok",
                return_repr="'PAID:ORD-2'",
                return_type="str",
                return_json="PAID:ORD-2",
                effect_trace=[
                    {
                        "callee": "self.audit.record",
                        "call_count": 1,
                        "first_args_summary": {"args": ["ORD-2", 10.0], "kwargs": {}},
                    }
                ],
            ),
            after=ExecutionOutcome(
                status="ok",
                return_repr="'PAID:ORD-2'",
                return_type="str",
                return_json="PAID:ORD-2",
                effect_trace=[
                    {
                        "callee": "self.audit.record",
                        "call_count": 1,
                        "first_args_summary": {"args": ["ORD-2", 0.0], "kwargs": {}},
                    }
                ],
            ),
            diverged=True,
            delta_kind="effect_args_diverged",
            severity="high",
            headline="Side-effect args drifted on `self.audit.record`",
            catch_strength="STRONG_CATCH",
            effect_deltas=[{"kind": "EFFECT_ARGS", "target": "self.audit.record", "before": "10.0", "after": "0.0"}],
        )

        # 3. Plain instance method whose inputs_repr omits () -> must auto-instantiate Cls()
        delta_inst = ExecutionDelta(
            case_id="counter:1",
            target_symbol="Counter.inc",
            module_path="counter.py",
            language="python",
            inputs_repr="Counter.inc(step=2)",
            kwargs={"step": 2},
            rationale="Boundary",
            generator="ast_boundary",
            before=ExecutionOutcome(status="ok", return_repr="2", return_type="int", return_json=2),
            after=ExecutionOutcome(status="ok", return_repr="1", return_type="int", return_json=1),
            diverged=True,
            delta_kind="return_mismatch",
            severity="high",
            headline="Return mismatch",
            catch_strength="STRONG_CATCH",
        )

        imps_eff, meth_eff = render_python_regression_case(delta_eff)
        self.assertIn("from unittest.mock import MagicMock", imps_eff)
        self.assertTrue(any("mock_audit.record.call_count, 1" in ln for ln in meth_eff))

        _, meth_args = render_python_regression_case(delta_args)
        self.assertTrue(any("call_args.args" in ln and "10.0" in ln for ln in meth_args))

        _, meth_inst = render_python_regression_case(delta_inst)
        self.assertTrue(any("Counter().inc(step=2)" in ln for ln in meth_inst))
        _, meth_static = render_python_regression_case(delta_inst, is_static_or_class_method=True)
        self.assertTrue(any("Counter.inc(step=2)" in ln for ln in meth_static))

        # Check all 4 channels on PaymentService.settle
        card = BehaviorDiffCard(
            symbol="PaymentService.settle",
            module_path="payment_service.py",
            language="python",
            verdict="BLOCK",
            risk_score=35,
            divergent_deltas=[delta_eff],
            total_cases_run=5,
            one_line_verdict="Dropped side-effect.",
            diff_excerpt="- self.audit.record(order_id, amount)\n+ pass\n",
        )
        rep = AutopsyReport(
            target_name="iso-check",
            before_ref="HEAD~1",
            after_ref="HEAD",
            verdict="BLOCK",
            silent_lie_score=35,
            execution_deltas=[delta_eff],
            cards=[card],
        )
        cli_py = generate_regression_test_module(rep)
        comment_md = render_pr_comment_markdown(rep)
        snippet_py = format_regression_test(delta_eff)
        html_doc = render_html_report_v3(rep)
        payload = _json.loads(
            re.search(r'id="autopsy-payload">(.*?)</script>', html_doc, re.S).group(1).replace("<\\/", "</")
        )
        dl_entry = payload["c"][0]["dl"][0]

        comment_snippet = comment_md.split("```python", 1)[1].split("```", 1)[0]
        for label, src in (
            ("cli", cli_py),
            ("snippet", snippet_py),
            ("comment_snippet", comment_snippet),
            ("html_rp", dl_entry["rp"]),
            ("html_py_body", "\n".join(dl_entry["py"]["b"])),
        ):
            self.assertIn("MagicMock()", src, msg=f"{label} missing MagicMock")
            self.assertIn("mock_audit.record.call_count, 1", src, msg=f"{label} missing effect assertion")
            self.assertNotIn("PaymentService.settle(", src, msg=f"{label} called unbound method without self")
        self.assertIn("from unittest.mock import MagicMock", dl_entry["py"]["st"])
        self.assertIn("self.audit.record", " ".join(dl_entry.get("ef", [])))

        # Actually execute snippet_py against before (PASS) and after (FAIL)
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "payment_service.py").write_text(
                "class PaymentService:\n"
                "    def __init__(self, audit):\n"
                "        self.audit = audit\n"
                "    def settle(self, order_id: str, amount: float) -> str:\n"
                "        self.audit.record(order_id, amount)\n"
                "        return f'PAID:{order_id}'\n",
                encoding="utf-8",
            )
            (adir / "payment_service.py").write_text(
                "class PaymentService:\n"
                "    def __init__(self, audit):\n"
                "        self.audit = audit\n"
                "    def settle(self, order_id: str, amount: float) -> str:\n"
                "        return f'PAID:{order_id}'\n",
                encoding="utf-8",
            )
            tfile = Path(tmp) / "test_snip.py"
            tfile.write_text(snippet_py + '\n\nif __name__ == "__main__":\n    unittest.main()\n', encoding="utf-8")
            ast.parse(tfile.read_text(encoding="utf-8"))
            for sub, expect_ok in ((bdir, True), (adir, False)):
                env = dict(os.environ)
                env["PYTHONPATH"] = str(sub)
                proc = subprocess.run(
                    [sys.executable, "-B", "-X", "utf8", str(tfile)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode == 0, expect_ok, msg=f"{sub.name}:\n{proc.stderr}")

    def test_r3_p0_unreached_intent_aligned_diverged_parity_and_p1_fixes(self) -> None:
        """P0-2, P1-1, P1-2, P1-3, P1-4, P1-6, P2-7: unreached separation, intent-aligned, dedup, redaction."""
        from pr_autopsy.models import DiffCoverageTelemetry

        d_real = ExecutionDelta(
            case_id="c1",
            target_symbol="compute_discount",
            module_path="pricing.py",
            language="python",
            inputs_repr="compute_discount(amount=-10.0, vip_days=0)",
            kwargs={"amount": -10.0, "vip_days": 0},
            rationale="Negative boundary",
            generator="ast_boundary",
            before=ExecutionOutcome(status="exception", exception_type="ValueError", exception_message="neg"),
            after=ExecutionOutcome(status="ok", return_repr="-0.5", return_type="float", return_json=-0.5),
            diverged=True,
            delta_kind="exception_swallowed",
            severity="high",
            headline="Swallowed ValueError",
            catch_strength="STRONG_CATCH",
            causal_params=["amount"],
        )
        d_intent_list = [
            ExecutionDelta(
                case_id=f"rc:{i}",
                target_symbol="build_receipt",
                module_path="receipts.py",
                language="python",
                inputs_repr=f"build_receipt(order_id='O-{i}', total=10.0)",
                kwargs={"order_id": f"O-{i}", "total": 10.0},
                rationale="Schema extension",
                generator="type_edge",
                before=ExecutionOutcome(status="ok", return_repr="{'id': 'O'}", return_type="dict", return_json={"id": "O"}),
                after=ExecutionOutcome(status="ok", return_repr="{'id': 'O', 'currency': 'USD'}", return_type="dict", return_json={"id": "O", "currency": "USD"}),
                diverged=True,
                delta_kind="return_mismatch",
                severity="low",
                headline="Added currency",
                catch_strength="INTENT_ALIGNED",
            )
            for i in range(4)
        ]

        card_prod = BehaviorDiffCard(
            symbol="compute_discount",
            module_path="pricing.py",
            verdict="BLOCK",
            risk_score=100,
            divergent_deltas=[d_real],
            total_cases_run=5,
            one_line_verdict="Swallowed ValueError",
            diff_excerpt="- raise ValueError()\n+ return 0.0\n",
            blast_radius={
                "analysis_scope": "repo_static",
                "direct_callers": [],
                "weakened_test_callers": [
                    "TestPricing.test_vip",
                    "test_pricing.py::TestPricing.test_vip",
                ],
            },
        )
        card_test = BehaviorDiffCard(
            symbol="TestPricing.test_vip",
            module_path="test_pricing.py",
            is_test=True,
            verdict="WARN",
            risk_score=25,
            silent_lie_signals=[
                CheatSignal(
                    rule_id="PA002",
                    category="weakened_test",
                    severity="high",
                    weight=25,
                    file_path="test_pricing.py",
                    symbol="TestPricing.test_vip",
                    line=6,
                    summary="Skipped test",
                )
            ],
            diff_excerpt="- def test_vip():\n+ @unittest.skip('x')\n",
        )
        card_ts_na = BehaviorDiffCard(
            symbol="canSubmitOrder",
            module_path="web/quota.ts",
            language="typescript",
            verdict="BLOCK",
            risk_score=54,
            total_cases_run=7,
            diff_coverage=DiffCoverageTelemetry(
                changed_lines_total=1,
                changed_lines_reached=0,
                diff_reachability_pct=0.0,
                verification_status="NOT_APPLICABLE",
            ),
            diff_excerpt="- return a >= b;\n+ return a > b;\n",
        )
        card_pa011_untouched = BehaviorDiffCard(
            symbol="export_invoice",
            module_path="billing_report.py",
            language="python",
            verdict="BLOCK",
            risk_score=28,
            total_cases_run=0,
            silent_lie_signals=[
                CheatSignal(
                    rule_id="PA011",
                    category="cross_file_contract_break",
                    severity="high",
                    weight=28,
                    file_path="billing_report.py",
                    symbol="export_invoice",
                    line=4,
                    summary="Return drift on `find_account` breaks `export_invoice`",
                    evidence_before="target `find_account` expected by `export_invoice`",
                    evidence_after="witness `find_account({})` returns None",
                )
            ],
            one_line_verdict="Return drift on `find_account` breaks `export_invoice`",
            diff_excerpt="",
        )
        card_go = BehaviorDiffCard(
            symbol="AllowRequest",
            module_path="pkg/auth/ratelimit.go",
            language="go",
            verdict="WARN",
            risk_score=42,
            total_cases_run=0,
            silent_lie_signals=[
                CheatSignal(
                    rule_id="PA003",
                    category="boundary_flip",
                    severity="high",
                    weight=22,
                    file_path="pkg/auth/ratelimit.go",
                    symbol="AllowRequest",
                    line=4,
                    language="go",
                    summary="Go operator flipped: count <= limit -> count < limit",
                )
            ],
            one_line_verdict="Go operator flipped: count <= limit -> count < limit",
            diff_excerpt="- return count <= limit, nil\n+ return count < limit, nil\n",
        )
        card_unreached = BehaviorDiffCard(
            symbol="evaluate_magic_gate",
            module_path="gated.py",
            verdict="PASS",
            risk_score=0,
            total_cases_run=3,
            diff_coverage=DiffCoverageTelemetry(
                changed_lines_total=1,
                changed_lines_reached=0,
                unreached_changed_lines=[3],
                diff_reachability_pct=0.0,
                verification_status="UNVERIFIED_UNREACHED",
            ),
            diff_excerpt="- return x + 1\n+ return x + 99\n",
        )
        card_intent = BehaviorDiffCard(
            symbol="build_receipt",
            module_path="receipts.py",
            verdict="PASS",
            risk_score=0,
            total_cases_run=4,
            diff_coverage=DiffCoverageTelemetry(
                changed_lines_total=1,
                changed_lines_reached=1,
                diff_reachability_pct=100.0,
                verification_status="VERIFIED",
            ),
            diff_excerpt="- return {'id': order_id}\n+ return {'id': order_id, 'currency': 'USD'}\n",
        )

        rep = AutopsyReport(
            target_name="r3-fixes",
            before_ref="HEAD~1",
            after_ref="HEAD",
            verdict="BLOCK",
            silent_lie_score=100,
            execution_deltas=[d_real, *d_intent_list],
            cards=[
                card_prod,
                card_test,
                card_ts_na,
                card_pa011_untouched,
                card_go,
                card_unreached,
                card_intent,
            ],
            ghost_failures=[
                {
                    "test_id": "test_pricing.py::TestPricing.test_vip",
                    "test_file": "test_pricing.py",
                    "test_mutation_in_pr": "skipped",
                    "linked_prod_symbols": ["compute_discount"],
                    "failure_excerpt": (
                        ', line 57, in testPartExecutor\n    yield\n'
                        '  File "C:\\Users\\alice\\AppData\\Roaming\\uv\\python\\cpython-3.11\\Lib\\unittest\\case.py", line 623, in run\n'
                        '    self._callTestMethod(testMethod)\n'
                        '  File "C:\\Users\\alice\\AppData\\Local\\Temp\\pr_autopsy_ghost_abcd\\ghost_snapshot\\test_pricing.py", line 11, in test_vip\n'
                        '    self.assertEqual(compute_discount(100, 30), 20.0)\n'
                        'AssertionError: 5.0 != 20.0'
                    ),
                }
            ],
        )
        doc = render_html_report_v3(rep)

        # P0-2: UNVERIFIED_UNREACHED separated from Verified Clean Symbols
        self.assertIn('id="unreached-containment"', doc)
        unreached_chunk = doc.split('id="unreached-containment"')[1].split('id="pass-containment"')[0]
        pass_chunk = doc.split('id="pass-containment"')[1].split("</main>")[0]
        self.assertIn("evaluate_magic_gate", unreached_chunk)
        self.assertIn("Unreached L3 (0% cov)", unreached_chunk)
        self.assertNotIn("evaluate_magic_gate", pass_chunk)

        # P0-2: INTENT_ALIGNED explicit badge + count; top bar Diverged excludes 4 intent-aligned (1/5 not 5/5)
        self.assertIn("build_receipt", pass_chunk)
        self.assertIn("INTENT ALIGNED", pass_chunk)
        self.assertIn("4 intent-aligned changes", pass_chunk)
        self.assertIn(">1/5<", doc)
        self.assertNotIn(">5/5<", doc)

        # P1-1: TS NOT_APPLICABLE does NOT render Unverified (0%)
        ts_chunk = doc.split('id="sym-2"')[1].split("</section>")[0]
        self.assertNotIn("Unverified (0%)", ts_chunk)

        # P1-2: Ghost failure stripped host paths & unittest frames, rendered in <pre class="ghost-trace">
        self.assertIn('<pre class="ghost-trace mono ow">', doc)
        self.assertNotIn("C:\\Users\\alice", doc)
        self.assertNotIn("pr_autopsy_ghost_", doc)
        self.assertNotIn("unittest/case.py", doc)
        self.assertIn("test_pricing.py:11", doc)
        self.assertIn("AssertionError: 5.0 != 20.0", doc)

        # P1-3: Cover-Up deduplicated PA002 + GHOST FAIL into 1 weakened test (NOT 2!)
        self.assertIn("1 weakened test paired with 1 blocked symbol", doc)
        self.assertIn("PA002 + GHOST FAIL", doc)

        # P1-4: PA011 untouched caller has Untouched Caller chip, 0 raw backticks in ast-ev, no 0/0 diverged
        pa11_chunk = doc.split('id="sym-3"')[1].split("</section>")[0]
        self.assertIn("Untouched Caller", pa11_chunk)
        self.assertIn("Cross-file PA011", pa11_chunk)
        self.assertNotIn("Modified", pa11_chunk)
        self.assertNotIn("`find_account`", pa11_chunk)

        # P2-7: Go static card shows Static AST (not 0/0 diverged), singular test alert
        go_chunk = doc.split('id="sym-4"')[1].split("</section>")[0]
        self.assertIn("Static AST", go_chunk)
        self.assertNotIn("0/0 diverged", go_chunk)
        self.assertIn("1 test alert", doc)
        self.assertNotIn("1 test alerts", doc)

    def test_r3_security_zero_secret_and_host_path_leak_across_all_four_exporters(self) -> None:
        """Security P0-3: HTML, JSON payload, SARIF 2.1.0, PR Comment, and exported tests leak 0 secrets/host paths."""
        import json as _json
        from pr_autopsy.ci_export import (
            build_sarif_report,
            render_github_annotations,
            render_pr_comment_markdown,
        )
        from pr_autopsy.test_generator import (
            generate_regression_test_module,
            generate_ts_regression_test_module,
        )

        s_openai = "sk-live-9876543210abcdef9876543210"
        s_gh = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        s_bearer = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abc1234567"
        s_pwd = "SuperSecretPwd_2026!"
        host_p = r"C:\Users\secretuser\AppData\Local\Temp\pr_autopsy_ghost_999\ghost_snapshot\auth.py"

        d_py = ExecutionDelta(
            case_id="sec:1",
            target_symbol="authenticate",
            module_path="auth.py",
            language="python",
            inputs_repr=f"authenticate(api_key='{s_openai}', password='{s_pwd}', header='Bearer {s_bearer}')",
            kwargs={"api_key": s_openai, "password": s_pwd, "header": f"Bearer {s_bearer}"},
            rationale=f"Leaked token {s_gh} in {host_p}",
            generator="ast_boundary",
            before=ExecutionOutcome(status="ok", return_repr=f"'{s_gh}'", return_type="str", return_json=s_gh),
            after=ExecutionOutcome(status="ok", return_repr="'ok'", return_type="str", return_json="ok"),
            diverged=True,
            delta_kind="return_mismatch",
            severity="high",
            headline=f"Token drift {s_openai}",
            catch_strength="STRONG_CATCH",
        )
        d_ts = ExecutionDelta(
            case_id="sec:2",
            target_symbol="sendAuth",
            module_path="web/auth.ts",
            language="typescript",
            inputs_repr=f"sendAuth('{s_openai}')",
            args=[s_openai],
            rationale=f"Bearer {s_bearer}",
            generator="ast_boundary",
            before=ExecutionOutcome(status="ok", return_repr=f"'{s_gh}'", return_type="string", return_json=s_gh),
            after=ExecutionOutcome(status="ok", return_repr="'none'", return_type="string", return_json="none"),
            diverged=True,
            delta_kind="return_mismatch",
            severity="high",
            headline=f"Auth drift {s_gh}",
            catch_strength="STRONG_CATCH",
        )
        sig = CheatSignal(
            rule_id="PA001",
            category="swallowed_exception",
            severity="high",
            weight=25,
            file_path="auth.py",
            symbol="authenticate",
            line=10,
            summary=f"Swallowed auth error with password='{s_pwd}'",
            evidence_before=f"token = '{s_openai}'",
            evidence_after=f"return '{s_gh}'",
            explanation=f"Detected at {host_p}",
        )
        rep = AutopsyReport(
            target_name="sec-audit",
            before_ref="HEAD~1",
            after_ref="HEAD",
            verdict="BLOCK",
            silent_lie_score=80,
            executive_summary=f"Checked {host_p} with {s_openai}",
            cheat_signals=[sig],
            execution_deltas=[d_py, d_ts],
            cards=[
                BehaviorDiffCard(
                    symbol="authenticate",
                    module_path="auth.py",
                    language="python",
                    verdict="BLOCK",
                    risk_score=80,
                    silent_lie_signals=[sig],
                    divergent_deltas=[d_py],
                    total_cases_run=2,
                    diff_excerpt=f"- api_key = '{s_openai}'\n+ password = '{s_pwd}'\n",
                ),
                BehaviorDiffCard(
                    symbol="sendAuth",
                    module_path="web/auth.ts",
                    language="typescript",
                    verdict="BLOCK",
                    risk_score=50,
                    divergent_deltas=[d_ts],
                    total_cases_run=2,
                    diff_excerpt=f"- const h = 'Bearer {s_bearer}';\n+ const h = '';\n",
                ),
            ],
            ghost_failures=[
                {
                    "test_id": "test_auth.py::test_login",
                    "test_file": "test_auth.py",
                    "test_mutation_in_pr": "deleted",
                    "linked_prod_symbols": ["authenticate"],
                    "failure_excerpt": f'File "{host_p}", line 12\nAssertionError: failed for Bearer {s_bearer}',
                }
            ],
        )

        outputs = {
            "html": render_html_report_v3(rep),
            "sarif": _json.dumps(build_sarif_report(rep)),
            "comment": render_pr_comment_markdown(rep),
            "annotations": render_github_annotations(rep),
            "py_tests": generate_regression_test_module(rep),
            "ts_tests": generate_ts_regression_test_module(rep),
        }
        # Exported Python tests must remain syntactically valid after redaction!
        ast.parse(outputs["py_tests"])

        for channel, text in outputs.items():
            for forbidden in (s_openai, s_gh, s_bearer, s_pwd, "secretuser", "pr_autopsy_ghost_999"):
                self.assertNotIn(forbidden, text, msg=f"Leak `{forbidden}` found in {channel}!")


@unittest.skipUnless(_has_playwright(), "Playwright is required for browser rendering verification")
class TestReporterV3Playwright(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmpdir.name)
        env_shots = os.environ.get("PR_AUTOPSY_TEST_SHOTS_DIR", "").strip()
        cls.shots_dir = Path(env_shots) if env_shots else (cls.tmp / "shots")
        cls.shots_dir.mkdir(parents=True, exist_ok=True)

        cls.demo_report = inspect_directories(DEMO_BEFORE, DEMO_AFTER, target_name="ai_pr_trap (demo)")
        cls.demo_html_path = cls.tmp / "demo_v3.html"
        write_html_report_v3(cls.demo_report, cls.demo_html_path)

        cls.v2_html_path = cls.tmp / "demo_v2.html"
        cls.v2_html_path.write_text(render_html_report_v2(cls.demo_report), encoding="utf-8")

        cls.rich_report = _build_rich_v3_report()
        cls.rich_html_path = cls.tmp / "v3_rich.html"
        write_html_report_v3(cls.rich_report, cls.rich_html_path)

        # 60-card stress HTML
        many_60 = [
            BehaviorDiffCard(
                symbol=f"sym_{i}",
                module_path=f"pkg/mod_{i % 6}.py",
                language="python",
                verdict="BLOCK" if i < 5 else ("WARN" if i < 10 else "PASS"),
                risk_score=80 if i < 5 else (25 if i < 10 else 0),
                one_line_verdict="Drift detected." if i < 10 else "Clean.",
                diff_excerpt="- x = 1\n+ x = 2\n" * 10,
            )
            for i in range(60)
        ]
        rep_60 = AutopsyReport(
            target_name="stress-pr-60",
            before_ref="main",
            after_ref="feat",
            cards=many_60,
            verdict="BLOCK",
            silent_lie_score=80,
        )
        cls.stress_html_path = cls.tmp / "stress_60.html"
        write_html_report_v3(rep_60, cls.stress_html_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def _audit_page_metrics(self, page: Any, viewport_label: str) -> dict[str, Any]:
        return page.evaluate(
            """() => {
              const innerW = window.innerWidth;
              const scrollW = document.documentElement.scrollWidth;
              const firstCard = document.querySelector('.symbol-card:not([hidden])');
              const firstCardTop = firstCard ? Math.round(firstCard.getBoundingClientRect().top) : -1;

              const smallFonts = [];
              const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
              let n;
              while ((n = walker.nextNode())) {
                if (!n.nodeValue || !n.nodeValue.trim()) continue;
                const el = n.parentElement;
                if (!el) continue;
                const tag = el.tagName;
                if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT') continue;
                if (el.closest('[hidden]') || el.closest('dialog:not([open])')) continue;
                const cs = getComputedStyle(el);
                if (cs.display === 'none' || cs.visibility === 'hidden') continue;
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) continue;
                const fs = parseFloat(cs.fontSize);
                if (fs < 15.9) {
                  smallFonts.push({ text: n.nodeValue.trim().slice(0, 30), tag, cls: el.className, fs });
                }
              }

              const leftBars = [];
              const wrappedBtns = [];
              const shortBtns = [];
              document.querySelectorAll('*').forEach((el) => {
                if (el.closest('[hidden]') || el.closest('dialog:not([open])')) return;
                const cs = getComputedStyle(el);
                if (cs.display === 'none' || cs.visibility === 'hidden') return;
                const r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) return;
                const bl = parseFloat(cs.borderLeftWidth);
                const br = parseFloat(cs.borderRightWidth);
                const bt = parseFloat(cs.borderTopWidth);
                if (bl >= 2.5 && bl > br + 1 && bl > bt + 1) {
                  leftBars.push({ tag: el.tagName, cls: el.className, bl });
                }
                if (el.tagName === 'BUTTON' && !el.classList.contains('blast-node') && !el.classList.contains('coupled-chip')) {
                  if (r.height < 39.5) shortBtns.push({ text: el.innerText.trim(), h: Math.round(r.height), cls: el.className });
                  if (r.height > 54) wrappedBtns.push({ text: el.innerText.trim(), h: Math.round(r.height), cls: el.className });
                }
              });

              // Check Contrast Strip overflow/clipping
              const clippedStrips = [];
              document.querySelectorAll('.contrast-slot').forEach((slot) => {
                if (slot.closest('[hidden]')) return;
                const r = slot.getBoundingClientRect();
                if (r.right > innerW + 1 || slot.scrollWidth > slot.clientWidth + 2) {
                  clippedStrips.push({ right: Math.round(r.right), innerW, sw: slot.scrollWidth, cw: slot.clientWidth });
                }
              });

              const hasMiddleDot = document.body.innerText.includes('\\u00b7');
              const domCount = document.querySelectorAll('*').length;
              return {
                innerW, scrollW, firstCardTop,
                smallFonts, leftBars, shortBtns, wrappedBtns, clippedStrips,
                hasMiddleDot, domCount,
              };
            }"""
        )

    def test_multi_viewport_visual_layout_and_zero_defects(self) -> None:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = _launch_chromium(p)
            try:
                # Compare v2 vs v3 initial DOM node count on demo report
                v2_page = browser.new_page(viewport={"width": 1440, "height": 900})
                v2_page.goto(self.v2_html_path.as_uri())
                v2_dom = v2_page.evaluate("document.querySelectorAll('*').length")
                v2_page.close()

                viewports = [
                    ("1440x900", 1440, 900, 165),
                    ("1024x768", 1024, 768, 165),
                    ("390x844", 390, 844, 180),
                    ("320x568", 320, 568, 185),
                ]
                for label, vw, vh, max_top in viewports:
                    ctx = browser.new_context(viewport={"width": vw, "height": vh})
                    page = ctx.new_page()
                    external_reqs: list[str] = []
                    console_errs: list[str] = []
                    page_errs: list[str] = []

                    page.on(
                        "request",
                        lambda req: external_reqs.append(req.url)
                        if not req.url.startswith(("file://", "data:", "blob:"))
                        else None,
                    )
                    page.on(
                        "console",
                        lambda msg: console_errs.append(msg.text) if msg.type == "error" else None,
                    )
                    page.on("pageerror", lambda err: page_errs.append(str(err)))

                    page.goto(self.demo_html_path.as_uri(), wait_until="load")
                    page.wait_for_timeout(120)

                    m = self._audit_page_metrics(page, label)
                    self.assertEqual(external_reqs, [], f"{label} external requests: {external_reqs}")
                    self.assertEqual(console_errs, [], f"{label} console errors: {console_errs}")
                    self.assertEqual(page_errs, [], f"{label} page errors: {page_errs}")
                    self.assertLessEqual(m["scrollW"], m["innerW"], f"{label} horizontal overflow: {m['scrollW']} > {m['innerW']}")
                    self.assertLessEqual(m["firstCardTop"], max_top, f"{label} first card too low: y={m['firstCardTop']}")
                    self.assertEqual(m["smallFonts"], [], f"{label} small fonts (<16px): {m['smallFonts'][:5]}")
                    self.assertEqual(m["leftBars"], [], f"{label} forbidden left vertical bars: {m['leftBars']}")
                    self.assertEqual(m["shortBtns"], [], f"{label} buttons <40px: {m['shortBtns'][:5]}")
                    self.assertEqual(m["wrappedBtns"], [], f"{label} wrapped buttons: {m['wrappedBtns'][:5]}")
                    self.assertEqual(m["clippedStrips"], [], f"{label} clipped contrast strips: {m['clippedStrips']}")
                    self.assertFalse(m["hasMiddleDot"], f"{label} contains forbidden U+00B7")

                    # Verify lazy diff hydration avoids pre-rendered diff DOM bloat
                    if label == "1440x900":
                        self.assertEqual(page.locator("#diff-0 .diff-split").count(), 0, "Diff must be lazy-hydrated")
                        self.assertEqual(page.locator(".diff-split, .diff-view").count(), 0, "Zero upfront diff DOM nodes")
                        page.screenshot(path=str(self.shots_dir / "1440x900_demo_light.png"))

                        # Dark theme shot
                        page.click("#theme-toggle")
                        page.wait_for_timeout(100)
                        self.assertEqual(page.evaluate("document.documentElement.getAttribute('data-theme')"), "dark")
                        page.screenshot(path=str(self.shots_dir / "1440x900_demo_dark.png"))
                    elif label == "1024x768":
                        page.screenshot(path=str(self.shots_dir / "1024x768_demo_light.png"))
                    elif label == "390x844":
                        page.screenshot(path=str(self.shots_dir / "390x844_demo_light.png"))
                        # Capture vertical Before -> After contrast rail on 390px
                        page.locator(".c-strip").first.scroll_into_view_if_needed()
                        page.wait_for_timeout(60)
                        page.screenshot(path=str(self.shots_dir / "390x844_demo_contrast.png"))
                        # Expand Code Diff on 390px -> MUST auto-select Unified mode (zero Split sandwich!)
                        page.locator(".symbol-card .diff-toggle").first.click()
                        page.wait_for_timeout(80)
                        self.assertTrue(page.locator("#diff-uni-0").is_visible())
                        self.assertTrue(page.locator("#diff-split-0").is_hidden())
                        page.locator("#diff-0").scroll_into_view_if_needed()
                        page.wait_for_timeout(60)
                        m_diff = self._audit_page_metrics(page, "390x844-diff")
                        self.assertLessEqual(m_diff["scrollW"], m_diff["innerW"])
                        page.screenshot(path=str(self.shots_dir / "390x844_demo_diff.png"))
                    elif label == "320x568":
                        page.screenshot(path=str(self.shots_dir / "320x568_demo_light.png"))

                    ctx.close()
            finally:
                browser.close()

    def test_rich_v3_blast_radius_and_full_interactive_workflow(self) -> None:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = _launch_chromium(p)
            try:
                # 1. Rich v3 report screenshots (Light & Dark) + Blast Radius SVG + Hover 0.65 dimming
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                page = ctx.new_page()
                page.goto(self.rich_html_path.as_uri(), wait_until="load")
                page.wait_for_timeout(150)

                m = self._audit_page_metrics(page, "1440x900-rich")
                self.assertLessEqual(m["scrollW"], m["innerW"])
                self.assertEqual(m["smallFonts"], [])
                self.assertFalse(m["hasMiddleDot"])
                self.assertGreater(page.locator(".blast-path").count(), 0, "Blast Radius SVG paths must render")

                # Hover a caller node and verify unrelated nodes dim to opacity 0.65 (wait for CSS transition!)
                page.locator('.blast-node[data-blast-node="c0"]').hover()
                page.wait_for_function(
                    """() => {
                      const d = document.querySelector('.blast-node.is-dim');
                      return d && Math.abs(parseFloat(getComputedStyle(d).opacity) - 0.65) < 0.03;
                    }""",
                    timeout=2500,
                )
                dim_opacity = page.evaluate(
                    """() => {
                      const d = document.querySelector('.blast-node.is-dim');
                      return d ? parseFloat(getComputedStyle(d).opacity) : null;
                    }"""
                )
                self.assertIsNotNone(dim_opacity)
                self.assertAlmostEqual(dim_opacity, 0.65, delta=0.04)

                # Reset hover and capture light + dark screenshots
                page.mouse.move(10, 10)
                page.wait_for_timeout(60)
                page.screenshot(path=str(self.shots_dir / "1440x900_v3rich_light.png"))
                page.click("#theme-toggle")
                page.wait_for_timeout(100)
                page.screenshot(path=str(self.shots_dir / "1440x900_v3rich_dark.png"))
                ctx.close()

                # 2. End-to-End 30-second Tech Lead Workflow on demo report
                ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
                page2 = ctx2.new_page()
                # Stub clipboard writeText to capture copied payloads deterministically
                page2.add_init_script(
                    """(() => {
                      window.__copied = [];
                      Object.defineProperty(navigator, 'clipboard', {
                        configurable: true,
                        value: {
                          writeText: async (txt) => {
                            if (window.__rejectClipboard) throw new Error('denied');
                            window.__copied.push(txt);
                          }
                        }
                      });
                    })();"""
                )
                page2.goto(self.demo_html_path.as_uri(), wait_until="load")
                page2.wait_for_timeout(120)

                # Keyboard J -> 1 (Blocker) -> J -> 2 (Intentional)
                page2.keyboard.press("1")
                self.assertEqual(page2.locator("#sym-0").get_attribute("data-triage"), "blocker")
                self.assertTrue(page2.locator("#undo-toast").is_visible())

                page2.keyboard.press("j")
                page2.keyboard.press("2")
                self.assertEqual(page2.locator("#sym-1").get_attribute("data-triage"), "intentional")
                self.assertTrue(page2.locator("#exempt-1").is_visible())
                self.assertTrue(page2.locator("#gate-projection").is_visible())
                self.assertIn("Projected BLOCK", page2.locator("#gate-projection").inner_text())

                # Real-time >=15 char exemption gate validation
                copy_allow_btn = page2.locator("#exempt-copy-1")
                self.assertTrue(copy_allow_btn.is_disabled())
                reason_input = page2.locator("#exempt-reason-1")
                reason_input.fill("too short")
                self.assertTrue(copy_allow_btn.is_disabled())
                # Ctrl+Z inside input MUST NOT undo triage!
                page2.keyboard.press("Control+z")
                self.assertEqual(page2.locator("#sym-1").get_attribute("data-triage"), "intentional")

                reason_input.fill("Product spec v3 requires region table shortcut in FIN-412")
                self.assertFalse(copy_allow_btn.is_disabled())
                copy_allow_btn.click()
                copied_allow = page2.evaluate("window.__copied[window.__copied.length - 1]")
                self.assertIn('# pr-autopsy: allow PA005 reason="Product spec v3', copied_allow)

                # Expand Code Diff on card 0 via keyboard D (desktop defaults to Side-by-Side)
                page2.keyboard.press("k")
                page2.keyboard.press("d")
                self.assertTrue(page2.locator("#diff-split-0").is_visible())
                self.assertTrue(page2.locator("#diff-uni-0").is_hidden())
                # P1-9: Diff pane must expand in-place directly below .tri-bar (NOT 1000px below at card bottom!)
                diff_gap = page2.evaluate(
                    """() => {
                      const tb = document.querySelector('#sym-0 .tri-bar').getBoundingClientRect();
                      const dp = document.getElementById('diff-0').getBoundingClientRect();
                      return Math.round(dp.top - tb.bottom);
                    }"""
                )
                self.assertLessEqual(diff_gap, 40, f"Code Diff did not expand in-place under .tri-bar: gap={diff_gap}px")
                # Switch to Unified with U and back to Side-by-Side with S
                page2.keyboard.press("u")
                self.assertTrue(page2.locator("#diff-uni-0").is_visible())
                page2.keyboard.press("s")
                self.assertTrue(page2.locator("#diff-split-0").is_visible())

                # Screenshot with expanded diff, exemption drawer, and live projection
                page2.screenshot(path=str(self.shots_dir / "1440x900_demo_diff_exempt.png"))

                # Undo via Ctrl+Z (with non-input focus) -> reverts card #1 Intentional AND auto-closes exemption drawer (P1-8)!
                page2.locator("#sym-0").focus()
                page2.keyboard.press("Control+z")
                self.assertIsNone(page2.locator("#sym-1").get_attribute("data-triage"))
                self.assertTrue(page2.locator("#exempt-1").is_hidden(), "P1-8: Ctrl+Z must auto-close inline exemption drawer")

                # P2-6: Empty search hides all 0-match left rail groups and restores them on Reset
                page2.fill("#symbol-search", "zzz_no_match_999")
                page2.wait_for_function("() => !document.getElementById('empty-filter-state').hidden")
                vis_rail_grps = page2.evaluate("Array.from(document.querySelectorAll('.r-grp')).filter(g => !g.hidden).length")
                self.assertEqual(vis_rail_grps, 0, "P2-6: Empty search must hide all 0-match rail groups")
                page2.click("#empty-reset-btn")
                page2.wait_for_function("() => document.getElementById('empty-filter-state').hidden")

                # Coupled Cover-Up jump + Return breadcrumb
                page2.click("#coupled-toggle")
                self.assertTrue(page2.locator("#coupled-links").is_visible())
                page2.locator(".coupled-chip").first.click()
                page2.wait_for_timeout(80)
                crumb = page2.locator(".return-crumb:not([hidden])").first
                self.assertTrue(crumb.is_visible())
                crumb.locator("button").click()
                page2.wait_for_timeout(80)

                # Custom File Popover filter + Reset
                page2.click("#file-filter")
                self.assertTrue(page2.locator("#file-popover").is_visible())
                page2.locator('.f-opt[data-fv="expense_settlement.py"]').click()
                self.assertIn("of 10 symbols", page2.locator("#match-count").inner_text())
                page2.click("#reset-filters")
                self.assertTrue(page2.locator("#filter-status").is_hidden())

                # Shortcuts <dialog> via ? and Esc
                page2.locator("#sym-0").focus()
                page2.keyboard.press("?")
                self.assertTrue(page2.locator("#help-dialog").is_visible())
                page2.keyboard.press("Escape")
                self.assertFalse(page2.locator("#help-dialog").is_visible())

                # Export Review dialog: verify GitHub Review, Agent Fix Prompt, and dynamic .py download!
                page2.click("#export-open-btn")
                self.assertTrue(page2.locator("#export-dialog").is_visible())
                page2.screenshot(path=str(self.shots_dir / "1440x900_demo_export_modal.png"))

                md_preview = page2.locator("#export-preview").inner_text()
                self.assertIn("PR-Autopsy Review", md_preview)
                self.assertIn("compute_unit_cost", md_preview)

                page2.click('[data-preview-tab="prompt"]')
                prompt_preview = page2.locator("#export-preview").inner_text()
                self.assertIn("Do NOT weaken, skip, delete, or over-mock unit tests", prompt_preview)
                self.assertIn("Causal parameters:", prompt_preview)

                # Switch scope to Confirmed Blockers -> verify downloaded .py ONLY tests confirmed blocker (card 0)
                page2.click('[data-export-scope="blockers"]')
                with page2.expect_download() as dl_info:
                    page2.click("#download-tests-btn")
                dl_path = self.tmp / "downloaded_blockers.py"
                dl_info.value.save_as(str(dl_path))
                py_code = dl_path.read_text(encoding="utf-8")
                self.assertIn("class PRAutopsyRegressionTests(unittest.TestCase):", py_code)
                self.assertIn("compute_unit_cost", py_code)
                self.assertNotIn("qualifies_for_vip_reimbursement", py_code)
                # Syntactically valid Python AND passes on before / fails on after!
                ast.parse(py_code)
                for sub_dir, expect_ok in ((DEMO_BEFORE, True), (DEMO_AFTER, False)):
                    env = dict(os.environ)
                    env["PYTHONPATH"] = str(sub_dir.resolve())
                    proc = subprocess.run(
                        [sys.executable, "-B", "-X", "utf8", str(dl_path)],
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode == 0, expect_ok, msg=f"{sub_dir.name}:\n{proc.stderr}")

                page2.keyboard.press("Escape")

                # Clipboard rejection -> honest manual copy <dialog>
                page2.evaluate("window.__rejectClipboard = true")
                page2.locator(".copy-btn").first.click()
                self.assertTrue(page2.locator("#manual-copy-dialog").is_visible())
                self.assertIn("compute_unit_cost", page2.locator("#manual-copy-area").input_value())
                ctx2.close()

                # 3. 60-card stress PR search responsiveness
                ctx3 = browser.new_context(viewport={"width": 1440, "height": 900})
                page3 = ctx3.new_page()
                page3.goto(self.stress_html_path.as_uri(), wait_until="load")
                elapsed_ms = page3.evaluate(
                    """() => new Promise((resolve) => {
                      const inp = document.getElementById('symbol-search');
                      const t0 = performance.now();
                      inp.value = 'sym_3';
                      inp.dispatchEvent(new Event('input', { bubbles: true }));
                      requestAnimationFrame(() => requestAnimationFrame(() => resolve(performance.now() - t0)));
                    })"""
                )
                self.assertLess(elapsed_ms, 250.0, f"60-card search paint too slow: {elapsed_ms:.1f}ms")
                ctx3.close()
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
