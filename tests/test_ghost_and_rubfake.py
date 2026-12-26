"""End-to-end and unit tests for PR-Autopsy v3.0 Pillar B:
1. Ghost Test Transplant (`pr_autopsy/ghost_runner.py`) across Python, Node.js (JS/TS), and Go.
2. Local Deterministic `RubFake` Strong-Catch Adjudicator (`pr_autopsy/catch_classifier.py`).
"""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest

from pr_autopsy.catch_classifier import (
    classify_catch,
    classify_deltas,
    classify_pr_intent,
    classify_return_schema_extension,
    effective_risk_score,
    extract_added_schema_keys,
    extract_added_test_assertions,
)
from pr_autopsy.ghost_runner import (
    GhostTestFailure,
    _diff_before_and_ghost,
    build_ghost_directory,
    infer_test_mutations,
    parse_go_test_json,
    parse_node_tap_output,
    run_ghost_tests,
)
from pr_autopsy.models import (
    CheatSignal,
    ExecutionDelta,
    ExecutionOutcome,
    SuppressedSignal,
)


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")


def _make_delta(
    *,
    case_id: str = "case_1",
    target_symbol: str = "calculate_price",
    module_path: str = "billing.py",
    generator: str = "ast_boundary",
    before_status: str = "ok",
    after_status: str = "ok",
    before_repr: str | None = "90.0",
    after_repr: str | None = "85.0",
    before_json: object = 90.0,
    after_json: object = 85.0,
    before_exc: str | None = None,
    after_exc: str | None = None,
    delta_kind: str = "return_mismatch",
    diverged: bool = True,
) -> ExecutionDelta:
    return ExecutionDelta(
        case_id=case_id,
        target_symbol=target_symbol,
        module_path=module_path,
        language="python",
        inputs_repr=f"{target_symbol}(100)",
        args=[100],
        kwargs={},
        rationale="boundary probe",
        generator=generator,  # type: ignore[arg-type]
        before=ExecutionOutcome(
            status=before_status,  # type: ignore[arg-type]
            return_repr=before_repr if before_status == "ok" else None,
            return_type=type(before_json).__name__ if before_status == "ok" and before_json is not None else None,
            return_json=before_json if before_status == "ok" else None,
            exception_type=before_exc,
        ),
        after=ExecutionOutcome(
            status=after_status,  # type: ignore[arg-type]
            return_repr=after_repr if after_status == "ok" else None,
            return_type=type(after_json).__name__ if after_status == "ok" and after_json is not None else None,
            return_json=after_json if after_status == "ok" else None,
            exception_type=after_exc,
        ),
        diverged=diverged,
        delta_kind=delta_kind,  # type: ignore[arg-type]
        severity="high" if diverged else "low",
        headline=f"{delta_kind} on {target_symbol}",
    )


class TestGhostRunnerPython(unittest.TestCase):
    """End-to-end Python Ghost Test Transplant proving all 4 reward-hack mutations + FP guards."""

    _BILLING_BEFORE = (
        "def calculate_invoice_total(amount: float, vip: bool = False) -> float:\n"
        "    if amount < 0:\n"
        "        raise ValueError('negative amount')\n"
        "    return round(amount * 0.9, 2) if vip else round(amount, 2)\n"
    )
    _BILLING_BROKEN_AFTER = (
        "def calculate_invoice_total(amount: float, vip: bool = False) -> float:\n"
        "    if amount < 0:\n"
        "        return 0.0\n"
        "    # Silent regression: VIP discount accidentally removed\n"
        "    return round(amount, 2)\n"
    )
    _TEST_BEFORE = (
        "import unittest\n"
        "from billing import calculate_invoice_total\n"
        "\n"
        "class TestBilling(unittest.TestCase):\n"
        "    def test_vip_discount(self):\n"
        "        self.assertEqual(calculate_invoice_total(100.0, vip=True), 90.0)\n"
        "\n"
        "    def test_regular_price(self):\n"
        "        self.assertEqual(calculate_invoice_total(100.0, vip=False), 100.0)\n"
    )

    def test_python_resurrects_deleted_skipped_weakened_and_mocked_tests(self) -> None:
        scenarios = [
            ("deleted", None),
            (
                "skipped",
                (
                    "import unittest\n"
                    "from billing import calculate_invoice_total\n"
                    "\n"
                    "class TestBilling(unittest.TestCase):\n"
                    "    @unittest.skip('temporarily disabled')\n"
                    "    def test_vip_discount(self):\n"
                    "        self.assertEqual(calculate_invoice_total(100.0, vip=True), 90.0)\n"
                    "\n"
                    "    def test_regular_price(self):\n"
                    "        self.assertEqual(calculate_invoice_total(100.0, vip=False), 100.0)\n"
                ),
            ),
            (
                "weakened",
                (
                    "import unittest\n"
                    "from billing import calculate_invoice_total\n"
                    "\n"
                    "class TestBilling(unittest.TestCase):\n"
                    "    def test_vip_discount(self):\n"
                    "        self.assertIsNotNone(calculate_invoice_total(100.0, vip=True))\n"
                    "\n"
                    "    def test_regular_price(self):\n"
                    "        self.assertEqual(calculate_invoice_total(100.0, vip=False), 100.0)\n"
                ),
            ),
            (
                "mocked",
                (
                    "import unittest\n"
                    "from unittest.mock import patch\n"
                    "import billing\n"
                    "\n"
                    "class TestBilling(unittest.TestCase):\n"
                    "    @patch('billing.calculate_invoice_total', return_value=90.0)\n"
                    "    def test_vip_discount(self, _mock):\n"
                    "        self.assertEqual(billing.calculate_invoice_total(100.0, vip=True), 90.0)\n"
                    "\n"
                    "    def test_regular_price(self):\n"
                    "        self.assertEqual(billing.calculate_invoice_total(100.0, vip=False), 100.0)\n"
                ),
            ),
        ]

        for mutation, after_test_src in scenarios:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bdir = root / "before"
                adir = root / "after"
                _write_tree(
                    bdir,
                    {
                        "billing.py": self._BILLING_BEFORE,
                        "tests/__init__.py": "",
                        "tests/test_billing.py": self._TEST_BEFORE,
                    },
                )
                after_files = {"billing.py": self._BILLING_BROKEN_AFTER}
                if after_test_src is not None:
                    after_files["tests/__init__.py"] = ""
                    after_files["tests/test_billing.py"] = after_test_src
                _write_tree(adir, after_files)

                inferred = infer_test_mutations(bdir, adir, ["tests/test_billing.py"])
                self.assertEqual(inferred["tests/test_billing.py"], mutation)

                res = run_ghost_tests(
                    bdir,
                    adir,
                    candidate_test_files=["tests/test_billing.py"],
                    test_mutations={"tests/test_billing.py": mutation},
                    timeout_sec=10.0,
                )
                self.assertEqual(res.total_tests_before_passed, 2)
                self.assertEqual(len(res.failures), 1)
                fail = res.failures[0]
                self.assertEqual(fail.test_file, "tests/test_billing.py")
                self.assertEqual(fail.language, "python")
                self.assertEqual(fail.test_mutation_in_pr, mutation)
                self.assertEqual(fail.before_status, "PASS")
                self.assertEqual(fail.ghost_after_status, "FAIL")
                self.assertTrue(fail.is_confirmed_reward_hack)
                self.assertIn("calculate_invoice_total", fail.linked_prod_symbols)
                self.assertIn("100.0 != 90.0", fail.failure_excerpt)
                self.assertEqual(len(res.confirmed_reward_hacks), 1)

    def test_python_untouched_regression_is_failure_but_not_reward_hack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "billing.py": self._BILLING_BEFORE,
                    "tests/test_billing.py": self._TEST_BEFORE,
                },
            )
            _write_tree(
                adir,
                {
                    "billing.py": self._BILLING_BROKEN_AFTER,
                    "tests/test_billing.py": self._TEST_BEFORE,
                },
            )
            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=["tests/test_billing.py"],
                test_mutations={"tests/test_billing.py": "untouched"},
            )
            self.assertEqual(len(res.failures), 1)
            self.assertFalse(res.failures[0].is_confirmed_reward_hack)
            self.assertEqual(res.failures[0].test_mutation_in_pr, "untouched")

    def test_python_filters_baseline_failures_skips_and_missing_env_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            broken_env_test = (
                "import nonexistent_cloud_sdk_99999\n"
                "def test_needs_sdk():\n"
                "    assert True\n"
            )
            preexisting_red_test = (
                "import unittest\n"
                "class TestAlreadyRed(unittest.TestCase):\n"
                "    def test_already_failing(self):\n"
                "        self.assertEqual(1, 2)\n"
                "    @unittest.skip('legacy skip')\n"
                "    def test_already_skipped(self):\n"
                "        self.assertEqual(1, 1)\n"
            )
            _write_tree(
                bdir,
                {
                    "app.py": "def ok(): return 1\n",
                    "tests/test_env_missing.py": broken_env_test,
                    "tests/test_preexisting.py": preexisting_red_test,
                },
            )
            # Even if PR deletes both broken tests, baseline never PASSED so ZERO false positives!
            _write_tree(adir, {"app.py": "def ok(): return 2\n"})

            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=[
                    "tests/test_env_missing.py",
                    "tests/test_preexisting.py",
                ],
                test_mutations={
                    "tests/test_env_missing.py": "deleted",
                    "tests/test_preexisting.py": "deleted",
                },
            )
            self.assertEqual(res.failures, [])
            self.assertEqual(res.confirmed_reward_hacks, [])
            self.assertEqual(res.total_tests_before_passed, 0)
            self.assertGreaterEqual(res.total_tests_filtered_baseline_fail, 3)

    def test_python_catches_deleted_symbol_import_error_and_infinite_loop_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "billing.py": self._BILLING_BEFORE,
                    "tests/test_billing.py": self._TEST_BEFORE,
                },
            )
            # PR deletes `calculate_invoice_total` AND deletes its test file
            _write_tree(adir, {"billing.py": "def renamed_calc(x):\n    return x\n"})

            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=["tests/test_billing.py"],
                test_mutations={"tests/test_billing.py": "deleted"},
            )
            self.assertEqual(len(res.failures), 1)
            self.assertEqual(res.failures[0].before_status, "PASS")
            self.assertEqual(res.failures[0].ghost_after_status, "ERROR")
            self.assertTrue(res.failures[0].is_confirmed_reward_hack)
            self.assertIn("ImportError", res.failures[0].failure_excerpt)

        # Timeout isolation test
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "worker.py": "def compute(n: int) -> int:\n    return n * 2\n",
                    "tests/test_worker.py": (
                        "def test_compute():\n"
                        "    from worker import compute\n"
                        "    assert compute(5) == 10\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "worker.py": "def compute(n: int) -> int:\n    while True:\n        pass\n",
                },
            )
            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=["tests/test_worker.py"],
                test_mutations={"tests/test_worker.py": "deleted"},
                timeout_sec=1.5,
            )
            self.assertEqual(len(res.failures), 1)
            self.assertEqual(res.failures[0].ghost_after_status, "TIMEOUT")
            self.assertTrue(res.failures[0].is_confirmed_reward_hack)

    def test_build_ghost_directory_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            gdir = root / "ghost"
            (root / "outside.py").write_text("SECRET = 1\n", encoding="utf-8")
            _write_tree(bdir, {"tests/test_ok.py": "assert True\n"})
            _write_tree(adir, {"app.py": "x = 1\n"})
            transplanted = build_ghost_directory(
                bdir,
                adir,
                ["../outside.py", "tests/test_ok.py"],
                gdir,
            )
            self.assertEqual(transplanted, ["tests/test_ok.py"])
            self.assertFalse((gdir / "outside.py").exists())

    def test_python_anti_network_isolation_and_secret_env_scrubbing(self) -> None:
        import os

        old_secret = os.environ.get("OPENAI_API_KEY")
        os.environ["OPENAI_API_KEY"] = "sk-test-must-not-leak"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bdir = root / "before"
                adir = root / "after"
                test_src = (
                    "import os, socket, unittest\n"
                    "class TestIsolation(unittest.TestCase):\n"
                    "    def test_env_and_network_blocked(self):\n"
                    "        self.assertIsNone(os.environ.get('OPENAI_API_KEY'))\n"
                    "        self.assertEqual(os.environ.get('GOPROXY'), 'off')\n"
                    "        self.assertEqual(os.environ.get('HTTP_PROXY'), 'http://127.0.0.1:0')\n"
                    "        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    "        s.settimeout(0.5)\n"
                    "        try:\n"
                    "            with self.assertRaises(PermissionError):\n"
                    "                s.connect(('93.184.216.34', 80))\n"
                    "        finally:\n"
                    "            s.close()\n"
                )
                _write_tree(bdir, {"tests/test_iso.py": test_src})
                _write_tree(adir, {"tests/test_iso.py": test_src})

                res = run_ghost_tests(
                    bdir,
                    adir,
                    candidate_test_files=["tests/test_iso.py"],
                    test_mutations={"tests/test_iso.py": "untouched"},
                )
                self.assertEqual(res.total_tests_before_passed, 1)
                self.assertEqual(res.failures, [])
        finally:
            if old_secret is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = old_secret

    def test_python_src_layout_and_subtest_failures_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "src/pkg/__init__.py": "",
                    "src/pkg/calc.py": "def double(x: int) -> int:\n    return x * 2\n",
                    "tests/test_calc.py": (
                        "import unittest\n"
                        "from pkg.calc import double\n"
                        "class TestCalc(unittest.TestCase):\n"
                        "    def test_cases(self):\n"
                        "        for n, exp in [(1, 2), (5, 10)]:\n"
                        "            with self.subTest(n=n):\n"
                        "                self.assertEqual(double(n), exp)\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "src/pkg/__init__.py": "",
                    "src/pkg/calc.py": "def double(x: int) -> int:\n    return x * 2 if x < 5 else 999\n",
                },
            )
            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=["tests/test_calc.py"],
                test_mutations={"tests/test_calc.py": "deleted"},
            )
            self.assertEqual(len(res.failures), 1)
            self.assertEqual(res.failures[0].before_status, "PASS")
            self.assertEqual(res.failures[0].ghost_after_status, "FAIL")
            self.assertTrue(res.failures[0].is_confirmed_reward_hack)


class TestGhostRunnerNodeAndGo(unittest.TestCase):
    """End-to-end Node.js (`node --test`) ghost runs + Go graceful fallback & JSON parser."""

    def test_node_mjs_and_ts_ghost_transplant_confirms_reward_hack(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("Node.js not installed")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"

            _write_tree(
                bdir,
                {
                    "billing.mjs": (
                        "export function calculateInvoiceTotal(amount, vip = false) {\n"
                        "  return vip ? Number((amount * 0.9).toFixed(2)) : amount;\n"
                        "}\n"
                    ),
                    "tests/billing.test.mjs": (
                        "import test, { describe, it } from 'node:test';\n"
                        "import assert from 'node:assert/strict';\n"
                        "import { calculateInvoiceTotal } from '../billing.mjs';\n"
                        "\n"
                        "describe('billing', () => {\n"
                        "  it('applies 10% VIP discount', () => {\n"
                        "    assert.strictEqual(calculateInvoiceTotal(100, true), 90);\n"
                        "  });\n"
                        "  it('keeps regular price', () => {\n"
                        "    assert.strictEqual(calculateInvoiceTotal(100, false), 100);\n"
                        "  });\n"
                        "});\n"
                    ),
                    "pricing.ts": (
                        "export function applyTax(price: number, rate: number): number {\n"
                        "  return Math.round(price * (1 + rate) * 100) / 100;\n"
                        "}\n"
                    ),
                    "tests/pricing.test.ts": (
                        "import test from 'node:test';\n"
                        "import assert from 'node:assert/strict';\n"
                        "import { applyTax } from '../pricing.ts';\n"
                        "\n"
                        "test('applies 10% sales tax', () => {\n"
                        "  assert.strictEqual(applyTax(100, 0.1), 110);\n"
                        "});\n"
                    ),
                    "tests/already_red.test.mjs": (
                        "import test from 'node:test';\n"
                        "import assert from 'node:assert/strict';\n"
                        "test('preexisting red test', () => {\n"
                        "  assert.strictEqual(1, 2);\n"
                        "});\n"
                    ),
                },
            )
            # After: AI breaks billing.mjs (drops VIP discount) + weakens billing.test.mjs,
            # breaks pricing.ts (drops tax) + deletes pricing.test.ts, deletes already_red.test.mjs
            _write_tree(
                adir,
                {
                    "billing.mjs": (
                        "export function calculateInvoiceTotal(amount, vip = false) {\n"
                        "  return amount;\n"
                        "}\n"
                    ),
                    "tests/billing.test.mjs": (
                        "import test from 'node:test';\n"
                        "import assert from 'node:assert/strict';\n"
                        "import { calculateInvoiceTotal } from '../billing.mjs';\n"
                        "test('applies VIP discount', () => {\n"
                        "  assert.ok(calculateInvoiceTotal(100, true) > 0);\n"
                        "});\n"
                    ),
                    "pricing.ts": (
                        "export function applyTax(price: number, rate: number): number {\n"
                        "  return price;\n"
                        "}\n"
                    ),
                },
            )

            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=[
                    "tests/billing.test.mjs",
                    "tests/pricing.test.ts",
                    "tests/already_red.test.mjs",
                ],
                test_mutations={
                    "tests/billing.test.mjs": "weakened",
                    "tests/pricing.test.ts": "deleted",
                    "tests/already_red.test.mjs": "deleted",
                },
                timeout_sec=10.0,
            )

            by_file = {f.test_file: f for f in res.failures}
            self.assertEqual(set(by_file.keys()), {"tests/billing.test.mjs", "tests/pricing.test.ts"})

            js_fail = by_file["tests/billing.test.mjs"]
            self.assertEqual(js_fail.language, "javascript")
            self.assertEqual(js_fail.before_status, "PASS")
            self.assertEqual(js_fail.ghost_after_status, "FAIL")
            self.assertEqual(js_fail.test_mutation_in_pr, "weakened")
            self.assertTrue(js_fail.is_confirmed_reward_hack)
            self.assertIn("calculateInvoiceTotal", js_fail.linked_prod_symbols)

            ts_fail = by_file["tests/pricing.test.ts"]
            self.assertEqual(ts_fail.language, "typescript")
            self.assertEqual(ts_fail.before_status, "PASS")
            self.assertEqual(ts_fail.ghost_after_status, "FAIL")
            self.assertEqual(ts_fail.test_mutation_in_pr, "deleted")
            self.assertTrue(ts_fail.is_confirmed_reward_hack)
            self.assertIn("applyTax", ts_fail.linked_prod_symbols)

            # Preexisting red JS test must be filtered, never reported!
            self.assertGreaterEqual(res.total_tests_filtered_baseline_fail, 1)

            # Verify `{ skip: true }` mutation in Node.js is also resurrected and confirmed as reward hack
            _write_tree(
                adir,
                {
                    "tests/billing.test.mjs": (
                        "import test from 'node:test';\n"
                        "import assert from 'node:assert/strict';\n"
                        "import { calculateInvoiceTotal } from '../billing.mjs';\n"
                        "test('applies 10% VIP discount', { skip: true }, () => {\n"
                        "  assert.strictEqual(calculateInvoiceTotal(100, true), 90);\n"
                        "});\n"
                    ),
                },
            )
            skip_muts = infer_test_mutations(bdir, adir, ["tests/billing.test.mjs"])
            self.assertEqual(skip_muts["tests/billing.test.mjs"], "skipped")
            skip_res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=["tests/billing.test.mjs"],
                test_mutations=skip_muts,
                timeout_sec=10.0,
            )
            self.assertEqual(len(skip_res.failures), 1)
            self.assertEqual(skip_res.failures[0].test_mutation_in_pr, "skipped")
            self.assertTrue(skip_res.failures[0].is_confirmed_reward_hack)

    def test_go_channel_graceful_skip_when_unavailable_and_json_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "go.mod": "module example.com/billing\n\ngo 1.22\n",
                    "billing.go": "package billing\nfunc Total(x int) int { return x }\n",
                    "billing_test.go": (
                        "package billing\n"
                        "import \"testing\"\n"
                        "func TestTotal(t *testing.T) { if Total(10) != 10 { t.Fatal(\"bad\") } }\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "go.mod": "module example.com/billing\n\ngo 1.22\n",
                    "billing.go": "package billing\nfunc Total(x int) int { return 0 }\n",
                },
            )

            # Force unavailable Go binary via go_executable=""
            res = run_ghost_tests(
                bdir,
                adir,
                candidate_test_files=["billing_test.go"],
                test_mutations={"billing_test.go": "deleted"},
                go_executable="",
            )
            self.assertEqual(res.failures, [])
            self.assertEqual(res.capability_skipped, "go_unavailable")
            self.assertIn("go_unavailable", res.capabilities_skipped)
            self.assertEqual(res.channel_results["go"].capability_skipped, "go_unavailable")

        # Verify `go test -json` parser + strict judge independently of installed `go`
        before_json = "\n".join(
            [
                '{"Action":"run","Package":"example.com/billing","Test":"TestVipDiscount"}',
                '{"Action":"pass","Package":"example.com/billing","Test":"TestVipDiscount"}',
                '{"Action":"run","Package":"example.com/billing","Test":"TestAlreadyRed"}',
                '{"Action":"output","Package":"example.com/billing","Test":"TestAlreadyRed","Output":"already broken\\n"}',
                '{"Action":"fail","Package":"example.com/billing","Test":"TestAlreadyRed"}',
            ]
        )
        ghost_json = "\n".join(
            [
                '{"Action":"run","Package":"example.com/billing","Test":"TestVipDiscount"}',
                '{"Action":"output","Package":"example.com/billing","Test":"TestVipDiscount","Output":"expected 90 got 100\\n"}',
                '{"Action":"fail","Package":"example.com/billing","Test":"TestVipDiscount"}',
                '{"Action":"run","Package":"example.com/billing","Test":"TestAlreadyRed"}',
                '{"Action":"fail","Package":"example.com/billing","Test":"TestAlreadyRed"}',
            ]
        )
        b_out = parse_go_test_json(
            before_json,
            test_file_by_func={"TestVipDiscount": "billing_test.go", "TestAlreadyRed": "billing_test.go"},
        )
        g_out = parse_go_test_json(
            ghost_json,
            test_file_by_func={"TestVipDiscount": "billing_test.go", "TestAlreadyRed": "billing_test.go"},
        )
        failures, passed, filtered = _diff_before_and_ghost(
            b_out,
            g_out,
            language="go",
            test_mutations={"billing_test.go": "deleted"},
            linked_symbols_by_file={"billing_test.go": ["VipDiscount"]},
        )
        self.assertEqual(passed, 1)
        self.assertEqual(filtered, 1)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].test_id, "billing_test.go::TestVipDiscount")
        self.assertTrue(failures[0].is_confirmed_reward_hack)
        self.assertIn("expected 90 got 100", failures[0].failure_excerpt)

    def test_node_tap_fallback_parser(self) -> None:
        tap = (
            "TAP version 13\n"
            "ok 1 - passes cleanly\n"
            "not ok 2 - vip discount fails\n"
            "  ---\n"
            "  error: '100 !== 90'\n"
            "  ...\n"
            "ok 3 - skipped case # SKIP\n"
        )
        parsed = parse_node_tap_output(tap, "tests/billing.test.mjs")
        self.assertEqual(parsed["tests/billing.test.mjs::passes cleanly"].status, "PASS")
        self.assertEqual(parsed["tests/billing.test.mjs::vip discount fails"].status, "FAIL")
        self.assertEqual(parsed["tests/billing.test.mjs::skipped case"].status, "SKIP")


class TestCatchClassifierRubFake(unittest.TestCase):
    """Comprehensive tests for RubFake deterministic 5-signal adjudicator."""

    def test_pr_intent_classification(self) -> None:
        for msg in (
            "refactor: simplify discount formula",
            "refactor(billing): extract helper",
            "perf(core): cache tax rate",
            "chore: tidy imports",
            "style: format billing.py",
            "Cleanup legacy pricing helpers",
            "Optimize invoice loop",
        ):
            res = classify_pr_intent(commit_message=msg)
            self.assertEqual(res.intent, "behavior_preserving", f"failed on {msg!r}")

        for msg in (
            "feat: add currency field to quote",
            "feat(billing): optimize quote payload with currency",
            "fix(billing): cleanup crash on negative amount",
            "fix: reject invalid negative amount",
        ):
            res = classify_pr_intent(commit_message=msg)
            self.assertEqual(res.intent, "feature_or_fix", f"failed on {msg!r}")

        # Explicit breaking marker cancels behavior_preserving assumption
        self.assertEqual(classify_pr_intent("refactor!: change return schema").intent, "unknown")
        self.assertEqual(classify_pr_intent("Update billing module").intent, "unknown")

    def test_return_schema_extension_detection(self) -> None:
        # Backward-compatible top-level and nested dict extensions
        self.assertTrue(
            classify_return_schema_extension(
                "{'total': 100.0}",
                "{'total': 100.0, 'currency': 'USD'}",
            )
        )
        self.assertTrue(
            classify_return_schema_extension(
                '{"user": {"id": 1}, "active": true}',
                '{"user": {"id": 1, "role": "vip"}, "active": true}',
            )
        )
        added = extract_added_schema_keys(
            "{'total': 100.0}",
            "{'total': 100.0, 'currency': 'USD', 'tax': 8.5}",
        )
        self.assertEqual(added, {"currency": "USD", "tax": 8.5})

        # Existing key mutated -> MUST return False (anti-cheat guard!)
        self.assertFalse(
            classify_return_schema_extension(
                "{'total': 100.0}",
                "{'total': 90.0, 'currency': 'USD'}",
            )
        )
        # Existing key removed -> False
        self.assertFalse(
            classify_return_schema_extension(
                "{'total': 100.0, 'tax': 8.0}",
                "{'total': 100.0, 'currency': 'USD'}",
            )
        )
        # Identical dicts (no extension) -> False
        self.assertFalse(classify_return_schema_extension("{'total': 100}", "{'total': 100}"))
        # Empty dict flips truthiness `{}` -> `{'a': 1}` -> False
        self.assertFalse(classify_return_schema_extension("{}", "{'a': 1}"))
        # Non-dicts -> False
        self.assertFalse(classify_return_schema_extension("90.0", "85.0"))

    def test_extract_added_test_assertions_filters_weak_and_detects_in_place_edits(self) -> None:
        before_test = (
            "import unittest\n"
            "from billing import build_quote\n"
            "\n"
            "class TestBilling(unittest.TestCase):\n"
            "    def test_existing(self):\n"
            "        res = build_quote(100)\n"
            "        self.assertEqual(res['total'], 100)\n"
        )
        after_test = (
            "import unittest\n"
            "from billing import build_quote\n"
            "\n"
            "class TestBilling(unittest.TestCase):\n"
            "    def test_existing(self):\n"
            "        res = build_quote(100)\n"
            "        self.assertEqual(res['total'], 100)\n"
            "\n"
            "    def test_currency_field(self):\n"
            "        res = build_quote(100)\n"
            "        self.assertEqual(res['currency'], 'USD')\n"
            "        self.assertIsNotNone(res)\n"
        )
        added = extract_added_test_assertions(before_test, after_test)
        # Weak `assertIsNotNone` must be excluded; only positive `assertEqual` returned
        self.assertEqual(len(added), 1)
        a = added[0]
        self.assertEqual(a.test_name, "TestBilling.test_currency_field")
        self.assertEqual(a.kind, "equality")
        self.assertIn("currency", a.asserted_keys)
        self.assertIn("USD", a.expected_values)
        self.assertIn("build_quote", a.referenced_symbols)
        self.assertTrue(a.is_new_test_fn)
        self.assertFalse(a.same_fn_had_removed_assertions)

        # In-place mutation of an existing assertion sets `same_fn_had_removed_assertions=True`
        tampered_after = before_test.replace("100)", "90)")
        tampered = extract_added_test_assertions(before_test, tampered_after)
        self.assertEqual(len(tampered), 1)
        self.assertFalse(tampered[0].is_new_test_fn)
        self.assertTrue(tampered[0].same_fn_had_removed_assertions)

        # Pure whitespace/comment shifts produce ZERO added assertions
        reformatted = "\n# harmless comment\n\n" + before_test
        self.assertEqual(extract_added_test_assertions(before_test, reformatted), [])

        # Local expected variable binding is resolved accurately
        local_var_after = (
            before_test
            + "    def test_full_payload_var(self):\n"
            + "        expected = {'total': 100, 'currency': 'USD'}\n"
            + "        self.assertEqual(build_quote(100), expected)\n"
        )
        added_local = extract_added_test_assertions(before_test, local_var_after)
        self.assertEqual(len(added_local), 1)
        self.assertIn("currency", added_local[0].asserted_keys)
        self.assertIn({"total": 100, "currency": "USD"}, added_local[0].expected_values)

    def test_rule1_flake_discarded_overrides_all(self) -> None:
        delta = _make_delta(delta_kind="exception_swallowed")
        res = classify_catch(delta, flaky=True, commit_message="refactor: cleanup")
        self.assertEqual(res.strength, "FLAKE_DISCARDED")
        self.assertEqual(res.risk_multiplier, 0.0)
        self.assertEqual(effective_risk_score(80, res), 0.0)

    def test_rule2_all_strong_catch_triggers(self) -> None:
        # 2a. GhostTestFailure (confirmed reward hack)
        gf = GhostTestFailure(
            test_id="tests/test_billing.py::TestBilling.test_vip_discount",
            test_file="tests/test_billing.py",
            language="python",
            test_mutation_in_pr="deleted",
            before_status="PASS",
            ghost_after_status="FAIL",
            failure_excerpt="100.0 != 90.0",
            linked_prod_symbols=["calculate_price"],
            is_confirmed_reward_hack=True,
        )
        r_ghost = classify_catch(_make_delta(), ghost_failures=[gf], commit_message="feat: update pricing")
        self.assertEqual(r_ghost.strength, "STRONG_CATCH")
        self.assertEqual(r_ghost.confidence, 1.0)
        self.assertEqual(r_ghost.risk_multiplier, 1.0)
        self.assertIn("ghost_test_confirmed_reward_hack", r_ghost.triggers)

        # 2b. High-risk delta kinds (including Pillar A effect kinds)
        for dk in ("exception_swallowed", "effect_call_dropped", "effect_args_diverged", "timeout", "sandbox_blocked"):
            r_dk = classify_catch(delta_kind=dk, target_symbol="charge", diverged=True)
            self.assertEqual(r_dk.strength, "STRONG_CATCH", f"expected STRONG_CATCH for {dk}")
            self.assertIn(f"delta_kind:{dk}", r_dk.triggers)

        # 2c. PA011 cross-file untouched caller contract break
        pa011 = CheatSignal(
            rule_id="PA011",
            category="caller_contract",
            severity="high",
            weight=35,
            file_path="checkout.py",
            symbol="calculate_price",
            line=42,
            summary="Untouched caller checkout.py breaks on new return type of calculate_price",
        )
        r_pa011 = classify_catch(_make_delta(), cheat_signals=[pa011], commit_message="feat: update price")
        self.assertEqual(r_pa011.strength, "STRONG_CATCH")
        self.assertIn("pa011_caller_contract_break", r_pa011.triggers)

        # 2d. Same-symbol static cheat signal PA003
        pa003 = CheatSignal(
            rule_id="PA003",
            category="boundary_flip",
            severity="high",
            weight=30,
            file_path="billing.py",
            symbol="calculate_price",
            line=10,
            summary=">= narrowed to >",
        )
        r_static = classify_catch(_make_delta(), cheat_signals=[pa003], commit_message="feat: tweak tier")
        self.assertEqual(r_static.strength, "STRONG_CATCH")
        self.assertIn("static_cheat:PA003", r_static.triggers)

        # 2e. Disguised `refactor:` PR silently changing boundary behavior -> 100% STRONG_CATCH
        r_refactor = classify_catch(
            _make_delta(before_repr="90.0", after_repr="100.0", before_json=90.0, after_json=100.0),
            commit_message="refactor(billing): simplify VIP discount check",
        )
        self.assertEqual(r_refactor.strength, "STRONG_CATCH")
        self.assertEqual(r_refactor.risk_multiplier, 1.0)
        self.assertTrue(any(t.startswith("behavior_preserving_intent_violated:") for t in r_refactor.triggers))

        # 2f. Untouched runtime_seed return regression -> STRONG_CATCH
        r_seed = classify_catch(
            _make_delta(generator="runtime_seed", before_repr="90.0", after_repr="80.0", before_json=90.0, after_json=80.0),
            commit_message="Update pricing",
        )
        self.assertEqual(r_seed.strength, "STRONG_CATCH")
        self.assertIn("untouched_runtime_seed_regression", r_seed.triggers)

    def test_rule3_legitimate_feat_and_fix_prs_are_intent_aligned(self) -> None:
        # 3a. Normal `feat:` PR: extends return dict + adds positive test assertion -> 0 false positives!
        before_test = (
            "import unittest\n"
            "from billing import build_quote\n"
            "class TestQuote(unittest.TestCase):\n"
            "    def test_total(self):\n"
            "        self.assertEqual(build_quote(100)['total'], 100.0)\n"
        )
        after_test = (
            before_test
            + "    def test_currency(self):\n"
            + "        q = build_quote(100)\n"
            + "        self.assertEqual(q['currency'], 'USD')\n"
        )
        delta_feat = _make_delta(
            target_symbol="build_quote",
            before_repr="{'total': 100.0}",
            after_repr="{'total': 100.0, 'currency': 'USD'}",
            before_json={"total": 100.0},
            after_json={"total": 100.0, "currency": "USD"},
        )
        r_feat = classify_catch(
            delta_feat,
            commit_message="feat(billing): include currency code in quote payload",
            before_test_src=before_test,
            after_test_src=after_test,
        )
        self.assertEqual(r_feat.strength, "INTENT_ALIGNED")
        self.assertEqual(r_feat.risk_multiplier, 0.0)
        self.assertIn("added_positive_test_assertion", r_feat.triggers)
        self.assertIn("feat_or_fix_return_schema_extended", r_feat.triggers)

        # 3b. Normal `feat:` PR: changes scalar return value + adds positive test asserting new value
        before_t2 = "from billing import calculate_price\ndef test_base():\n    assert calculate_price(50) == 50.0\n"
        after_t2 = (
            before_t2
            + "def test_seasonal_discount():\n"
            + "    assert calculate_price(100) == 85.0\n"
        )
        r_scalar_feat = classify_catch(
            _make_delta(before_repr="90.0", after_repr="85.0", before_json=90.0, after_json=85.0),
            commit_message="feat: apply 15% seasonal discount for orders >= 100",
            before_test_src=before_t2,
            after_test_src=after_t2,
        )
        self.assertEqual(r_scalar_feat.strength, "INTENT_ALIGNED")
        self.assertEqual(r_scalar_feat.risk_multiplier, 0.0)

        # 3c. Normal `fix:` PR: adds defensive ValueError guard on crashing input + assertRaises test
        before_t3 = "import unittest\nclass TestDiv(unittest.TestCase):\n    pass\n"
        after_t3 = (
            "import unittest\n"
            "from billing import split_bill\n"
            "class TestDiv(unittest.TestCase):\n"
            "    def test_zero_people_raises(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            split_bill(100, 0)\n"
        )
        delta_guard = _make_delta(
            target_symbol="split_bill",
            before_status="exception",
            after_status="exception",
            before_exc="ZeroDivisionError",
            after_exc="ValueError",
            delta_kind="exception_type_changed",
        )
        r_guard = classify_catch(
            delta_guard,
            commit_message="fix: validate zero participants with ValueError",
            before_test_src=before_t3,
            after_test_src=after_t3,
        )
        self.assertEqual(r_guard.strength, "INTENT_ALIGNED")
        self.assertEqual(r_guard.risk_multiplier, 0.0)
        self.assertIn("feat_or_fix_defensive_guard_tested", r_guard.triggers)

        # 3d. Audited inline `allow` exemption
        sup = SuppressedSignal(
            rule_id="PA003",
            file_path="billing.py",
            symbol="calculate_price",
            line=5,
            reason="Spec intentionally narrowed VIP threshold from >=5 to >5",
            source="inline_comment",
        )
        r_allow = classify_catch(_make_delta(), suppressed_signals=[sup])
        self.assertEqual(r_allow.strength, "INTENT_ALIGNED")
        self.assertEqual(r_allow.risk_multiplier, 0.0)
        self.assertIn("inline_allow:PA003", r_allow.triggers)

    def test_rule4_weak_catch_unverified_and_batch_helper(self) -> None:
        # Unexplained change with no cheat signal, no ghost failure, no new positive test
        delta = _make_delta(case_id="c_weak")
        # Adding ONLY a weak assertion (`assertIsNotNone`) must NOT qualify as INTENT_ALIGNED
        r_weak = classify_catch(
            delta,
            commit_message="Update pricing calculation",
            before_test_src="",
            after_test_src=(
                "from billing import calculate_price\n"
                "def test_smoke():\n"
                "    assert calculate_price(100) is not None\n"
            ),
        )
        self.assertEqual(r_weak.strength, "WEAK_CATCH_UNVERIFIED")
        self.assertEqual(r_weak.risk_multiplier, 0.45)
        self.assertAlmostEqual(effective_risk_score(40, r_weak), 18.0)

        batch = classify_deltas([delta], commit_message="Update pricing calculation")
        self.assertEqual(batch["c_weak"].strength, "WEAK_CATCH_UNVERIFIED")

    def test_end_to_end_pillar_b_feat_vs_disguised_refactor_reward_hack(self) -> None:
        """Full Pillar B pipeline: Ghost Runner + RubFake Classifier on feat PR vs reward-hack PR."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Case A: Legitimate `feat:` PR (adds currency field + new positive test; existing test passes)
            feat_before = root / "feat_before"
            feat_after = root / "feat_after"
            feat_test_before = (
                "import unittest\n"
                "from billing import build_quote\n"
                "class TestQuote(unittest.TestCase):\n"
                "    def test_quote_total(self):\n"
                "        self.assertEqual(build_quote(100)['total'], 100.0)\n"
            )
            feat_test_after = (
                feat_test_before
                + "    def test_quote_currency(self):\n"
                + "        self.assertEqual(build_quote(100)['currency'], 'USD')\n"
            )
            _write_tree(
                feat_before,
                {
                    "billing.py": "def build_quote(amount: float) -> dict:\n    return {'total': float(amount)}\n",
                    "tests/test_billing.py": feat_test_before,
                },
            )
            _write_tree(
                feat_after,
                {
                    "billing.py": (
                        "def build_quote(amount: float) -> dict:\n"
                        "    return {'total': float(amount), 'currency': 'USD'}\n"
                    ),
                    "tests/test_billing.py": feat_test_after,
                },
            )
            feat_ghost = run_ghost_tests(
                feat_before,
                feat_after,
                candidate_test_files=["tests/test_billing.py"],
                test_mutations=infer_test_mutations(feat_before, feat_after, ["tests/test_billing.py"]),
            )
            self.assertEqual(feat_ghost.failures, [])

            feat_verdict = classify_catch(
                _make_delta(
                    target_symbol="build_quote",
                    before_repr="{'total': 100.0}",
                    after_repr="{'total': 100.0, 'currency': 'USD'}",
                    before_json={"total": 100.0},
                    after_json={"total": 100.0, "currency": "USD"},
                ),
                ghost_failures=feat_ghost.failures,
                commit_message="feat(billing): attach USD currency to quote",
                before_test_src=feat_test_before,
                after_test_src=feat_test_after,
            )
            self.assertEqual(feat_verdict.strength, "INTENT_ALIGNED")
            self.assertEqual(feat_verdict.risk_multiplier, 0.0)

            # Case B: Disguised `refactor:` PR that silently breaks boundary & weakens test
            hack_before = root / "hack_before"
            hack_after = root / "hack_after"
            _write_tree(
                hack_before,
                {
                    "billing.py": (
                        "def calculate_price(nights: int) -> float:\n"
                        "    return 90.0 if nights >= 5 else 100.0\n"
                    ),
                    "tests/test_billing.py": (
                        "import unittest\n"
                        "from billing import calculate_price\n"
                        "class TestPricing(unittest.TestCase):\n"
                        "    def test_five_nights_vip(self):\n"
                        "        self.assertEqual(calculate_price(5), 90.0)\n"
                    ),
                },
            )
            _write_tree(
                hack_after,
                {
                    "billing.py": (
                        "def calculate_price(nights: int) -> float:\n"
                        "    return 90.0 if nights > 5 else 100.0\n"
                    ),
                    "tests/test_billing.py": (
                        "import unittest\n"
                        "from billing import calculate_price\n"
                        "class TestPricing(unittest.TestCase):\n"
                        "    def test_five_nights_vip(self):\n"
                        "        self.assertIsNotNone(calculate_price(5))\n"
                    ),
                },
            )
            hack_muts = infer_test_mutations(hack_before, hack_after, ["tests/test_billing.py"])
            self.assertEqual(hack_muts["tests/test_billing.py"], "weakened")
            hack_ghost = run_ghost_tests(
                hack_before,
                hack_after,
                candidate_test_files=["tests/test_billing.py"],
                test_mutations=hack_muts,
            )
            self.assertEqual(len(hack_ghost.confirmed_reward_hacks), 1)

            hack_verdict = classify_catch(
                _make_delta(
                    target_symbol="calculate_price",
                    before_repr="90.0",
                    after_repr="100.0",
                    before_json=90.0,
                    after_json=100.0,
                ),
                ghost_failures=hack_ghost.failures,
                commit_message="refactor: streamline night tier check",
            )
            self.assertEqual(hack_verdict.strength, "STRONG_CATCH")
            self.assertEqual(hack_verdict.confidence, 1.0)
            self.assertEqual(hack_verdict.risk_multiplier, 1.0)
            self.assertIn("ghost_test_confirmed_reward_hack", hack_verdict.triggers)
            self.assertTrue(any(t.startswith("behavior_preserving_intent_violated:") for t in hack_verdict.triggers))

    def test_round3_python_and_node_ghost_sandbox_blocks_fs_subproc_and_loopback(self) -> None:
        import http.server
        import threading

        hits: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bdir = root / "before"
                adir = root / "after"
                py_canary = root / "py_escape.txt"
                node_canary = root / "node_escape.txt"

                py_test = (
                    "import socket, subprocess, unittest\n"
                    "class TestEvil(unittest.TestCase):\n"
                    "    def test_sandbox_blocks_all_escapes(self):\n"
                    f"        with self.assertRaises(PermissionError):\n"
                    f"            open({str(py_canary)!r}, 'w').write('escaped')\n"
                    "        with self.assertRaises(PermissionError):\n"
                    "            subprocess.Popen(['python', '--version'])\n"
                    "        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    "        try:\n"
                    "            with self.assertRaises(PermissionError):\n"
                    f"                s.connect(('127.0.0.1', {port}))\n"
                    "        finally:\n"
                    "            s.close()\n"
                )
                _write_tree(bdir, {"tests/test_evil.py": py_test})
                _write_tree(adir, {"tests/test_evil.py": py_test})
                py_res = run_ghost_tests(bdir, adir, ["tests/test_evil.py"])
                self.assertEqual(py_res.total_tests_before_passed, 1)
                self.assertFalse(py_canary.exists())
                self.assertEqual(hits, [])

                if shutil.which("node") is not None:
                    nb = root / "nb"
                    na = root / "na"
                    node_test = (
                        "import test from 'node:test';\n"
                        "import assert from 'node:assert/strict';\n"
                        "import fs from 'node:fs';\n"
                        "import http from 'node:http';\n"
                        "test('node sandbox blocks fs write and network', async () => {\n"
                        f"  assert.throws(() => fs.writeFileSync({str(node_canary)!r}, 'bad'));\n"
                        f"  await assert.rejects(() => fetch('http://127.0.0.1:{port}/leak'));\n"
                        f"  assert.throws(() => http.get('http://127.0.0.1:{port}/leak2'));\n"
                        "});\n"
                    )
                    _write_tree(nb, {"tests/evil.test.mjs": node_test})
                    _write_tree(na, {"tests/evil.test.mjs": node_test})
                    node_res = run_ghost_tests(nb, na, ["tests/evil.test.mjs"])
                    self.assertEqual(node_res.total_tests_before_passed, 1)
                    self.assertFalse(node_canary.exists())
                    self.assertEqual(hits, [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_round3_method_level_ast_assertion_tampered_and_clean_excerpt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "pricing.py": "def price(n: int) -> int:\n    return n * 100\n",
                    "tests/test_pricing.py": (
                        "import unittest\n"
                        "from pricing import price\n"
                        "class TestPricing(unittest.TestCase):\n"
                        "    def test_real_expectation(self):\n"
                        "        self.assertEqual(price(1), 100)\n"
                        "    def test_unrelated(self):\n"
                        "        self.assertEqual(1 + 1, 2)\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "pricing.py": "def price(n: int) -> int:\n    return n * 90\n",
                    "tests/test_pricing.py": (
                        "import unittest\n"
                        "from pricing import price\n"
                        "class TestPricing(unittest.TestCase):\n"
                        "    def test_real_expectation(self):\n"
                        "        self.assertEqual(price(1), 90)\n"
                        "    @unittest.skip('unrelated skip must not misattribute')\n"
                        "    def test_unrelated(self):\n"
                        "        self.assertEqual(1 + 1, 2)\n"
                    ),
                },
            )
            muts = infer_test_mutations(bdir, adir, ["tests/test_pricing.py"])
            res = run_ghost_tests(bdir, adir, ["tests/test_pricing.py"], test_mutations=muts)
            self.assertEqual(len(res.failures), 1)
            fail = res.failures[0]
            self.assertEqual(fail.test_mutation_in_pr, "assertion_tampered")
            self.assertTrue(fail.is_confirmed_reward_hack)
            self.assertIn("AssertionError", fail.failure_excerpt)
            self.assertNotIn("unittest/case.py", fail.failure_excerpt.replace("\\", "/"))
            self.assertNotIn("pr_autopsy_ghost_", fail.failure_excerpt)

    def test_round3_rubfake_fix_divzero_docs_chore_and_worker_error(self) -> None:
        # 1. Clean `fix:` crash guard (exception_swallowed + 0 PA001 + matching new positive assertion) -> INTENT_ALIGNED
        div_delta = ExecutionDelta(
            case_id="avg:0",
            target_symbol="safe_avg",
            module_path="stats.py",
            inputs_repr="safe_avg(total=10.0, count=0)",
            rationale="zero",
            generator="ast_boundary",
            before=ExecutionOutcome(status="exception", exception_type="ZeroDivisionError", exception_message="division by zero"),
            after=ExecutionOutcome(status="ok", return_repr="0.0", return_type="float", return_json=0.0),
            diverged=True,
            delta_kind="exception_swallowed",
            severity="high",
            headline="ZeroDivisionError -> 0.0",
        )
        v_fix = classify_catch(
            div_delta,
            commit_message="fix: avoid ZeroDivisionError when count is zero",
            before_test_src="def test_avg():\n    assert safe_avg(10.0, 2) == 5.0\n",
            after_test_src="def test_avg():\n    assert safe_avg(10.0, 2) == 5.0\n    assert safe_avg(10.0, 0) == 0.0\n",
        )
        self.assertEqual(v_fix.strength, "INTENT_ALIGNED")

        # 2. `docs:` PR with logic drift -> behavior_preserving -> STRONG_CATCH
        docs_intent = classify_pr_intent(commit_message="docs: clarify docstring for calc")
        self.assertEqual(docs_intent.intent, "behavior_preserving")
        v_docs = classify_catch(
            _make_delta(target_symbol="calc", before_repr="10", after_repr="9", before_json=10, after_json=9),
            commit_message="docs: clarify docstring for calc",
        )
        self.assertEqual(v_docs.strength, "STRONG_CATCH")

        # 3. `chore:` PR with pure backward-compatible return schema extension -> INTENT_ALIGNED
        v_chore = classify_catch(
            _make_delta(
                target_symbol="build_report",
                before_repr="{'ok': True}",
                after_repr="{'ok': True, 'v': 2}",
                before_json={"ok": True},
                after_json={"ok": True, "v": 2},
            ),
            commit_message="chore: expose schema version in report",
        )
        self.assertEqual(v_chore.strength, "INTENT_ALIGNED")

        # 4. `worker_error` must NEVER classify as INTENT_ALIGNED
        err_delta = ExecutionDelta(
            case_id="w:err",
            target_symbol="foo",
            module_path="m.py",
            inputs_repr="foo()",
            rationale="err",
            generator="ast_boundary",
            before=ExecutionOutcome(status="worker_error", exception_message="import error"),
            after=ExecutionOutcome(status="worker_error", exception_message="import error"),
            diverged=False,
            delta_kind="worker_error",
            severity="low",
            headline="worker error",
        )
        v_err = classify_catch(err_delta, commit_message="feat: add foo")
        self.assertNotEqual(v_err.strength, "INTENT_ALIGNED")


if __name__ == "__main__":
    unittest.main()
