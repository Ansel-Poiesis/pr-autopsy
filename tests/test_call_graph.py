"""Comprehensive tests for PR-Autopsy v3.0 cross-file call graph & PA011 fusion engine."""

from __future__ import annotations

import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from pr_autopsy.call_graph import (
    BlastRadiusInfo,
    CallGraphCache,
    CallerSeedCandidate,
    CallerUsageSite,
    CrossFileBreakFinding,
    build_blast_radius,
    detect_cross_file_contract_breaks,
)
from pr_autopsy.diff_parser import parse_directory_pair
from pr_autopsy.go_detector import has_go_tree_sitter_support, scan_go_directories
from pr_autopsy.models import (
    ChangedFunction,
    ExecutionDelta,
    ExecutionOutcome,
    FunctionSnapshot,
    ParameterSpec,
)
from pr_autopsy.ts_detector import has_tree_sitter_support, scan_ts_js_directories


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


class TestCallGraphAndPA011(unittest.TestCase):
    """Test 3-language import-aware call graph, 2-hop blast radius, seeds, cache & PA011."""

    def test_python_import_disambiguation_2hop_entrypoints_and_linked_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "before", root / "after"
            base_files = {
                "pkg/__init__.py": "",
                "pkg/pricing.py": (
                    "def calc_discount(amount: float, tier: str = 'std') -> float:\n"
                    "    return amount * 0.9\n"
                ),
                "other/__init__.py": "",
                "other/pricing.py": (
                    "def calc_discount(x: int) -> int:\n"
                    "    return x\n"
                ),
                "other/unrelated.py": (
                    "from other.pricing import calc_discount\n"
                    "def run_unrelated():\n"
                    "    return calc_discount(5)\n"
                ),
                "services/checkout.py": (
                    "from pkg.pricing import calc_discount as cd\n"
                    "def build_invoice(subtotal: float):\n"
                    "    discounted = cd(subtotal, tier='vip')\n"
                    "    return discounted + 5.0\n"
                ),
                "api/routes.py": (
                    "from services.checkout import build_invoice\n"
                    "@app.post('/checkout')\n"
                    "def post_checkout(subtotal: float):\n"
                    "    return build_invoice(subtotal)\n"
                ),
                "tests/test_pricing.py": (
                    "from pkg.pricing import calc_discount\n"
                    "def test_basic():\n"
                    "    assert calc_discount(100.0) == 90.0\n"
                ),
            }
            after_files = dict(base_files)
            after_files["pkg/pricing.py"] = (
                "def calc_discount(amount: float, tier: str = 'std') -> float | None:\n"
                "    if amount <= 0:\n"
                "        return None\n"
                "    return amount * 0.9\n"
            )
            _write_tree(bdir, base_files)
            _write_tree(adir, after_files)

            cfs, _ = parse_directory_pair(bdir, adir)
            blast_map = build_blast_radius(adir, cfs, touched_files={"pkg/pricing.py"})

            key = "pkg/pricing.py::calc_discount"
            self.assertIn(key, blast_map)
            info = blast_map[key]

            # Exact direct caller found, unrelated other/unrelated.py disambiguated out!
            self.assertEqual(len(info.direct_callers), 1)
            direct = info.direct_callers[0]
            self.assertEqual(direct.caller_file, "services/checkout.py")
            self.assertEqual(direct.caller_symbol, "build_invoice")
            self.assertEqual(direct.confidence, "exact")
            self.assertFalse(direct.touched_in_pr)
            self.assertIn("ARITH_OP", direct.usage_ops)
            self.assertIn("NO_NONE_GUARD", direct.usage_ops)

            # 2-hop transitive caller reaches FastAPI POST entrypoint!
            self.assertEqual(len(info.transitive_callers_2hop), 1)
            hop2 = info.transitive_callers_2hop[0]
            self.assertEqual(hop2.caller_file, "api/routes.py")
            self.assertEqual(hop2.caller_symbol, "post_checkout")
            self.assertTrue(hop2.is_entrypoint)
            self.assertEqual(hop2.entrypoint_kind, "http:POST")

            self.assertEqual(len(info.escalated_entrypoints), 1)
            self.assertEqual(info.blast_tier, "PUBLIC_CRITICAL")
            self.assertEqual(info.blast_multiplier, 1.4)
            self.assertEqual(info.linked_test_files, ["tests/test_pricing.py"])
            self.assertEqual(info.impacted_files, ["api/routes.py", "services/checkout.py"])

    def test_python_usage_ops_guarded_vs_unguarded_and_caught_exceptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "core.py": "def fetch_item(cfg: dict):\n    return {'price': 10}\n",
                    "consumers.py": (
                        "from core import fetch_item\n"
                        "def unguarded_sub():\n"
                        "    res = fetch_item({'mode': 'strict'})\n"
                        "    return res['price']\n\n"
                        "def guarded_early_exit():\n"
                        "    res = fetch_item({'mode': 'safe'})\n"
                        "    if res is None:\n"
                        "        return 0\n"
                        "    return res['price']\n\n"
                        "def inline_unpack_and_iter():\n"
                        "    a, b = fetch_item({'k': 1})\n"
                        "    for x in fetch_item({'k': 2}):\n"
                        "        pass\n"
                        "    return a, b\n\n"
                        "def catches_value_error():\n"
                        "    try:\n"
                        "        res = fetch_item({'k': 3})\n"
                        "    except (ValueError, KeyError):\n"
                        "        return None\n"
                        "    return res.total\n"
                    ),
                },
            )
            cf = ChangedFunction(
                module_path="core.py",
                qualname="fetch_item",
                name="fetch_item",
                change_type="modified",
                language="python",
                after=FunctionSnapshot(
                    qualname="fetch_item",
                    name="fetch_item",
                    file_path="core.py",
                    start_line=1,
                    end_line=2,
                    source="def fetch_item(cfg: dict):\n    return {'price': 10}",
                    signature_text="def fetch_item(cfg: dict)",
                    parameters=[ParameterSpec(name="cfg", annotation="dict")],
                ),
            )
            info = build_blast_radius(root, [cf], touched_files={"core.py"})["core.py::fetch_item"]
            by_sym: dict[str, list[CallerUsageSite]] = {}
            for c in info.direct_callers:
                by_sym.setdefault(c.caller_symbol, []).append(c)

            u = by_sym["unguarded_sub"][0]
            self.assertIn("SUBSCRIPT_KEY:price", u.usage_ops)
            self.assertIn("NO_NONE_GUARD", u.usage_ops)

            g = by_sym["guarded_early_exit"][0]
            self.assertIn("SUBSCRIPT_KEY:price", g.usage_ops)
            self.assertNotIn("NO_NONE_GUARD", g.usage_ops)

            iu_ops = [op for c in by_sym["inline_unpack_and_iter"] for op in c.usage_ops]
            self.assertIn("UNPACK:2", iu_ops)
            self.assertIn("ITERATED", iu_ops)

            cv = by_sym["catches_value_error"][0]
            self.assertIn("ValueError", cv.caught_exceptions)
            self.assertIn("KeyError", cv.caught_exceptions)
            # Tracks post-try continuation consumption!
            self.assertIn("ATTR_ACCESS:total", cv.usage_ops)
            self.assertIn("NO_NONE_GUARD", cv.usage_ops)

    def test_caller_seed_harvester_extracts_literals_and_partial_dict_skeletons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "engine_mod.py": "def score(cfg: dict, limit: int = 5):\n    return 0\n",
                    "caller.py": (
                        "from engine_mod import score\n"
                        "def run(dyn_user):\n"
                        "    payload = {'tier': 'gold', 'user': dyn_user, 'retries': 3}\n"
                        "    return score(payload, limit=25)\n"
                    ),
                },
            )
            cf = ChangedFunction(
                module_path="engine_mod.py",
                qualname="score",
                name="score",
                change_type="modified",
                language="python",
                after=FunctionSnapshot(
                    qualname="score",
                    name="score",
                    file_path="engine_mod.py",
                    start_line=1,
                    end_line=2,
                    source="def score(cfg: dict, limit: int = 5):\n    return 0",
                    signature_text="def score(cfg: dict, limit: int = 5)",
                    parameters=[
                        ParameterSpec(name="cfg", annotation="dict"),
                        ParameterSpec(name="limit", annotation="int", has_default=True, default_value=5),
                    ],
                ),
            )
            info = build_blast_radius(root, [cf], touched_files={"engine_mod.py"})["engine_mod.py::score"]
            self.assertEqual(len(info.caller_seeds), 1)
            seed = info.caller_seeds[0]
            self.assertEqual(seed.kwargs_literals.get("limit"), 25)
            self.assertEqual(seed.kwargs_literals.get("cfg"), {"tier": "gold", "retries": 3})
            self.assertEqual(seed.dict_keys_used.get("cfg"), ["tier", "user", "retries"])

    def test_blast_tiers_isolated_local_module_cross_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "a/iso.py": "def f_iso(): return 1\n",
                    "a/loc.py": "def f_loc(): return 1\ndef helper(): return f_loc()\n",
                    "a/mod_t.py": "def f_mod(): return 1\n",
                    "a/mod_c.py": "from a.mod_t import f_mod\ndef use_mod(): return f_mod()\n",
                    "a/xf_t.py": "def f_xf(): return 1\n",
                    "b/xf_c.py": "from a.xf_t import f_xf\ndef use_xf(): return f_xf()\n",
                },
            )
            cfs = [
                ChangedFunction(module_path=mp, qualname=nm, name=nm, change_type="modified", language="python")
                for mp, nm in [
                    ("a/iso.py", "f_iso"),
                    ("a/loc.py", "f_loc"),
                    ("a/mod_t.py", "f_mod"),
                    ("a/xf_t.py", "f_xf"),
                ]
            ]
            bm = build_blast_radius(root, cfs)
            self.assertEqual(bm["a/iso.py::f_iso"].blast_tier, "ISOLATED")
            self.assertEqual(bm["a/iso.py::f_iso"].blast_multiplier, 1.0)
            self.assertEqual(bm["a/loc.py::f_loc"].blast_tier, "LOCAL")
            self.assertEqual(bm["a/loc.py::f_loc"].blast_multiplier, 1.08)
            self.assertEqual(bm["a/mod_t.py::f_mod"].blast_tier, "MODULE")
            self.assertEqual(bm["a/mod_t.py::f_mod"].blast_multiplier, 1.15)
            self.assertEqual(bm["a/xf_t.py::f_xf"].blast_tier, "CROSS_FILE")
            self.assertEqual(bm["a/xf_t.py::f_xf"].blast_multiplier, 1.25)

    def test_pa011_static_signature_contract_breaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "before", root / "after"
            base = {
                "lib/math_ops.py": (
                    "def compute(a: int, b: int, legacy: bool = False) -> int:\n"
                    "    return a + b\n\n"
                    "def transfer(src: str, dst: str) -> str:\n"
                    "    return f'{src}->{dst}'\n"
                ),
                "app/caller_untouched.py": (
                    "from lib.math_ops import compute, transfer\n"
                    "def job_a():\n"
                    "    return compute(1, 2, legacy=True)\n\n"
                    "def job_b():\n"
                    "    return transfer('acct1', 'acct2')\n"
                ),
                "app/caller_touched.py": (
                    "from lib.math_ops import compute\n"
                    "def job_touched():\n"
                    "    return compute(1, 2, legacy=True)\n"
                ),
            }
            after = dict(base)
            after["lib/math_ops.py"] = (
                "def compute(a: int, b: int, currency: str) -> int:\n"
                "    return a + b\n\n"
                "def transfer(dst: str, src: str) -> str:\n"
                "    return f'{src}->{dst}'\n"
            )
            _write_tree(bdir, base)
            _write_tree(adir, after)

            cfs, _ = parse_directory_pair(bdir, adir)
            touched = {"lib/math_ops.py", "app/caller_touched.py"}
            bm = build_blast_radius(adir, cfs, touched_files=touched)
            findings = detect_cross_file_contract_breaks(cfs, bm, execution_deltas=[])

            kinds = {(f.target_symbol, f.caller_file, f.break_kind) for f in findings}
            self.assertIn(("compute", "app/caller_untouched.py", "signature_param_removed"), kinds)
            self.assertIn(("compute", "app/caller_untouched.py", "signature_required_param_added"), kinds)
            self.assertIn(("transfer", "app/caller_untouched.py", "signature_positional_mismatch"), kinds)
            # Touched caller excluded by default
            self.assertFalse(any(f.caller_file == "app/caller_touched.py" for f in findings))
            # Check CheatSignal conversion
            sig = findings[0].to_cheat_signal()
            self.assertEqual(sig.rule_id, "PA011")
            self.assertEqual(sig.severity, "high")

    def test_pa011_dynamic_static_fusion_none_dict_key_exception_and_unpack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "billing.py": (
                        "def quote(amount: float):\n"
                        "    return None\n"
                    ),
                    "consumers.py": (
                        "from billing import quote\n"
                        "def bad_arith():\n"
                        "    q = quote(100.0)\n"
                        "    return q + 5.0\n\n"
                        "def safe_arith():\n"
                        "    q = quote(100.0)\n"
                        "    if q is None:\n"
                        "        return 0.0\n"
                        "    return q + 5.0\n\n"
                        "def dict_consumer():\n"
                        "    q = quote(100.0)\n"
                        "    return q['tax']\n\n"
                        "def uncaught_consumer():\n"
                        "    return quote(-1.0)\n\n"
                        "def caught_consumer():\n"
                        "    try:\n"
                        "        return quote(-1.0)\n"
                        "    except ValueError:\n"
                        "        return 0.0\n\n"
                        "def unpack_consumer():\n"
                        "    a, b = quote(10.0)\n"
                        "    return a + b\n"
                    ),
                },
            )
            cf = ChangedFunction(
                module_path="billing.py",
                qualname="quote",
                name="quote",
                change_type="modified",
                language="python",
                before=FunctionSnapshot(
                    qualname="quote",
                    name="quote",
                    file_path="billing.py",
                    start_line=1,
                    end_line=2,
                    source="def quote(amount: float): return 1.0",
                    signature_text="def quote(amount: float)",
                    parameters=[ParameterSpec(name="amount", annotation="float")],
                ),
                after=FunctionSnapshot(
                    qualname="quote",
                    name="quote",
                    file_path="billing.py",
                    start_line=1,
                    end_line=2,
                    source="def quote(amount: float): return None",
                    signature_text="def quote(amount: float)",
                    parameters=[ParameterSpec(name="amount", annotation="float")],
                ),
            )
            bm = build_blast_radius(root, [cf], touched_files={"billing.py"})

            deltas = [
                # 1. float -> None return drift
                ExecutionDelta(
                    case_id="c1",
                    target_symbol="quote",
                    module_path="billing.py",
                    inputs_repr="quote(amount=0.0)",
                    rationale="zero",
                    generator="ast_boundary",
                    before=ExecutionOutcome(status="ok", return_repr="10.0", return_type="float", return_json=10.0),
                    after=ExecutionOutcome(status="ok", return_repr="None", return_type="NoneType", return_json=None),
                    diverged=True,
                    delta_kind="return_type_changed",
                    severity="high",
                    headline="float -> None",
                ),
                # 2. Dict missing 'tax' key
                ExecutionDelta(
                    case_id="c2",
                    target_symbol="quote",
                    module_path="billing.py",
                    inputs_repr="quote(amount=100.0)",
                    rationale="dict",
                    generator="ast_boundary",
                    before=ExecutionOutcome(
                        status="ok",
                        return_repr="{'total': 100, 'tax': 8}",
                        return_type="dict",
                        return_json={"total": 100, "tax": 8},
                    ),
                    after=ExecutionOutcome(
                        status="ok",
                        return_repr="{'total': 100}",
                        return_type="dict",
                        return_json={"total": 100},
                    ),
                    diverged=True,
                    delta_kind="return_mismatch",
                    severity="medium",
                    headline="missing key",
                ),
                # 3. Newly raised ValueError
                ExecutionDelta(
                    case_id="c3",
                    target_symbol="quote",
                    module_path="billing.py",
                    inputs_repr="quote(amount=-1.0)",
                    rationale="neg",
                    generator="ast_boundary",
                    before=ExecutionOutcome(status="ok", return_repr="0.0", return_type="float", return_json=0.0),
                    after=ExecutionOutcome(status="exception", exception_type="ValueError", exception_message="neg"),
                    diverged=True,
                    delta_kind="exception_introduced",
                    severity="high",
                    headline="new ValueError",
                ),
                # 4. Tuple length 2 -> 3 unpack break
                ExecutionDelta(
                    case_id="c4",
                    target_symbol="quote",
                    module_path="billing.py",
                    inputs_repr="quote(amount=10.0)",
                    rationale="tuple",
                    generator="ast_boundary",
                    before=ExecutionOutcome(status="ok", return_repr="(1, 2)", return_type="tuple", return_json=[1, 2]),
                    after=ExecutionOutcome(status="ok", return_repr="(1, 2, 3)", return_type="tuple", return_json=[1, 2, 3]),
                    diverged=True,
                    delta_kind="return_mismatch",
                    severity="medium",
                    headline="tuple len changed",
                ),
            ]
            findings = detect_cross_file_contract_breaks([cf], bm, execution_deltas=deltas)
            by_caller_kind = {(f.caller_symbol, f.break_kind) for f in findings}

            # Unguarded arith crashes, guarded arith does NOT!
            self.assertIn(("bad_arith", "return_none_unguarded"), by_caller_kind)
            self.assertNotIn(("safe_arith", "return_none_unguarded"), by_caller_kind)
            # Dict key 'tax' dropped!
            self.assertIn(("dict_consumer", "missing_dict_key"), by_caller_kind)
            # Uncaught ValueError flagged, caught ValueError NOT flagged!
            self.assertIn(("uncaught_consumer", "uncaught_exception"), by_caller_kind)
            self.assertNotIn(("caught_consumer", "uncaught_exception"), by_caller_kind)
            # Unpack arity mismatch!
            self.assertIn(("unpack_consumer", "unpack_arity_mismatch"), by_caller_kind)

    def test_ts_js_and_go_multilang_call_graph(self) -> None:
        if has_tree_sitter_support():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bdir, adir = root / "before", root / "after"
                ts_base = {
                    "tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}',
                    "src/lib/calc.ts": "export function calcTax(n: number) { return { tax: n * 0.1 }; }\n",
                    "src/routes/order.ts": (
                        "import { calcTax } from '@/lib/calc';\n"
                        "export async function POST(req: Request) {\n"
                        "  const res = calcTax(100);\n"
                        "  return res.tax;\n"
                        "}\n"
                    ),
                    "src/routes/safe.ts": (
                        "import { calcTax } from '../lib/calc';\n"
                        "export function safeRead() {\n"
                        "  const res = calcTax(50);\n"
                        "  return res?.tax ?? 0;\n"
                        "}\n"
                    ),
                    "src/lib/calc.test.ts": (
                        "import { calcTax } from './calc';\n"
                        "test('tax', () => { expect(calcTax(10).tax).toBe(1); });\n"
                    ),
                }
                ts_after = dict(ts_base)
                ts_after["src/lib/calc.ts"] = "export function calcTax(n: number) { return null; }\n"
                _write_tree(bdir, ts_base)
                _write_tree(adir, ts_after)

                _, ts_cfs, _ = scan_ts_js_directories(bdir, adir)
                bm = build_blast_radius(adir, ts_cfs, touched_files={"src/lib/calc.ts"})
                info = bm["src/lib/calc.ts::calcTax"]
                self.assertEqual(info.blast_tier, "PUBLIC_CRITICAL")
                self.assertEqual(info.linked_test_files, ["src/lib/calc.test.ts"])
                by_file = {c.caller_file: c for c in info.direct_callers}
                self.assertIn("src/routes/order.ts", by_file)
                self.assertEqual(by_file["src/routes/order.ts"].entrypoint_kind, "http:POST")
                self.assertIn("ATTR_ACCESS:tax", by_file["src/routes/order.ts"].usage_ops)
                self.assertIn("NO_NONE_GUARD", by_file["src/routes/order.ts"].usage_ops)
                # Optional chaining `res?.tax` is guarded!
                self.assertNotIn("NO_NONE_GUARD", by_file["src/routes/safe.ts"].usage_ops)

        if has_go_tree_sitter_support():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bdir, adir = root / "before", root / "after"
                go_base = {
                    "billing/quote.go": (
                        "package billing\n"
                        "func Quote(n int) int {\n"
                        "    return n * 2\n"
                        "}\n"
                    ),
                    "api/handler.go": (
                        "package api\n"
                        "import (\n"
                        "    \"net/http\"\n"
                        "    bill \"example.com/demo/billing\"\n"
                        ")\n"
                        "func ServeHTTP(w http.ResponseWriter, r *http.Request) {\n"
                        "    q := bill.Quote(42)\n"
                        "    _ = q + 1\n"
                        "}\n"
                    ),
                    "billing/quote_test.go": (
                        "package billing\n"
                        "import \"testing\"\n"
                        "func TestQuote(t *testing.T) { _ = Quote(1) }\n"
                    ),
                }
                go_after = dict(go_base)
                go_after["billing/quote.go"] = (
                    "package billing\n"
                    "func Quote(n int) int {\n"
                    "    return n * 3\n"
                    "}\n"
                )
                _write_tree(bdir, go_base)
                _write_tree(adir, go_after)

                _, go_cfs, _ = scan_go_directories(bdir, adir)
                bm = build_blast_radius(adir, go_cfs, touched_files={"billing/quote.go"})
                info = bm["billing/quote.go::Quote"]
                self.assertEqual(info.blast_tier, "PUBLIC_CRITICAL")
                self.assertEqual(info.linked_test_files, ["billing/quote_test.go"])
                self.assertEqual(len(info.direct_callers), 1)
                self.assertEqual(info.direct_callers[0].caller_file, "api/handler.go")
                self.assertEqual(info.direct_callers[0].entrypoint_kind, "http:ServeHTTP")
                self.assertIn("ARITH_OP", info.direct_callers[0].usage_ops)

    def test_git_repo_mode_and_sqlite_cache_performance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            cache_db = root / "cg_cache.sqlite"

            # Create a 120-file repo to benchmark git grep + SQLite incremental cache
            files: dict[str, str] = {
                "core/tax.py": "def compute_tax(amount: float) -> float:\n    return amount * 0.08\n",
                "services/order.py": (
                    "from core.tax import compute_tax\n"
                    "def create_order(amount: float) -> float:\n"
                    "    t = compute_tax(amount)\n"
                    "    return amount + t\n"
                ),
            }
            for i in range(118):
                files[f"noise/mod_{i:03d}.py"] = (
                    f"def helper_{i}(x: int) -> int:\n"
                    f"    return x + {i}\n"
                )
            _write_tree(repo, files)

            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=str(repo), check=True)
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

            cf = ChangedFunction(
                module_path="core/tax.py",
                qualname="compute_tax",
                name="compute_tax",
                change_type="modified",
                language="python",
            )

            # Cold run via Git HEAD ref
            t0 = time.perf_counter()
            bm1 = build_blast_radius(repo, [cf], touched_files={"core/tax.py"}, git_ref="HEAD", cache_path=cache_db)
            cold_ms = (time.perf_counter() - t0) * 1000.0

            # Warm run via SQLite cache
            t1 = time.perf_counter()
            bm2 = build_blast_radius(repo, [cf], touched_files={"core/tax.py"}, git_ref="HEAD", cache_path=cache_db)
            warm_ms = (time.perf_counter() - t1) * 1000.0

            self.assertEqual(bm1["core/tax.py::compute_tax"].model_dump(), bm2["core/tax.py::compute_tax"].model_dump())
            self.assertEqual(len(bm2["core/tax.py::compute_tax"].direct_callers), 1)
            self.assertTrue(cache_db.is_file())
            self.assertLess(warm_ms, 5000.0, f"Unexpectedly slow warm run: {warm_ms:.1f}ms (cold {cold_ms:.1f}ms)")

            # Verify SQLite cache directly records hits on repeat lookup (EOL-normalized)
            with CallGraphCache(cache_db) as cg:
                import hashlib
                raw = (repo / "services/order.py").read_bytes().replace(b"\r\n", b"\n")
                hit = cg.get(hashlib.sha1(raw).hexdigest(), "python")
                self.assertIsNotNone(hit)
                self.assertEqual(cg.hits, 1)

            # Working-tree Git mode (`git_ref=None`) also picks up untracked new callers!
            (repo / "services/untracked_cli.py").write_text(
                "from core.tax import compute_tax\n"
                "@app.command()\n"
                "def cli_run():\n"
                "    return compute_tax(50.0)\n",
                encoding="utf-8",
                newline="\n",
            )
            bm_wt = build_blast_radius(repo, [cf], touched_files={"core/tax.py"}, git_ref=None)
            wt_info = bm_wt["core/tax.py::compute_tax"]
            self.assertEqual(wt_info.blast_tier, "PUBLIC_CRITICAL")
            self.assertTrue(any(e.entrypoint_kind == "cli" and e.caller_file == "services/untracked_cli.py" for e in wt_info.escalated_entrypoints))

    def test_python_class_method_disambiguation_and_mcp_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "svc/billing.py": (
                        "class BillingService:\n"
                        "    def charge(self, amt: float) -> float:\n"
                        "        return amt\n"
                        "    def run_all(self, amt: float) -> float:\n"
                        "        return self.charge(amt)\n"
                    ),
                    "app/tool.py": (
                        "from svc.billing import BillingService\n"
                        "@mcp.tool()\n"
                        "def tool_charge(svc: BillingService, amt: float):\n"
                        "    return svc.charge(amt)\n"
                    ),
                    "other/noise.py": (
                        "class Battery:\n"
                        "    def charge(self, pct: int):\n"
                        "        return pct\n"
                        "def fill(b: Battery):\n"
                        "    return b.charge(100)\n"
                    ),
                },
            )
            cf = ChangedFunction(
                module_path="svc/billing.py",
                qualname="BillingService.charge",
                name="charge",
                change_type="modified",
                language="python",
            )
            info = build_blast_radius(root, [cf], touched_files={"svc/billing.py"})["svc/billing.py::BillingService.charge"]
            caller_files = {c.caller_file for c in info.direct_callers}
            self.assertIn("svc/billing.py", caller_files)
            self.assertIn("app/tool.py", caller_files)
            # Battery.charge in unrelated other/noise.py MUST NOT match BillingService.charge!
            self.assertNotIn("other/noise.py", caller_files)
            self.assertEqual(info.blast_tier, "PUBLIC_CRITICAL")
            self.assertTrue(any(e.entrypoint_kind == "mcp_tool" for e in info.escalated_entrypoints))

    def test_pa011_exception_hierarchy_and_type_incompatibility_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "api.py": "def fetch(x: int): return x\n",
                    "users.py": (
                        "from api import fetch\n"
                        "def catches_lookup():\n"
                        "    try:\n"
                        "        return fetch(1)\n"
                        "    except LookupError:\n"
                        "        return None\n\n"
                        "def catches_wrong():\n"
                        "    try:\n"
                        "        return fetch(1)\n"
                        "    except TypeError:\n"
                        "        return None\n\n"
                        "def iter_consumer():\n"
                        "    for item in fetch(1):\n"
                        "        pass\n\n"
                        "def attr_consumer():\n"
                        "    return fetch(1).amount\n"
                    ),
                },
            )
            cf = ChangedFunction(
                module_path="api.py",
                qualname="fetch",
                name="fetch",
                change_type="modified",
                language="python",
                before=FunctionSnapshot(
                    qualname="fetch", name="fetch", file_path="api.py", start_line=1, end_line=1,
                    source="def fetch(x: int): return x", signature_text="def fetch(x: int)",
                    parameters=[ParameterSpec(name="x", annotation="int")],
                ),
                after=FunctionSnapshot(
                    qualname="fetch", name="fetch", file_path="api.py", start_line=1, end_line=1,
                    source="def fetch(x: int): return x", signature_text="def fetch(x: int)",
                    parameters=[ParameterSpec(name="x", annotation="int")],
                ),
            )
            bm = build_blast_radius(root, [cf], touched_files={"api.py"})
            deltas = [
                ExecutionDelta(
                    case_id="e1", target_symbol="fetch", module_path="api.py",
                    inputs_repr="fetch(1)", rationale="keyerr", generator="ast_boundary",
                    before=ExecutionOutcome(status="ok", return_repr="1", return_type="int", return_json=1),
                    after=ExecutionOutcome(status="exception", exception_type="KeyError", exception_message="'k'"),
                    diverged=True, delta_kind="exception_introduced", severity="high", headline="KeyError",
                ),
                ExecutionDelta(
                    case_id="e2", target_symbol="fetch", module_path="api.py",
                    inputs_repr="fetch(2)", rationale="noniter", generator="ast_boundary",
                    before=ExecutionOutcome(status="ok", return_repr="[1]", return_type="list", return_json=[1]),
                    after=ExecutionOutcome(status="ok", return_repr="42", return_type="int", return_json=42),
                    diverged=True, delta_kind="return_type_changed", severity="high", headline="list->int",
                ),
                ExecutionDelta(
                    case_id="e3", target_symbol="fetch", module_path="api.py",
                    inputs_repr="fetch(3)", rationale="obj2dict", generator="ast_boundary",
                    before=ExecutionOutcome(status="ok", return_repr="Order(1)", return_type="Order"),
                    after=ExecutionOutcome(status="ok", return_repr="{'amount': 1}", return_type="dict", return_json={"amount": 1}),
                    diverged=True, delta_kind="return_type_changed", severity="high", headline="Order->dict",
                ),
            ]
            findings = detect_cross_file_contract_breaks([cf], bm, execution_deltas=deltas)
            pairs = {(f.caller_symbol, f.break_kind) for f in findings}
            # KeyError is a subclass of LookupError -> caught by catches_lookup, NOT caught by catches_wrong!
            self.assertNotIn(("catches_lookup", "uncaught_exception"), pairs)
            self.assertIn(("catches_wrong", "uncaught_exception"), pairs)
            self.assertIn(("iter_consumer", "return_type_incompatible"), pairs)
            self.assertIn(("attr_consumer", "return_type_incompatible"), pairs)

    def test_ts_jsx_express_cjs_and_pa011_missing_key(self) -> None:
        if not has_tree_sitter_support():
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "src/pricing.ts": "export function getQuote(x: number) { return { total: x }; }\n",
                    "src/server.js": (
                        "const { getQuote } = require('./pricing');\n"
                        "app.post('/quote', (req, res) => {\n"
                        "  const { total, tax } = getQuote(100);\n"
                        "  return total + tax;\n"
                        "});\n"
                    ),
                },
            )
            cf = ChangedFunction(
                module_path="src/pricing.ts",
                qualname="getQuote",
                name="getQuote",
                change_type="modified",
                language="typescript",
            )
            bm = build_blast_radius(root, [cf], touched_files={"src/pricing.ts"})
            info = bm["src/pricing.ts::getQuote"]
            self.assertEqual(info.blast_tier, "PUBLIC_CRITICAL")
            self.assertEqual(len(info.direct_callers), 1)
            c = info.direct_callers[0]
            self.assertEqual(c.entrypoint_kind, "http:POST")
            self.assertIn("ATTR_ACCESS:tax", c.usage_ops)

            delta = ExecutionDelta(
                case_id="ts1", target_symbol="getQuote", module_path="src/pricing.ts", language="typescript",
                inputs_repr="getQuote(100)", rationale="key", generator="ast_boundary",
                before=ExecutionOutcome(status="ok", return_repr="{total:100,tax:8}", return_type="object", return_json={"total": 100, "tax": 8}),
                after=ExecutionOutcome(status="ok", return_repr="{total:100}", return_type="object", return_json={"total": 100}),
                diverged=True, delta_kind="return_mismatch", severity="medium", headline="dropped tax",
            )
            findings = detect_cross_file_contract_breaks([cf], bm, execution_deltas=[delta])
            self.assertTrue(any(f.break_kind == "missing_dict_key" and f.caller_file == "src/server.js" for f in findings))

    def test_round3_deadline_monotonic_and_short_class_method_prefilter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "js/i18n.js": "class I18n {\n  static t(key) { return key; }\n}\n",
                    "js/panel.js": "function renderTitle() {\n  return I18n.t('app.title');\n}\n",
                    "js/noise.js": "function loop(items) {\n  for (const t of items) { console.log(t); }\n}\n",
                },
            )
            cf = ChangedFunction(
                module_path="js/i18n.js",
                qualname="I18n.t",
                name="t",
                change_type="modified",
                language="javascript",
            )
            # 1. Expired deadline stops gracefully without raising
            expired = build_blast_radius(
                root, [cf], touched_files={"js/i18n.js"}, deadline_monotonic=time.monotonic() - 1.0
            )
            self.assertIn("js/i18n.js::I18n.t", expired)
            self.assertEqual(expired["js/i18n.js::I18n.t"].direct_callers, [])

            # 2. Normal deadline still discovers exact caller of 1-char class method `I18n.t` while ignoring `noise.js`
            if has_tree_sitter_support():
                normal = build_blast_radius(root, [cf], touched_files={"js/i18n.js"})
                info = normal["js/i18n.js::I18n.t"]
                caller_files = [c.caller_file for c in info.direct_callers]
                self.assertIn("js/panel.js", caller_files)
                self.assertNotIn("js/noise.js", caller_files)


if __name__ == "__main__":
    unittest.main()
