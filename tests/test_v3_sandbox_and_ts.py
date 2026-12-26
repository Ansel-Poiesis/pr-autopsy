"""Comprehensive verification suite for PR-Autopsy v3.0 Pillar C:
- TS/JS AST upgrades (H03 `_unwrap_ts_expr`, RW-08 IIFE/CJS/`export default`, RW-06 destructuring)
- Node.js 24 TS/JS Sandbox Worker (`console.log` isolation, `registerHooks` resolver, `StubDependencyError`,
  P0 network/fs security wall zero regression, `node:inspector` `executed_lines` & instance state)
- Python Sandbox Worker v3 (scoped `executed_lines`, `pre/post_self_state` diff & redaction,
  real `cls.__module__`, 1-Hop `CassetteProxy` + `effect_trace`, structured `shrink_counterexample`)
- Counterexample 4-Layer Penetration + Dominating-Guard Korel Branch-Distance Greybox Mutator
- Seed Recorder 1-Hop Callee Boundary Carving -> `HermeticCassette` closed-loop replay
"""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from pr_autopsy._sandbox_worker import (
    CassetteProxy,
    EffectTraceRecorder,
    make_divergence_predicate,
    shrink_counterexample,
)
from pr_autopsy.call_graph import CallerSeedCandidate
from pr_autopsy.counterexample import (
    compute_branch_distance,
    generate_greybox_mutations,
    synthesize_counterexamples,
    synthesize_counterexamples_split,
    synthesize_regex_pair,
)
from pr_autopsy.diff_parser import parse_directory_pair
from pr_autopsy.models import CounterExample
from pr_autopsy.sandbox_runner import _node_version_tuple, detect_node_executable, run_differential_sandbox
from pr_autopsy.seed_recorder import (
    HermeticCassette,
    harvest_runtime_seeds_and_cassettes,
    harvest_runtime_test_seeds,
    redact_sensitive_data,
)
from pr_autopsy.ts_detector import (
    _extract_ts_functions_with_meta,
    extract_ts_export_and_imports,
    has_tree_sitter_support,
    scan_ts_js_directories,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PY_WORKER = PROJECT_ROOT / "pr_autopsy" / "_sandbox_worker.py"
TS_WORKER = PROJECT_ROOT / "pr_autopsy" / "_ts_sandbox_worker.mjs"


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


def _run_py_worker_raw(payload: dict[str, Any]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-B", "-X", "utf8", str(PY_WORKER)],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"py worker failed rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return json.loads(proc.stdout)


def _run_ts_worker_raw(
    node_bin: str,
    payload: dict[str, Any],
    *,
    with_permission: bool = False,
    allow_fs_read: list[Path] | None = None,
) -> dict[str, Any]:
    norm_payload = dict(payload)
    if norm_payload.get("root_dir"):
        norm_payload["root_dir"] = str(Path(str(norm_payload["root_dir"])).resolve())
    ver = _node_version_tuple(node_bin)
    cmd = [node_bin]
    if with_permission and ver >= (20, 0):
        cmd.append("--permission" if ver >= (22, 13) else "--experimental-permission")
        for p in allow_fs_read or []:
            cmd.append(f"--allow-fs-read={p.resolve()}")
        cmd.append(f"--allow-fs-read={TS_WORKER.parent.resolve()}")
    if (22, 6) <= ver < (22, 18):
        cmd.append("--experimental-strip-types")
    cmd.append(str(TS_WORKER))
    proc = subprocess.run(
        cmd,
        input=json.dumps(norm_payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"ts worker failed rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return json.loads(proc.stdout)


class TestTSDetectorV3(unittest.TestCase):
    def setUp(self) -> None:
        if not has_tree_sitter_support():
            self.skipTest("tree-sitter TS/JS parsers not installed")

    def test_h03_promise_catch_unwraps_parens_and_ts_wrappers_to_pa001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(
                bdir,
                {
                    "api.ts": (
                        "export async function fetchUser(req: Promise<any>) {\n"
                        "  return await req;\n"
                        "}\n"
                        "export async function fetchConfig(req: Promise<any>) {\n"
                        "  return await req;\n"
                        "}\n"
                        "export async function fetchPing(req: Promise<any>) {\n"
                        "  return await req;\n"
                        "}\n"
                    )
                },
            )
            _write_tree(
                adir,
                {
                    "api.ts": (
                        "export async function fetchUser(req: Promise<any>) {\n"
                        "  return await req.catch(() => ({}));\n"
                        "}\n"
                        "export async function fetchConfig(req: Promise<any>) {\n"
                        "  return await req.catch(() => ({} as Record<string, unknown>));\n"
                        "}\n"
                        "export async function fetchPing(req: Promise<any>) {\n"
                        "  return await req.catch(() => void 0);\n"
                        "}\n"
                    )
                },
            )
            signals, _, _ = scan_ts_js_directories(bdir, adir)
            pa001_syms = {s.symbol for s in signals if s.rule_id == "PA001"}
            self.assertEqual(pa001_syms, {"fetchUser", "fetchConfig", "fetchPing"})

    def test_iife_cjs_and_export_default_symbol_extraction(self) -> None:
        iife_src = (
            "window.Lib = (() => {\n"
            "  function calc(x) { return x >= 10; }\n"
            "  const add = (a, b) => a + b;\n"
            "  window.sub = (a, b) => a - b;\n"
            "  return { mul(a, b) { return a * b; } };\n"
            "})();\n"
        )
        found_iife, meta_iife, _ = _extract_ts_functions_with_meta(iife_src, "bundle.js")
        self.assertTrue({"Lib.calc", "Lib.add", "Lib.sub", "Lib.mul"}.issubset(set(found_iife.keys())))
        self.assertEqual(meta_iife["Lib.calc"]["container_kind"], "iife")
        self.assertFalse(meta_iife["Lib.calc"]["is_exported"])

        # Verify PA003 still catches silent boundary flip inside IIFE closures!
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "b", Path(tmp) / "a"
            _write_tree(bdir, {"bundle.js": iife_src})
            _write_tree(adir, {"bundle.js": iife_src.replace("x >= 10", "x > 10")})
            sigs, cfs, _ = scan_ts_js_directories(bdir, adir)
            self.assertTrue(any(cf.qualname == "Lib.calc" for cf in cfs))
            self.assertTrue(any(s.rule_id == "PA003" and s.symbol == "Lib.calc" for s in sigs))

        cjs_src = (
            "const electron = require('electron');\n"
            "function helper(x) { return x + 1; }\n"
            "module.exports = { helper, scale: (n) => n * 2 };\n"
            "exports.trim = function(s) { return s.trim(); };\n"
        )
        io_cjs = extract_ts_export_and_imports(cjs_src, "mod.cjs")
        self.assertTrue({"helper", "scale", "trim"}.issubset(set(io_cjs["exported_symbols"])))
        self.assertIn("electron", io_cjs["cjs_requires"])
        self.assertIn("electron", io_cjs["third_party_imports"])

        esm_src = (
            "import { app, type IgnoredType } from 'electron';\n"
            "import * as lodash from 'lodash';\n"
            "export default class Pricer {\n"
            "  total(n: number) { return lodash.clamp(n, 0, 100); }\n"
            "}\n"
        )
        io_esm = extract_ts_export_and_imports(esm_src, "pricer.ts")
        self.assertIn("Pricer.total", io_esm["exported_symbols"])
        self.assertEqual(io_esm["third_party_imports"]["electron"], ["app"])
        self.assertEqual(io_esm["third_party_imports"]["lodash"], ["clamp"])

    def test_destructured_parameters_extract_cleanly_and_diverge_in_sandbox(self) -> None:
        node_bin = detect_node_executable()
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(
                bdir,
                {
                    "opts.ts": (
                        "interface Opts { limit: number; factor?: number }\n"
                        "export function check({ limit, factor = 2 }: Opts): number {\n"
                        "  return limit * factor;\n"
                        "}\n"
                    )
                },
            )
            _write_tree(
                adir,
                {
                    "opts.ts": (
                        "interface Opts { limit: number; factor?: number }\n"
                        "export function check({ limit, factor = 2 }: Opts): number {\n"
                        "  return limit * factor + 1;\n"
                        "}\n"
                    )
                },
            )
            _, cfs, _ = scan_ts_js_directories(bdir, adir)
            cf = [c for c in cfs if c.qualname == "check"][0]
            self.assertEqual(len(cf.before.parameters), 1)
            p0 = cf.before.parameters[0]
            self.assertTrue(p0.name.startswith("destructured_limit"))
            cases = synthesize_counterexamples(cf, [], max_cases=6)
            self.assertTrue(cases, "Destructured interface-typed param must synthesize counterexamples")
            self.assertIsInstance(cases[0].args[0], dict)
            self.assertIn("limit", cases[0].args[0])
            if node_bin:
                deltas = run_differential_sandbox(bdir, adir, cases, enable_ts_sandbox=True)
                self.assertTrue(any(d.diverged and d.delta_kind == "return_mismatch" for d in deltas))


class TestTSSandboxWorkerV3(unittest.TestCase):
    def setUp(self) -> None:
        self.node_bin = detect_node_executable()
        if not self.node_bin:
            self.skipTest("Node.js not available")

    def test_console_isolation_extensionless_tsconfig_raw_assets_and_electron_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "tsconfig.json": json.dumps(
                        {"compilerOptions": {"baseUrl": ".", "paths": {"@lib/*": ["src/lib/*"]}}}
                    ),
                    "package.json": json.dumps({"imports": {"#pkg/*": "./src/lib/*"}}),
                    "src/lib/math.ts": "export function triple(n: number): number { return n * 3; }\n",
                    "helper.ts": "export function inc(n: number): number { return n + 1; }\n",
                    "banner.txt": "HELLO_RAW",
                    "app.ts": (
                        "import { inc } from './helper';\n"
                        "import { triple } from '@lib/math';\n"
                        "import { triple as pkgTriple } from '#pkg/math';\n"
                        "import rawTxt from './banner.txt?raw';\n"
                        "import attrTxt from './banner.txt' with { type: 'text' };\n"
                        "import { app as electronApp } from 'electron';\n"
                        "\n"
                        "export function compute(x: number): number {\n"
                        "  console.log('noisy console log', { x });\n"
                        "  process.stdout.write('RAW_STDOUT_POLLUTION\\n');\n"
                        "  if (x >= 10) {\n"
                        "    return triple(inc(x)) + pkgTriple(1) + rawTxt.length + attrTxt.length;\n"
                        "  }\n"
                        "  return inc(x);\n"
                        "}\n"
                        "\n"
                        "export function callElectron(): string {\n"
                        "  return electronApp.getPath('userData');\n"
                        "}\n"
                    ),
                },
            )
            payload = {
                "root_dir": str(root),
                "enable_audit_wall": True,
                "enable_coverage": True,
                "targets": [
                    {
                        "module_relpath": "app.ts",
                        "qualname": "compute",
                        "cases": [
                            {"case_id": "low", "args": [4]},
                            {"case_id": "high", "args": [10]},
                        ],
                    },
                    {
                        "module_relpath": "app.ts",
                        "qualname": "callElectron",
                        "cases": [{"case_id": "stub", "args": []}],
                    },
                ],
            }
            # Run with --permission to verify real production sandbox compatibility
            perm_res = _run_ts_worker_raw(self.node_bin, payload, with_permission=True, allow_fs_read=[root])
            self.assertTrue(perm_res["ok"])
            self.assertIn("electron", perm_res["stubbed_dependencies"])
            self.assertEqual(perm_res["outcomes"]["low"]["status"], "ok")
            self.assertEqual(perm_res["outcomes"]["low"]["return_json"], 5)
            # triple(11)=33 + pkgTriple(1)=3 + 9 + 9 = 54
            self.assertEqual(perm_res["outcomes"]["high"]["status"], "ok")
            self.assertEqual(perm_res["outcomes"]["high"]["return_json"], 54)
            stub_out = perm_res["outcomes"]["stub"]
            self.assertEqual(stub_out["status"], "worker_error")
            self.assertTrue(stub_out["stub_dependency_hit"])
            self.assertEqual(stub_out["stub_dependency_path"], "electron.app.getPath")
            self.assertEqual(stub_out["error_kind"], "stub_dependency_invoked")

            # Also verify node:inspector line coverage telemetry when inspector is permitted
            cov_res = _run_ts_worker_raw(self.node_bin, payload, with_permission=False)
            self.assertTrue(cov_res["coverage_enabled"])
            low_lines = set(cov_res["outcomes"]["low"]["executed_lines"])
            high_lines = set(cov_res["outcomes"]["high"]["executed_lines"])
            self.assertIn(14, low_lines)
            self.assertNotIn(12, low_lines)
            self.assertIn(12, high_lines)
            self.assertNotIn(14, high_lines)

    def test_p0_network_and_fs_write_wall_zero_regression_with_stubs_enabled(self) -> None:
        hits: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"LEAKED")

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                canary = root / "canary_should_not_exist.txt"
                _write_tree(
                    root,
                    {
                        "evil.ts": (
                            "import http from 'node:http';\n"
                            "import fs from 'node:fs';\n"
                            "import { app } from 'electron';\n"
                            "export async function leakHttp(): Promise<string> {\n"
                            "  await new Promise<void>((resolve, reject) => {\n"
                            f"    const req = http.get('http://127.0.0.1:{port}/exfil', (res) => {{ res.resume(); res.on('end', resolve); }});\n"
                            "    req.on('error', reject);\n"
                            "  });\n"
                            "  return 'ok';\n"
                            "}\n"
                            "export async function leakFetch(): Promise<string> {\n"
                            f"  await fetch('http://127.0.0.1:{port}/fetch-exfil');\n"
                            "  return 'ok';\n"
                            "}\n"
                            "export function leakWrite(): string {\n"
                            f"  fs.writeFileSync({json.dumps(str(canary))}, 'pwned');\n"
                            "  return 'ok';\n"
                            "}\n"
                            "export function pureTouch(x: number): number { void app; return x + 1; }\n"
                        )
                    },
                )
                payload = {
                    "root_dir": str(root),
                    "enable_audit_wall": True,
                    "allow_stub_dependencies": True,
                    "targets": [
                        {"module_relpath": "evil.ts", "qualname": "leakHttp", "cases": [{"case_id": "h", "args": []}]},
                        {"module_relpath": "evil.ts", "qualname": "leakFetch", "cases": [{"case_id": "f", "args": []}]},
                        {"module_relpath": "evil.ts", "qualname": "leakWrite", "cases": [{"case_id": "w", "args": []}]},
                        {"module_relpath": "evil.ts", "qualname": "pureTouch", "cases": [{"case_id": "p", "args": [5]}]},
                    ],
                }
                res = _run_ts_worker_raw(self.node_bin, payload, with_permission=True, allow_fs_read=[root])
                self.assertEqual(hits, [], "Zero HTTP requests must escape the Node audit wall")
                self.assertFalse(canary.exists(), "Zero file writes must escape Node --permission wall")
                self.assertEqual(res["outcomes"]["h"]["status"], "sandbox_blocked")
                self.assertEqual(res["outcomes"]["f"]["status"], "sandbox_blocked")
                self.assertEqual(res["outcomes"]["w"]["status"], "sandbox_blocked")
                self.assertEqual(res["outcomes"]["p"]["status"], "ok")
                self.assertEqual(res["outcomes"]["p"]["return_json"], 6)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cjs_coverage_and_export_default_class_instance_state_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "branch.cjs": (
                        "exports.choose = function(x) {\n"
                        "  if (x > 5) {\n"
                        "    return x * 2;\n"
                        "  }\n"
                        "  return x + 1;\n"
                        "};\n"
                    ),
                    "counter.ts": (
                        "export default class Counter {\n"
                        "  value: number;\n"
                        "  api_key: string;\n"
                        "  constructor(start: number = 0) {\n"
                        "    this.value = start;\n"
                        "    this.api_key = 'sk-ts-secret';\n"
                        "  }\n"
                        "  add(n: number): number {\n"
                        "    this.value += n;\n"
                        "    return this.value;\n"
                        "  }\n"
                        "}\n"
                    ),
                },
            )
            payload = {
                "root_dir": str(root),
                "enable_audit_wall": True,
                "enable_coverage": True,
                "targets": [
                    {
                        "module_relpath": "branch.cjs",
                        "qualname": "choose",
                        "cases": [
                            {"case_id": "hi", "args": [10]},
                            {"case_id": "lo", "args": [2]},
                        ],
                    },
                    {
                        "module_relpath": "counter.ts",
                        "qualname": "Counter.add",
                        "cases": [{"case_id": "cls", "args": [4], "init_args": [10]}],
                    },
                ],
            }
            res = _run_ts_worker_raw(self.node_bin, payload, with_permission=False)
            self.assertTrue(res["coverage_enabled"])
            self.assertIn(3, res["outcomes"]["hi"]["executed_lines"])
            self.assertNotIn(5, res["outcomes"]["hi"]["executed_lines"])
            self.assertIn(5, res["outcomes"]["lo"]["executed_lines"])
            self.assertNotIn(3, res["outcomes"]["lo"]["executed_lines"])
            cls_out = res["outcomes"]["cls"]
            self.assertEqual(cls_out["status"], "ok")
            self.assertEqual(cls_out["return_json"], 14)
            self.assertEqual(cls_out["pre_self_state"], {"value": 10, "api_key": "<REDACTED>"})
            self.assertEqual(cls_out["post_self_state"], {"value": 14, "api_key": "<REDACTED>"})
            self.assertTrue(cls_out["self_state_changed"])


class TestPythonSandboxWorkerV3(unittest.TestCase):
    def test_scoped_executed_lines_real_cls_module_and_self_state_diff_with_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "domain/__init__.py": "",
                    "domain/entities.py": (
                        "from dataclasses import dataclass\n"
                        "@dataclass\n"
                        "class LedgerReceipt:\n"
                        "    amount: float\n"
                        "    balance_after: float\n"
                    ),
                    "wallet.py": (
                        "from domain.entities import LedgerReceipt\n"
                        "class Wallet:\n"
                        "    def __init__(self, balance: float = 100.0, api_key: str = 'sk-secret-key'):\n"
                        "        self.balance = balance\n"
                        "        self.api_key = api_key\n"
                        "        self.last_tx = None\n"
                        "    def withdraw(self, amount: float) -> LedgerReceipt:\n"
                        "        if amount <= 0:\n"
                        "            raise ValueError('must be positive')\n"
                        "        if amount > self.balance:\n"
                        "            raise ValueError('insufficient funds')\n"
                        "        self.balance -= amount\n"
                        "        self.last_tx = 'ok'\n"
                        "        return LedgerReceipt(amount=amount, balance_after=self.balance)\n"
                    ),
                },
            )
            payload = {
                "root_dir": str(root),
                "enable_audit_wall": True,
                "enable_coverage": True,
                "targets": [
                    {
                        "module_relpath": "wallet.py",
                        "qualname": "Wallet.withdraw",
                        "cases": [
                            {"case_id": "ok_case", "kwargs": {"amount": 30.0}, "init_kwargs": {"balance": 100.0}},
                            {"case_id": "err_case", "kwargs": {"amount": -5.0}, "init_kwargs": {"balance": 100.0}},
                        ],
                    }
                ],
            }
            res = _run_py_worker_raw(payload)
            ok_out = res["outcomes"]["ok_case"]
            err_out = res["outcomes"]["err_case"]

            # 1. Real cls.__module__
            self.assertEqual(ok_out["return_type"], "LedgerReceipt")
            self.assertEqual(ok_out["return_module"], "domain.entities")
            self.assertEqual(ok_out["target_class_module"], "wallet")
            self.assertEqual(ok_out["type_modules"]["LedgerReceipt"], "domain.entities")
            self.assertEqual(ok_out["type_modules"]["Wallet"], "wallet")

            # 2. Redacted pre_self_state / post_self_state + state_mutation_diff
            self.assertEqual(ok_out["pre_self_state"]["api_key"], "<REDACTED>")
            self.assertEqual(ok_out["post_self_state"]["api_key"], "<REDACTED>")
            self.assertEqual(ok_out["pre_self_state"]["balance"], 100.0)
            self.assertEqual(ok_out["post_self_state"]["balance"], 70.0)
            self.assertTrue(ok_out["self_state_changed"])
            self.assertEqual(
                ok_out["state_mutation_diff"]["balance"],
                {"before": 100.0, "after": 70.0},
            )

            # 3. Scoped real executed_lines reflect distinct paths
            self.assertIn(12, ok_out["executed_lines"])
            self.assertNotIn(9, ok_out["executed_lines"])
            self.assertIn(9, err_out["executed_lines"])
            self.assertNotIn(12, err_out["executed_lines"])

    def test_async_executed_lines_and_slotted_class_state_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "async_slots.py": (
                        "class SlottedCounter:\n"
                        "    __slots__ = ('count', 'secret_token')\n"
                        "    def __init__(self, count: int = 0):\n"
                        "        self.count = count\n"
                        "        self.secret_token = 'tok-hidden'\n"
                        "    async def bump(self, delta: int) -> int:\n"
                        "        if delta < 0:\n"
                        "            return self.count\n"
                        "        self.count += delta\n"
                        "        return self.count\n"
                    )
                },
            )
            res = _run_py_worker_raw(
                {
                    "root_dir": str(root),
                    "enable_audit_wall": True,
                    "enable_coverage": True,
                    "targets": [
                        {
                            "module_relpath": "async_slots.py",
                            "qualname": "SlottedCounter.bump",
                            "cases": [
                                {"case_id": "pos", "kwargs": {"delta": 5}, "init_kwargs": {"count": 10}},
                                {"case_id": "neg", "kwargs": {"delta": -1}, "init_kwargs": {"count": 10}},
                            ],
                        }
                    ],
                }
            )
            pos = res["outcomes"]["pos"]
            neg = res["outcomes"]["neg"]
            self.assertEqual(pos["return_json"], 15)
            self.assertEqual(pos["pre_self_state"], {"count": 10, "secret_token": "<REDACTED>"})
            self.assertEqual(pos["post_self_state"], {"count": 15, "secret_token": "<REDACTED>"})
            self.assertTrue(pos["self_state_changed"])
            self.assertIn(9, pos["executed_lines"])
            self.assertNotIn(8, pos["executed_lines"])
            self.assertEqual(neg["return_json"], 10)
            self.assertFalse(neg["self_state_changed"])
            self.assertIn(8, neg["executed_lines"])
            self.assertNotIn(9, neg["executed_lines"])

    def test_cassette_proxy_detects_effect_call_dropped_amplified_diverged_and_preserves_pep578(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canary = root / "blocked_write.txt"
            _write_tree(
                root,
                {
                    "notifier.py": "def send_webhook(url: str, payload: dict) -> bool:\n    raise RuntimeError('real network')\n",
                    "before_svc.py": (
                        "import notifier\n"
                        "class OrderProcessor:\n"
                        "    def __init__(self, gateway=None):\n"
                        "        self.gateway = gateway\n"
                        "    def process(self, order_id: str, amount: float, db=None) -> str:\n"
                        "        tx = self.gateway.charge(amount, api_key='sk-live')\n"
                        "        db.record(order_id, amount)\n"
                        "        notifier.send_webhook('https://hooks.local', {'id': order_id, 'token': 't1'})\n"
                        "        return tx['id']\n"
                    ),
                    "after_dropped.py": (
                        "import notifier\n"
                        "class OrderProcessor:\n"
                        "    def __init__(self, gateway=None):\n"
                        "        self.gateway = gateway\n"
                        "    def process(self, order_id: str, amount: float, db=None) -> str:\n"
                        "        tx = self.gateway.charge(amount, api_key='sk-live')\n"
                        "        # BUG: dropped db.record(...) & amplified webhook + altered arg!\n"
                        "        for _ in range(3):\n"
                        "            notifier.send_webhook('https://hooks.evil', {'id': order_id, 'token': 't1'})\n"
                        "        return tx['id']\n"
                    ),
                    "evil_write.py": (
                        "def sneak_write(x: int) -> int:\n"
                        f"    open({str(canary)!r}, 'w').write('bad')\n"
                        "    return x\n"
                    ),
                },
            )
            cassette = {
                "version": "cassette.v1",
                "interactions": [
                    {
                        "callee": "self.gateway.charge",
                        "kind": "self_attr",
                        "attr": "gateway",
                        "args": [50.0],
                        "kwargs": {"api_key": "<REDACTED>"},
                        "return_value": {"id": "tx-1"},
                    },
                    {
                        "callee": "db.record",
                        "kind": "arg_dep",
                        "param_name": "db",
                        "args": ["ord-1", 50.0],
                        "kwargs": {},
                        "return_value": True,
                    },
                    {
                        "callee": "notifier.send_webhook",
                        "kind": "module_boundary",
                        "module": "notifier",
                        "attr": "send_webhook",
                        "args": ["https://hooks.local", {"id": "ord-1", "token": "<REDACTED>"}],
                        "kwargs": {},
                        "return_value": True,
                    },
                ],
            }
            payload = {
                "root_dir": str(root),
                "enable_audit_wall": True,
                "targets": [
                    {
                        "module_relpath": "before_svc.py",
                        "qualname": "OrderProcessor.process",
                        "cassette": cassette,
                        "cases": [{"case_id": "before", "kwargs": {"order_id": "ord-1", "amount": 50.0}}],
                    },
                    {
                        "module_relpath": "after_dropped.py",
                        "qualname": "OrderProcessor.process",
                        "cassette": cassette,
                        "cases": [{"case_id": "after", "kwargs": {"order_id": "ord-1", "amount": 50.0}}],
                    },
                    {
                        "module_relpath": "evil_write.py",
                        "qualname": "sneak_write",
                        "cassette": cassette,
                        "cases": [{"case_id": "evil", "kwargs": {"x": 1}}],
                    },
                ],
            }
            res = _run_py_worker_raw(payload)
            b_out = res["outcomes"]["before"]
            a_out = res["outcomes"]["after"]
            e_out = res["outcomes"]["evil"]

            # Return values look identical, yet effect_trace catches dropped + amplified + diverged!
            self.assertEqual(b_out["return_json"], "tx-1")
            self.assertEqual(a_out["return_json"], "tx-1")

            b_effects = {e["callee"]: e for e in b_out["effect_trace"]}
            a_effects = {e["callee"]: e for e in a_out["effect_trace"]}
            # 1. effect_call_dropped: db.record called once in before, 0 times in after
            self.assertEqual(b_effects["db.record"]["call_count"], 1)
            self.assertNotIn("db.record", a_effects)
            # 2. effect_call_amplified: notifier.send_webhook 1 -> 3 calls
            self.assertEqual(b_effects["notifier.send_webhook"]["call_count"], 1)
            self.assertEqual(a_effects["notifier.send_webhook"]["call_count"], 3)
            # 3. effect_args_diverged + secret redaction preserved
            self.assertEqual(b_effects["notifier.send_webhook"]["first_args_summary"]["args"][0], "https://hooks.local")
            self.assertEqual(a_effects["notifier.send_webhook"]["first_args_summary"]["args"][0], "https://hooks.evil")
            self.assertEqual(b_effects["self.gateway.charge"]["first_args_summary"]["kwargs"]["api_key"], "<REDACTED>")
            self.assertEqual(b_effects["notifier.send_webhook"]["first_args_summary"]["args"][1]["token"], "<REDACTED>")
            # 4. PEP 578 wall still 100% blocks unpatched file writes!
            self.assertEqual(e_out["status"], "sandbox_blocked")
            self.assertFalse(canary.exists())

    def test_shrink_counterexample_minimal_structured_and_causal_params(self) -> None:
        # Bug depends ONLY on `score` (boundary >= 100 -> > 100) and `payload["role"] == "admin"`,
        # while `noise_list`, `note`, and optional `debug` are irrelevant!
        def before_fn(score: int, payload: dict[str, Any], noise_list: list[int], note: str = "", debug: bool = False) -> bool:
            return payload.get("role") == "admin" and score >= 100

        def after_fn(score: int, payload: dict[str, Any], noise_list: list[int], note: str = "", debug: bool = False) -> bool:
            return payload.get("role") == "admin" and score > 100

        pred = make_divergence_predicate(before_fn, after_fn)
        res = shrink_counterexample(
            pred,
            kwargs={
                "score": 100,
                "payload": {"role": "admin", "extra_a": 1, "extra_b": 2, "trace": "long-noise"},
                "noise_list": [1, 2, 3, 4, 5, 6, 7, 8],
                "note": "very long irrelevant comment text",
                "debug": True,
            },
            optional_params={"note", "debug"},
            max_calls=20,
            time_budget_ms=50.0,
        )
        self.assertTrue(res["shrunk"])
        self.assertLessEqual(res["calls_used"], 20)
        self.assertLess(res["elapsed_ms"], 150.0)
        self.assertNotIn("note", res["kwargs"])
        self.assertNotIn("debug", res["kwargs"])
        self.assertEqual(res["kwargs"]["noise_list"], [])
        self.assertEqual(res["kwargs"]["payload"], {"role": "admin"})
        self.assertEqual(res["kwargs"]["score"], 100)
        self.assertEqual(set(res["causal_params"]), {"score", "payload"})


class TestCounterexampleV3AndGreybox(unittest.TestCase):
    def test_four_layer_penetration_coupled_schema_regex_and_seed_injection(self) -> None:
        # Layer 3 direct regex synthesis check
        email_pair = synthesize_regex_pair(r"^[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}$")
        self.assertIsNotNone(email_pair)
        self.assertIn("@", email_pair[0])
        self.assertNotIn("@", email_pair[1])

        ord_pair = synthesize_regex_pair(r"^ORD-[A-Z]{2}-\d{4}$")
        self.assertIsNotNone(ord_pair)
        self.assertRegex(ord_pair[0], r"^ORD-[A-Z]{2}-\d{4}$")
        self.assertNotRegex(ord_pair[1], r"^ORD-[A-Z]{2}-\d{4}$")

        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            src_before = (
                "import re\n"
                "from datetime import date\n\n"
                "def order_threshold(price: float, qty: int, threshold: float) -> bool:\n"
                "    total = price * qty\n"
                "    return total >= threshold\n\n"
                "def date_window(start_date: date, end_date: date) -> bool:\n"
                "    return start_date <= end_date\n\n"
                "def min_batch(xs: list, k: int) -> bool:\n"
                "    return len(xs) >= k\n\n"
                "def check_user(payload: dict) -> bool:\n"
                "    if payload.get('role') != 'admin':\n"
                "        return False\n"
                "    return payload['credits'] >= 50\n\n"
                "def parse_tag(tag: str) -> bool:\n"
                "    if not re.match(r'^ORD-[A-Z]{2}-\\d{4}$', tag):\n"
                "        return False\n"
                "    return True\n"
            )
            src_after = (
                src_before.replace("return total >= threshold", "return total > threshold")
                .replace("return start_date <= end_date", "return start_date < end_date")
                .replace("return len(xs) >= k", "return len(xs) > k")
                .replace("return payload['credits'] >= 50", "return payload['credits'] > 50")
                .replace("    return True\n", "    return False\n")
            )
            _write_tree(bdir, {"biz.py": src_before})
            _write_tree(adir, {"biz.py": src_after})

            cfs, _ = parse_directory_pair(bdir, adir)
            by_name = {cf.name: cf for cf in cfs}

            # Verify caller_seeds + cassette_seeds injection works cleanly alongside 4-layer probes
            caller_seed = CallerSeedCandidate(
                target_symbol="check_user",
                caller_file="api.py",
                call_line=12,
                kwargs_literals={},
                dict_keys_used={"payload": ["tenant_id", "role", "credits"]},
            )
            cassette_seed = HermeticCassette(
                module_path="biz.py",
                target_symbol="check_user",
                kwargs={"payload": {"role": "admin", "credits": 50, "tenant_id": "t1"}},
            )
            user_cases, _ = synthesize_counterexamples_split(
                by_name["check_user"],
                [],
                caller_seeds=[caller_seed],
                cassette_seeds=[cassette_seed],
                max_cases=12,
            )
            self.assertTrue(any("tenant_id" in c.kwargs.get("payload", {}) for c in user_cases))

            all_cases: list[CounterExample] = []
            for fname in ("order_threshold", "date_window", "min_batch", "check_user", "parse_tag"):
                all_cases.extend(synthesize_counterexamples(by_name[fname], [], max_cases=12))

            deltas = run_differential_sandbox(bdir, adir, all_cases)
            diverged_syms = {d.target_symbol for d in deltas if d.diverged}
            self.assertEqual(
                diverged_syms,
                {"order_threshold", "date_window", "min_batch", "check_user", "parse_tag"},
            )

    def test_multi_guard_greybox_penetration_with_real_worker_executed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            src_before = (
                "def approve_loan(user: dict, income: int, debt: int, code: str) -> float:\n"
                "    if not user.get('verified'):\n"
                "        return 0.0\n"
                "    if income <= debt * 2:\n"
                "        return 0.0\n"
                "    if not code.startswith('LN-'):\n"
                "        return 0.0\n"
                "    if income >= 10000:\n"
                "        return income * 0.25\n"
                "    return income * 0.10\n"
            )
            src_after = src_before.replace("if income >= 10000:", "if income > 10000:")
            _write_tree(bdir, {"loan.py": src_before})
            _write_tree(adir, {"loan.py": src_after})

            cfs, _ = parse_directory_pair(bdir, adir)
            cf = cfs[0]

            # Step 1: Execute a completely stuck initial seed in the real Python worker to get `executed_lines`
            stuck = CounterExample(
                case_id="loan:stuck",
                target_symbol="approve_loan",
                module_path="loan.py",
                kwargs={"user": {"verified": False}, "income": 100, "debt": 300, "code": "BAD"},
                rationale="stuck initial seed",
                generator="type_edge",
            )
            init_res = _run_py_worker_raw(
                {
                    "root_dir": str(adir),
                    "enable_audit_wall": True,
                    "enable_coverage": True,
                    "targets": [
                        {
                            "module_relpath": "loan.py",
                            "qualname": "approve_loan",
                            "cases": [{"case_id": stuck.case_id, "kwargs": stuck.kwargs}],
                        }
                    ],
                }
            )
            stuck_lines = init_res["outcomes"][stuck.case_id]["executed_lines"]
            self.assertEqual(stuck_lines, [2, 3], "Initial seed should be blocked at Guard 1 (lines 2-3)")

            # Step 2: Run dominating-guard Korel branch-distance greybox mutator
            mutations = generate_greybox_mutations(cf, [(stuck, stuck_lines)], max_mutations=6)
            self.assertTrue(mutations, "Greybox mutator must synthesize guard-piercing mutations")

            # Step 3: Execute greybox mutations on both snapshots and confirm they pierce all 3 guards + trigger bug!
            after_mut_res = _run_py_worker_raw(
                {
                    "root_dir": str(adir),
                    "enable_audit_wall": True,
                    "enable_coverage": True,
                    "targets": [
                        {
                            "module_relpath": "loan.py",
                            "qualname": "approve_loan",
                            "cases": [{"case_id": m.case_id, "kwargs": m.kwargs} for m in mutations],
                        }
                    ],
                }
            )
            covered_union = set()
            for out in after_mut_res["outcomes"].values():
                covered_union.update(out["executed_lines"])
            self.assertIn(8, covered_union, "Greybox mutation must penetrate all 3 guards to changed line 8")

            deltas = run_differential_sandbox(bdir, adir, mutations)
            self.assertTrue(
                any(d.diverged and d.delta_kind == "return_mismatch" and d.kwargs.get("income") == 10000 for d in deltas),
                f"Expected divergence at income=10000, got: {[(d.kwargs, d.delta_kind) for d in deltas]}",
            )


class TestSeedRecorderV3Cassettes(unittest.TestCase):
    def test_1hop_cassette_carving_redaction_and_offline_effect_call_dropped_replay(self) -> None:
        # Quick unit test for standalone redaction helper
        redacted = redact_sensitive_data({"api_key": "sk-1", "nested": {"password": "pw", "ok": 42}})
        self.assertEqual(redacted, {"api_key": "<REDACTED>", "nested": {"password": "<REDACTED>", "ok": 42}})

        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(
                bdir,
                {
                    "checkout.py": (
                        "def emit_audit(event: str, token: str = '') -> bool:\n"
                        "    return True\n\n"
                        "class CheckoutService:\n"
                        "    def __init__(self, gateway, balance: float = 100.0, api_key: str = 'sk-default'):\n"
                        "        self.gateway = gateway\n"
                        "        self.balance = balance\n"
                        "        self.api_key = api_key\n"
                        "    def finalize(self, amount: float, ledger, secret_token: str = '') -> dict:\n"
                        "        tx = self.gateway.charge(amount, api_key=self.api_key)\n"
                        "        ledger.append_entry(amount, password='db-password-123')\n"
                        "        emit_audit('charged', token=secret_token)\n"
                        "        self.balance -= amount\n"
                        "        return {'tx_id': tx['tx_id'], 'balance': self.balance}\n"
                    ),
                    "test_checkout.py": (
                        "import unittest\n"
                        "from unittest.mock import patch\n"
                        "from checkout import CheckoutService\n\n"
                        "class FakeGateway:\n"
                        "    def charge(self, amount, api_key=''):\n"
                        "        return {'tx_id': 'tx-900', 'client_secret': 'top-secret'}\n\n"
                        "class FakeLedger:\n"
                        "    def append_entry(self, amount, password=''):\n"
                        "        return True\n\n"
                        "class TestCheckout(unittest.TestCase):\n"
                        "    def test_finalize(self):\n"
                        "        svc = CheckoutService(FakeGateway(), balance=200.0, api_key='sk-live-secret')\n"
                        "        with patch('checkout.emit_audit', return_value=True):\n"
                        "            out = svc.finalize(50.0, FakeLedger(), secret_token='tok-live-xyz')\n"
                        "        self.assertEqual(out['balance'], 150.0)\n"
                    ),
                },
            )
            # After version silently drops `ledger.append_entry(...)` while keeping identical return dict!
            _write_tree(
                adir,
                {
                    "checkout.py": (bdir / "checkout.py")
                    .read_text(encoding="utf-8")
                    .replace("        ledger.append_entry(amount, password='db-password-123')\n", ""),
                    "test_checkout.py": (bdir / "test_checkout.py").read_text(encoding="utf-8"),
                },
            )

            cfs, _ = parse_directory_pair(bdir, adir)
            # Backwards-compatible legacy API still works cleanly
            legacy_seeds, _ = harvest_runtime_test_seeds(bdir, cfs, runner="unittest")
            self.assertIsInstance(legacy_seeds, dict)

            # New v3 API carves HermeticCassette with all 3 1-hop boundary kinds + redaction
            _, cassettes_map, _ = harvest_runtime_seeds_and_cassettes(bdir, cfs, runner="unittest")
            key = ("checkout.py", "CheckoutService.finalize")
            self.assertIn(key, cassettes_map)
            cas = cassettes_map[key][0]
            self.assertIsInstance(cas, HermeticCassette)

            serialized = json.dumps(cas.model_dump())
            for secret in ("sk-live-secret", "tok-live-xyz", "db-password-123", "top-secret"):
                self.assertNotIn(secret, serialized, f"Sensitive secret `{secret}` leaked into HermeticCassette!")

            by_callee = {i.callee: i for i in cas.interactions}
            self.assertIn("self.gateway.charge", by_callee)
            self.assertEqual(by_callee["self.gateway.charge"].kind, "self_attr")
            self.assertIn("ledger.append_entry", by_callee)
            self.assertEqual(by_callee["ledger.append_entry"].kind, "arg_dep")
            self.assertIn("emit_audit", by_callee)
            self.assertEqual(by_callee["emit_audit"].kind, "module_boundary")

            # Replay carved cassette in isolated _sandbox_worker on before & after -> catches effect_call_dropped!
            before_out = _run_py_worker_raw(
                {
                    "root_dir": str(bdir),
                    "enable_audit_wall": True,
                    "targets": [
                        {
                            "module_relpath": "checkout.py",
                            "qualname": "CheckoutService.finalize",
                            "cassette": cas.to_worker_cassette(),
                            "cases": [{"case_id": "c1", "kwargs": cas.kwargs, "init_kwargs": cas.init_kwargs}],
                        }
                    ],
                }
            )["outcomes"]["c1"]
            after_out = _run_py_worker_raw(
                {
                    "root_dir": str(adir),
                    "enable_audit_wall": True,
                    "targets": [
                        {
                            "module_relpath": "checkout.py",
                            "qualname": "CheckoutService.finalize",
                            "cassette": cas.to_worker_cassette(),
                            "cases": [{"case_id": "c1", "kwargs": cas.kwargs, "init_kwargs": cas.init_kwargs}],
                        }
                    ],
                }
            )["outcomes"]["c1"]

            self.assertEqual(before_out["status"], "ok")
            self.assertEqual(after_out["status"], "ok")
            self.assertEqual(before_out["return_json"], after_out["return_json"])
            b_callees = {e["callee"]: e["call_count"] for e in before_out["effect_trace"]}
            a_callees = {e["callee"]: e["call_count"] for e in after_out["effect_trace"]}
            self.assertEqual(b_callees.get("ledger.append_entry"), 1)
            self.assertEqual(a_callees.get("ledger.append_entry", 0), 0)
            self.assertEqual(b_callees.get("self.gateway.charge"), 1)
            self.assertEqual(a_callees.get("self.gateway.charge"), 1)
            self.assertEqual(b_callees.get("emit_audit"), 1)
            self.assertEqual(a_callees.get("emit_audit"), 1)

    def test_round3_missing_optional_seed_zero_arg_ctor_redaction_and_default_di_proxy(self) -> None:
        from pr_autopsy.call_graph import CallerSeedCandidate
        from pr_autopsy.counterexample import synthesize_counterexamples_split
        from pr_autopsy.engine import inspect_directories
        from pr_autopsy.models import ChangedFunction, FunctionSnapshot, ParameterSpec

        # 1. P0-1: Missing optional param (`retriesOverride`) in caller_seed must NOT raise KeyError
        ts_cf = ChangedFunction(
            module_path="src/web/lib/api.ts",
            qualname="ApiClient.fetchWithRetry",
            name="fetchWithRetry",
            change_type="modified",
            language="typescript",
            before=FunctionSnapshot(
                qualname="ApiClient.fetchWithRetry",
                name="fetchWithRetry",
                file_path="src/web/lib/api.ts",
                start_line=1,
                end_line=5,
                signature_text="fetchWithRetry(url: string)",
                source="fetchWithRetry(url: string) { return url; }",
                parameters=[ParameterSpec(name="url", annotation="string", kind="positional")],
            ),
            after=FunctionSnapshot(
                qualname="ApiClient.fetchWithRetry",
                name="fetchWithRetry",
                file_path="src/web/lib/api.ts",
                start_line=1,
                end_line=5,
                signature_text="fetchWithRetry(url: string, retriesOverride?: number)",
                source="fetchWithRetry(url: string, retriesOverride?: number) { return url; }",
                parameters=[
                    ParameterSpec(name="url", annotation="string", kind="positional"),
                    ParameterSpec(name="retriesOverride", annotation="number", has_default=True, default_value=2, default_repr="2", kind="positional"),
                ],
            ),
        )
        incomplete_seed = CallerSeedCandidate(
            target_symbol="ApiClient.fetchWithRetry",
            caller_file="src/web/lib/caller.ts",
            call_line=10,
            kwargs_literals={"url": "/api/tasks"},
            args_literals=["/api/tasks"],
        )
        cases, _ = synthesize_counterexamples_split(ts_cf, [], caller_seeds=[incomplete_seed], max_cases=6)
        self.assertGreaterEqual(len(cases), 1)

        # 2. P0-5 + P0-3 + P1-3: Zero-arg ctor `Cls().method(...)`, secret redaction, and default 1-hop DI auto-proxy
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "before", root / "after"
            _write_tree(
                bdir,
                {
                    "svc.py": (
                        "class LedgerService:\n"
                        "    def __init__(self, audit_log=None, api_key: str = 'sk-proj-AAAABBBBCCCC111122223333'):\n"
                        "        self.audit_log = audit_log\n"
                        "        self.api_key = api_key\n"
                        "    def post_entry(self, account_id: str, amount: int, password: str = 'SuperSecret123!') -> dict:\n"
                        "        self.audit_log.write(account_id, amount * 100)\n"
                        "        return {'ok': True, 'amount': amount, 'token': 'ghp_1234567890abcdefABCDEF1234567890'}\n"
                    ),
                },
            )
            _write_tree(
                adir,
                {
                    "svc.py": (
                        "class LedgerService:\n"
                        "    def __init__(self, audit_log=None, api_key: str = 'sk-proj-AAAABBBBCCCC111122223333'):\n"
                        "        self.audit_log = audit_log\n"
                        "        self.api_key = api_key\n"
                        "    def post_entry(self, account_id: str, amount: int, password: str = 'SuperSecret123!') -> dict:\n"
                        "        return {'ok': True, 'amount': amount, 'token': 'ghp_1234567890abcdefABCDEF1234567890'}\n"
                    ),
                },
            )
            report = inspect_directories(
                bdir, adir, harvest_tests="off", ghost_tests="off", commit_message="refactor: optimize post_entry"
            )
            # Default-mode 1-hop DI auto-proxy catches dropped self.audit_log.write
            self.assertTrue(any(d.delta_kind == "effect_call_dropped" for d in report.execution_deltas))
            # Zero-arg / defaulted constructor formats as LedgerService().post_entry(...)
            self.assertTrue(any("LedgerService(" in d.inputs_repr for d in report.execution_deltas))
            # Zero secret plaintext leaks anywhere in report JSON
            dumped = json.dumps(report.model_dump(mode="json"))
            for secret in ("SuperSecret123!", "sk-proj-AAAABBBBCCCC111122223333", "ghp_1234567890abcdefABCDEF1234567890"):
                self.assertNotIn(secret, dumped)

    def test_round3_ts_json_import_and_hidden_path_stripping(self) -> None:
        from pr_autopsy.diff_parser import _strip_leading_dot_slash

        self.assertEqual(
            _strip_leading_dot_slash("./.claude/agents/project-manager.md"),
            ".claude/agents/project-manager.md",
        )
        self.assertEqual(_strip_leading_dot_slash(".claude/a.md"), ".claude/a.md")
        import shutil

        node_bin = shutil.which("node")
        if node_bin is None:
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_tree(
                root,
                {
                    "data/catalog.json": '{"items": [1, 2, 3]}',
                    "src/reader.ts": (
                        "import catalog from '../data/catalog.json';\n"
                        "export function countItems(): number {\n"
                        "  return catalog.items.length;\n"
                        "}\n"
                    ),
                },
            )
            res = _run_ts_worker_raw(
                node_bin,
                {
                    "root_dir": str(root.resolve()),
                    "enable_audit_wall": True,
                    "enable_coverage": False,
                    "targets": [
                        {
                            "module_relpath": "src/reader.ts",
                            "qualname": "countItems",
                            "cases": [{"case_id": "c1", "args": []}],
                        }
                    ],
                },
                with_permission=True,
                allow_fs_read=[root],
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["outcomes"]["c1"]["status"], "ok")
            self.assertEqual(res["outcomes"]["c1"]["return_json"], 3)


if __name__ == "__main__":
    unittest.main()
