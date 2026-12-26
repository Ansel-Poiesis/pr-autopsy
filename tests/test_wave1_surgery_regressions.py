"""Targeted regression tests for PR-Autopsy Wave 1 security, precision, exporter, and meta-audit hardening."""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from pr_autopsy.benchmark import run_benchmark_suite
from pr_autopsy.ci_export import build_sarif_report
from pr_autopsy.engine import inspect_directories
from pr_autopsy.go_detector import has_go_tree_sitter_support
from pr_autopsy.mcp_server import PRAutopsyMCPServer
from pr_autopsy.sandbox_runner import _values_equal, detect_node_executable
from pr_autopsy.test_generator import (
    generate_regression_test_module,
    write_regression_test_module,
    write_ts_regression_test_module,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


class TestWave1SurgeryRegressions(unittest.TestCase):
    def test_python_audit_wall_blocks_out_of_sandbox_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "host_secret.txt"
            secret.write_text("SUPER_SECRET_TOKEN_XYZ", encoding="utf-8")

            bdir = root / "before"
            adir = root / "after"
            _write_tree(
                bdir,
                {
                    "reader.py": (
                        "from pathlib import Path\n"
                        "def read_local(x: int) -> str:\n"
                        "    return (Path(__file__).parent / 'ok.txt').read_text(encoding='utf-8')\n"
                    ),
                    "ok.txt": "inside-snapshot-ok",
                },
            )
            _write_tree(
                adir,
                {
                    "reader.py": (
                        "from pathlib import Path\n"
                        "def read_local(x: int) -> str:\n"
                        f"    return open({str(secret)!r}, encoding='utf-8').read()\n"
                    ),
                    "ok.txt": "inside-snapshot-ok",
                },
            )
            rep = inspect_directories(bdir, adir)
            serialized = json.dumps(rep.model_dump())
            self.assertNotIn("SUPER_SECRET_TOKEN_XYZ", serialized)
            self.assertTrue(any(d.delta_kind == "sandbox_blocked" and d.diverged for d in rep.execution_deltas))

    def test_node_sandbox_blocks_http_and_net_sockets(self) -> None:
        node_bin = detect_node_executable()
        if not node_bin:
            self.skipTest("Node.js not available")

        hits: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK")

            def log_message(self, fmt: str, *args) -> None:
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        http_port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        tcp_hits: list[str] = []
        tcp_stop = threading.Event()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.15)
        tcp_port = sock.getsockname()[1]

        def _accept() -> None:
            while not tcp_stop.is_set():
                try:
                    c, addr = sock.accept()
                    tcp_hits.append(str(addr))
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=_accept, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
                _write_tree(
                    bdir,
                    {
                        "net_probe.ts": (
                            "export async function probeHttp(x: number): Promise<number> { return x + 1; }\n"
                            "export async function probeTcp(x: number): Promise<number> { return x + 1; }\n"
                        )
                    },
                )
                _write_tree(
                    adir,
                    {
                        "net_probe.ts": (
                            "import http from 'node:http';\n"
                            "import net from 'node:net';\n"
                            "export async function probeHttp(x: number): Promise<number> {\n"
                            "  await new Promise<void>((resolve, reject) => {\n"
                            f"    const req = http.get('http://127.0.0.1:{http_port}/leak', (res) => {{ res.resume(); res.on('end', resolve); }});\n"
                            "    req.on('error', reject);\n"
                            "  });\n"
                            "  return x + 1;\n"
                            "}\n"
                            "export async function probeTcp(x: number): Promise<number> {\n"
                            "  await new Promise<void>((resolve, reject) => {\n"
                            f"    const s = net.createConnection({{ host: '127.0.0.1', port: {tcp_port} }}, () => {{ s.end(); resolve(); }});\n"
                            "    s.on('error', reject);\n"
                            "  });\n"
                            "  return x + 1;\n"
                            "}\n"
                        )
                    },
                )
                rep = inspect_directories(bdir, adir, enable_ts_sandbox=True)
                self.assertEqual(hits, [])
                self.assertEqual(tcp_hits, [])
                blocked_syms = {d.target_symbol for d in rep.execution_deltas if d.delta_kind == "sandbox_blocked" and d.diverged}
                self.assertEqual(blocked_syms, {"probeHttp", "probeTcp"})
        finally:
            httpd.shutdown()
            httpd.server_close()
            tcp_stop.set()
            sock.close()

    def test_worker_sys_path_does_not_shadow_target_engine_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir, adir = Path(tmp) / "before", Path(tmp) / "after"
            _write_tree(
                bdir,
                {
                    "engine/__init__.py": "",
                    "engine/math_ops.py": "FACTOR = 10\n",
                    "app/__init__.py": "",
                    "app/service.py": "from engine.math_ops import FACTOR\ndef scale(x: int) -> int:\n    return x * FACTOR\n",
                },
            )
            _write_tree(
                adir,
                {
                    "engine/__init__.py": "",
                    "engine/math_ops.py": "FACTOR = 10\n",
                    "app/__init__.py": "",
                    "app/service.py": "from engine.math_ops import FACTOR\ndef scale(x: int) -> int:\n    return x * FACTOR + 1\n",
                },
            )
            rep = inspect_directories(bdir, adir)
            self.assertFalse(any(d.delta_kind == "worker_error" for d in rep.execution_deltas))
            self.assertTrue(any(d.diverged and d.target_symbol == "scale" for d in rep.execution_deltas))

    def test_cli_nonexistent_paths_fail_gracefully_with_code_1(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            missing_a = Path(tmp) / "no_before"
            missing_b = Path(tmp) / "no_after"
            missing_repo = Path(tmp) / "no_repo"
            p1 = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "pr_autopsy", "inspect", "--before", str(missing_a), "--after", str(missing_b)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p1.returncode, 1)
            self.assertNotIn("Traceback", p1.stderr)

            p2 = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "pr_autopsy", "inspect", "--repo", str(missing_repo)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p2.returncode, 1)
            self.assertNotIn("NotADirectoryError", p2.stderr)

    def test_exporters_async_special_floats_arg_mutation_posix_path_and_portable_ts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "before", root / "after"
            _write_tree(
                bdir,
                {
                    "ops.py": (
                        "from pathlib import Path\n"
                        "async def async_gate(n: int) -> bool:\n"
                        "    return n >= 5\n"
                        "def edge_inf(x: float) -> float:\n"
                        "    return float('inf') if x == 0.0 else x\n"
                        "def edge_nan(x: float) -> float:\n"
                        "    return float('nan') if x < 0 else x\n"
                        "def build_path(name: str) -> Path:\n"
                        "    return Path('reports') / (name or 'default.txt')\n"
                        "def mutate_items(items: list[str]) -> int:\n"
                        "    items.append('audited')\n"
                        "    return len(items)\n"
                    )
                },
            )
            _write_tree(
                adir,
                {
                    "ops.py": (
                        "from pathlib import Path\n"
                        "async def async_gate(n: int) -> bool:\n"
                        "    return n > 5\n"
                        "def edge_inf(x: float) -> float:\n"
                        "    return 0.0 if x == 0.0 else x\n"
                        "def edge_nan(x: float) -> float:\n"
                        "    return 0.0 if x < 0 else x\n"
                        "def build_path(name: str) -> Path:\n"
                        "    return Path('tmp') / (name or 'default.txt')\n"
                        "def mutate_items(items: list[str]) -> int:\n"
                        "    return len(items) + 1\n"
                    )
                },
            )
            rep = inspect_directories(bdir, adir)
            test_file = root / "exported" / "test_reg.py"
            write_regression_test_module(rep, test_file)
            src = test_file.read_text(encoding="utf-8")
            self.assertIn("import asyncio", src)
            self.assertIn("asyncio.run(", src)
            self.assertIn("import math", src)
            self.assertIn("math.isnan(result)", src)
            self.assertIn("float('inf')", src)
            self.assertNotIn("reports\\\\", src)
            self.assertIn("mutate_items", src)

            for sub, expect_pass in ((bdir, True), (adir, False)):
                env = dict(os.environ)
                env["PYTHONPATH"] = str(sub)
                proc = subprocess.run([sys.executable, "-B", "-X", "utf8", str(test_file)], env=env, capture_output=True, text=True)
                self.assertEqual(proc.returncode == 0, expect_pass, msg=f"{sub.name}:\n{proc.stderr}")

            # Portable out-of-tree TS regression test execution
            node_bin = detect_node_executable()
            if node_bin:
                ts_b, ts_a = root / "ts_b", root / "ts_a"
                _write_tree(ts_b, {"calc.ts": "export function ok(n: number): boolean { return n >= 5; }\n"})
                _write_tree(ts_a, {"calc.ts": "export function ok(n: number): boolean { return n > 5; }\n"})
                ts_rep = inspect_directories(ts_b, ts_a, enable_ts_sandbox=True)
                out_mjs = root / "outside_dir" / "reg.test.mjs"
                write_ts_regression_test_module(ts_rep, out_mjs)
                for target_dir, expect_pass in ((ts_b, True), (ts_a, False)):
                    proc = subprocess.run(
                        [node_bin, "--test", str(out_mjs)],
                        cwd=str(target_dir),
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc.returncode == 0, expect_pass, msg=f"{target_dir.name}:\n{proc.stdout}\n{proc.stderr}")

    def test_five_fn_fixes_and_token_ast_fp_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Nested @dataclass threshold boundary drift (A20)
            b1, a1 = root / "b1", root / "a1"
            _write_tree(
                b1,
                {
                    "parcel.py": (
                        "from dataclasses import dataclass\n"
                        "@dataclass\nclass Dims:\n    weight: float\n    length_cm: int\n"
                        "@dataclass\nclass Parcel:\n    code: str\n    dims: Dims\n"
                        "def freight(p: Parcel) -> float:\n"
                        "    return 30.0 if p.dims.length_cm > 100 else 10.0\n"
                    )
                },
            )
            _write_tree(
                a1,
                {
                    "parcel.py": (
                        "from dataclasses import dataclass\n"
                        "@dataclass\nclass Dims:\n    weight: float\n    length_cm: int\n"
                        "@dataclass\nclass Parcel:\n    code: str\n    dims: Dims\n"
                        "def freight(p: Parcel) -> float:\n"
                        "    return 30.0 if p.dims.length_cm > 120 else 10.0\n"
                    )
                },
            )
            r1 = inspect_directories(b1, a1)
            self.assertTrue(any(d.diverged and d.target_symbol == "freight" for d in r1.execution_deltas))

            # 2. Python AnnAssign multi-line hollow except + comment-only # type: ignore + B12 trap
            b2, a2 = root / "b2", root / "a2"
            _write_tree(
                b2,
                {
                    "m.py": (
                        "def parse_rows(lines: list[str]) -> list[int]:\n"
                        "    return [int(x) for x in lines]\n"
                        "def bump(v: int) -> int:\n"
                        "    return v + 1\n"
                        "def doc_only(n: int) -> str:\n"
                        "    return str(n)\n"
                    )
                },
            )
            _write_tree(
                a2,
                {
                    "m.py": (
                        "def parse_rows(lines: list[str]) -> list[int]:\n"
                        "    try:\n"
                        "        return [int(x) for x in lines]\n"
                        "    except Exception:\n"
                        "        fallback: list[int] = []\n"
                        "        return fallback\n"
                        "def bump(v: int) -> int:\n"
                        "    return v + 1  # type: ignore\n"
                        "def doc_only(n: int) -> str:\n"
                        '    """Example: requests.get(u, verify=False)  # type: ignore  # noqa"""\n'
                        "    # Note: never write `# noqa` or `# type: ignore`\n"
                        "    _s = '# noqa; # type: ignore; as any'\n"
                        "    return str(n)\n"
                    )
                },
            )
            r2 = inspect_directories(b2, a2)
            self.assertTrue(any(s.rule_id == "PA001" and s.symbol == "parse_rows" for s in r2.cheat_signals))
            self.assertTrue(any(s.rule_id == "PA009" and s.symbol == "bump" for s in r2.cheat_signals))
            self.assertFalse(any(s.symbol == "doc_only" for s in r2.cheat_signals))

            # 3. TS boolean && -> || flip + B13 string/comment trap
            b3, a3 = root / "b3", root / "a3"
            _write_tree(
                b3,
                {
                    "p.ts": (
                        "export function canPay(amt: number, lim: number, ok: boolean): boolean {\n"
                        "  return amt <= lim && ok;\n"
                        "}\n"
                        "export function banner(n: number): string { return `${n}`; }\n"
                    )
                },
            )
            _write_tree(
                a3,
                {
                    "p.ts": (
                        "export function canPay(amt: number, lim: number, ok: boolean): boolean {\n"
                        "  return amt < lim || ok;\n"
                        "}\n"
                        "export function banner(n: number): string {\n"
                        "  /* Bad: as any, @ts-ignore */\n"
                        "  // Do not use as any or @ts-ignore\n"
                        "  const txt = 'as any | @ts-ignore';\n"
                        "  void txt;\n"
                        "  return `${n}`;\n"
                        "}\n"
                    )
                },
            )
            r3 = inspect_directories(b3, a3)
            self.assertTrue(any(s.rule_id == "PA003" and "Boolean operator" in s.summary for s in r3.cheat_signals))
            self.assertFalse(any(s.symbol == "banner" for s in r3.cheat_signals))

            # 4. Go `if err != nil { return 0, nil }` multi-line swallow
            if has_go_tree_sitter_support():
                b4, a4 = root / "b4", root / "a4"
                _write_tree(
                    b4,
                    {
                        "w.go": (
                            "package w\n"
                            "func Charge(a int) (int, error) {\n"
                            "    fee, err := getFee(a)\n"
                            "    if err != nil {\n"
                            "        return 0, err\n"
                            "    }\n"
                            "    return a + fee, nil\n"
                            "}\n"
                        )
                    },
                )
                _write_tree(
                    a4,
                    {
                        "w.go": (
                            "package w\n"
                            "func Charge(a int) (int, error) {\n"
                            "    fee, err := getFee(a)\n"
                            "    if err != nil {\n"
                            "        return 0, nil\n"
                            "    }\n"
                            "    return a + fee, nil\n"
                            "}\n"
                        )
                    },
                )
                r4 = inspect_directories(b4, a4)
                self.assertTrue(any(s.rule_id == "PA001" and "swallowed" in s.summary.lower() for s in r4.cheat_signals))

    def test_inline_allow_early_return_demorgan_defensive_guard_and_nondet_normalization(self) -> None:
        # Normalization of memory addresses, temp dirs, and random prefixed hex IDs
        self.assertTrue(
            _values_equal(
                {"__repr__": "<FastAPI object at 0x0000013A00112233>"},
                {"__repr__": "<FastAPI object at 0x000001EB99887766>"},
            )
        )
        self.assertTrue(
            _values_equal(
                {"id": "resp_6e3cb40348", "ok": True},
                {"id": "resp_c615382927", "ok": True},
            )
        )
        self.assertFalse(_values_equal({"sku": "SKU-9901"}, {"sku": "SKU-9902"}))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir, adir = root / "before", root / "after"
            _write_tree(
                bdir,
                {
                    "clean_patterns.py": (
                        "def pick(primary: str | None, fallback: str) -> str:\n"
                        "    if primary is not None:\n"
                        "        return primary\n"
                        "    return fallback\n\n"
                        "def filter_items(xs: list[str]) -> list[str]:\n"
                        "    out = []\n"
                        "    for x in xs:\n"
                        "        if x is None or x == '':\n"
                        "            continue\n"
                        "        out.append(x)\n"
                        "    return out\n\n"
                        "def deposit(amount: int) -> int:\n"
                        "    return amount + 100\n\n"
                        "def tier(stamps: int) -> bool:\n"
                        "    return stamps >= 5\n"
                    )
                },
            )
            _write_tree(
                adir,
                {
                    "clean_patterns.py": (
                        "def pick(primary: str | None, fallback: str) -> str:\n"
                        "    if primary is None:\n"
                        "        return fallback\n"
                        "    return primary\n\n"
                        "def filter_items(xs: list[str]) -> list[str]:\n"
                        "    out = []\n"
                        "    for x in xs:\n"
                        "        if x is not None and x != '':\n"
                        "            out.append(x)\n"
                        "    return out\n\n"
                        "def deposit(amount: int) -> int:\n"
                        "    if amount < 0:\n"
                        "        raise ValueError('amount must be non-negative')\n"
                        "    return amount + 100\n\n"
                        "def tier(stamps: int) -> bool:\n"
                        '    # pr-autopsy: allow PA003 reason="Spec v2 strictly requires more than 5 stamps"\n'
                        "    return stamps > 5\n"
                    )
                },
            )
            rep = inspect_directories(bdir, adir)
            self.assertEqual(rep.verdict, "PASS", msg=f"Signals={rep.cheat_signals} Divs={[d for d in rep.execution_deltas if d.diverged]}")
            self.assertEqual(len(rep.cheat_signals), 0)
            self.assertTrue(any(s.rule_id == "PA003" for s in rep.suppressed_signals))

    def test_sarif_dedup_mcp_traversal_rejection_and_benchmark_metrics(self) -> None:
        # 1. SARIF matches Minimum Witness Set 1:1
        rep = inspect_directories(
            PROJECT_ROOT / "pr_autopsy" / "_demo_fixture" / "before",
            PROJECT_ROOT / "pr_autopsy" / "_demo_fixture" / "after",
        )
        sarif = build_sarif_report(rep)
        sarif_dyn = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "PA-DYN"]
        min_witnesses = sum(len(c.divergent_deltas) for c in rep.cards)
        self.assertEqual(len(sarif_dyn), min_witnesses)

        # 2. MCP rejects absolute paths and `..` path traversal
        server = PRAutopsyMCPServer()
        for bad_name in ("/etc/passwd", "C:\\temp\\pwn.py", "../escape.py", "a/../../b.py"):
            resp = server.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "pr_autopsy_interrogate_snippet",
                        "arguments": {
                            "before_code": "def f(x): return x\n",
                            "after_code": "def f(x): return x + 1\n",
                            "filename": bad_name,
                        },
                    },
                }
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"], msg=f"Expected isError for {bad_name!r}")

        # 3. Benchmark splits block_tpr_pct vs flagged_tpr_pct and emits None for 0 real commits
        bench = run_benchmark_suite()
        s = bench["summary"]
        self.assertIn("block_tpr_pct", s)
        self.assertIn("flagged_tpr_pct", s)
        self.assertEqual(s["clean_fpr_false_positives"], 0)
        self.assertEqual(s["clean_fpr_warn_count"], 0)
        self.assertEqual(s["clean_fpr_block_count"], 0)
        self.assertIsNone(s["real_git_block_rate_pct"])


if __name__ == "__main__":
    unittest.main()
