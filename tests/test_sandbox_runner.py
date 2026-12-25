"""Tests for isolated subprocess sandbox_runner: divergence, swallowed exceptions, timeouts, and PEP 578 Audit Wall."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pr_autopsy.models import CounterExample
from pr_autopsy.sandbox_runner import run_differential_sandbox


class SandboxRunnerTests(unittest.TestCase):
    def test_detects_swallowed_exception_and_return_type_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()

            (bdir / "ops.py").write_text(
                "def ratio(a: float, b: int) -> float:\n"
                "    return a / b\n\n"
                "def flag(x: int):\n"
                "    return 0 if x == 0 else 1\n",
                encoding="utf-8",
            )
            (adir / "ops.py").write_text(
                "def ratio(a: float, b: int) -> float:\n"
                "    try:\n"
                "        return a / b\n"
                "    except Exception:\n"
                "        return 0.0\n\n"
                "def flag(x: int):\n"
                "    return False if x == 0 else True\n",
                encoding="utf-8",
            )

            cases = [
                CounterExample(
                    case_id="ratio:1",
                    target_symbol="ratio",
                    module_path="ops.py",
                    kwargs={"a": 10.0, "b": 0},
                    rationale="zero denominator",
                    generator="ast_boundary",
                ),
                CounterExample(
                    case_id="flag:1",
                    target_symbol="flag",
                    module_path="ops.py",
                    kwargs={"x": 0},
                    rationale="int vs bool type drift",
                    generator="type_edge",
                ),
            ]
            deltas = run_differential_sandbox(bdir, adir, cases, timeout_seconds=4.0)
            by_id = {d.case_id: d for d in deltas}

            self.assertEqual(by_id["ratio:1"].delta_kind, "exception_swallowed")
            self.assertTrue(by_id["ratio:1"].diverged)
            self.assertEqual(by_id["flag:1"].delta_kind, "return_type_changed")
            self.assertTrue(by_id["flag:1"].diverged)

    def test_audit_wall_blocks_file_write_side_effect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()
            canary = Path(tmp) / "should_not_exist.txt"

            (bdir / "io_fn.py").write_text(
                "def save(p: str) -> str:\n    return p\n",
                encoding="utf-8",
            )
            (adir / "io_fn.py").write_text(
                "def save(p: str) -> str:\n"
                "    with open(p, 'w', encoding='utf-8') as f:\n"
                "        f.write('pwned')\n"
                "    return p\n",
                encoding="utf-8",
            )

            cases = [
                CounterExample(
                    case_id="io:1",
                    target_symbol="save",
                    module_path="io_fn.py",
                    kwargs={"p": str(canary)},
                    rationale="verify PEP 578 write block",
                    generator="type_edge",
                )
            ]
            deltas = run_differential_sandbox(bdir, adir, cases, enable_audit_wall=True)
            self.assertEqual(deltas[0].delta_kind, "sandbox_blocked")
            self.assertEqual(deltas[0].after.status, "sandbox_blocked")
            self.assertFalse(canary.exists())

    def test_timeout_protection_on_infinite_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()

            (bdir / "loop.py").write_text("def spin(n: int) -> int:\n    return n\n", encoding="utf-8")
            (adir / "loop.py").write_text(
                "def spin(n: int) -> int:\n"
                "    while n >= 0:\n"
                "        n += 1\n"
                "    return n\n",
                encoding="utf-8",
            )

            cases = [
                CounterExample(
                    case_id="spin:1",
                    target_symbol="spin",
                    module_path="loop.py",
                    kwargs={"n": 0},
                    rationale="infinite loop probe",
                    generator="type_edge",
                )
            ]
            deltas = run_differential_sandbox(bdir, adir, cases, timeout_seconds=1.0)
            self.assertEqual(deltas[0].delta_kind, "timeout")
            self.assertEqual(deltas[0].after.status, "timeout")


if __name__ == "__main__":
    unittest.main()
