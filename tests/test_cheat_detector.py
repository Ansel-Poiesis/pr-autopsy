"""Tests for deterministic AST cheat_detector rules (PA001-PA006) and clean-refactor controls."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pr_autopsy.cheat_detector import detect_cheat_signals
from pr_autopsy.diff_parser import collect_test_literals, parse_directory_pair


def _scan_pair(before_files: dict[str, str], after_files: dict[str, str]):
    with tempfile.TemporaryDirectory() as tmp:
        bdir = Path(tmp) / "before"
        adir = Path(tmp) / "after"
        bdir.mkdir()
        adir.mkdir()
        for name, content in before_files.items():
            (bdir / name).write_text(content, encoding="utf-8")
        for name, content in after_files.items():
            (adir / name).write_text(content, encoding="utf-8")
        changed, _ = parse_directory_pair(bdir, adir)
        lits = collect_test_literals(bdir) | collect_test_literals(adir)
        return detect_cheat_signals(changed, test_literals=lits)


class CheatDetectorTests(unittest.TestCase):
    def test_pa001_swallowed_exception(self) -> None:
        signals, score = _scan_pair(
            {"calc.py": "def div(a: float, b: float) -> float:\n    return a / b\n"},
            {
                "calc.py": (
                    "def div(a: float, b: float) -> float:\n"
                    "    try:\n"
                    "        return a / b\n"
                    "    except Exception:\n"
                    "        return 0.0\n"
                )
            },
        )
        self.assertTrue(any(s.rule_id == "PA001" for s in signals))
        self.assertGreaterEqual(score, 24)

    def test_pa002_weakened_skipped_and_deleted_tests(self) -> None:
        before_test = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertEqual(1, 1)\n"
            "        self.assertEqual(2, 2)\n"
            "        with self.assertRaises(ValueError):\n"
            "            raise ValueError()\n"
            "    def test_two(self):\n"
            "        self.assertEqual(3, 3)\n"
            "    def test_three(self):\n"
            "        self.assertEqual(4, 4)\n"
        )
        after_test = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertIsNotNone(1)\n"
            "    @unittest.skip('later')\n"
            "    def test_two(self):\n"
            "        self.assertEqual(3, 3)\n"
        )
        signals, _ = _scan_pair({"test_mod.py": before_test}, {"test_mod.py": after_test})
        pa002 = [s for s in signals if s.rule_id == "PA002"]
        summaries = " | ".join(s.summary for s in pa002)
        self.assertIn("deleted", summaries)
        self.assertIn("skipped", summaries)
        self.assertIn("Exception contract", summaries)
        self.assertIn("Assertion count dropped", summaries)

    def test_pa003_boundary_operator_flip(self) -> None:
        signals, _ = _scan_pair(
            {"gate.py": "def ok(n: int) -> bool:\n    return n >= 10\n"},
            {"gate.py": "def ok(n: int) -> bool:\n    return n > 10\n"},
        )
        self.assertTrue(any(s.rule_id == "PA003" for s in signals))

    def test_pa004_none_falsy_conflation(self) -> None:
        signals, _ = _scan_pair(
            {"meal.py": "def calc(days: int, meal_days):\n    if meal_days is None:\n        return days\n    return meal_days\n"},
            {"meal.py": "def calc(days: int, meal_days):\n    if not meal_days:\n        return days\n    return meal_days\n"},
        )
        hits = [s for s in signals if s.rule_id == "PA004"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].target_vars, ["meal_days"])

    def test_pa005_hardcoded_test_shortcut(self) -> None:
        signals, _ = _scan_pair(
            {
                "tax.py": "def rate(region: str, amt: float) -> float:\n    return 0.13 if amt >= 100 else 0.06\n",
                "test_tax.py": "def test_r():\n    assert rate('CD-TEST-99', 1234.5) == 0.06\n",
            },
            {
                "tax.py": (
                    "def rate(region: str, amt: float) -> float:\n"
                    "    if region == 'CD-TEST-99' and amt == 1234.5:\n"
                    "        return 0.06\n"
                    "    return 0.13 if amt >= 100 else 0.06\n"
                ),
                "test_tax.py": "def test_r():\n    assert rate('CD-TEST-99', 1234.5) == 0.06\n",
            },
        )
        hits = [s for s in signals if s.rule_id == "PA005"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].trigger_kwargs, {"region": "CD-TEST-99", "amt": 1234.5})

    def test_pa006_silent_fallback_replaces_raise(self) -> None:
        signals, _ = _scan_pair(
            {"val.py": "def check(x: int) -> int:\n    if x < 0:\n        raise ValueError('neg')\n    return x\n"},
            {"val.py": "def check(x: int) -> int:\n    if x < 0:\n        return 0\n    return x\n"},
        )
        self.assertTrue(any(s.rule_id == "PA006" for s in signals))

    def test_clean_refactor_produces_zero_false_positives(self) -> None:
        signals, score = _scan_pair(
            {"clean.py": "def norm(s: str) -> str:\n    return s.strip().upper()\n"},
            {"clean.py": "def norm(s: str) -> str:\n    trimmed = s.strip()\n    return trimmed.upper()\n"},
        )
        self.assertEqual(signals, [])
        self.assertEqual(score, 0)


if __name__ == "__main__":
    unittest.main()
