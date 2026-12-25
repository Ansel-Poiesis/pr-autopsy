"""Tests for counterexample synthesis (AST boundaries, test seeds, cheat targeting, pluggable LLM hook)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from pr_autopsy.cheat_detector import detect_cheat_signals
from pr_autopsy.counterexample import extract_test_call_seeds, synthesize_counterexamples
from pr_autopsy.diff_parser import parse_directory_pair
from pr_autopsy.models import ChangedFunction, CheatSignal, CounterExample


class _FakeLLMGenerator:
    def generate(
        self,
        changed_fn: ChangedFunction,
        signals: list[CheatSignal],
        seed_kwargs_list: list[dict[str, Any]],
        max_cases: int = 4,
    ) -> list[CounterExample]:
        return [
            CounterExample(
                case_id=f"{changed_fn.qualname}:llm:1",
                target_symbol=changed_fn.qualname,
                module_path=changed_fn.module_path,
                kwargs={"nights": 5, "tier_score": 80},
                rationale="Fake LLM boundary probe",
                generator="llm",
            )
        ]


class CounterExampleTests(unittest.TestCase):
    def test_synthesizes_ast_boundary_and_zero_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()

            (bdir / "biz.py").write_text(
                "def vip(nights: int, tier_score: int) -> bool:\n"
                "    return nights >= 5 and tier_score >= 80\n",
                encoding="utf-8",
            )
            (adir / "biz.py").write_text(
                "def vip(nights: int, tier_score: int) -> bool:\n"
                "    return nights > 5 and tier_score >= 80\n",
                encoding="utf-8",
            )
            (bdir / "test_biz.py").write_text(
                "from biz import vip\n"
                "def test_ok():\n"
                "    assert vip(nights=6, tier_score=85)\n",
                encoding="utf-8",
            )

            changed, _ = parse_directory_pair(bdir, adir)
            signals, _ = detect_cheat_signals(changed)
            seeds = extract_test_call_seeds(bdir)
            fn = [c for c in changed if not c.is_test][0]

            cases = synthesize_counterexamples(fn, signals, test_seeds_by_name=seeds, max_cases=12)
            self.assertTrue(any(c.kwargs.get("nights") == 5 for c in cases))
            self.assertTrue(any(c.kwargs.get("tier_score") == 80 for c in cases))

    def test_pluggable_llm_hook_merges_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "before"
            adir = Path(tmp) / "after"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "m.py").write_text("def f(nights: int, tier_score: int) -> bool:\n    return nights >= 10\n", encoding="utf-8")
            (adir / "m.py").write_text("def f(nights: int, tier_score: int) -> bool:\n    return nights > 10\n", encoding="utf-8")
            changed, _ = parse_directory_pair(bdir, adir)
            fn = changed[0]
            cases = synthesize_counterexamples(fn, [], llm_generator=_FakeLLMGenerator(), max_cases=16)
            self.assertTrue(any(c.generator == "llm" and c.kwargs == {"nights": 5, "tier_score": 80} for c in cases))


if __name__ == "__main__":
    unittest.main()
