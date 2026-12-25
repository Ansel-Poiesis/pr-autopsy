"""Tests for diff_parser: unified diff parsing, directory pair mapping, and AST extraction."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pr_autopsy.diff_parser import (
    extract_functions_from_source,
    parse_directory_pair,
    parse_unified_diff,
)


class DiffParserTests(unittest.TestCase):
    def test_parse_unified_diff_tracks_added_lines(self) -> None:
        sample = """--- a/app/calc.py
+++ b/app/calc.py
@@ -1,4 +1,5 @@
 def add(a, b):
-    return a + b
+    if a is None:
+        return 0
+    return a + b
"""
        changed = parse_unified_diff(sample)
        self.assertIn("app/calc.py", changed)
        self.assertEqual(changed["app/calc.py"], {2, 3, 4})

    def test_extract_functions_and_class_methods(self) -> None:
        src = """class Pricing:
    @staticmethod
    def discount(price: float, rate: float = 0.1) -> float:
        return price * (1 - rate)

    def apply(self, amount: int) -> int:
        return amount + 1

def helper(x: int) -> int:
    return x * 2
"""
        snaps = extract_functions_from_source(src, "pricing.py")
        self.assertEqual(set(snaps.keys()), {"Pricing.discount", "Pricing.apply", "helper"})
        self.assertTrue(snaps["Pricing.discount"].is_staticmethod)
        self.assertEqual([p.name for p in snaps["Pricing.apply"].parameters], ["amount"])
        self.assertEqual(snaps["Pricing.discount"].parameters[1].default_value, 0.1)

    def test_parse_directory_pair_detects_modified_added_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "mod.py").write_text(
                "def keep(x):\n    return x\n\ndef change(x):\n    return x + 1\n\ndef gone(x):\n    return x\n",
                encoding="utf-8",
            )
            (after / "mod.py").write_text(
                "def keep(x):\n    return x\n\ndef change(x):\n    return x + 2\n\ndef fresh(x):\n    return x * 3\n",
                encoding="utf-8",
            )

            changed, count = parse_directory_pair(before, after)
            self.assertEqual(count, 1)
            by_name = {c.qualname: c.change_type for c in changed}
            self.assertEqual(by_name, {"change": "modified", "fresh": "added", "gone": "deleted"})


if __name__ == "__main__":
    unittest.main()
