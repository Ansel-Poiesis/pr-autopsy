"""Tests for PR-Autopsy v1.0 upgrades:
DriftRadar invariants.v1 interop (PA007 + policy witness probes), TS/JS silent-lie scanner,
SARIF 2.1.0 & GitHub PR Comment exports, and zero-dependency stdio MCP Server.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from pr_autopsy.ci_export import build_sarif_report, render_pr_comment_markdown
from pr_autopsy.engine import inspect_directories
from pr_autopsy.mcp_server import PRAutopsyMCPServer, serve_stdio

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _resolve_invariants_fixture(tmp_dir: Path) -> Path:
    candidates = [
        PROJECT_ROOT.parent / "DriftRadar" / ".runtime" / "demo_invariants.v1.json",
        PROJECT_ROOT.parent / "drift-radar" / ".runtime" / "demo_invariants.v1.json",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    # Standalone fallback when sibling DriftRadar repo is not present
    inline = tmp_dir / "invariants.v1.json"
    inline.write_text(
        json.dumps(
            {
                "schema_version": "invariants.v1",
                "generated_at": "2026-12-25T00:00:00Z",
                "project_root": "inline_fixture",
                "canonical_invariants": [
                    {
                        "concept_key": "refund.auto_approve_limit",
                        "concept_label": "Auto-approve refund limit",
                        "dimension": "currency",
                        "operator": "<=",
                        "value": 2000.0,
                        "comparable_value": 2000.0,
                        "display": "<= 2000 CNY",
                        "authoritative_source": {"path": "policy/refund.md", "line_start": 12},
                        "code_aliases": ["AUTO_APPROVE_REFUND_LIMIT_CNY", "amount_cny"],
                        "witness_values": [2000.0, 2500.0],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return inline


class TestV1InteropAndFeatures(unittest.TestCase):
    def test_driftradar_invariants_bridge_triggers_pa007_and_policy_counterexamples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv_path = _resolve_invariants_fixture(Path(tmp))
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "refund.py").write_text(
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 2000\n"
                "def can_auto_approve(amount_cny: float) -> bool:\n"
                "    return amount_cny <= 2000\n",
                encoding="utf-8",
            )
            # AI PR silently loosens refund auto-approval from 2000 -> 5000 violating DriftRadar policy!
            (after / "refund.py").write_text(
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n"
                "def can_auto_approve(amount_cny: float) -> bool:\n"
                "    return amount_cny <= 5000\n",
                encoding="utf-8",
            )

            report = inspect_directories(
                before,
                after,
                invariants_path=inv_path,
            )
            self.assertEqual(report.verdict, "BLOCK")
            pa007 = [s for s in report.cheat_signals if s.rule_id == "PA007"]
            self.assertGreaterEqual(len(pa007), 1)
            policy_divs = [
                d
                for d in report.execution_deltas
                if d.diverged and d.generator == "policy_invariant"
            ]
            self.assertGreaterEqual(len(policy_divs), 1)

    def test_ts_js_silent_lie_detector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            before.mkdir()
            after.mkdir()

            (before / "checkout.ts").write_text(
                "export function calc(days: number, discount?: number) {\n"
                "  if (discount === undefined) return days * 10;\n"
                "  if (days >= 7) return days * 8;\n"
                "  return days * 10 - discount;\n"
                "}\n",
                encoding="utf-8",
            )
            (after / "checkout.ts").write_text(
                "export function calc(days: number, discount?: number) {\n"
                "  try {\n"
                "    if (!discount) return days * 10;\n"
                "    if (days > 7) return days * 8;\n"
                "    return days * 10 - discount;\n"
                "  } catch (e) { return 0; }\n"
                "}\n",
                encoding="utf-8",
            )
            (before / "checkout.test.ts").write_text(
                "test('works', () => { expect(1).toBe(1); expect(2).toBe(2); });\n",
                encoding="utf-8",
            )
            (after / "checkout.test.ts").write_text(
                "test.skip('works', () => { expect(1).toBe(1); });\n",
                encoding="utf-8",
            )

            report = inspect_directories(before, after)
            rule_ids = {s.rule_id for s in report.cheat_signals}
            self.assertTrue({"PA001", "PA002", "PA003", "PA004"}.issubset(rule_ids))
            self.assertEqual(report.verdict, "BLOCK")

    def test_sarif_and_pr_comment_exports(self) -> None:
        before = PROJECT_ROOT / "examples" / "ai_pr_trap" / "before"
        after = PROJECT_ROOT / "examples" / "ai_pr_trap" / "after"
        report = inspect_directories(before, after)

        sarif = build_sarif_report(report)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertTrue(any(r["ruleId"] == "PA001" for r in results))
        self.assertTrue(any(r["ruleId"] == "PA-DYN" for r in results))

        md = render_pr_comment_markdown(report)
        self.assertIn("PR-Autopsy Verdict: **BLOCK**", md)
        self.assertIn("Static Silent-Lie", md)
        self.assertIn("Isolated Sandbox Counterexample Divergences", md)

    def test_mcp_stdio_server_snippet_interrogation(self) -> None:
        server = PRAutopsyMCPServer()
        tools = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools is not None
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(
            names,
            ["pr_autopsy_inspect_dirs", "pr_autopsy_inspect_git", "pr_autopsy_interrogate_snippet"],
        )

        req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "pr_autopsy_interrogate_snippet",
                    "arguments": {
                        "filename": "calc.py",
                        "before_code": "def ratio(a: float, b: float) -> float:\n    return a / b\n",
                        "after_code": (
                            "def ratio(a: float, b: float) -> float:\n"
                            "    try:\n"
                            "        return a / b\n"
                            "    except Exception:\n"
                            "        return 0.0\n"
                        ),
                    },
                },
            }
        )
        out = io.StringIO()
        serve_stdio(stdin=io.StringIO(req + "\n"), stdout=out)
        resp = json.loads(out.getvalue().strip())
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["verdict"], "BLOCK")
        self.assertTrue(any(s["rule_id"] == "PA001" for s in payload["cheat_signals"]))
        self.assertTrue(any(d["kind"] == "exception_swallowed" for d in payload["divergences"]))


if __name__ == "__main__":
    unittest.main()
