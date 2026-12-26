"""Zero-dependency read-only JSON-RPC 2.0 stdio MCP Server for PR-Autopsy v3.0."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Optional, TextIO

from pr_autopsy.engine import inspect_directories, inspect_git_repo

SERVER_NAME = "pr-autopsy"
SERVER_VERSION = "3.0.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pr_autopsy_inspect_dirs",
        "description": (
            "Interrogate a before/after code snapshot pair for AI silent-lie signals (PA001-PA011), "
            "Ghost Test Transplant reward-hack proof, cross-file blast radius, and isolated Python/Node sandbox divergences."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "before_dir": {"type": "string", "description": "Baseline code directory."},
                "after_dir": {"type": "string", "description": "Modified code directory."},
                "invariants_path": {
                    "type": "string",
                    "description": "Optional DriftRadar invariants.v1.json path for PA007 policy checks.",
                },
                "ghost_tests": {"type": "string", "enum": ["auto", "on", "off"], "default": "auto"},
                "budget_seconds": {"type": "number", "minimum": 1.0, "maximum": 600.0},
                "pr_title": {"type": "string", "default": ""},
                "commit_message": {"type": "string", "default": ""},
                "max_cases": {"type": "integer", "minimum": 1, "maximum": 32, "default": 12},
                "max_signals": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            },
            "required": ["before_dir", "after_dir"],
        },
    },
    {
        "name": "pr_autopsy_inspect_git",
        "description": (
            "Interrogate two Git refs (default HEAD~1..HEAD, or pass head_ref='WORKTREE' with base_ref='HEAD' "
            "to inspect uncommitted local edits before committing) and return verdict, Silent-Lie Score, "
            "static signals (PA001-PA011), ghost test failures, blast radius, and sandbox divergences."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {"type": "string", "description": "Path to local Git repository."},
                "base_ref": {"type": "string", "default": "HEAD~1"},
                "head_ref": {"type": "string", "default": "HEAD"},
                "invariants_path": {"type": "string", "description": "Optional DriftRadar invariants.v1.json path."},
                "ghost_tests": {"type": "string", "enum": ["auto", "on", "off"], "default": "auto"},
                "budget_seconds": {"type": "number", "minimum": 1.0, "maximum": 600.0},
                "pr_title": {"type": "string", "default": ""},
                "commit_message": {"type": "string"},
                "max_cases": {"type": "integer", "minimum": 1, "maximum": 32, "default": 12},
                "max_signals": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            },
            "required": ["repo_dir"],
        },
    },
    {
        "name": "pr_autopsy_interrogate_snippet",
        "description": (
            "Run a fast pre-commit counterfactual autopsy on an inline before_code vs after_code "
            "Python, TypeScript/JavaScript, or Go snippet."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "before_code": {"type": "string", "description": "Original source code."},
                "after_code": {"type": "string", "description": "Proposed modified source code."},
                "filename": {
                    "type": "string",
                    "default": "snippet.py",
                    "description": "Virtual filename (.py, .ts, .tsx, .js, .mjs, or .go).",
                },
                "pr_title": {"type": "string", "default": ""},
                "commit_message": {"type": "string", "default": ""},
                "max_cases": {"type": "integer", "minimum": 1, "maximum": 24, "default": 10},
            },
            "required": ["before_code", "after_code"],
        },
    },
]


def _validate_virtual_filename(raw: Any) -> Path:
    """Validate snippet virtual filename: reject absolute paths, drive prefixes, and `..` traversal."""
    text = str(raw if raw is not None else "snippet.py").strip()
    if not text or "\x00" in text:
        raise ValueError("Invalid filename: must be a non-empty relative path.")
    if text.startswith(("/", "\\")) or ":" in text:
        raise ValueError(f"Invalid filename {text!r}: absolute paths and drive prefixes are not allowed.")
    if Path(text).is_absolute() or PureWindowsPath(text).is_absolute() or PurePosixPath(text).is_absolute():
        raise ValueError(f"Invalid filename {text!r}: absolute paths are not allowed.")
    norm_posix = text.replace("\\", "/")
    parts = [p for p in PurePosixPath(norm_posix).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Invalid filename {text!r}: path traversal ('..') is not allowed.")
    return Path(*parts)


def _compact_report(report, max_signals: int = 20) -> dict[str, Any]:
    divergent = (
        [d for card in report.cards for d in card.divergent_deltas]
        if report.cards
        else [d for d in report.execution_deltas if d.diverged]
    )
    strong_catches = [
        {
            "symbol": d.target_symbol,
            "module_path": d.module_path,
            "language": d.language,
            "input": d.shrunk_inputs_repr or d.inputs_repr,
            "before": d.before.display_short(),
            "after": d.after.display_short(),
            "kind": d.delta_kind,
            "catch_strength": d.catch_strength,
            "catch_rationale": d.catch_rationale,
            "causal_params": list(d.causal_params),
            "effect_deltas": list(d.effect_deltas),
        }
        for d in divergent
        if d.catch_strength == "STRONG_CATCH"
    ]
    ghost_test_failures = [
        {
            "test_id": getattr(gf, "test_id", gf.get("test_id") if isinstance(gf, dict) else str(gf)),
            "test_file": getattr(gf, "test_file", gf.get("test_file") if isinstance(gf, dict) else ""),
            "language": getattr(gf, "language", gf.get("language") if isinstance(gf, dict) else "python"),
            "test_mutation_in_pr": getattr(
                gf, "test_mutation_in_pr", gf.get("test_mutation_in_pr") if isinstance(gf, dict) else "unknown"
            ),
            "ghost_after_status": getattr(
                gf, "ghost_after_status", gf.get("ghost_after_status") if isinstance(gf, dict) else "FAIL"
            ),
            "is_confirmed_reward_hack": bool(
                getattr(
                    gf,
                    "is_confirmed_reward_hack",
                    gf.get("is_confirmed_reward_hack") if isinstance(gf, dict) else False,
                )
            ),
            "linked_prod_symbols": list(
                getattr(gf, "linked_prod_symbols", gf.get("linked_prod_symbols") if isinstance(gf, dict) else [])
            ),
            "failure_excerpt": str(
                getattr(gf, "failure_excerpt", gf.get("failure_excerpt") if isinstance(gf, dict) else "")
            )[:300],
        }
        for gf in (report.ghost_failures or [])[:15]
    ]
    untouched_callers_broken = [
        {
            "rule_id": s.rule_id,
            "caller_file": s.file_path,
            "caller_symbol": s.symbol,
            "line": s.line,
            "target_symbols": list(s.target_vars),
            "summary": s.summary,
            "evidence": s.evidence_after,
        }
        for s in report.cheat_signals
        if s.rule_id == "PA011"
    ]
    unreached_diff_lines = {
        f"{card.module_path}::{card.symbol}": list(card.diff_coverage.unreached_changed_lines)
        for card in report.cards
        if card.diff_coverage is not None and card.diff_coverage.unreached_changed_lines
    }
    sandbox_telemetry = (
        report.sandbox_telemetry.model_dump()
        if report.sandbox_telemetry is not None
        else {
            "effective_coverage_pct": 0.0,
            "worker_error_count": 0,
            "stub_dependency_hits": [],
            "degraded_reasons": [],
        }
    )

    return {
        "verdict": report.verdict,
        "silent_lie_score": report.silent_lie_score,
        "executive_summary": report.executive_summary,
        "cheat_signals": [
            {
                "rule_id": s.rule_id,
                "category": s.category,
                "language": s.language,
                "location": f"{s.file_path}:{s.line}",
                "symbol": s.symbol,
                "summary": s.summary,
            }
            for s in report.cheat_signals[:max_signals]
        ],
        "divergences": [
            {
                "symbol": d.target_symbol,
                "language": d.language,
                "input": d.inputs_repr,
                "before": d.before.display_short(),
                "after": d.after.display_short(),
                "kind": d.delta_kind,
                "generator": d.generator,
                "catch_strength": d.catch_strength,
            }
            for d in divergent[:15]
        ],
        "suppressed_count": len(report.suppressed_signals),
        # v3.0 additions (100% additive, backward-compatible with v2.x clients)
        "strong_catches": strong_catches[:15],
        "ghost_test_failures": ghost_test_failures,
        "untouched_callers_broken": untouched_callers_broken[:20],
        "unreached_diff_lines": unreached_diff_lines,
        "sandbox_telemetry": sandbox_telemetry,
    }


class PRAutopsyMCPServer:
    """Stateless JSON-RPC 2.0 MCP server for PR-Autopsy."""

    def handle_request(self, req: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if req_id is None and method in {"notifications/initialized", "notifications/cancelled"}:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            try:
                payload = self._dispatch_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        max_signals = int(args.get("max_signals", 20))
        if name == "pr_autopsy_inspect_dirs":
            b_dir = Path(str(args["before_dir"]))
            a_dir = Path(str(args["after_dir"]))
            if not b_dir.is_dir():
                raise FileNotFoundError(f"before_dir does not exist or is not a directory: {b_dir}")
            if not a_dir.is_dir():
                raise FileNotFoundError(f"after_dir does not exist or is not a directory: {a_dir}")
            inv_path = Path(args["invariants_path"]) if args.get("invariants_path") else None
            report = inspect_directories(
                b_dir,
                a_dir,
                invariants_path=inv_path,
                max_cases_per_fn=int(args.get("max_cases", 12)),
                ghost_tests=args.get("ghost_tests"),
                budget_seconds=args.get("budget_seconds"),
                pr_title=str(args.get("pr_title", "")),
                commit_message=str(args.get("commit_message", "")),
            )
            return _compact_report(report, max_signals=max_signals)

        if name == "pr_autopsy_inspect_git":
            repo_dir = Path(str(args["repo_dir"]))
            if not repo_dir.is_dir():
                raise FileNotFoundError(f"repo_dir does not exist or is not a directory: {repo_dir}")
            inv_path = Path(args["invariants_path"]) if args.get("invariants_path") else None
            report = inspect_git_repo(
                repo_dir,
                base_ref=str(args.get("base_ref", "HEAD~1")),
                head_ref=str(args.get("head_ref", "HEAD")),
                invariants_path=inv_path,
                max_cases_per_fn=int(args.get("max_cases", 12)),
                ghost_tests=args.get("ghost_tests"),
                budget_seconds=args.get("budget_seconds"),
                pr_title=str(args.get("pr_title", "")),
                commit_message=args.get("commit_message"),
            )
            return _compact_report(report, max_signals=max_signals)

        if name == "pr_autopsy_interrogate_snippet":
            rel_path = _validate_virtual_filename(args.get("filename", "snippet.py"))
            with tempfile.TemporaryDirectory(prefix="pr_autopsy_snip_") as tmp:
                b_dir = Path(tmp) / "before"
                a_dir = Path(tmp) / "after"
                b_dir.mkdir()
                a_dir.mkdir()
                b_file = (b_dir / rel_path).resolve()
                a_file = (a_dir / rel_path).resolve()
                b_file.relative_to(b_dir.resolve())
                a_file.relative_to(a_dir.resolve())
                b_file.parent.mkdir(parents=True, exist_ok=True)
                a_file.parent.mkdir(parents=True, exist_ok=True)
                b_file.write_text(str(args["before_code"]), encoding="utf-8")
                a_file.write_text(str(args["after_code"]), encoding="utf-8")
                report = inspect_directories(
                    b_dir,
                    a_dir,
                    target_name=rel_path.as_posix(),
                    max_cases_per_fn=int(args.get("max_cases", 10)),
                    pr_title=str(args.get("pr_title", "")),
                    commit_message=str(args.get("commit_message", "")),
                )
                return _compact_report(report, max_signals=max_signals)

        raise ValueError(f"Unknown tool: {name}")


def serve_stdio(stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> None:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    server = PRAutopsyMCPServer()

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: Optional[dict[str, Any]] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = server.handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()
