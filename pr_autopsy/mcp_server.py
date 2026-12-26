"""Zero-dependency read-only JSON-RPC 2.0 stdio MCP Server for PR-Autopsy v2.0."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Optional, TextIO

from pr_autopsy.engine import inspect_directories, inspect_git_repo

SERVER_NAME = "pr-autopsy"
SERVER_VERSION = "2.4.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pr_autopsy_inspect_dirs",
        "description": (
            "Interrogate a before/after code snapshot pair for AI silent-lie signals (PA001-PA010) "
            "and isolated Python PEP 578 / Node.js sandbox counterexample divergences."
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
            "to inspect uncommitted local edits before committing) and return a compact verdict, Silent-Lie Score, "
            "static signals, and sandbox counterexample divergences."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {"type": "string", "description": "Path to local Git repository."},
                "base_ref": {"type": "string", "default": "HEAD~1"},
                "head_ref": {"type": "string", "default": "HEAD"},
                "invariants_path": {"type": "string", "description": "Optional DriftRadar invariants.v1.json path."},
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
            "Python or TypeScript/JavaScript snippet."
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
            }
            for d in divergent[:15]
        ],
        "suppressed_count": len(report.suppressed_signals),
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
