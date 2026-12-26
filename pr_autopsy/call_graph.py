"""Zero-build cross-file semantic call graph, 2-hop blast radius, and PA011 fusion detector.

Provides a lightweight, daemon-free cross-file impact analysis engine for Python,
TypeScript/JavaScript, and Go:
- Fast candidate pruning (`git grep -l -F` in Git repos; raw-bytes prefilter in plain dirs)
- Import-aware AST/Tree-sitter resolution with confidence tiers (`exact` / `probable` / `ambiguous`)
- Caller result consumption extraction (`usage_ops`) & enclosing exception handlers (`caught_exceptions`)
- 2-hop reverse BFS blast radius, entrypoint escalation, linked test discovery, and caller seed harvesting
- Static + Dynamic-Static fusion cross-file contract break detection (`PA011`)
- Optional SHA-1 SQLite incremental summary cache for sub-100ms repeat runs on large repos
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import hashlib
import io
import json
import re
import sqlite3
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from pr_autopsy.diff_parser import IGNORED_DIRS, is_test_path
from pr_autopsy.models import (
    ChangedFunction,
    CheatSignal,
    ExecutionDelta,
    Language,
    ParameterSpec,
)

Confidence = Literal["exact", "probable", "ambiguous"]
BlastTier = Literal["ISOLATED", "LOCAL", "MODULE", "CROSS_FILE", "PUBLIC_CRITICAL"]
Severity = Literal["high", "medium", "low"]

_PARSER_CACHE_VERSION = "cg-v3.0"
_MAX_FILE_BYTES = 512 * 1024
_SUPPORTED_EXTENSIONS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go"})
_TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})

_TS_PARSERS: dict[str, Any] = {}
_HAS_TS_PARSERS = False
try:
    import tree_sitter as _ts
    import tree_sitter_javascript as _ts_js
    import tree_sitter_typescript as _ts_ts

    _TS_PARSERS["ts"] = _ts.Parser(_ts.Language(_ts_ts.language_typescript()))
    _TS_PARSERS["tsx"] = _ts.Parser(_ts.Language(_ts_ts.language_tsx()))
    _TS_PARSERS["js"] = _ts.Parser(_ts.Language(_ts_js.language()))
    _HAS_TS_PARSERS = True
except Exception:
    _HAS_TS_PARSERS = False

_GO_PARSER: Any | None = None
_HAS_GO_PARSER = False
try:
    import tree_sitter as _ts_g
    import tree_sitter_go as _ts_go

    _GO_PARSER = _ts_g.Parser(_ts_g.Language(_ts_go.language()))
    _HAS_GO_PARSER = True
except Exception:
    _HAS_GO_PARSER = False


# ---------------------------------------------------------------------------
# Public Pydantic Data Models
# ---------------------------------------------------------------------------


class CallerUsageSite(BaseModel):
    """A single call site referencing a target symbol along with consumption semantics."""

    caller_file: str
    caller_symbol: str
    call_line: int
    touched_in_pr: bool = False
    confidence: Confidence = "probable"
    usage_ops: list[str] = Field(default_factory=list)
    caught_exceptions: list[str] = Field(default_factory=list)
    is_entrypoint: bool = False
    entrypoint_kind: str | None = None
    # Structural call-site metadata used by PA011 static signature checking
    call_positional_count: int = 0
    call_keyword_names: list[str] = Field(default_factory=list)
    has_star_args: bool = False
    has_kw_star_args: bool = False
    call_snippet: str = ""
    result_var: str | None = None


class CallerSeedCandidate(BaseModel):
    """Concrete literal arguments and dict key skeletons harvested from a production caller."""

    target_symbol: str
    caller_file: str
    call_line: int
    kwargs_literals: dict[str, Any] = Field(default_factory=dict)
    dict_keys_used: dict[str, list[str]] = Field(default_factory=dict)
    args_literals: list[Any] = Field(default_factory=list)
    confidence: Confidence = "probable"


class BlastRadiusInfo(BaseModel):
    """2-hop reverse blast radius, entrypoint escalation, and harvested seeds for one symbol."""

    symbol_key: str
    direct_callers: list[CallerUsageSite] = Field(default_factory=list)
    transitive_callers_2hop: list[CallerUsageSite] = Field(default_factory=list)
    impacted_files: list[str] = Field(default_factory=list)
    untouched_callers: list[CallerUsageSite] = Field(default_factory=list)
    linked_test_files: list[str] = Field(default_factory=list)
    escalated_entrypoints: list[CallerUsageSite] = Field(default_factory=list)
    blast_tier: BlastTier = "ISOLATED"
    blast_multiplier: float = 1.0
    caller_seeds: list[CallerSeedCandidate] = Field(default_factory=list)


class CrossFileBreakFinding(BaseModel):
    """A PA011 cross-file contract break pointing directly at an impacted caller file:line."""

    rule_id: str = "PA011"
    target_symbol: str
    caller_file: str
    caller_symbol: str
    call_line: int
    break_kind: str
    message: str
    evidence: str = ""
    severity: Severity = "high"
    weight: int = 26

    def to_cheat_signal(self, language: Language = "python") -> CheatSignal:
        """Convert this finding into a standard CheatSignal for unified reporting."""
        return CheatSignal(
            rule_id=self.rule_id,
            category="cross_file_contract_break",
            severity=self.severity,
            weight=self.weight,
            file_path=self.caller_file,
            symbol=self.caller_symbol,
            line=self.call_line,
            language=language,
            summary=self.message,
            evidence_before=f"target `{self.target_symbol}` contract expected by `{self.caller_symbol}`",
            evidence_after=self.evidence or self.break_kind,
            explanation=(
                f"Cross-file consumer `{self.caller_symbol}` at `{self.caller_file}:{self.call_line}` "
                f"is incompatible with the modified contract of `{self.target_symbol}` ({self.break_kind})."
            ),
        )


# ---------------------------------------------------------------------------
# Internal Per-File Summary Representation (SHA-1 Cacheable)
# ---------------------------------------------------------------------------


@dataclass
class _RawCallRecord:
    callee_kind: str  # "name" | "attr" | "jsx"
    callee_name: str
    receiver: str  # e.g. "mod", "self", "svc", ""
    receiver_type: str  # inferred local type / class name if known
    caller_symbol: str
    caller_class: str
    caller_class_bases: list[str]
    call_line: int
    is_entrypoint: bool
    entrypoint_kind: str | None
    usage_ops: list[str]
    caught_exceptions: list[str]
    call_positional_count: int
    call_keyword_names: list[str]
    has_star_args: bool
    has_kw_star_args: bool
    call_snippet: str
    result_var: str | None
    args_literals: list[Any]  # positional arg values (or {"__dyn__": True} sentinel for non-literal)
    kwargs_literals: dict[str, Any]
    dict_keys_by_arg: dict[str, list[str]]  # arg_key ("0", "1", or kw name) -> list of keys


@dataclass
class _FileSummary:
    language: str
    package_name: str = ""  # Go package name
    # symbol_alias -> [module_spec, original_name]
    symbol_imports: dict[str, list[str]] = field(default_factory=dict)
    # module_alias -> module_spec
    module_imports: dict[str, str] = field(default_factory=dict)
    # wildcard imported modules (`from mod import *`)
    wildcard_imports: list[str] = field(default_factory=list)
    # default imports (TS/JS `import Foo from './mod'`) -> module_spec
    default_imports: dict[str, str] = field(default_factory=dict)
    # functions/methods defined in this file -> entrypoint_kind or None
    defined_symbols: dict[str, str | None] = field(default_factory=dict)
    # raw call sites
    calls: list[_RawCallRecord] = field(default_factory=list)

    def to_json(self) -> str:
        payload = {
            "language": self.language,
            "package_name": self.package_name,
            "symbol_imports": self.symbol_imports,
            "module_imports": self.module_imports,
            "wildcard_imports": self.wildcard_imports,
            "default_imports": self.default_imports,
            "defined_symbols": self.defined_symbols,
            "calls": [c.__dict__ for c in self.calls],
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_json(cls, raw: str) -> "_FileSummary":
        data = json.loads(raw)
        calls = [_RawCallRecord(**c) for c in data.get("calls", [])]
        return cls(
            language=data.get("language", "python"),
            package_name=data.get("package_name", ""),
            symbol_imports=data.get("symbol_imports", {}),
            module_imports=data.get("module_imports", {}),
            wildcard_imports=data.get("wildcard_imports", []),
            default_imports=data.get("default_imports", {}),
            defined_symbols=data.get("defined_symbols", {}),
            calls=calls,
        )


# ---------------------------------------------------------------------------
# Optional SQLite SHA-1 Incremental Summary Cache
# ---------------------------------------------------------------------------


class CallGraphCache:
    """SHA-1 content-addressed SQLite cache for per-file AST/Tree-sitter call summaries."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._conn: sqlite3.Connection | None = None
        self.hits = 0
        self.misses = 0
        self._init_db()

    def _init_db(self) -> None:
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=3.0)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS file_summaries (
                    content_sha1 TEXT NOT NULL,
                    language TEXT NOT NULL,
                    parser_version TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (content_sha1, language, parser_version)
                )
                """
            )
            conn.commit()
            self._conn = conn
        except Exception:
            self._conn = None

    def get(self, content_sha1: str, language: str) -> _FileSummary | None:
        if self._conn is None:
            return None
        try:
            row = self._conn.execute(
                "SELECT summary_json FROM file_summaries WHERE content_sha1=? AND language=? AND parser_version=?",
                (content_sha1, language, _PARSER_CACHE_VERSION),
            ).fetchone()
            if row is None:
                self.misses += 1
                return None
            self.hits += 1
            return _FileSummary.from_json(row[0])
        except Exception:
            self.misses += 1
            return None

    def put(self, content_sha1: str, language: str, summary: _FileSummary) -> None:
        if self._conn is None:
            return
        try:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO file_summaries
                    (content_sha1, language, parser_version, summary_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (content_sha1, language, _PARSER_CACHE_VERSION, summary.to_json(), time.time()),
            )
        except Exception:
            pass

    def commit(self) -> None:
        if self._conn is not None:
            try:
                self._conn.commit()
            except Exception:
                pass

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.commit()
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def __enter__(self) -> "CallGraphCache":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Language Helpers & Shared Utilities
# ---------------------------------------------------------------------------


def _detect_language(rel_path: str) -> Language | None:
    suf = Path(rel_path).suffix.lower()
    if suf == ".py":
        return "python"
    if suf in {".ts", ".tsx"}:
        return "typescript"
    if suf in {".js", ".jsx", ".mjs", ".cjs"}:
        return "javascript"
    if suf == ".go":
        return "go"
    return None


def _safe_py_literal(node: ast.AST | None) -> tuple[bool, Any]:
    if node is None:
        return False, None
    try:
        val = ast.literal_eval(node)
        if isinstance(val, (int, float, str, bool, type(None), list, dict, tuple)):
            if isinstance(val, tuple):
                val = list(val)
            json.dumps(val)
            return True, val
        return False, None
    except Exception:
        return False, None


def _extract_py_dict_info(node: ast.Dict) -> tuple[list[str], dict[str, Any]]:
    keys: list[str] = []
    partial_lit: dict[str, Any] = {}
    for k_node, v_node in zip(node.keys, node.values):
        if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
            keys.append(k_node.value)
            ok, val = _safe_py_literal(v_node)
            if ok:
                partial_lit[k_node.value] = val
    return keys, partial_lit


def _dedupe_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ---------------------------------------------------------------------------
# Python Import-Aware Analyzer & Usage-Op Extractor
# ---------------------------------------------------------------------------

_PY_HTTP_DECORATOR_RE = re.compile(
    r"(?:^|\.)(?:app|router|api|bp|blueprint|server)\.(get|post|put|delete|patch|options|head|route|api_route)\b",
    re.IGNORECASE,
)
_PY_CLI_DECORATOR_RE = re.compile(
    r"(?:^|\.)(?:command|cli|group)\b",
    re.IGNORECASE,
)
_PY_MCP_DECORATOR_RE = re.compile(
    r"(?:^|\.)(?:mcp|server|fastmcp)\.tool\b",
    re.IGNORECASE,
)


def _py_entrypoint_kind(name: str, decorators: list[str]) -> str | None:
    for dec in decorators:
        m = _PY_HTTP_DECORATOR_RE.search(dec)
        if m:
            method = m.group(1).upper()
            return f"http:{method}" if method not in {"ROUTE", "API_ROUTE"} else "http:route"
        if _PY_MCP_DECORATOR_RE.search(dec):
            return "mcp_tool"
        if _PY_CLI_DECORATOR_RE.search(dec):
            return "cli"
    if name == "main":
        return "main"
    if name in {"_dispatch_tool", "handle_tool_call"}:
        return "mcp_tool"
    return None


def _py_except_names(exc_node: ast.AST | None) -> list[str]:
    if exc_node is None:
        return ["BaseException", "Exception"]
    if isinstance(exc_node, ast.Name):
        return [exc_node.id]
    if isinstance(exc_node, ast.Attribute):
        full = ast.unparse(exc_node)
        return [full, exc_node.attr]
    if isinstance(exc_node, ast.Tuple):
        out: list[str] = []
        for elt in exc_node.elts:
            out.extend(_py_except_names(elt))
        return out
    return [ast.unparse(exc_node)]


def _py_is_none_check_cond(test: ast.AST, var_name: str) -> str | None:
    """Return 'is_none' if `test` is true when var is None/falsy, 'is_not_none' if true when non-None."""
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        is_var_none = (
            isinstance(left, ast.Name) and left.id == var_name and isinstance(right, ast.Constant) and right.value is None
        ) or (
            isinstance(right, ast.Name) and right.id == var_name and isinstance(left, ast.Constant) and left.value is None
        )
        if is_var_none:
            if isinstance(op, (ast.Is, ast.Eq)):
                return "is_none"
            if isinstance(op, (ast.IsNot, ast.NotEq)):
                return "is_not_none"
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        if isinstance(test.operand, ast.Name) and test.operand.id == var_name:
            return "is_none"
    if isinstance(test, ast.Name) and test.id == var_name:
        return "is_not_none"
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        for val in test.values:
            if _py_is_none_check_cond(val, var_name) == "is_not_none":
                return "is_not_none"
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        for val in test.values:
            if _py_is_none_check_cond(val, var_name) == "is_none":
                return "is_none"
    return None


def _py_block_always_exits(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    return isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break))


def _py_stmt_reassigns_var(stmt: ast.stmt, var_name: str) -> tuple[bool, bool]:
    """Return `(reassigned, is_none_default_fallback)` for `stmt` touching `var_name`."""
    if isinstance(stmt, ast.Assign):
        for t in stmt.targets:
            if isinstance(t, ast.Name) and t.id == var_name:
                val = stmt.value
                # `res = res or default` or `res = default if res is None else res`
                if isinstance(val, ast.BoolOp) and isinstance(val.op, ast.Or):
                    if any(isinstance(v, ast.Name) and v.id == var_name for v in val.values):
                        return False, True
                if isinstance(val, ast.IfExp) and _py_is_none_check_cond(val.test, var_name) is not None:
                    return False, True
                return True, False
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == var_name:
        return True, False
    return False, False


def _py_collect_var_usage_in_expr(
    expr: ast.AST,
    var_name: str,
    guarded: bool,
    ops: list[str],
    unguarded_flag: list[bool],
) -> None:
    """Inspect an expression AST for consumption operations on `var_name`."""
    # Handle short-circuit inline guard: `res is not None and res.attr` or `res.attr if res is not None else ...`
    if isinstance(expr, ast.IfExp):
        kind = _py_is_none_check_cond(expr.test, var_name)
        if kind == "is_not_none":
            _py_collect_var_usage_in_expr(expr.body, var_name, True, ops, unguarded_flag)
            _py_collect_var_usage_in_expr(expr.orelse, var_name, guarded, ops, unguarded_flag)
            return
        if kind == "is_none":
            _py_collect_var_usage_in_expr(expr.body, var_name, guarded, ops, unguarded_flag)
            _py_collect_var_usage_in_expr(expr.orelse, var_name, True, ops, unguarded_flag)
            return

    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        local_guarded = guarded
        for val in expr.values:
            if _py_is_none_check_cond(val, var_name) == "is_not_none":
                local_guarded = True
                continue
            _py_collect_var_usage_in_expr(val, var_name, local_guarded, ops, unguarded_flag)
        return

    def _mark(op: str) -> None:
        ops.append(op)
        if not guarded:
            unguarded_flag[0] = True

    if isinstance(expr, ast.BinOp) and isinstance(
        expr.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
    ):
        if (isinstance(expr.left, ast.Name) and expr.left.id == var_name) or (
            isinstance(expr.right, ast.Name) and expr.right.id == var_name
        ):
            _mark("ARITH_OP")
    elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
        if isinstance(expr.operand, ast.Name) and expr.operand.id == var_name:
            _mark("ARITH_OP")
    elif isinstance(expr, ast.Attribute):
        if isinstance(expr.value, ast.Name) and expr.value.id == var_name:
            _mark(f"ATTR_ACCESS:{expr.attr}")
    elif isinstance(expr, ast.Subscript):
        if isinstance(expr.value, ast.Name) and expr.value.id == var_name:
            sl = expr.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                _mark(f"SUBSCRIPT_KEY:{sl.value}")
            else:
                _mark("SUBSCRIPT_INDEX")
    elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        for gen in expr.generators:
            if isinstance(gen.iter, ast.Name) and gen.iter.id == var_name:
                _mark("ITERATED")
    elif isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id in {"iter", "next", "sum", "list", "tuple", "set", "sorted", "min", "max", "enumerate"}:
            if expr.args and isinstance(expr.args[0], ast.Name) and expr.args[0].id == var_name:
                _mark("ITERATED")

    for child in ast.iter_child_nodes(expr):
        _py_collect_var_usage_in_expr(child, var_name, guarded, ops, unguarded_flag)


def _py_scan_block_for_var_usage(
    stmts: list[ast.stmt],
    var_name: str,
    guarded: bool,
    ops: list[str],
    unguarded_flag: list[bool],
) -> bool:
    """Scan a sequence of statements for uses of `var_name`. Returns True if `var_name` was reassigned."""
    cur_guarded = guarded
    for stmt in stmts:
        if isinstance(stmt, ast.Assert):
            if _py_is_none_check_cond(stmt.test, var_name) == "is_not_none":
                cur_guarded = True
                continue
        if isinstance(stmt, ast.If):
            kind = _py_is_none_check_cond(stmt.test, var_name)
            _py_collect_var_usage_in_expr(stmt.test, var_name, cur_guarded, ops, unguarded_flag)
            if kind == "is_none":
                _py_scan_block_for_var_usage(stmt.body, var_name, cur_guarded, ops, unguarded_flag)
                _py_scan_block_for_var_usage(stmt.orelse, var_name, True, ops, unguarded_flag)
                if _py_block_always_exits(stmt.body):
                    cur_guarded = True
                continue
            if kind == "is_not_none":
                _py_scan_block_for_var_usage(stmt.body, var_name, True, ops, unguarded_flag)
                _py_scan_block_for_var_usage(stmt.orelse, var_name, cur_guarded, ops, unguarded_flag)
                if _py_block_always_exits(stmt.orelse):
                    cur_guarded = True
                continue
            _py_scan_block_for_var_usage(stmt.body, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.orelse, var_name, cur_guarded, ops, unguarded_flag)
            continue

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            if isinstance(stmt.iter, ast.Name) and stmt.iter.id == var_name:
                ops.append("ITERATED")
                if not cur_guarded:
                    unguarded_flag[0] = True
            else:
                _py_collect_var_usage_in_expr(stmt.iter, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.body, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.orelse, var_name, cur_guarded, ops, unguarded_flag)
            continue

        if isinstance(stmt, ast.Assign):
            # Check unpack: `a, b = res`
            if isinstance(stmt.value, ast.Name) and stmt.value.id == var_name:
                for t in stmt.targets:
                    if isinstance(t, (ast.Tuple, ast.List)):
                        ops.append(f"UNPACK:{len(t.elts)}")
                        if not cur_guarded:
                            unguarded_flag[0] = True
            reassigned, is_fallback = _py_stmt_reassigns_var(stmt, var_name)
            if is_fallback:
                cur_guarded = True
                continue
            _py_collect_var_usage_in_expr(stmt.value, var_name, cur_guarded, ops, unguarded_flag)
            for t in stmt.targets:
                if not (isinstance(t, ast.Name) and t.id == var_name):
                    _py_collect_var_usage_in_expr(t, var_name, cur_guarded, ops, unguarded_flag)
            if reassigned:
                return True
            continue

        if isinstance(stmt, ast.AugAssign):
            if isinstance(stmt.value, ast.Name) and stmt.value.id == var_name:
                ops.append("ARITH_OP")
                if not cur_guarded:
                    unguarded_flag[0] = True
            elif isinstance(stmt.target, ast.Name) and stmt.target.id == var_name:
                ops.append("ARITH_OP")
                if not cur_guarded:
                    unguarded_flag[0] = True
            _py_collect_var_usage_in_expr(stmt.value, var_name, cur_guarded, ops, unguarded_flag)
            continue

        if isinstance(stmt, ast.AnnAssign):
            reassigned, _ = _py_stmt_reassigns_var(stmt, var_name)
            if stmt.value is not None:
                _py_collect_var_usage_in_expr(stmt.value, var_name, cur_guarded, ops, unguarded_flag)
            if reassigned:
                return True
            continue

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                _py_collect_var_usage_in_expr(item.context_expr, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.body, var_name, cur_guarded, ops, unguarded_flag)
            continue

        if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            _py_scan_block_for_var_usage(stmt.body, var_name, cur_guarded, ops, unguarded_flag)
            for h in stmt.handlers:
                _py_scan_block_for_var_usage(h.body, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.orelse, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.finalbody, var_name, cur_guarded, ops, unguarded_flag)
            continue

        if isinstance(stmt, ast.While):
            _py_collect_var_usage_in_expr(stmt.test, var_name, cur_guarded, ops, unguarded_flag)
            _py_scan_block_for_var_usage(stmt.body, var_name, cur_guarded, ops, unguarded_flag)
            continue

        # Return, Expr, Raise, etc.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                _py_collect_var_usage_in_expr(child, var_name, cur_guarded, ops, unguarded_flag)
    return False


_PY_FROM_IMPORT_RE = re.compile(r"^\s*from\s+([.\w]+)\s+import\s+(.+)$", re.M)
_PY_BARE_IMPORT_RE = re.compile(r"^\s*import\s+([.\w,\s]+?)(?:#|$)", re.M)
_TS_IMPORT_SPEC_RE = re.compile(r"""(?:from\s+|import\s+|require\s*\(\s*)(['"`])([^'"`\r\n]+)\1""")


def _py_source_might_import_targets(
    source: str,
    caller_file: str,
    target_modules: frozenset[str],
) -> bool:
    """Lossless pre-parse check: return True if any Python import statement might reference `target_modules`."""
    # Check `from mod import ...` (including parenthesized multi-line imports)
    for m in _PY_FROM_IMPORT_RE.finditer(source):
        mod_spec = m.group(1)
        rest = m.group(2).strip()
        resolved = _resolve_py_relative(caller_file, mod_spec)
        if any(_py_module_matches(resolved, tm) for tm in target_modules):
            return True
        if rest.startswith("("):
            close_idx = source.find(")", m.end())
            block = source[m.start(2) + 1 : close_idx] if close_idx != -1 else rest[1:]
        else:
            block = rest.split("#", 1)[0]
        for item in block.split(","):
            tok = item.strip().split(" ", 1)[0].strip()
            if tok and tok != "*":
                full_sub = f"{mod_spec}.{tok}" if not mod_spec.endswith(".") else f"{mod_spec}{tok}"
                res_sub = _resolve_py_relative(caller_file, full_sub)
                if any(_py_module_matches(res_sub, tm) for tm in target_modules):
                    return True
    for m in _PY_BARE_IMPORT_RE.finditer(source):
        for item in m.group(1).split(","):
            tok = item.strip().split(" ", 1)[0].strip()
            if tok:
                if any(_py_module_matches(tok, tm) for tm in target_modules):
                    return True
    return False


def _analyze_python_source(
    source: str,
    *,
    relevant_names: set[str] | frozenset[str] | None = None,
    target_modules: frozenset[str] | None = None,
    target_classes: frozenset[str] | None = None,
    caller_file: str = "",
    is_target_file: bool = True,
) -> _FileSummary:
    summary = _FileSummary(language="python")
    if not is_target_file and target_modules is not None:
        has_class_hint = bool(target_classes and any(cname in source for cname in target_classes))
        if not has_class_hint and not _py_source_might_import_targets(source, caller_file, target_modules):
            return summary
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return summary

    # 1. Single pass: extract imports AND check whether any call matches relevant_names
    raw_calls_seen: set[str] | None = set() if relevant_names is not None else None
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name
                summary.module_imports[asname] = alias.name
                if "." in alias.name and alias.asname is None:
                    summary.module_imports.setdefault(alias.name.split(".")[0], alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            mod_spec = f"{prefix}{node.module or ''}"
            for alias in node.names:
                if alias.name == "*":
                    summary.wildcard_imports.append(mod_spec)
                else:
                    local_name = alias.asname or alias.name
                    summary.symbol_imports[local_name] = [mod_spec, alias.name]
                    # Also allow module import form (`from pkg import mod; mod.fn()`)
                    full_sub = f"{mod_spec}.{alias.name}" if node.module else f"{prefix}{alias.name}"
                    summary.module_imports.setdefault(local_name, full_sub)
        elif raw_calls_seen is not None and isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                raw_calls_seen.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                raw_calls_seen.add(node.func.attr)

    local_relevant: set[str] | None = None
    if relevant_names is not None:
        local_relevant = set(relevant_names)
        for local_name, (_, orig_name) in summary.symbol_imports.items():
            if orig_name in relevant_names:
                local_relevant.add(local_name)
        if not (raw_calls_seen and (raw_calls_seen & local_relevant)):
            return summary

    # Lossless import-match fast-skip: if another file imports none of the target modules
    # and mentions none of the target classes, `_match_call_to_target` cannot match anything.
    if not is_target_file and target_modules is not None:
        has_class_hint = bool(target_classes and any(cname in source for cname in target_classes))
        if not has_class_hint:
            imported_mods: set[str] = set()
            for mod_spec in summary.module_imports.values():
                imported_mods.add(_resolve_py_relative(caller_file, mod_spec))
            for mod_spec, _ in summary.symbol_imports.values():
                imported_mods.add(_resolve_py_relative(caller_file, mod_spec))
            for mod_spec in summary.wildcard_imports:
                imported_mods.add(_resolve_py_relative(caller_file, mod_spec))
            if not any(
                _py_module_matches(imod, tmod)
                for imod in imported_mods
                for tmod in target_modules
            ):
                return summary

    # 2. Build parent map for inline consumption & enclosing try/except
    parents: dict[int, ast.AST] = {}
    for p in ast.walk(tree):
        for ch in ast.iter_child_nodes(p):
            parents[id(ch)] = p

    def _extract_caught_exceptions(call_node: ast.AST, stop_at: ast.AST | None) -> list[str]:
        caught: list[str] = []
        cur = call_node
        while cur is not None and cur is not stop_at:
            par = parents.get(id(cur))
            if par is None:
                break
            if isinstance(par, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                # Only counts if the call is inside try.body
                if any(cur is s for s in par.body):
                    for h in par.handlers:
                        caught.extend(_py_except_names(h.type))
            cur = par
        return _dedupe_preserve(caught)

    def _extract_inline_usage(call_node: ast.Call) -> tuple[list[str], str | None]:
        ops: list[str] = []
        result_var: str | None = None
        par = parents.get(id(call_node))
        # Unwrap `await foo(...)`
        if isinstance(par, ast.Await):
            call_expr: ast.AST = par
            par = parents.get(id(par))
        else:
            call_expr = call_node

        if isinstance(par, ast.BinOp) and isinstance(
            par.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
        ):
            ops.extend(["ARITH_OP", "NO_NONE_GUARD"])
        elif isinstance(par, ast.AugAssign) and par.value is call_expr:
            ops.extend(["ARITH_OP", "NO_NONE_GUARD"])
        elif isinstance(par, ast.Attribute) and par.value is call_expr:
            ops.extend([f"ATTR_ACCESS:{par.attr}", "NO_NONE_GUARD"])
        elif isinstance(par, ast.Subscript) and par.value is call_expr:
            sl = par.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                ops.extend([f"SUBSCRIPT_KEY:{sl.value}", "NO_NONE_GUARD"])
            else:
                ops.extend(["SUBSCRIPT_INDEX", "NO_NONE_GUARD"])
        elif isinstance(par, ast.Assign) and par.value is call_expr and len(par.targets) == 1:
            tgt = par.targets[0]
            if isinstance(tgt, ast.Name):
                result_var = tgt.id
            elif isinstance(tgt, (ast.Tuple, ast.List)):
                ops.extend([f"UNPACK:{len(tgt.elts)}", "NO_NONE_GUARD"])
        elif isinstance(par, ast.AnnAssign) and par.value is call_expr and isinstance(par.target, ast.Name):
            result_var = par.target.id
        elif isinstance(par, (ast.For, ast.AsyncFor)) and par.iter is call_expr:
            ops.extend(["ITERATED", "NO_NONE_GUARD"])
        elif isinstance(par, ast.comprehension) and par.iter is call_expr:
            ops.extend(["ITERATED", "NO_NONE_GUARD"])
        return ops, result_var

    def _visit_stmts(
        stmts: list[ast.stmt],
        enclosing_symbol: str,
        enclosing_fn_node: ast.AST | None,
        cls_name: str,
        cls_bases: list[str],
        is_ep: bool,
        ep_kind: str | None,
        local_types: dict[str, str],
        local_dicts: dict[str, tuple[list[str], dict[str, Any]]],
        continuation_stmts: list[ast.stmt] | None = None,
    ) -> None:
        cont = continuation_stmts or []
        for idx, stmt in enumerate(stmts):
            if isinstance(stmt, ast.ClassDef):
                bases = [ast.unparse(b) for b in stmt.bases]
                summary.defined_symbols[stmt.name] = None
                _visit_stmts(
                    stmt.body,
                    stmt.name,
                    stmt,
                    stmt.name,
                    bases,
                    False,
                    None,
                    {},
                    {},
                    [],
                )
                continue

            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{cls_name}.{stmt.name}" if cls_name else stmt.name
                decs = [ast.unparse(d) for d in stmt.decorator_list]
                fn_ep_kind = _py_entrypoint_kind(stmt.name, decs)
                summary.defined_symbols[qual] = fn_ep_kind
                fn_types: dict[str, str] = {}
                if cls_name:
                    fn_types["self"] = cls_name
                    fn_types["cls"] = cls_name
                all_args = list(stmt.args.posonlyargs) + list(stmt.args.args) + list(stmt.args.kwonlyargs)
                for a in all_args:
                    if a.annotation is not None:
                        ann_txt = ast.unparse(a.annotation)
                        # Extract clean type identifier (strip Optional / Union / module prefix)
                        m = re.search(r"\b([A-Z][A-Za-z0-9_]*)\b", ann_txt)
                        if m:
                            fn_types[a.arg] = m.group(1)
                _visit_stmts(
                    stmt.body,
                    qual,
                    stmt,
                    cls_name,
                    cls_bases,
                    fn_ep_kind is not None,
                    fn_ep_kind,
                    fn_types,
                    {},
                    [],
                )
                continue

            # Track local variable constructor bindings and local dict literals for seed harvesting
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                tname = stmt.targets[0].id
                if isinstance(stmt.value, ast.Call):
                    if isinstance(stmt.value.func, ast.Name) and stmt.value.func.id[:1].isupper():
                        local_types[tname] = stmt.value.func.id
                    elif isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr[:1].isupper():
                        local_types[tname] = stmt.value.func.attr
                elif isinstance(stmt.value, ast.Dict):
                    local_dicts[tname] = _extract_py_dict_info(stmt.value)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                tname = stmt.target.id
                ann_txt = ast.unparse(stmt.annotation)
                m = re.search(r"\b([A-Z][A-Za-z0-9_]*)\b", ann_txt)
                if m:
                    local_types[tname] = m.group(1)
                if isinstance(stmt.value, ast.Dict):
                    local_dicts[tname] = _extract_py_dict_info(stmt.value)

            # Check `if __name__ == "__main__":` entrypoint block
            stmt_is_ep = is_ep
            stmt_ep_kind = ep_kind
            if isinstance(stmt, ast.If) and enclosing_symbol == "<module>":
                cond_txt = ast.unparse(stmt.test)
                if "__name__" in cond_txt and "__main__" in cond_txt:
                    stmt_is_ep = True
                    stmt_ep_kind = "main"

            # Collect calls directly inside this statement (excluding nested def/class bodies)
            def _iter_expr_calls(n: ast.AST):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    return
                if isinstance(n, ast.Call):
                    yield n
                for ch in ast.iter_child_nodes(n):
                    yield from _iter_expr_calls(ch)

            # Only scan direct expression subtrees of compound statements (nested stmt bodies visited recursively)
            direct_roots: list[ast.AST] = []
            nested_blocks: list[list[ast.stmt]] = []
            if isinstance(stmt, ast.If):
                direct_roots.append(stmt.test)
                nested_blocks.extend([stmt.body, stmt.orelse])
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                direct_roots.append(stmt.iter)
                nested_blocks.extend([stmt.body, stmt.orelse])
            elif isinstance(stmt, ast.While):
                direct_roots.append(stmt.test)
                nested_blocks.extend([stmt.body, stmt.orelse])
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                direct_roots.extend(item.context_expr for item in stmt.items)
                nested_blocks.append(stmt.body)
            elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                nested_blocks.append(stmt.body)
                nested_blocks.extend(h.body for h in stmt.handlers)
                nested_blocks.extend([stmt.orelse, stmt.finalbody])
            else:
                direct_roots.append(stmt)

            for root_expr in direct_roots:
                for call_n in _iter_expr_calls(root_expr):
                    callee_kind = ""
                    callee_name = ""
                    receiver = ""
                    receiver_type = ""
                    if isinstance(call_n.func, ast.Name):
                        callee_kind = "name"
                        callee_name = call_n.func.id
                        if local_relevant is not None and callee_name not in local_relevant:
                            continue
                    elif isinstance(call_n.func, ast.Attribute):
                        callee_kind = "attr"
                        callee_name = call_n.func.attr
                        if local_relevant is not None and callee_name not in local_relevant:
                            continue
                        receiver = ast.unparse(call_n.func.value)
                        receiver_type = local_types.get(receiver, "")
                        if not receiver_type and receiver[:1].isupper() and receiver.isidentifier():
                            receiver_type = receiver
                    else:
                        continue

                    inline_ops, result_var = _extract_inline_usage(call_n)
                    usage_ops = list(inline_ops)
                    if result_var is not None:
                        block_ops: list[str] = []
                        unguarded = [False]
                        _py_scan_block_for_var_usage(
                            [*stmts[idx + 1 :], *cont],
                            result_var,
                            False,
                            block_ops,
                            unguarded,
                        )
                        usage_ops.extend(block_ops)
                        if unguarded[0]:
                            usage_ops.append("NO_NONE_GUARD")
                    usage_ops = _dedupe_preserve(usage_ops)

                    caught = _extract_caught_exceptions(call_n, enclosing_fn_node)

                    # Arguments metadata & seed literals
                    pos_count = 0
                    has_star = False
                    has_kwstar = False
                    kw_names: list[str] = []
                    args_lits: list[Any] = []
                    kw_lits: dict[str, Any] = {}
                    dict_keys_by_arg: dict[str, list[str]] = {}

                    for a_idx, arg in enumerate(call_n.args):
                        if isinstance(arg, ast.Starred):
                            has_star = True
                            continue
                        pos_count += 1
                        if isinstance(arg, ast.Dict):
                            dkeys, dpartial = _extract_py_dict_info(arg)
                            if dkeys:
                                dict_keys_by_arg[str(a_idx)] = dkeys
                            ok_full, full_val = _safe_py_literal(arg)
                            args_lits.append(full_val if ok_full else (dpartial if dpartial else {"__dyn__": True}))
                        elif isinstance(arg, ast.Name) and arg.id in local_dicts:
                            dkeys, dpartial = local_dicts[arg.id]
                            if dkeys:
                                dict_keys_by_arg[str(a_idx)] = dkeys
                            args_lits.append(dpartial if dpartial else {"__dyn__": True})
                        else:
                            ok_lit, val = _safe_py_literal(arg)
                            args_lits.append(val if ok_lit else {"__dyn__": True})

                    for kw in call_n.keywords:
                        if kw.arg is None:
                            has_kwstar = True
                            continue
                        kw_names.append(kw.arg)
                        if isinstance(kw.value, ast.Dict):
                            dkeys, dpartial = _extract_py_dict_info(kw.value)
                            if dkeys:
                                dict_keys_by_arg[kw.arg] = dkeys
                            ok_full, full_val = _safe_py_literal(kw.value)
                            if ok_full:
                                kw_lits[kw.arg] = full_val
                            elif dpartial:
                                kw_lits[kw.arg] = dpartial
                        elif isinstance(kw.value, ast.Name) and kw.value.id in local_dicts:
                            dkeys, dpartial = local_dicts[kw.value.id]
                            if dkeys:
                                dict_keys_by_arg[kw.arg] = dkeys
                            if dpartial:
                                kw_lits[kw.arg] = dpartial
                        else:
                            ok_lit, val = _safe_py_literal(kw.value)
                            if ok_lit:
                                kw_lits[kw.arg] = val

                    summary.calls.append(
                        _RawCallRecord(
                            callee_kind=callee_kind,
                            callee_name=callee_name,
                            receiver=receiver,
                            receiver_type=receiver_type,
                            caller_symbol=enclosing_symbol,
                            caller_class=cls_name,
                            caller_class_bases=list(cls_bases),
                            call_line=getattr(call_n, "lineno", 1),
                            is_entrypoint=stmt_is_ep,
                            entrypoint_kind=stmt_ep_kind,
                            usage_ops=usage_ops,
                            caught_exceptions=caught,
                            call_positional_count=pos_count,
                            call_keyword_names=kw_names,
                            has_star_args=has_star,
                            has_kw_star_args=has_kwstar,
                            call_snippet=ast.unparse(call_n)[:160],
                            result_var=result_var,
                            args_literals=args_lits,
                            kwargs_literals=kw_lits,
                            dict_keys_by_arg=dict_keys_by_arg,
                        )
                    )

            next_cont = [*stmts[idx + 1 :], *cont]
            for blk in nested_blocks:
                _visit_stmts(
                    blk,
                    enclosing_symbol,
                    enclosing_fn_node,
                    cls_name,
                    cls_bases,
                    stmt_is_ep,
                    stmt_ep_kind,
                    dict(local_types),
                    dict(local_dicts),
                    next_cont,
                )

    _visit_stmts(tree.body, "<module>", None, "", [], False, None, {}, {})
    return summary


# ---------------------------------------------------------------------------
# TypeScript / JavaScript Tree-sitter Import-Aware Analyzer
# ---------------------------------------------------------------------------


def _ts_node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _ts_walk(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        children = cur.children
        if children:
            stack.extend(reversed(children))


def _ts_strip_quotes(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in {"'", '"', "`"} and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _ts_eval_literal(node: Any, src_bytes: bytes) -> tuple[bool, Any]:
    t = node.type
    txt = _ts_node_text(node, src_bytes).strip()
    if t == "number":
        try:
            return True, int(txt) if "." not in txt and "e" not in txt.lower() else float(txt)
        except ValueError:
            return False, None
    if t in {"string", "template_string"} and "${" not in txt:
        return True, _ts_strip_quotes(txt)
    if t == "true":
        return True, True
    if t == "false":
        return True, False
    if t == "null":
        return True, None
    if t == "unary_expression" and txt.startswith("-"):
        sub = node.named_children[0] if node.named_children else None
        if sub is not None:
            ok, val = _ts_eval_literal(sub, src_bytes)
            if ok and isinstance(val, (int, float)):
                return True, -val
    if t == "array":
        items: list[Any] = []
        for ch in node.named_children:
            ok, val = _ts_eval_literal(ch, src_bytes)
            if not ok:
                return False, None
            items.append(val)
        return True, items
    if t == "object":
        d: dict[str, Any] = {}
        for ch in node.named_children:
            if ch.type == "pair":
                kn = ch.child_by_field_name("key")
                vn = ch.child_by_field_name("value")
                if kn is None or vn is None:
                    return False, None
                k = _ts_strip_quotes(_ts_node_text(kn, src_bytes))
                ok, val = _ts_eval_literal(vn, src_bytes)
                if not ok:
                    return False, None
                d[k] = val
            else:
                return False, None
        return True, d
    return False, None


def _ts_extract_object_info(node: Any, src_bytes: bytes) -> tuple[list[str], dict[str, Any]]:
    keys: list[str] = []
    partial: dict[str, Any] = {}
    for ch in node.named_children:
        if ch.type == "pair":
            kn = ch.child_by_field_name("key")
            vn = ch.child_by_field_name("value")
            if kn is not None:
                k = _ts_strip_quotes(_ts_node_text(kn, src_bytes))
                keys.append(k)
                if vn is not None:
                    ok, val = _ts_eval_literal(vn, src_bytes)
                    if ok:
                        partial[k] = val
        elif ch.type == "shorthand_property_identifier":
            keys.append(_ts_node_text(ch, src_bytes).strip())
    return keys, partial


def _ts_scan_var_usage(block_stmts: list[Any], var_name: str, src_bytes: bytes) -> list[str]:
    ops: list[str] = []
    guarded = False
    unguarded_used = False
    var_bytes = var_name.encode("utf-8")

    def _check_guard_stmt(st: Any) -> str | None:
        if st.type != "if_statement":
            return None
        cond = st.child_by_field_name("condition")
        if cond is None or var_bytes not in src_bytes[cond.start_byte : cond.end_byte]:
            return None
        ctxt = " ".join(_ts_node_text(cond, src_bytes).split())
        compact = ctxt.replace(" ", "")
        is_neg = (
            f"!{var_name}" in compact
            or f"{var_name}==null" in compact
            or f"{var_name}===null" in compact
            or f"{var_name}==undefined" in compact
            or f"{var_name}===undefined" in compact
        )
        if is_neg:
            cons = st.child_by_field_name("consequence")
            if cons is not None and any(x.type in {"return_statement", "throw_statement", "continue_statement", "break_statement"} for x in _ts_walk(cons)):
                return "early_exit_guard"
            return "neg_branch"
        is_pos = (
            compact == f"({var_name})"
            or f"{var_name}!=null" in compact
            or f"{var_name}!==null" in compact
            or f"{var_name}!=undefined" in compact
            or f"{var_name}!==undefined" in compact
        )
        if is_pos:
            return "pos_branch"
        return None

    for st in block_stmts[:64]:
        if var_bytes not in src_bytes[st.start_byte : st.end_byte]:
            continue
        gkind = _check_guard_stmt(st)
        if gkind == "early_exit_guard":
            guarded = True
            continue
        if gkind == "pos_branch":
            cons = st.child_by_field_name("consequence")
            if cons is not None and var_bytes in src_bytes[cons.start_byte : cons.end_byte]:
                # Inspect guarded uses inside consequence without setting unguarded_used
                for n in _ts_walk(cons):
                    if n.type == "member_expression":
                        obj = n.child_by_field_name("object")
                        prop = n.child_by_field_name("property")
                        if obj and prop and _ts_node_text(obj, src_bytes).strip() == var_name:
                            ops.append(f"ATTR_ACCESS:{_ts_node_text(prop, src_bytes).strip()}")
                    elif n.type == "subscript_expression":
                        obj = n.child_by_field_name("object")
                        idx = n.child_by_field_name("index")
                        if obj and idx and _ts_node_text(obj, src_bytes).strip() == var_name:
                            if idx.type == "string":
                                ops.append(f"SUBSCRIPT_KEY:{_ts_strip_quotes(_ts_node_text(idx, src_bytes))}")
                            else:
                                ops.append("SUBSCRIPT_INDEX")
            continue

        # Stop if reassigned
        if st.type == "expression_statement":
            first = st.named_children[0] if st.named_children else None
            if first is not None and first.type == "assignment_expression":
                lhs = first.child_by_field_name("left")
                if lhs is not None and _ts_node_text(lhs, src_bytes).strip() == var_name:
                    break

        for n in _ts_walk(st):
            if n.type == "member_expression":
                obj = n.child_by_field_name("object")
                prop = n.child_by_field_name("property")
                if obj and prop and _ts_node_text(obj, src_bytes).strip() == var_name:
                    is_opt = "?." in _ts_node_text(n, src_bytes)
                    ops.append(f"ATTR_ACCESS:{_ts_node_text(prop, src_bytes).strip()}")
                    if not guarded and not is_opt:
                        unguarded_used = True
            elif n.type == "subscript_expression":
                obj = n.child_by_field_name("object")
                idx = n.child_by_field_name("index")
                if obj and idx and _ts_node_text(obj, src_bytes).strip() == var_name:
                    is_opt = "?." in _ts_node_text(n, src_bytes)
                    if idx.type == "string":
                        ops.append(f"SUBSCRIPT_KEY:{_ts_strip_quotes(_ts_node_text(idx, src_bytes))}")
                    else:
                        ops.append("SUBSCRIPT_INDEX")
                    if not guarded and not is_opt:
                        unguarded_used = True
            elif n.type == "binary_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                op = n.child_by_field_name("operator")
                if left and right and op and _ts_node_text(op, src_bytes).strip() in {"+", "-", "*", "/", "%"}:
                    if _ts_node_text(left, src_bytes).strip() == var_name or _ts_node_text(right, src_bytes).strip() == var_name:
                        ops.append("ARITH_OP")
                        if not guarded:
                            unguarded_used = True
            elif n.type == "for_in_statement":
                right = n.child_by_field_name("right")
                if right and _ts_node_text(right, src_bytes).strip() == var_name:
                    ops.append("ITERATED")
                    if not guarded:
                        unguarded_used = True
            elif n.type == "variable_declarator":
                vn = n.child_by_field_name("value")
                nn = n.child_by_field_name("name")
                if vn and nn and _ts_node_text(vn, src_bytes).strip() == var_name:
                    if nn.type == "array_pattern":
                        ops.append(f"UNPACK:{len(nn.named_children)}")
                        if not guarded:
                            unguarded_used = True
                    elif nn.type == "object_pattern":
                        for ch in nn.named_children:
                            if ch.type == "shorthand_property_identifier_pattern":
                                ops.append(f"ATTR_ACCESS:{_ts_node_text(ch, src_bytes).strip()}")
                            elif ch.type == "pair_pattern":
                                kn = ch.child_by_field_name("key")
                                if kn:
                                    ops.append(f"ATTR_ACCESS:{_ts_strip_quotes(_ts_node_text(kn, src_bytes))}")
                        if not guarded:
                            unguarded_used = True

    if unguarded_used:
        ops.append("NO_NONE_GUARD")
    return _dedupe_preserve(ops)


def _analyze_ts_js_source(
    source: str,
    rel_path: str,
    language: str,
    *,
    relevant_names: set[str] | frozenset[str] | None = None,
    target_ts_stems: frozenset[str] | None = None,
    target_classes: frozenset[str] | None = None,
    ts_base_url: str = "",
    ts_paths_key: tuple[tuple[str, tuple[str, ...]], ...] = (),
    is_target_file: bool = True,
) -> _FileSummary:
    summary = _FileSummary(language=language)
    if not _HAS_TS_PARSERS or not source.strip():
        return summary
    # Pre-parse lossless import-match fast-skip for non-target TS/JS files (avoids Tree-sitter parse on unrelated files!)
    if not is_target_file and target_ts_stems is not None:
        has_class_hint = bool(target_classes and any(cname in source for cname in target_classes))
        if not has_class_hint:
            raw_specs = {m.group(2) for m in _TS_IMPORT_SPEC_RE.finditer(source)}
            if not any(
                any(c in target_ts_stems for c in _resolve_ts_import_path_cached(rel_path, sp, ts_base_url, ts_paths_key))
                for sp in raw_specs
            ):
                return summary
    ext = Path(rel_path).suffix.lower()
    parser = _TS_PARSERS["tsx"] if ext == ".tsx" else (_TS_PARSERS["ts"] if ext == ".ts" else _TS_PARSERS["js"])
    src_bytes = source.encode("utf-8")
    tree = parser.parse(src_bytes)

    # 1. Fast top-level ESM import extraction + selective CJS require() / route registration scan
    registered_entrypoints: dict[str, str] = {}
    _TS_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "fetch"})
    _TS_HTTP_REG_RE = re.compile(r"^(?:app|router|server|api|hono|fastify)\.(get|post|put|delete|patch|all|use)$", re.I)

    has_require = b"require(" in src_bytes
    has_http_reg = any(tok in src_bytes for tok in (b".get(", b".post(", b".put(", b".delete(", b".patch(", b".all(", b".use(", b"ipcMain.handle("))

    def _handle_import_node(n: Any) -> None:
        src_n = n.child_by_field_name("source")
        if src_n is None:
            return
        mod_spec = _ts_strip_quotes(_ts_node_text(src_n, src_bytes))
        for ch in n.named_children:
            if ch.type == "import_clause":
                for ic in ch.named_children:
                    if ic.type == "identifier":
                        def_name = _ts_node_text(ic, src_bytes).strip()
                        summary.default_imports[def_name] = mod_spec
                        summary.module_imports.setdefault(def_name, mod_spec)
                    elif ic.type == "namespace_import":
                        ids = [x for x in ic.named_children if x.type == "identifier"]
                        if ids:
                            summary.module_imports[_ts_node_text(ids[0], src_bytes).strip()] = mod_spec
                    elif ic.type == "named_imports":
                        for spec in ic.named_children:
                            if spec.type == "import_specifier":
                                orig_n = spec.child_by_field_name("name")
                                alias_n = spec.child_by_field_name("alias")
                                if orig_n is not None:
                                    orig = _ts_node_text(orig_n, src_bytes).strip()
                                    local = _ts_node_text(alias_n, src_bytes).strip() if alias_n else orig
                                    summary.symbol_imports[local] = [mod_spec, orig]

    if not has_require and not has_http_reg:
        # O(top-level statements) scan instead of walking the entire file AST!
        for n in tree.root_node.named_children:
            if n.type == "import_statement":
                _handle_import_node(n)
    else:
        for n in _ts_walk(tree.root_node):
            ntype = n.type
            if ntype == "import_statement":
                _handle_import_node(n)
            elif has_require and ntype == "variable_declarator":
                nn = n.child_by_field_name("name")
                vn = n.child_by_field_name("value")
                if nn is not None and vn is not None and vn.type == "call_expression":
                    fn_n = vn.child_by_field_name("function")
                    args_n = vn.child_by_field_name("arguments")
                    if fn_n is not None and _ts_node_text(fn_n, src_bytes).strip() == "require" and args_n is not None:
                        str_args = [x for x in args_n.named_children if x.type == "string"]
                        if str_args:
                            mod_spec = _ts_strip_quotes(_ts_node_text(str_args[0], src_bytes))
                            if nn.type == "identifier":
                                summary.module_imports[_ts_node_text(nn, src_bytes).strip()] = mod_spec
                            elif nn.type == "object_pattern":
                                for ch in nn.named_children:
                                    if ch.type == "shorthand_property_identifier_pattern":
                                        sym = _ts_node_text(ch, src_bytes).strip()
                                        summary.symbol_imports[sym] = [mod_spec, sym]
                                    elif ch.type == "pair_pattern":
                                        kn = ch.child_by_field_name("key")
                                        valn = ch.child_by_field_name("value")
                                        if kn and valn:
                                            orig = _ts_strip_quotes(_ts_node_text(kn, src_bytes))
                                            local = _ts_node_text(valn, src_bytes).strip()
                                            summary.symbol_imports[local] = [mod_spec, orig]
            elif has_http_reg and ntype == "call_expression":
                fn_n = n.child_by_field_name("function")
                args_n = n.child_by_field_name("arguments")
                if fn_n is None or args_n is None or fn_n.type != "member_expression":
                    continue
                ftxt = _ts_node_text(fn_n, src_bytes).strip()
                m_http = _TS_HTTP_REG_RE.match(ftxt)
                m_ipc = ftxt == "ipcMain.handle"
                if m_http or m_ipc:
                    ek = f"http:{m_http.group(1).upper()}" if m_http else "ipc"
                    for a in args_n.named_children:
                        if a.type == "identifier":
                            registered_entrypoints[_ts_node_text(a, src_bytes).strip()] = ek

    # Lossless import-match fast-skip for non-target TS/JS files:
    # If this file imports NONE of the target modules (and mentions no target class), skip full block traversal!
    if not is_target_file and target_ts_stems is not None:
        has_class_hint = bool(target_classes and any(cname in source for cname in target_classes))
        if not has_class_hint:
            all_specs: set[str] = set(summary.module_imports.values()) | set(summary.default_imports.values())
            for spec, _ in summary.symbol_imports.values():
                all_specs.add(spec)
            imports_any_target = False
            for spec in all_specs:
                cands = _resolve_ts_import_path_cached(rel_path, spec, ts_base_url, ts_paths_key)
                if any(c in target_ts_stems for c in cands):
                    imports_any_target = True
                    break
            if not imports_any_target:
                return summary

    local_relevant: set[str] | None = None
    relevant_bytes_re: re.Pattern[bytes] | None = None
    if relevant_names is not None:
        local_relevant = set(relevant_names)
        for local_name, (_, orig_name) in summary.symbol_imports.items():
            if orig_name in relevant_names:
                local_relevant.add(local_name)
        local_relevant.update(summary.default_imports.keys())
        relevant_bytes_re = _build_word_prefilter_re(list(local_relevant))
        if not is_target_file and relevant_bytes_re is not None and not relevant_bytes_re.search(src_bytes):
            return summary

    def _enclosing_try_caught(node: Any, stop_node: Any | None) -> list[str]:
        cur = node
        while cur is not None and (stop_node is None or cur != stop_node):
            par = cur.parent
            if par is None:
                break
            if par.type == "try_statement":
                body = par.child_by_field_name("body")
                if body is not None and (cur == body or (cur.start_byte >= body.start_byte and cur.end_byte <= body.end_byte)):
                    handler = par.child_by_field_name("handler")
                    if handler is not None:
                        return ["Error"]
            cur = par
        return []

    def _record_ts_call(
        call_n: Any,
        enclosing_sym: str,
        enclosing_fn: Any | None,
        cls_name: str,
        is_ep: bool,
        ep_kind: str | None,
        sib_stmts: list[Any],
        local_types: dict[str, str],
    ) -> None:
        callee_kind = "name"
        callee_name = ""
        receiver = ""
        receiver_type = ""
        args_lits: list[Any] = []
        dict_keys: dict[str, list[str]] = {}
        pos_count = 0
        has_star = False

        if call_n.type in {"jsx_opening_element", "jsx_self_closing_element"}:
            name_n = call_n.child_by_field_name("name")
            if name_n is None:
                return
            raw_name = _ts_node_text(name_n, src_bytes).strip()
            if not raw_name or not raw_name[0].isupper():
                return
            if local_relevant is not None and raw_name not in local_relevant:
                return
            callee_kind = "jsx"
            callee_name = raw_name
            summary.calls.append(
                _RawCallRecord(
                    callee_kind=callee_kind,
                    callee_name=callee_name,
                    receiver="",
                    receiver_type="",
                    caller_symbol=enclosing_sym,
                    caller_class=cls_name,
                    caller_class_bases=[],
                    call_line=call_n.start_point[0] + 1,
                    is_entrypoint=is_ep,
                    entrypoint_kind=ep_kind,
                    usage_ops=[],
                    caught_exceptions=_enclosing_try_caught(call_n, enclosing_fn),
                    call_positional_count=0,
                    call_keyword_names=[],
                    has_star_args=False,
                    has_kw_star_args=False,
                    call_snippet=_ts_node_text(call_n, src_bytes).strip()[:160],
                    result_var=None,
                    args_literals=[],
                    kwargs_literals={},
                    dict_keys_by_arg={},
                )
            )
            return

        fn_n = call_n.child_by_field_name("function")
        args_n = call_n.child_by_field_name("arguments")
        if fn_n is None:
            return
        if fn_n.type == "identifier":
            callee_kind = "name"
            callee_name = _ts_node_text(fn_n, src_bytes).strip()
            if local_relevant is not None and callee_name not in local_relevant:
                return
        elif fn_n.type == "member_expression":
            obj_n = fn_n.child_by_field_name("object")
            prop_n = fn_n.child_by_field_name("property")
            if obj_n is None or prop_n is None:
                return
            callee_kind = "attr"
            callee_name = _ts_node_text(prop_n, src_bytes).strip()
            if local_relevant is not None and callee_name not in local_relevant:
                return
            receiver = _ts_node_text(obj_n, src_bytes).strip()
            receiver_type = cls_name if receiver == "this" else local_types.get(receiver, "")
        else:
            return

        if args_n is not None:
            for a_idx, arg in enumerate(args_n.named_children):
                if arg.type == "spread_element":
                    has_star = True
                    continue
                pos_count += 1
                if arg.type == "object":
                    okeys, opartial = _ts_extract_object_info(arg, src_bytes)
                    if okeys:
                        dict_keys[str(a_idx)] = okeys
                    ok_full, full_val = _ts_eval_literal(arg, src_bytes)
                    args_lits.append(full_val if ok_full else (opartial if opartial else {"__dyn__": True}))
                else:
                    ok_lit, val = _ts_eval_literal(arg, src_bytes)
                    args_lits.append(val if ok_lit else {"__dyn__": True})

        # Inline & variable usage_ops
        usage_ops: list[str] = []
        result_var: str | None = None
        par = call_n.parent
        if par is not None and par.type == "await_expression":
            expr_n = par
            par = par.parent
        else:
            expr_n = call_n

        if par is not None:
            if par.type == "member_expression" and par.child_by_field_name("object") == expr_n:
                prop = par.child_by_field_name("property")
                if prop:
                    usage_ops.append(f"ATTR_ACCESS:{_ts_node_text(prop, src_bytes).strip()}")
                    if "?." not in _ts_node_text(par, src_bytes):
                        usage_ops.append("NO_NONE_GUARD")
            elif par.type == "subscript_expression" and par.child_by_field_name("object") == expr_n:
                idx_n = par.child_by_field_name("index")
                if idx_n is not None:
                    if idx_n.type == "string":
                        usage_ops.append(f"SUBSCRIPT_KEY:{_ts_strip_quotes(_ts_node_text(idx_n, src_bytes))}")
                    else:
                        usage_ops.append("SUBSCRIPT_INDEX")
                    if "?." not in _ts_node_text(par, src_bytes):
                        usage_ops.append("NO_NONE_GUARD")
            elif par.type == "binary_expression":
                op = par.child_by_field_name("operator")
                if op and _ts_node_text(op, src_bytes).strip() in {"+", "-", "*", "/", "%"}:
                    usage_ops.extend(["ARITH_OP", "NO_NONE_GUARD"])
            elif par.type == "variable_declarator" and par.child_by_field_name("value") == expr_n:
                nn = par.child_by_field_name("name")
                if nn is not None:
                    if nn.type == "identifier":
                        result_var = _ts_node_text(nn, src_bytes).strip()
                    elif nn.type == "array_pattern":
                        usage_ops.extend([f"UNPACK:{len(nn.named_children)}", "NO_NONE_GUARD"])
                    elif nn.type == "object_pattern":
                        for ch in nn.named_children:
                            if ch.type == "shorthand_property_identifier_pattern":
                                usage_ops.append(f"ATTR_ACCESS:{_ts_node_text(ch, src_bytes).strip()}")
                            elif ch.type == "pair_pattern":
                                kn = ch.child_by_field_name("key")
                                if kn:
                                    usage_ops.append(f"ATTR_ACCESS:{_ts_strip_quotes(_ts_node_text(kn, src_bytes))}")
                        usage_ops.append("NO_NONE_GUARD")

        if result_var is not None and sib_stmts:
            usage_ops.extend(_ts_scan_var_usage(sib_stmts, result_var, src_bytes))
        usage_ops = _dedupe_preserve(usage_ops)

        summary.calls.append(
            _RawCallRecord(
                callee_kind=callee_kind,
                callee_name=callee_name,
                receiver=receiver,
                receiver_type=receiver_type,
                caller_symbol=enclosing_sym,
                caller_class=cls_name,
                caller_class_bases=[],
                call_line=call_n.start_point[0] + 1,
                is_entrypoint=is_ep,
                entrypoint_kind=ep_kind,
                usage_ops=usage_ops,
                caught_exceptions=_enclosing_try_caught(call_n, enclosing_fn),
                call_positional_count=pos_count,
                call_keyword_names=[],
                has_star_args=has_star,
                has_kw_star_args=False,
                call_snippet=_ts_node_text(call_n, src_bytes).strip()[:160],
                result_var=result_var,
                args_literals=args_lits,
                kwargs_literals={},
                dict_keys_by_arg=dict_keys,
            )
        )

    def _visit_ts_block(
        stmts: list[Any],
        enclosing_sym: str,
        enclosing_fn: Any | None,
        cls_name: str,
        is_ep: bool,
        ep_kind: str | None,
        local_types: dict[str, str],
        cont_stmts: list[Any] | None = None,
    ) -> None:
        cont = cont_stmts or []
        for idx, st in enumerate(stmts):
            trailing = [*stmts[idx + 1 :], *cont]
            inner = st
            is_exported = False
            if st.type == "export_statement":
                is_exported = True
                decl = st.child_by_field_name("declaration")
                if decl is not None:
                    inner = decl

            if inner.type == "class_declaration":
                cn = inner.child_by_field_name("name")
                body = inner.child_by_field_name("body")
                cname = _ts_node_text(cn, src_bytes).strip() if cn else ""
                if body is not None:
                    for item in body.named_children:
                        if item.type == "method_definition":
                            mn = item.child_by_field_name("name")
                            mbody = item.child_by_field_name("body")
                            if mn and mbody:
                                mname = _ts_node_text(mn, src_bytes).strip()
                                qual = f"{cname}.{mname}" if cname else mname
                                summary.defined_symbols[qual] = None
                                if relevant_bytes_re is None or relevant_bytes_re.search(
                                    src_bytes, mbody.start_byte, mbody.end_byte
                                ):
                                    _visit_ts_block(mbody.named_children, qual, item, cname, False, None, {})
                continue

            if inner.type == "function_declaration":
                fn_name_n = inner.child_by_field_name("name")
                fbody = inner.child_by_field_name("body")
                if fn_name_n and fbody:
                    fname = _ts_node_text(fn_name_n, src_bytes).strip()
                    fek = None
                    if is_exported and fname in _TS_HTTP_METHODS:
                        fek = f"http:{fname}"
                    elif fname in registered_entrypoints:
                        fek = registered_entrypoints[fname]
                    elif fname == "main":
                        fek = "main"
                    summary.defined_symbols[fname] = fek
                    if relevant_bytes_re is None or relevant_bytes_re.search(
                        src_bytes, fbody.start_byte, fbody.end_byte
                    ):
                        _visit_ts_block(fbody.named_children, fname, inner, "", fek is not None, fek, {})
                continue

            if inner.type in {"lexical_declaration", "variable_declaration"}:
                handled_fn = False
                for decl in inner.named_children:
                    if decl.type != "variable_declarator":
                        continue
                    dn = decl.child_by_field_name("name")
                    vn = decl.child_by_field_name("value")
                    if dn is not None and vn is not None:
                        if vn.type in {"arrow_function", "function_expression", "function"}:
                            fname = _ts_node_text(dn, src_bytes).strip()
                            fek = None
                            if is_exported and fname in _TS_HTTP_METHODS:
                                fek = f"http:{fname}"
                            elif fname in registered_entrypoints:
                                fek = registered_entrypoints[fname]
                            elif fname == "main":
                                fek = "main"
                            summary.defined_symbols[fname] = fek
                            fbody = vn.child_by_field_name("body")
                            if fbody is not None and (
                                relevant_bytes_re is None
                                or relevant_bytes_re.search(src_bytes, fbody.start_byte, fbody.end_byte)
                            ):
                                body_stmts = fbody.named_children if fbody.type == "statement_block" else [fbody]
                                _visit_ts_block(body_stmts, fname, vn, "", fek is not None, fek, {})
                            handled_fn = True
                        elif vn.type == "new_expression" and dn.type == "identifier":
                            ctor = vn.child_by_field_name("constructor")
                            if ctor is not None:
                                local_types[_ts_node_text(dn, src_bytes).strip()] = _ts_node_text(ctor, src_bytes).strip()
                if handled_fn:
                    continue

            # Detect inline route callback: `app.get("/x", (req, res) => { ... })`
            if inner.type == "expression_statement" and inner.named_children:
                expr0 = inner.named_children[0]
                if expr0.type == "call_expression":
                    fn_n = expr0.child_by_field_name("function")
                    args_n = expr0.child_by_field_name("arguments")
                    if fn_n is not None and args_n is not None:
                        ftxt = _ts_node_text(fn_n, src_bytes).strip()
                        m_http = re.match(r"^(?:app|router|server|api|hono|fastify)\.(get|post|put|delete|patch|all)$", ftxt, re.I)
                        m_ipc = ftxt == "ipcMain.handle"
                        if m_http or m_ipc:
                            ek = f"http:{m_http.group(1).upper()}" if m_http else "ipc"
                            route_label = f"{ftxt}@{expr0.start_point[0] + 1}"
                            for a in args_n.named_children:
                                if a.type in {"arrow_function", "function_expression", "function"}:
                                    ab = a.child_by_field_name("body")
                                    if ab is not None:
                                        bstmts = ab.named_children if ab.type == "statement_block" else [ab]
                                        _visit_ts_block(bstmts, route_label, a, "", True, ek, dict(local_types))
                            continue

            # Traverse nested statement blocks vs direct calls
            if inner.type == "try_statement":
                for fld in ("body", "handler", "finalizer"):
                    sub = inner.child_by_field_name(fld)
                    if sub is not None:
                        blk = sub.child_by_field_name("body") if sub.type == "catch_clause" else sub
                        if blk is not None:
                            _visit_ts_block(blk.named_children, enclosing_sym, enclosing_fn, cls_name, is_ep, ep_kind, dict(local_types), trailing)
                continue
            if inner.type == "if_statement":
                cond = inner.child_by_field_name("condition")
                if cond is not None:
                    for cn in _ts_walk(cond):
                        if cn.type == "call_expression":
                            _record_ts_call(cn, enclosing_sym, enclosing_fn, cls_name, is_ep, ep_kind, [], local_types)
                for fld in ("consequence", "alternative"):
                    sub = inner.child_by_field_name(fld)
                    if sub is not None:
                        if sub.type == "else_clause" and sub.named_children:
                            sub = sub.named_children[0]
                        bstmts = sub.named_children if sub.type == "statement_block" else [sub]
                        _visit_ts_block(bstmts, enclosing_sym, enclosing_fn, cls_name, is_ep, ep_kind, dict(local_types), trailing)
                continue
            if inner.type in {"for_statement", "for_in_statement", "while_statement"}:
                body = inner.child_by_field_name("body")
                if body is not None:
                    bstmts = body.named_children if body.type == "statement_block" else [body]
                    _visit_ts_block(bstmts, enclosing_sym, enclosing_fn, cls_name, is_ep, ep_kind, dict(local_types), trailing)
                continue

            # Scan calls in this statement and recurse into inline callback arrow/function expressions
            inline_callbacks: list[Any] = []

            def _iter_ts_calls(node: Any):
                if node.type in {"function_declaration", "class_declaration"}:
                    return
                if node.type in {"arrow_function", "function_expression", "function"}:
                    inline_callbacks.append(node)
                    return
                if node.type in {"call_expression", "jsx_opening_element", "jsx_self_closing_element"}:
                    yield node
                for ch in node.children:
                    yield from _iter_ts_calls(ch)

            for cn in _iter_ts_calls(inner):
                _record_ts_call(cn, enclosing_sym, enclosing_fn, cls_name, is_ep, ep_kind, trailing, local_types)

            for cb in inline_callbacks:
                cb_body = cb.child_by_field_name("body")
                if cb_body is not None:
                    cb_stmts = cb_body.named_children if cb_body.type == "statement_block" else [cb_body]
                    _visit_ts_block(cb_stmts, enclosing_sym, cb, cls_name, is_ep, ep_kind, dict(local_types), [])

    _visit_ts_block(tree.root_node.named_children, "<module>", None, "", False, None, {})
    return summary


# ---------------------------------------------------------------------------
# Go Tree-sitter Import-Aware Analyzer
# ---------------------------------------------------------------------------


def _go_eval_literal(node: Any, src_bytes: bytes) -> tuple[bool, Any]:
    t = node.type
    txt = _ts_node_text(node, src_bytes).strip()
    if t == "int_literal":
        try:
            return True, int(txt, 0)
        except ValueError:
            return False, None
    if t == "float_literal":
        try:
            return True, float(txt)
        except ValueError:
            return False, None
    if t in {"interpreted_string_literal", "raw_string_literal"}:
        return True, _ts_strip_quotes(txt)
    if t == "true":
        return True, True
    if t == "false":
        return True, False
    if t == "nil":
        return True, None
    return False, None


def _go_scan_var_usage(stmts: list[Any], var_name: str, src_bytes: bytes) -> list[str]:
    ops: list[str] = []
    guarded = False
    unguarded_used = False

    for st in stmts:
        if st.type == "if_statement":
            cond = st.child_by_field_name("condition")
            cons = st.child_by_field_name("consequence")
            if cond is not None:
                ctxt = re.sub(r"\s+", " ", _ts_node_text(cond, src_bytes)).strip()
                if re.search(rf"\b{re.escape(var_name)}\b\s*==\s*nil|\bnil\s*==\s*\b{re.escape(var_name)}\b", ctxt):
                    if cons is not None and any(x.type in {"return_statement", "continue_statement", "break_statement"} for x in _ts_walk(cons)):
                        guarded = True
                        continue
                if re.search(rf"\b{re.escape(var_name)}\b\s*!=\s*nil|\bnil\s*!=\s*\b{re.escape(var_name)}\b", ctxt):
                    if cons is not None:
                        for n in _ts_walk(cons):
                            if n.type == "selector_expression":
                                op_n = n.child_by_field_name("operand")
                                f_n = n.child_by_field_name("field")
                                if op_n and f_n and _ts_node_text(op_n, src_bytes).strip() == var_name:
                                    ops.append(f"ATTR_ACCESS:{_ts_node_text(f_n, src_bytes).strip()}")
                    continue

        for n in _ts_walk(st):
            if n.type == "selector_expression":
                op_n = n.child_by_field_name("operand")
                f_n = n.child_by_field_name("field")
                if op_n and f_n and _ts_node_text(op_n, src_bytes).strip() == var_name:
                    ops.append(f"ATTR_ACCESS:{_ts_node_text(f_n, src_bytes).strip()}")
                    if not guarded:
                        unguarded_used = True
            elif n.type == "index_expression":
                op_n = n.child_by_field_name("operand")
                idx_n = n.child_by_field_name("index")
                if op_n and idx_n and _ts_node_text(op_n, src_bytes).strip() == var_name:
                    if idx_n.type in {"interpreted_string_literal", "raw_string_literal"}:
                        ops.append(f"SUBSCRIPT_KEY:{_ts_strip_quotes(_ts_node_text(idx_n, src_bytes))}")
                    else:
                        ops.append("SUBSCRIPT_INDEX")
                    if not guarded:
                        unguarded_used = True
            elif n.type == "binary_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                op = n.child_by_field_name("operator")
                if left and right and op and _ts_node_text(op, src_bytes).strip() in {"+", "-", "*", "/", "%"}:
                    if _ts_node_text(left, src_bytes).strip() == var_name or _ts_node_text(right, src_bytes).strip() == var_name:
                        ops.append("ARITH_OP")
                        if not guarded:
                            unguarded_used = True
            elif n.type == "range_clause":
                right = n.child_by_field_name("right")
                if right and _ts_node_text(right, src_bytes).strip() == var_name:
                    ops.append("ITERATED")
                    if not guarded:
                        unguarded_used = True

    if unguarded_used:
        ops.append("NO_NONE_GUARD")
    return _dedupe_preserve(ops)


def _analyze_go_source(source: str) -> _FileSummary:
    summary = _FileSummary(language="go")
    if not _HAS_GO_PARSER or _GO_PARSER is None or not source.strip():
        return summary
    src_bytes = source.encode("utf-8")
    tree = _GO_PARSER.parse(src_bytes)

    # 1. Package & Imports
    for child in tree.root_node.named_children:
        if child.type == "package_clause":
            for c in child.named_children:
                if c.type == "package_identifier":
                    summary.package_name = _ts_node_text(c, src_bytes).strip()
        elif child.type == "import_declaration":
            for spec in _ts_walk(child):
                if spec.type == "import_spec":
                    path_n = spec.child_by_field_name("path")
                    name_n = spec.child_by_field_name("name")
                    if path_n is None:
                        continue
                    imp_path = _ts_strip_quotes(_ts_node_text(path_n, src_bytes))
                    alias = (
                        _ts_node_text(name_n, src_bytes).strip()
                        if name_n is not None
                        else imp_path.rstrip("/").split("/")[-1]
                    )
                    if alias not in {"_", "."}:
                        summary.module_imports[alias] = imp_path
                    elif alias == ".":
                        summary.wildcard_imports.append(imp_path)

    # 2. Detect HTTP handlers registered via http.HandleFunc / mux / gin / chi
    registered_handlers: dict[str, str] = {}
    for n in _ts_walk(tree.root_node):
        if n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is None or args_n is None:
                continue
            ftxt = _ts_node_text(fn_n, src_bytes).strip()
            if ftxt.endswith(("HandleFunc", ".Handle")) or re.search(r"\.(GET|POST|PUT|DELETE|PATCH)$", ftxt):
                m_meth = re.search(r"\.(GET|POST|PUT|DELETE|PATCH)$", ftxt)
                ek = f"http:{m_meth.group(1)}" if m_meth else "http:route"
                for a in args_n.named_children:
                    if a.type == "identifier":
                        registered_handlers[_ts_node_text(a, src_bytes).strip()] = ek
                    elif a.type == "selector_expression":
                        f_n = a.child_by_field_name("field")
                        if f_n:
                            registered_handlers[_ts_node_text(f_n, src_bytes).strip()] = ek

    # 3. Scan top-level functions & methods
    for child in tree.root_node.named_children:
        if child.type not in {"function_declaration", "method_declaration"}:
            continue
        name_n = child.child_by_field_name("name")
        body_n = child.child_by_field_name("body")
        if name_n is None or body_n is None:
            continue
        fname = _ts_node_text(name_n, src_bytes).strip()
        recv_type = ""
        local_types: dict[str, str] = {}
        if child.type == "method_declaration":
            recv_n = child.child_by_field_name("receiver")
            if recv_n is not None:
                tids = [x for x in _ts_walk(recv_n) if x.type == "type_identifier"]
                if tids:
                    recv_type = _ts_node_text(tids[-1], src_bytes).strip()
                rids = [x for x in _ts_walk(recv_n) if x.type == "identifier"]
                if rids and recv_type:
                    local_types[_ts_node_text(rids[0], src_bytes).strip()] = recv_type
        qual = f"{recv_type}.{fname}" if recv_type else fname

        ep_kind: str | None = None
        if fname == "main" and not recv_type:
            ep_kind = "main"
        elif fname == "ServeHTTP":
            ep_kind = "http:ServeHTTP"
        elif fname in registered_handlers:
            ep_kind = registered_handlers[fname]
        summary.defined_symbols[qual] = ep_kind

        # Extract parameter types into local_types
        params_n = child.child_by_field_name("parameters")
        if params_n is not None:
            for pd in params_n.named_children:
                if pd.type == "parameter_declaration":
                    tn = pd.child_by_field_name("type")
                    if tn is not None:
                        t_txt = _ts_node_text(tn, src_bytes).lstrip("*").strip()
                        for ch_i, ch in enumerate(pd.children):
                            if pd.field_name_for_child(ch_i) == "name":
                                local_types[_ts_node_text(ch, src_bytes).strip()] = t_txt

        # Flatten statements in function body
        stmt_list = [c for c in body_n.named_children if c.type == "statement_list"]
        stmts = stmt_list[0].named_children if stmt_list else body_n.named_children

        def _block_stmts(blk: Any) -> list[Any]:
            sl = [c for c in blk.named_children if c.type == "statement_list"]
            return list(sl[0].named_children) if sl else list(blk.named_children)

        def _record_go_call(cn: Any, owner_stmt: Any, trailing_stmts: list[Any]) -> None:
            fn_n = cn.child_by_field_name("function")
            args_n = cn.child_by_field_name("arguments")
            if fn_n is None:
                return
            callee_kind = "name"
            callee_name = ""
            receiver = ""
            receiver_type = ""
            if fn_n.type == "identifier":
                callee_name = _ts_node_text(fn_n, src_bytes).strip()
            elif fn_n.type == "selector_expression":
                op_n = fn_n.child_by_field_name("operand")
                f_n = fn_n.child_by_field_name("field")
                if op_n is None or f_n is None:
                    return
                callee_kind = "attr"
                receiver = _ts_node_text(op_n, src_bytes).strip()
                callee_name = _ts_node_text(f_n, src_bytes).strip()
                receiver_type = local_types.get(receiver, "")
            else:
                return

            args_lits: list[Any] = []
            dict_keys: dict[str, list[str]] = {}
            pos_count = 0
            if args_n is not None:
                for a_idx, arg in enumerate(args_n.named_children):
                    pos_count += 1
                    if arg.type == "composite_literal":
                        keys: list[str] = []
                        partial: dict[str, Any] = {}
                        lv = arg.child_by_field_name("body")
                        if lv is not None:
                            for ke in lv.named_children:
                                if ke.type == "keyed_element":
                                    kn = ke.child_by_field_name("key")
                                    vn = ke.child_by_field_name("value")
                                    if kn is not None:
                                        k = _ts_strip_quotes(_ts_node_text(kn, src_bytes))
                                        keys.append(k)
                                        if vn is not None and vn.named_children:
                                            ok, val = _go_eval_literal(vn.named_children[0], src_bytes)
                                            if ok:
                                                partial[k] = val
                        if keys:
                            dict_keys[str(a_idx)] = keys
                        args_lits.append(partial if partial else {"__dyn__": True})
                    else:
                        ok, val = _go_eval_literal(arg, src_bytes)
                        args_lits.append(val if ok else {"__dyn__": True})

            result_var: str | None = None
            usage_ops: list[str] = []
            if owner_stmt.type in {"short_var_declaration", "assignment_statement"}:
                lhs = owner_stmt.child_by_field_name("left")
                rhs = owner_stmt.child_by_field_name("right")
                if lhs is not None and rhs is not None and rhs.start_byte <= cn.start_byte and cn.end_byte <= rhs.end_byte:
                    lhs_vars = [_ts_node_text(x, src_bytes).strip() for x in lhs.named_children]
                    if lhs_vars and lhs_vars[0] != "_":
                        result_var = lhs_vars[0]
                    if len(lhs_vars) >= 2:
                        usage_ops.append(f"UNPACK:{len(lhs_vars)}")
            if result_var is not None:
                usage_ops.extend(_go_scan_var_usage(trailing_stmts, result_var, src_bytes))
            usage_ops = _dedupe_preserve(usage_ops)

            summary.calls.append(
                _RawCallRecord(
                    callee_kind=callee_kind,
                    callee_name=callee_name,
                    receiver=receiver,
                    receiver_type=receiver_type,
                    caller_symbol=qual,
                    caller_class=recv_type,
                    caller_class_bases=[],
                    call_line=cn.start_point[0] + 1,
                    is_entrypoint=ep_kind is not None,
                    entrypoint_kind=ep_kind,
                    usage_ops=usage_ops,
                    caught_exceptions=[],
                    call_positional_count=pos_count,
                    call_keyword_names=[],
                    has_star_args=False,
                    has_kw_star_args=False,
                    call_snippet=_ts_node_text(cn, src_bytes).strip()[:160],
                    result_var=result_var,
                    args_literals=args_lits,
                    kwargs_literals={},
                    dict_keys_by_arg=dict_keys,
                )
            )

        def _scan_go_stmts(seq: list[Any], cont_stmts: list[Any] | None = None) -> None:
            cont = cont_stmts or []
            for s_idx, st in enumerate(seq):
                trailing = [*seq[s_idx + 1 :], *cont]
                if st.type == "if_statement":
                    init_n = st.child_by_field_name("initializer")
                    cond_n = st.child_by_field_name("condition")
                    cons_n = st.child_by_field_name("consequence")
                    alt_n = st.child_by_field_name("alternative")
                    cons_stmts = _block_stmts(cons_n) if cons_n is not None and cons_n.type == "block" else []
                    if init_n is not None:
                        for cn in _ts_walk(init_n):
                            if cn.type == "call_expression":
                                _record_go_call(cn, init_n, [*cons_stmts, *trailing])
                    if cond_n is not None:
                        for cn in _ts_walk(cond_n):
                            if cn.type == "call_expression":
                                _record_go_call(cn, cond_n, trailing)
                    if cons_stmts:
                        _scan_go_stmts(cons_stmts, trailing)
                    if alt_n is not None:
                        alt_stmts = _block_stmts(alt_n) if alt_n.type == "block" else [alt_n]
                        _scan_go_stmts(alt_stmts, trailing)
                    continue
                if st.type == "for_statement":
                    b_n = st.child_by_field_name("body")
                    if b_n is not None:
                        _scan_go_stmts(_block_stmts(b_n), trailing)
                    continue
                for cn in _ts_walk(st):
                    if cn.type == "call_expression":
                        _record_go_call(cn, st, trailing)

        _scan_go_stmts(stmts, [])

    return summary


# ---------------------------------------------------------------------------
# Fast Candidate File Discovery (Git grep / Directory raw-bytes prefilter)
# ---------------------------------------------------------------------------


def _load_tsconfig_paths(root: Path) -> tuple[str, dict[str, list[str]]]:
    """Load compilerOptions.baseUrl and paths from root tsconfig.json if present."""
    tsconfig = root / "tsconfig.json"
    if not tsconfig.is_file():
        return "", {}
    try:
        raw = tsconfig.read_text(encoding="utf-8-sig", errors="replace")
        # Strip single-line and block comments cleanly for JSONC
        cleaned = re.sub(r"//[^\n]*", "", raw)
        cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)
        cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
        data = json.loads(cleaned)
        co = data.get("compilerOptions", {}) or {}
        base_url = str(co.get("baseUrl", "") or "").strip("./")
        paths = co.get("paths", {}) or {}
        return base_url, {k: list(v) for k, v in paths.items() if isinstance(v, list)}
    except Exception:
        return "", {}


def _is_git_repo(root: Path) -> bool:
    return (root / ".git").exists()


def _is_minified_or_bundle_js(rel: str, raw: bytes) -> bool:
    low = rel.lower()
    if low.endswith((".min.js", ".bundle.js", ".chunk.js", ".min.mjs")):
        return True
    if low.endswith((".js", ".mjs", ".cjs")) and len(raw) > 24_000:
        newlines = raw.count(b"\n")
        if newlines < max(1, len(raw) // 500):
            return True
    return False


def _build_word_prefilter_re(symbols: list[str]) -> re.Pattern[bytes] | None:
    cleaned = sorted({s.strip() for s in symbols if s and s.strip()}, key=len, reverse=True)
    if not cleaned:
        return None
    parts = [re.escape(s.encode("utf-8")) for s in cleaned]
    return re.compile(rb"\b(?:" + b"|".join(parts) + rb")\b")


def _git_grep_candidate_files(
    repo_root: Path,
    symbols: list[str],
    *,
    git_ref: str | None = None,
    max_files: int = 200,
    timeout_sec: float = 10.0,
    ext_globs: tuple[str, ...] | None = None,
) -> list[str] | None:
    """Use `git grep -l -F -w` for millisecond whole-word candidate file pruning. Returns None on git error."""
    if not symbols:
        return []
    cmd = ["git", "-c", "core.quotepath=false", "grep", "-l", "-F", "-w"]
    if git_ref is None:
        cmd.append("--untracked")
    for sym in sorted(set(symbols)):
        if sym:
            cmd.extend(["-e", sym])
    if git_ref is not None:
        cmd.append(git_ref)
    globs = ext_globs or ("*.py", "*.ts", "*.tsx", "*.js", "*.jsx", "*.mjs", "*.cjs", "*.go")
    cmd.extend(["--", *globs])

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.5, timeout_sec),
            check=False,
        )
    except Exception:
        return None

    # git grep returns 0 on matches, 1 on zero matches, >=2 on error
    if proc.returncode not in (0, 1):
        return None
    out: list[str] = []
    prefix = f"{git_ref}:" if git_ref is not None else ""
    for line in proc.stdout.splitlines():
        rel = line.strip()
        if not rel:
            continue
        if prefix and rel.startswith(prefix):
            rel = rel[len(prefix) :]
        rel = rel.replace("\\", "/")
        parts = Path(rel).parts
        if any(p in IGNORED_DIRS for p in parts):
            continue
        if Path(rel).suffix.lower() not in _SUPPORTED_EXTENSIONS:
            continue
        out.append(rel)
        if len(out) >= max_files:
            break
    return out


def _git_batch_read_files(
    repo_root: Path,
    git_ref: str,
    rel_paths: list[str],
    *,
    timeout_sec: float = 15.0,
) -> dict[str, bytes]:
    """Batch-read file blobs at `git_ref` via single `git cat-file --batch` call."""
    if not rel_paths:
        return {}
    specs = "\n".join(f"{git_ref}:{p}" for p in rel_paths) + "\n"
    try:
        proc = subprocess.run(
            ["git", "cat-file", "--batch"],
            input=specs.encode("utf-8"),
            cwd=str(repo_root),
            capture_output=True,
            timeout=max(0.5, timeout_sec),
            check=False,
        )
    except Exception:
        return {}
    if proc.returncode != 0:
        return {}
    stream = io.BytesIO(proc.stdout)
    blobs: dict[str, bytes] = {}
    for rel in rel_paths:
        header = stream.readline()
        if not header:
            break
        parts = header.decode("ascii", errors="replace").strip().split()
        if len(parts) >= 3 and parts[1] == "blob":
            nbytes = int(parts[2])
            data = stream.read(nbytes)
            stream.read(1)  # trailing LF
            if nbytes <= _MAX_FILE_BYTES:
                blobs[rel] = data
    return blobs


def _dir_prefilter_candidate_files(
    root: Path,
    symbols: list[str],
    *,
    max_files: int = 200,
    file_cache: dict[str, bytes] | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[list[str], dict[str, bytes]]:
    """Fast raw-bytes whole-word prefilter across a plain directory tree."""
    prefilter_re = _build_word_prefilter_re(symbols)
    if prefilter_re is None or not root.exists():
        return [], {}
    matched: list[str] = []
    contents: dict[str, bytes] = {}
    cached = file_cache if file_cache is not None else {}

    # Walk directory manually skipping IGNORED_DIRS immediately (faster than rglob on large trees)
    stack = [root]
    while stack:
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            break
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                return matched, contents
            name = entry.name
            if entry.is_dir():
                if name not in IGNORED_DIRS and not name.startswith(".git"):
                    stack.append(entry)
                continue
            if entry.suffix.lower() not in _SUPPORTED_EXTENSIONS:
                continue
            rel = entry.relative_to(root).as_posix()
            raw = cached.get(rel)
            if raw is None:
                try:
                    st = entry.stat()
                    if st.st_size > _MAX_FILE_BYTES:
                        continue
                    raw = entry.read_bytes()
                    cached[rel] = raw
                except OSError:
                    continue
            if _is_minified_or_bundle_js(rel, raw):
                continue
            if prefilter_re.search(raw):
                matched.append(rel)
                contents[rel] = raw
                if len(matched) >= max_files:
                    return matched, contents
    return matched, contents


# ---------------------------------------------------------------------------
# Import-Aware Target Matching & Resolution
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _TargetDescriptor:
    key: str
    file_path: str
    qualname: str
    name: str
    class_name: str
    language: str
    renamed_from: str | None = None
    parameters: tuple[ParameterSpec, ...] = ()


@lru_cache(maxsize=4096)
def _py_module_dotted(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    if p.endswith("/__init__.py"):
        p = p[: -len("/__init__.py")]
    elif p.endswith(".py"):
        p = p[:-3]
    return p.replace("/", ".")


def _resolve_py_relative(caller_file: str, mod_spec: str) -> str:
    if not mod_spec.startswith("."):
        return mod_spec
    level = len(mod_spec) - len(mod_spec.lstrip("."))
    tail = mod_spec.lstrip(".")
    parts = caller_file.replace("\\", "/").split("/")
    # Package parts of caller_file
    pkg_parts = parts[:-1]
    if level > 1:
        up = level - 1
        pkg_parts = pkg_parts[:-up] if up <= len(pkg_parts) else []
    if tail:
        return ".".join([*pkg_parts, *tail.split(".")])
    return ".".join(pkg_parts)


def _py_module_matches(imported_mod: str, target_mod: str) -> bool:
    if not imported_mod or not target_mod:
        return False
    if imported_mod == target_mod:
        return True
    # Support src-layout / subdir sys.path roots (`from pricing import foo` vs `src/app/pricing.py`)
    if target_mod.endswith(f".{imported_mod}") or imported_mod.endswith(f".{target_mod}"):
        return True
    return False


def _resolve_ts_import_path(
    caller_file: str,
    mod_spec: str,
    base_url: str,
    ts_paths: dict[str, list[str]],
) -> list[str]:
    """Resolve a TS/JS import specifier into normalized candidate path stems (without extension)."""
    candidates: list[str] = []
    spec = mod_spec.split("?", 1)[0].strip()
    if not spec:
        return candidates

    def _strip_ext(p: str) -> str:
        for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
            if p.endswith(ext):
                return p[: -len(ext)]
        return p

    if spec.startswith("."):
        caller_dir = Path(caller_file).parent
        norm = Path(*Path(caller_dir / spec).parts)
        # Resolve .. manually on POSIX parts
        resolved_parts: list[str] = []
        for part in (caller_dir.as_posix().split("/") if caller_dir.as_posix() != "." else []) + spec.split("/"):
            if part in {"", "."}:
                continue
            if part == "..":
                if resolved_parts:
                    resolved_parts.pop()
            else:
                resolved_parts.append(part)
        joined = _strip_ext("/".join(resolved_parts))
        candidates.append(joined)
        candidates.append(f"{joined}/index")
        return candidates

    # tsconfig paths matching (e.g. `@/* -> src/*`)
    for pattern, targets in ts_paths.items():
        if "*" in pattern:
            pre, post = pattern.split("*", 1)
            if spec.startswith(pre) and spec.endswith(post):
                mid = spec[len(pre) : len(spec) - len(post) if post else None]
                for tgt in targets:
                    mapped = tgt.replace("*", mid).lstrip("./")
                    if base_url and not mapped.startswith(base_url):
                        mapped = f"{base_url}/{mapped}"
                    s = _strip_ext(mapped)
                    candidates.extend([s, f"{s}/index"])
        elif spec == pattern:
            for tgt in targets:
                mapped = tgt.lstrip("./")
                if base_url and not mapped.startswith(base_url):
                    mapped = f"{base_url}/{mapped}"
                s = _strip_ext(mapped)
                candidates.extend([s, f"{s}/index"])

    if base_url:
        s = _strip_ext(f"{base_url}/{spec.lstrip('./')}")
        candidates.extend([s, f"{s}/index"])

    return candidates


@lru_cache(maxsize=4096)
def _ts_file_stem(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
        if p.endswith(ext):
            return p[: -len(ext)]
    return p


@lru_cache(maxsize=8192)
def _resolve_ts_import_path_cached(
    caller_file: str,
    mod_spec: str,
    base_url: str,
    ts_paths_key: tuple[tuple[str, tuple[str, ...]], ...],
) -> tuple[str, ...]:
    paths_dict = {k: list(v) for k, v in ts_paths_key} if ts_paths_key else {}
    return tuple(_resolve_ts_import_path(caller_file, mod_spec, base_url, paths_dict))


def _match_call_to_target(
    call: _RawCallRecord,
    caller_file: str,
    caller_summary: _FileSummary,
    target: _TargetDescriptor,
    *,
    target_go_package: str = "",
    ts_base_url: str = "",
    ts_paths: dict[str, list[str]] | None = None,
) -> Confidence | None:
    """Resolve whether `call` in `caller_file` invokes `target` using import-aware disambiguation."""
    # Language family compatibility
    if target.language == "python" and caller_summary.language != "python":
        return None
    if target.language == "go" and caller_summary.language != "go":
        return None
    if target.language in {"typescript", "javascript"} and caller_summary.language not in {"typescript", "javascript"}:
        return None

    target_names = {target.name}
    if target.renamed_from:
        target_names.add(target.renamed_from.split(".")[-1])

    # ---- Python Resolution ----
    if target.language == "python":
        target_mod = _py_module_dotted(target.file_path)

        if not target.class_name:
            # Free function target
            if call.callee_kind == "name":
                # 1. Exact imported symbol (including alias `from mod import fn as alias`)
                imp = caller_summary.symbol_imports.get(call.callee_name)
                if imp is not None:
                    mod_resolved = _resolve_py_relative(caller_file, imp[0])
                    if imp[1] in target_names and _py_module_matches(mod_resolved, target_mod):
                        return "exact"
                    # Imported from a DIFFERENT module -> definitely not target
                    return None
                if call.callee_name not in target_names:
                    return None
                # 2. Same file call
                if caller_file == target.file_path:
                    return "exact"
                # 3. Wildcard import from target module
                for wmod in caller_summary.wildcard_imports:
                    if _py_module_matches(_resolve_py_relative(caller_file, wmod), target_mod):
                        return "probable"
                return None

            if call.callee_kind == "attr" and call.callee_name in target_names:
                # Module-qualified call: `mod.foo(...)` or `pkg.mod.foo(...)`
                mod_spec = caller_summary.module_imports.get(call.receiver)
                if mod_spec is not None:
                    mod_resolved = _resolve_py_relative(caller_file, mod_spec)
                    if _py_module_matches(mod_resolved, target_mod):
                        return "exact"
                    return None
                # Chained module import e.g. `import pkg.pricing; pkg.pricing.foo()`
                if _py_module_matches(call.receiver, target_mod):
                    root_pkg = call.receiver.split(".")[0]
                    if root_pkg in caller_summary.module_imports:
                        return "exact"
                return None
            return None

        # Class method target (`target.class_name` non-empty)
        if call.callee_kind != "attr" or call.callee_name not in target_names:
            return None
        # 1. Same class / subclass `self.m()` or `cls.m()`
        if call.receiver in {"self", "cls"}:
            if caller_file == target.file_path and (
                call.caller_class == target.class_name or target.class_name in call.caller_class_bases
            ):
                return "exact"
            if target.class_name in call.caller_class_bases:
                imp = caller_summary.symbol_imports.get(target.class_name)
                if imp is not None and _py_module_matches(_resolve_py_relative(caller_file, imp[0]), target_mod):
                    return "exact"
            return None

        # 2. Direct class or typed instance call: `BillingService.m()` / `svc.m()` where svc: BillingService
        if call.receiver_type == target.class_name or call.receiver == target.class_name:
            if caller_file == target.file_path:
                return "exact"
            imp = caller_summary.symbol_imports.get(target.class_name)
            if imp is not None and _py_module_matches(_resolve_py_relative(caller_file, imp[0]), target_mod):
                return "exact"
            # Module-imported class `mod.BillingService`
            if any(_py_module_matches(_resolve_py_relative(caller_file, m), target_mod) for m in caller_summary.module_imports.values()):
                return "exact"
            return "probable"

        # 3. Caller imports target module/class and invokes `.m()` on an untyped instance
        imports_target = (
            caller_file == target.file_path
            or any(
                _py_module_matches(_resolve_py_relative(caller_file, imp[0]), target_mod)
                for imp in caller_summary.symbol_imports.values()
            )
            or any(
                _py_module_matches(_resolve_py_relative(caller_file, m), target_mod)
                for m in caller_summary.module_imports.values()
            )
        )
        if imports_target:
            return "probable"
        return None

    # ---- TypeScript / JavaScript Resolution ----
    if target.language in {"typescript", "javascript"}:
        target_stem = _ts_file_stem(target.file_path)
        paths_cfg = ts_paths or {}
        paths_key = tuple((k, tuple(v)) for k, v in sorted(paths_cfg.items()))

        def _ts_mod_matches(mod_spec: str) -> bool:
            cands = _resolve_ts_import_path_cached(caller_file, mod_spec, ts_base_url, paths_key)
            return target_stem in cands

        if not target.class_name:
            if call.callee_kind in {"name", "jsx"}:
                imp = caller_summary.symbol_imports.get(call.callee_name)
                if imp is not None:
                    if imp[1] in target_names and _ts_mod_matches(imp[0]):
                        return "exact"
                    return None
                # Default import `import myFn from './pricing'`
                def_mod = caller_summary.default_imports.get(call.callee_name)
                if def_mod is not None and _ts_mod_matches(def_mod):
                    if call.callee_name in target_names or target.name == "default":
                        return "exact"
                    return "probable"
                if call.callee_name in target_names and caller_file == target.file_path:
                    return "exact"
                return None

            if call.callee_kind == "attr" and call.callee_name in target_names:
                mod_spec = caller_summary.module_imports.get(call.receiver)
                if mod_spec is not None and _ts_mod_matches(mod_spec):
                    return "exact"
                return None
            return None

        # TS class method
        if call.callee_kind == "attr" and call.callee_name in target_names:
            if call.receiver == "this" and caller_file == target.file_path and call.caller_class == target.class_name:
                return "exact"
            if call.receiver_type == target.class_name or call.receiver == target.class_name:
                if caller_file == target.file_path:
                    return "exact"
                imp = caller_summary.symbol_imports.get(target.class_name)
                if imp is not None and _ts_mod_matches(imp[0]):
                    return "exact"
                return "probable"
            imports_target = any(_ts_mod_matches(imp[0]) for imp in caller_summary.symbol_imports.values()) or any(
                _ts_mod_matches(m) for m in caller_summary.module_imports.values()
            )
            if imports_target:
                return "probable"
        return None

    # ---- Go Resolution ----
    if target.language == "go":
        target_dir = Path(target.file_path).parent.as_posix()
        caller_dir = Path(caller_file).parent.as_posix()
        same_pkg = caller_dir == target_dir and (
            not target_go_package or not caller_summary.package_name or caller_summary.package_name == target_go_package
        )

        def _go_import_matches(imp_path: str) -> bool:
            norm = imp_path.strip("/")
            if target_dir != "." and (norm == target_dir or norm.endswith(f"/{target_dir}")):
                return True
            if target_go_package and norm.split("/")[-1] == target_go_package:
                return True
            return False

        if not target.class_name:
            if call.callee_kind == "name" and call.callee_name in target_names:
                if same_pkg:
                    return "exact"
                if any(_go_import_matches(w) for w in caller_summary.wildcard_imports):
                    return "probable"
                return None
            if call.callee_kind == "attr" and call.callee_name in target_names:
                imp_path = caller_summary.module_imports.get(call.receiver)
                if imp_path is not None and _go_import_matches(imp_path):
                    return "exact"
                return None
            return None

        # Go method on receiver type
        if call.callee_kind == "attr" and call.callee_name in target_names:
            rtype_tail = call.receiver_type.split(".")[-1] if call.receiver_type else ""
            if rtype_tail == target.class_name:
                if same_pkg or any(_go_import_matches(p) for p in caller_summary.module_imports.values()):
                    return "exact"
                return "probable"
            if same_pkg or any(_go_import_matches(p) for p in caller_summary.module_imports.values()):
                return "probable"
        return None

    return None


# ---------------------------------------------------------------------------
# Caller Seed Harvesting & Blast Radius Tiering
# ---------------------------------------------------------------------------


def _harvest_seed_from_call(
    call: _RawCallRecord,
    caller_file: str,
    target: _TargetDescriptor,
    confidence: Confidence,
) -> CallerSeedCandidate | None:
    """Convert raw call-site literal args and dict key skeletons into a CallerSeedCandidate."""
    params = [
        p
        for p in target.parameters
        if p.kind in {"posonly", "positional", "kwonly"} and p.name not in {"self", "cls"}
    ]
    pos_params = [p for p in params if p.kind in {"posonly", "positional"}]

    kwargs_lits: dict[str, Any] = dict(call.kwargs_literals)
    clean_args_lits: list[Any] = []
    dict_keys_used: dict[str, list[str]] = {}

    for idx, val in enumerate(call.args_literals):
        is_dyn = isinstance(val, dict) and val == {"__dyn__": True}
        param_name = pos_params[idx].name if idx < len(pos_params) else f"arg_{idx}"
        if not is_dyn:
            clean_args_lits.append(val)
            kwargs_lits.setdefault(param_name, val)
        if str(idx) in call.dict_keys_by_arg:
            dict_keys_used[param_name] = list(call.dict_keys_by_arg[str(idx)])

    for k, keys in call.dict_keys_by_arg.items():
        if not k.isdigit():
            dict_keys_used[k] = list(keys)

    if not kwargs_lits and not dict_keys_used and not clean_args_lits:
        return None

    return CallerSeedCandidate(
        target_symbol=target.qualname,
        caller_file=caller_file,
        call_line=call.call_line,
        kwargs_literals=kwargs_lits,
        dict_keys_used=dict_keys_used,
        args_literals=clean_args_lits,
        confidence=confidence,
    )


def _compute_blast_tier(
    target_file: str,
    direct_callers: list[CallerUsageSite],
    transitive_callers_2hop: list[CallerUsageSite],
    escalated_entrypoints: list[CallerUsageSite],
) -> tuple[BlastTier, float]:
    if escalated_entrypoints:
        return "PUBLIC_CRITICAL", 1.4
    all_callers = direct_callers + transitive_callers_2hop
    if not all_callers:
        return "ISOLATED", 1.0
    other_files = sorted({c.caller_file for c in all_callers if c.caller_file != target_file})
    if not other_files:
        return "LOCAL", 1.08
    target_parent = Path(target_file).parent.as_posix()
    cross_dir = any(Path(f).parent.as_posix() != target_parent for f in other_files)
    other_2hop = [c for c in transitive_callers_2hop if c.caller_file != target_file]
    if len(other_files) >= 2 or cross_dir or other_2hop:
        return "CROSS_FILE", 1.25
    return "MODULE", 1.15


# ---------------------------------------------------------------------------
# Public Entry Point 1: build_blast_radius
# ---------------------------------------------------------------------------


def build_blast_radius(
    repo_root_or_dir: Path | str,
    changed_symbols: list[ChangedFunction],
    touched_files: set[str] | list[str] | None = None,
    *,
    git_ref: str | None = None,
    cache_path: Path | str | None = None,
    max_caller_files: int = 200,
    include_tests: bool = True,
    deadline_monotonic: float | None = None,
) -> dict[str, BlastRadiusInfo]:
    """Build 2-hop cross-file blast radius and harvest production caller seeds.

    Args:
        repo_root_or_dir: Git repository root OR materialized snapshot directory.
        changed_symbols: List of ChangedFunction objects (non-test symbols analyzed).
        touched_files: Relative POSIX paths modified in this PR (used to flag `touched_in_pr`).
        git_ref: Optional Git ref (e.g. `"HEAD"`) to query via `git grep` + `git cat-file --batch`.
        cache_path: Optional SQLite path for SHA-1 incremental per-file summary caching.
        max_caller_files: Hard cap on candidate files parsed per hop to keep latency bounded.
        include_tests: When True, populate `linked_test_files` for test callers.
        deadline_monotonic: Optional `time.monotonic()` deadline; stops gracefully when exceeded.

    Returns:
        Mapping of `f"{cf.module_path}::{cf.qualname}"` -> `BlastRadiusInfo`.
    """
    root = Path(repo_root_or_dir).resolve()
    touched_norm = {
        p.replace("\\", "/")
        for p in (touched_files if touched_files is not None else [cf.module_path for cf in changed_symbols])
    }

    def _deadline_exceeded() -> bool:
        return deadline_monotonic is not None and time.monotonic() >= deadline_monotonic

    def _remaining_sec(default_sec: float) -> float:
        if deadline_monotonic is None:
            return default_sec
        return max(0.25, min(default_sec, deadline_monotonic - time.monotonic()))

    targets: list[_TargetDescriptor] = []
    for cf in changed_symbols:
        if cf.is_test:
            continue
        snap = cf.after or cf.before
        cls_name = cf.qualname.rsplit(".", 1)[0] if "." in cf.qualname else ""
        params = tuple(snap.parameters) if snap is not None else ()
        targets.append(
            _TargetDescriptor(
                key=f"{cf.module_path}::{cf.qualname}",
                file_path=cf.module_path.replace("\\", "/"),
                qualname=cf.qualname,
                name=cf.name,
                class_name=cls_name,
                language=cf.language,
                renamed_from=cf.renamed_from,
                parameters=params,
            )
        )

    if not targets:
        return {}

    ts_base_url, ts_paths = _load_tsconfig_paths(root)
    ts_paths_key = tuple((k, tuple(v)) for k, v in sorted(ts_paths.items()))
    use_git = _is_git_repo(root)
    mem_bytes: dict[str, bytes] = {}
    mem_summaries: dict[tuple[str, str], _FileSummary] = {}
    sqlite_cache = CallGraphCache(cache_path) if cache_path is not None else None

    def _load_file_bytes(rel_list: list[str]) -> dict[str, bytes]:
        missing = [r for r in rel_list if r not in mem_bytes]
        if not missing:
            return {r: mem_bytes[r] for r in rel_list if r in mem_bytes}
        if _deadline_exceeded():
            return {r: mem_bytes[r] for r in rel_list if r in mem_bytes}
        if use_git and git_ref is not None:
            fetched = _git_batch_read_files(
                root, git_ref, missing, timeout_sec=_remaining_sec(15.0)
            )
            mem_bytes.update(fetched)
        else:
            for r in missing:
                if _deadline_exceeded():
                    break
                fp = root / r
                try:
                    if fp.is_file() and fp.stat().st_size <= _MAX_FILE_BYTES:
                        mem_bytes[r] = fp.read_bytes()
                except OSError:
                    continue
        return {r: mem_bytes[r] for r in rel_list if r in mem_bytes}

    def _get_summary(
        rel: str,
        *,
        relevant_names: frozenset[str] | None = None,
        hop_tag: str = "full",
        target_py_mods: frozenset[str] | None = None,
        target_py_classes: frozenset[str] | None = None,
        target_ts_stems: frozenset[str] | None = None,
        target_ts_classes: frozenset[str] | None = None,
        target_files: set[str] | None = None,
    ) -> _FileSummary | None:
        eff_tag = "full" if sqlite_cache is not None or relevant_names is None else hop_tag
        cache_key = (rel, eff_tag)
        if cache_key in mem_summaries:
            return mem_summaries[cache_key]
        if ("full" != eff_tag) and (rel, "full") in mem_summaries:
            return mem_summaries[(rel, "full")]
        if _deadline_exceeded():
            return None
        lang = _detect_language(rel)
        if lang is None:
            return None
        raw = mem_bytes.get(rel)
        if raw is None:
            _load_file_bytes([rel])
            raw = mem_bytes.get(rel)
        if raw is None or _is_minified_or_bundle_js(rel, raw):
            return None
        sha1 = hashlib.sha1(raw.replace(b"\r\n", b"\n")).hexdigest()
        if sqlite_cache is not None:
            cached_sum = sqlite_cache.get(sha1, lang)
            if cached_sum is not None:
                mem_summaries[(rel, "full")] = cached_sum
                return cached_sum
        eff_relevant = None if sqlite_cache is not None else relevant_names
        is_tgt_file = True if (sqlite_cache is not None or target_files is None) else (rel in target_files)
        text = raw.decode("utf-8-sig", errors="replace")
        if lang == "python":
            summary = _analyze_python_source(
                text,
                relevant_names=eff_relevant,
                target_modules=None if sqlite_cache is not None else target_py_mods,
                target_classes=None if sqlite_cache is not None else target_py_classes,
                caller_file=rel,
                is_target_file=is_tgt_file,
            )
        elif lang in {"typescript", "javascript"}:
            summary = _analyze_ts_js_source(
                text,
                rel,
                lang,
                relevant_names=eff_relevant,
                target_ts_stems=None if sqlite_cache is not None else target_ts_stems,
                target_classes=None if sqlite_cache is not None else target_ts_classes,
                ts_base_url=ts_base_url,
                ts_paths_key=ts_paths_key,
                is_target_file=is_tgt_file,
            )
        elif lang == "go":
            summary = _analyze_go_source(text)
        else:
            return None
        mem_summaries[cache_key] = summary
        if sqlite_cache is not None:
            sqlite_cache.put(sha1, lang, summary)
        return summary

    def _discover_candidates_for_descriptors(
        desc_list: list[_TargetDescriptor],
    ) -> list[str]:
        """Discover candidate caller files partitioned strictly by language family (zero cross-language waste)."""
        if _deadline_exceeded() or not desc_list:
            return []
        by_family: dict[str, tuple[list[str], set[str], tuple[str, ...]]] = {
            "python": ([], set(), ("*.py",)),
            "ts_js": ([], set(), ("*.ts", "*.tsx", "*.js", "*.jsx", "*.mjs", "*.cjs")),
            "go": ([], set(), ("*.go",)),
        }
        for d in desc_list:
            fam = "python" if d.language == "python" else ("go" if d.language == "go" else "ts_js")
            syms, files_set, _ = by_family[fam]
            files_set.add(d.file_path)
            if d.name and d.name != "__init__":
                if d.class_name and len(d.name) <= 2:
                    # Short 1-2 char method names (e.g. `I18n.t`) match almost every file as bare words;
                    # any cross-file caller must reference the class name or import the target module stem.
                    syms.append(d.class_name)
                    stem_name = Path(d.file_path).stem
                    if len(stem_name) >= 3 and stem_name != "index":
                        syms.append(stem_name)
                else:
                    syms.append(d.name)
            if d.renamed_from:
                rn = d.renamed_from.split(".")[-1]
                if rn:
                    if d.class_name and len(rn) <= 2:
                        syms.append(d.class_name)
                    else:
                        syms.append(rn)
            if fam == "ts_js" and d.name == "default":
                stem_name = Path(d.file_path).stem
                if len(stem_name) >= 3 and stem_name != "index":
                    syms.append(stem_name)

        active_fams = [
            (fam, syms, always_set, globs)
            for fam, (syms, always_set, globs) in by_family.items()
            if always_set
        ]
        git_results: dict[str, list[str] | None] = {}
        if use_git and not _deadline_exceeded():
            grep_jobs = [(fam, syms, globs) for fam, syms, _, globs in active_fams if syms]
            if len(grep_jobs) > 1:
                with ThreadPoolExecutor(max_workers=len(grep_jobs)) as pool:
                    futs = {
                        fam: pool.submit(
                            _git_grep_candidate_files,
                            root,
                            syms,
                            git_ref=git_ref,
                            max_files=max_caller_files,
                            timeout_sec=_remaining_sec(10.0),
                            ext_globs=globs,
                        )
                        for fam, syms, globs in grep_jobs
                    }
                    for fam, fut in futs.items():
                        git_results[fam] = fut.result()
            elif len(grep_jobs) == 1:
                fam, syms, globs = grep_jobs[0]
                git_results[fam] = _git_grep_candidate_files(
                    root,
                    syms,
                    git_ref=git_ref,
                    max_files=max_caller_files,
                    timeout_sec=_remaining_sec(10.0),
                    ext_globs=globs,
                )

        all_filtered: list[str] = []
        seen_all: set[str] = set()
        for fam, syms, always_set, globs in active_fams:
            if _deadline_exceeded():
                continue
            fam_exts = (
                {".py"}
                if fam == "python"
                else ({".go"} if fam == "go" else _TS_JS_EXTENSIONS)
            )
            found: list[str] | None = git_results.get(fam) if use_git and syms else None
            if found is None:
                found, preloaded = _dir_prefilter_candidate_files(
                    root,
                    syms,
                    max_files=max_caller_files,
                    file_cache=mem_bytes,
                    deadline_monotonic=deadline_monotonic,
                )
                mem_bytes.update(preloaded)
                found = [r for r in found if Path(r).suffix.lower() in fam_exts]
            merged = list(dict.fromkeys([*always_set, *found]))[: max_caller_files + len(always_set)]
            _load_file_bytes(merged)
            prefilter_re = _build_word_prefilter_re(syms)
            for rel in merged:
                if rel in seen_all:
                    continue
                raw = mem_bytes.get(rel)
                if raw is None or _is_minified_or_bundle_js(rel, raw):
                    continue
                if rel in always_set or (prefilter_re is not None and prefilter_re.search(raw)):
                    seen_all.add(rel)
                    all_filtered.append(rel)
        return all_filtered

    def _index_descriptors(
        desc_list: list[_TargetDescriptor],
    ) -> tuple[dict[str, list[_TargetDescriptor]], list[_TargetDescriptor]]:
        by_name: dict[str, list[_TargetDescriptor]] = {}
        ts_defaults: list[_TargetDescriptor] = []
        for desc in desc_list:
            by_name.setdefault(desc.name, []).append(desc)
            if desc.renamed_from:
                rn = desc.renamed_from.split(".")[-1]
                if rn and rn != desc.name:
                    by_name.setdefault(rn, []).append(desc)
            if desc.language in {"typescript", "javascript"} and not desc.class_name:
                ts_defaults.append(desc)
        return by_name, ts_defaults

    def _candidate_targets_for_call(
        call: _RawCallRecord,
        summary: _FileSummary,
        by_name: dict[str, list[_TargetDescriptor]],
        ts_defaults: list[_TargetDescriptor],
    ) -> list[_TargetDescriptor]:
        cands: list[_TargetDescriptor] = []
        seen_keys: set[str] = set()

        def _add_list(items: list[_TargetDescriptor] | None) -> None:
            if not items:
                return
            for item in items:
                if item.key not in seen_keys:
                    seen_keys.add(item.key)
                    cands.append(item)

        _add_list(by_name.get(call.callee_name))
        if call.callee_kind in {"name", "jsx"}:
            imp = summary.symbol_imports.get(call.callee_name)
            if imp is not None and imp[1] != call.callee_name:
                _add_list(by_name.get(imp[1]))
            if summary.language in {"typescript", "javascript"} and call.callee_name in summary.default_imports:
                _add_list(ts_defaults)
        return cands

    try:
        # Resolve Go package names for Go targets
        go_target_files = {t.file_path for t in targets if t.language == "go"}
        go_pkg_by_file: dict[str, str] = {}
        if go_target_files and not _deadline_exceeded():
            _load_file_bytes(sorted(go_target_files))
            for gf in go_target_files:
                if _deadline_exceeded():
                    break
                gs = _get_summary(gf)
                if gs is not None:
                    go_pkg_by_file[gf] = gs.package_name

        # ---- HOP 1: Direct callers ----
        hop1_name_set: set[str] = set()
        for t in targets:
            hop1_name_set.add(t.name)
            if t.renamed_from:
                hop1_name_set.add(t.renamed_from.split(".")[-1])

        hop1_files = _discover_candidates_for_descriptors(targets)
        hop1_relevant = frozenset(hop1_name_set)
        hop1_target_files = {t.file_path for t in targets}
        hop1_py_mods = frozenset(_py_module_dotted(t.file_path) for t in targets if t.language == "python")
        hop1_py_classes = frozenset(t.class_name for t in targets if t.language == "python" and t.class_name)
        hop1_ts_stems = frozenset(
            _ts_file_stem(t.file_path) for t in targets if t.language in {"typescript", "javascript"}
        )
        hop1_ts_classes = frozenset(
            t.class_name for t in targets if t.language in {"typescript", "javascript"} and t.class_name
        )
        targets_by_name, ts_default_targets = _index_descriptors(targets)

        direct_by_key: dict[str, list[CallerUsageSite]] = {t.key: [] for t in targets}
        linked_tests_by_key: dict[str, set[str]] = {t.key: set() for t in targets}
        seeds_by_key: dict[str, list[CallerSeedCandidate]] = {t.key: [] for t in targets}
        hop1_parent_targets: dict[str, list[tuple[str, str, str]]] = {t.key: [] for t in targets}

        for rel in hop1_files:
            if _deadline_exceeded():
                break
            summary = _get_summary(
                rel,
                relevant_names=hop1_relevant,
                hop_tag="hop1",
                target_py_mods=hop1_py_mods,
                target_py_classes=hop1_py_classes,
                target_ts_stems=hop1_ts_stems,
                target_ts_classes=hop1_ts_classes,
                target_files=hop1_target_files,
            )
            if summary is None:
                continue
            file_is_test = is_test_path(rel)
            if file_is_test and not include_tests:
                continue
            is_touched = rel in touched_norm

            seen_sites_by_target: dict[str, set[tuple[str, str, int]]] = {}
            for call in summary.calls:
                cand_targets = _candidate_targets_for_call(call, summary, targets_by_name, ts_default_targets)
                if not cand_targets:
                    continue
                for t in cand_targets:
                    # Skip self-recursive calls to the exact same function
                    if rel == t.file_path and call.caller_symbol == t.qualname:
                        continue
                    conf = _match_call_to_target(
                        call,
                        rel,
                        summary,
                        t,
                        target_go_package=go_pkg_by_file.get(t.file_path, ""),
                        ts_base_url=ts_base_url,
                        ts_paths=ts_paths,
                    )
                    if conf not in {"exact", "probable"}:
                        continue
                    if file_is_test:
                        linked_tests_by_key[t.key].add(rel)
                        continue

                    seen_sites = seen_sites_by_target.setdefault(t.key, set())
                    site_id = (rel, call.caller_symbol, call.call_line)
                    if site_id in seen_sites:
                        continue
                    seen_sites.add(site_id)

                    site = CallerUsageSite(
                        caller_file=rel,
                        caller_symbol=call.caller_symbol,
                        call_line=call.call_line,
                        touched_in_pr=is_touched,
                        confidence=conf,
                        usage_ops=list(call.usage_ops),
                        caught_exceptions=list(call.caught_exceptions),
                        is_entrypoint=call.is_entrypoint,
                        entrypoint_kind=call.entrypoint_kind,
                        call_positional_count=call.call_positional_count,
                        call_keyword_names=list(call.call_keyword_names),
                        has_star_args=call.has_star_args,
                        has_kw_star_args=call.has_kw_star_args,
                        call_snippet=call.call_snippet,
                        result_var=call.result_var,
                    )
                    direct_by_key[t.key].append(site)

                    seed = _harvest_seed_from_call(call, rel, t, conf)
                    if seed is not None:
                        seeds_by_key[t.key].append(seed)

                    if call.caller_symbol != "<module>" and "@" not in call.caller_symbol:
                        hop1_parent_targets[t.key].append((rel, call.caller_symbol, summary.language))

        # ---- HOP 2: Transitive callers of direct callers ----
        hop2_descriptors: dict[tuple[str, str], _TargetDescriptor] = {}
        for t in targets:
            for h1_file, h1_sym, h1_lang in hop1_parent_targets[t.key]:
                dk = (h1_file, h1_sym)
                if dk in hop2_descriptors:
                    continue
                h1_cls = h1_sym.rsplit(".", 1)[0] if "." in h1_sym else ""
                h1_name = h1_sym.rsplit(".", 1)[-1]
                hop2_descriptors[dk] = _TargetDescriptor(
                    key=f"{h1_file}::{h1_sym}",
                    file_path=h1_file,
                    qualname=h1_sym,
                    name=h1_name,
                    class_name=h1_cls,
                    language=h1_lang,
                )

        transitive_by_key: dict[str, list[CallerUsageSite]] = {t.key: [] for t in targets}
        if hop2_descriptors and not _deadline_exceeded():
            hop2_list = list(hop2_descriptors.values())
            hop2_files = _discover_candidates_for_descriptors(hop2_list)

            # Precompute Go package names for hop2 descriptors if needed
            for d in hop2_list:
                if _deadline_exceeded():
                    break
                if d.language == "go" and d.file_path not in go_pkg_by_file:
                    gs = _get_summary(d.file_path)
                    if gs is not None:
                        go_pkg_by_file[d.file_path] = gs.package_name

            hop2_relevant = frozenset(d.name for d in hop2_list if d.name and d.name != "__init__")
            hop2_target_files = {d.file_path for d in hop2_list}
            hop2_py_mods = frozenset(_py_module_dotted(d.file_path) for d in hop2_list if d.language == "python")
            hop2_py_classes = frozenset(d.class_name for d in hop2_list if d.language == "python" and d.class_name)
            hop2_ts_stems = frozenset(
                _ts_file_stem(d.file_path) for d in hop2_list if d.language in {"typescript", "javascript"}
            )
            hop2_ts_classes = frozenset(
                d.class_name for d in hop2_list if d.language in {"typescript", "javascript"} and d.class_name
            )
            hop2_by_name, hop2_ts_defaults = _index_descriptors(hop2_list)
            dk_by_key = {d.key: dk for dk, d in hop2_descriptors.items()}

            # Map (h1_file, h1_sym) -> list of 2nd-hop CallerUsageSite and linked tests
            hop2_callers_map: dict[tuple[str, str], list[CallerUsageSite]] = {dk: [] for dk in hop2_descriptors}
            hop2_tests_map: dict[tuple[str, str], set[str]] = {dk: set() for dk in hop2_descriptors}

            for rel in hop2_files:
                if _deadline_exceeded():
                    break
                summary = _get_summary(
                    rel,
                    relevant_names=hop2_relevant,
                    hop_tag="hop2",
                    target_py_mods=hop2_py_mods,
                    target_py_classes=hop2_py_classes,
                    target_ts_stems=hop2_ts_stems,
                    target_ts_classes=hop2_ts_classes,
                    target_files=hop2_target_files,
                )
                if summary is None:
                    continue
                file_is_test = is_test_path(rel)
                if file_is_test and not include_tests:
                    continue
                is_touched = rel in touched_norm

                seen_h2_by_dk: dict[tuple[str, str], set[tuple[str, str, int]]] = {}
                for call in summary.calls:
                    cand_h1 = _candidate_targets_for_call(call, summary, hop2_by_name, hop2_ts_defaults)
                    if not cand_h1:
                        continue
                    for h1_desc in cand_h1:
                        if rel == h1_desc.file_path and call.caller_symbol == h1_desc.qualname:
                            continue
                        conf = _match_call_to_target(
                            call,
                            rel,
                            summary,
                            h1_desc,
                            target_go_package=go_pkg_by_file.get(h1_desc.file_path, ""),
                            ts_base_url=ts_base_url,
                            ts_paths=ts_paths,
                        )
                        if conf not in {"exact", "probable"}:
                            continue
                        dk = dk_by_key[h1_desc.key]
                        if file_is_test:
                            hop2_tests_map[dk].add(rel)
                            continue
                        seen_h2 = seen_h2_by_dk.setdefault(dk, set())
                        sid = (rel, call.caller_symbol, call.call_line)
                        if sid in seen_h2:
                            continue
                        seen_h2.add(sid)
                        hop2_callers_map[dk].append(
                            CallerUsageSite(
                                caller_file=rel,
                                caller_symbol=call.caller_symbol,
                                call_line=call.call_line,
                                touched_in_pr=is_touched,
                                confidence=conf,
                                usage_ops=list(call.usage_ops),
                                caught_exceptions=list(call.caught_exceptions),
                                is_entrypoint=call.is_entrypoint,
                                entrypoint_kind=call.entrypoint_kind,
                                call_positional_count=call.call_positional_count,
                                call_keyword_names=list(call.call_keyword_names),
                                has_star_args=call.has_star_args,
                                has_kw_star_args=call.has_kw_star_args,
                                call_snippet=call.call_snippet,
                                result_var=call.result_var,
                            )
                        )

            for t in targets:
                direct_ids = {(c.caller_file, c.caller_symbol, c.call_line) for c in direct_by_key[t.key]}
                seen_t2: set[tuple[str, str, int]] = set()
                for h1_file, h1_sym, _ in hop1_parent_targets[t.key]:
                    dk = (h1_file, h1_sym)
                    linked_tests_by_key[t.key].update(hop2_tests_map.get(dk, ()))
                    for site in hop2_callers_map.get(dk, ()):
                        sid = (site.caller_file, site.caller_symbol, site.call_line)
                        if sid in direct_ids or sid in seen_t2:
                            continue
                        if site.caller_file == t.file_path and site.caller_symbol == t.qualname:
                            continue
                        seen_t2.add(sid)
                        transitive_by_key[t.key].append(site)

        # ---- Assemble BlastRadiusInfo per target ----
        results: dict[str, BlastRadiusInfo] = {}
        for t in targets:
            direct = sorted(direct_by_key[t.key], key=lambda c: (c.caller_file, c.call_line, c.caller_symbol))
            trans = sorted(transitive_by_key[t.key], key=lambda c: (c.caller_file, c.call_line, c.caller_symbol))
            untouched = [c for c in direct if not c.touched_in_pr]

            ep_seen: set[tuple[str, str, int]] = set()
            escalated: list[CallerUsageSite] = []
            for c in [*direct, *trans]:
                if c.is_entrypoint:
                    ek = (c.caller_file, c.caller_symbol, c.call_line)
                    if ek not in ep_seen:
                        ep_seen.add(ek)
                        escalated.append(c)

            impacted = sorted({c.caller_file for c in [*direct, *trans]})
            tier, mult = _compute_blast_tier(t.file_path, direct, trans, escalated)

            results[t.key] = BlastRadiusInfo(
                symbol_key=t.key,
                direct_callers=direct,
                transitive_callers_2hop=trans,
                impacted_files=impacted,
                untouched_callers=untouched,
                linked_test_files=sorted(linked_tests_by_key[t.key]),
                escalated_entrypoints=escalated,
                blast_tier=tier,
                blast_multiplier=mult,
                caller_seeds=seeds_by_key[t.key],
            )
        return results
    finally:
        if sqlite_cache is not None:
            sqlite_cache.close()


# ---------------------------------------------------------------------------
# Public Entry Point 2: PA011 Static + Dynamic-Static Fusion Contract Breaks
# ---------------------------------------------------------------------------

_EXC_PARENT_MAP: dict[str, tuple[str, ...]] = {
    "KeyError": ("LookupError", "Exception", "BaseException"),
    "IndexError": ("LookupError", "Exception", "BaseException"),
    "ZeroDivisionError": ("ArithmeticError", "Exception", "BaseException"),
    "OverflowError": ("ArithmeticError", "Exception", "BaseException"),
    "FloatingPointError": ("ArithmeticError", "Exception", "BaseException"),
    "FileNotFoundError": ("OSError", "IOError", "Exception", "BaseException"),
    "PermissionError": ("OSError", "IOError", "Exception", "BaseException"),
    "IsADirectoryError": ("OSError", "IOError", "Exception", "BaseException"),
    "NotADirectoryError": ("OSError", "IOError", "Exception", "BaseException"),
    "FileExistsError": ("OSError", "IOError", "Exception", "BaseException"),
    "TimeoutError": ("OSError", "Exception", "BaseException"),
    "ConnectionError": ("OSError", "Exception", "BaseException"),
    "ConnectionRefusedError": ("ConnectionError", "OSError", "Exception", "BaseException"),
    "ConnectionResetError": ("ConnectionError", "OSError", "Exception", "BaseException"),
    "BrokenPipeError": ("ConnectionError", "OSError", "Exception", "BaseException"),
    "UnicodeDecodeError": ("UnicodeError", "ValueError", "Exception", "BaseException"),
    "UnicodeEncodeError": ("UnicodeError", "ValueError", "Exception", "BaseException"),
    "JSONDecodeError": ("ValueError", "Exception", "BaseException"),
    "ModuleNotFoundError": ("ImportError", "Exception", "BaseException"),
    "RecursionError": ("RuntimeError", "Exception", "BaseException"),
    "NotImplementedError": ("RuntimeError", "Exception", "BaseException"),
    "KeyboardInterrupt": ("BaseException",),
    "SystemExit": ("BaseException",),
    "GeneratorExit": ("BaseException",),
}

_NUMERIC_TYPES = frozenset({"int", "float", "Decimal", "complex", "number", "bigint"})
_NONE_TYPES = frozenset({"NoneType", "null", "undefined"})
_NON_ITERABLE_TYPES = frozenset({"int", "float", "bool", "Decimal", "number", "boolean", "NoneType", "null", "undefined"})
_NON_SUBSCRIPTABLE_TYPES = frozenset({"int", "float", "bool", "Decimal", "number", "boolean", "set", "frozenset", "NoneType", "null", "undefined"})
_PRIMITIVE_ATTR_POOR_TYPES = frozenset({"int", "float", "bool", "str", "list", "dict", "tuple", "set", "number", "string", "boolean"})


def _exception_is_caught(exc_type: str, caught_list: list[str]) -> bool:
    if not caught_list:
        return False
    tail = exc_type.split(".")[-1]
    caught_set = set(caught_list) | {c.split(".")[-1] for c in caught_list}
    if exc_type in caught_set or tail in caught_set:
        return True
    if "BaseException" in caught_set:
        return True
    parents = _EXC_PARENT_MAP.get(tail)
    if parents is not None:
        return any(p in caught_set for p in parents)
    # Any non-BaseException-direct standard exception is caught by `Exception` (Python) or `Error` (JS/TS)
    if "Exception" in caught_set or "Error" in caught_set:
        return True
    return False


def _effective_params(params: list[ParameterSpec]) -> list[ParameterSpec]:
    return [p for p in params if p.name not in {"self", "cls"}]


def _check_static_signature_breaks(
    cf: ChangedFunction,
    callers: list[CallerUsageSite],
) -> list[CrossFileBreakFinding]:
    if cf.before is None or cf.after is None or not callers:
        return []
    b_params = _effective_params(cf.before.parameters)
    a_params = _effective_params(cf.after.parameters)
    if not b_params and not a_params:
        return []

    a_has_vararg = any(p.kind == "vararg" for p in a_params)
    a_has_varkw = any(p.kind == "varkw" for p in a_params)

    b_pos = [p for p in b_params if p.kind in {"posonly", "positional"}]
    a_pos = [p for p in a_params if p.kind in {"posonly", "positional"}]
    b_by_name = {p.name: p for p in b_params if p.kind not in {"vararg", "varkw"}}
    a_by_name = {p.name: p for p in a_params if p.kind not in {"vararg", "varkw"}}

    removed_names = [n for n in b_by_name if n not in a_by_name]
    added_required = [
        p for p in a_params if p.name not in b_by_name and not p.has_default and p.kind not in {"vararg", "varkw"}
    ]
    a_pos_index = {p.name: i for i, p in enumerate(a_pos)}
    b_pos_index = {p.name: i for i, p in enumerate(b_pos)}

    # Detect positional parameter reordering / shifting / positional->kwonly demotion
    shifted_pos_params: list[tuple[str, int, int | None]] = []  # (name, old_idx, new_idx_or_None_if_kwonly)
    for name, old_idx in b_pos_index.items():
        if name in a_pos_index:
            new_idx = a_pos_index[name]
            if new_idx != old_idx:
                shifted_pos_params.append((name, old_idx, new_idx))
        elif name in a_by_name and a_by_name[name].kind == "kwonly":
            shifted_pos_params.append((name, old_idx, None))

    findings: list[CrossFileBreakFinding] = []
    for caller in callers:
        # 1. Removed parameter still passed by keyword
        if not a_has_varkw:
            for rname in removed_names:
                if rname in caller.call_keyword_names:
                    findings.append(
                        CrossFileBreakFinding(
                            rule_id="PA011",
                            target_symbol=cf.qualname,
                            caller_file=caller.caller_file,
                            caller_symbol=caller.caller_symbol,
                            call_line=caller.call_line,
                            break_kind="signature_param_removed",
                            message=(
                                f"Removed parameter `{rname}` of `{cf.qualname}` breaks untouched caller "
                                f"`{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                            ),
                            evidence=f"caller passes `{rname}=...` in `{caller.call_snippet}`",
                            severity="high",
                            weight=26,
                        )
                    )

        # 2. Too many positional arguments after parameter removal
        if not a_has_vararg and not caller.has_star_args and len(a_pos) < len(b_pos):
            if caller.call_positional_count > len(a_pos):
                findings.append(
                    CrossFileBreakFinding(
                        rule_id="PA011",
                        target_symbol=cf.qualname,
                        caller_file=caller.caller_file,
                        caller_symbol=caller.caller_symbol,
                        call_line=caller.call_line,
                        break_kind="signature_arity_mismatch",
                        message=(
                            f"Reduced positional arity of `{cf.qualname}` ({len(b_pos)} -> {len(a_pos)}) "
                            f"breaks `{caller.caller_symbol}` passing {caller.call_positional_count} positional arg(s)"
                        ),
                        evidence=f"call site `{caller.call_snippet}` at {caller.caller_file}:{caller.call_line}",
                        severity="high",
                        weight=26,
                    )
                )

        # 3. Newly added required parameter (no default) missing at caller
        if not caller.has_star_args and not caller.has_kw_star_args:
            for req_p in added_required:
                supplied_kw = req_p.name in caller.call_keyword_names
                if req_p.kind == "kwonly":
                    missing = not supplied_kw
                else:
                    req_idx = a_pos_index.get(req_p.name, len(a_pos))
                    missing = (not supplied_kw) and (caller.call_positional_count <= req_idx)
                if missing:
                    findings.append(
                        CrossFileBreakFinding(
                            rule_id="PA011",
                            target_symbol=cf.qualname,
                            caller_file=caller.caller_file,
                            caller_symbol=caller.caller_symbol,
                            call_line=caller.call_line,
                            break_kind="signature_required_param_added",
                            message=(
                                f"New required parameter `{req_p.name}` on `{cf.qualname}` breaks untouched caller "
                                f"`{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                            ),
                            evidence=f"missing `{req_p.name}` in `{caller.call_snippet}`",
                            severity="high",
                            weight=26,
                        )
                    )

        # 4. Positional parameter reordered / shifted / turned kwonly while caller passes positionally
        if caller.call_positional_count > 0 and not caller.has_star_args:
            for pname, old_idx, new_idx in shifted_pos_params:
                if caller.call_positional_count > old_idx and pname not in caller.call_keyword_names:
                    detail = (
                        f"moved from positional #{old_idx} to keyword-only"
                        if new_idx is None
                        else f"shifted from positional #{old_idx} to #{new_idx}"
                    )
                    findings.append(
                        CrossFileBreakFinding(
                            rule_id="PA011",
                            target_symbol=cf.qualname,
                            caller_file=caller.caller_file,
                            caller_symbol=caller.caller_symbol,
                            call_line=caller.call_line,
                            break_kind="signature_positional_mismatch",
                            message=(
                                f"Positional parameter `{pname}` of `{cf.qualname}` {detail}, "
                                f"breaking positional call in `{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                            ),
                            evidence=f"caller passes {caller.call_positional_count} positional arg(s): `{caller.call_snippet}`",
                            severity="high",
                            weight=26,
                        )
                    )
                    break  # One positional-shift finding per call site is sufficient

    return findings


def _is_plain_json_dict(val: Any) -> bool:
    return isinstance(val, dict) and "__py__" not in val and "__js__" not in val and "__repr__" not in val


def _check_dynamic_static_breaks(
    cf: ChangedFunction,
    callers: list[CallerUsageSite],
    deltas: list[ExecutionDelta],
) -> list[CrossFileBreakFinding]:
    findings: list[CrossFileBreakFinding] = []
    if not callers or not deltas:
        return findings

    for delta in deltas:
        if not delta.diverged:
            continue
        b_out = delta.before
        a_out = delta.after

        # --- Channel 2a: Return drifted to None/null/undefined ---
        after_is_none = a_out.status == "ok" and (
            a_out.return_type in _NONE_TYPES or a_out.return_repr in {"None", "null", "undefined"}
        )
        before_was_non_none = (
            b_out.status == "ok"
            and b_out.return_type not in _NONE_TYPES
            and b_out.return_repr not in {"None", "null", "undefined"}
        ) or delta.delta_kind == "exception_swallowed"

        if after_is_none and before_was_non_none:
            for caller in callers:
                unsafe_ops = [op for op in caller.usage_ops if op != "NO_NONE_GUARD"]
                if "NO_NONE_GUARD" in caller.usage_ops and unsafe_ops:
                    findings.append(
                        CrossFileBreakFinding(
                            rule_id="PA011",
                            target_symbol=cf.qualname,
                            caller_file=caller.caller_file,
                            caller_symbol=caller.caller_symbol,
                            call_line=caller.call_line,
                            break_kind="return_none_unguarded",
                            message=(
                                f"Return drift ({b_out.return_type or b_out.status} -> {a_out.return_type or 'None'}) "
                                f"on `{cf.qualname}` will crash unguarded caller `{caller.caller_symbol}` "
                                f"at `{caller.caller_file}:{caller.call_line}`"
                            ),
                            evidence=(
                                f"witness `{delta.inputs_repr}` returns {a_out.return_repr}; "
                                f"caller consumes via {', '.join(unsafe_ops)} with NO_NONE_GUARD"
                            ),
                            severity="high",
                            weight=28,
                        )
                    )

        # --- Channel 2b: Dict/Object return missing keys consumed by caller ---
        if a_out.status == "ok" and _is_plain_json_dict(a_out.return_json):
            after_keys = set(a_out.return_json.keys())
            before_keys = set(b_out.return_json.keys()) if (b_out.status == "ok" and _is_plain_json_dict(b_out.return_json)) else None
            missing_keys = (before_keys - after_keys) if before_keys is not None else None

            for caller in callers:
                consumed_keys: list[str] = []
                for op in caller.usage_ops:
                    if op.startswith("SUBSCRIPT_KEY:"):
                        consumed_keys.append(op.split(":", 1)[1])
                    elif cf.language in {"typescript", "javascript"} and op.startswith("ATTR_ACCESS:"):
                        consumed_keys.append(op.split(":", 1)[1])
                for ck in consumed_keys:
                    key_broken = (missing_keys is not None and ck in missing_keys) or (
                        missing_keys is None and delta.delta_kind == "exception_swallowed" and ck not in after_keys
                    )
                    if key_broken:
                        findings.append(
                            CrossFileBreakFinding(
                                rule_id="PA011",
                                target_symbol=cf.qualname,
                                caller_file=caller.caller_file,
                                caller_symbol=caller.caller_symbol,
                                call_line=caller.call_line,
                                break_kind="missing_dict_key",
                                message=(
                                    f"Dict/object key `{ck}` dropped from `{cf.qualname}` return value, "
                                    f"breaking `{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                                ),
                                evidence=(
                                    f"witness `{delta.inputs_repr}` returned keys {sorted(after_keys)} "
                                    f"(missing `{ck}` accessed by caller)"
                                ),
                                severity="high",
                                weight=26,
                            )
                        )

        # --- Channel 2c: Incompatible return type drift or unpack arity mismatch ---
        if a_out.status == "ok" and not after_is_none:
            b_type = b_out.return_type or ""
            a_type = a_out.return_type or ""
            if b_type and a_type and b_type != a_type:
                for caller in callers:
                    # Numeric -> non-numeric with ARITH_OP
                    if "ARITH_OP" in caller.usage_ops and b_type in _NUMERIC_TYPES and a_type not in _NUMERIC_TYPES:
                        findings.append(
                            CrossFileBreakFinding(
                                rule_id="PA011",
                                target_symbol=cf.qualname,
                                caller_file=caller.caller_file,
                                caller_symbol=caller.caller_symbol,
                                call_line=caller.call_line,
                                break_kind="return_type_incompatible",
                                message=(
                                    f"Return type drift ({b_type} -> {a_type}) on `{cf.qualname}` breaks "
                                    f"arithmetic consumer `{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                                ),
                                evidence=f"witness `{delta.inputs_repr}` returns {a_out.display_short()}; caller uses ARITH_OP",
                                severity="high",
                                weight=26,
                            )
                        )
                    # Iterable -> non-iterable with ITERATED or UNPACK
                    has_iter_or_unpack = "ITERATED" in caller.usage_ops or any(
                        op.startswith("UNPACK:") for op in caller.usage_ops
                    )
                    if has_iter_or_unpack and b_type not in _NON_ITERABLE_TYPES and a_type in _NON_ITERABLE_TYPES:
                        findings.append(
                            CrossFileBreakFinding(
                                rule_id="PA011",
                                target_symbol=cf.qualname,
                                caller_file=caller.caller_file,
                                caller_symbol=caller.caller_symbol,
                                call_line=caller.call_line,
                                break_kind="return_type_incompatible",
                                message=(
                                    f"Return type drift ({b_type} -> {a_type}) on `{cf.qualname}` breaks "
                                    f"iterable/unpack consumer `{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                                ),
                                evidence=f"witness `{delta.inputs_repr}` returns non-iterable {a_type}",
                                severity="high",
                                weight=26,
                            )
                        )
                    # Subscriptable -> non-subscriptable
                    has_sub = "SUBSCRIPT_INDEX" in caller.usage_ops or any(
                        op.startswith("SUBSCRIPT_KEY:") for op in caller.usage_ops
                    )
                    if has_sub and b_type not in _NON_SUBSCRIPTABLE_TYPES and a_type in _NON_SUBSCRIPTABLE_TYPES:
                        findings.append(
                            CrossFileBreakFinding(
                                rule_id="PA011",
                                target_symbol=cf.qualname,
                                caller_file=caller.caller_file,
                                caller_symbol=caller.caller_symbol,
                                call_line=caller.call_line,
                                break_kind="return_type_incompatible",
                                message=(
                                    f"Return type drift ({b_type} -> {a_type}) on `{cf.qualname}` breaks "
                                    f"subscript consumer `{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                                ),
                                evidence=f"witness `{delta.inputs_repr}` returns non-subscriptable {a_type}",
                                severity="high",
                                weight=26,
                            )
                        )
                    # Custom object -> dict/primitive when caller uses ATTR_ACCESS (Python)
                    attr_ops = [op.split(":", 1)[1] for op in caller.usage_ops if op.startswith("ATTR_ACCESS:")]
                    if (
                        cf.language == "python"
                        and attr_ops
                        and b_type not in _PRIMITIVE_ATTR_POOR_TYPES
                        and a_type in _PRIMITIVE_ATTR_POOR_TYPES
                    ):
                        findings.append(
                            CrossFileBreakFinding(
                                rule_id="PA011",
                                target_symbol=cf.qualname,
                                caller_file=caller.caller_file,
                                caller_symbol=caller.caller_symbol,
                                call_line=caller.call_line,
                                break_kind="return_type_incompatible",
                                message=(
                                    f"Return type drift ({b_type} -> {a_type}) on `{cf.qualname}` breaks "
                                    f"attribute access `.{attr_ops[0]}` in `{caller.caller_symbol}` "
                                    f"at `{caller.caller_file}:{caller.call_line}`"
                                ),
                                evidence=f"witness `{delta.inputs_repr}` returns {a_type}; caller accesses .{attr_ops[0]}",
                                severity="high",
                                weight=26,
                            )
                        )

            # Sequence unpack arity mismatch (e.g. tuple of len 2 -> len 3)
            if isinstance(b_out.return_json, list) and isinstance(a_out.return_json, list):
                b_len, a_len = len(b_out.return_json), len(a_out.return_json)
                if b_len != a_len:
                    for caller in callers:
                        for op in caller.usage_ops:
                            if op.startswith("UNPACK:"):
                                try:
                                    expected_n = int(op.split(":", 1)[1])
                                except ValueError:
                                    continue
                                if b_len == expected_n and a_len != expected_n:
                                    findings.append(
                                        CrossFileBreakFinding(
                                            rule_id="PA011",
                                            target_symbol=cf.qualname,
                                            caller_file=caller.caller_file,
                                            caller_symbol=caller.caller_symbol,
                                            call_line=caller.call_line,
                                            break_kind="unpack_arity_mismatch",
                                            message=(
                                                f"Unpack arity drift ({b_len} -> {a_len} elements) on `{cf.qualname}` "
                                                f"breaks `{op}` in `{caller.caller_symbol}` "
                                                f"at `{caller.caller_file}:{caller.call_line}`"
                                            ),
                                            evidence=f"witness `{delta.inputs_repr}` returned {a_len} item(s), caller unpacks {expected_n}",
                                            severity="high",
                                            weight=26,
                                        )
                                    )

        # --- Channel 2d: Newly raised / changed exception uncaught by caller ---
        if delta.delta_kind in {"exception_introduced", "exception_type_changed"} and a_out.status == "exception" and a_out.exception_type:
            exc_type = a_out.exception_type
            for caller in callers:
                if not _exception_is_caught(exc_type, caller.caught_exceptions):
                    caught_desc = (
                        f"catches {', '.join(caller.caught_exceptions)}"
                        if caller.caught_exceptions
                        else "no enclosing try/except"
                    )
                    findings.append(
                        CrossFileBreakFinding(
                            rule_id="PA011",
                            target_symbol=cf.qualname,
                            caller_file=caller.caller_file,
                            caller_symbol=caller.caller_symbol,
                            call_line=caller.call_line,
                            break_kind="uncaught_exception",
                            message=(
                                f"Newly raised `{exc_type}` in `{cf.qualname}` is uncaught by "
                                f"`{caller.caller_symbol}` at `{caller.caller_file}:{caller.call_line}`"
                            ),
                            evidence=(
                                f"witness `{delta.inputs_repr}` raises {exc_type}"
                                f"{': ' + a_out.exception_message if a_out.exception_message else ''}; "
                                f"caller has {caught_desc}"
                            ),
                            severity="high",
                            weight=26,
                        )
                    )

    return findings


def detect_cross_file_contract_breaks(
    changed_functions: list[ChangedFunction],
    blast_radius_map: dict[str, BlastRadiusInfo],
    execution_deltas: list[ExecutionDelta] | None = None,
    *,
    only_untouched_callers: bool = True,
) -> list[CrossFileBreakFinding]:
    """Detect PA011 cross-file contract breaks via static signature + dynamic-static fusion channels.

    Args:
        changed_functions: Modified production symbols from the PR diff.
        blast_radius_map: Output of `build_blast_radius(...)`.
        execution_deltas: Optional sandbox `ExecutionDelta` results for dynamic-static fusion.
        only_untouched_callers: When True (default), focus on callers NOT modified in this PR.

    Returns:
        Deduplicated list of `CrossFileBreakFinding` pointing to impacted caller `file:line`.
    """
    deltas_by_key: dict[str, list[ExecutionDelta]] = {}
    for d in execution_deltas or []:
        key = f"{d.module_path.replace(chr(92), '/')}::{d.target_symbol}"
        deltas_by_key.setdefault(key, []).append(d)

    raw_findings: list[CrossFileBreakFinding] = []
    for cf in changed_functions:
        if cf.is_test or cf.change_type != "modified":
            continue
        sym_key = f"{cf.module_path.replace(chr(92), '/')}::{cf.qualname}"
        blast = blast_radius_map.get(sym_key)
        if blast is None:
            continue
        callers = blast.untouched_callers if only_untouched_callers else blast.direct_callers
        if not callers:
            continue

        # Static signature break channel
        raw_findings.extend(_check_static_signature_breaks(cf, callers))

        # Dynamic-static fusion channel
        sym_deltas = deltas_by_key.get(sym_key, [])
        if sym_deltas:
            raw_findings.extend(_check_dynamic_static_breaks(cf, callers, sym_deltas))

    # Deduplicate by (target_symbol, caller_file, caller_symbol, call_line, break_kind)
    deduped: list[CrossFileBreakFinding] = []
    seen: set[tuple[str, str, str, int, str]] = set()
    for f in raw_findings:
        key = (f.target_symbol, f.caller_file, f.caller_symbol, f.call_line, f.break_kind)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


__all__ = [
    "BlastRadiusInfo",
    "BlastTier",
    "CallGraphCache",
    "CallerSeedCandidate",
    "CallerUsageSite",
    "Confidence",
    "CrossFileBreakFinding",
    "build_blast_radius",
    "detect_cross_file_contract_breaks",
]
