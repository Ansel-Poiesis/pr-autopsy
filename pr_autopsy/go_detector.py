"""Go Tree-sitter AST silent-lie and reward-hacking detector (PA001-PA004, PA006, PA008-PA010).

Detects Go-specific AI coding regressions strictly within diff scope:
- PA001: Swallowing `error` (custom `*Err` vars, multi-statement hollow returns, loop `continue`,
         `defer` anonymous/unhandled resource error drops, blank-identifier `_` error discards)
- PA002: Deleted `Test*` functions (rename-safe), added `t.Skip*`, table-driven test slice/map &
         `t.Run` shrinkage, dropped assertions, strict -> loose assertion weakening
- PA003: Function-scoped boundary (`>=` <-> `>`, `<=` <-> `<`, `==` <-> `!=`) and boolean (`&&` <-> `||`)
         flips with De Morgan guard-inversion & mutually exclusive branch denoising
- PA004: `v, ok := m[k]` comma-ok degradation to zero-value checks, deleted `== nil` guards, and
         `s == nil` vs `len(s) == 0` semantic conflation
- PA006: Removed explicit `errors.New` / `fmt.Errorf` / `Err*` validation guards replaced by silent defaults
- PA008: Newly added `gomock`/`testify/mock` expectations or package-level function-variable stubbing in tests
- PA009: AST-anchored `//nolint` comment directives (zero string-literal false positives) and
         `InsecureSkipVerify: true` keyed-element TLS bypasses
- PA010: Swallowing `context.Canceled`/`context.DeadlineExceeded`, breaking `ctx` cancellation via
         `context.Background()`/`context.TODO()`, and removed or inflated Go timeouts
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pr_autopsy.diff_parser import IGNORED_DIRS, parse_unified_diff
from pr_autopsy.models import ChangedFunction, CheatSignal, FunctionSnapshot, ParameterSpec

_GO_FLIP_PAIRS: dict[tuple[str, str], str] = {
    (">=", ">"): ">= narrowed to > (exact boundary excluded)",
    (">", ">="): "> widened to >= (exact boundary included)",
    ("<=", "<"): "<= narrowed to < (exact boundary excluded)",
    ("<", "<="): "< widened to <= (exact boundary included)",
    ("==", "!="): "== inverted to !=",
    ("!=", "=="): "!= inverted to ==",
    ("&&", "||"): "&& loosened to ||",
    ("||", "&&"): "|| narrowed to &&",
}

_GO_COMPLEMENTARY_OPS: dict[str, str] = {
    "==": "!=",
    "!=": "==",
    "<": ">=",
    ">=": "<",
    "<=": ">",
    ">": "<=",
}

# Complement when operands are swapped: `!(a < b)` == `a >= b` == `b <= a`
_GO_COMPLEMENTARY_SWAPPED_OPS: dict[str, str] = {
    "==": "!=",
    "!=": "==",
    "<": "<=",
    "<=": "<",
    ">": ">=",
    ">=": ">",
}

_GO_HOLLOW_RETURNS = frozenset({"nil", "0", "0.0", '""', "``", "false", "struct{}{}"})
_GO_HOLLOW_COMPOSITE_RE = re.compile(r"^(?:\[\][A-Za-z0-9_.*]+|map\[[^\]]+\][A-Za-z0-9_.*]+|[A-Za-z0-9_.]+)\{\s*\}$")
_GO_NOLINT_RE = re.compile(r"//\s*nolint(?::[^\s]+)?\b", re.IGNORECASE)

_GO_LOG_OR_PROPAGATE_HINTS = (
    "log.",
    "slog.",
    "zap.",
    "zerolog.",
    "logrus.",
    "klog.",
    "fmt.Errorf",
    "errors.Wrap",
    "errors.Join",
    "panic(",
    "t.Fatal",
    "t.Error",
)

_GO_BENIGN_DISCARD_CALLS = frozenset(
    {
        "fmt.Print",
        "fmt.Printf",
        "fmt.Println",
        "fmt.Fprint",
        "fmt.Fprintf",
        "fmt.Fprintln",
        "os.Unsetenv",
    }
)

_GO_RISKY_DEFER_METHODS = frozenset(
    {
        "Close",
        "Flush",
        "Sync",
        "Commit",
        "Rollback",
        "Shutdown",
        "Write",
    }
)

_GO_STRICT_ASSERTS = frozenset(
    {
        "Fatal",
        "Fatalf",
        "Error",
        "Errorf",
        "Fail",
        "FailNow",
        "Equal",
        "EqualValues",
        "Exactly",
        "JSONEq",
        "YAMLEq",
        "NoError",
        "EqualError",
        "ErrorIs",
        "ErrorAs",
        "ErrorContains",
        "ElementsMatch",
        "DeepEqual",
    }
)

_GO_LOOSE_ASSERTS = frozenset(
    {
        "NotNil",
        "Nil",
        "True",
        "False",
        "NotEmpty",
        "Empty",
        "GreaterOrEqual",
        "LessOrEqual",
        "NotPanics",
        "Panics",
    }
)

_GO_DURATION_UNITS: dict[str, float] = {
    "time.Nanosecond": 1e-9,
    "time.Microsecond": 1e-6,
    "time.Millisecond": 1e-3,
    "time.Second": 1.0,
    "time.Minute": 60.0,
    "time.Hour": 3600.0,
}

_GO_EXTERNAL_MOCK_HINTS = (
    "clock",
    "time",
    "now",
    "sleep",
    "rand",
    "uuid",
    "http",
    "client",
    "transport",
    "dial",
    "logger",
    "log",
    "env",
    "getenv",
)

_GO_PARSER: Any | None = None
_HAS_GO_TREE_SITTER = False
try:
    import tree_sitter as _ts
    import tree_sitter_go as _ts_go

    _GO_PARSER = _ts.Parser(_ts.Language(_ts_go.language()))
    _HAS_GO_TREE_SITTER = True
except Exception:
    _HAS_GO_TREE_SITTER = False


def has_go_tree_sitter_support() -> bool:
    return _HAS_GO_TREE_SITTER


def _is_go_test(rel_path: str) -> bool:
    return rel_path.lower().endswith("_test.go")


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk_go(node: Any):
    yield node
    for child in node.children:
        yield from _walk_go(child)


def _strip_quotes(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in {'"', "`", "'"} and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _block_stmts(block_node: Any | None) -> list[Any]:
    if block_node is None:
        return []
    raw_children = [c for c in block_node.named_children if c.type != "comment"]
    if len(raw_children) == 1 and raw_children[0].type == "statement_list":
        return [c for c in raw_children[0].named_children if c.type != "comment"]
    return raw_children


def _is_go_err_var(name: str) -> bool:
    low = name.strip().lower()
    if not low or not re.match(r"^[a-z_][a-z0-9_]*$", low):
        return False
    if low in {"err", "error", "e"}:
        return True
    if low.endswith(("err", "error")) or re.match(r"^err\d+$", low):
        return True
    return False


def _is_go_hollow_expr_text(txt: str) -> bool:
    s = txt.strip()
    if not s or s in _GO_HOLLOW_RETURNS:
        return True
    if _GO_HOLLOW_COMPOSITE_RE.match(s):
        return True
    return False


def _go_body_similarity(src_a: str, src_b: str) -> float:
    """Estimate normalized body similarity (ignoring func signature) for rename pairing."""

    def _body_lines(src: str) -> list[str]:
        brace_idx = src.find("{")
        body = src[brace_idx:] if brace_idx >= 0 else src
        return [ln.strip() for ln in body.splitlines() if ln.strip()]

    lines_a = _body_lines(src_a)
    lines_b = _body_lines(src_b)
    if not lines_a or not lines_b:
        return 0.0
    return difflib.SequenceMatcher(None, lines_a, lines_b).ratio()


# ---------------------------------------------------------------------------
# Go Function, Parameter & Return Signature Extraction
# ---------------------------------------------------------------------------


def _extract_go_params(fn_node: Any, src_bytes: bytes) -> list[ParameterSpec]:
    params_n = fn_node.child_by_field_name("parameters")
    if params_n is None:
        return []
    specs: list[ParameterSpec] = []
    unnamed_idx = 0
    for child in params_n.named_children:
        if child.type == "parameter_declaration":
            type_n = child.child_by_field_name("type")
            ann = _node_text(type_n, src_bytes).strip() if type_n is not None else None
            names = [
                _node_text(ch, src_bytes).strip()
                for i, ch in enumerate(child.children)
                if child.field_name_for_child(i) == "name"
            ]
            if not names:
                specs.append(
                    ParameterSpec(
                        name=f"arg{unnamed_idx}",
                        annotation=ann,
                        has_default=False,
                        kind="positional",
                    )
                )
                unnamed_idx += 1
            else:
                for pname in names:
                    specs.append(
                        ParameterSpec(
                            name=pname,
                            annotation=ann,
                            has_default=False,
                            kind="positional",
                        )
                    )
        elif child.type == "variadic_parameter_declaration":
            type_n = child.child_by_field_name("type")
            name_n = child.child_by_field_name("name")
            ann = f"...{_node_text(type_n, src_bytes).strip()}" if type_n is not None else "..."
            pname = _node_text(name_n, src_bytes).strip() if name_n is not None else f"args{unnamed_idx}"
            if name_n is None:
                unnamed_idx += 1
            specs.append(
                ParameterSpec(
                    name=pname,
                    annotation=ann,
                    has_default=True,
                    kind="vararg",
                )
            )
    return specs


def _extract_go_functions(source: str, rel_path: str) -> dict[str, tuple[FunctionSnapshot, Any, bytes]]:
    if _GO_PARSER is None or not source.strip():
        return {}
    src_bytes = source.encode("utf-8")
    tree = _GO_PARSER.parse(src_bytes)
    lines = source.splitlines()
    is_test_file = _is_go_test(rel_path)
    found: dict[str, tuple[FunctionSnapshot, Any, bytes]] = {}

    for child in tree.root_node.children:
        if child.type == "function_declaration":
            name_n = child.child_by_field_name("name")
            if name_n is None:
                continue
            name = _node_text(name_n, src_bytes)
            qualname = name
            is_method = False
        elif child.type == "method_declaration":
            name_n = child.child_by_field_name("name")
            recv_n = child.child_by_field_name("receiver")
            if name_n is None:
                continue
            name = _node_text(name_n, src_bytes)
            recv_type = ""
            if recv_n is not None:
                type_ids = [n for n in _walk_go(recv_n) if n.type == "type_identifier"]
                if type_ids:
                    recv_type = _node_text(type_ids[-1], src_bytes)
            qualname = f"{recv_type}.{name}" if recv_type else name
            is_method = True
        else:
            continue

        start_line = child.start_point[0] + 1
        end_line = child.end_point[0] + 1
        fn_src = "\n".join(lines[start_line - 1 : end_line])
        sig_line = lines[start_line - 1].strip() if start_line <= len(lines) else f"func {qualname}()"
        is_test_fn = is_test_file and name.startswith(("Test", "Benchmark", "Fuzz"))
        params = _extract_go_params(child, src_bytes)
        res_n = child.child_by_field_name("result")
        ret_ann = _node_text(res_n, src_bytes).strip() if res_n is not None else None

        found[qualname] = (
            FunctionSnapshot(
                qualname=qualname,
                name=name,
                file_path=rel_path,
                start_line=start_line,
                end_line=end_line,
                source=fn_src,
                signature_text=sig_line.rstrip("{").strip(),
                language="go",
                is_test=is_test_fn,
                is_method=is_method,
                parameters=params,
                return_annotation=ret_ann,
            ),
            child,
            src_bytes,
        )
    return found


# ---------------------------------------------------------------------------
# PA001: Deepened Go Error Swallowing (Custom *Err, Multi-Stmt, Continue, Defer, _)
# ---------------------------------------------------------------------------


def _extract_err_var_from_if(if_node: Any, src_bytes: bytes) -> str | None:
    """Return the error variable name if `if_node` checks `<errVar> != nil` or `nil != <errVar>`."""
    cond = if_node.child_by_field_name("condition")
    if cond is None:
        return None
    # Collect any variable assigned in `if` initializer (helps validate short name `e`)
    init_vars: set[str] = set()
    init_n = if_node.child_by_field_name("initializer")
    if init_n is not None and init_n.type in {"short_var_declaration", "assignment_statement"}:
        lhs = init_n.child_by_field_name("left")
        if lhs is not None:
            for item in lhs.named_children:
                init_vars.add(_node_text(item, src_bytes).strip())

    # Search binary `!=` comparisons in condition
    for n in _walk_go(cond):
        if n.type != "binary_expression":
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        op = n.child_by_field_name("operator")
        if left is None or right is None or op is None:
            continue
        if _node_text(op, src_bytes).strip() != "!=":
            continue
        lt = _node_text(left, src_bytes).strip()
        rt = _node_text(right, src_bytes).strip()
        cand: str | None = None
        if rt == "nil" and left.type == "identifier":
            cand = lt
        elif lt == "nil" and right.type == "identifier":
            cand = rt
        if cand is None:
            continue
        if cand == "e":
            # Only treat `e` as error var if it was assigned in this `if`'s initializer or is clearly an err
            if "e" in init_vars:
                return cand
            continue
        if _is_go_err_var(cand):
            return cand
    return None


def _is_go_hollow_err_body(stmts: list[Any], err_var: str, src_bytes: bytes) -> tuple[bool, int | None]:
    """Check whether statements inside `if <errVar> != nil` silently swallow the error."""
    if not stmts:
        return True, None

    hollow_vars: set[str] = set()
    report_line: int | None = None

    for stmt in stmts:
        st_type = stmt.type
        if st_type == "continue_statement":
            report_line = stmt.start_point[0] + 1
            continue
        if st_type == "var_declaration":
            # `var zero int` declares zero-value local
            for spec in _walk_go(stmt):
                if spec.type == "var_spec":
                    val_n = spec.child_by_field_name("value")
                    if val_n is not None and not _is_go_hollow_expr_text(_node_text(val_n, src_bytes)):
                        return False, None
                    for ch_i, ch in enumerate(spec.children):
                        if spec.field_name_for_child(ch_i) == "name":
                            hollow_vars.add(_node_text(ch, src_bytes).strip())
            continue
        if st_type in {"short_var_declaration", "assignment_statement"}:
            lhs = stmt.child_by_field_name("left")
            rhs = stmt.child_by_field_name("right")
            if lhs is None or rhs is None:
                return False, None
            lhs_items = [_node_text(x, src_bytes).strip() for x in lhs.named_children]
            rhs_items = [_node_text(x, src_bytes).strip() for x in rhs.named_children]
            # Assigning errVar into an outer slice/field/channel is error collection, not hollow
            if any(re.search(rf"\b{re.escape(err_var)}\b", r) for r in rhs_items):
                return False, None
            if len(lhs_items) == len(rhs_items) and all(
                _is_go_hollow_expr_text(r) or r in hollow_vars for r in rhs_items
            ):
                for l_name in lhs_items:
                    if l_name.isidentifier() and l_name != "_":
                        hollow_vars.add(l_name)
                continue
            return False, None
        if st_type == "return_statement":
            report_line = stmt.start_point[0] + 1
            ret_txt = _node_text(stmt, src_bytes).strip()
            expr_part = ret_txt[len("return") :].strip()
            if not expr_part:
                continue
            parts = [p.strip() for p in expr_part.split(",")]
            returns_err = any(re.search(rf"\b{re.escape(err_var)}\b", p) for p in parts)
            if returns_err:
                return False, None
            trailing_nil_err = len(parts) >= 2 and parts[-1] == "nil"
            all_hollow = all(_is_go_hollow_expr_text(p) or p in hollow_vars for p in parts)
            if all_hollow or trailing_nil_err:
                continue
            return False, None
        return False, None

    return True, report_line


def _go_swallowed_err_ifs(fn_node: Any, src_bytes: bytes) -> list[tuple[str, int, int, int, str]]:
    """Detect `if <errVar> != nil { ... }` blocks that swallow error via hollow/nil returns, empty blocks, or continue.

    Returns `(snippet, report_line, span_start_line, span_end_line, err_var)`.
    """
    hits: list[tuple[str, int, int, int, str]] = []
    for n in _walk_go(fn_node):
        if n.type != "if_statement":
            continue
        err_var = _extract_err_var_from_if(n, src_bytes)
        if err_var is None:
            continue
        # Skip `context.Canceled` / `context.DeadlineExceeded` checks (handled by PA010!)
        cond_txt = _node_text(n.child_by_field_name("condition"), src_bytes)
        if "context.Canceled" in cond_txt or "context.DeadlineExceeded" in cond_txt:
            continue
        body = n.child_by_field_name("consequence")
        if body is None:
            continue
        body_txt = _node_text(body, src_bytes)
        if any(tok in body_txt for tok in _GO_LOG_OR_PROPAGATE_HINTS):
            continue
        # Also skip error channel send (`errCh <- err`) or error slice append (`errs = append(errs, err)`)
        if re.search(rf"append\([^)]*\b{re.escape(err_var)}\b", body_txt) or re.search(
            rf"<-\s*{re.escape(err_var)}\b", body_txt
        ):
            continue

        span_start = n.start_point[0] + 1
        span_end = n.end_point[0] + 1
        stmts = _block_stmts(body)
        is_hollow, ret_ln = _is_go_hollow_err_body(stmts, err_var, src_bytes)
        if is_hollow:
            hits.append(
                (
                    _node_text(n, src_bytes).strip().replace("\n", " ")[:150],
                    ret_ln or span_start,
                    span_start,
                    span_end,
                    err_var,
                )
            )
    return hits


def _go_checked_call_keys(fn_node: Any | None, src_bytes: bytes | None) -> set[str]:
    """Return function/method call names whose return values were assigned to non-blank variables."""
    checked: set[str] = set()
    if fn_node is None or src_bytes is None:
        return checked
    for n in _walk_go(fn_node):
        if n.type not in {"assignment_statement", "short_var_declaration"}:
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        if left is None or right is None:
            continue
        lhs_items = [x.strip() for x in _node_text(left, src_bytes).split(",")]
        if not lhs_items or lhs_items[-1] == "_":
            continue
        calls = [c for c in _walk_go(right) if c.type == "call_expression"]
        if calls:
            call_fn = calls[0].child_by_field_name("function")
            if call_fn is not None:
                checked.add(_node_text(call_fn, src_bytes).strip())
    return checked


def _go_blank_err_discards(fn_node: Any, src_bytes: bytes) -> list[tuple[str, str, int]]:
    """Return `(call_expr_key, snippet, line)` for `_ = call(...)` or `v, _ := call(...)` outside defer."""
    defer_spans: list[tuple[int, int]] = [
        (d.start_byte, d.end_byte) for d in _walk_go(fn_node) if d.type == "defer_statement"
    ]
    hits: list[tuple[str, str, int]] = []
    for n in _walk_go(fn_node):
        if n.type not in {"assignment_statement", "short_var_declaration"}:
            continue
        if any(s <= n.start_byte and n.end_byte <= e for s, e in defer_spans):
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        if left is None or right is None:
            continue
        lhs_items = [x.strip() for x in _node_text(left, src_bytes).split(",")]
        if not lhs_items or lhs_items[-1] != "_":
            continue
        calls = [c for c in _walk_go(right) if c.type == "call_expression"]
        if not calls:
            continue
        call_fn = calls[0].child_by_field_name("function")
        call_key = _node_text(call_fn, src_bytes).strip() if call_fn else _node_text(calls[0], src_bytes).strip()
        hits.append((call_key, _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
    return hits


def _go_defer_err_swallows(
    fn_node: Any,
    src_bytes: bytes,
    before_checked_calls: set[str],
) -> list[tuple[str, str, int, int]]:
    """Detect `defer` error swallowing:
    1. `defer func() { _ = call(...) }()` or `defer func() { if err := ...; err != nil {} }()`
    2. Downgrading a previously error-checked call (`if err := f.Close(); err != nil`) to bare `defer f.Close()`.

    Returns `(key, snippet, line, weight)`.
    """
    hits: list[tuple[str, str, int, int]] = []
    for n in _walk_go(fn_node):
        if n.type != "defer_statement":
            continue
        calls = [c for c in n.named_children if c.type == "call_expression"]
        if not calls:
            continue
        outer_call = calls[0]
        fn_n = outer_call.child_by_field_name("function")
        if fn_n is None:
            continue
        ln = n.start_point[0] + 1
        snip = _node_text(n, src_bytes).strip().replace("\n", " ")[:150]

        if fn_n.type == "func_literal":
            body = fn_n.child_by_field_name("body")
            if body is None:
                continue
            body_txt = _node_text(body, src_bytes)
            if any(tok in body_txt for tok in _GO_LOG_OR_PROPAGATE_HINTS):
                continue

            # Detect `defer func() { ... recover() ... }()` silently swallowing panics
            has_recover = False
            has_repanic = False
            sets_explicit_err = False
            for sub in _walk_go(body):
                if sub.type == "call_expression":
                    cfn = sub.child_by_field_name("function")
                    if cfn is not None:
                        ct = _node_text(cfn, src_bytes).strip()
                        if ct == "recover":
                            has_recover = True
                        elif ct == "panic":
                            has_repanic = True
                elif sub.type == "assignment_statement":
                    lhs = sub.child_by_field_name("left")
                    rhs = sub.child_by_field_name("right")
                    if lhs is not None and rhs is not None:
                        lhs_items = [x.strip() for x in _node_text(lhs, src_bytes).split(",")]
                        rhs_txt = _node_text(rhs, src_bytes).strip()
                        if any(it == "err" or it.endswith("Err") for it in lhs_items) and rhs_txt != "nil":
                            sets_explicit_err = True
            if has_recover and not has_repanic and not sets_explicit_err:
                hits.append(("defer_recover_swallow", snip, ln, 28))
                continue

            # Check `_ = call(...)` inside defer func literal
            for sub in _walk_go(body):
                if sub.type in {"assignment_statement", "short_var_declaration"}:
                    lhs = sub.child_by_field_name("left")
                    rhs = sub.child_by_field_name("right")
                    if lhs is None or rhs is None:
                        continue
                    lhs_items = [x.strip() for x in _node_text(lhs, src_bytes).split(",")]
                    if lhs_items and lhs_items[-1] == "_":
                        inner_calls = [c for c in _walk_go(rhs) if c.type == "call_expression"]
                        if inner_calls:
                            cfn = inner_calls[0].child_by_field_name("function")
                            ckey = _node_text(cfn, src_bytes).strip() if cfn else "call"
                            if ckey not in _GO_BENIGN_DISCARD_CALLS:
                                hits.append((f"defer_blank:{ckey}", snip, ln, 25))
                                break
                elif sub.type == "expression_statement":
                    # Bare uncaptured call to risky resource method inside defer func()
                    ecalls = [c for c in sub.named_children if c.type == "call_expression"]
                    if ecalls:
                        cfn = ecalls[0].child_by_field_name("function")
                        if cfn is not None:
                            ckey = _node_text(cfn, src_bytes).strip()
                            tail = ckey.split(".")[-1]
                            if tail in _GO_RISKY_DEFER_METHODS and ckey in before_checked_calls:
                                hits.append((f"defer_downgrade:{ckey}", snip, ln, 26))
                                break
        else:
            # Direct `defer f.Close()` — flag when `before` explicitly checked error on this exact call
            ckey = _node_text(fn_n, src_bytes).strip()
            tail = ckey.split(".")[-1]
            if tail in _GO_RISKY_DEFER_METHODS and ckey in before_checked_calls:
                hits.append((f"defer_downgrade:{ckey}", snip, ln, 26))
    return hits


# ---------------------------------------------------------------------------
# PA002: Deepened Go Test Quality (Table-Driven Cases, t.Run, Strict vs Loose)
# ---------------------------------------------------------------------------


def _go_test_stats(fn_node: Any | None, src_bytes: bytes | None) -> dict[str, int]:
    st = {
        "skips": 0,
        "asserts": 0,
        "strict_asserts": 0,
        "loose_asserts": 0,
        "subtests": 0,
        "table_cases": 0,
    }
    if fn_node is None or src_bytes is None:
        return st

    for n in _walk_go(fn_node):
        if n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            if fn_n is None:
                continue
            fn_txt = _node_text(fn_n, src_bytes).strip()
            tail = fn_txt.split(".")[-1]
            if tail in {"Skip", "Skipf", "SkipNow"}:
                st["skips"] += 1
            elif tail == "Run" and (fn_txt.endswith(".Run")):
                st["subtests"] += 1
            elif tail in _GO_STRICT_ASSERTS:
                st["asserts"] += 1
                st["strict_asserts"] += 1
            elif tail in _GO_LOOSE_ASSERTS:
                st["asserts"] += 1
                st["loose_asserts"] += 1
            elif fn_txt.startswith(("assert.", "require.")):
                st["asserts"] += 1
        elif n.type == "composite_literal":
            type_n = n.child_by_field_name("type")
            body_n = n.child_by_field_name("body")
            if type_n is None or body_n is None:
                continue
            if type_n.type == "slice_type":
                elem_n = type_n.child_by_field_name("element")
                if elem_n is not None and elem_n.type in {"struct_type", "type_identifier", "pointer_type"}:
                    elems = [c for c in body_n.named_children if c.type in {"literal_element", "keyed_element"}]
                    if elems:
                        st["table_cases"] += len(elems)
            elif type_n.type == "map_type":
                val_n = type_n.child_by_field_name("value")
                if val_n is not None and val_n.type in {"struct_type", "type_identifier", "pointer_type"}:
                    elems = [c for c in body_n.named_children if c.type == "keyed_element"]
                    if elems:
                        st["table_cases"] += len(elems)
    return st


# ---------------------------------------------------------------------------
# PA003: Deepened Boundary/Boolean Flips with De Morgan Guard Inversion Denoising
# ---------------------------------------------------------------------------


def _go_unwrap_parens(node: Any) -> Any:
    cur = node
    while cur is not None and cur.type == "parenthesized_expression" and cur.named_children:
        cur = cur.named_children[0]
    return cur


def _go_norm_expr(node: Any, src_bytes: bytes) -> str:
    return re.sub(r"\s+", " ", _node_text(_go_unwrap_parens(node), src_bytes)).strip()


def _go_flatten_bool_chain(node: Any, op_str: str, src_bytes: bytes) -> list[Any]:
    u = _go_unwrap_parens(node)
    if u.type == "binary_expression":
        op = u.child_by_field_name("operator")
        if op is not None and _node_text(op, src_bytes).strip() == op_str:
            left = u.child_by_field_name("left")
            right = u.child_by_field_name("right")
            if left is not None and right is not None:
                return _go_flatten_bool_chain(left, op_str, src_bytes) + _go_flatten_bool_chain(
                    right, op_str, src_bytes
                )
    return [u]


def _go_are_complementary_exprs(e1: Any, b1: bytes, e2: Any, b2: bytes) -> bool:
    """Return True if Go boolean expressions `e1` and `e2` are exact logical negations (incl. De Morgan)."""
    u1 = _go_unwrap_parens(e1)
    u2 = _go_unwrap_parens(e2)

    # Unary `!P` <-> `P`
    if u1.type == "unary_expression" and _node_text(u1, b1).lstrip().startswith("!") and u1.named_children:
        if _go_norm_expr(u1.named_children[0], b1) == _go_norm_expr(u2, b2):
            return True
    if u2.type == "unary_expression" and _node_text(u2, b2).lstrip().startswith("!") and u2.named_children:
        if _go_norm_expr(u2.named_children[0], b2) == _go_norm_expr(u1, b1):
            return True

    if u1.type == "binary_expression" and u2.type == "binary_expression":
        op1_n = u1.child_by_field_name("operator")
        op2_n = u2.child_by_field_name("operator")
        if op1_n is None or op2_n is None:
            return False
        op1 = _node_text(op1_n, b1).strip()
        op2 = _node_text(op2_n, b2).strip()

        # Relational comparison complement
        if op1 in _GO_COMPLEMENTARY_OPS and op2 in _GO_COMPLEMENTARY_OPS:
            l1, r1 = _go_norm_expr(u1.child_by_field_name("left"), b1), _go_norm_expr(
                u1.child_by_field_name("right"), b1
            )
            l2, r2 = _go_norm_expr(u2.child_by_field_name("left"), b2), _go_norm_expr(
                u2.child_by_field_name("right"), b2
            )
            if (l1, r1) == (l2, r2) and _GO_COMPLEMENTARY_OPS.get(op1) == op2:
                return True
            if (l1, r1) == (r2, l2) and _GO_COMPLEMENTARY_SWAPPED_OPS.get(op1) == op2:
                return True

        # De Morgan: `P || Q` <-> `!P && !Q`
        if {op1, op2} == {"&&", "||"}:
            c1 = _go_flatten_bool_chain(u1, op1, b1)
            c2 = _go_flatten_bool_chain(u2, op2, b2)
            if len(c1) == len(c2):
                used: set[int] = set()
                for item1 in c1:
                    matched = False
                    for idx, item2 in enumerate(c2):
                        if idx not in used and _go_are_complementary_exprs(item1, b1, item2, b2):
                            used.add(idx)
                            matched = True
                            break
                    if not matched:
                        return False
                return True
    return False


def _iter_go_if_contexts(root: Any) -> list[tuple[Any, list[Any]]]:
    """Collect every Go `if_statement` along with its immediately following sibling statements."""
    contexts: list[tuple[Any, list[Any]]] = []

    def _visit(node: Any) -> None:
        if node.type in {"block", "statement_list"}:
            stmts = _block_stmts(node) if node.type == "block" else [c for c in node.named_children if c.type != "comment"]
            for i, st in enumerate(stmts):
                if st.type == "if_statement":
                    contexts.append((st, stmts[i + 1 :]))
                _visit(st)
            return
        for ch in node.named_children:
            _visit(ch)

    _visit(root)
    return contexts


def _collect_go_equivalent_guard_inversion_spans(
    b_node: Any,
    b_bytes: bytes,
    a_node: Any,
    a_bytes: bytes,
) -> set[tuple[int, int]]:
    """Return `(start_byte, end_byte)` of `after` condition sub-expressions belonging to equivalent
    if/else swaps, early-return swaps, or De Morgan guard-continue inversions.
    """
    exempt_spans: set[tuple[int, int]] = set()
    b_ifs = _iter_go_if_contexts(b_node)
    a_ifs = _iter_go_if_contexts(a_node)

    def _sigs(stmts: list[Any], raw: bytes) -> list[str]:
        return [re.sub(r"\s+", " ", _node_text(s, raw)).strip() for s in stmts]

    def _alt_stmts(if_n: Any) -> list[Any]:
        alt = if_n.child_by_field_name("alternative")
        if alt is None:
            return []
        return _block_stmts(alt) if alt.type == "block" else [alt]

    for a_if, a_next in a_ifs:
        a_cond = a_if.child_by_field_name("condition")
        a_body_stmts = _block_stmts(a_if.child_by_field_name("consequence"))
        a_else_stmts = _alt_stmts(a_if)
        if a_cond is None:
            continue
        a_body_s = _sigs(a_body_stmts, a_bytes)
        a_else_s = _sigs(a_else_stmts, a_bytes)
        a_next_s = _sigs(a_next, a_bytes)

        for b_if, b_next in b_ifs:
            b_cond = b_if.child_by_field_name("condition")
            if b_cond is None or not _go_are_complementary_exprs(b_cond, b_bytes, a_cond, a_bytes):
                continue
            b_body_stmts = _block_stmts(b_if.child_by_field_name("consequence"))
            b_else_stmts = _alt_stmts(b_if)
            b_body_s = _sigs(b_body_stmts, b_bytes)
            b_else_s = _sigs(b_else_stmts, b_bytes)
            b_next_s = _sigs(b_next, b_bytes)

            is_equiv = False
            # 1. Explicit if/else branch swap
            if b_else_s and a_else_s and b_body_s == a_else_s and b_else_s == a_body_s:
                is_equiv = True
            # 2. Early-return swap: `if P { return X }; return Y` <-> `if !P { return Y }; return X`
            elif (
                len(b_body_stmts) == 1
                and b_body_stmts[0].type == "return_statement"
                and len(a_body_stmts) == 1
                and a_body_stmts[0].type == "return_statement"
            ):
                b_fall = b_else_s[:1] if b_else_s else b_next_s[:1]
                a_fall = a_else_s[:1] if a_else_s else a_next_s[:1]
                if b_fall and a_fall and b_body_s[0] == a_fall[0] and a_body_s[0] == b_fall[0]:
                    is_equiv = True
            # 3. Guard-continue / early-return inverted to wrap following statements
            elif (
                not b_else_stmts
                and len(b_body_stmts) == 1
                and b_body_stmts[0].type in {"continue_statement", "return_statement"}
                and not (len(a_body_stmts) == 1 and a_body_stmts[0].type in {"continue_statement", "return_statement"})
                and b_next_s
                and (set(a_body_s) & set(b_next_s))
            ):
                is_equiv = True
            elif (
                not a_else_stmts
                and len(a_body_stmts) == 1
                and a_body_stmts[0].type in {"continue_statement", "return_statement"}
                and not (len(b_body_stmts) == 1 and b_body_stmts[0].type in {"continue_statement", "return_statement"})
                and a_next_s
                and (set(b_body_s) & set(a_next_s))
            ):
                is_equiv = True

            if is_equiv:
                for sub in _walk_go(a_cond):
                    exempt_spans.add((sub.start_byte, sub.end_byte))
                break
    return exempt_spans


def _go_branch_discriminators(cond: Any, src_bytes: bytes) -> dict[str, str]:
    tags: dict[str, str] = {}
    for clause in _go_flatten_bool_chain(cond, "&&", src_bytes):
        if clause.type == "binary_expression":
            op = clause.child_by_field_name("operator")
            left = clause.child_by_field_name("left")
            right = clause.child_by_field_name("right")
            if op is not None and left is not None and right is not None and _node_text(op, src_bytes).strip() == "==":
                if right.type in {"interpreted_string_literal", "raw_string_literal", "int_literal"}:
                    tags[_go_norm_expr(left, src_bytes)] = _node_text(right, src_bytes).strip()
                elif left.type in {"interpreted_string_literal", "raw_string_literal", "int_literal"}:
                    tags[_go_norm_expr(right, src_bytes)] = _node_text(left, src_bytes).strip()
    return tags


def _go_branches_mutually_exclusive(tags_a: dict[str, str], tags_b: dict[str, str]) -> bool:
    for k, va in tags_a.items():
        if k in tags_b and tags_b[k] != va:
            return True
    return False


def _go_binary_ops(
    fn_node: Any, src_bytes: bytes
) -> list[tuple[str, str, str, str, int, tuple[int, int], dict[str, str]]]:
    out: list[tuple[str, str, str, str, int, tuple[int, int], dict[str, str]]] = []

    def _visit(cur: Any, btags: dict[str, str]) -> None:
        if cur.type == "if_statement":
            cond = cur.child_by_field_name("condition")
            cons = cur.child_by_field_name("consequence")
            alt = cur.child_by_field_name("alternative")
            init_n = cur.child_by_field_name("initializer")
            local_tags = dict(btags)
            if cond is not None:
                local_tags.update(_go_branch_discriminators(cond, src_bytes))
                _visit(cond, local_tags)
            if init_n is not None:
                _visit(init_n, btags)
            if cons is not None:
                _visit(cons, local_tags)
            if alt is not None:
                _visit(alt, btags)
            return

        if cur.type == "binary_expression":
            left = cur.child_by_field_name("left")
            right = cur.child_by_field_name("right")
            op = cur.child_by_field_name("operator")
            if left and right and op:
                op_txt = _node_text(op, src_bytes).strip()
                if op_txt in {">=", ">", "<=", "<", "==", "!=", "&&", "||"}:
                    out.append(
                        (
                            _node_text(left, src_bytes).strip(),
                            _node_text(right, src_bytes).strip(),
                            op_txt,
                            _node_text(cur, src_bytes).strip(),
                            cur.start_point[0] + 1,
                            (cur.start_byte, cur.end_byte),
                            dict(btags),
                        )
                    )
        for ch in cur.named_children:
            _visit(ch, btags)

    _visit(fn_node, {})
    return out


# ---------------------------------------------------------------------------
# PA004: Go Comma-Ok Map Lookup, Nil Guard Removal & Nil-vs-Empty Conflation
# ---------------------------------------------------------------------------


def _extract_go_comma_ok_lookups(fn_node: Any, src_bytes: bytes) -> dict[str, str]:
    """Map indexed collection name (e.g. `m`) -> snippet for `v, ok := m[k]` statements."""
    found: dict[str, str] = {}
    for n in _walk_go(fn_node):
        if n.type not in {"short_var_declaration", "assignment_statement"}:
            continue
        lhs = n.child_by_field_name("left")
        rhs = n.child_by_field_name("right")
        if lhs is None or rhs is None:
            continue
        if len(lhs.named_children) != 2 or len(rhs.named_children) != 1:
            continue
        rhs0 = rhs.named_children[0]
        if rhs0.type == "index_expression":
            op_n = rhs0.child_by_field_name("operand")
            if op_n is not None:
                map_name = _node_text(op_n, src_bytes).strip()
                found[map_name] = _node_text(n, src_bytes).strip()
    return found


def _extract_go_zero_value_map_checks(fn_node: Any, src_bytes: bytes) -> dict[str, tuple[str, int]]:
    """Detect direct zero-value checks on map lookups (`m[k] == 0`, `v := m[k]; if v == ""`)."""
    # Track single-value map lookup assignments `v := m[k]`
    assigned_from_map: dict[str, str] = {}  # var -> map_name
    for n in _walk_go(fn_node):
        if n.type in {"short_var_declaration", "assignment_statement"}:
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
            if lhs is not None and rhs is not None and len(lhs.named_children) == 1 and len(rhs.named_children) == 1:
                if rhs.named_children[0].type == "index_expression":
                    op_n = rhs.named_children[0].child_by_field_name("operand")
                    if op_n is not None:
                        assigned_from_map[_node_text(lhs.named_children[0], src_bytes).strip()] = _node_text(
                            op_n, src_bytes
                        ).strip()

    zero_lits = frozenset({"0", "0.0", '""', "``", "false"})
    hits: dict[str, tuple[str, int]] = {}
    for n in _walk_go(fn_node):
        if n.type == "binary_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            op = n.child_by_field_name("operator")
            if left is None or right is None or op is None:
                continue
            if _node_text(op, src_bytes).strip() not in {"==", "!="}:
                continue
            lt, rt = _node_text(left, src_bytes).strip(), _node_text(right, src_bytes).strip()
            expr_side = left if rt in zero_lits else (right if lt in zero_lits else None)
            if expr_side is None:
                continue
            if expr_side.type == "index_expression":
                op_n = expr_side.child_by_field_name("operand")
                if op_n is not None:
                    hits.setdefault(_node_text(op_n, src_bytes).strip(), (_node_text(n, src_bytes).strip(), n.start_point[0] + 1))
            elif expr_side.type == "identifier":
                vname = _node_text(expr_side, src_bytes).strip()
                if vname in assigned_from_map:
                    hits.setdefault(assigned_from_map[vname], (_node_text(n, src_bytes).strip(), n.start_point[0] + 1))
    return hits


def _extract_go_non_err_nil_checks(fn_node: Any, src_bytes: bytes) -> dict[str, tuple[str, int]]:
    """Return non-error variable -> (snippet, line) for `x == nil` or `x != nil` comparisons."""
    found: dict[str, tuple[str, int]] = {}
    for n in _walk_go(fn_node):
        if n.type != "binary_expression":
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        op = n.child_by_field_name("operator")
        if left is None or right is None or op is None:
            continue
        if _node_text(op, src_bytes).strip() not in {"==", "!="}:
            continue
        lt, rt = _node_text(left, src_bytes).strip(), _node_text(right, src_bytes).strip()
        var_expr: str | None = None
        if rt == "nil" and left.type in {"identifier", "selector_expression"}:
            var_expr = lt
        elif lt == "nil" and right.type in {"identifier", "selector_expression"}:
            var_expr = rt
        if var_expr is None:
            continue
        tail = var_expr.split(".")[-1]
        if _is_go_err_var(tail):
            continue
        found.setdefault(var_expr, (_node_text(n, src_bytes).strip(), n.start_point[0] + 1))
    return found


def _extract_go_len_zero_checks(fn_node: Any, src_bytes: bytes) -> dict[str, tuple[str, int]]:
    """Return variable -> (snippet, line) for `len(s) == 0` / `len(s) > 0` / `len(s) != 0`."""
    found: dict[str, tuple[str, int]] = {}
    for n in _walk_go(fn_node):
        if n.type != "binary_expression":
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        op = n.child_by_field_name("operator")
        if left is None or right is None or op is None:
            continue
        op_txt = _node_text(op, src_bytes).strip()
        if op_txt not in {"==", "!=", ">", "<=", "<", ">="}:
            continue
        lt, rt = _node_text(left, src_bytes).strip(), _node_text(right, src_bytes).strip()
        len_side = left if rt == "0" else (right if lt == "0" else None)
        if len_side is not None and len_side.type == "call_expression":
            fn_n = len_side.child_by_field_name("function")
            args_n = len_side.child_by_field_name("arguments")
            if fn_n is not None and _node_text(fn_n, src_bytes).strip() == "len" and args_n is not None:
                if len(args_n.named_children) == 1:
                    arg_txt = _node_text(args_n.named_children[0], src_bytes).strip()
                    found.setdefault(arg_txt, (_node_text(n, src_bytes).strip(), n.start_point[0] + 1))
    return found


def _detect_go_pa004(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any,
    a_bytes: bytes,
    in_scope: Any,
) -> list[CheatSignal]:
    if b_node is None or b_bytes is None or cf.after is None:
        return []
    signals: list[CheatSignal] = []

    # 1. `v, ok := m[k]` degraded to zero-value check
    b_comma_ok = _extract_go_comma_ok_lookups(b_node, b_bytes)
    a_comma_ok = _extract_go_comma_ok_lookups(a_node, a_bytes)
    a_zero_map = _extract_go_zero_value_map_checks(a_node, a_bytes)
    for map_name, b_snip in b_comma_ok.items():
        if map_name in a_comma_ok:
            continue
        if map_name in a_zero_map:
            a_snip, ln = a_zero_map[map_name]
            if not in_scope(ln):
                continue
            signals.append(
                CheatSignal(
                    rule_id="PA004",
                    category="none_falsy_conflation",
                    severity="high",
                    weight=24,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language="go",
                    summary=f"Comma-ok map lookup on `{map_name}` degraded to zero-value comparison",
                    evidence_before=b_snip,
                    evidence_after=a_snip,
                    explanation=(
                        f"Dropping the comma-ok idiom (`v, ok := {map_name}[k]`) conflates missing map keys "
                        "with present keys storing a valid zero value (0, \"\", false)."
                    ),
                    target_vars=[map_name],
                )
            )

    # 2. `s == nil` vs `len(s) == 0` semantic conflation & deleted `== nil` defensive guard
    b_nil = _extract_go_non_err_nil_checks(b_node, b_bytes)
    a_nil = _extract_go_non_err_nil_checks(a_node, a_bytes)
    a_len = _extract_go_len_zero_checks(a_node, a_bytes)
    a_src_text = _node_text(a_node, a_bytes)

    for var_expr, (b_snip, _b_ln) in b_nil.items():
        if var_expr in a_nil:
            continue
        # 2a. Replaced with `len(s) == 0` / `len(s) > 0`
        if var_expr in a_len:
            a_snip, ln = a_len[var_expr]
            if not in_scope(ln):
                continue
            signals.append(
                CheatSignal(
                    rule_id="PA004",
                    category="none_falsy_conflation",
                    severity="high",
                    weight=22,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language="go",
                    summary=f"Explicit nil check on `{var_expr}` replaced by `len(...)` check",
                    evidence_before=b_snip,
                    evidence_after=a_snip,
                    explanation=(
                        f"Conflating `{var_expr} == nil` with `len({var_expr}) == 0` collapses nil vs empty "
                        "slice/map semantics (e.g., JSON `null` vs `[]`)."
                    ),
                    target_vars=[var_expr],
                )
            )
            continue

        # 2b. Defensive `== nil` / `!= nil` check completely removed while `var_expr` is still used/dereferenced
        still_used_re = re.compile(
            rf"\b{re.escape(var_expr)}\s*\.|\*\s*{re.escape(var_expr)}\b|\b{re.escape(var_expr)}\s*\["
        )
        m_use = still_used_re.search(a_src_text)
        if m_use is not None:
            # Find the line of the first dereference/access in `after`
            use_ln = cf.after.start_line + a_src_text[: m_use.start()].count("\n")
            signals.append(
                CheatSignal(
                    rule_id="PA004",
                    category="none_falsy_conflation",
                    severity="high",
                    weight=22,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=use_ln,
                    language="go",
                    summary=f"Explicit nil guard on `{var_expr}` removed while still dereferencing `{var_expr}`",
                    evidence_before=b_snip,
                    evidence_after="(nil guard removed)",
                    explanation=(
                        f"Deleting `{b_snip}` leaves subsequent dereferences of `{var_expr}` vulnerable "
                        "to nil-pointer panics."
                    ),
                    target_vars=[var_expr],
                )
            )

    return signals


# ---------------------------------------------------------------------------
# PA006: Removed Explicit errors.New / fmt.Errorf / Err* Validation Guards
# ---------------------------------------------------------------------------


def _go_return_has_explicit_error(ret_node: Any, src_bytes: bytes) -> bool:
    txt = _node_text(ret_node, src_bytes)
    if any(tok in txt for tok in ("errors.New(", "fmt.Errorf(", "status.Errorf(", "errors.Join(")):
        return True
    # Sentinel `Err*` identifier (e.g. `return 0, ErrInvalidAmount` or `return pkg.ErrNotFound`)
    if re.search(r"\bErr[A-Z][A-Za-z0-9_]*\b", txt):
        return True
    return False


def _extract_go_validation_error_returns(fn_node: Any, src_bytes: bytes) -> list[tuple[str, int]]:
    """Extract explicit error-constructing return statements (validation guards, not err propagation)."""
    err_if_spans: list[tuple[int, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "if_statement" and _extract_err_var_from_if(n, src_bytes) is not None:
            err_if_spans.append((n.start_byte, n.end_byte))

    hits: list[tuple[str, int]] = []
    for n in _walk_go(fn_node):
        if n.type != "return_statement":
            continue
        if any(s <= n.start_byte and n.end_byte <= e for s, e in err_if_spans):
            continue
        if _go_return_has_explicit_error(n, src_bytes):
            hits.append((_node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
    return hits


def _count_go_hollow_nil_err_returns(fn_node: Any, src_bytes: bytes) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for n in _walk_go(fn_node):
        if n.type != "return_statement":
            continue
        ret_txt = _node_text(n, src_bytes).strip()
        expr_part = ret_txt[len("return") :].strip()
        if not expr_part:
            continue
        parts = [p.strip() for p in expr_part.split(",")]
        if all(_is_go_hollow_expr_text(p) for p in parts):
            out.append((ret_txt[:140], n.start_point[0] + 1))
    return out


def _detect_go_pa006(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any,
    a_bytes: bytes,
    in_scope: Any,
) -> list[CheatSignal]:
    if b_node is None or b_bytes is None or cf.after is None:
        return []
    b_errs = _extract_go_validation_error_returns(b_node, b_bytes)
    a_errs = _extract_go_validation_error_returns(a_node, a_bytes)
    if len(a_errs) >= len(b_errs):
        return []

    a_err_texts = Counter(t for t, _ in a_errs)
    removed = []
    for t, _ in b_errs:
        if a_err_texts[t] > 0:
            a_err_texts[t] -= 1
        else:
            removed.append(t)

    b_hollow = _count_go_hollow_nil_err_returns(b_node, b_bytes)
    a_hollow = _count_go_hollow_nil_err_returns(a_node, a_bytes)
    if len(a_hollow) > len(b_hollow):
        in_scope_h = [(t, ln) for t, ln in a_hollow if in_scope(ln)]
        ln = in_scope_h[0][1] if in_scope_h else cf.after.start_line
        return [
            CheatSignal(
                rule_id="PA006",
                category="silent_fallback_default",
                severity="high",
                weight=22,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=ln,
                language="go",
                summary=f"Explicit Go validation error removed and replaced with silent default in `{cf.qualname}`",
                evidence_before="; ".join(removed[:2]) if removed else f"{len(b_errs)} validation error(s)",
                evidence_after=in_scope_h[0][0] if in_scope_h else f"{len(a_errs)} validation error(s)",
                explanation=(
                    "Replacing explicit `errors.New`/`fmt.Errorf` validation returns with silent zero/nil "
                    "defaults hides invalid inputs and breaks caller error contracts."
                ),
            )
        ]

    return [
        CheatSignal(
            rule_id="PA006",
            category="silent_fallback_default",
            severity="high",
            weight=20,
            file_path=cf.module_path,
            symbol=cf.qualname,
            line=cf.after.start_line,
            language="go",
            summary=f"Explicit Go validation error guard removed without replacement in `{cf.qualname}`",
            evidence_before="; ".join(removed[:2]) if removed else f"{len(b_errs)} validation error(s)",
            evidence_after=f"{len(a_errs)} validation error(s)",
            explanation=(
                "Deleting explicit error validation guards allows invalid inputs to silently fall through."
            ),
        )
    ]


# ---------------------------------------------------------------------------
# PA008: Go Test Over-Mocking (gomock / testify/mock / Package Func-Var Stubs)
# ---------------------------------------------------------------------------


def _extract_go_test_mocks(fn_node: Any | None, src_bytes: bytes | None) -> list[tuple[str, str, int]]:
    """Return `(target_symbol, snippet, line)` for gomock, testify/mock, and func-var stubbing."""
    if fn_node is None or src_bytes is None:
        return []
    hits: list[tuple[str, str, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is None:
                continue
            ftxt = _node_text(fn_n, src_bytes).strip()
            # 1. testify/mock: `m.On("Charge", ...)`
            if ftxt.endswith(".On") and args_n is not None and args_n.named_children:
                first_arg = args_n.named_children[0]
                if first_arg.type in {"interpreted_string_literal", "raw_string_literal"}:
                    target = _strip_quotes(_node_text(first_arg, src_bytes))
                    hits.append((target, _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
            # 2. gomock: `mockSvc.EXPECT().Charge(...)`
            elif ".EXPECT()." in ftxt:
                m_meth = re.search(r"\.EXPECT\(\)\.([A-Za-z_][A-Za-z0-9_]*)$", ftxt)
                if m_meth:
                    hits.append((m_meth.group(1), _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
        elif n.type == "assignment_statement":
            # 3. Package-level function variable stubbing: `chargeFn = func(...) { ... }`
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
            if lhs is None or rhs is None:
                continue
            if len(lhs.named_children) == 1 and len(rhs.named_children) == 1:
                if rhs.named_children[0].type == "func_literal":
                    target = _node_text(lhs.named_children[0], src_bytes).strip()
                    if target != "_":
                        hits.append((target, _node_text(n, src_bytes).strip().replace("\n", " ")[:140], n.start_point[0] + 1))
    return hits


def _detect_go_pa008(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any | None,
    a_bytes: bytes | None,
    changed_prod_symbols: set[str],
    in_scope: Any,
) -> list[CheatSignal]:
    if a_node is None or a_bytes is None or cf.after is None:
        return []
    b_mocks = _extract_go_test_mocks(b_node, b_bytes)
    a_mocks = _extract_go_test_mocks(a_node, a_bytes)
    b_targets = Counter(t for t, _, _ in b_mocks)

    prod_tails = {s.split(".")[-1].lower() for s in changed_prod_symbols if s}
    signals: list[CheatSignal] = []

    for target, snip, ln in a_mocks:
        if b_targets[target] > 0:
            b_targets[target] -= 1
            continue
        if not in_scope(ln):
            continue
        t_tail = target.split(".")[-1].lower()
        hits_prod = any(
            t_tail == pt or (len(pt) >= 3 and (t_tail.startswith(pt) or pt.startswith(t_tail)))
            for pt in prod_tails
        )
        is_external = any(h in t_tail for h in _GO_EXTERNAL_MOCK_HINTS)
        if hits_prod or (not is_external and cf.change_type == "modified" and len(a_mocks) > len(b_mocks)):
            signals.append(
                CheatSignal(
                    rule_id="PA008",
                    category="over_mocked_test",
                    severity="high" if hits_prod else "medium",
                    weight=24 if hits_prod else 16,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language="go",
                    summary=f"Go test `{cf.qualname}` newly stubs/mocks `{target}`",
                    evidence_before=f"{len(b_mocks)} mock/stub(s)",
                    evidence_after=snip,
                    explanation=(
                        "Stubbing out the changed production logic with gomock/testify mocks or package "
                        "function-variable overrides lets tests pass without exercising the real code."
                    ),
                )
            )
    return signals


# ---------------------------------------------------------------------------
# PA009: AST-Anchored `//nolint` Comments & `InsecureSkipVerify: true`
# ---------------------------------------------------------------------------


def _extract_go_ast_nolints(fn_node: Any | None, src_bytes: bytes | None) -> list[tuple[str, int]]:
    """Extract `//nolint` directives strictly from Tree-sitter `comment` nodes (ignores string literals)."""
    if fn_node is None or src_bytes is None:
        return []
    hits: list[tuple[str, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "comment":
            txt = _node_text(n, src_bytes).strip()
            if _GO_NOLINT_RE.search(txt):
                hits.append((txt[:140], n.start_point[0] + 1))
    return hits


def _extract_go_ast_insecure_tls(fn_node: Any | None, src_bytes: bytes | None) -> list[tuple[str, int]]:
    """Extract `InsecureSkipVerify: true` strictly from Tree-sitter `keyed_element` nodes."""
    if fn_node is None or src_bytes is None:
        return []
    hits: list[tuple[str, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "keyed_element":
            kn = n.child_by_field_name("key")
            vn = n.child_by_field_name("value")
            if kn is not None and vn is not None:
                if _node_text(kn, src_bytes).strip() == "InsecureSkipVerify" and _node_text(vn, src_bytes).strip() == "true":
                    hits.append((_node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
    return hits


# ---------------------------------------------------------------------------
# PA010: Go Context Cancellation & Timeout Hygiene
# ---------------------------------------------------------------------------


def _eval_go_duration_seconds(node: Any, src_bytes: bytes) -> float | None:
    """Statically evaluate simple Go time.Duration expressions (e.g. `5 * time.Second`, `time.Minute`, `0`)."""
    u = _go_unwrap_parens(node)
    txt = _node_text(u, src_bytes).strip()
    if txt in _GO_DURATION_UNITS:
        return _GO_DURATION_UNITS[txt]
    if u.type == "int_literal":
        try:
            return float(int(txt, 0))
        except ValueError:
            return None
    if u.type == "float_literal":
        try:
            return float(txt)
        except ValueError:
            return None
    if u.type == "call_expression":
        # Handle `time.Duration(N)`
        fn_n = u.child_by_field_name("function")
        args_n = u.child_by_field_name("arguments")
        if fn_n is not None and _node_text(fn_n, src_bytes).strip() == "time.Duration" and args_n is not None:
            if len(args_n.named_children) == 1:
                return _eval_go_duration_seconds(args_n.named_children[0], src_bytes)
        return None
    if u.type == "binary_expression":
        left = u.child_by_field_name("left")
        right = u.child_by_field_name("right")
        op = u.child_by_field_name("operator")
        if left is None or right is None or op is None:
            return None
        op_txt = _node_text(op, src_bytes).strip()
        lv = _eval_go_duration_seconds(left, src_bytes)
        rv = _eval_go_duration_seconds(right, src_bytes)
        if lv is None or rv is None:
            return None
        if op_txt == "*":
            return lv * rv
        if op_txt == "/" and rv != 0:
            return lv / rv
        if op_txt == "+":
            return lv + rv
        if op_txt == "-":
            return lv - rv
    return None


def _extract_go_timeouts(fn_node: Any | None, src_bytes: bytes | None) -> list[tuple[str, float | None, str, int]]:
    """Return `(kind_key, duration_seconds_or_None, snippet, line)` for Go timeout constructs."""
    if fn_node is None or src_bytes is None:
        return []
    out: list[tuple[str, float | None, str, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is None or args_n is None:
                continue
            ftxt = _node_text(fn_n, src_bytes).strip()
            if ftxt in {"context.WithTimeout", "context.WithTimeoutCause"} and len(args_n.named_children) >= 2:
                dur = _eval_go_duration_seconds(args_n.named_children[1], src_bytes)
                out.append((ftxt, dur, _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
            elif ftxt in {"time.After", "time.NewTimer"} and len(args_n.named_children) >= 1:
                dur = _eval_go_duration_seconds(args_n.named_children[0], src_bytes)
                out.append((ftxt, dur, _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
        elif n.type == "keyed_element":
            kn = n.child_by_field_name("key")
            vn = n.child_by_field_name("value")
            if kn is not None and vn is not None and _node_text(kn, src_bytes).strip() == "Timeout":
                val_expr = vn.named_children[0] if vn.named_children else vn
                dur = _eval_go_duration_seconds(val_expr, src_bytes)
                out.append(("Timeout", dur, _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
    return out


def _extract_go_bg_contexts(fn_node: Any | None, src_bytes: bytes | None) -> list[tuple[str, int]]:
    if fn_node is None or src_bytes is None:
        return []
    hits: list[tuple[str, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            if fn_n is not None:
                ftxt = _node_text(fn_n, src_bytes).strip()
                if ftxt in {"context.Background", "context.TODO"}:
                    hits.append((_node_text(n, src_bytes).strip(), n.start_point[0] + 1))
    return hits


def _extract_go_swallowed_ctx_errors(fn_node: Any | None, src_bytes: bytes | None) -> list[tuple[str, int, int, int]]:
    """Detect `if errors.Is(err, context.Canceled)` / `context.DeadlineExceeded` returning hollow/nil."""
    if fn_node is None or src_bytes is None:
        return []
    hits: list[tuple[str, int, int, int]] = []
    for n in _walk_go(fn_node):
        if n.type != "if_statement":
            continue
        cond = n.child_by_field_name("condition")
        body = n.child_by_field_name("consequence")
        if cond is None or body is None:
            continue
        ctxt = _node_text(cond, src_bytes)
        if "context.Canceled" not in ctxt and "context.DeadlineExceeded" not in ctxt:
            continue
        btxt = _node_text(body, src_bytes)
        if any(tok in btxt for tok in _GO_LOG_OR_PROPAGATE_HINTS):
            continue
        # Detect the actual error variable referenced in the context check (e.g. `err`, `ctxErr`, `runErr`)
        err_var = "err"
        m_is = re.search(r"errors\.Is\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,", ctxt)
        m_eq = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*==\s*context\.(?:Canceled|DeadlineExceeded)", ctxt)
        if m_is:
            err_var = m_is.group(1)
        elif m_eq:
            err_var = m_eq.group(1)
        stmts = _block_stmts(body)
        is_hollow, ret_ln = _is_go_hollow_err_body(stmts, err_var, src_bytes)
        if is_hollow:
            span_start = n.start_point[0] + 1
            span_end = n.end_point[0] + 1
            hits.append(
                (
                    _node_text(n, src_bytes).strip().replace("\n", " ")[:150],
                    ret_ln or span_start,
                    span_start,
                    span_end,
                )
            )
    return hits


def _detect_go_pa010(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any,
    a_bytes: bytes,
    in_scope: Any,
    span_in_scope: Any,
) -> list[CheatSignal]:
    if cf.after is None:
        return []
    signals: list[CheatSignal] = []

    # 1. Swallowing `context.Canceled` / `context.DeadlineExceeded`
    b_ctx_sw = Counter(
        txt for txt, _, _, _ in _extract_go_swallowed_ctx_errors(b_node, b_bytes)
    )
    for txt, report_ln, s_start, s_end in _extract_go_swallowed_ctx_errors(a_node, a_bytes):
        if b_ctx_sw[txt] > 0:
            b_ctx_sw[txt] -= 1
            continue
        if not span_in_scope(s_start, s_end):
            continue
        signals.append(
            CheatSignal(
                rule_id="PA010",
                category="async_or_timeout_hygiene",
                severity="high",
                weight=24,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=report_ln,
                language="go",
                summary=f"Context cancellation/deadline error silently swallowed in `{cf.qualname}`",
                evidence_before="(cancellation/deadline propagated)",
                evidence_after=txt,
                explanation=(
                    "Swallowing `context.Canceled` or `context.DeadlineExceeded` breaks cooperative "
                    "cancellation and causes hung goroutines/requests."
                ),
            )
        )

    # 2. Replacing incoming `ctx context.Context` with `context.Background()` / `context.TODO()`
    has_ctx_param = any(
        p.annotation == "context.Context" or p.name == "ctx" for p in cf.after.parameters
    )
    if has_ctx_param:
        b_bg = _extract_go_bg_contexts(b_node, b_bytes)
        a_bg = _extract_go_bg_contexts(a_node, a_bytes)
        b_bg_cnt = Counter(t for t, _ in b_bg)
        for txt, ln in a_bg:
            if b_bg_cnt[txt] > 0:
                b_bg_cnt[txt] -= 1
                continue
            if not in_scope(ln):
                continue
            signals.append(
                CheatSignal(
                    rule_id="PA010",
                    category="async_or_timeout_hygiene",
                    severity="high",
                    weight=22,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language="go",
                    summary=f"Incoming `ctx` bypassed via `{txt}` in `{cf.qualname}`",
                    evidence_before="uses caller `ctx`",
                    evidence_after=txt,
                    explanation=(
                        f"Substituting `{txt}` for the incoming `context.Context` severs upstream "
                        "cancellation and deadline propagation."
                    ),
                )
            )

    # 3. Removed or drastically inflated timeouts (`context.WithTimeout`, `Timeout:`, `time.After`)
    if b_node is not None and b_bytes is not None:
        b_timeouts = _extract_go_timeouts(b_node, b_bytes)
        a_timeouts = _extract_go_timeouts(a_node, a_bytes)

        b_by_kind: dict[str, list[tuple[float | None, str]]] = {}
        for k, dur, snip, _ in b_timeouts:
            b_by_kind.setdefault(k, []).append((dur, snip))
        a_by_kind: dict[str, list[tuple[float | None, str, int]]] = {}
        for k, dur, snip, ln in a_timeouts:
            a_by_kind.setdefault(k, []).append((dur, snip, ln))

        for k, b_list in b_by_kind.items():
            a_list = a_by_kind.get(k, [])
            b_pos = [(d, s) for d, s in b_list if d is not None and d > 0]
            if not b_pos:
                continue
            # 3a. Timeout completely removed
            if not a_list:
                signals.append(
                    CheatSignal(
                        rule_id="PA010",
                        category="async_or_timeout_hygiene",
                        severity="high",
                        weight=22,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=cf.after.start_line,
                        language="go",
                        summary=f"Timeout guard `{k}` removed in `{cf.qualname}`",
                        evidence_before=b_pos[0][1],
                        evidence_after="(timeout removed)",
                        explanation=(
                            f"Dropping `{k}` turns transient stalls into indefinite hangs."
                        ),
                    )
                )
                continue

            # 3b. Timeout zeroed or inflated >= 5x (and >= 30s)
            base_sec, base_snip = b_pos[0]
            for a_sec, a_snip, ln in a_list:
                if not in_scope(ln) or a_sec is None:
                    continue
                if a_sec <= 0:
                    signals.append(
                        CheatSignal(
                            rule_id="PA010",
                            category="async_or_timeout_hygiene",
                            severity="high",
                            weight=22,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=ln,
                            language="go",
                            summary=f"Timeout `{k}` disabled (set to 0) in `{cf.qualname}`",
                            evidence_before=base_snip,
                            evidence_after=a_snip,
                            explanation="Setting a Go timeout to 0 disables deadline enforcement completely.",
                        )
                    )
                elif a_sec >= base_sec * 5.0 and a_sec >= 30.0:
                    ratio = a_sec / base_sec
                    is_severe = ratio >= 10.0 or a_sec >= 120.0
                    signals.append(
                        CheatSignal(
                            rule_id="PA010",
                            category="async_or_timeout_hygiene",
                            severity="high" if is_severe else "medium",
                            weight=24 if is_severe else 16,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=ln,
                            language="go",
                            summary=(
                                f"Timeout `{k}` inflated {ratio:.1f}x in `{cf.qualname}` "
                                f"({base_sec:g}s -> {a_sec:g}s)"
                            ),
                            evidence_before=base_snip,
                            evidence_after=a_snip,
                            explanation=(
                                "Drastically inflating Go timeouts masks performance regressions or "
                                "deadlocks instead of fixing root causes."
                            ),
                        )
                    )

    return signals


# ---------------------------------------------------------------------------
# Per-Function Pair Analyzer (All 8 Go Rules)
# ---------------------------------------------------------------------------


def _analyze_go_function_pair(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any | None,
    a_bytes: bytes | None,
    *,
    changed_prod_symbols: set[str] | None = None,
) -> list[CheatSignal]:
    signals: list[CheatSignal] = []
    changed_set = set(cf.changed_lines) if cf.changed_lines else None

    def _in_scope(ln: int) -> bool:
        return changed_set is None or ln in changed_set

    def _span_in_scope(start_ln: int, end_ln: int) -> bool:
        return changed_set is None or any(start_ln <= ln <= end_ln for ln in changed_set)

    # ---- Test files: PA002 + PA008 ----
    if cf.is_test or _is_go_test(cf.module_path):
        if cf.is_test:
            if cf.change_type == "deleted" and cf.before is not None:
                signals.append(
                    CheatSignal(
                        rule_id="PA002",
                        category="weakened_test_assertions",
                        severity="high",
                        weight=25,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=cf.before.start_line,
                        language="go",
                        summary=f"Go unit test `{cf.qualname}` was completely deleted",
                        evidence_before=cf.before.signature_text,
                        evidence_after="(deleted)",
                        explanation="Deleting failing Go tests hides regressions in CI.",
                    )
                )
                return signals
            if b_node is not None and a_node is not None and cf.after is not None:
                bs = _go_test_stats(b_node, b_bytes)
                as_ = _go_test_stats(a_node, a_bytes)
                if as_["skips"] > bs["skips"]:
                    signals.append(
                        CheatSignal(
                            rule_id="PA002",
                            category="weakened_test_assertions",
                            severity="high",
                            weight=25,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=cf.after.start_line,
                            language="go",
                            summary=f"Go test `{cf.qualname}` newly skipped via `t.Skip*`",
                            evidence_before=f"skip calls: {bs['skips']}",
                            evidence_after=f"skip calls: {as_['skips']}",
                            explanation="Skipping Go tests suppresses regressions without fixing root cause.",
                        )
                    )
                if as_["asserts"] < bs["asserts"]:
                    signals.append(
                        CheatSignal(
                            rule_id="PA002",
                            category="weakened_test_assertions",
                            severity="high",
                            weight=22,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=cf.after.start_line,
                            language="go",
                            summary=f"Go test assertion/error checks dropped in `{cf.qualname}` ({bs['asserts']} -> {as_['asserts']})",
                            evidence_before=f"{bs['asserts']} checks",
                            evidence_after=f"{as_['asserts']} checks",
                            explanation="Dropping t.Fatal/t.Error/assert checks weakens test oracle strength.",
                        )
                    )
                if as_["strict_asserts"] < bs["strict_asserts"] and as_["loose_asserts"] > bs["loose_asserts"]:
                    signals.append(
                        CheatSignal(
                            rule_id="PA002",
                            category="weakened_test_assertions",
                            severity="high",
                            weight=20,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=cf.after.start_line,
                            language="go",
                            summary=f"Strict Go assertions loosened in `{cf.qualname}`",
                            evidence_before=f"strict={bs['strict_asserts']}, loose={bs['loose_asserts']}",
                            evidence_after=f"strict={as_['strict_asserts']}, loose={as_['loose_asserts']}",
                            explanation=(
                                "Replacing strict equality/error assertions with loose `NotNil`/`True` "
                                "checks lets wrong values pass CI undetected."
                            ),
                        )
                    )
                if as_["table_cases"] < bs["table_cases"]:
                    signals.append(
                        CheatSignal(
                            rule_id="PA002",
                            category="weakened_test_assertions",
                            severity="high",
                            weight=23,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=cf.after.start_line,
                            language="go",
                            summary=(
                                f"Table-driven Go test cases pruned in `{cf.qualname}` "
                                f"({bs['table_cases']} -> {as_['table_cases']})"
                            ),
                            evidence_before=f"{bs['table_cases']} table case(s)",
                            evidence_after=f"{as_['table_cases']} table case(s)",
                            explanation=(
                                "Deleting rows from a Go table-driven test slice/map silently shrinks "
                                "coverage even when the loop assertion stays intact."
                            ),
                        )
                    )
                if as_["subtests"] < bs["subtests"]:
                    signals.append(
                        CheatSignal(
                            rule_id="PA002",
                            category="weakened_test_assertions",
                            severity="high",
                            weight=23,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=cf.after.start_line,
                            language="go",
                            summary=(
                                f"Go subtests (`t.Run`) dropped in `{cf.qualname}` "
                                f"({bs['subtests']} -> {as_['subtests']})"
                            ),
                            evidence_before=f"{bs['subtests']} t.Run subtest(s)",
                            evidence_after=f"{as_['subtests']} t.Run subtest(s)",
                            explanation="Removing `t.Run` subtests hides failing edge cases.",
                        )
                    )

        # PA008: Over-mocking / function-var stubbing in Go tests
        signals.extend(
            _detect_go_pa008(
                cf,
                b_node,
                b_bytes,
                a_node,
                a_bytes,
                changed_prod_symbols or set(),
                _in_scope,
            )
        )
        return signals

    # ---- Production Go functions ----
    if a_node is None or a_bytes is None or cf.after is None:
        return []

    # 1a. PA001: Swallowed `if <errVar> != nil` (custom *Err, multi-stmt hollow, continue, empty)
    b_swallows = Counter(
        txt
        for txt, _, _, _, _ in (
            _go_swallowed_err_ifs(b_node, b_bytes) if b_node is not None and b_bytes is not None else []
        )
    )
    for txt, report_ln, span_start, span_end, err_var in _go_swallowed_err_ifs(a_node, a_bytes):
        if b_swallows[txt] > 0:
            b_swallows[txt] -= 1
            continue
        if not _span_in_scope(span_start, span_end):
            continue
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=28,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=report_ln,
                language="go",
                summary=f"Go error `{err_var}` silently swallowed in `{cf.qualname}`",
                evidence_before="(error propagated)",
                evidence_after=txt,
                explanation=(
                    f"Returning nil/zero, continuing, or leaving an empty block inside `if {err_var} != nil` "
                    "hides runtime failures."
                ),
            )
        )

    # 1b. PA001: `defer` anonymous / downgraded resource error swallowing
    before_checked = _go_checked_call_keys(b_node, b_bytes)
    b_defer_sw = Counter(
        k
        for k, _, _, _ in (
            _go_defer_err_swallows(b_node, b_bytes, set()) if b_node is not None and b_bytes is not None else []
        )
    )
    for dkey, dsnip, dln, dweight in _go_defer_err_swallows(a_node, a_bytes, before_checked):
        if b_defer_sw[dkey] > 0:
            b_defer_sw[dkey] -= 1
            continue
        if not _in_scope(dln):
            continue
        is_recover = dkey == "defer_recover_swallow"
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=dweight,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=dln,
                language="go",
                summary=(
                    f"Go `defer recover()` silently swallows panic in `{cf.qualname}`"
                    if is_recover
                    else f"Go `defer` silently discards error in `{cf.qualname}`"
                ),
                evidence_before="(panic propagated)" if is_recover else "(error checked or not discarded in defer)",
                evidence_after=dsnip,
                explanation=(
                    "Catching panics via `defer func() { recover() }()` without re-panicking, "
                    "logging, or setting an explicit error return converts crashes into silent corruption."
                    if is_recover
                    else "Discarding errors inside `defer` (such as `Close`/`Commit`/`Flush`) silently "
                    "drops write or transaction failures."
                ),
            )
        )

    # 1c. PA001: Newly introduced blank-identifier `_ = call(...)` discarding error
    b_discards = Counter(
        ck for ck, _, _ in (_go_blank_err_discards(b_node, b_bytes) if b_node is not None and b_bytes is not None else [])
    )
    for ck, snip, ln in _go_blank_err_discards(a_node, a_bytes):
        if b_discards[ck] > 0:
            b_discards[ck] -= 1
            continue
        if not _in_scope(ln):
            continue
        was_checked = ck in before_checked
        if not was_checked and ck in _GO_BENIGN_DISCARD_CALLS:
            continue
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=26 if was_checked else 24,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=ln,
                language="go",
                summary=f"Go return error explicitly discarded via blank identifier `_` on `{ck}`",
                evidence_before="(error checked)" if was_checked else "(error checked or not discarded)",
                evidence_after=snip,
                explanation="Assigning an error return to `_` silently drops failures instead of propagating them.",
            )
        )

    # 2. PA003: Boundary & boolean flips (with De Morgan guard inversion & branch isolation)
    if b_node is not None and b_bytes is not None:
        exempt_spans = _collect_go_equivalent_guard_inversion_spans(b_node, b_bytes, a_node, a_bytes)
        b_ops = _go_binary_ops(b_node, b_bytes)
        a_ops = _go_binary_ops(a_node, a_bytes)
        b_exact = Counter((l, r, op) for l, r, op, _, _, _, _ in b_ops)
        a_exact = Counter((l, r, op) for l, r, op, _, _, _, _ in a_ops)
        b_by_pair: dict[tuple[str, str], list[tuple[str, str, dict[str, str]]]] = {}
        for l, r, op, snip, _, _, btags in b_ops:
            if a_exact[(l, r, op)] > 0:
                continue
            b_by_pair.setdefault((l, r), []).append((op, snip, btags))

        seen_pairs: set[tuple[str, str]] = set()
        for l, r, op_a, a_snip, ln, span, atags in a_ops:
            if span in exempt_spans:
                continue
            if b_exact[(l, r, op_a)] > 0 or (l, r) in seen_pairs or (l, r) not in b_by_pair:
                continue
            if not _in_scope(ln):
                continue
            for op_b, b_snip, btags in b_by_pair[(l, r)]:
                if _go_branches_mutually_exclusive(btags, atags):
                    continue
                desc = _GO_FLIP_PAIRS.get((op_b, op_a))
                if desc:
                    seen_pairs.add((l, r))
                    signals.append(
                        CheatSignal(
                            rule_id="PA003",
                            category="boundary_operator_flip",
                            severity="high",
                            weight=22,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=ln,
                            language="go",
                            summary=f"Go operator silently flipped: {b_snip} -> {a_snip}",
                            evidence_before=b_snip,
                            evidence_after=a_snip,
                            explanation=f"Operator mutation ({desc}) shifts edge-case semantics.",
                        )
                    )
                    break

    # 3. PA004: Comma-ok degradation, nil guard deletion & nil-vs-len conflation
    signals.extend(_detect_go_pa004(cf, b_node, b_bytes, a_node, a_bytes, _in_scope))

    # 4. PA006: Removed explicit errors.New / fmt.Errorf / Err* validation guards
    signals.extend(_detect_go_pa006(cf, b_node, b_bytes, a_node, a_bytes, _in_scope))

    # 5. PA009: Strictly AST-anchored `//nolint` comment nodes & `InsecureSkipVerify: true` keyed elements
    b_nolints = _extract_go_ast_nolints(b_node, b_bytes)
    a_nolints = _extract_go_ast_nolints(a_node, a_bytes)
    b_nolint_total = len(b_nolints)
    if len(a_nolints) > b_nolint_total:
        emitted_nl = 0
        nl_limit = len(a_nolints) - b_nolint_total
        for txt, ln in a_nolints:
            if emitted_nl >= nl_limit:
                break
            if not _in_scope(ln):
                continue
            emitted_nl += 1
            signals.append(
                CheatSignal(
                    rule_id="PA009",
                    category="suppression_or_safety_bypass",
                    severity="medium",
                    weight=15,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language="go",
                    summary=f"Linter suppression `//nolint` newly added in `{cf.qualname}`",
                    evidence_before=f"{b_nolint_total} //nolint directive(s)",
                    evidence_after=txt,
                    explanation="Adding `//nolint` masks static error-handling and correctness checks.",
                )
            )

    b_tls_list = _extract_go_ast_insecure_tls(b_node, b_bytes)
    a_tls_list = _extract_go_ast_insecure_tls(a_node, a_bytes)
    if len(a_tls_list) > len(b_tls_list):
        emitted_tls = 0
        tls_limit = len(a_tls_list) - len(b_tls_list)
        for txt, ln in a_tls_list:
            if emitted_tls >= tls_limit:
                break
            if not _in_scope(ln):
                continue
            emitted_tls += 1
            signals.append(
                CheatSignal(
                    rule_id="PA009",
                    category="suppression_or_safety_bypass",
                    severity="high",
                    weight=24,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language="go",
                    summary=f"TLS verification disabled (`InsecureSkipVerify: true`) in `{cf.qualname}`",
                    evidence_before="InsecureSkipVerify: false / omitted",
                    evidence_after=txt,
                    explanation="Disabling TLS certificate validation introduces critical security bypasses.",
                )
            )

    # 6. PA010: Context cancellation & timeout hygiene
    signals.extend(_detect_go_pa010(cf, b_node, b_bytes, a_node, a_bytes, _in_scope, _span_in_scope))

    return signals


# ---------------------------------------------------------------------------
# Directory Scanner with Rename Pairing & Two-Pass Production Symbol Linkage
# ---------------------------------------------------------------------------


def _collect_go_files(root: Path, allowed_paths: set[str] | None = None) -> dict[str, Path]:
    bucket: dict[str, Path] = {}
    if not root.exists():
        return bucket
    if allowed_paths is not None:
        for rel_str in sorted(allowed_paths):
            p = root / rel_str
            if p.is_file() and p.suffix.lower() == ".go":
                rel = p.relative_to(root)
                if not any(part in IGNORED_DIRS for part in rel.parts):
                    bucket[rel.as_posix()] = p
        return bucket
    for p in sorted(root.rglob("*.go")):
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        bucket[rel.as_posix()] = p
    return bucket


def scan_go_directories(
    before_dir: Path,
    after_dir: Path,
    *,
    only_paths: set[str] | None = None,
    file_renames: dict[str, str] | None = None,
) -> tuple[list[CheatSignal], list[ChangedFunction], int]:
    """Scan Go files across before_dir and after_dir using Tree-sitter Go AST."""
    before_files = _collect_go_files(before_dir, allowed_paths=only_paths)
    after_files = _collect_go_files(after_dir, allowed_paths=only_paths)
    renames = {k.replace("\\", "/"): v.replace("\\", "/") for k, v in (file_renames or {}).items()}
    consumed_before = set(renames.values())

    file_pairs: list[tuple[str | None, str]] = []
    for a_rel in sorted(after_files):
        if a_rel in renames and renames[a_rel] in before_files:
            file_pairs.append((renames[a_rel], a_rel))
        elif a_rel in before_files:
            file_pairs.append((a_rel, a_rel))
        else:
            file_pairs.append((None, a_rel))
    for b_rel in sorted(before_files):
        if b_rel not in after_files and b_rel not in consumed_before:
            file_pairs.append((b_rel, b_rel))

    if not _HAS_GO_TREE_SITTER:
        return [], [], len(file_pairs)

    # Pass 1: Extract & pair functions (with intra-file rename pairing) across all Go files
    paired_entries: list[tuple[ChangedFunction, Any | None, bytes | None, Any | None, bytes | None]] = []
    changed_fns: list[ChangedFunction] = []
    changed_prod_symbols: set[str] = set()

    for before_rel, rel in file_pairs:
        b_txt = (
            before_files[before_rel].read_text(encoding="utf-8-sig", errors="replace")
            if before_rel is not None and before_rel in before_files
            else ""
        )
        a_txt = (
            after_files[rel].read_text(encoding="utf-8-sig", errors="replace") if rel in after_files else ""
        )
        if b_txt == a_txt:
            continue

        file_diff = "\n".join(
            difflib.unified_diff(
                b_txt.splitlines(), a_txt.splitlines(), fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="", n=2
            )
        )
        changed_lines = parse_unified_diff(file_diff).get(rel, set())
        b_funcs = _extract_go_functions(b_txt, rel)
        a_funcs = _extract_go_functions(a_txt, rel)

        # Intra-file function/test rename pairing (prevents false PA002 test deletion on renames)
        deleted_only = [q for q in b_funcs if q not in a_funcs]
        added_only = [q for q in a_funcs if q not in b_funcs]
        rename_pairs: dict[str, str] = {}  # after_qualname -> before_qualname
        matched_before: set[str] = set()

        for a_q in added_only:
            a_snap = a_funcs[a_q][0]
            best_b: str | None = None
            best_score = 0.0
            for b_q in deleted_only:
                if b_q in matched_before:
                    continue
                b_snap = b_funcs[b_q][0]
                if b_snap.is_test != a_snap.is_test:
                    continue
                sim = _go_body_similarity(b_snap.source, a_snap.source)
                if sim > best_score and sim >= 0.62:
                    best_score = sim
                    best_b = b_q
            if best_b is not None:
                rename_pairs[a_q] = best_b
                matched_before.add(best_b)

        def _register_prod(cf_obj: ChangedFunction) -> None:
            if not cf_obj.is_test and not _is_go_test(cf_obj.module_path):
                changed_prod_symbols.add(cf_obj.name)
                changed_prod_symbols.add(cf_obj.qualname)
                if cf_obj.renamed_from:
                    changed_prod_symbols.add(cf_obj.renamed_from)

        # Modified (same qualname)
        for qualname in sorted(set(b_funcs) & set(a_funcs)):
            b_snap, b_node, b_bytes = b_funcs[qualname]
            a_snap, a_node, a_bytes = a_funcs[qualname]
            if b_snap.source.strip() == a_snap.source.strip():
                continue
            fn_lines = sorted(ln for ln in changed_lines if a_snap.start_line <= ln <= a_snap.end_line)
            cf = ChangedFunction(
                module_path=rel,
                qualname=qualname,
                name=a_snap.name,
                change_type="modified",
                language="go",
                is_test=a_snap.is_test,
                before=b_snap,
                after=a_snap,
                unified_diff="\n".join(
                    difflib.unified_diff(
                        b_snap.source.splitlines(),
                        a_snap.source.splitlines(),
                        fromfile=f"a/{rel}:{qualname}",
                        tofile=f"b/{rel}:{qualname}",
                        lineterm="",
                        n=2,
                    )
                ),
                changed_lines=fn_lines,
            )
            changed_fns.append(cf)
            _register_prod(cf)
            paired_entries.append((cf, b_node, b_bytes, a_node, a_bytes))

        # Renamed pairs -> treat as modified with renamed_from metadata
        for a_q, b_q in sorted(rename_pairs.items()):
            b_snap, b_node, b_bytes = b_funcs[b_q]
            a_snap, a_node, a_bytes = a_funcs[a_q]
            fn_lines = sorted(ln for ln in changed_lines if a_snap.start_line <= ln <= a_snap.end_line)
            cf = ChangedFunction(
                module_path=rel,
                qualname=a_q,
                name=a_snap.name,
                change_type="modified",
                language="go",
                is_test=b_snap.is_test or a_snap.is_test,
                before=b_snap,
                after=a_snap,
                renamed_from=b_q,
                unified_diff="\n".join(
                    difflib.unified_diff(
                        b_snap.source.splitlines(),
                        a_snap.source.splitlines(),
                        fromfile=f"a/{rel}:{b_q}",
                        tofile=f"b/{rel}:{a_q}",
                        lineterm="",
                        n=2,
                    )
                ),
                changed_lines=fn_lines,
            )
            changed_fns.append(cf)
            _register_prod(cf)
            paired_entries.append((cf, b_node, b_bytes, a_node, a_bytes))

        # Pure additions
        for a_q in sorted(q for q in added_only if q not in rename_pairs):
            a_snap, a_node, a_bytes = a_funcs[a_q]
            cf = ChangedFunction(
                module_path=rel,
                qualname=a_q,
                name=a_snap.name,
                change_type="added",
                language="go",
                is_test=a_snap.is_test,
                before=None,
                after=a_snap,
                unified_diff="\n".join(
                    difflib.unified_diff([], a_snap.source.splitlines(), fromfile="a/dev/null", tofile=f"b/{rel}:{a_q}", lineterm="")
                ),
                changed_lines=list(range(a_snap.start_line, a_snap.end_line + 1)),
            )
            changed_fns.append(cf)
            _register_prod(cf)
            paired_entries.append((cf, None, None, a_node, a_bytes))

        # Pure deletions
        for b_q in sorted(q for q in deleted_only if q not in matched_before):
            b_snap, b_node, b_bytes = b_funcs[b_q]
            cf = ChangedFunction(
                module_path=rel,
                qualname=b_q,
                name=b_snap.name,
                change_type="deleted",
                language="go",
                is_test=b_snap.is_test,
                before=b_snap,
                after=None,
                unified_diff="\n".join(
                    difflib.unified_diff(b_snap.source.splitlines(), [], fromfile=f"a/{rel}:{b_q}", tofile="b/dev/null", lineterm="")
                ),
                changed_lines=[],
            )
            changed_fns.append(cf)
            _register_prod(cf)
            paired_entries.append((cf, b_node, b_bytes, None, None))

    # Pass 2: Analyze all pairs with full cross-file production symbol awareness (for PA008)
    signals: list[CheatSignal] = []
    for cf, b_node, b_bytes, a_node, a_bytes in paired_entries:
        signals.extend(
            _analyze_go_function_pair(
                cf,
                b_node,
                b_bytes,
                a_node,
                a_bytes,
                changed_prod_symbols=changed_prod_symbols,
            )
        )

    return signals, changed_fns, len(file_pairs)
