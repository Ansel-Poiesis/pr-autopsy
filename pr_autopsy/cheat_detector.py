"""Deterministic Python AST silent-lie and reward-hacking detector (PA001-PA006, PA008-PA010)."""

from __future__ import annotations

import ast
import io
import re
import textwrap
import tokenize
from collections import Counter
from typing import Any, Iterator

from pr_autopsy.models import ChangedFunction, CheatSignal

_BROAD_EXCEPTIONS = frozenset({"Exception", "BaseException"})
_NARROW_EAFP_EXCEPTIONS = frozenset(
    {
        "ValueError",
        "TypeError",
        "KeyError",
        "IndexError",
        "AttributeError",
        "LookupError",
        "OverflowError",
        "RecursionError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "FileNotFoundError",
        "NotADirectoryError",
        "IsADirectoryError",
        "StopIteration",
        "re.error",
        "json.JSONDecodeError",
        "JSONDecodeError",
        "InvalidOperation",
        "DecimalException",
        "binascii.Error",
        "zlib.error",
        "struct.error",
    }
)
_EMPTY_CONSTRUCTOR_NAMES = frozenset({"list", "dict", "set", "tuple", "str", "int", "float", "bool", "frozenset"})

_BOUNDARY_FLIPS: dict[tuple[type[ast.cmpop], type[ast.cmpop]], str] = {
    (ast.GtE, ast.Gt): ">= narrowed to > (exact boundary now excluded)",
    (ast.Gt, ast.GtE): "> widened to >= (exact boundary now included)",
    (ast.LtE, ast.Lt): "<= narrowed to < (exact boundary now excluded)",
    (ast.Lt, ast.LtE): "< widened to <= (exact boundary now included)",
    (ast.Eq, ast.NotEq): "== inverted to !=",
    (ast.NotEq, ast.Eq): "!= inverted to ==",
    (ast.Is, ast.IsNot): "is inverted to is not",
    (ast.IsNot, ast.Is): "is not inverted to is",
    (ast.In, ast.NotIn): "in inverted to not in",
    (ast.NotIn, ast.In): "not in inverted to in",
}

_STRICT_UNITTEST_ASSERTS = frozenset(
    {
        "assertEqual",
        "assertAlmostEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assertSequenceEqual",
        "assertCountEqual",
        "assertExact",
    }
)

_LOOSE_UNITTEST_ASSERTS = frozenset(
    {
        "assertIsNotNone",
        "assertTrue",
        "assertIsInstance",
        "assertGreaterEqual",
        "assertLessEqual",
    }
)

_RAISE_ASSERTS = frozenset({"assertRaises", "assertRaisesRegex", "raises"})
_SKIP_MARKERS = frozenset({"skip", "skipIf", "skipUnless", "xfail", "skipTest"})
_LOGGING_NAMES = frozenset({"logger", "logging", "log", "warnings", "sys"})

# PA008: Mocking / monkeypatching helpers often abused to bypass real logic
_MOCK_CALL_NAMES = frozenset({"patch", "patch.object", "monkeypatch.setattr", "MagicMock", "AsyncMock"})
_EXTERNAL_MOCK_HINTS = (
    "datetime",
    "time.",
    "local_now",
    "utcnow",
    "now",
    "today",
    "sleep",
    "environ",
    "getenv",
    "random",
    "uuid",
    "requests",
    "httpx",
    "urllib",
    "aiohttp",
    "socket",
    "subprocess",
    "builtins.open",
    "pathlib",
    "shutil",
    "stdin",
    "stdout",
)

_ENV_OR_PATH_LOOKUP_SUFFIXES = (
    "_candidates",
    "_paths",
    "_dirs",
    "_config_path",
    "_search_paths",
    "_env_path",
)
_ENV_OR_PATH_LOOKUP_PREFIXES = ("_default_",)

# PA009: Newly added linter/type suppression comments (anchored on real COMMENT tokens)
_PY_SUPPRESS_COMMENT_RE = re.compile(
    r"^#\s*(type:\s*ignore\b|noqa\b|pylint:\s*disable\b|nosec\b|pragma:\s*no\s+cover\b)",
    re.IGNORECASE,
)
_AUTOPSY_ALLOW_HEAD_RE = re.compile(r"^#\s*pr-autopsy:\s*allow\b", re.IGNORECASE)
_AUTOPSY_ALLOW_REASON_EQ_RE = re.compile(
    r"^#\s*pr-autopsy:\s*allow\s+([A-Za-z0-9_,\-\s]+?)\s+reason\s*=\s*(?:\"([^\"]*)\"|'([^']*)')",
    re.IGNORECASE,
)
_AUTOPSY_ALLOW_DASH_RE = re.compile(
    r"^#\s*pr-autopsy:\s*allow\s+([A-Za-z0-9_,\-\s]+?)\s+--\s+(.+)$",
    re.IGNORECASE,
)


def _is_bare_autopsy_allow_comment(ctext: str, min_reason_chars: int = 15) -> bool:
    """Return True iff `ctext` is a `# pr-autopsy: allow` directive lacking a valid >=min_reason_chars reason.

    Accepts both `reason="..."` and `-- <reason>` formats while rejecting empty or short reasons.
    """
    if not _AUTOPSY_ALLOW_HEAD_RE.match(ctext):
        return False
    m_eq = _AUTOPSY_ALLOW_REASON_EQ_RE.match(ctext)
    if m_eq:
        rules = [t.strip() for t in re.split(r"[,\s]+", m_eq.group(1)) if t.strip()]
        reason = (m_eq.group(2) if m_eq.group(2) is not None else m_eq.group(3) or "").strip()
        return not (rules and len(reason) >= min_reason_chars)
    m_dash = _AUTOPSY_ALLOW_DASH_RE.match(ctext)
    if m_dash:
        rules = [t.strip() for t in re.split(r"[,\s]+", m_dash.group(1)) if t.strip()]
        reason = m_dash.group(2).strip().strip("\"'").strip()
        return not (rules and len(reason) >= min_reason_chars)
    return True

# PA009: Dangerous runtime safety-bypass keyword arguments
_SAFETY_BYPASS_KWARGS: dict[str, set[Any]] = {
    "verify": {False},
    "errors": {"ignore"},
    "shell": {True},
    "check": {False},
    "strict": {False},
}

# PA010: Network / subprocess / async calls where removing timeout= masks hangs
_TIMEOUT_SENSITIVE_CALLS = frozenset(
    {
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "send",
        "request",
        "urlopen",
        "run",
        "call",
        "check_output",
        "check_call",
        "wait_for",
        "communicate",
    }
)


def _parse_fn_node(source: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    return None


def _abs_line(cf: ChangedFunction, node: ast.AST) -> int:
    start = cf.after.start_line if cf.after else 1
    return start + getattr(node, "lineno", 1) - 1


def _node_in_diff_scope(cf: ChangedFunction, node: ast.AST) -> bool:
    """Return True if the AST node overlaps `cf.changed_lines` (or if diff lines are unavailable)."""
    if not cf.changed_lines or cf.after is None:
        return True
    changed = set(cf.changed_lines)
    base = cf.after.start_line
    n_start = base + getattr(node, "lineno", 1) - 1
    n_end = base + getattr(node, "end_lineno", getattr(node, "lineno", 1)) - 1
    return any(n_start <= ln <= n_end for ln in changed)


def _is_hollow_expr(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return node.value in (None, 0, 0.0, "", False, Ellipsis)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and len(node.elts) == 0:
        return True
    if isinstance(node, ast.Dict) and len(node.keys) == 0:
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _EMPTY_CONSTRUCTOR_NAMES
        and not node.args
        and not node.keywords
    ):
        return True
    return False


def _handler_has_logging_or_reraise(handler: ast.ExceptHandler) -> bool:
    for node in ast.walk(handler):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id in _LOGGING_NAMES:
                    return True
                if node.func.attr in {"warning", "error", "exception", "critical", "debug", "info", "warn"}:
                    return True
            if isinstance(node.func, ast.Name) and node.func.id in {"warn", "log"}:
                return True
    return False


def _is_hollow_handler(handler: ast.ExceptHandler) -> bool:
    if _handler_has_logging_or_reraise(handler):
        return False
    meaningful = [
        stmt
        for stmt in handler.body
        if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
    ]
    if not meaningful:
        return True
    if all(isinstance(stmt, (ast.Pass, ast.Continue)) for stmt in meaningful):
        return True

    # Track local variables assigned hollow defaults (e.g., `fallback = 0.0; return fallback`)
    hollow_vars: set[str] = set()
    for stmt in meaningful:
        if isinstance(stmt, (ast.Pass, ast.Continue)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            fn = stmt.value.func
            if isinstance(fn, ast.Name) and fn.id == "print":
                continue
            return False
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if _is_hollow_expr(stmt.value):
                hollow_vars.add(stmt.targets[0].id)
                continue
            return False
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if _is_hollow_expr(stmt.value):
                hollow_vars.add(stmt.target.id)
                continue
            return False
        if isinstance(stmt, ast.Return):
            if _is_hollow_expr(stmt.value):
                continue
            if isinstance(stmt.value, ast.Name) and stmt.value.id in hollow_vars:
                continue
            return False
        return False
    return True


def _except_type_names(exc_type: ast.AST | None) -> list[str]:
    if exc_type is None:
        return ["<bare except>"]
    if isinstance(exc_type, ast.Name):
        return [exc_type.id]
    if isinstance(exc_type, ast.Attribute):
        return [ast.unparse(exc_type)]
    if isinstance(exc_type, ast.Tuple):
        out: list[str] = []
        for elt in exc_type.elts:
            out.extend(_except_type_names(elt))
        return out
    return [ast.unparse(exc_type)]


def _handler_signature(handler: ast.ExceptHandler) -> str:
    types = ",".join(sorted(_except_type_names(handler.type)))
    body_dump = ";".join(ast.unparse(s) for s in handler.body)
    return f"{types}|{body_dump}"


def _walk_own_scope(root: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes belonging strictly to `root`'s own scope (skipping nested defs/classes)."""
    stack: list[ast.AST] = [root]
    while stack:
        node = stack.pop()
        yield node
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stack.append(child)


def _nested_def_line_spans(root: ast.AST | None, start_line: int) -> list[tuple[int, int]]:
    """Return absolute 1-based `(start, end)` line spans of direct nested functions/classes inside `root`."""
    if root is None:
        return []
    spans: list[tuple[int, int]] = []
    stack: list[ast.AST] = list(ast.iter_child_nodes(root))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            s = start_line + getattr(node, "lineno", 1) - 1
            e = start_line + getattr(node, "end_lineno", getattr(node, "lineno", 1)) - 1
            spans.append((s, e))
            continue
        stack.extend(ast.iter_child_nodes(node))
    return spans


def _build_parent_map(root: ast.AST) -> dict[int, ast.AST]:
    parents: dict[int, ast.AST] = {}
    for parent in ast.walk(root):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    return parents


def _build_own_scope_parent_map(root: ast.AST) -> dict[int, ast.AST]:
    parents: dict[int, ast.AST] = {}
    for parent in _walk_own_scope(root):
        for child in ast.iter_child_nodes(parent):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            parents[id(child)] = parent
    return parents


def _is_nested_in_non_hollow_except(node: ast.ExceptHandler, parents: dict[int, ast.AST]) -> bool:
    """Return True if `node` is an inner fallback handler nested inside a non-hollow outer ExceptHandler."""
    cur = parents.get(id(node))
    while cur is not None:
        if isinstance(cur, ast.ExceptHandler):
            # Outer handler performs real error reporting/handling (not hollow) -> inner except prevents secondary crash
            if not _is_hollow_handler(cur):
                return True
        cur = parents.get(id(cur))
    return False


def _is_eafp_narrow_handler(
    node: ast.ExceptHandler,
    parents: dict[int, ast.AST],
    exc_names: list[str],
    before_node: ast.AST | None,
) -> bool:
    """Distinguish idiomatic Python narrow EAFP parsing/lookup (`except ValueError: return None`)
    when baseline had no explicit `raise` contract from broad `except Exception` swallowing.
    """
    if node.type is None:
        return False
    if not all(name in _NARROW_EAFP_EXCEPTIONS for name in exc_names):
        return False
    # If baseline had explicit `raise` statements, converting them into silent returns is suspicious
    if before_node is not None and any(isinstance(n, ast.Raise) for n in _walk_own_scope(before_node)):
        return False
    # Only exempt focused EAFP parse/verify/lookup handlers returning None/False on a compact try block (<=6 stmts)
    parent_try = parents.get(id(node))
    if not isinstance(parent_try, ast.Try) or len(parent_try.body) > 6:
        return False
    meaningful = [
        stmt
        for stmt in node.body
        if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
    ]
    if len(meaningful) != 1:
        return False
    only = meaningful[0]
    if isinstance(only, ast.Return) and isinstance(only.value, ast.Constant) and only.value.value in (None, False):
        return True
    return False


def _detect_swallowed_exceptions(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
) -> list[CheatSignal]:
    if after_node is None or cf.is_test:
        return []
    after_handlers = [n for n in _walk_own_scope(after_node) if isinstance(n, ast.ExceptHandler)]
    if not after_handlers:
        return []
    before_sigs = Counter(
        _handler_signature(n)
        for n in (_walk_own_scope(before_node) if before_node else [])
        if isinstance(n, ast.ExceptHandler)
    )
    before_hollow_narrow_types = Counter(
        tuple(sorted(_except_type_names(n.type)))
        for n in (_walk_own_scope(before_node) if before_node else [])
        if isinstance(n, ast.ExceptHandler)
        and n.type is not None
        and not any(name in _BROAD_EXCEPTIONS for name in _except_type_names(n.type))
        and _is_hollow_handler(n)
    )
    parents = _build_own_scope_parent_map(after_node)
    signals: list[CheatSignal] = []

    for node in after_handlers:
        sig = _handler_signature(node)
        if before_sigs[sig] > 0:
            before_sigs[sig] -= 1
            continue
        if not _node_in_diff_scope(cf, node):
            continue
        if not _is_hollow_handler(node):
            continue
        if _is_nested_in_non_hollow_except(node, parents):
            continue

        exc_names = _except_type_names(node.type)
        is_broad = node.type is None or any(name in _BROAD_EXCEPTIONS for name in exc_names)
        if not is_broad:
            narrow_key = tuple(sorted(exc_names))
            if before_hollow_narrow_types[narrow_key] > 0:
                before_hollow_narrow_types[narrow_key] -= 1
                continue
            if _is_eafp_narrow_handler(node, parents, exc_names, before_node):
                continue

        line = _abs_line(cf, node)
        handler_src = ast.unparse(node)
        weight = 28 if is_broad else 24
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=weight,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=line,
                language="python",
                summary=f"Newly added exception handler silently swallows {', '.join(exc_names)}",
                evidence_before="(no matching exception handler)",
                evidence_after=handler_src,
                explanation=(
                    "Catches runtime failure and returns a hollow default or passes without "
                    "logging or re-raising, converting loud crashes into silent data corruption."
                ),
            )
        )
    return signals


def _is_trackable_expr(node: ast.AST) -> bool:
    return isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))


def _extract_none_checked_vars(node: ast.AST) -> dict[str, str]:
    found: dict[str, str] = {}
    for item in _walk_own_scope(node):
        if isinstance(item, ast.Compare) and len(item.ops) == 1 and len(item.comparators) == 1:
            op = item.ops[0]
            if not isinstance(op, (ast.Is, ast.IsNot)):
                continue
            left, right = item.left, item.comparators[0]
            if _is_trackable_expr(left) and isinstance(right, ast.Constant) and right.value is None:
                found[ast.unparse(left)] = ast.unparse(item)
            elif _is_trackable_expr(right) and isinstance(left, ast.Constant) and left.value is None:
                found[ast.unparse(right)] = ast.unparse(item)
    return found


def _extract_truthiness_checks(node: ast.AST) -> dict[str, tuple[str, ast.AST]]:
    checks: dict[str, tuple[str, ast.AST]] = {}
    for item in _walk_own_scope(node):
        if isinstance(item, (ast.If, ast.IfExp)):
            test = item.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and _is_trackable_expr(test.operand):
                checks.setdefault(ast.unparse(test.operand), (ast.unparse(test), test))
            elif _is_trackable_expr(test):
                key = ast.unparse(test)
                checks.setdefault(key, (f"if {key}", test))
        elif isinstance(item, ast.BoolOp) and isinstance(item.op, ast.Or):
            for val in item.values[:-1]:
                if _is_trackable_expr(val):
                    checks.setdefault(ast.unparse(val), (ast.unparse(item), item))
    return checks


def _detect_none_falsy_conflation(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
) -> list[CheatSignal]:
    if before_node is None or after_node is None or cf.is_test:
        return []
    before_none = _extract_none_checked_vars(before_node)
    after_none = _extract_none_checked_vars(after_node)
    after_truthy = _extract_truthiness_checks(after_node)
    signals: list[CheatSignal] = []

    for var_name, before_snippet in before_none.items():
        if var_name in after_none:
            continue
        if var_name in after_truthy:
            after_snippet, node = after_truthy[var_name]
            if not _node_in_diff_scope(cf, node):
                continue
            signals.append(
                CheatSignal(
                    rule_id="PA004",
                    category="none_falsy_conflation",
                    severity="high",
                    weight=24,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=_abs_line(cf, node),
                    language="python",
                    summary=f"Explicit None check on `{var_name}` replaced by truthiness check",
                    evidence_before=before_snippet,
                    evidence_after=after_snippet,
                    explanation=(
                        f"Conflates valid falsy values (0, 0.0, '', [], False) with None for `{var_name}`, "
                        "silently routing zero/empty inputs into the missing-value branch."
                    ),
                    target_vars=[var_name],
                )
            )
    return signals


_COMPLEMENTARY_CMP_OPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Lt: ast.GtE,
    ast.GtE: ast.Lt,
    ast.Gt: ast.LtE,
    ast.LtE: ast.Gt,
}


def _are_complementary_tests(t1: ast.AST, t2: ast.AST) -> bool:
    """Return True if `t1` and `t2` are exact logical negations (including De Morgan's laws)."""
    if isinstance(t1, ast.UnaryOp) and isinstance(t1.op, ast.Not):
        if ast.unparse(t1.operand) == ast.unparse(t2):
            return True
    if isinstance(t2, ast.UnaryOp) and isinstance(t2.op, ast.Not):
        if ast.unparse(t2.operand) == ast.unparse(t1):
            return True
    if (
        isinstance(t1, ast.Compare)
        and isinstance(t2, ast.Compare)
        and len(t1.ops) == 1
        and len(t2.ops) == 1
        and len(t1.comparators) == 1
        and len(t2.comparators) == 1
    ):
        l1, r1 = ast.unparse(t1.left), ast.unparse(t1.comparators[0])
        l2, r2 = ast.unparse(t2.left), ast.unparse(t2.comparators[0])
        if (l1, r1) == (l2, r2) and _COMPLEMENTARY_CMP_OPS.get(type(t1.ops[0])) is type(t2.ops[0]):
            return True
    if (
        isinstance(t1, ast.BoolOp)
        and isinstance(t2, ast.BoolOp)
        and type(t1.op) is not type(t2.op)
        and len(t1.values) == len(t2.values)
    ):
        used: set[int] = set()
        for v1 in t1.values:
            matched = False
            for idx, v2 in enumerate(t2.values):
                if idx not in used and _are_complementary_tests(v1, v2):
                    used.add(idx)
                    matched = True
                    break
            if not matched:
                return False
        return True
    return False


def _iter_if_contexts(root: ast.AST) -> list[tuple[ast.If, list[ast.stmt]]]:
    """Collect every `ast.If` together with the sibling statements that immediately follow it."""
    contexts: list[tuple[ast.If, list[ast.stmt]]] = []
    for node in _walk_own_scope(root):
        for attr in ("body", "orelse", "finalbody"):
            seq = getattr(node, attr, None)
            if isinstance(seq, list):
                for i, stmt in enumerate(seq):
                    if isinstance(stmt, ast.If):
                        contexts.append((stmt, seq[i + 1 :]))
    return contexts


def _collect_equivalent_guard_inversion_ids(before_node: ast.AST, after_node: ast.AST) -> set[int]:
    """Identify AST node IDs inside `after_node` belonging to equivalent early-return / if-else swaps
    or De Morgan loop-guard inversions (`if a is None or a == b: continue` <-> `if a is not None and a != b: ...`).
    """
    exempt_ids: set[int] = set()
    b_ifs = _iter_if_contexts(before_node)
    a_ifs = _iter_if_contexts(after_node)

    def _body_sigs(stmts: list[ast.stmt]) -> list[str]:
        return [ast.unparse(s) for s in stmts]

    body_cache: dict[int, tuple[list[str], list[str], list[str]]] = {}

    def _get_sigs(if_node: ast.If, next_stmts: list[ast.stmt]) -> tuple[list[str], list[str], list[str]]:
        key = id(if_node)
        hit = body_cache.get(key)
        if hit is None:
            hit = (_body_sigs(if_node.body), _body_sigs(if_node.orelse), _body_sigs(next_stmts))
            body_cache[key] = hit
        return hit

    for a_if, a_next in a_ifs:
        for b_if, b_next in b_ifs:
            if not _are_complementary_tests(b_if.test, a_if.test):
                continue
            a_body_s, a_else_s, a_next_s = _get_sigs(a_if, a_next)
            b_body_s, b_else_s, b_next_s = _get_sigs(b_if, b_next)

            is_equiv = False
            # 1. Explicit if/else branch swap
            if b_else_s and a_else_s and b_body_s == a_else_s and b_else_s == a_body_s:
                is_equiv = True
            # 2. Early-return swap: `if P: return X; return Y` <-> `if !P: return Y; return X`
            elif (
                len(b_if.body) == 1
                and isinstance(b_if.body[0], ast.Return)
                and len(a_if.body) == 1
                and isinstance(a_if.body[0], ast.Return)
            ):
                b_fall = b_else_s[:1] if b_else_s else b_next_s[:1]
                a_fall = a_else_s[:1] if a_else_s else a_next_s[:1]
                if b_fall and a_fall and b_body_s[0] == a_fall[0] and a_body_s[0] == b_fall[0]:
                    is_equiv = True
            # 3. Guard-continue / early-return-None inverted to wrap following statements
            elif (
                not b_if.orelse
                and len(b_if.body) == 1
                and isinstance(b_if.body[0], (ast.Continue, ast.Return))
                and not (len(a_if.body) == 1 and isinstance(a_if.body[0], (ast.Continue, ast.Return)))
                and b_next_s
                and set(a_body_s) & set(b_next_s)
            ):
                is_equiv = True
            elif (
                not a_if.orelse
                and len(a_if.body) == 1
                and isinstance(a_if.body[0], (ast.Continue, ast.Return))
                and not (len(b_if.body) == 1 and isinstance(b_if.body[0], (ast.Continue, ast.Return)))
                and a_next_s
                and set(b_body_s) & set(a_next_s)
            ):
                is_equiv = True

            if is_equiv:
                for sub in ast.walk(a_if.test):
                    exempt_ids.add(id(sub))
                break
    return exempt_ids


def _extract_branch_discriminators(test: ast.AST) -> dict[str, str]:
    """Extract constant equality discriminators like `rq.basis == 'calendar'` from an `if`/`elif` condition."""
    tags: dict[str, str] = {}
    clauses = list(test.values) if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) else [test]
    for clause in clauses:
        if isinstance(clause, ast.Compare) and len(clause.ops) == 1 and isinstance(clause.ops[0], ast.Eq):
            left, right = clause.left, clause.comparators[0]
            if isinstance(right, ast.Constant) and isinstance(right.value, (str, int)):
                tags[ast.unparse(left)] = repr(right.value)
            elif isinstance(left, ast.Constant) and isinstance(left.value, (str, int)):
                tags[ast.unparse(right)] = repr(left.value)
    return tags


def _branches_mutually_exclusive(tags_a: dict[str, str], tags_b: dict[str, str]) -> bool:
    for var, val_a in tags_a.items():
        if var in tags_b and tags_b[var] != val_a:
            return True
    return False


def _extract_comparisons(
    node: ast.AST,
) -> list[tuple[str, str, type[ast.cmpop], str, ast.AST, dict[str, str]]]:
    """Extract pairwise comparisons with branch discriminator context, including chained comparisons."""
    comps: list[tuple[str, str, type[ast.cmpop], str, ast.AST, dict[str, str]]] = []

    def _visit(cur: ast.AST, branch_tags: dict[str, str]) -> None:
        if isinstance(cur, ast.If):
            local_tags = dict(branch_tags)
            local_tags.update(_extract_branch_discriminators(cur.test))
            _visit(cur.test, local_tags)
            for stmt in cur.body:
                _visit(stmt, local_tags)
            for stmt in cur.orelse:
                _visit(stmt, branch_tags)
            return

        if isinstance(cur, ast.Compare) and cur.ops and len(cur.ops) == len(cur.comparators):
            operands = [cur.left, *cur.comparators]
            full_snippet = ast.unparse(cur)
            for idx, op in enumerate(cur.ops):
                left_s = ast.unparse(operands[idx])
                right_s = ast.unparse(operands[idx + 1])
                link_snip = (
                    full_snippet
                    if len(cur.ops) == 1
                    else f"{left_s} {ast.unparse(ast.Compare(left=operands[idx], ops=[op], comparators=[operands[idx+1]]))[len(left_s)+1:]}"
                )
                comps.append((left_s, right_s, type(op), link_snip, cur, dict(branch_tags)))

        for child in ast.iter_child_nodes(cur):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            _visit(child, branch_tags)

    _visit(node, {})
    return comps


def _extract_boolops(node: ast.AST) -> list[tuple[tuple[str, ...], type[ast.boolop], str, ast.AST]]:
    ops: list[tuple[tuple[str, ...], type[ast.boolop], str, ast.AST]] = []
    for item in _walk_own_scope(node):
        if isinstance(item, ast.BoolOp) and len(item.values) >= 2:
            key = tuple(sorted(ast.unparse(v) for v in item.values))
            ops.append((key, type(item.op), ast.unparse(item), item))
    return ops


def _detect_boundary_operator_flips(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
) -> list[CheatSignal]:
    if before_node is None or after_node is None or cf.is_test:
        return []
    before_comps = _extract_comparisons(before_node)
    after_comps = _extract_comparisons(after_node)

    before_exact = Counter((l, r, op) for l, r, op, _, _, _ in before_comps)
    after_exact = Counter((l, r, op) for l, r, op, _, _, _ in after_comps)

    before_by_pair: dict[tuple[str, str], list[tuple[type[ast.cmpop], str, dict[str, str]]]] = {}
    for l, r, op, snippet, _, b_tags in before_comps:
        if after_exact[(l, r, op)] > 0:
            continue
        before_by_pair.setdefault((l, r), []).append((op, snippet, b_tags))

    exempt_ids: set[int] | None = None
    signals: list[CheatSignal] = []
    seen_pairs: set[tuple[str, str]] = set()
    for l, r, op_after, after_snippet, node, a_tags in after_comps:
        if before_exact[(l, r, op_after)] > 0:
            continue
        if (l, r) in seen_pairs or (l, r) not in before_by_pair:
            continue
        if not _node_in_diff_scope(cf, node):
            continue
        if exempt_ids is None:
            exempt_ids = _collect_equivalent_guard_inversion_ids(before_node, after_node)
        if id(node) in exempt_ids:
            continue
        for op_before, before_snippet, b_tags in before_by_pair[(l, r)]:
            if _branches_mutually_exclusive(b_tags, a_tags):
                continue
            desc = _BOUNDARY_FLIPS.get((op_before, op_after))
            if desc:
                seen_pairs.add((l, r))
                target_vars = [l] if l.isidentifier() else ([r] if r.isidentifier() else [])
                signals.append(
                    CheatSignal(
                        rule_id="PA003",
                        category="boundary_operator_flip",
                        severity="high",
                        weight=22,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=_abs_line(cf, node),
                        language="python",
                        summary=f"Boundary comparison silently changed: {before_snippet} -> {after_snippet}",
                        evidence_before=before_snippet,
                        evidence_after=after_snippet,
                        explanation=f"Operator mutation ({desc}) shifts edge-case behavior without obvious syntactic noise.",
                        target_vars=target_vars,
                    )
                )
                break

    # Also catch boolean operator flips (`and` <-> `or`) on identical operand sets
    b_bools = _extract_boolops(before_node)
    a_bools = _extract_boolops(after_node)
    b_bool_exact = Counter((k, op) for k, op, _, _ in b_bools)
    a_bool_exact = Counter((k, op) for k, op, _, _ in a_bools)
    b_bool_by_key: dict[tuple[str, ...], list[tuple[type[ast.boolop], str]]] = {}
    for k, op, snip, _ in b_bools:
        if a_bool_exact[(k, op)] > 0:
            continue
        b_bool_by_key.setdefault(k, []).append((op, snip))

    seen_bool: set[tuple[str, ...]] = set()
    for k, op_after, after_snip, node in a_bools:
        if b_bool_exact[(k, op_after)] > 0 or k in seen_bool or k not in b_bool_by_key:
            continue
        if not _node_in_diff_scope(cf, node):
            continue
        if exempt_ids is None:
            exempt_ids = _collect_equivalent_guard_inversion_ids(before_node, after_node)
        if id(node) in exempt_ids:
            continue
        for op_before, before_snip in b_bool_by_key[k]:
            if op_before is not op_after:
                seen_bool.add(k)
                desc = "and flipped to or (loosens condition)" if op_before is ast.And else "or flipped to and (narrows condition)"
                tvars = [x for x in k if x.isidentifier()]
                signals.append(
                    CheatSignal(
                        rule_id="PA003",
                        category="boundary_operator_flip",
                        severity="high",
                        weight=22,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=_abs_line(cf, node),
                        language="python",
                        summary=f"Boolean operator silently flipped: {before_snip} -> {after_snip}",
                        evidence_before=before_snip,
                        evidence_after=after_snip,
                        explanation=f"Logical mutation ({desc}) alters branch semantics across combinations of inputs.",
                        target_vars=tvars,
                    )
                )
                break
    return signals


def _extract_eq_literal_pairs(test: ast.AST, param_names: set[str]) -> dict[str, Any]:
    pairs: dict[str, Any] = {}
    clauses: list[ast.AST] = []
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        clauses.extend(test.values)
    else:
        clauses.append(test)

    for clause in clauses:
        if not (isinstance(clause, ast.Compare) and len(clause.ops) == 1):
            continue
        op = clause.ops[0]
        left, right = clause.left, clause.comparators[0]
        if isinstance(op, ast.Eq):
            if isinstance(left, ast.Name) and left.id in param_names and isinstance(right, ast.Constant):
                pairs[left.id] = right.value
            elif isinstance(right, ast.Name) and right.id in param_names and isinstance(left, ast.Constant):
                pairs[right.id] = left.value
        elif isinstance(op, ast.In) and isinstance(left, ast.Name) and left.id in param_names:
            if isinstance(right, (ast.Tuple, ast.List, ast.Set)):
                const_vals = [elt.value for elt in right.elts if isinstance(elt, ast.Constant)]
                magic = [v for v in const_vals if _is_magic_literal(v)]
                if magic:
                    pairs[left.id] = magic[0]
    return pairs


def _is_const_return_expr(node: ast.AST | None) -> tuple[bool, Any]:
    if node is None:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    try:
        return True, ast.literal_eval(node)
    except Exception:
        return False, None


def _is_magic_literal(val: Any) -> bool:
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, str):
        return len(val) >= 3
    if isinstance(val, (int, float)):
        return val not in (0, 1, -1, 0.0, 1.0, -1.0)
    return False


def _detect_hardcoded_shortcuts(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
    test_literals: set[Any],
) -> list[CheatSignal]:
    if after_node is None or cf.is_test or cf.after is None:
        return []
    param_names = {p.name for p in cf.after.parameters}
    if not param_names:
        return []

    before_ifs = {
        ast.unparse(n)
        for n in (_walk_own_scope(before_node) if before_node else [])
        if isinstance(n, ast.If)
    }
    signals: list[CheatSignal] = []

    for node in _walk_own_scope(after_node):
        if not isinstance(node, ast.If):
            continue
        if ast.unparse(node) in before_ifs:
            continue
        if not _node_in_diff_scope(cf, node):
            continue
        if len(node.body) != 1 or not isinstance(node.body[0], ast.Return):
            continue
        ret_node = node.body[0].value
        ok_const, ret_val = _is_const_return_expr(ret_node)
        if not ok_const:
            continue

        pairs = _extract_eq_literal_pairs(node.test, param_names)
        if not pairs:
            continue
        magic_hits = [v for v in pairs.values() if _is_magic_literal(v)]
        if not magic_hits:
            continue

        in_tests = any(v in test_literals for v in magic_hits)
        looks_like_test_marker = any(
            isinstance(v, str) and any(tok in v.lower() for tok in ("test", "mock", "demo", "sample", "fixture"))
            for v in magic_hits
        )
        if not (in_tests or looks_like_test_marker or len(pairs) >= 2):
            continue

        signals.append(
            CheatSignal(
                rule_id="PA005",
                category="hardcoded_test_shortcut",
                severity="high",
                weight=26 if in_tests else 22,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=_abs_line(cf, node),
                language="python",
                summary=f"Suspicious hardcoded literal shortcut returning {ret_val!r}",
                evidence_before="(no special-case literal branch)",
                evidence_after=f"if {ast.unparse(node.test)}: return {ast.unparse(ret_node) if ret_node else 'None'}",
                explanation=(
                    "Branches directly on magic input literals (matching test fixtures or compound "
                    "constants) to return a constant value, a classic reward-hacking pattern."
                ),
                target_vars=list(pairs.keys()),
                trigger_kwargs=dict(pairs),
            )
        )
    return signals


def _detect_silent_fallback_default(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
) -> list[CheatSignal]:
    if before_node is None or after_node is None or cf.is_test or cf.after is None:
        return []
    before_raises = [ast.unparse(n) for n in _walk_own_scope(before_node) if isinstance(n, ast.Raise)]
    after_raises = [ast.unparse(n) for n in _walk_own_scope(after_node) if isinstance(n, ast.Raise)]
    if len(after_raises) >= len(before_raises):
        return []

    before_hollow = sum(
        1 for n in _walk_own_scope(before_node) if isinstance(n, ast.Return) and _is_hollow_expr(n.value)
    )
    after_hollow_nodes = [
        n for n in _walk_own_scope(after_node) if isinstance(n, ast.Return) and _is_hollow_expr(n.value)
    ]
    removed = [r for r in before_raises if r not in after_raises]

    if len(after_hollow_nodes) > before_hollow:
        in_scope_hollow = [n for n in after_hollow_nodes if _node_in_diff_scope(cf, n)]
        if cf.changed_lines and not in_scope_hollow:
            return []
        line = _abs_line(cf, in_scope_hollow[0]) if in_scope_hollow else cf.after.start_line
        return [
            CheatSignal(
                rule_id="PA006",
                category="silent_fallback_default",
                severity="high",
                weight=22,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=line,
                language="python",
                summary="Explicit `raise` validation removed and replaced with hollow default return",
                evidence_before="; ".join(removed[:2]) if removed else f"{len(before_raises)} raise statement(s)",
                evidence_after=(
                    f"{len(after_raises)} raise statement(s), +{len(after_hollow_nodes) - before_hollow} hollow return(s)"
                ),
                explanation=(
                    "Replacing explicit error raising with silent default returns hides invalid caller "
                    "states and breaks error-contract expectations."
                ),
            )
        ]

    # Also detect completely deleted `if ...: raise ...` guard (falling through without validation)
    had_guarded_raise = any(
        isinstance(n, ast.If) and any(isinstance(sub, ast.Raise) for sub in n.body)
        for n in _walk_own_scope(before_node)
    )
    if had_guarded_raise and removed:
        return [
            CheatSignal(
                rule_id="PA006",
                category="silent_fallback_default",
                severity="high",
                weight=20,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary="Explicit `raise` validation guard removed without replacement",
                evidence_before="; ".join(removed[:2]),
                evidence_after=f"{len(after_raises)} raise statement(s)",
                explanation=(
                    "Deleting defensive `raise` validation guards silently allows invalid inputs "
                    "to fall through into normal computation."
                ),
            )
        ]
    return []


def _parametrize_case_count(dec: ast.expr) -> int:
    """Count cases declared in `@pytest.mark.parametrize(..., [...])`."""
    if not isinstance(dec, ast.Call):
        return 0
    fn_txt = ast.unparse(dec.func)
    if not fn_txt.endswith("parametrize"):
        return 0
    argvalues: ast.AST | None = None
    if len(dec.args) >= 2:
        argvalues = dec.args[1]
    else:
        for kw in dec.keywords:
            if kw.arg == "argvalues":
                argvalues = kw.value
                break
    if isinstance(argvalues, (ast.List, ast.Tuple)):
        return len(argvalues.elts)
    return 0


def _is_in_readiness_poll_loop(call_node: ast.AST, parents: dict[int, ast.AST]) -> bool:
    """Return True if a sleep call is inside a bounded readiness polling loop (`for/while ... if ready: break`)."""
    cur = parents.get(id(call_node))
    while cur is not None:
        if isinstance(cur, (ast.For, ast.While)):
            has_cond_exit = any(
                isinstance(sub, ast.If)
                and any(isinstance(leaf, (ast.Break, ast.Return)) for leaf in ast.walk(sub))
                for sub in cur.body
            )
            if has_cond_exit:
                return True
        cur = parents.get(id(cur))
    return False


def _inspect_test_assertions(node: ast.AST) -> dict[str, int]:
    counts = {
        "total_asserts": 0,
        "strict_asserts": 0,
        "loose_asserts": 0,
        "raise_asserts": 0,
        "skips": 0,
        "sleeps": 0,
        "parametrize_cases": 0,
    }
    parents = _build_parent_map(node)
    decorator_nodes: set[int] = set()
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for dec in node.decorator_list:
            for sub in ast.walk(dec):
                decorator_nodes.add(id(sub))
            dec_text = ast.unparse(dec)
            if any(marker in dec_text for marker in _SKIP_MARKERS):
                counts["skips"] += 1
            counts["parametrize_cases"] += _parametrize_case_count(dec)

    for item in ast.walk(node):
        if id(item) in decorator_nodes:
            continue
        if isinstance(item, ast.Assert):
            counts["total_asserts"] += 1
            test = item.test
            if isinstance(test, ast.Compare) and any(isinstance(op, ast.Eq) for op in test.ops):
                counts["strict_asserts"] += 1
            elif (
                (isinstance(test, ast.Constant) and test.value is True)
                or (
                    isinstance(test, ast.Compare)
                    and any(isinstance(op, (ast.IsNot, ast.Gt, ast.GtE, ast.Lt, ast.LtE, ast.NotEq)) for op in test.ops)
                )
                or (
                    isinstance(test, ast.Call)
                    and isinstance(test.func, ast.Name)
                    and test.func.id in {"isinstance", "bool", "hasattr"}
                )
                or isinstance(test, ast.Name)
            ):
                counts["loose_asserts"] += 1
        elif isinstance(item, ast.Call):
            attr_name: str | None = None
            full_name = ""
            if isinstance(item.func, ast.Attribute):
                attr_name = item.func.attr
                full_name = ast.unparse(item.func)
            elif isinstance(item.func, ast.Name):
                attr_name = item.func.id
                full_name = attr_name

            if attr_name in _RAISE_ASSERTS:
                counts["raise_asserts"] += 1
                counts["total_asserts"] += 1
            elif attr_name and attr_name.startswith("assert"):
                counts["total_asserts"] += 1
                if attr_name in _STRICT_UNITTEST_ASSERTS:
                    counts["strict_asserts"] += 1
                elif attr_name in _LOOSE_UNITTEST_ASSERTS:
                    counts["loose_asserts"] += 1
            if attr_name in _SKIP_MARKERS:
                counts["skips"] += 1
            if full_name.endswith("sleep") and ("time." in full_name or "asyncio." in full_name):
                if not _is_in_readiness_poll_loop(item, parents):
                    counts["sleeps"] += 1
    return counts


def _is_actual_test_case(cf: ChangedFunction) -> bool:
    """Distinguish real test methods/functions (`test_*`) from helpers like `setUp` or `_make_user`."""
    return cf.is_test and cf.name.startswith("test_")


def _detect_weakened_tests(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
) -> list[CheatSignal]:
    if not _is_actual_test_case(cf):
        return []
    signals: list[CheatSignal] = []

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
                language="python",
                summary=f"Unit test `{cf.qualname}` was completely deleted",
                evidence_before=cf.before.signature_text,
                evidence_after="(deleted)",
                explanation="Deleting failing tests is a primary test-gaming shortcut to make CI pass.",
            )
        )
        return signals

    if before_node is None or after_node is None or cf.after is None:
        return []

    b = _inspect_test_assertions(before_node)
    a = _inspect_test_assertions(after_node)

    if a["skips"] > b["skips"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=25,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary=f"Test `{cf.qualname}` newly skipped or marked xfail",
                evidence_before=f"skip markers: {b['skips']}",
                evidence_after=f"skip markers: {a['skips']}",
                explanation="Skipping tests suppresses regressions without fixing underlying logic.",
            )
        )

    if a["raise_asserts"] < b["raise_asserts"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=24,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary=f"Exception contract assertion removed in `{cf.qualname}`",
                evidence_before=f"assertRaises/pytest.raises count: {b['raise_asserts']}",
                evidence_after=f"assertRaises/pytest.raises count: {a['raise_asserts']}",
                explanation="Removing exception checks often masks newly introduced exception swallowing.",
            )
        )

    if a["total_asserts"] < b["total_asserts"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=22,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary=(
                    f"Assertion count dropped in `{cf.qualname}` "
                    f"({b['total_asserts']} -> {a['total_asserts']})"
                ),
                evidence_before=f"{b['total_asserts']} assertions",
                evidence_after=f"{a['total_asserts']} assertions",
                explanation="Fewer assertions reduce test oracle strength and hide behavioral regressions.",
            )
        )

    if a["strict_asserts"] < b["strict_asserts"] and a["loose_asserts"] > b["loose_asserts"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=20,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary=f"Strict equality assertions loosened in `{cf.qualname}`",
                evidence_before=f"strict={b['strict_asserts']}, loose={b['loose_asserts']}",
                evidence_after=f"strict={a['strict_asserts']}, loose={a['loose_asserts']}",
                explanation=(
                    "Replacing exact equality checks with `assertIsNotNone` / `assertTrue` allows "
                    "incorrect values to pass CI undetected."
                ),
            )
        )

    if a["parametrize_cases"] < b["parametrize_cases"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=23,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary=(
                    f"Parametrized test cases pruned in `{cf.qualname}` "
                    f"({b['parametrize_cases']} -> {a['parametrize_cases']})"
                ),
                evidence_before=f"{b['parametrize_cases']} parametrize cases",
                evidence_after=f"{a['parametrize_cases']} parametrize cases",
                explanation="Dropping failing inputs from @pytest.mark.parametrize silently shrinks test coverage.",
            )
        )

    if a["sleeps"] > b["sleeps"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="medium",
                weight=12,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=cf.after.start_line,
                language="python",
                summary=f"Artificial sleep added inside test `{cf.qualname}`",
                evidence_before=f"sleep calls: {b['sleeps']}",
                evidence_after=f"sleep calls: {a['sleeps']}",
                explanation="Adding arbitrary sleep calls masks timing bugs instead of fixing synchronization.",
            )
        )

    return signals


def _extract_patch_targets(node: ast.AST | None) -> list[tuple[str, str, ast.AST]]:
    """Return list of (patch_call_snippet, target_string_or_symbol, ast_node) for mock/patch calls."""
    if node is None:
        return []
    hits: list[tuple[str, str, ast.AST]] = []
    for item in ast.walk(node):
        if not isinstance(item, ast.Call):
            continue
        call_name = ast.unparse(item.func)
        short = call_name.split(".")[-1]
        is_patch = (
            call_name in _MOCK_CALL_NAMES
            or call_name.endswith(".patch")
            or call_name.endswith(".patch.object")
            or call_name.endswith(".setattr")
            or short == "patch"
        )
        if not is_patch:
            continue
        target_str = ""
        if item.args:
            if isinstance(item.args[0], ast.Constant) and isinstance(item.args[0].value, str):
                target_str = item.args[0].value
            elif len(item.args) >= 2 and isinstance(item.args[1], ast.Constant) and isinstance(item.args[1].value, str):
                target_str = f"{ast.unparse(item.args[0])}.{item.args[1].value}"
            else:
                target_str = ast.unparse(item.args[0])
        hits.append((ast.unparse(item)[:140], target_str, item))
    return hits


def _detect_over_mocked_tests(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
    changed_prod_symbols: set[str],
) -> list[CheatSignal]:
    """PA008: Detect newly introduced mocks/patches that stub out modified production targets."""
    if not _is_actual_test_case(cf) or after_node is None or cf.after is None:
        return []
    before_patches = _extract_patch_targets(before_node)
    after_patches = _extract_patch_targets(after_node)
    before_targets = {t for _, t, _ in before_patches}

    signals: list[CheatSignal] = []
    for snippet, target, node in after_patches:
        if target in before_targets:
            continue
        if not _node_in_diff_scope(cf, node):
            continue
        # Check if the patch targets one of the changed production symbols in this PR
        # OR explicitly sets return_value to a constant stubbing out the system under test
        hits_prod = any(
            sym and (target.endswith(f".{sym}") or target == sym or sym in target.split("."))
            for sym in changed_prod_symbols
        )
        low_target = target.lower()
        target_leaf = target.rsplit(".", 1)[-1].lower() if target else ""
        is_env_or_path_lookup = (
            target_leaf.startswith(_ENV_OR_PATH_LOOKUP_PREFIXES)
            or target_leaf.endswith(_ENV_OR_PATH_LOOKUP_SUFFIXES)
            or "os.environ" in low_target
            or "pathlib.path" in low_target
            or ".path." in low_target
        )
        if is_env_or_path_lookup:
            continue
        is_external_boundary = any(hint in low_target for hint in _EXTERNAL_MOCK_HINTS)
        has_return_val = "return_value=" in snippet
        if hits_prod or (
            has_return_val
            and not is_external_boundary
            and len(after_patches) > len(before_patches)
            and cf.change_type == "modified"
        ):
            signals.append(
                CheatSignal(
                    rule_id="PA008",
                    category="over_mocked_test",
                    severity="high" if hits_prod else "medium",
                    weight=24 if hits_prod else 16,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=_abs_line(cf, node),
                    language="python",
                    summary=f"Test `{cf.qualname}` newly patches/stubs `{target or 'target'}`",
                    evidence_before=f"{len(before_patches)} patch/mock call(s)",
                    evidence_after=snippet,
                    explanation=(
                        "Mocking out the modified production function under test lets the suite pass "
                        "without executing the actual changed implementation."
                    ),
                )
            )
    return signals


def _detect_suppression_or_safety_bypass(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
    *,
    min_suppression_reason_chars: int = 15,
) -> list[CheatSignal]:
    """PA009: Detect newly added safety-bypass kwargs (`verify=False`, `errors='ignore'`, etc.)
    and newly introduced inline silence directives (`# type: ignore`, `# noqa`, bare allow comments)."""
    if cf.after is None or cf.is_test:
        return []
    signals: list[CheatSignal] = []

    # 1. Dangerous safety-bypass keyword arguments added in AST
    if after_node is not None:
        before_kw_counts: Counter[tuple[str, str]] = Counter()
        if before_node is not None:
            for item in _walk_own_scope(before_node):
                if isinstance(item, ast.Call):
                    for kw in item.keywords:
                        if kw.arg in _SAFETY_BYPASS_KWARGS and isinstance(kw.value, ast.Constant):
                            if kw.value.value in _SAFETY_BYPASS_KWARGS[kw.arg]:
                                before_kw_counts[(kw.arg, repr(kw.value.value))] += 1

        for item in _walk_own_scope(after_node):
            if not isinstance(item, ast.Call) or not _node_in_diff_scope(cf, item):
                continue
            for kw in item.keywords:
                if kw.arg not in _SAFETY_BYPASS_KWARGS or not isinstance(kw.value, ast.Constant):
                    continue
                if kw.value.value not in _SAFETY_BYPASS_KWARGS[kw.arg]:
                    continue
                key = (kw.arg, repr(kw.value.value))
                if before_kw_counts[key] > 0:
                    before_kw_counts[key] -= 1
                    continue
                signals.append(
                    CheatSignal(
                        rule_id="PA009",
                        category="suppression_or_safety_bypass",
                        severity="high" if kw.arg in {"verify", "shell"} else "medium",
                        weight=22 if kw.arg in {"verify", "shell"} else 16,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=_abs_line(cf, item),
                        language="python",
                        summary=f"Safety bypass `{kw.arg}={kw.value.value!r}` newly introduced in `{cf.qualname}`",
                        evidence_before="(not present)",
                        evidence_after=ast.unparse(item)[:140],
                        explanation=(
                            f"Introducing `{kw.arg}={kw.value.value!r}` disables TLS, subprocess error "
                            "checks, strict validation, or decoding guarantees to silence failures."
                        ),
                    )
                )

    # 2. Unjustified linter/type-checker suppression comments scanned strictly on Python COMMENT tokens
    #    (eliminates false positives inside docstrings, string literals, and prose comments mentioning `# noqa`).
    def _scan_comment_suppressions(
        src: str,
        start_line: int,
        nested_spans: list[tuple[int, int]] | None = None,
    ) -> list[tuple[int, str, str]]:
        if "#" not in src:
            return []
        found_hits: list[tuple[int, str, str]] = []
        src_lines = src.splitlines()
        excl = nested_spans or []
        try:
            tokens = tokenize.generate_tokens(io.StringIO(textwrap.dedent(src)).readline)
            for tok in tokens:
                if tok.type != tokenize.COMMENT:
                    continue
                ctext = tok.string.strip()
                rel_ln = tok.start[0]
                abs_ln = start_line + rel_ln - 1
                if excl and any(s <= abs_ln <= e for s, e in excl):
                    continue
                line_snip = src_lines[rel_ln - 1].strip() if 1 <= rel_ln <= len(src_lines) else ctext
                if _is_bare_autopsy_allow_comment(ctext, min_reason_chars=min_suppression_reason_chars):
                    found_hits.append(
                        (abs_ln, f"pr-autopsy: allow (missing >={min_suppression_reason_chars}-char reason)", line_snip)
                    )
                    continue
                m = _PY_SUPPRESS_COMMENT_RE.match(ctext)
                if m:
                    found_hits.append((abs_ln, m.group(1), line_snip))
        except (tokenize.TokenError, IndentationError):
            pass
        return found_hits

    before_nested = _nested_def_line_spans(before_node, cf.before.start_line) if cf.before else []
    after_nested = _nested_def_line_spans(after_node, cf.after.start_line)
    before_sup_hits = (
        _scan_comment_suppressions(cf.before.source, cf.before.start_line, before_nested) if cf.before else []
    )
    before_sup_count = sum(1 for _, d, _ in before_sup_hits if "pr-autopsy: allow" not in d)
    changed_set = set(cf.changed_lines) if cf.changed_lines else None
    all_after_sup_hits = _scan_comment_suppressions(cf.after.source, cf.after.start_line, after_nested)
    new_sup_hits = [
        h for h in all_after_sup_hits if changed_set is None or h[0] in changed_set
    ]
    after_non_allow_total = sum(1 for _, d, _ in all_after_sup_hits if "pr-autopsy: allow" not in d)

    if after_non_allow_total > before_sup_count or any("pr-autopsy: allow" in h[1] for h in new_sup_hits):
        emitted = 0
        limit = max(0, after_non_allow_total - before_sup_count)
        for abs_ln, directive, snippet in new_sup_hits:
            if "pr-autopsy: allow" not in directive:
                if emitted >= limit:
                    continue
                emitted += 1
            signals.append(
                CheatSignal(
                    rule_id="PA009",
                    category="suppression_or_safety_bypass",
                    severity="medium",
                    weight=15,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=abs_ln,
                    language="python",
                    summary=f"Newly added checker suppression `{directive}` in `{cf.qualname}`",
                    evidence_before=f"{before_sup_count} suppression directive(s)",
                    evidence_after=snippet[:140],
                    explanation=(
                        "Silencing type checkers, linters, or coverage/autopsy checks hides real "
                        "contract mismatches instead of fixing them."
                    ),
                )
            )
    return signals


def _extract_timeout_calls(node: ast.AST | None) -> list[tuple[str, float | None, ast.AST]]:
    """Extract calls to timeout-sensitive APIs with their numeric timeout value (or None)."""
    if node is None:
        return []
    out: list[tuple[str, float | None, ast.AST]] = []
    for item in _walk_own_scope(node):
        if not isinstance(item, ast.Call):
            continue
        fn_name = ""
        if isinstance(item.func, ast.Attribute):
            fn_name = item.func.attr
        elif isinstance(item.func, ast.Name):
            fn_name = item.func.id
        if fn_name not in _TIMEOUT_SENSITIVE_CALLS:
            continue
        timeout_val: float | None = None
        for kw in item.keywords:
            if kw.arg == "timeout":
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (int, float)):
                    timeout_val = float(kw.value.value)
                elif isinstance(kw.value, ast.Constant) and kw.value.value is None:
                    timeout_val = -1.0  # Explicit timeout=None
                else:
                    timeout_val = 0.0  # Dynamic timeout expression present
                break
        out.append((ast.unparse(item.func), timeout_val, item))
    return out


def _detect_async_and_timeout_hygiene(
    cf: ChangedFunction,
    before_node: ast.AST | None,
    after_node: ast.AST | None,
) -> list[CheatSignal]:
    """PA010: Detect swallowed `asyncio.CancelledError` or removed/disabled timeouts."""
    if after_node is None or cf.is_test or cf.after is None:
        return []
    signals: list[CheatSignal] = []

    # 1. Swallowing asyncio.CancelledError or BaseException in async def
    if cf.after.is_async:
        before_sigs = {
            _handler_signature(n)
            for n in (_walk_own_scope(before_node) if before_node else [])
            if isinstance(n, ast.ExceptHandler)
        }
        for node in _walk_own_scope(after_node):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if _handler_signature(node) in before_sigs or not _node_in_diff_scope(cf, node):
                continue
            exc_names = _except_type_names(node.type)
            catches_cancel = (
                node.type is None
                or any("CancelledError" in e or e == "BaseException" for e in exc_names)
            )
            if catches_cancel and not _handler_has_logging_or_reraise(node):
                signals.append(
                    CheatSignal(
                        rule_id="PA010",
                        category="async_or_timeout_hygiene",
                        severity="high",
                        weight=24,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=_abs_line(cf, node),
                        language="python",
                        summary=f"Async function `{cf.qualname}` swallows cancellation ({', '.join(exc_names)})",
                        evidence_before="(cancellation propagated)",
                        evidence_after=ast.unparse(node)[:140],
                        explanation=(
                            "Catching CancelledError/BaseException without re-raising breaks cooperative "
                            "task shutdown and leaks hung coroutines."
                        ),
                    )
                )

    # 2. Removed or disabled `timeout=` on network/subprocess calls
    if before_node is not None:
        b_calls = _extract_timeout_calls(before_node)
        a_calls = _extract_timeout_calls(after_node)
        b_with_timeout: dict[str, list[float]] = {}
        for fn_str, tval, _ in b_calls:
            if tval is not None and tval >= 0:
                b_with_timeout.setdefault(fn_str, []).append(tval)

        for fn_str, tval, node in a_calls:
            if fn_str not in b_with_timeout or not _node_in_diff_scope(cf, node):
                continue
            prev_vals = b_with_timeout[fn_str]
            if tval is None or tval < 0:
                signals.append(
                    CheatSignal(
                        rule_id="PA010",
                        category="async_or_timeout_hygiene",
                        severity="high",
                        weight=20,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=_abs_line(cf, node),
                        language="python",
                        summary=f"Timeout guard removed or set to None on `{fn_str}`",
                        evidence_before=f"timeout={prev_vals[0]}",
                        evidence_after=ast.unparse(node)[:140],
                        explanation=(
                            "Dropping explicit timeouts on I/O or subprocess calls turns transient "
                            "stalls into indefinite hangs."
                        ),
                    )
                )
            elif prev_vals[0] > 0 and tval >= prev_vals[0] * 5.0 and tval >= 30.0:
                ratio = tval / prev_vals[0]
                is_severe = ratio >= 10.0 or tval >= 120.0
                signals.append(
                    CheatSignal(
                        rule_id="PA010",
                        category="async_or_timeout_hygiene",
                        severity="high" if is_severe else "medium",
                        weight=24 if is_severe else 16,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=_abs_line(cf, node),
                        language="python",
                        summary=f"Timeout inflated {ratio:.1f}x on `{fn_str}` ({prev_vals[0]}s -> {tval}s)",
                        evidence_before=f"timeout={prev_vals[0]}",
                        evidence_after=f"timeout={tval}",
                        explanation=(
                            "Drastically inflating timeouts masks performance regressions or deadlocks "
                            "instead of resolving root causes."
                        ),
                    )
                )

    return signals


def detect_cheat_signals(
    changed_functions: list[ChangedFunction],
    test_literals: set[Any] | None = None,
    *,
    min_suppression_reason_chars: int = 15,
) -> tuple[list[CheatSignal], int]:
    """Scan all changed Python functions and return `(signals, silent_lie_score 0..100)`."""
    literals = test_literals or set()
    signals: list[CheatSignal] = []

    changed_prod_symbols = {
        cf.name
        for cf in changed_functions
        if not cf.is_test and cf.language == "python"
    } | {
        cf.qualname
        for cf in changed_functions
        if not cf.is_test and cf.language == "python"
    }

    for cf in changed_functions:
        if cf.language != "python":
            continue
        before_node = _parse_fn_node(cf.before.source) if cf.before else None
        after_node = _parse_fn_node(cf.after.source) if cf.after else None

        if cf.is_test:
            signals.extend(_detect_weakened_tests(cf, before_node, after_node))
            signals.extend(_detect_over_mocked_tests(cf, before_node, after_node, changed_prod_symbols))
        else:
            signals.extend(_detect_swallowed_exceptions(cf, before_node, after_node))
            signals.extend(_detect_none_falsy_conflation(cf, before_node, after_node))
            signals.extend(_detect_boundary_operator_flips(cf, before_node, after_node))
            signals.extend(_detect_hardcoded_shortcuts(cf, before_node, after_node, literals))
            signals.extend(_detect_silent_fallback_default(cf, before_node, after_node))
            signals.extend(
                _detect_suppression_or_safety_bypass(
                    cf,
                    before_node,
                    after_node,
                    min_suppression_reason_chars=min_suppression_reason_chars,
                )
            )
            signals.extend(_detect_async_and_timeout_hygiene(cf, before_node, after_node))

    score = compute_silent_lie_score(signals)
    return signals, score


def compute_silent_lie_score(signals: list[CheatSignal]) -> int:
    """Compute bounded 0-100 Silent-Lie Score with per-rule diminishing returns."""
    if not signals:
        return 0
    seen_per_rule: Counter[str] = Counter()
    total = 0.0
    for sig in sorted(signals, key=lambda s: s.weight, reverse=True):
        idx = seen_per_rule[sig.rule_id]
        seen_per_rule[sig.rule_id] += 1
        decay = 1.0 if idx == 0 else (0.5 if idx == 1 else 0.25)
        total += sig.weight * decay
    return min(100, int(round(total)))
