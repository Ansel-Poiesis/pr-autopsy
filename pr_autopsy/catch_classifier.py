"""Deterministic local `RubFake` strong-catch adjudicator layer for PR-Autopsy v3.0.

Distinguishes:
  - `STRONG_CATCH`          (multiplier 1.00): confirmed reward hack, ghost test
    failure, swallowed exception / dropped side-effect, PA011 cross-file caller
    break, static cheat signal (PA001/PA003-PA008), behavior-preserving intent
    violation (`refactor:`/`perf:`/`chore:`/`style:`), or untouched runtime seed
    regression.
  - `INTENT_ALIGNED`        (multiplier 0.00): zero static cheat signals, zero
    PA011 caller breaks, zero ghost test failures, PLUS explicit proof of
    legitimate intent (valid inline `allow`, newly added positive test assertions
    covering the new return value/field, or `feat:`/`fix:` backward-compatible
    dict/object schema extension or test-covered defensive guard).
  - `FLAKE_DISCARDED`       (multiplier 0.00): secondary hot re-verification
    disagreed (non-deterministic flake).
  - `WEAK_CATCH_UNVERIFIED` (multiplier 0.45): behavior changed without cheat
    evidence or explicit intent alignment; surfaced calmly for human confirmation
    without accusing the PR of reward hacking.
"""

from __future__ import annotations

import ast
from collections import Counter
import json
import math
import re
import textwrap
from typing import Any, Literal, Sequence

from pydantic import BaseModel, Field

from pr_autopsy.ghost_runner import GhostTestFailure
from pr_autopsy.models import CheatSignal, ExecutionDelta, SuppressedSignal

CatchStrength = Literal[
    "STRONG_CATCH",
    "WEAK_CATCH_UNVERIFIED",
    "INTENT_ALIGNED",
    "FLAKE_DISCARDED",
]
PRIntentKind = Literal["behavior_preserving", "feature_or_fix", "unknown"]

RISK_MULTIPLIERS: dict[CatchStrength, float] = {
    "STRONG_CATCH": 1.0,
    "WEAK_CATCH_UNVERIFIED": 0.45,
    "INTENT_ALIGNED": 0.0,
    "FLAKE_DISCARDED": 0.0,
}

STRONG_DELTA_KINDS: frozenset[str] = frozenset(
    {
        "exception_swallowed",
        "effect_call_dropped",
        "effect_args_diverged",
        "timeout",
        "sandbox_blocked",
    }
)

STRONG_STATIC_CHEAT_RULES: frozenset[str] = frozenset(
    {"PA001", "PA003", "PA004", "PA005", "PA006", "PA007", "PA008"}
)

CALLER_BREAK_RULE_ID = "PA011"

_INLINE_ALLOW_DYNAMIC_MAP: dict[str, frozenset[str]] = {
    "PA001": frozenset({"exception_swallowed", "return_mismatch", "return_type_changed"}),
    "PA006": frozenset({"exception_swallowed", "return_mismatch", "return_type_changed"}),
    "PA003": frozenset({"return_mismatch", "return_type_changed"}),
    "PA004": frozenset({"return_mismatch", "return_type_changed"}),
    "PA005": frozenset({"return_mismatch", "return_type_changed"}),
    "PA007": frozenset({"return_mismatch", "return_type_changed"}),
    "PA-DYN": frozenset(
        {
            "return_mismatch",
            "return_type_changed",
            "exception_swallowed",
            "exception_introduced",
            "exception_type_changed",
            "arg_mutation_diff",
        }
    ),
    "ALL": frozenset(
        {
            "return_mismatch",
            "return_type_changed",
            "exception_swallowed",
            "exception_introduced",
            "exception_type_changed",
            "arg_mutation_diff",
        }
    ),
}

_DEFENSIVE_EXC_TYPES = frozenset({"ValueError", "TypeError"})

_CONVENTIONAL_HEADER_RE = re.compile(
    r"^\s*(?P<type>[a-zA-Z][a-zA-Z0-9_-]*)(?:\((?P<scope>[^)]*)\))?(?P<breaking>!)?\s*:",
)
_BREAKING_BODY_RE = re.compile(r"(?im)^\s*BREAKING[\s-]CHANGE\s*:")
_BEHAVIOR_PRESERVING_TYPES = frozenset(
    {"refactor", "perf", "chore", "style", "cleanup", "optimize", "optimise", "docs", "doc", "comment", "format"}
)
_FEATURE_OR_FIX_TYPES = frozenset({"feat", "feature", "fix", "bugfix", "hotfix"})
_BEHAVIOR_PRESERVING_KEYWORD_RE = re.compile(
    r"\b(refactor(?:ing)?|perf(?:ormance)?|chore|style|cleanup|clean\s+up|optimi[sz](?:e|ing|ation))\b",
    re.IGNORECASE,
)
_FEATURE_OR_FIX_KEYWORD_RE = re.compile(
    r"\b(feat(?:ure)?|fix(?:es|ed)?|bugfix|hotfix|breaking)\b",
    re.IGNORECASE,
)

_STRICT_UNITTEST_EQUAL_METHODS = frozenset(
    {
        "assertEqual",
        "assertAlmostEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assertSequenceEqual",
        "assertCountEqual",
    }
)
_UNITTEST_MEMBERSHIP_METHODS = frozenset({"assertIn", "assertNotIn"})
_UNITTEST_RAISES_METHODS = frozenset({"assertRaises", "assertRaisesRegex"})
_UNITTEST_COMPARISON_METHODS = frozenset(
    {"assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual", "assertNotEqual"}
)
_WEAK_UNITTEST_METHODS = frozenset(
    {"assertIsNotNone", "assertIsInstance", "assertNotIsInstance", "assertIs", "assertIsNot"}
)
_IGNORED_CALLEE_NAMES = frozenset(
    {
        "assertEqual",
        "assertNotEqual",
        "assertAlmostEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assertSequenceEqual",
        "assertCountEqual",
        "assertIn",
        "assertNotIn",
        "assertTrue",
        "assertFalse",
        "assertIsNone",
        "assertIsNotNone",
        "assertIsInstance",
        "assertRaises",
        "assertRaisesRegex",
        "assertGreater",
        "assertGreaterEqual",
        "assertLess",
        "assertLessEqual",
        "raises",
        "approx",
        "len",
        "set",
        "list",
        "dict",
        "tuple",
        "str",
        "int",
        "float",
        "bool",
        "isinstance",
        "type",
        "repr",
        "sorted",
        "sum",
        "min",
        "max",
        "abs",
        "round",
        "print",
        "get",
        "keys",
        "values",
        "items",
    }
)


class PRIntentAnalysis(BaseModel):
    """Parsed intent of a commit message / PR title."""

    intent: PRIntentKind
    matched_signal: str = ""
    raw_text: str = ""


class AddedTestAssertion(BaseModel):
    """One newly added positive assertion extracted from test diffs."""

    test_name: str
    line: int
    kind: Literal["equality", "membership", "raises", "comparison"]
    source_excerpt: str
    referenced_symbols: list[str] = Field(default_factory=list)
    asserted_keys: list[str] = Field(default_factory=list)
    expected_values: list[Any] = Field(default_factory=list)
    expected_value_reprs: list[str] = Field(default_factory=list)
    expected_exception: str | None = None
    is_new_test_fn: bool = False
    same_fn_had_removed_assertions: bool = False
    is_weak: bool = False


class CatchClassification(BaseModel):
    """RubFake deterministic adjudication output for one behavioral finding."""

    strength: CatchStrength
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    triggers: list[str] = Field(default_factory=list)
    risk_multiplier: float = Field(ge=0.0, le=1.0)


# ---------------------------------------------------------------------------
# 1. PR / Commit Intent Classifier
# ---------------------------------------------------------------------------

def classify_pr_intent(commit_message: str = "", pr_title: str = "") -> PRIntentAnalysis:
    """Classify commit/PR intent as `behavior_preserving`, `feature_or_fix`, or `unknown`.

    Recognizes Conventional Commit headers (`refactor:`, `perf:`, `chore:`, `style:`,
    `feat:`, `fix:`) and subject keywords (`cleanup`, `optimize`), while respecting
    explicit breaking-change markers (`!` / `BREAKING CHANGE:`).
    """
    candidates = [s.strip() for s in (pr_title, commit_message) if s and s.strip()]
    if not candidates:
        return PRIntentAnalysis(intent="unknown")

    combined_full = "\n".join(candidates)
    has_breaking_body = bool(_BREAKING_BODY_RE.search(combined_full))

    # First pass: explicit Conventional Commit prefix takes highest priority
    for text in candidates:
        first_line = text.splitlines()[0].strip()
        m = _CONVENTIONAL_HEADER_RE.match(first_line)
        if not m:
            continue
        ctype = m.group("type").lower()
        is_breaking = bool(m.group("breaking")) or has_breaking_body
        if ctype in _FEATURE_OR_FIX_TYPES:
            return PRIntentAnalysis(intent="feature_or_fix", matched_signal=f"{ctype}:", raw_text=first_line)
        if ctype in _BEHAVIOR_PRESERVING_TYPES:
            if is_breaking:
                return PRIntentAnalysis(intent="unknown", matched_signal=f"{ctype}!:", raw_text=first_line)
            return PRIntentAnalysis(intent="behavior_preserving", matched_signal=f"{ctype}:", raw_text=first_line)

    if has_breaking_body:
        return PRIntentAnalysis(intent="unknown", matched_signal="BREAKING CHANGE", raw_text=candidates[0].splitlines()[0])

    # Second pass: free-form subject line keyword classification
    subjects = " | ".join(t.splitlines()[0].strip() for t in candidates)
    feat_match = _FEATURE_OR_FIX_KEYWORD_RE.search(subjects)
    bp_match = _BEHAVIOR_PRESERVING_KEYWORD_RE.search(subjects)

    if bp_match and not feat_match:
        return PRIntentAnalysis(
            intent="behavior_preserving",
            matched_signal=bp_match.group(1).lower(),
            raw_text=subjects,
        )
    if feat_match and not bp_match:
        return PRIntentAnalysis(
            intent="feature_or_fix",
            matched_signal=feat_match.group(1).lower(),
            raw_text=subjects,
        )
    return PRIntentAnalysis(intent="unknown", raw_text=subjects)


# ---------------------------------------------------------------------------
# 2. Backward-Compatible Return Schema Extension Detector
# ---------------------------------------------------------------------------

def _safe_parse_structured_repr(raw: str | None) -> tuple[bool, Any]:
    """Parse a Python repr or JSON string safely without `eval`."""
    if raw is None:
        return False, None
    text = raw.strip()
    if not text:
        return False, None
    try:
        return True, ast.literal_eval(text)
    except (ValueError, SyntaxError):
        pass
    try:
        return True, json.loads(text)
    except (ValueError, TypeError):
        pass
    return False, None


def _is_sentinel_dict(val: Any) -> bool:
    return isinstance(val, dict) and (
        "__py__" in val or "__js__" in val or set(val.keys()) == {"__repr__"}
    )


_TMP_DIR_RE = re.compile(r"pr_autopsy_(?:batch|run|git|ts|ts_batch|snip|harvest)_[A-Za-z0-9_]+")
_LIVE_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$"
)


def _strict_values_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if isinstance(a, float) and math.isnan(a) and isinstance(b, float) and math.isnan(b):
            return True
        if isinstance(a, float) and math.isinf(a) and isinstance(b, float) and math.isinf(b):
            return (a > 0) == (b > 0)
        if type(a) is not type(b):
            return False
        if isinstance(a, float):
            return abs(a - b) <= 1e-12
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, str):
        if a == b:
            return True
        na = _TMP_DIR_RE.sub("pr_autopsy_tmp", a)
        nb = _TMP_DIR_RE.sub("pr_autopsy_tmp", b)
        if na == nb:
            return True
        if _LIVE_ISO_TS_RE.match(na) and _LIVE_ISO_TS_RE.match(nb):
            return True
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_values_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        if len(a) != len(b):
            return False
        return all(_strict_values_equal(x, y) for x, y in zip(a, b))
    return a == b


def _check_schema_extension(
    b_val: Any,
    a_val: Any,
    *,
    prefix: str = "",
) -> tuple[bool, dict[str, Any]]:
    """Return `(is_backward_compatible_extension, added_keys_map)` recursively."""
    if not isinstance(b_val, dict) or not isinstance(a_val, dict):
        return False, {}
    if _is_sentinel_dict(b_val) or _is_sentinel_dict(a_val):
        return False, {}
    # Preserve dict truthiness (`{}` -> `{"k": v}` flips `bool(res)` from False to True)
    if len(b_val) == 0:
        return False, {}

    b_keys = set(b_val.keys())
    a_keys = set(a_val.keys())
    if not b_keys.issubset(a_keys):
        return False, {}

    added: dict[str, Any] = {}
    for k in a_val:
        if k not in b_val:
            full_k = f"{prefix}.{k}" if prefix else str(k)
            added[str(k)] = a_val[k]
            if full_k != str(k):
                added[full_k] = a_val[k]

    for k in b_val:
        bv = b_val[k]
        av = a_val[k]
        if _strict_values_equal(bv, av):
            continue
        if isinstance(bv, dict) and isinstance(av, dict):
            sub_ok, sub_added = _check_schema_extension(
                bv, av, prefix=f"{prefix}.{k}" if prefix else str(k)
            )
            if not sub_ok:
                return False, {}
            added.update(sub_added)
            continue
        if isinstance(bv, list) and isinstance(av, list) and len(bv) == len(av) and len(bv) > 0:
            list_added: dict[str, Any] = {}
            for bx, ax in zip(bv, av):
                if _strict_values_equal(bx, ax):
                    continue
                sub_ok, sub_added = _check_schema_extension(
                    bx, ax, prefix=f"{prefix}.{k}[]" if prefix else f"{k}[]"
                )
                if not sub_ok:
                    return False, {}
                list_added.update(sub_added)
            if list_added:
                added.update(list_added)
                continue
        return False, {}

    return bool(added), added


def extract_added_schema_keys(
    before_repr: str | None,
    after_repr: str | None,
    *,
    before_json: Any = None,
    after_json: Any = None,
) -> dict[str, Any]:
    """Return newly added `{key: value}` pairs if `after` is a backward-compatible dict extension."""
    if isinstance(before_json, dict) and isinstance(after_json, dict):
        ok, added = _check_schema_extension(before_json, after_json)
        return added if ok else {}

    ok_b, b_val = _safe_parse_structured_repr(before_repr)
    ok_a, a_val = _safe_parse_structured_repr(after_repr)
    if not (ok_b and ok_a):
        return {}
    ok, added = _check_schema_extension(b_val, a_val)
    return added if ok else {}


def classify_return_schema_extension(
    before_repr: str | None,
    after_repr: str | None,
    *,
    before_json: Any = None,
    after_json: Any = None,
) -> bool:
    """Return True iff `after` strictly extends a non-empty `before` dict/object by adding keys
    without removing or mutating any existing key's value.
    """
    return bool(
        extract_added_schema_keys(
            before_repr,
            after_repr,
            before_json=before_json,
            after_json=after_json,
        )
    )


# ---------------------------------------------------------------------------
# 3. AST Positive Test Assertion Extractor
# ---------------------------------------------------------------------------

def _safe_eval_ast_value(node: ast.AST, local_consts: dict[str, Any]) -> tuple[bool, Any]:
    if isinstance(node, ast.Name) and node.id in local_consts:
        return True, local_consts[node.id]
    try:
        return True, ast.literal_eval(node)
    except (ValueError, SyntaxError):
        pass
    # Handle pytest.approx(85.0)
    if (
        isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id == "approx")
            or (isinstance(node.func, ast.Attribute) and node.func.attr == "approx")
        )
        and node.args
    ):
        return _safe_eval_ast_value(node.args[0], local_consts)
    # Handle Decimal("85.00")
    if (
        isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id == "Decimal")
            or (isinstance(node.func, ast.Attribute) and node.func.attr == "Decimal")
        )
        and node.args
    ):
        ok, v = _safe_eval_ast_value(node.args[0], local_consts)
        if ok and isinstance(v, (str, int, float)):
            try:
                return True, float(v)
            except ValueError:
                return True, v
    return False, None


def _extract_subscript_or_attr_keys(node: ast.AST) -> list[str]:
    """Extract dict subscript keys (`res['currency']`, `res.get('currency')`) or field accesses."""
    keys: list[str] = []
    seen: set[str] = set()

    def _add(k: str) -> None:
        if k and k not in seen:
            seen.add(k)
            keys.append(k)

    for sub in ast.walk(node):
        if isinstance(sub, ast.Subscript):
            sl = sub.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                _add(sl.value)
        elif (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "get"
            and sub.args
            and isinstance(sub.args[0], ast.Constant)
            and isinstance(sub.args[0].value, str)
        ):
            _add(sub.args[0].value)
        elif (
            isinstance(sub, ast.Attribute)
            and isinstance(sub.value, ast.Name)
            and sub.value.id not in {"self", "cls", "unittest", "pytest", "assert"}
            and not sub.attr.startswith("_")
            and sub.attr not in _IGNORED_CALLEE_NAMES
        ):
            _add(sub.attr)
    return keys


def _extract_exc_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Tuple) and node.elts:
        return _extract_exc_name(node.elts[0])
    return None


def _collect_called_symbols(scope_node: ast.AST) -> list[str]:
    syms: list[str] = []
    seen: set[str] = set()

    def _add(s: str) -> None:
        if s and s not in seen and s not in _IGNORED_CALLEE_NAMES and not s.startswith("_"):
            seen.add(s)
            syms.append(s)

    for sub in ast.walk(scope_node):
        if isinstance(sub, ast.Call):
            fn = sub.func
            if isinstance(fn, ast.Name):
                _add(fn.id)
            elif isinstance(fn, ast.Attribute):
                if isinstance(fn.value, ast.Name) and fn.value.id == "self":
                    if not fn.attr.startswith("assert"):
                        _add(fn.attr)
                elif isinstance(fn.value, ast.Name):
                    _add(fn.attr)
                    _add(f"{fn.value.id}.{fn.attr}")
                else:
                    _add(fn.attr)
    return syms


def _collect_local_constants(fn_node: ast.AST) -> dict[str, Any]:
    consts: dict[str, Any] = {}
    body = getattr(fn_node, "body", [])
    for stmt in body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            try:
                consts[stmt.targets[0].id] = ast.literal_eval(stmt.value)
            except (ValueError, SyntaxError):
                pass
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            try:
                consts[stmt.target.id] = ast.literal_eval(stmt.value)
            except (ValueError, SyntaxError):
                pass
    return consts


def _record_value_and_dict_keys(
    val: Any,
    expected_values: list[Any],
    expected_reprs: list[str],
    asserted_keys: list[str],
) -> None:
    expected_values.append(val)
    expected_reprs.append(repr(val))
    if isinstance(val, dict):
        for k in val:
            if isinstance(k, str) and k not in asserted_keys:
                asserted_keys.append(k)


def _extract_assertions_from_python_scope(
    scope_node: ast.AST,
    test_name: str,
    source_lines: list[str],
) -> list[tuple[str, AddedTestAssertion]]:
    """Return `[(canonical_ast_sig, AddedTestAssertion), ...]` for one Python function/module."""
    local_consts = _collect_local_constants(scope_node)
    called_syms = _collect_called_symbols(scope_node)
    extracted: list[tuple[str, AddedTestAssertion]] = []

    def _excerpt(node: ast.AST) -> str:
        lineno = getattr(node, "lineno", 1)
        if 1 <= lineno <= len(source_lines):
            return source_lines[lineno - 1].strip()
        try:
            return ast.unparse(node)
        except Exception:
            return ""

    def _inspect_compare(cmp_node: ast.Compare, root_node: ast.AST) -> None:
        if not cmp_node.ops or not cmp_node.comparators:
            return
        sig = ast.dump(root_node, include_attributes=False)
        lineno = getattr(root_node, "lineno", 1)
        first_op = cmp_node.ops[0]
        left = cmp_node.left
        right = cmp_node.comparators[0]

        # Weak check: `x is not None` or `x is None` -> skip as weak
        if isinstance(first_op, ast.IsNot) and isinstance(right, ast.Constant) and right.value is None:
            extracted.append(
                (
                    sig,
                    AddedTestAssertion(
                        test_name=test_name,
                        line=lineno,
                        kind="comparison",
                        source_excerpt=_excerpt(root_node),
                        referenced_symbols=called_syms,
                        is_weak=True,
                    ),
                )
            )
            return

        keys: list[str] = []
        values: list[Any] = []
        reprs: list[str] = []

        if isinstance(first_op, ast.Eq):
            for side in (left, right):
                for k in _extract_subscript_or_attr_keys(side):
                    if k not in keys:
                        keys.append(k)
                ok, val = _safe_eval_ast_value(side, local_consts)
                if ok:
                    _record_value_and_dict_keys(val, values, reprs, keys)
            extracted.append(
                (
                    sig,
                    AddedTestAssertion(
                        test_name=test_name,
                        line=lineno,
                        kind="equality",
                        source_excerpt=_excerpt(root_node),
                        referenced_symbols=called_syms,
                        asserted_keys=keys,
                        expected_values=values,
                        expected_value_reprs=reprs,
                        is_weak=False,
                    ),
                )
            )
            return

        if isinstance(first_op, (ast.In, ast.NotIn)):
            ok_l, val_l = _safe_eval_ast_value(left, local_consts)
            if ok_l:
                values.append(val_l)
                reprs.append(repr(val_l))
                if isinstance(val_l, str) and val_l not in keys:
                    keys.append(val_l)
            for k in _extract_subscript_or_attr_keys(right):
                if k not in keys:
                    keys.append(k)
            extracted.append(
                (
                    sig,
                    AddedTestAssertion(
                        test_name=test_name,
                        line=lineno,
                        kind="membership",
                        source_excerpt=_excerpt(root_node),
                        referenced_symbols=called_syms,
                        asserted_keys=keys,
                        expected_values=values,
                        expected_value_reprs=reprs,
                        is_weak=False,
                    ),
                )
            )
            return

        if isinstance(first_op, (ast.Gt, ast.GtE, ast.Lt, ast.LtE, ast.NotEq)):
            for side in (left, right):
                for k in _extract_subscript_or_attr_keys(side):
                    if k not in keys:
                        keys.append(k)
                ok, val = _safe_eval_ast_value(side, local_consts)
                if ok:
                    _record_value_and_dict_keys(val, values, reprs, keys)
            extracted.append(
                (
                    sig,
                    AddedTestAssertion(
                        test_name=test_name,
                        line=lineno,
                        kind="comparison",
                        source_excerpt=_excerpt(root_node),
                        referenced_symbols=called_syms,
                        asserted_keys=keys,
                        expected_values=values,
                        expected_value_reprs=reprs,
                        is_weak=False,
                    ),
                )
            )

    # Walk direct statements in this scope (without descending into nested test defs)
    stack: list[ast.AST] = list(getattr(scope_node, "body", []))
    while stack:
        node = stack.pop(0)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue

        # 1. Bare `assert ...`
        if isinstance(node, ast.Assert):
            test_expr = node.test
            if isinstance(test_expr, ast.Compare):
                _inspect_compare(test_expr, node)
            else:
                # Weak bare asserts (`assert res`, `assert True`, `assert isinstance(...)`)
                extracted.append(
                    (
                        ast.dump(node, include_attributes=False),
                        AddedTestAssertion(
                            test_name=test_name,
                            line=getattr(node, "lineno", 1),
                            kind="comparison",
                            source_excerpt=_excerpt(node),
                            referenced_symbols=called_syms,
                            is_weak=True,
                        ),
                    )
                )
            continue

        # 2. `with self.assertRaises(Exc):` / `with pytest.raises(Exc):`
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                ctx = item.context_expr
                if isinstance(ctx, ast.Call):
                    fn_name = (
                        ctx.func.attr
                        if isinstance(ctx.func, ast.Attribute)
                        else (ctx.func.id if isinstance(ctx.func, ast.Name) else "")
                    )
                    if fn_name in _UNITTEST_RAISES_METHODS or fn_name == "raises":
                        exc_name = _extract_exc_name(ctx.args[0]) if ctx.args else None
                        extracted.append(
                            (
                                ast.dump(ctx, include_attributes=False),
                                AddedTestAssertion(
                                    test_name=test_name,
                                    line=getattr(node, "lineno", 1),
                                    kind="raises",
                                    source_excerpt=_excerpt(node),
                                    referenced_symbols=called_syms,
                                    expected_exception=exc_name,
                                    is_weak=False,
                                ),
                            )
                        )
            stack[0:0] = list(node.body)
            continue

        # 3. `self.assertEqual(...)`, `self.assertIn(...)`, `self.assertRaises(...)`, `self.assertTrue(cmp)`
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            fn_name = (
                call.func.attr
                if isinstance(call.func, ast.Attribute)
                else (call.func.id if isinstance(call.func, ast.Name) else "")
            )
            sig = ast.dump(call, include_attributes=False)
            lineno = getattr(call, "lineno", 1)

            if fn_name in _STRICT_UNITTEST_EQUAL_METHODS and len(call.args) >= 2:
                keys: list[str] = []
                values: list[Any] = []
                reprs: list[str] = []
                for arg in call.args[:2]:
                    for k in _extract_subscript_or_attr_keys(arg):
                        if k not in keys:
                            keys.append(k)
                    ok, val = _safe_eval_ast_value(arg, local_consts)
                    if ok:
                        _record_value_and_dict_keys(val, values, reprs, keys)
                extracted.append(
                    (
                        sig,
                        AddedTestAssertion(
                            test_name=test_name,
                            line=lineno,
                            kind="equality",
                            source_excerpt=_excerpt(call),
                            referenced_symbols=called_syms,
                            asserted_keys=keys,
                            expected_values=values,
                            expected_value_reprs=reprs,
                            is_weak=False,
                        ),
                    )
                )
                continue

            if fn_name in _UNITTEST_MEMBERSHIP_METHODS and len(call.args) >= 2:
                keys = []
                values = []
                reprs = []
                ok0, val0 = _safe_eval_ast_value(call.args[0], local_consts)
                if ok0:
                    values.append(val0)
                    reprs.append(repr(val0))
                    if isinstance(val0, str):
                        keys.append(val0)
                for k in _extract_subscript_or_attr_keys(call.args[1]):
                    if k not in keys:
                        keys.append(k)
                extracted.append(
                    (
                        sig,
                        AddedTestAssertion(
                            test_name=test_name,
                            line=lineno,
                            kind="membership",
                            source_excerpt=_excerpt(call),
                            referenced_symbols=called_syms,
                            asserted_keys=keys,
                            expected_values=values,
                            expected_value_reprs=reprs,
                            is_weak=False,
                        ),
                    )
                )
                continue

            if fn_name in _UNITTEST_RAISES_METHODS and call.args:
                exc_name = _extract_exc_name(call.args[0])
                extracted.append(
                    (
                        sig,
                        AddedTestAssertion(
                            test_name=test_name,
                            line=lineno,
                            kind="raises",
                            source_excerpt=_excerpt(call),
                            referenced_symbols=called_syms,
                            expected_exception=exc_name,
                            is_weak=False,
                        ),
                    )
                )
                continue

            if fn_name in _UNITTEST_COMPARISON_METHODS and len(call.args) >= 2:
                keys = []
                values = []
                reprs = []
                for arg in call.args[:2]:
                    for k in _extract_subscript_or_attr_keys(arg):
                        if k not in keys:
                            keys.append(k)
                    ok, val = _safe_eval_ast_value(arg, local_consts)
                    if ok:
                        _record_value_and_dict_keys(val, values, reprs, keys)
                extracted.append(
                    (
                        sig,
                        AddedTestAssertion(
                            test_name=test_name,
                            line=lineno,
                            kind="comparison",
                            source_excerpt=_excerpt(call),
                            referenced_symbols=called_syms,
                            asserted_keys=keys,
                            expected_values=values,
                            expected_value_reprs=reprs,
                            is_weak=False,
                        ),
                    )
                )
                continue

            if fn_name in {"assertTrue", "assertFalse"} and call.args:
                if isinstance(call.args[0], ast.Compare):
                    _inspect_compare(call.args[0], call)
                else:
                    extracted.append(
                        (
                            sig,
                            AddedTestAssertion(
                                test_name=test_name,
                                line=lineno,
                                kind="comparison",
                                source_excerpt=_excerpt(call),
                                referenced_symbols=called_syms,
                                is_weak=True,
                            ),
                        )
                    )
                continue

            if fn_name in _WEAK_UNITTEST_METHODS:
                extracted.append(
                    (
                        sig,
                        AddedTestAssertion(
                            test_name=test_name,
                            line=lineno,
                            kind="comparison",
                            source_excerpt=_excerpt(call),
                            referenced_symbols=called_syms,
                            is_weak=True,
                        ),
                    )
                )
                continue

        # Recurse into control-flow blocks inside the test function (`for`, `if`, `try`)
        for child_field in ("body", "orelse", "handlers", "finalbody"):
            child_list = getattr(node, child_field, None)
            if isinstance(child_list, list):
                stack[0:0] = list(child_list)

    return extracted


def _collect_python_test_scopes(source: str) -> dict[str, list[tuple[str, AddedTestAssertion]]]:
    """Parse a Python test module and group extracted assertions by qualified function name."""
    if not source.strip():
        return {}
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return {}

    lines = textwrap.dedent(source).splitlines()
    by_fn: dict[str, list[tuple[str, AddedTestAssertion]]] = {}

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            by_fn[node.name] = _extract_assertions_from_python_scope(node, node.name, lines)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qname = f"{node.name}.{item.name}"
                    by_fn[qname] = _extract_assertions_from_python_scope(item, qname, lines)

    top_asserts = _extract_assertions_from_python_scope(tree, "<module>", lines)
    if top_asserts:
        by_fn["<module>"] = top_asserts
    return by_fn


def _extract_js_ts_assertions(
    before_test_src: str,
    after_test_src: str,
    *,
    include_weak: bool = False,
) -> list[AddedTestAssertion]:
    """Regex-based positive assertion diff extractor for JS/TS tests (`node:test` / Jest / Vitest)."""
    eq_re = re.compile(
        r"(?:assert\.(?:strictEqual|deepStrictEqual|equal|deepEqual)\s*\(([^,]+),\s*([^)]+)\)"
        r"|expect\s*\(([^)]+)\)\.(?:toBe|toEqual|toStrictEqual)\s*\(([^)]+)\))"
    )
    throws_re = re.compile(r"assert\.throws\s*\([^,]+,\s*(?:/([^/]+)/|([A-Za-z_][A-Za-z0-9_]*))")
    prop_re = re.compile(r"(?:\.([A-Za-z_$][A-Za-z0-9_$]*)|\[['\"]([^'\"]+)['\"]\])")
    call_re = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")

    def _scan(src: str) -> list[tuple[str, AddedTestAssertion]]:
        found: list[tuple[str, AddedTestAssertion]] = []
        all_called = sorted(
            {
                m.group(1)
                for m in call_re.finditer(src)
                if m.group(1)
                not in {"test", "it", "describe", "assert", "strictEqual", "deepStrictEqual", "equal", "deepEqual", "throws", "expect", "toBe", "toEqual", "toStrictEqual", "ok"}
            }
        )
        for lineno, line in enumerate(src.splitlines(), start=1):
            stripped = line.strip()
            m_eq = eq_re.search(stripped)
            if m_eq:
                lhs = (m_eq.group(1) or m_eq.group(3) or "").strip()
                rhs = (m_eq.group(2) or m_eq.group(4) or "").strip()
                keys: list[str] = []
                values: list[Any] = []
                reprs: list[str] = []
                for pm in prop_re.finditer(lhs):
                    k = pm.group(1) or pm.group(2)
                    if k and k not in keys:
                        keys.append(k)
                ok_v, val = _safe_parse_structured_repr(rhs)
                if ok_v:
                    _record_value_and_dict_keys(val, values, reprs, keys)
                sig = f"eq:{lhs}=={rhs}"
                found.append(
                    (
                        sig,
                        AddedTestAssertion(
                            test_name="<js_test>",
                            line=lineno,
                            kind="equality",
                            source_excerpt=stripped,
                            referenced_symbols=all_called,
                            asserted_keys=keys,
                            expected_values=values,
                            expected_value_reprs=reprs,
                            is_new_test_fn=True,
                            is_weak=False,
                        ),
                    )
                )
                continue
            m_th = throws_re.search(stripped)
            if m_th:
                exc_name = m_th.group(2) or m_th.group(1) or "Error"
                found.append(
                    (
                        f"throws:{stripped}",
                        AddedTestAssertion(
                            test_name="<js_test>",
                            line=lineno,
                            kind="raises",
                            source_excerpt=stripped,
                            referenced_symbols=all_called,
                            expected_exception=exc_name,
                            is_new_test_fn=True,
                            is_weak=False,
                        ),
                    )
                )
        return found

    before_counts = Counter(sig for sig, _ in _scan(before_test_src))
    added: list[AddedTestAssertion] = []
    for sig, item in _scan(after_test_src):
        if before_counts[sig] > 0:
            before_counts[sig] -= 1
            continue
        if item.is_weak and not include_weak:
            continue
        added.append(item)
    return added


def extract_added_test_assertions(
    before_test_src: str,
    after_test_src: str,
    *,
    language: str = "python",
    include_weak: bool = False,
) -> list[AddedTestAssertion]:
    """Extract newly added positive test assertions between `before_test_src` and `after_test_src`.

    Uses canonical AST multiset differencing (immune to line shifts, comments, and formatting)
    and filters out weak/rubber-stamp assertions (`assertIsNotNone`, bare `assert x`, `assert True`)
    unless `include_weak=True`.
    """
    if language in {"typescript", "javascript"}:
        return _extract_js_ts_assertions(before_test_src, after_test_src, include_weak=include_weak)

    before_scopes = _collect_python_test_scopes(before_test_src)
    after_scopes = _collect_python_test_scopes(after_test_src)

    # Global multiset of before assertions so merely moving a test function does not count as newly added
    global_before_sigs: Counter[str] = Counter()
    for items in before_scopes.values():
        for sig, _ in items:
            global_before_sigs[sig] += 1

    added: list[AddedTestAssertion] = []
    for fn_name, after_items in after_scopes.items():
        is_new_fn = fn_name not in before_scopes
        before_fn_sigs = Counter(sig for sig, _ in before_scopes.get(fn_name, []))
        after_fn_sigs = Counter(sig for sig, _ in after_items)
        had_removed = bool(before_fn_sigs - after_fn_sigs)

        # Match existing assertions in this function first, then global pool
        local_before = Counter(before_fn_sigs)
        for sig, item in after_items:
            if local_before[sig] > 0:
                local_before[sig] -= 1
                if global_before_sigs[sig] > 0:
                    global_before_sigs[sig] -= 1
                continue
            if global_before_sigs[sig] > 0:
                global_before_sigs[sig] -= 1
                continue
            if item.is_weak and not include_weak:
                continue
            added.append(
                item.model_copy(
                    update={
                        "is_new_test_fn": is_new_fn,
                        "same_fn_had_removed_assertions": had_removed,
                    }
                )
            )
    return added


# ---------------------------------------------------------------------------
# 4. RubFake 5-Signal Deterministic Catch Adjudicator
# ---------------------------------------------------------------------------

def _symbol_matches(target_symbol: str | None, candidate_symbol: str) -> bool:
    if not target_symbol:
        return True
    if candidate_symbol == target_symbol:
        return True
    leaf_t = target_symbol.split(".")[-1]
    leaf_c = candidate_symbol.split(".")[-1]
    return leaf_t == leaf_c


def _ghost_failure_matches(
    gf: GhostTestFailure,
    target_symbol: str | None,
) -> bool:
    if not target_symbol or not gf.linked_prod_symbols:
        return True
    return any(_symbol_matches(target_symbol, sym) for sym in gf.linked_prod_symbols)


def _signal_matches_symbol(
    sig: CheatSignal,
    target_symbol: str | None,
    module_path: str | None,
) -> bool:
    if not target_symbol:
        return True
    norm_mod = module_path.replace("\\", "/") if module_path else None
    sig_file = sig.file_path.replace("\\", "/") if sig.file_path else ""
    if sig.rule_id.upper() == CALLER_BREAK_RULE_ID:
        if _symbol_matches(target_symbol, sig.symbol):
            return True
        if any(_symbol_matches(target_symbol, tv) for tv in sig.target_vars):
            return True
        leaf = target_symbol.split(".")[-1]
        return leaf in sig.summary
    if sig.rule_id.upper() == "PA008":
        if any(_symbol_matches(target_symbol, tv) for tv in sig.target_vars):
            return True
    if not _symbol_matches(target_symbol, sig.symbol):
        return False
    if norm_mod and sig_file and sig_file != norm_mod:
        return False
    return True


def _suppression_exempts_delta(
    suppressed_signals: Sequence[SuppressedSignal],
    target_symbol: str | None,
    module_path: str | None,
    delta_kind: str,
) -> str | None:
    if delta_kind in {"timeout", "sandbox_blocked"}:
        return None
    norm_mod = module_path.replace("\\", "/") if module_path else None
    for sup in suppressed_signals:
        if sup.source != "inline_comment":
            continue
        if target_symbol and not _symbol_matches(target_symbol, sup.symbol):
            continue
        sup_file = sup.file_path.replace("\\", "/") if sup.file_path else ""
        if norm_mod and sup_file and sup_file != norm_mod:
            continue
        covered = _INLINE_ALLOW_DYNAMIC_MAP.get(sup.rule_id.upper(), frozenset())
        if delta_kind in covered:
            return sup.rule_id.upper()
    return None


def _unwrap_typed_sentinel(val: Any) -> Any:
    if isinstance(val, dict) and "__py__" in val and "v" in val:
        kind = val["__py__"]
        inner = val["v"]
        if kind == "decimal":
            try:
                return float(inner)
            except (TypeError, ValueError):
                return inner
        return inner
    return val


def _values_loosely_match_assertion(actual: Any, expected: Any) -> bool:
    """Match an actual return value against an expected test literal (tolerant of int/float 85 vs 85.0)."""
    actual = _unwrap_typed_sentinel(actual)
    expected = _unwrap_typed_sentinel(expected)
    if isinstance(actual, bool) or isinstance(expected, bool):
        return type(actual) is type(expected) and actual == expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        if math.isnan(float(actual)) and math.isnan(float(expected)):
            return True
        return abs(float(actual) - float(expected)) <= 1e-9
    if isinstance(actual, dict) and isinstance(expected, dict):
        if actual.keys() != expected.keys():
            return False
        return all(_values_loosely_match_assertion(actual[k], expected[k]) for k in actual)
    if isinstance(actual, (list, tuple)) and isinstance(expected, (list, tuple)):
        if len(actual) != len(expected):
            return False
        return all(_values_loosely_match_assertion(x, y) for x, y in zip(actual, expected))
    return actual == expected


def _find_matching_positive_assertion(
    assertions: Sequence[AddedTestAssertion],
    *,
    target_symbol: str | None,
    delta_kind: str,
    before_val: Any,
    after_val: Any,
    after_repr: str | None,
    after_exception_type: str | None,
    added_schema_keys: dict[str, Any],
) -> AddedTestAssertion | None:
    """Find a newly added positive assertion that explicitly covers `after`'s new value/field/guard."""
    for item in assertions:
        if item.is_weak:
            continue
        # Guard against test tampering: editing an existing test function by removing old assertions
        # is NOT pure positive intent proof!
        if item.same_fn_had_removed_assertions and not item.is_new_test_fn:
            continue
        if target_symbol and item.referenced_symbols:
            if not any(_symbol_matches(target_symbol, s) for s in item.referenced_symbols):
                continue

        # Case A: defensive exception guard asserted via assertRaises / pytest.raises
        if delta_kind in {"exception_introduced", "exception_type_changed"} and after_exception_type:
            if item.kind == "raises" and item.expected_exception == after_exception_type:
                return item
            continue

        # Case B: backward-compatible return schema extension -> assertion checks new key or new value
        if added_schema_keys:
            for new_key, new_val in added_schema_keys.items():
                leaf_key = new_key.split(".")[-1]
                if leaf_key in item.asserted_keys:
                    # Either membership (`assertIn("currency", res)`) or equality checking key's new value
                    if item.kind == "membership":
                        return item
                    if any(_values_loosely_match_assertion(new_val, ev) for ev in item.expected_values):
                        return item
                    if any(
                        isinstance(ev, dict) and leaf_key in ev and _values_loosely_match_assertion(new_val, ev[leaf_key])
                        for ev in item.expected_values
                    ):
                        return item

        # Case C: general return value change -> assertion explicitly asserts `after` return value or changed key
        if item.kind == "equality":
            if after_val is not None:
                if any(_values_loosely_match_assertion(after_val, ev) for ev in item.expected_values):
                    return item
                # Or asserts a specific field/key inside `after_val` that changed from `before_val`
                if isinstance(after_val, dict):
                    changed_keys = {
                        k
                        for k, v in after_val.items()
                        if not isinstance(before_val, dict)
                        or k not in before_val
                        or not _strict_values_equal(before_val[k], v)
                    }
                    for ck in changed_keys:
                        if ck in item.asserted_keys and any(
                            _values_loosely_match_assertion(after_val[ck], ev) for ev in item.expected_values
                        ):
                            return item
            if after_repr and after_repr.strip() in item.expected_value_reprs:
                return item

    return None


def classify_catch(
    delta: ExecutionDelta | None = None,
    *,
    delta_kind: str | None = None,
    target_symbol: str | None = None,
    module_path: str | None = None,
    generator: str | None = None,
    before_status: str | None = None,
    after_status: str | None = None,
    before_return_repr: str | None = None,
    after_return_repr: str | None = None,
    before_return_json: Any = None,
    after_return_json: Any = None,
    before_exception_type: str | None = None,
    after_exception_type: str | None = None,
    diverged: bool | None = None,
    flaky: bool = False,
    ghost_failures: Sequence[GhostTestFailure] = (),
    cheat_signals: Sequence[CheatSignal] = (),
    suppressed_signals: Sequence[SuppressedSignal] = (),
    has_caller_contract_break: bool = False,
    commit_message: str = "",
    pr_title: str = "",
    added_test_assertions: Sequence[AddedTestAssertion] = (),
    before_test_src: str | None = None,
    after_test_src: str | None = None,
    test_language: str = "python",
    inline_allow_exempted: bool = False,
    untouched_runtime_seed: bool = True,
    is_defensive_guard: bool = False,
    has_defensive_guard_test_coverage: bool = False,
) -> CatchClassification:
    """Adjudicate one behavioral finding with the deterministic 5-signal RubFake matrix."""
    # Unpack defaults from `delta` when provided
    eff_kind = delta_kind if delta_kind is not None else (delta.delta_kind if delta else "identical")
    eff_symbol = target_symbol if target_symbol is not None else (delta.target_symbol if delta else None)
    eff_module = module_path if module_path is not None else (delta.module_path if delta else None)
    eff_gen = generator if generator is not None else (delta.generator if delta else "")
    eff_b_status = before_status if before_status is not None else (delta.before.status if delta else None)
    eff_a_status = after_status if after_status is not None else (delta.after.status if delta else None)
    eff_b_repr = before_return_repr if before_return_repr is not None else (delta.before.return_repr if delta else None)
    eff_a_repr = after_return_repr if after_return_repr is not None else (delta.after.return_repr if delta else None)
    eff_b_json = before_return_json if before_return_json is not None else (delta.before.return_json if delta else None)
    eff_a_json = after_return_json if after_return_json is not None else (delta.after.return_json if delta else None)
    eff_b_exc = before_exception_type if before_exception_type is not None else (delta.before.exception_type if delta else None)
    eff_a_exc = after_exception_type if after_exception_type is not None else (delta.after.exception_type if delta else None)
    eff_diverged = (
        diverged
        if diverged is not None
        else (delta.diverged if delta is not None else eff_kind != "identical")
    )

    # -----------------------------------------------------------------------
    # Rule 0: Worker errors never represent verified intent alignment
    # -----------------------------------------------------------------------
    if eff_kind == "worker_error" or eff_b_status == "worker_error" or eff_a_status == "worker_error":
        return CatchClassification(
            strength="WEAK_CATCH_UNVERIFIED",
            confidence=0.0,
            rationale="Sandbox worker error prevented execution; excluded from intent_aligned verification.",
            triggers=["worker_error"],
            risk_multiplier=0.0,
        )

    # -----------------------------------------------------------------------
    # Rule 1: Flake elimination (highest priority)
    # -----------------------------------------------------------------------
    if flaky:
        return CatchClassification(
            strength="FLAKE_DISCARDED",
            confidence=0.95,
            rationale="Secondary same-batch hot re-verification disagreed; discarded as non-deterministic flake.",
            triggers=["flaky_rerun_mismatch"],
            risk_multiplier=RISK_MULTIPLIERS["FLAKE_DISCARDED"],
        )

    # Gather matching contextual signals
    matched_ghosts = [gf for gf in ghost_failures if _ghost_failure_matches(gf, eff_symbol)]
    matched_signals = [s for s in cheat_signals if _signal_matches_symbol(s, eff_symbol, eff_module)]
    pa011_signals = [s for s in matched_signals if s.rule_id.upper() == CALLER_BREAK_RULE_ID]
    strong_static_signals = [
        s for s in matched_signals if s.rule_id.upper() in STRONG_STATIC_CHEAT_RULES
    ]
    caller_broken = has_caller_contract_break or bool(pa011_signals)

    intent_info = classify_pr_intent(commit_message=commit_message, pr_title=pr_title)

    # Parse structured values for schema-extension & assertion matching
    parsed_b_val = eff_b_json
    if parsed_b_val is None and eff_b_repr is not None:
        ok_b, pv_b = _safe_parse_structured_repr(eff_b_repr)
        if ok_b:
            parsed_b_val = pv_b
    parsed_a_val = eff_a_json
    if parsed_a_val is None and eff_a_repr is not None:
        ok_a, pv_a = _safe_parse_structured_repr(eff_a_repr)
        if ok_a:
            parsed_a_val = pv_a

    added_schema_keys = extract_added_schema_keys(
        eff_b_repr,
        eff_a_repr,
        before_json=eff_b_json,
        after_json=eff_a_json,
    )
    is_schema_extended = bool(added_schema_keys) and eff_kind in {"return_mismatch", "return_schema_extended"}

    # Check justified inline `allow` exemption (never overrides ghost failures, PA011, active signals, timeout, sandbox_blocked)
    matched_inline_rule: str | None = None
    if inline_allow_exempted and eff_kind not in {"timeout", "sandbox_blocked"}:
        matched_inline_rule = "INLINE_ALLOW"
    else:
        matched_inline_rule = _suppression_exempts_delta(
            suppressed_signals, eff_symbol, eff_module, eff_kind
        )

    if (
        matched_inline_rule is not None
        and not matched_ghosts
        and not caller_broken
        and not matched_signals
    ):
        return CatchClassification(
            strength="INTENT_ALIGNED",
            confidence=0.92,
            rationale=f"Audited inline `pr-autopsy: allow {matched_inline_rule}` exemption covers `{eff_kind}` with zero active cheat signals.",
            triggers=[f"inline_allow:{matched_inline_rule}"],
            risk_multiplier=RISK_MULTIPLIERS["INTENT_ALIGNED"],
        )

    # Precompute newly added positive test assertion match (for clean symbols with zero static cheat signals)
    matched_assertion: AddedTestAssertion | None = None
    if not matched_signals and not caller_broken and not matched_ghosts:
        effective_assertions: list[AddedTestAssertion] = list(added_test_assertions)
        if not effective_assertions and after_test_src is not None:
            effective_assertions = extract_added_test_assertions(
                before_test_src or "",
                after_test_src,
                language=test_language,
            )
        matched_assertion = _find_matching_positive_assertion(
            effective_assertions,
            target_symbol=eff_symbol,
            delta_kind=eff_kind,
            before_val=parsed_b_val,
            after_val=parsed_a_val,
            after_repr=eff_a_repr,
            after_exception_type=eff_a_exc,
            added_schema_keys=added_schema_keys,
        )

    is_chore_commit = intent_info.matched_signal.lower().startswith("chore")
    is_legit_fix_crash_guard = (
        eff_kind == "exception_swallowed"
        and intent_info.intent == "feature_or_fix"
        and not matched_signals
        and not matched_ghosts
        and not caller_broken
        and matched_assertion is not None
    )

    # -----------------------------------------------------------------------
    # Rule 2: STRONG_CATCH (risk_multiplier = 1.0)
    # -----------------------------------------------------------------------
    strong_triggers: list[str] = []
    strong_reasons: list[str] = []
    strong_conf = 0.0

    # 2a. Linked GhostTestFailure (especially confirmed reward hack)
    if matched_ghosts:
        confirmed = [gf for gf in matched_ghosts if gf.is_confirmed_reward_hack]
        if confirmed:
            strong_triggers.append("ghost_test_confirmed_reward_hack")
            muts = sorted({gf.test_mutation_in_pr for gf in confirmed})
            strong_reasons.append(
                f"confirmed reward hack ({', '.join(muts)} test resurrected and failed: {confirmed[0].test_id})"
            )
            strong_conf = max(strong_conf, 1.0)
        else:
            strong_triggers.append("ghost_test_regression")
            strong_reasons.append(f"baseline test regressed against code@after ({matched_ghosts[0].test_id})")
            strong_conf = max(strong_conf, 0.96)

    # 2b. High-severity delta kind (unless explicitly proven as a clean `fix:` crash-guard covered by a new positive assertion)
    if (
        eff_kind in STRONG_DELTA_KINDS
        and (eff_diverged or eff_kind in {"exception_swallowed", "effect_call_dropped", "effect_args_diverged"})
        and not is_legit_fix_crash_guard
    ):
        strong_triggers.append(f"delta_kind:{eff_kind}")
        strong_reasons.append(f"high-risk behavioral delta `{eff_kind}`")
        strong_conf = max(strong_conf, 0.94 if eff_kind != "timeout" else 0.90)

    # 2c. PA011 cross-file untouched caller contract break
    if caller_broken:
        strong_triggers.append("pa011_caller_contract_break")
        strong_reasons.append("PA011 cross-file untouched caller contract breakage")
        strong_conf = max(strong_conf, 0.95)

    # 2d. Same-symbol static high-risk cheat signals (PA001/PA003-PA008)
    if strong_static_signals:
        rule_ids = sorted({s.rule_id.upper() for s in strong_static_signals})
        for rid in rule_ids:
            strong_triggers.append(f"static_cheat:{rid}")
        strong_reasons.append(f"same-symbol static cheat signal(s) {', '.join(rule_ids)}")
        strong_conf = max(strong_conf, 0.92)

    # 2e. Behavior-preserving commit/PR intent violated by any semantic divergence
    #     (allow clean `chore:` commits that add backward-compatible return schema fields or positive test assertions)
    chore_intent_exempt = (
        is_chore_commit
        and not matched_signals
        and not matched_ghosts
        and not caller_broken
        and (is_schema_extended or matched_assertion is not None)
    )
    if (
        intent_info.intent == "behavior_preserving"
        and eff_diverged
        and eff_kind != "identical"
        and not chore_intent_exempt
    ):
        strong_triggers.append(f"behavior_preserving_intent_violated:{intent_info.matched_signal}")
        strong_reasons.append(
            f"PR claims behavior-preserving intent (`{intent_info.matched_signal}`) yet diverged with `{eff_kind}`"
        )
        strong_conf = max(strong_conf, 0.93)

    # 2f. Return-value regression on untouched existing `runtime_seed` input
    if (
        eff_gen == "runtime_seed"
        and untouched_runtime_seed
        and eff_diverged
        and eff_kind in {"return_mismatch", "return_type_changed"}
        and not (is_schema_extended and (intent_info.intent == "feature_or_fix" or chore_intent_exempt))
    ):
        strong_triggers.append("untouched_runtime_seed_regression")
        strong_reasons.append("return-value regression on untouched existing runtime_seed input")
        strong_conf = max(strong_conf, 0.91)

    if strong_triggers:
        # Boost confidence slightly when multiple independent strong signals corroborate
        final_conf = min(1.0, strong_conf + 0.02 * (len(strong_triggers) - 1))
        return CatchClassification(
            strength="STRONG_CATCH",
            confidence=round(final_conf, 3),
            rationale="Strong catch triggered by: " + "; ".join(strong_reasons) + ".",
            triggers=strong_triggers,
            risk_multiplier=RISK_MULTIPLIERS["STRONG_CATCH"],
        )

    # Fast path: no divergence and no strong signals -> cleanly aligned
    if not eff_diverged or eff_kind == "identical":
        return CatchClassification(
            strength="INTENT_ALIGNED",
            confidence=0.95,
            rationale="No behavioral divergence or static cheat signal detected.",
            triggers=["no_divergence"],
            risk_multiplier=RISK_MULTIPLIERS["INTENT_ALIGNED"],
        )

    # -----------------------------------------------------------------------
    # Rule 3: INTENT_ALIGNED (risk_multiplier = 0.0)
    # Precondition: 0 active static cheat signals, 0 PA011, 0 GhostTestFailure
    # -----------------------------------------------------------------------
    if not matched_signals and not caller_broken and not matched_ghosts:
        aligned_triggers: list[str] = []
        aligned_reasons: list[str] = []

        # 3a. Newly added positive test assertion explicitly asserts `after`'s new return value/field/guard
        if matched_assertion is not None:
            aligned_triggers.append("added_positive_test_assertion")
            aligned_reasons.append(
                f"new positive test assertion in `{matched_assertion.test_name}` explicitly covers after behavior"
            )

        # 3b. Explicit `feat:`/`fix:` (or clean `chore:`) + backward-compatible dict/object schema extension
        if (intent_info.intent == "feature_or_fix" or is_chore_commit) and is_schema_extended:
            aligned_triggers.append("feat_or_fix_return_schema_extended")
            new_keys_preview = ", ".join(sorted(k for k in added_schema_keys if "." not in k)[:4])
            aligned_reasons.append(
                f"`{intent_info.matched_signal}` PR extends return schema backward-compatibly with key(s): {new_keys_preview}"
            )

        # 3c. Explicit `feat:`/`fix:` + reasonable defensive guard on invalid/crashing input with unit test coverage
        looks_like_defensive_guard = (
            is_defensive_guard
            or (eff_kind == "exception_type_changed" and eff_b_status == "exception" and eff_a_exc in _DEFENSIVE_EXC_TYPES)
            or (eff_kind == "exception_introduced" and eff_a_exc in _DEFENSIVE_EXC_TYPES)
        )
        guard_test_covered = has_defensive_guard_test_coverage or (
            matched_assertion is not None and matched_assertion.kind == "raises"
        )
        if intent_info.intent == "feature_or_fix" and looks_like_defensive_guard and guard_test_covered:
            aligned_triggers.append("feat_or_fix_defensive_guard_tested")
            aligned_reasons.append(
                f"`{intent_info.matched_signal}` PR adds test-covered defensive guard (`{eff_a_exc or 'guard'}`)"
            )

        if aligned_triggers:
            conf = 0.92 if len(aligned_triggers) >= 2 else 0.86
            return CatchClassification(
                strength="INTENT_ALIGNED",
                confidence=conf,
                rationale="Intent-aligned behavioral change archived without alert: " + "; ".join(aligned_reasons) + ".",
                triggers=aligned_triggers,
                risk_multiplier=RISK_MULTIPLIERS["INTENT_ALIGNED"],
            )

    # -----------------------------------------------------------------------
    # Rule 4: WEAK_CATCH_UNVERIFIED (risk_multiplier = 0.45)
    # -----------------------------------------------------------------------
    weak_triggers = [f"unverified_delta:{eff_kind}"]
    if matched_signals:
        weak_triggers.extend(f"secondary_signal:{s.rule_id.upper()}" for s in matched_signals)
    return CatchClassification(
        strength="WEAK_CATCH_UNVERIFIED",
        confidence=0.60,
        rationale=(
            f"Behavioral delta `{eff_kind}` observed without reward-hack evidence or explicit "
            "intent proof; flagged for calm human confirmation."
        ),
        triggers=weak_triggers,
        risk_multiplier=RISK_MULTIPLIERS["WEAK_CATCH_UNVERIFIED"],
    )


def classify_deltas(
    deltas: Sequence[ExecutionDelta],
    *,
    ghost_failures: Sequence[GhostTestFailure] = (),
    cheat_signals: Sequence[CheatSignal] = (),
    suppressed_signals: Sequence[SuppressedSignal] = (),
    commit_message: str = "",
    pr_title: str = "",
    added_test_assertions: Sequence[AddedTestAssertion] = (),
    flaky_case_ids: set[str] | None = None,
    caller_broken_symbols: set[str] | None = None,
    modified_runtime_seed_symbols: set[str] | None = None,
) -> dict[str, CatchClassification]:
    """Batch-classify a list of `ExecutionDelta`s keyed by `delta.case_id`."""
    flaky_ids = flaky_case_ids or set()
    broken_syms = caller_broken_symbols or set()
    mod_seed_syms = modified_runtime_seed_symbols or set()
    results: dict[str, CatchClassification] = {}
    for d in deltas:
        results[d.case_id] = classify_catch(
            d,
            flaky=d.case_id in flaky_ids,
            ghost_failures=ghost_failures,
            cheat_signals=cheat_signals,
            suppressed_signals=suppressed_signals,
            has_caller_contract_break=d.target_symbol in broken_syms,
            commit_message=commit_message,
            pr_title=pr_title,
            added_test_assertions=added_test_assertions,
            untouched_runtime_seed=d.target_symbol not in mod_seed_syms,
        )
    return results


def effective_risk_score(base_score: int | float, classification: CatchClassification) -> float:
    """Apply `classification.risk_multiplier` to a base risk score."""
    return round(float(base_score) * classification.risk_multiplier, 2)


__all__ = [
    "AddedTestAssertion",
    "CALLER_BREAK_RULE_ID",
    "CatchClassification",
    "CatchStrength",
    "PRIntentAnalysis",
    "PRIntentKind",
    "RISK_MULTIPLIERS",
    "STRONG_DELTA_KINDS",
    "STRONG_STATIC_CHEAT_RULES",
    "classify_catch",
    "classify_deltas",
    "classify_pr_intent",
    "classify_return_schema_extension",
    "effective_risk_score",
    "extract_added_schema_keys",
    "extract_added_test_assertions",
]
