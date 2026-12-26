"""Executable Python (`unittest`/`pytest`) and TypeScript/JavaScript (`node:test`) regression generators."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from pr_autopsy.models import AutopsyReport, ExecutionDelta, format_value_expr
from pr_autopsy.redaction import (
    REDACTED_SECRET,
    is_sensitive_key,
    redact_secrets,
    sanitize_host_paths,
    sanitize_text,
)

_LOCKABLE_KINDS = {
    "exception_swallowed",
    "return_mismatch",
    "return_type_changed",
    "exception_introduced",
    "exception_type_changed",
    "arg_mutation_diff",
    "state_mutation_diff",
    "effect_call_dropped",
    "effect_args_diverged",
    "effect_call_amplified",
}

_EFFECT_KINDS = {
    "effect_call_dropped",
    "effect_args_diverged",
    "effect_call_amplified",
}

_TS_LOCKABLE_KINDS = {
    "exception_swallowed",
    "return_mismatch",
    "return_type_changed",
    "exception_introduced",
    "exception_type_changed",
}

_CASSETTE_DEP_RE = re.compile(r"\{\s*['\"]__cassette_dep__['\"]\s*:\s*['\"][^'\"]+['\"]\s*\}")
_UNQUOTED_REDACTED_RE = re.compile(r"(\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*)\[REDACTED_(?:SECRET|TOKEN|JWT|AWS_KEY|PRIVATE_KEY)\]")


def module_import_path(module_relpath: str) -> str:
    """Convert POSIX file path like `src/pkg/billing/rules.py` into dotted import `pkg.billing.rules`."""
    p = Path(module_relpath)
    parts = list(p.with_suffix("").parts)
    if len(parts) >= 2 and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else p.stem


def _safe_ident(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_").lower()
    return cleaned or "case"


def _redact_literal_value(value: Any, key_hint: str = "", _depth: int = 0) -> Any:
    """Recursively scrub credentials and host paths inside structured test argument/return values."""
    if _depth > 6:
        return value
    if isinstance(value, str):
        if is_sensitive_key(key_hint) and value.strip():
            return REDACTED_SECRET
        return sanitize_text(value)
    if isinstance(value, dict):
        if "__py__" in value or "__js__" in value or "__float__" in value or "__cassette_dep__" in value:
            return {
                k: (_redact_literal_value(v, str(k), _depth + 1) if k == "v" else v)
                for k, v in value.items()
            }
        out: dict[Any, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if is_sensitive_key(ks) and isinstance(v, str) and v.strip():
                out[k] = REDACTED_SECRET
            else:
                out[k] = _redact_literal_value(v, ks, _depth + 1)
        return out
    if isinstance(value, list):
        return [_redact_literal_value(item, key_hint, _depth + 1) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_literal_value(item, key_hint, _depth + 1) for item in value)
    return value


def _redact_python_code_safely(code: str) -> str:
    """Apply secret redaction + host-path scrubbing while keeping Python code syntactically valid."""
    if not code:
        return code
    cleaned = sanitize_host_paths(redact_secrets(code))
    # If unquoted `password=12345` was redacted into `password=[REDACTED_SECRET]`, quote it so Python parses cleanly.
    cleaned = _UNQUOTED_REDACTED_RE.sub(lambda m: f"{m.group(1)}{REDACTED_SECRET!r}", cleaned)
    return cleaned


def _normalize_py_path_repr(expr: str) -> str:
    """Normalize any Windows backslashes inside `Path('...')` literals to cross-platform POSIX slashes."""
    bs = "\\"

    def _repl(m: re.Match[str]) -> str:
        quote = m.group(1)
        cleaned = m.group(2).replace(bs + bs, "/").replace(bs, "/")
        return f"Path({quote}{cleaned}{quote})"

    return re.sub(r"Path\((['\"])([^'\"]*\\[^'\"]*)\1\)", _repl, expr)


def _normalize_py_call_expr(
    delta: ExecutionDelta,
    *,
    is_static_or_class_method: bool = False,
) -> tuple[str, bool]:
    """Return `(call_expr, uses_magic_mock)` ensuring instance methods construct their class."""
    raw = _normalize_py_path_repr(_redact_python_code_safely(delta.inputs_repr or ""))
    uses_mock = False
    if "__cassette_dep__" in raw:
        raw = _CASSETTE_DEP_RE.sub("MagicMock()", raw)
        uses_mock = True

    if "." in delta.target_symbol and not is_static_or_class_method:
        cls_name, method_name = delta.target_symbol.split(".", 1)
        bare_prefix = f"{cls_name}.{method_name}"
        if raw.startswith(bare_prefix):
            init_parts: list[str] = []
            for k, v in (delta.init_kwargs or {}).items():
                if isinstance(v, dict) and "__cassette_dep__" in v:
                    init_parts.append(f"{k}=MagicMock()")
                    uses_mock = True
                else:
                    init_parts.append(f"{k}={format_value_expr(_redact_literal_value(v, k))}")
            inst_expr = f"{cls_name}({', '.join(init_parts)})"
            raw = f"{inst_expr}.{method_name}{raw[len(bare_prefix):]}"
    return raw, uses_mock


def _resolve_expected_py_return(delta: ExecutionDelta) -> tuple[str, bool]:
    """Return `(python_expr, is_nan)` for `delta.before` return value."""
    rjson = delta.before.return_json
    raw = _redact_python_code_safely((delta.before.return_repr or "None").strip())
    if isinstance(rjson, dict) and "__float__" in rjson:
        tok = rjson["__float__"]
        if tok == "NaN":
            return "float('nan')", True
        if tok == "Inf":
            return "float('inf')", False
        if tok == "-Inf":
            return "float('-inf')", False
    if raw in {"nan", "float('nan')", 'float("nan")'}:
        return "float('nan')", True
    if raw == "inf":
        return "float('inf')", False
    if raw == "-inf":
        return "float('-inf')", False
    return _normalize_py_path_repr(raw), False


def _is_valid_py_eval_expr(expr: str) -> bool:
    try:
        ast.parse(expr, mode="eval")
        return True
    except SyntaxError:
        return False


def _render_arg_mutation_test_lines(
    delta: ExecutionDelta,
    call_expr: str,
    *,
    is_async: bool,
) -> list[str] | None:
    """Emit local-variable bindings, call invocation, and post-call mutation assertions."""
    try:
        call_node = ast.parse(call_expr, mode="eval").body
    except SyntaxError:
        return None
    if not isinstance(call_node, ast.Call):
        return None

    mutated_keys = [
        k
        for k in delta.before.post_args_repr
        if delta.before.post_args_repr.get(k) != delta.after.post_args_repr.get(k)
    ]
    if not mutated_keys:
        return None

    body_lines: list[str] = []
    var_by_key: dict[str, str] = {}
    rendered_args: list[str] = []
    rendered_kwargs: list[str] = []

    for i, arg_node in enumerate(call_node.args):
        vname = f"_arg_{i}"
        body_lines.append(f"        {vname} = {_normalize_py_path_repr(ast.unparse(arg_node))}")
        var_by_key[f"arg{i}"] = vname
        rendered_args.append(vname)

    for kw in call_node.keywords:
        if kw.arg is None:
            rendered_kwargs.append(f"**{_normalize_py_path_repr(ast.unparse(kw.value))}")
            continue
        vname = f"_kw_{_safe_ident(kw.arg)}"
        body_lines.append(f"        {vname} = {_normalize_py_path_repr(ast.unparse(kw.value))}")
        var_by_key[kw.arg] = vname
        rendered_kwargs.append(f"{kw.arg}={vname}")

    func_src = _normalize_py_path_repr(ast.unparse(call_node.func))
    rebuilt_call = f"{func_src}({', '.join(rendered_args + rendered_kwargs)})"
    invoked = f"asyncio.run({rebuilt_call})" if is_async else rebuilt_call
    body_lines.append(f"        result = {invoked}")

    if delta.before.status == "ok":
        expected_repr, is_nan = _resolve_expected_py_return(delta)
        if is_nan:
            body_lines.append("        self.assertTrue(math.isnan(result))")
        else:
            body_lines.append(f"        self.assertEqual(result, {expected_repr})")

    asserted_any = False
    for key in mutated_keys:
        vname = var_by_key.get(key)
        if not vname:
            continue
        exp_raw = _normalize_py_path_repr(_redact_python_code_safely(delta.before.post_args_repr[key]))
        if _is_valid_py_eval_expr(exp_raw):
            body_lines.append(f"        self.assertEqual({vname}, {exp_raw})")
        else:
            body_lines.append(f"        self.assertEqual(repr({vname}), {exp_raw!r})")
        asserted_any = True

    return body_lines if asserted_any else None


def _render_state_mutation_test_lines(
    delta: ExecutionDelta,
    *,
    is_async: bool,
) -> list[str] | None:
    """Emit instance creation, method call, and post-call attribute assertions for `state_mutation_diff`."""
    if "." not in delta.target_symbol or not delta.before.post_self_state:
        return None
    cls_name, method_name = delta.target_symbol.split(".", 1)
    init_parts = [f"{k}={format_value_expr(_redact_literal_value(v, k))}" for k, v in (delta.init_kwargs or {}).items()]
    call_parts = [format_value_expr(_redact_literal_value(a)) for a in (delta.args or [])]
    call_parts.extend(f"{k}={format_value_expr(_redact_literal_value(v, k))}" for k, v in (delta.kwargs or {}).items())
    call_expr = f"inst.{method_name}({', '.join(call_parts)})"
    invoked = f"asyncio.run({call_expr})" if is_async else call_expr

    lines = [
        f"        inst = {cls_name}({', '.join(init_parts)})",
        f"        {invoked}",
    ]
    asserted_attrs: list[str] = []
    for ef in delta.effect_deltas or []:
        if ef.get("kind") != "STATE":
            continue
        target = str(ef.get("target") or "")
        attr = target[5:] if target.startswith("self.") else target
        if attr and attr.isidentifier() and attr in delta.before.post_self_state:
            asserted_attrs.append(attr)

    if not asserted_attrs:
        after_state = delta.after.post_self_state or {}
        for attr, bval in delta.before.post_self_state.items():
            if attr.isidentifier() and after_state.get(attr) != bval:
                asserted_attrs.append(attr)

    asserted = 0
    for attr in dict.fromkeys(asserted_attrs):
        if is_sensitive_key(attr):
            continue
        exp_val = delta.before.post_self_state[attr]
        if exp_val in {"<REDACTED>", REDACTED_SECRET}:
            continue
        lines.append(
            f"        self.assertEqual(getattr(inst, {attr!r}), {format_value_expr(_redact_literal_value(exp_val, attr))})"
        )
        asserted += 1
    return lines if asserted > 0 else None


def _is_assertable_effect_arg(val: Any) -> bool:
    if isinstance(val, str):
        return "<REDACTED" not in val and "[REDACTED" not in val and "<CassetteProxy" not in val
    if isinstance(val, (int, float, bool)) or val is None:
        return True
    if isinstance(val, list):
        return all(_is_assertable_effect_arg(x) for x in val)
    if isinstance(val, dict):
        if "__cassette_dep__" in val:
            return False
        return all(
            isinstance(k, str) and not is_sensitive_key(k) and _is_assertable_effect_arg(v)
            for k, v in val.items()
        )
    return False


def _render_effect_regression_test_lines(
    delta: ExecutionDelta,
    *,
    is_async: bool,
) -> list[str] | None:
    """Emit executable `unittest.mock.MagicMock` / `patch` regression test for 1-Hop effect deltas."""
    before_trace = delta.before.effect_trace or []
    if not before_trace and not delta.effect_deltas:
        return None

    lines: list[str] = []
    self_mocks: dict[str, str] = {}
    arg_mocks: dict[str, str] = {}
    mod_patches: list[tuple[str, str, int]] = []  # (target_dotted, var_name, expected_count)
    assertions: list[str] = []

    b_trace_map = {str(e.get("callee", "")): e for e in before_trace if e.get("callee")}
    target_callees = [str(ef.get("target", "")) for ef in (delta.effect_deltas or []) if ef.get("target")]
    if not target_callees:
        target_callees = list(b_trace_map.keys())

    def _append_effect_assertions(target_ref: str, entry: dict[str, Any] | None, exp_count: int) -> None:
        assertions.append(f"self.assertEqual({target_ref}.call_count, {exp_count})")
        if delta.delta_kind == "effect_args_diverged" and entry and exp_count > 0:
            summary = entry.get("first_args_summary")
            if not summary and entry.get("args_summaries"):
                summary = entry["args_summaries"][0]
            if isinstance(summary, dict):
                exp_args = summary.get("args")
                exp_kwargs = summary.get("kwargs")
                if isinstance(exp_args, list) and _is_assertable_effect_arg(exp_args):
                    red_args = _redact_literal_value(exp_args)
                    assertions.append(
                        f"self.assertEqual(list({target_ref}.call_args.args), {format_value_expr(red_args)})"
                    )
                if isinstance(exp_kwargs, dict) and exp_kwargs and _is_assertable_effect_arg(exp_kwargs):
                    red_kwargs = _redact_literal_value(exp_kwargs)
                    assertions.append(
                        f"self.assertEqual(dict({target_ref}.call_args.kwargs), {format_value_expr(red_kwargs)})"
                    )

    # Identify self.<attr>.<method>, arg_dep.<method>, or module.fn callees
    for callee in dict.fromkeys(list(b_trace_map.keys()) + target_callees):
        entry = b_trace_map.get(callee)
        exp_count = int(entry.get("call_count", 0)) if entry else 0
        if callee.startswith("self."):
            parts = callee.split(".")
            if len(parts) >= 3:
                attr = parts[1]
                meth_chain = ".".join(parts[2:])
                mvar = self_mocks.setdefault(attr, f"mock_{_safe_ident(attr)}")
                _append_effect_assertions(f"{mvar}.{meth_chain}", entry, exp_count)
                continue
        first_tok = callee.split(".", 1)[0]
        if (
            first_tok in (delta.kwargs or {})
            and isinstance(delta.kwargs[first_tok], dict)
            and "__cassette_dep__" in delta.kwargs[first_tok]
        ):
            mvar = arg_mocks.setdefault(first_tok, f"mock_{_safe_ident(first_tok)}")
            rest = callee.split(".", 1)[1] if "." in callee else ""
            target_ref = f"{mvar}.{rest}" if rest else mvar
            _append_effect_assertions(target_ref, entry, exp_count)
            continue
        if "." in callee:
            pvar = f"mock_{_safe_ident(callee)}"
            mod_patches.append((callee, pvar, exp_count))
            _append_effect_assertions(pvar, entry, exp_count)

    if not assertions:
        return None

    for attr, mvar in sorted(self_mocks.items()):
        lines.append(f"        {mvar} = MagicMock()")
    for pname, mvar in sorted(arg_mocks.items()):
        lines.append(f"        {mvar} = MagicMock()")

    # Build call invocation with mocks wired in
    call_args_parts = [format_value_expr(_redact_literal_value(a)) for a in (delta.args or [])]
    for k, v in (delta.kwargs or {}).items():
        if k in arg_mocks:
            call_args_parts.append(f"{k}={arg_mocks[k]}")
        elif isinstance(v, dict) and "__cassette_dep__" in v:
            mvar = f"mock_{_safe_ident(k)}"
            lines.append(f"        {mvar} = MagicMock()")
            call_args_parts.append(f"{k}={mvar}")
        else:
            call_args_parts.append(f"{k}={format_value_expr(_redact_literal_value(v, k))}")

    indent = "        "
    if mod_patches:
        ctx_exprs = [f"patch({callee!r}) as {pvar}" for callee, pvar, _ in mod_patches]
        lines.append(f"{indent}with {', '.join(ctx_exprs)}:")
        indent = "            "

    if "." in delta.target_symbol:
        cls_name, method_name = delta.target_symbol.split(".", 1)
        init_parts: list[str] = []
        used_init_keys: set[str] = set()
        for k, v in (delta.init_kwargs or {}).items():
            used_init_keys.add(k)
            if k in self_mocks:
                init_parts.append(f"{k}={self_mocks[k]}")
            elif isinstance(v, dict) and "__cassette_dep__" in v:
                dep = str(v["__cassette_dep__"])
                mvar = self_mocks.get(dep) or f"mock_{_safe_ident(dep)}"
                if dep not in self_mocks:
                    lines.insert(0, f"        {mvar} = MagicMock()")
                init_parts.append(f"{k}={mvar}")
            else:
                init_parts.append(f"{k}={format_value_expr(_redact_literal_value(v, k))}")
        merged_init_parts = list(init_parts)
        for attr, mvar in sorted(self_mocks.items()):
            if attr not in used_init_keys:
                merged_init_parts.append(f"{attr}={mvar}")
        lines.append(f"{indent}try:")
        lines.append(f"{indent}    inst = {cls_name}({', '.join(merged_init_parts)})")
        lines.append(f"{indent}except TypeError:")
        lines.append(f"{indent}    inst = {cls_name}.__new__({cls_name})")
        for k, v in (delta.before.pre_self_state or {}).items():
            if k not in self_mocks and k.isidentifier() and v not in {"<REDACTED>", REDACTED_SECRET} and not is_sensitive_key(k):
                lines.append(f"{indent}    setattr(inst, {k!r}, {format_value_expr(_redact_literal_value(v, k))})")
        for attr, mvar in sorted(self_mocks.items()):
            lines.append(f"{indent}setattr(inst, {attr!r}, {mvar})")
        call_expr = f"inst.{method_name}({', '.join(call_args_parts)})"
    else:
        call_expr = f"{delta.target_symbol}({', '.join(call_args_parts)})"

    invoked = f"asyncio.run({call_expr})" if is_async else call_expr
    lines.append(f"{indent}{invoked}")
    for a_stmt in assertions:
        lines.append(f"{indent}{a_stmt}")
    return lines


def _collect_py_case_imports(
    delta: ExecutionDelta,
    body_lines: list[str],
    *,
    is_async: bool,
    uses_mock: bool,
    uses_nan: bool,
) -> tuple[list[str], dict[str, list[str]]]:
    """Collect stdlib imports and module symbol imports needed by one Python regression test."""
    stdlib: set[str] = set()
    if is_async:
        stdlib.add("import asyncio")
    if uses_nan:
        stdlib.add("import math")
    if uses_mock or any("MagicMock(" in ln or "patch(" in ln for ln in body_lines):
        if any("patch(" in ln for ln in body_lines):
            stdlib.add("from unittest.mock import MagicMock, patch")
        else:
            stdlib.add("from unittest.mock import MagicMock")

    joined = " ".join(body_lines) + " " + (delta.inputs_repr or "") + " " + (delta.before.return_repr or "")
    if "Decimal(" in joined:
        stdlib.add("from decimal import Decimal")
    if "datetime.fromisoformat(" in joined or "datetime.datetime(" in joined:
        stdlib.add("from datetime import datetime")
    if "date.fromisoformat(" in joined or "datetime.date(" in joined:
        stdlib.add("from datetime import date")
    if "UUID(" in joined:
        stdlib.add("from uuid import UUID")
    if "Path(" in joined:
        stdlib.add("from pathlib import Path")

    mod = module_import_path(delta.module_path)
    by_mod: dict[str, set[str]] = {mod: {delta.target_symbol.split(".")[0]}}
    stdlib_upper = {
        "Decimal",
        "UUID",
        "Path",
        "None",
        "True",
        "False",
        "MagicMock",
        "Exception",
        "ValueError",
        "TypeError",
        "KeyError",
        "IndexError",
        "RuntimeError",
        "ZeroDivisionError",
        "AttributeError",
        "AssertionError",
        "PermissionError",
        "OSError",
        "LookupError",
        "ArithmeticError",
        "StopIteration",
        "NotImplementedError",
        "OverflowError",
        "FileNotFoundError",
    }

    real_type_mods: dict[str, str] = {}
    for src_map in (delta.after.type_modules, delta.before.type_modules, getattr(delta, "type_modules", None)):
        for k_sym, k_mod in (src_map or {}).items():
            if k_mod and k_mod != "builtins" and not k_mod.startswith("_pr_autopsy_target_"):
                real_type_mods[k_sym] = k_mod
    if (
        delta.before.return_type
        and delta.before.return_type[:1].isupper()
        and (getattr(delta, "return_module", None) or delta.before.return_module)
    ):
        rm = getattr(delta, "return_module", None) or delta.before.return_module
        if rm and rm != "builtins" and not rm.startswith("_pr_autopsy_target_"):
            real_type_mods.setdefault(delta.before.return_type.split(".")[-1], rm)

    expr_candidates = [
        delta.inputs_repr or "",
        delta.before.return_repr or "",
        *(delta.before.post_args_repr or {}).values(),
    ]
    for expr_str in expr_candidates:
        if not expr_str or "<CassetteProxy" in expr_str or "__cassette_dep__" in expr_str:
            continue
        try:
            expr_tree = ast.parse(expr_str, mode="eval")
        except SyntaxError:
            continue
        for node in ast.walk(expr_tree):
            if isinstance(node, ast.Name) and node.id[:1].isupper() and node.id not in stdlib_upper:
                target_mod = real_type_mods.get(node.id, mod)
                by_mod.setdefault(target_mod, set()).add(node.id)

    plain_std = sorted(imp for imp in stdlib if imp.startswith("import "))
    from_std = sorted(imp for imp in stdlib if imp.startswith("from "))
    mod_map = {m: sorted(syms) for m, syms in sorted(by_mod.items())}
    return plain_std + from_std, mod_map


def build_python_regression_case_spec(
    delta: ExecutionDelta,
    card: Any = None,
    *,
    is_async: bool = False,
    is_static_or_class_method: bool = False,
    allow_unlocked: bool = False,
) -> dict[str, Any] | None:
    """Build structured, redacted imports & body lines for a single Python regression test.

    Shared single source of truth for CLI `--tests-out`, HTML v3 browser downloads,
    card `Copy test`, Agent Fix Prompt verification tests, and Sticky PR Comments.
    """
    if delta.language != "python":
        return None
    if not allow_unlocked and delta.delta_kind not in _LOCKABLE_KINDS:
        return None

    headline_clean = sanitize_text(delta.headline or "baseline contract").replace('"', "'")
    body_lines: list[str] = [f'        """Lock baseline contract: {headline_clean}."""']
    uses_mock = False
    uses_nan = False

    if delta.delta_kind in _EFFECT_KINDS:
        eff_lines = _render_effect_regression_test_lines(delta, is_async=is_async)
        if eff_lines:
            body_lines.extend(eff_lines)
            uses_mock = True
            stdlib_imports, module_imports = _collect_py_case_imports(
                delta, body_lines, is_async=is_async, uses_mock=True, uses_nan=False
            )
            return {
                "stdlib_imports": stdlib_imports,
                "module_imports": module_imports,
                "slug": f"{_safe_ident(delta.target_symbol)}_{_safe_ident(delta.delta_kind)}",
                "body_lines": [_redact_python_code_safely(ln) for ln in body_lines],
            }

    if delta.delta_kind == "state_mutation_diff":
        st_lines = _render_state_mutation_test_lines(delta, is_async=is_async)
        if st_lines:
            body_lines.extend(st_lines)
            stdlib_imports, module_imports = _collect_py_case_imports(
                delta, body_lines, is_async=is_async, uses_mock=False, uses_nan=False
            )
            return {
                "stdlib_imports": stdlib_imports,
                "module_imports": module_imports,
                "slug": f"{_safe_ident(delta.target_symbol)}_{_safe_ident(delta.delta_kind)}",
                "body_lines": [_redact_python_code_safely(ln) for ln in body_lines],
            }

    call_expr, call_uses_mock = _normalize_py_call_expr(
        delta, is_static_or_class_method=is_static_or_class_method
    )
    uses_mock = uses_mock or call_uses_mock
    invoked_expr = f"asyncio.run({call_expr})" if is_async else call_expr

    if delta.delta_kind == "arg_mutation_diff":
        mut_lines = _render_arg_mutation_test_lines(delta, call_expr, is_async=is_async)
        if mut_lines:
            body_lines.extend(mut_lines)
            uses_nan = any("math.isnan(" in ln for ln in mut_lines)
            stdlib_imports, module_imports = _collect_py_case_imports(
                delta, body_lines, is_async=is_async, uses_mock=uses_mock, uses_nan=uses_nan
            )
            return {
                "stdlib_imports": stdlib_imports,
                "module_imports": module_imports,
                "slug": f"{_safe_ident(delta.target_symbol)}_{_safe_ident(delta.delta_kind)}",
                "body_lines": [_redact_python_code_safely(ln) for ln in body_lines],
            }

    if delta.before.status == "exception":
        exc_name = delta.before.exception_type or "Exception"
        body_lines.append(f"        with self.assertRaises({exc_name}):")
        body_lines.append(f"            {invoked_expr}")
    elif delta.before.status == "ok":
        expected_repr, is_nan = _resolve_expected_py_return(delta)
        uses_nan = is_nan
        body_lines.append(f"        result = {invoked_expr}")
        if delta.delta_kind == "return_type_changed" and delta.before.return_type:
            body_lines.append(f"        self.assertEqual(type(result).__qualname__, {delta.before.return_type!r})")
        if is_nan:
            body_lines.append("        self.assertTrue(math.isnan(result))")
        else:
            body_lines.append(f"        self.assertEqual(result, {expected_repr})")
    else:
        return None

    stdlib_imports, module_imports = _collect_py_case_imports(
        delta, body_lines, is_async=is_async, uses_mock=uses_mock, uses_nan=uses_nan
    )
    return {
        "stdlib_imports": stdlib_imports,
        "module_imports": module_imports,
        "slug": f"{_safe_ident(delta.target_symbol)}_{_safe_ident(delta.delta_kind)}",
        "body_lines": [_redact_python_code_safely(ln) for ln in body_lines],
    }


def render_python_regression_case(
    delta: ExecutionDelta,
    card: Any = None,
    *,
    test_name: str | None = None,
    is_async: bool = False,
    is_static_or_class_method: bool = False,
    allow_unlocked: bool = False,
) -> tuple[list[str], list[str]]:
    """Return `(import_lines, method_lines)` for a single executable Python `unittest` case."""
    spec = build_python_regression_case_spec(
        delta,
        card=card,
        is_async=is_async,
        is_static_or_class_method=is_static_or_class_method,
        allow_unlocked=allow_unlocked,
    )
    if spec is None:
        return [], []
    import_lines: list[str] = ["import unittest", *spec["stdlib_imports"]]
    for mod, syms in spec["module_imports"].items():
        import_lines.append(f"from {mod} import {', '.join(syms)}")
    tname = test_name or f"test_{spec['slug']}"
    method_lines = [f"    def {tname}(self) -> None:", *spec["body_lines"]]
    return import_lines, method_lines


def _js_literal(val: Any) -> str:
    """Format a Python/JSON value (including JS sentinels) into a valid redacted JS/TS literal."""
    val = _redact_literal_value(val)
    if isinstance(val, dict):
        if val.get("__js__") == "undefined":
            return "undefined"
        if "__float__" in val:
            tok = val["__float__"]
            if tok == "NaN":
                return "NaN"
            if tok == "Inf":
                return "Infinity"
            if tok == "-Inf":
                return "-Infinity"
        inner = ", ".join(f"{json.dumps(str(k))}: {_js_literal(v)}" for k, v in val.items())
        return "{" + inner + "}"
    if isinstance(val, list):
        return "[" + ", ".join(_js_literal(v) for v in val) + "]"
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return repr(val)
    return json.dumps(val, ensure_ascii=False)


def generate_regression_test_module(report: AutopsyReport) -> str:
    """Render an executable Python `unittest` (and `pytest`-compatible) regression test module.

    Uses the deduplicated minimum witness set from `report.cards` so each test asserts the
    exact baseline contract that passes on `before` and fails on the regressed `after` PR.
    """
    async_symbols = {
        (cf.module_path, cf.qualname)
        for cf in report.changed_functions
        if (cf.before and cf.before.is_async) or (cf.after and cf.after.is_async)
    }
    static_or_class_symbols = {
        (cf.module_path, cf.qualname)
        for cf in report.changed_functions
        if (
            (cf.before and (cf.before.is_staticmethod or cf.before.is_classmethod))
            or (cf.after and (cf.after.is_staticmethod or cf.after.is_classmethod))
        )
    }

    case_specs: list[dict[str, Any]] = []
    for card in report.cards:
        if card.language != "python":
            continue
        for d in card.divergent_deltas:
            if d.delta_kind not in _LOCKABLE_KINDS:
                continue
            spec = build_python_regression_case_spec(
                d,
                card=card,
                is_async=(d.module_path, d.target_symbol) in async_symbols,
                is_static_or_class_method=(d.module_path, d.target_symbol) in static_or_class_symbols,
            )
            if spec is not None:
                case_specs.append(spec)

    if not case_specs:
        return (
            '"""Auto-generated by PR-Autopsy: no executable Python behavioral divergences found."""\n\n'
            "import unittest\n\n\n"
            "class PRAutopsyRegressionTests(unittest.TestCase):\n"
            "    def test_no_divergences_detected(self) -> None:\n"
            "        self.assertTrue(True)\n\n\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
        )

    needed_stdlib: set[str] = set()
    by_module: dict[str, set[str]] = {}
    for spec in case_specs:
        needed_stdlib.update(spec["stdlib_imports"])
        for mod, syms in spec["module_imports"].items():
            by_module.setdefault(mod, set()).update(syms)

    # Deduplicate MagicMock vs MagicMock+patch
    if "from unittest.mock import MagicMock, patch" in needed_stdlib:
        needed_stdlib.discard("from unittest.mock import MagicMock")

    target_clean = sanitize_text(report.target_name)
    lines: list[str] = [
        f'"""Auto-generated regression tests from PR-Autopsy for `{target_clean}`.',
        "",
        "Each test locks the confirmed baseline (`before`) behavior captured in the isolated sandbox.",
        "Run with either `python -m unittest` or `pytest`.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "import unittest",
    ]
    if needed_stdlib:
        plain_imports = sorted(imp for imp in needed_stdlib if imp.startswith("import "))
        from_imports = sorted(imp for imp in needed_stdlib if imp.startswith("from "))
        lines.extend(plain_imports)
        lines.extend(from_imports)
    lines.append("")
    for mod, syms in sorted(by_module.items()):
        lines.append(f"from {mod} import {', '.join(sorted(syms))}")

    lines.extend(["", "", "class PRAutopsyRegressionTests(unittest.TestCase):"])

    for idx, spec in enumerate(case_specs, start=1):
        test_name = f"test_{idx:02d}_{spec['slug']}"
        lines.append(f"    def {test_name}(self) -> None:")
        lines.extend(spec["body_lines"])
        lines.append("")

    lines.extend(['if __name__ == "__main__":', "    unittest.main()", ""])
    return _redact_python_code_safely("\n".join(lines))


def generate_ts_regression_test_module(
    report: AutopsyReport,
    *,
    import_prefix: str = "./",
) -> str:
    """Render a zero-dependency Node.js (`node:test` + `node:assert/strict`) regression suite.

    Runs directly on Node >= 22.6 / 24 (`node --test <file>.mjs`) against `.ts` or `.js`
    modules without external test runner dependencies. Resolves target modules portably via
    `PR_AUTOPSY_TARGET_DIR`, `process.cwd()`, or the test file's own directory.
    """
    ts_deltas: list[ExecutionDelta] = []
    for card in report.cards:
        if card.language not in {"typescript", "javascript"}:
            continue
        for d in card.divergent_deltas:
            if d.delta_kind in _TS_LOCKABLE_KINDS:
                ts_deltas.append(d)

    if not ts_deltas:
        return (
            "// Auto-generated by PR-Autopsy: no executable TS/JS behavioral divergences found.\n"
            'import test from "node:test";\n'
            'import assert from "node:assert/strict";\n\n'
            'test("no TS/JS divergences detected", () => {\n'
            "  assert.ok(true);\n"
            "});\n"
        )

    by_module: dict[str, set[str]] = {}
    for d in ts_deltas:
        norm_path = sanitize_host_paths(d.module_path).replace("\\", "/").lstrip("./")
        root_sym = d.target_symbol.split(".")[0]
        by_module.setdefault(norm_path, set()).add(root_sym)

    prefix = import_prefix if import_prefix.endswith("/") else f"{import_prefix}/"
    target_clean = sanitize_text(report.target_name)
    lines: list[str] = [
        f"// Auto-generated regression tests from PR-Autopsy for `{target_clean}`.",
        "// Locks confirmed baseline (`before`) behavior captured in the isolated Node.js sandbox.",
        "// Run from repo root (or set PR_AUTOPSY_TARGET_DIR=/path/to/target): node --test <this-file>",
        "",
        'import test from "node:test";',
        'import assert from "node:assert/strict";',
        'import fs from "node:fs";',
        'import path from "node:path";',
        'import { fileURLToPath, pathToFileURL } from "node:url";',
        "",
        "const __testDir = path.dirname(fileURLToPath(import.meta.url));",
        "async function _loadTargetModule(relPath) {",
        "  const roots = [",
        "    process.env.PR_AUTOPSY_TARGET_DIR,",
        "    process.cwd(),",
        "    __testDir,",
        "  ].filter(Boolean);",
        "  for (const root of roots) {",
        "    const candidate = path.resolve(root, relPath);",
        "    if (fs.existsSync(candidate)) {",
        "      return import(pathToFileURL(candidate).href);",
        "    }",
        "  }",
        "  return import(new URL(relPath, import.meta.url).href);",
        "}",
        "",
    ]
    for mod_path, syms in sorted(by_module.items()):
        lines.append(f'const {{ {", ".join(sorted(syms))} }} = await _loadTargetModule({json.dumps(prefix + mod_path)});')
    lines.append("")

    for idx, d in enumerate(ts_deltas, start=1):
        args_js = ", ".join(_js_literal(a) for a in d.args)
        if "." in d.target_symbol:
            cls_name, method_name = d.target_symbol.split(".", 1)
            call_expr = f"new {cls_name}().{method_name}({args_js})"
        else:
            call_expr = f"{d.target_symbol}({args_js})"

        hl_clean = sanitize_text(d.headline or "").replace('"', "'")
        label = f"{idx:02d}: {d.target_symbol} [{d.delta_kind}] — {hl_clean}"
        lines.append(f'test("{label}", async () => {{')
        if d.before.status == "exception":
            exc_name = d.before.exception_type or "Error"
            lines.append("  await assert.rejects(")
            lines.append(f"    async () => {{ await {call_expr}; }},")
            lines.append(f'    {{ name: {json.dumps(exc_name)} }}')
            lines.append("  );")
        elif d.before.status == "ok":
            expected_js = _js_literal(d.before.return_json)
            lines.append(f"  const result = await {call_expr};")
            if expected_js == "NaN":
                lines.append("  assert.ok(Number.isNaN(result));")
            else:
                if d.delta_kind == "return_type_changed" and d.before.return_type:
                    if d.before.return_type == "Array":
                        lines.append("  assert.ok(Array.isArray(result));")
                    elif d.before.return_type == "null":
                        lines.append("  assert.strictEqual(result, null);")
                    else:
                        lines.append(f"  assert.strictEqual(typeof result, {json.dumps(d.before.return_type)});")
                lines.append(f"  assert.deepStrictEqual(result, {expected_js});")
        lines.append("});")
        lines.append("")

    return sanitize_text("\n".join(lines))


def write_regression_test_module(report: AutopsyReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(generate_regression_test_module(report), encoding="utf-8")
    return out_path


def write_ts_regression_test_module(
    report: AutopsyReport,
    out_path: Path,
    *,
    import_prefix: str = "./",
) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        generate_ts_regression_test_module(report, import_prefix=import_prefix),
        encoding="utf-8",
    )
    return out_path
