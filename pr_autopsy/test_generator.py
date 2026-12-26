"""Executable Python (`unittest`/`pytest`) and TypeScript/JavaScript (`node:test`) regression generators."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from pr_autopsy.ci_export import module_import_path
from pr_autopsy.models import AutopsyReport, ExecutionDelta

_LOCKABLE_KINDS = {
    "exception_swallowed",
    "return_mismatch",
    "return_type_changed",
    "exception_introduced",
    "exception_type_changed",
    "arg_mutation_diff",
}

_TS_LOCKABLE_KINDS = {
    "exception_swallowed",
    "return_mismatch",
    "return_type_changed",
    "exception_introduced",
    "exception_type_changed",
}


def _safe_ident(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_").lower()
    return cleaned or "case"


def _normalize_py_path_repr(expr: str) -> str:
    """Normalize any Windows backslashes inside `Path('...')` literals to cross-platform POSIX slashes."""
    bs = "\\"

    def _repl(m: re.Match[str]) -> str:
        quote = m.group(1)
        cleaned = m.group(2).replace(bs + bs, "/").replace(bs, "/")
        return f"Path({quote}{cleaned}{quote})"

    return re.sub(r"Path\((['\"])([^'\"]*\\[^'\"]*)\1\)", _repl, expr)


def _resolve_expected_py_return(delta: ExecutionDelta) -> tuple[str, bool]:
    """Return `(python_expr, is_nan)` for `delta.before` return value."""
    rjson = delta.before.return_json
    raw = (delta.before.return_repr or "None").strip()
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
        exp_raw = _normalize_py_path_repr(delta.before.post_args_repr[key])
        if _is_valid_py_eval_expr(exp_raw):
            body_lines.append(f"        self.assertEqual({vname}, {exp_raw})")
        else:
            body_lines.append(f"        self.assertEqual(repr({vname}), {exp_raw!r})")
        asserted_any = True

    return body_lines if asserted_any else None


def _js_literal(val: Any) -> str:
    """Format a Python/JSON value (including JS sentinels) into a valid JS/TS literal."""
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

    py_deltas: list[ExecutionDelta] = []
    for card in report.cards:
        if card.language != "python":
            continue
        for d in card.divergent_deltas:
            if d.delta_kind in _LOCKABLE_KINDS:
                py_deltas.append(d)

    if not py_deltas:
        return (
            '"""Auto-generated by PR-Autopsy: no executable Python behavioral divergences found."""\n\n'
            "import unittest\n\n\n"
            "class PRAutopsyRegressionTests(unittest.TestCase):\n"
            "    def test_no_divergences_detected(self) -> None:\n"
            "        self.assertTrue(True)\n\n\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
        )

    needed_stdlib: list[str] = []
    needs_asyncio = any((d.module_path, d.target_symbol) in async_symbols for d in py_deltas)
    needs_math = any(_resolve_expected_py_return(d)[1] for d in py_deltas if d.before.status == "ok")
    if needs_asyncio:
        needed_stdlib.append("import asyncio")
    if needs_math:
        needed_stdlib.append("import math")

    all_expr_chunks = [
        f"{d.inputs_repr} {d.before.return_repr or ''} {' '.join(d.before.post_args_repr.values())}"
        for d in py_deltas
    ]
    joined_exprs = " ".join(all_expr_chunks)
    if "Decimal(" in joined_exprs:
        needed_stdlib.append("from decimal import Decimal")
    if "datetime.fromisoformat(" in joined_exprs or "datetime.datetime(" in joined_exprs:
        needed_stdlib.append("from datetime import datetime")
    if "date.fromisoformat(" in joined_exprs or "datetime.date(" in joined_exprs:
        needed_stdlib.append("from datetime import date")
    if "UUID(" in joined_exprs:
        needed_stdlib.append("from uuid import UUID")
    if "Path(" in joined_exprs:
        needed_stdlib.append("from pathlib import Path")

    by_module: dict[str, set[str]] = {}
    for d in py_deltas:
        mod = module_import_path(d.module_path)
        root_sym = d.target_symbol.split(".")[0]
        by_module.setdefault(mod, set()).add(root_sym)
        # Parse call, expected return & post-args via AST so string literals are never misread as classes
        expr_candidates = [d.inputs_repr, d.before.return_repr or "", *d.before.post_args_repr.values()]
        for expr_str in expr_candidates:
            if not expr_str:
                continue
            try:
                expr_tree = ast.parse(expr_str, mode="eval")
            except SyntaxError:
                continue
            for node in ast.walk(expr_tree):
                if isinstance(node, ast.Name) and node.id[:1].isupper():
                    if node.id not in {"Decimal", "UUID", "Path", "None", "True", "False"}:
                        by_module[mod].add(node.id)

    lines: list[str] = [
        f'"""Auto-generated regression tests from PR-Autopsy for `{report.target_name}`.',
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
        plain_imports = sorted(imp for imp in set(needed_stdlib) if imp.startswith("import "))
        from_imports = sorted(imp for imp in set(needed_stdlib) if imp.startswith("from "))
        lines.extend(plain_imports)
        lines.extend(from_imports)
    lines.append("")
    for mod, syms in sorted(by_module.items()):
        lines.append(f"from {mod} import {', '.join(sorted(syms))}")

    lines.extend(["", "", "class PRAutopsyRegressionTests(unittest.TestCase):"])

    for idx, d in enumerate(py_deltas, start=1):
        test_name = f"test_{idx:02d}_{_safe_ident(d.target_symbol)}_{_safe_ident(d.delta_kind)}"
        is_async = (d.module_path, d.target_symbol) in async_symbols
        call_expr = _normalize_py_path_repr(d.inputs_repr)
        invoked_expr = f"asyncio.run({call_expr})" if is_async else call_expr

        lines.append(f"    def {test_name}(self) -> None:")
        lines.append(f'        """Lock baseline contract: {d.headline.replace(chr(34), chr(39))}."""')

        if d.delta_kind == "arg_mutation_diff":
            mut_lines = _render_arg_mutation_test_lines(d, call_expr, is_async=is_async)
            if mut_lines:
                lines.extend(mut_lines)
                lines.append("")
                continue

        if d.before.status == "exception":
            exc_name = d.before.exception_type or "Exception"
            lines.append(f"        with self.assertRaises({exc_name}):")
            lines.append(f"            {invoked_expr}")
        elif d.before.status == "ok":
            expected_repr, is_nan = _resolve_expected_py_return(d)
            lines.append(f"        result = {invoked_expr}")
            if d.delta_kind == "return_type_changed" and d.before.return_type:
                lines.append(f"        self.assertEqual(type(result).__qualname__, {d.before.return_type!r})")
            if is_nan:
                lines.append("        self.assertTrue(math.isnan(result))")
            else:
                lines.append(f"        self.assertEqual(result, {expected_repr})")
        lines.append("")

    lines.extend(['if __name__ == "__main__":', "    unittest.main()", ""])
    return "\n".join(lines)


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
        norm_path = d.module_path.replace("\\", "/").lstrip("./")
        root_sym = d.target_symbol.split(".")[0]
        by_module.setdefault(norm_path, set()).add(root_sym)

    prefix = import_prefix if import_prefix.endswith("/") else f"{import_prefix}/"
    lines: list[str] = [
        f"// Auto-generated regression tests from PR-Autopsy for `{report.target_name}`.",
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

        label = f"{idx:02d}: {d.target_symbol} [{d.delta_kind}] — {d.headline}".replace('"', "'")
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

    return "\n".join(lines)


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
