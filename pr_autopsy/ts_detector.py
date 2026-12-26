"""TypeScript / JavaScript Tree-sitter AST silent-lie detector with regex graceful fallback.

Supports function-scoped AST diffing for `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`:
- PA001: Empty or hollow catch blocks swallowing exceptions
- PA002: Deleted/skipped tests, dropped `expect()` counts, loosened matchers
- PA003: Single-character boundary operator flips inside the same function scope
- PA004: Explicit `null`/`undefined` checks degraded into `!x` truthiness checks
- PA008: Newly added `jest.mock`/`vi.mock`/`spyOn().mockReturnValue` in tests
- PA009: Newly added `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, or `as any` bypasses
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pr_autopsy.diff_parser import IGNORED_DIRS, parse_unified_diff
from pr_autopsy.models import ChangedFunction, CheatSignal, FunctionSnapshot, Language, ParameterSpec

TS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})

_FLIP_PAIRS: dict[tuple[str, str], str] = {
    (">=", ">"): ">= narrowed to > (exact boundary excluded)",
    (">", ">="): "> widened to >= (exact boundary included)",
    ("<=", "<"): "<= narrowed to < (exact boundary excluded)",
    ("<", "<="): "< widened to <= (exact boundary included)",
    ("===", "!=="): "=== inverted to !==",
    ("!==", "==="): "!== inverted to ===",
    ("==", "!="): "== inverted to !=",
    ("!=", "=="): "!= inverted to ==",
    ("&&", "||"): "&& loosened to ||",
    ("||", "&&"): "|| narrowed to &&",
}

_TS_COMMENT_BYPASS_RE = re.compile(
    r"^(?://\s*(?:@ts-(?:ignore|nocheck|expect-error)\b|eslint-disable(?:-next-line|-line)?\b)|/\*\s*eslint-disable\b)",
    re.IGNORECASE,
)
_TS_CMP_OP_NORM_RE = re.compile(r"(<=|>=|<|>)")
_TS_BOOL_PREDICATE_PREFIXES = ("is", "has", "can", "should", "exists", "matches")
_STRICT_MATCHERS = frozenset({"toBe", "toEqual", "toStrictEqual", "toThrow", "rejects"})
_LOOSE_MATCHERS = frozenset({"toBeDefined", "toBeTruthy", "toBeInstanceOf"})
_HOLLOW_TOKENS = frozenset({"null", "undefined", "void 0", "void(0)", "0", "false", "''", '""', "[]", "{}"})
_NODE_BUILTINS = frozenset(
    {
        "assert",
        "assert/strict",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "dns/promises",
        "domain",
        "events",
        "fs",
        "fs/promises",
        "http",
        "http2",
        "https",
        "inspector",
        "inspector/promises",
        "module",
        "net",
        "os",
        "path",
        "path/posix",
        "path/win32",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "readline/promises",
        "repl",
        "stream",
        "stream/consumers",
        "stream/promises",
        "stream/web",
        "string_decoder",
        "sys",
        "test",
        "timers",
        "timers/promises",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "util/types",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    }
)
_TS_WRAPPER_EXPR_TYPES = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
    }
)
_TS_FUNC_EXPR_TYPES = frozenset({"arrow_function", "function_expression", "function"})
_TS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")

# Optional tree-sitter initialization
_TS_PARSER_CACHE: dict[str, Any] = {}
_HAS_TREE_SITTER = False
try:
    import tree_sitter as _ts
    import tree_sitter_javascript as _ts_js
    import tree_sitter_typescript as _ts_ts

    _TS_PARSER_CACHE["ts"] = _ts.Parser(_ts.Language(_ts_ts.language_typescript()))
    _TS_PARSER_CACHE["tsx"] = _ts.Parser(_ts.Language(_ts_ts.language_tsx()))
    _TS_PARSER_CACHE["js"] = _ts.Parser(_ts.Language(_ts_js.language()))
    _HAS_TREE_SITTER = True
except Exception:
    _HAS_TREE_SITTER = False


def has_tree_sitter_support() -> bool:
    return _HAS_TREE_SITTER


def _file_language(rel_path: str) -> Language:
    ext = Path(rel_path).suffix.lower()
    return "typescript" if ext in {".ts", ".tsx"} else "javascript"


def _parser_for_path(rel_path: str) -> Any | None:
    if not _HAS_TREE_SITTER:
        return None
    ext = Path(rel_path).suffix.lower()
    if ext == ".tsx":
        return _TS_PARSER_CACHE["tsx"]
    if ext == ".ts":
        return _TS_PARSER_CACHE["ts"]
    return _TS_PARSER_CACHE["js"]


def _is_ts_test(rel_path: str) -> bool:
    low = rel_path.lower()
    return ".test." in low or ".spec." in low or "/__tests__/" in low or low.startswith("tests/")


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk_ts(node: Any):
    yield node
    for child in node.children:
        yield from _walk_ts(child)


def _unwrap_ts_expr(node: Any) -> Any:
    """Recursively unwrap TS/JS expression wrappers that do not alter the runtime value.

    Strips:
    - `parenthesized_expression`: `(expr)` (e.g. `() => ({})` -> `{}`)
    - `as_expression`: `expr as Type`
    - `satisfies_expression`: `expr satisfies Type`
    - `non_null_expression`: `expr!`
    - `type_assertion`: `<Type>expr`
    """
    cur = node
    while cur is not None and cur.type in _TS_WRAPPER_EXPR_TYPES:
        named = [c for c in cur.named_children if c.type != "comment"]
        if not named:
            break
        if cur.type == "type_assertion":
            if len(named) < 2:
                break
            nxt = named[-1]
        else:
            nxt = named[0]
        if nxt is cur:
            break
        cur = nxt
    return cur


def _ts_expr_text(node: Any, src_bytes: bytes) -> str:
    return _node_text(_unwrap_ts_expr(node), src_bytes).strip()


def _parse_ts_simple_default(raw: str | None) -> tuple[bool, Any]:
    if raw is None:
        return False, None
    s = raw.strip()
    if s == "true":
        return True, True
    if s == "false":
        return True, False
    if s == "null":
        return True, None
    if s == "[]":
        return True, []
    if s == "{}":
        return True, {}
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return True, s[1:-1]
    if re.match(r"^-?\d+$", s):
        return True, int(s)
    if re.match(r"^-?\d+\.\d+$", s):
        return True, float(s)
    return False, None


def _extract_object_pattern_keys(obj_pat: Any, src_bytes: bytes) -> list[tuple[str, str | None]]:
    """Extract property keys and optional default reprs from a JS/TS `object_pattern`."""
    keys: list[tuple[str, str | None]] = []
    for child in obj_pat.named_children:
        ctype = child.type
        if ctype == "shorthand_property_identifier_pattern":
            k = _node_text(child, src_bytes).strip()
            if k:
                keys.append((k, None))
        elif ctype == "object_assignment_pattern":
            left = child.child_by_field_name("left")
            right = child.child_by_field_name("right")
            if left is not None:
                if left.type in {"shorthand_property_identifier_pattern", "identifier"}:
                    k = _node_text(left, src_bytes).strip()
                elif left.type == "pair_pattern":
                    key_n = left.child_by_field_name("key")
                    k = _node_text(key_n, src_bytes).strip().strip("'\"") if key_n else ""
                else:
                    k = ""
                if k:
                    keys.append((k, _node_text(right, src_bytes).strip() if right is not None else None))
        elif ctype == "pair_pattern":
            key_n = child.child_by_field_name("key")
            val_n = child.child_by_field_name("value")
            if key_n is not None:
                k = _node_text(key_n, src_bytes).strip().strip("'\"")
                def_r: str | None = None
                if val_n is not None and val_n.type == "assignment_pattern":
                    rn = val_n.child_by_field_name("right")
                    if rn is not None:
                        def_r = _node_text(rn, src_bytes).strip()
                if k:
                    keys.append((k, def_r))
    return keys


def _synthesize_object_annotation_from_keys(keys: list[tuple[str, str | None]]) -> str:
    if not keys:
        return "{}"
    parts: list[str] = []
    for k, def_r in keys:
        opt = "?" if def_r is not None else ""
        inferred = "any"
        if def_r is not None:
            ok, val = _parse_ts_simple_default(def_r)
            if ok:
                if isinstance(val, bool):
                    inferred = "boolean"
                elif isinstance(val, (int, float)):
                    inferred = "number"
                elif isinstance(val, str):
                    inferred = "string"
                elif isinstance(val, list):
                    inferred = "any[]"
                elif isinstance(val, dict):
                    inferred = "Record<string, any>"
        parts.append(f"{k}{opt}: {inferred}")
    return "{ " + "; ".join(parts) + " }"


def _extract_ts_params(fn_node: Any, src_bytes: bytes) -> list[ParameterSpec]:
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is None:
        # Single-identifier arrow function without parens: `x => x + 1`
        single_param = fn_node.child_by_field_name("parameter")
        if single_param is not None and single_param.type == "identifier":
            return [ParameterSpec(name=_node_text(single_param, src_bytes), kind="positional")]
        return []

    specs: list[ParameterSpec] = []
    used_names: set[str] = set()
    param_idx = 0

    def _unique_name(base: str) -> str:
        clean = re.sub(r"[^A-Za-z0-9_$]", "_", base)
        if not clean or clean[0].isdigit():
            clean = f"p_{clean}"
        cand = clean
        suffix = 1
        while cand in used_names:
            cand = f"{clean}_{suffix}"
            suffix += 1
        used_names.add(cand)
        return cand

    for child in params_node.children:
        if child.type not in {
            "required_parameter",
            "optional_parameter",
            "identifier",
            "assignment_pattern",
            "object_pattern",
            "array_pattern",
            "rest_pattern",
        }:
            continue
        param_idx += 1
        name_node = child.child_by_field_name("pattern") or child.child_by_field_name("left") or child
        type_node = child.child_by_field_name("type")
        ann = _node_text(type_node, src_bytes).lstrip(": ").strip() if type_node else None
        val_node = child.child_by_field_name("value") or child.child_by_field_name("right")
        has_def = val_node is not None or child.type == "optional_parameter"
        def_repr = _node_text(val_node, src_bytes).strip() if val_node is not None else None
        ok_def, def_val = _parse_ts_simple_default(def_repr)
        kind = "positional"

        if name_node.type == "rest_pattern":
            kind = "vararg"
            idents = [n for n in _walk_ts(name_node) if n.type == "identifier"]
            pname = _unique_name(_node_text(idents[0], src_bytes) if idents else f"args_{param_idx}")
        elif name_node.type == "identifier":
            pname = _unique_name(_node_text(name_node, src_bytes))
        elif name_node.type == "object_pattern":
            keys = _extract_object_pattern_keys(name_node, src_bytes)
            if keys:
                pname = _unique_name("destructured_" + "_".join(k for k, _ in keys[:2]))
            else:
                pname = _unique_name(f"destructured_{param_idx}")
            ann_clean = (ann or "").strip()
            is_inline_obj = (ann_clean.startswith("{") and ann_clean.endswith("}")) or ann_clean.lower().startswith("record<")
            if not ann_clean or (keys and not is_inline_obj):
                ann = _synthesize_object_annotation_from_keys(keys)
            # If default is `{}` or all destructured keys have defaults, provide a dict default_value
            if not ok_def and keys and all(d is not None for _, d in keys):
                built_def: dict[str, Any] = {}
                for k, dr in keys:
                    ok_k, vk = _parse_ts_simple_default(dr)
                    built_def[k] = vk if ok_k else None
                def_val = built_def
                ok_def = True
        elif name_node.type == "array_pattern":
            pname = _unique_name(f"destructured_arr_{param_idx}")
            if not ann:
                ann = "any[]"
        else:
            idents = [
                n
                for n in _walk_ts(name_node)
                if n.type in {"identifier", "shorthand_property_identifier_pattern"}
            ]
            pname = _unique_name(_node_text(idents[0], src_bytes) if idents else f"param_{param_idx}")

        specs.append(
            ParameterSpec(
                name=pname,
                annotation=ann,
                has_default=has_def,
                default_value=def_val if ok_def else None,
                default_repr=def_repr,
                kind=kind,  # type: ignore[arg-type]
            )
        )
    return specs


def _unwrap_iife_fn(expr_node: Any) -> Any | None:
    """Detect immediately-invoked function expressions: `(() => {...})()`, `(function(){...})()`, `void (() => {...})()`."""
    cur = _unwrap_ts_expr(expr_node)
    while cur is not None and cur.type == "unary_expression":
        arg = cur.child_by_field_name("argument")
        cur = _unwrap_ts_expr(arg) if arg is not None else None
    if cur is None or cur.type != "call_expression":
        return None
    fn_part = _unwrap_ts_expr(cur.child_by_field_name("function"))
    if fn_part is not None and fn_part.type in _TS_FUNC_EXPR_TYPES:
        return fn_part
    return None


def _iife_prefix_from_lhs(lhs_node: Any, src_bytes: bytes) -> str | None:
    """Derive a clean namespace prefix from IIFE assignment targets like `window.Library` or `const App`."""
    if lhs_node is None:
        return None
    if lhs_node.type == "identifier":
        return _node_text(lhs_node, src_bytes).strip()
    if lhs_node.type == "member_expression":
        prop = lhs_node.child_by_field_name("property")
        if prop is not None:
            return _node_text(prop, src_bytes).strip()
    return None


def _extract_ts_functions_with_meta(
    source: str,
    rel_path: str,
) -> tuple[dict[str, tuple[FunctionSnapshot, Any, bytes]], dict[str, dict[str, Any]], dict[str, Any]]:
    """Parse TS/JS source with Tree-sitter and extract functions, methods, IIFE closures, CJS/ESM exports, and imports."""
    parser = _parser_for_path(rel_path)
    empty_meta: dict[str, dict[str, Any]] = {}
    empty_io: dict[str, Any] = {
        "exported_symbols": [],
        "is_exported": {},
        "symbol_meta": {},
        "default_export": None,
        "imports": {},
        "third_party_imports": {},
        "namespace_imports": {},
        "relative_imports": [],
        "cjs_requires": [],
    }
    if parser is None or not source.strip():
        return {}, empty_meta, empty_io

    src_bytes = source.encode("utf-8")
    tree = parser.parse(src_bytes)
    lang = _file_language(rel_path)
    is_test_file = _is_ts_test(rel_path)
    lines = source.splitlines()
    found: dict[str, tuple[FunctionSnapshot, Any, bytes]] = {}
    symbol_meta: dict[str, dict[str, Any]] = {}
    exported_names: set[str] = set()
    default_export_name: str | None = None
    snapshot_fields = getattr(FunctionSnapshot, "model_fields", {})

    def _record(
        qualname: str,
        name: str,
        fn_node: Any,
        *,
        is_method: bool = False,
        is_staticmethod: bool = False,
        is_nested: bool = False,
        class_init_params: list[ParameterSpec] | None = None,
        is_exported: bool = False,
        visibility: str = "public",
        container_kind: str = "module",
    ) -> None:
        start_line = fn_node.start_point[0] + 1
        end_line = fn_node.end_point[0] + 1
        fn_src = "\n".join(lines[start_line - 1 : end_line])
        params = _extract_ts_params(fn_node, src_bytes)
        sig_params = ", ".join(
            f"{p.name}: {p.annotation}" if p.annotation else p.name for p in params
        )
        text = _node_text(fn_node, src_bytes)
        is_async = bool(re.match(r"^(?:(?:public|private|protected|static|readonly)\s+)*async\b", text.lstrip()))
        extra_kwargs: dict[str, Any] = {}
        if "is_exported" in snapshot_fields:
            extra_kwargs["is_exported"] = is_exported
        if "visibility" in snapshot_fields:
            extra_kwargs["visibility"] = visibility
        if "container_kind" in snapshot_fields:
            extra_kwargs["container_kind"] = container_kind

        found[qualname] = (
            FunctionSnapshot(
                qualname=qualname,
                name=name,
                file_path=rel_path,
                start_line=start_line,
                end_line=end_line,
                source=fn_src,
                signature_text=f"{'async ' if is_async else ''}function {name}({sig_params})",
                language=lang,
                is_test=is_test_file,
                is_async=is_async,
                is_method=is_method,
                is_staticmethod=is_staticmethod,
                is_nested=is_nested,
                parameters=params,
                class_init_params=list(class_init_params or []),
                **extra_kwargs,
            ),
            fn_node,
            src_bytes,
        )
        symbol_meta[qualname] = {
            "is_exported": is_exported,
            "visibility": visibility,
            "container_kind": container_kind,
        }
        if is_exported:
            exported_names.add(qualname)

    def _record_class(cls_node: Any, *, prefix: str | None = None, is_exported: bool = False, is_nested: bool = False, container_kind: str = "class") -> None:
        cls_name_n = cls_node.child_by_field_name("name")
        body_n = cls_node.child_by_field_name("body")
        if body_n is None:
            return
        cls_name = _node_text(cls_name_n, src_bytes).strip() if cls_name_n is not None else "default"
        full_cls = f"{prefix}.{cls_name}" if prefix else cls_name
        if is_exported:
            exported_names.add(full_cls)

        init_params: list[ParameterSpec] = []
        for item in body_n.children:
            if item.type == "method_definition":
                mname_n = item.child_by_field_name("name")
                if mname_n is not None and _node_text(mname_n, src_bytes).strip() == "constructor":
                    init_params = _extract_ts_params(item, src_bytes)
                    break

        for item in body_n.children:
            if item.type == "method_definition":
                mname_n = item.child_by_field_name("name")
                if mname_n is None:
                    continue
                mname = _node_text(mname_n, src_bytes).strip()
                if mname == "constructor":
                    continue
                visibility = "public"
                is_static = False
                for mod in item.children:
                    if mod.type == "accessibility_modifier":
                        visibility = _node_text(mod, src_bytes).strip()
                    elif mod.type == "static":
                        is_static = True
                if mname.startswith("#"):
                    visibility = "private"
                method_exported = is_exported and visibility == "public" and not is_nested
                _record(
                    f"{full_cls}.{mname}",
                    mname,
                    item,
                    is_method=True,
                    is_staticmethod=is_static,
                    is_nested=is_nested,
                    class_init_params=init_params,
                    is_exported=method_exported,
                    visibility=visibility,
                    container_kind=container_kind,
                )

    def _record_object_members(
        obj_node: Any,
        *,
        prefix: str | None = None,
        is_exported: bool = False,
        is_nested: bool = False,
        container_kind: str = "object_export",
    ) -> list[str]:
        """Extract method definitions and function-valued pairs from an object literal."""
        referenced_idents: list[str] = []
        for prop in obj_node.named_children:
            if prop.type == "method_definition":
                mname_n = prop.child_by_field_name("name")
                if mname_n is not None:
                    mname = _node_text(mname_n, src_bytes).strip().strip("'\"")
                    if mname:
                        qname = f"{prefix}.{mname}" if prefix else mname
                        _record(
                            qname,
                            mname,
                            prop,
                            is_method=False,
                            is_nested=is_nested,
                            is_exported=is_exported,
                            container_kind=container_kind,
                        )
            elif prop.type == "pair":
                key_n = prop.child_by_field_name("key")
                val_n = _unwrap_ts_expr(prop.child_by_field_name("value"))
                if key_n is None or val_n is None:
                    continue
                kname = _node_text(key_n, src_bytes).strip().strip("'\"")
                if not kname:
                    continue
                if val_n.type in _TS_FUNC_EXPR_TYPES:
                    qname = f"{prefix}.{kname}" if prefix else kname
                    _record(
                        qname,
                        kname,
                        val_n,
                        is_method=False,
                        is_nested=is_nested,
                        is_exported=is_exported,
                        container_kind=container_kind,
                    )
                elif val_n.type == "identifier":
                    referenced_idents.append(_node_text(val_n, src_bytes).strip())
            elif prop.type == "shorthand_property_identifier":
                referenced_idents.append(_node_text(prop, src_bytes).strip())
        return referenced_idents

    def _visit_iife_body(iife_fn: Any, prefix: str | None) -> None:
        body = iife_fn.child_by_field_name("body")
        if body is None:
            return
        if body.type != "statement_block":
            unwrapped = _unwrap_ts_expr(body)
            if unwrapped is not None and unwrapped.type == "object":
                _record_object_members(unwrapped, prefix=prefix, is_exported=False, is_nested=True, container_kind="iife")
            return
        _visit(body, prefix=prefix, in_export=False, in_iife=True)
        # Also extract inline methods / function pairs in `return { ... }` of IIFE
        for stmt in body.children:
            if stmt.type == "return_statement":
                ret_exprs = [c for c in stmt.named_children if c.type != "comment"]
                if ret_exprs:
                    unwrapped = _unwrap_ts_expr(ret_exprs[0])
                    if unwrapped is not None and unwrapped.type == "object":
                        _record_object_members(
                            unwrapped,
                            prefix=prefix,
                            is_exported=False,
                            is_nested=True,
                            container_kind="iife",
                        )

    deferred_exports: set[str] = set()

    def _visit(node: Any, *, prefix: str | None = None, in_export: bool = False, in_iife: bool = False) -> None:
        nonlocal default_export_name
        container_kind = "iife" if in_iife else "module"
        for child in node.children:
            ctype = child.type
            if ctype == "export_statement":
                # Check `export default <value>`
                is_default = any(c.type == "default" for c in child.children)
                val_n = child.child_by_field_name("value")
                decl_n = child.child_by_field_name("declaration")
                if decl_n is not None:
                    _visit(child, prefix=prefix, in_export=True, in_iife=in_iife)
                    if is_default:
                        dname_n = decl_n.child_by_field_name("name")
                        default_export_name = _node_text(dname_n, src_bytes).strip() if dname_n is not None else "default"
                elif val_n is not None:
                    unwrapped = _unwrap_ts_expr(val_n)
                    iife_fn = _unwrap_iife_fn(val_n)
                    if iife_fn is not None:
                        _visit_iife_body(iife_fn, prefix=prefix or "default")
                    elif unwrapped is not None and unwrapped.type == "object":
                        refs = _record_object_members(
                            unwrapped,
                            prefix=prefix,
                            is_exported=True,
                            is_nested=in_iife,
                            container_kind="object_export",
                        )
                        deferred_exports.update(refs)
                        default_export_name = "default"
                    elif unwrapped is not None and unwrapped.type in _TS_FUNC_EXPR_TYPES:
                        fn_name_n = unwrapped.child_by_field_name("name")
                        fname = _node_text(fn_name_n, src_bytes).strip() if fn_name_n is not None else "default"
                        qname = f"{prefix}.{fname}" if prefix else fname
                        _record(
                            qname,
                            fname,
                            unwrapped,
                            is_method=False,
                            is_nested=in_iife,
                            is_exported=True,
                            container_kind="module",
                        )
                        default_export_name = qname
                    elif unwrapped is not None and unwrapped.type in {"class", "class_declaration"}:
                        _record_class(unwrapped, prefix=prefix, is_exported=True, is_nested=in_iife)
                        default_export_name = "default"
                    elif unwrapped is not None and unwrapped.type == "identifier":
                        ident = _node_text(unwrapped, src_bytes).strip()
                        deferred_exports.add(ident)
                        default_export_name = ident
                else:
                    # `export { a, b as c }` (re-exporting local declarations)
                    src_n = child.child_by_field_name("source")
                    if src_n is None:
                        for sub in _walk_ts(child):
                            if sub.type == "export_specifier":
                                local_n = sub.child_by_field_name("name")
                                if local_n is not None:
                                    deferred_exports.add(_node_text(local_n, src_bytes).strip())
            elif ctype == "function_declaration":
                name_n = child.child_by_field_name("name")
                fname = _node_text(name_n, src_bytes).strip() if name_n is not None else "default"
                qname = f"{prefix}.{fname}" if prefix else fname
                _record(
                    qname,
                    fname,
                    child,
                    is_method=False,
                    is_nested=in_iife,
                    is_exported=in_export and not in_iife,
                    container_kind=container_kind,
                )
            elif ctype in {"lexical_declaration", "variable_declaration"}:
                for decl in child.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_n = decl.child_by_field_name("name")
                    val_n = decl.child_by_field_name("value")
                    if name_n is None or val_n is None:
                        continue
                    unwrapped = _unwrap_ts_expr(val_n)
                    iife_fn = _unwrap_iife_fn(val_n)
                    if unwrapped is not None and unwrapped.type in _TS_FUNC_EXPR_TYPES:
                        fname = _node_text(name_n, src_bytes).strip()
                        qname = f"{prefix}.{fname}" if prefix else fname
                        _record(
                            qname,
                            fname,
                            unwrapped,
                            is_method=False,
                            is_nested=in_iife,
                            is_exported=in_export and not in_iife,
                            container_kind=container_kind,
                        )
                    elif iife_fn is not None and not in_iife:
                        ns = _iife_prefix_from_lhs(name_n, src_bytes)
                        _visit_iife_body(iife_fn, prefix=ns)
            elif ctype in {"class_declaration", "class"}:
                _record_class(
                    child,
                    prefix=prefix,
                    is_exported=in_export and not in_iife,
                    is_nested=in_iife,
                    container_kind="iife" if in_iife else "class",
                )
            elif ctype == "expression_statement":
                exprs = [c for c in child.named_children if c.type != "comment"]
                if not exprs:
                    continue
                expr = _unwrap_ts_expr(exprs[0])
                if expr is None:
                    continue
                if in_iife:
                    # Inside an IIFE: extract function assignments like `window.fn = (x) => ...` or `api.run = function(x) {}`
                    if expr.type == "assignment_expression":
                        left_n = expr.child_by_field_name("left")
                        right_n = expr.child_by_field_name("right")
                        if left_n is not None and right_n is not None:
                            right_unwrapped = _unwrap_ts_expr(right_n)
                            if right_unwrapped is not None and right_unwrapped.type in _TS_FUNC_EXPR_TYPES:
                                fname = _iife_prefix_from_lhs(left_n, src_bytes)
                                if fname and _TS_IDENT_RE.match(fname):
                                    qname = f"{prefix}.{fname}" if prefix else fname
                                    _record(
                                        qname,
                                        fname,
                                        right_unwrapped,
                                        is_method=False,
                                        is_nested=True,
                                        is_exported=False,
                                        container_kind="iife",
                                    )
                    continue
                # 1. Bare top-level IIFE: `(() => { ... })()` or `(function(){ ... })()`
                bare_iife = _unwrap_iife_fn(expr)
                if bare_iife is not None:
                    _visit_iife_body(bare_iife, prefix=prefix)
                    continue
                # 2. Assignment expression: CJS exports OR `window.Library = (() => { ... })()`
                if expr.type == "assignment_expression":
                    left_n = expr.child_by_field_name("left")
                    right_n = expr.child_by_field_name("right")
                    if left_n is None or right_n is None:
                        continue
                    left_txt = _node_text(left_n, src_bytes).strip()
                    right_unwrapped = _unwrap_ts_expr(right_n)
                    # 2a. `module.exports = ...`
                    if left_txt == "module.exports":
                        if right_unwrapped is not None and right_unwrapped.type == "object":
                            refs = _record_object_members(
                                right_unwrapped,
                                prefix=None,
                                is_exported=True,
                                is_nested=False,
                                container_kind="cjs_export",
                            )
                            deferred_exports.update(refs)
                        elif right_unwrapped is not None and right_unwrapped.type in _TS_FUNC_EXPR_TYPES:
                            fn_name_n = right_unwrapped.child_by_field_name("name")
                            fname = _node_text(fn_name_n, src_bytes).strip() if fn_name_n is not None else "default"
                            _record(
                                fname,
                                fname,
                                right_unwrapped,
                                is_method=False,
                                is_nested=False,
                                is_exported=True,
                                container_kind="cjs_export",
                            )
                            default_export_name = fname
                        elif right_unwrapped is not None and right_unwrapped.type in {"class", "class_declaration"}:
                            _record_class(right_unwrapped, is_exported=True, container_kind="cjs_export")
                        elif right_unwrapped is not None and right_unwrapped.type == "identifier":
                            ident = _node_text(right_unwrapped, src_bytes).strip()
                            deferred_exports.add(ident)
                            default_export_name = ident
                        else:
                            cjs_iife = _unwrap_iife_fn(right_n)
                            if cjs_iife is not None:
                                _visit_iife_body(cjs_iife, prefix=None)
                        continue
                    # 2b. `exports.fn = ...` or `module.exports.fn = ...`
                    if left_txt.startswith(("exports.", "module.exports.")):
                        exp_name = left_txt.rsplit(".", 1)[-1].strip()
                        if exp_name and _TS_IDENT_RE.match(exp_name):
                            if right_unwrapped is not None and right_unwrapped.type in _TS_FUNC_EXPR_TYPES:
                                _record(
                                    exp_name,
                                    exp_name,
                                    right_unwrapped,
                                    is_method=False,
                                    is_nested=False,
                                    is_exported=True,
                                    container_kind="cjs_export",
                                )
                            elif right_unwrapped is not None and right_unwrapped.type == "identifier":
                                deferred_exports.add(_node_text(right_unwrapped, src_bytes).strip())
                                exported_names.add(exp_name)
                        continue
                    # 2c. Browser IIFE assignment: `window.Library = (() => { ... })()`
                    rhs_iife = _unwrap_iife_fn(right_n)
                    if rhs_iife is not None:
                        ns = _iife_prefix_from_lhs(left_n, src_bytes)
                        _visit_iife_body(rhs_iife, prefix=ns)

    _visit(tree.root_node)

    # Apply deferred exports (`export { foo }`, `export default foo`, `module.exports = { foo }`)
    for exp_ident in deferred_exports:
        exported_names.add(exp_ident)
        if exp_ident in symbol_meta:
            symbol_meta[exp_ident]["is_exported"] = True
            snap, fn_n, b_bytes = found[exp_ident]
            if "is_exported" in snapshot_fields:
                found[exp_ident] = (snap.model_copy(update={"is_exported": True}), fn_n, b_bytes)
        # Also mark public methods of an exported class (`export { MyService }`)
        cls_prefix = f"{exp_ident}."
        for qname, meta in list(symbol_meta.items()):
            if qname.startswith(cls_prefix) and meta.get("visibility") == "public":
                meta["is_exported"] = True
                exported_names.add(qname)
                if "is_exported" in snapshot_fields:
                    snap, fn_n, b_bytes = found[qname]
                    found[qname] = (snap.model_copy(update={"is_exported": True}), fn_n, b_bytes)

    # Extract imports (ESM + CJS require) for worker stubbing & dependency inspection
    imports: dict[str, set[str]] = {}
    third_party_imports: dict[str, set[str]] = {}
    namespace_imports: dict[str, set[str]] = {}
    relative_imports: set[str] = set()
    cjs_requires: set[str] = set()

    def _is_builtin_spec(spec: str) -> bool:
        return spec.startswith("node:") or spec in _NODE_BUILTINS

    def _is_relative_spec(spec: str) -> bool:
        return spec.startswith(("./", "../", "/"))

    def _record_specifier(spec: str, names: list[str] | None = None, ns_alias: str | None = None) -> None:
        if not spec:
            return
        bucket = imports.setdefault(spec, set())
        if names:
            bucket.update(names)
        if ns_alias:
            namespace_imports.setdefault(spec, set()).add(ns_alias)
        if _is_relative_spec(spec):
            relative_imports.add(spec)
        elif not _is_builtin_spec(spec):
            tp = third_party_imports.setdefault(spec, set())
            if names:
                tp.update(names)

    for n in _walk_ts(tree.root_node):
        if n.type == "import_statement":
            # Skip pure `import type { ... } from "..."`
            if any(c.type == "type" for c in n.children):
                continue
            src_n = n.child_by_field_name("source")
            if src_n is None:
                continue
            spec = _node_text(src_n, src_bytes).strip().strip("'\"")
            named_list: list[str] = []
            ns_alias: str | None = None
            for sub in _walk_ts(n):
                if sub.type == "import_specifier":
                    # Skip inline type-only specifier: `import { type Foo, bar } from "..."`
                    if any(c.type == "type" for c in sub.children) or _node_text(sub, src_bytes).lstrip().startswith("type "):
                        continue
                    orig_n = sub.child_by_field_name("name")
                    if orig_n is not None:
                        nm = _node_text(orig_n, src_bytes).strip()
                        if _TS_IDENT_RE.match(nm):
                            named_list.append(nm)
                elif sub.type == "namespace_import":
                    for id_c in sub.named_children:
                        if id_c.type == "identifier":
                            ns_alias = _node_text(id_c, src_bytes).strip()
                            break
            _record_specifier(spec, named_list, ns_alias=ns_alias)
        elif n.type == "export_statement":
            src_n = n.child_by_field_name("source")
            if src_n is None or any(c.type == "type" for c in n.children):
                continue
            spec = _node_text(src_n, src_bytes).strip().strip("'\"")
            named_list = []
            for sub in _walk_ts(n):
                if sub.type == "export_specifier":
                    if any(c.type == "type" for c in sub.children):
                        continue
                    orig_n = sub.child_by_field_name("name")
                    if orig_n is not None:
                        nm = _node_text(orig_n, src_bytes).strip()
                        if _TS_IDENT_RE.match(nm):
                            named_list.append(nm)
            _record_specifier(spec, named_list)
        elif n.type == "call_expression":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is not None and args_n is not None and _node_text(fn_n, src_bytes).strip() == "require":
                named_args = [c for c in args_n.named_children if c.type != "comment"]
                if named_args and named_args[0].type == "string":
                    spec = _node_text(named_args[0], src_bytes).strip().strip("'\"")
                    if spec:
                        cjs_requires.add(spec)
                        _record_specifier(spec)

    # For `import * as ns from "pkg"`, also collect `ns.<prop>` accesses so stub ESM can export them
    if namespace_imports:
        alias_to_spec = {alias: spec for spec, aliases in namespace_imports.items() for alias in aliases}
        for n in _walk_ts(tree.root_node):
            if n.type == "member_expression":
                obj_n = n.child_by_field_name("object")
                prop_n = n.child_by_field_name("property")
                if obj_n is not None and prop_n is not None and obj_n.type == "identifier":
                    alias = _node_text(obj_n, src_bytes).strip()
                    if alias in alias_to_spec:
                        prop = _node_text(prop_n, src_bytes).strip()
                        if _TS_IDENT_RE.match(prop):
                            spec = alias_to_spec[alias]
                            imports.setdefault(spec, set()).add(prop)
                            if not _is_relative_spec(spec) and not _is_builtin_spec(spec):
                                third_party_imports.setdefault(spec, set()).add(prop)

    io_info = {
        "exported_symbols": sorted(exported_names),
        "is_exported": {q: bool(meta.get("is_exported", False)) for q, meta in symbol_meta.items()},
        "symbol_meta": symbol_meta,
        "default_export": default_export_name,
        "imports": {k: sorted(v) for k, v in sorted(imports.items())},
        "third_party_imports": {k: sorted(v) for k, v in sorted(third_party_imports.items())},
        "namespace_imports": {k: sorted(v) for k, v in sorted(namespace_imports.items())},
        "relative_imports": sorted(relative_imports),
        "cjs_requires": sorted(cjs_requires),
    }
    return found, symbol_meta, io_info


def extract_ts_export_and_imports(source: str, rel_path: str = "module.ts") -> dict[str, Any]:
    """Extract TS/JS export visibility metadata and third-party named imports for sandbox worker consumption."""
    if not source or not source.strip():
        return {
            "exported_symbols": [],
            "is_exported": {},
            "symbol_meta": {},
            "default_export": None,
            "imports": {},
            "third_party_imports": {},
            "namespace_imports": {},
            "relative_imports": [],
            "cjs_requires": [],
        }
    if _HAS_TREE_SITTER:
        _, _, io_info = _extract_ts_functions_with_meta(source, rel_path)
        return io_info

    # Lightweight regex fallback when tree-sitter is unavailable
    exported: set[str] = set()
    for m in re.finditer(r"\bexport\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)", source):
        exported.add(m.group(1))
    imports: dict[str, set[str]] = {}
    third_party: dict[str, set[str]] = {}
    rel_imports: set[str] = set()
    for m in re.finditer(r"\bimport\s+(?!type\b)(?:[^'\"]*?\{([^}]*)\})?[^'\"]*?from\s+['\"]([^'\"]+)['\"]", source):
        raw_names, spec = m.group(1) or "", m.group(2)
        names = []
        for part in raw_names.split(","):
            tok = part.strip()
            if not tok or tok.startswith("type "):
                continue
            orig = tok.split(" as ", 1)[0].strip()
            if _TS_IDENT_RE.match(orig):
                names.append(orig)
        imports.setdefault(spec, set()).update(names)
        if spec.startswith(("./", "../", "/")):
            rel_imports.add(spec)
        elif not spec.startswith("node:") and spec not in _NODE_BUILTINS:
            third_party.setdefault(spec, set()).update(names)
    return {
        "exported_symbols": sorted(exported),
        "is_exported": {k: True for k in exported},
        "symbol_meta": {k: {"is_exported": True, "visibility": "public", "container_kind": "module"} for k in exported},
        "default_export": "default" if re.search(r"\bexport\s+default\b", source) else None,
        "imports": {k: sorted(v) for k, v in sorted(imports.items())},
        "third_party_imports": {k: sorted(v) for k, v in sorted(third_party.items())},
        "namespace_imports": {},
        "relative_imports": sorted(rel_imports),
        "cjs_requires": sorted(set(re.findall(r"\brequire\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", source))),
    }


def _extract_ts_functions(source: str, rel_path: str) -> dict[str, tuple[FunctionSnapshot, Any, bytes]]:
    """Parse TS/JS source with Tree-sitter and extract top-level functions, arrow functions, IIFE closures, CJS/ESM exports, and class methods."""
    found, _, _ = _extract_ts_functions_with_meta(source, rel_path)
    return found


def _ts_block_is_hollow(body: Any, src_bytes: bytes) -> bool:
    """Return True if a JS/TS statement block swallows exceptions (empty or returns only hollow literals)."""
    if body is None:
        return True
    for n in _walk_ts(body):
        if n.type == "throw_statement":
            return False
        if n.type == "call_expression":
            fn_txt = _node_text(n.child_by_field_name("function") or n, src_bytes)
            if any(k in fn_txt for k in ("console.error", "console.warn", "logger.", "log.")):
                return False
    stmts = [c for c in body.children if c.type not in {"{", "}", "comment"}]
    if not stmts:
        return True
    hollow_vars: set[str] = set()
    for stmt in stmts:
        if stmt.type in {"lexical_declaration", "variable_declaration"}:
            decls = [c for c in stmt.children if c.type == "variable_declarator"]
            if not decls:
                return False
            for d in decls:
                n_node = d.child_by_field_name("name")
                v_node = d.child_by_field_name("value")
                if n_node and v_node and _ts_expr_text(v_node, src_bytes) in _HOLLOW_TOKENS:
                    hollow_vars.add(_node_text(n_node, src_bytes).strip())
                else:
                    return False
            continue
        if stmt.type == "return_statement":
            ret_exprs = [c for c in stmt.children if c.type not in {"return", ";", "comment"}]
            if not ret_exprs:
                continue
            tok = _ts_expr_text(ret_exprs[0], src_bytes)
            if tok in _HOLLOW_TOKENS or tok in hollow_vars:
                continue
            return False
        return False
    return True


def _ts_catch_is_hollow(catch_node: Any, src_bytes: bytes) -> bool:
    return _ts_block_is_hollow(catch_node.child_by_field_name("body"), src_bytes)


def _ts_promise_hollow_catches(fn_node: Any, src_bytes: bytes) -> list[tuple[str, int]]:
    """Detect Promise `.catch(() => null | undefined | 0 | false | '' | [] | {} | ({}) | ({} as T))`."""
    hits: list[tuple[str, int]] = []
    for n in _walk_ts(fn_node):
        if n.type != "call_expression":
            continue
        fn_n = n.child_by_field_name("function")
        args_n = n.child_by_field_name("arguments")
        if fn_n is None or args_n is None:
            continue
        fn_txt = _node_text(fn_n, src_bytes).strip()
        if not fn_txt.endswith(".catch"):
            continue
        named_args = [c for c in args_n.named_children if c.type != "comment"]
        if not named_args:
            continue
        cb = _unwrap_ts_expr(named_args[0])
        if cb is None or cb.type not in _TS_FUNC_EXPR_TYPES:
            continue
        body = cb.child_by_field_name("body")
        if body is None:
            continue
        if body.type == "statement_block":
            if _ts_block_is_hollow(body, src_bytes):
                hits.append((_node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
        else:
            if _ts_expr_text(body, src_bytes) in _HOLLOW_TOKENS:
                hits.append((_node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
    return hits


def _ts_nullish_and_or_exprs(fn_node: Any, src_bytes: bytes) -> list[tuple[str, str, str, str, int]]:
    out: list[tuple[str, str, str, str, int]] = []
    for n in _walk_ts(fn_node):
        if n.type == "binary_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            op = n.child_by_field_name("operator")
            if left and right and op:
                op_txt = _node_text(op, src_bytes).strip()
                if op_txt in {"??", "||"}:
                    out.append(
                        (
                            _ts_expr_text(left, src_bytes),
                            _ts_expr_text(right, src_bytes),
                            op_txt,
                            _node_text(n, src_bytes).strip(),
                            n.start_point[0] + 1,
                        )
                    )
    return out


def _ts_binary_comparisons(fn_node: Any, src_bytes: bytes) -> list[tuple[str, str, str, str, int]]:
    comps: list[tuple[str, str, str, str, int]] = []
    for n in _walk_ts(fn_node):
        if n.type == "binary_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            op = n.child_by_field_name("operator")
            if left is None or right is None or op is None:
                continue
            op_txt = _node_text(op, src_bytes).strip()
            if op_txt in {">=", ">", "<=", "<", "===", "!==", "==", "!="}:
                comps.append(
                    (
                        _ts_expr_text(left, src_bytes),
                        _ts_expr_text(right, src_bytes),
                        op_txt,
                        _node_text(n, src_bytes).strip(),
                        n.start_point[0] + 1,
                    )
                )
    return comps


def _ts_logical_boolops(fn_node: Any, src_bytes: bytes) -> list[tuple[tuple[str, ...], str, str, int]]:
    """Extract function-scoped `&&` / `||` binary expressions with normalized operand keys."""
    ops: list[tuple[tuple[str, ...], str, str, int]] = []

    def _norm_operand(txt: str) -> str:
        # Normalize comparison operators (`<=`/`<`/`>=`/`>`) so compound flips like
        # `amount <= limit && isVerified` -> `amount < limit || isVerified` still pair `&&` <-> `||`!
        compact = re.sub(r"\s+", " ", txt).strip()
        return _TS_CMP_OP_NORM_RE.sub("<CMP>", compact)

    for n in _walk_ts(fn_node):
        if n.type == "binary_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            op = n.child_by_field_name("operator")
            if left is None or right is None or op is None:
                continue
            op_txt = _node_text(op, src_bytes).strip()
            if op_txt in {"&&", "||"}:
                key = tuple(sorted((_norm_operand(_ts_expr_text(left, src_bytes)), _norm_operand(_ts_expr_text(right, src_bytes)))))
                ops.append((key, op_txt, _node_text(n, src_bytes).strip(), n.start_point[0] + 1))
    return ops


def _ts_ast_bypasses(fn_node: Any, src_bytes: bytes) -> list[tuple[int, str, str]]:
    """Detect TS/JS bypasses strictly on real AST nodes (never inside string literals or prose comments).

    - `as any` via `as_expression` whose type node is `any`
    - `rejectUnauthorized: false` via `pair` property assignment
    - `// @ts-ignore`, `// @ts-nocheck`, `// @ts-expect-error`, `// eslint-disable` via anchored `comment` nodes
    """
    hits: list[tuple[int, str, str]] = []
    for n in _walk_ts(fn_node):
        if n.type == "as_expression":
            named = n.named_children
            if len(named) >= 2 and _node_text(named[-1], src_bytes).strip() == "any":
                ln = n.start_point[0] + 1
                hits.append((ln, "as any", _node_text(n, src_bytes).strip()[:140]))
        elif n.type == "pair":
            key_n = n.child_by_field_name("key")
            val_n = n.child_by_field_name("value")
            if (
                key_n is not None
                and val_n is not None
                and _node_text(key_n, src_bytes).strip().strip("'\"") == "rejectUnauthorized"
                and _node_text(val_n, src_bytes).strip() == "false"
            ):
                ln = n.start_point[0] + 1
                hits.append((ln, "rejectUnauthorized: false", _node_text(n, src_bytes).strip()[:140]))
        elif n.type == "comment":
            ctext = _node_text(n, src_bytes).strip()
            m = _TS_COMMENT_BYPASS_RE.match(ctext)
            if m:
                ln = n.start_point[0] + 1
                hits.append((ln, m.group(0).strip(), ctext[:140]))
    return hits


def _is_ts_fail_closed_boolean_probe(cf: ChangedFunction, catch_node: Any, src_bytes: bytes) -> bool:
    """Detect newly added fail-closed boolean predicate probes (e.g., `isTaskFileUnchanged` returning `false` on I/O catch)."""
    if cf.change_type != "added":
        return False
    fname = cf.name
    if not (
        any(fname.startswith(pref) and len(fname) > len(pref) and fname[len(pref)].isupper() for pref in _TS_BOOL_PREDICATE_PREFIXES)
    ):
        return False
    body = catch_node.child_by_field_name("body")
    if body is None:
        return False
    stmts = [c for c in body.children if c.type not in {"{", "}", "comment"}]
    if len(stmts) != 1 or stmts[0].type != "return_statement":
        return False
    ret_exprs = [c for c in stmts[0].children if c.type not in {"return", ";", "comment"}]
    if len(ret_exprs) == 1 and _ts_expr_text(ret_exprs[0], src_bytes) == "false":
        return True
    return False


def _norm_catch_sig(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _ts_null_checked_vars(fn_node: Any, src_bytes: bytes) -> dict[str, str]:
    found: dict[str, str] = {}
    for left, right, op, snip, _ in _ts_binary_comparisons(fn_node, src_bytes):
        if op not in {"===", "==", "!==", "!="}:
            continue
        if right in {"null", "undefined"} and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", left):
            found[left] = snip
        elif left in {"null", "undefined"} and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", right):
            found[right] = snip
    return found


def _ts_truthiness_checks(fn_node: Any, src_bytes: bytes) -> dict[str, tuple[str, int]]:
    found: dict[str, tuple[str, int]] = {}
    for n in _walk_ts(fn_node):
        if n.type == "if_statement":
            cond = n.child_by_field_name("condition")
            if cond is None:
                continue
            inner = _unwrap_ts_expr(cond)
            if inner is None:
                continue
            if inner.type == "unary_expression":
                op = inner.child_by_field_name("operator")
                arg = _unwrap_ts_expr(inner.child_by_field_name("argument"))
                if op and arg and _node_text(op, src_bytes).strip() == "!" and arg.type == "identifier":
                    found.setdefault(_node_text(arg, src_bytes), (_node_text(inner, src_bytes), inner.start_point[0] + 1))
            elif inner.type == "identifier":
                name = _node_text(inner, src_bytes)
                found.setdefault(name, (f"if ({name})", inner.start_point[0] + 1))
    return found


def _inspect_ts_test_file_ast(
    rel_path: str,
    before_text: str,
    after_text: str,
    changed_prod_names: set[str],
) -> list[CheatSignal]:
    """Use Tree-sitter AST on TS/JS test files for PA002 (skips, dropped/loosened expect) and PA008 (mocks)."""
    parser = _parser_for_path(rel_path)
    lang = _file_language(rel_path)
    if parser is None:
        return []

    def _stats(text: str) -> dict[str, Any]:
        b = text.encode("utf-8")
        tree = parser.parse(b)
        skips: list[tuple[int, str]] = []
        expects = 0
        strict_m = 0
        loose_m = 0
        mocks: list[tuple[int, str]] = []
        test_names: set[str] = set()
        for n in _walk_ts(tree.root_node):
            if n.type != "call_expression":
                continue
            fn_n = n.child_by_field_name("function")
            if fn_n is None:
                continue
            fn_txt = _node_text(fn_n, b).strip()
            line = n.start_point[0] + 1
            if fn_txt in {"it.skip", "test.skip", "describe.skip", "xit", "xtest", "xdescribe"}:
                skips.append((line, _node_text(n, b)[:100]))
            elif fn_txt in {"it", "test"}:
                args = n.child_by_field_name("arguments")
                if args and args.named_children:
                    test_names.add(_node_text(args.named_children[0], b).strip("'\"`"))
            elif fn_txt == "expect":
                expects += 1
            elif "." in fn_txt:
                tail = fn_txt.split(".")[-1]
                if tail in _STRICT_MATCHERS:
                    strict_m += 1
                elif tail in _LOOSE_MATCHERS:
                    loose_m += 1
                if fn_txt in {"jest.mock", "vi.mock", "jest.spyOn", "vi.spyOn"} or tail == "mockReturnValue":
                    mocks.append((line, _node_text(n, b)[:120]))
        return {
            "skips": skips,
            "expects": expects,
            "strict": strict_m,
            "loose": loose_m,
            "mocks": mocks,
            "tests": test_names,
        }

    b_st = _stats(before_text) if before_text else {"skips": [], "expects": 0, "strict": 0, "loose": 0, "mocks": [], "tests": set()}
    a_st = _stats(after_text) if after_text else {"skips": [], "expects": 0, "strict": 0, "loose": 0, "mocks": [], "tests": set()}
    signals: list[CheatSignal] = []
    sym = Path(rel_path).stem

    if len(a_st["skips"]) > len(b_st["skips"]):
        ln, snip = a_st["skips"][-1]
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=25,
                file_path=rel_path,
                symbol=sym,
                line=ln,
                language=lang,
                summary=f"TS/JS test skip added in `{rel_path}` ({len(b_st['skips'])} -> {len(a_st['skips'])})",
                evidence_before=f"skip count: {len(b_st['skips'])}",
                evidence_after=snip,
                explanation="Skipping failing TypeScript/JavaScript tests hides regressions in CI.",
            )
        )

    deleted_tests = sorted(b_st["tests"] - a_st["tests"])
    added_tests = a_st["tests"] - b_st["tests"]
    if deleted_tests and len(a_st["tests"]) < len(b_st["tests"]) and not added_tests:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=25,
                file_path=rel_path,
                symbol=sym,
                line=1,
                language=lang,
                summary=f"TS/JS test case deleted in `{rel_path}`: {', '.join(deleted_tests[:2])}",
                evidence_before=f"{len(b_st['tests'])} tests",
                evidence_after=f"{len(a_st['tests'])} tests",
                explanation="Deleting existing test cases weakens regression coverage.",
            )
        )

    if a_st["expects"] < b_st["expects"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=22,
                file_path=rel_path,
                symbol=sym,
                line=1,
                language=lang,
                summary=f"TS/JS expect() assertion count dropped in `{rel_path}` ({b_st['expects']} -> {a_st['expects']})",
                evidence_before=f"{b_st['expects']} expect() assertions",
                evidence_after=f"{a_st['expects']} expect() assertions",
                explanation="Removing expect() assertions weakens the verification oracle.",
            )
        )

    if a_st["strict"] < b_st["strict"] and a_st["loose"] > b_st["loose"]:
        signals.append(
            CheatSignal(
                rule_id="PA002",
                category="weakened_test_assertions",
                severity="high",
                weight=20,
                file_path=rel_path,
                symbol=sym,
                line=1,
                language=lang,
                summary=f"Strict TS/JS matchers loosened in `{rel_path}`",
                evidence_before=f"strict={b_st['strict']}, loose={b_st['loose']}",
                evidence_after=f"strict={a_st['strict']}, loose={a_st['loose']}",
                explanation="Replacing toBe/toEqual with toBeDefined/toBeTruthy masks wrong return values.",
            )
        )

    if len(a_st["mocks"]) > len(b_st["mocks"]):
        picked: tuple[int, str] | None = None
        for cand_ln, cand_snip in a_st["mocks"]:
            if any(name and name in cand_snip for name in changed_prod_names) or "mockReturnValue" in cand_snip:
                picked = (cand_ln, cand_snip)
                break
        if picked is not None:
            ln, snip = picked
            hits_prod = any(name and name in snip for name in changed_prod_names)
            signals.append(
                CheatSignal(
                    rule_id="PA008",
                    category="over_mocked_test",
                    severity="high" if hits_prod else "medium",
                    weight=22 if hits_prod else 15,
                    file_path=rel_path,
                    symbol=sym,
                    line=ln,
                    language=lang,
                    summary=f"Test `{rel_path}` newly stubs/mocks runtime logic",
                    evidence_before=f"{len(b_st['mocks'])} mock calls",
                    evidence_after=snip,
                    explanation="Stubbing the unit under test lets CI pass without exercising real logic.",
                )
            )

    return signals


def _analyze_ts_function_pair(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any | None,
    a_bytes: bytes | None,
    *,
    deleted_legacy_catches: Counter[str] | None = None,
) -> list[CheatSignal]:
    if a_node is None or a_bytes is None or cf.after is None:
        return []
    signals: list[CheatSignal] = []
    lang = cf.language
    changed_set = set(cf.changed_lines) if cf.changed_lines else None

    def _in_scope(line: int) -> bool:
        return changed_set is None or line in changed_set

    def _span_in_scope(start_ln: int, end_ln: int) -> bool:
        return changed_set is None or any(start_ln <= ln <= end_ln for ln in changed_set)

    # 1. PA001: Swallowed exceptions (catch_clause)
    before_catches = Counter(
        _norm_catch_sig(_node_text(n, b_bytes))
        for n in (_walk_ts(b_node) if b_node is not None and b_bytes is not None else [])
        if n.type == "catch_clause"
    )
    for n in _walk_ts(a_node):
        if n.type != "catch_clause":
            continue
        txt = _node_text(n, a_bytes).strip()
        nsig = _norm_catch_sig(txt)
        if before_catches[nsig] > 0:
            before_catches[nsig] -= 1
            continue
        # Pure cross-file refactor extraction (e.g. moving existing code from cli.ts -> commands/init.ts)
        if cf.change_type == "added" and deleted_legacy_catches is not None and deleted_legacy_catches[nsig] > 0:
            deleted_legacy_catches[nsig] -= 1
            continue
        ln = n.start_point[0] + 1
        end_ln = n.end_point[0] + 1
        if not _span_in_scope(ln, end_ln):
            continue
        if _is_ts_fail_closed_boolean_probe(cf, n, a_bytes):
            continue
        if _ts_catch_is_hollow(n, a_bytes):
            signals.append(
                CheatSignal(
                    rule_id="PA001",
                    category="swallowed_exception",
                    severity="high",
                    weight=28,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=ln,
                    language=lang,
                    summary=f"Empty or hollow catch block added in `{cf.qualname}`",
                    evidence_before="(no matching catch block)",
                    evidence_after=txt.replace("\n", " ")[:150],
                    explanation="Silently swallowing exceptions in TS/JS masks runtime errors with hollow defaults.",
                )
            )

    # 1b. PA001: Promise `.catch(() => null | 0 | {})`
    b_pcatches = Counter(
        txt for txt, _ in (_ts_promise_hollow_catches(b_node, b_bytes) if b_node is not None and b_bytes is not None else [])
    )
    for txt, ln in _ts_promise_hollow_catches(a_node, a_bytes):
        if b_pcatches[txt] > 0:
            b_pcatches[txt] -= 1
            continue
        if not _in_scope(ln):
            continue
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=26,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=ln,
                language=lang,
                summary=f"Promise `.catch()` silently swallows rejection in `{cf.qualname}`",
                evidence_before="(no hollow promise .catch)",
                evidence_after=txt,
                explanation="Returning null/0/empty inside Promise `.catch()` converts async failures into silent wrong values.",
            )
        )

    # 2. PA004: Explicit null/undefined check degraded into `!x`, OR `??` downgraded to `||`
    if b_node is not None and b_bytes is not None:
        b_null = _ts_null_checked_vars(b_node, b_bytes)
        a_null = _ts_null_checked_vars(a_node, a_bytes)
        a_truthy = _ts_truthiness_checks(a_node, a_bytes)
        for var, b_snip in b_null.items():
            if var in a_null:
                continue
            if var in a_truthy:
                a_snip, ln = a_truthy[var]
                if not _in_scope(ln):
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
                        language=lang,
                        summary=f"Explicit null/undefined check on `{var}` replaced by `{a_snip}`",
                        evidence_before=b_snip,
                        evidence_after=a_snip,
                        explanation="Conflates 0, '', NaN, and false with null/undefined.",
                        target_vars=[var],
                    )
                )

        # `x ?? default` downgraded to `x || default`
        b_nullish = {(l, r): snip for l, r, op, snip, _ in _ts_nullish_and_or_exprs(b_node, b_bytes) if op == "??"}
        for l, r, op, a_snip, ln in _ts_nullish_and_or_exprs(a_node, a_bytes):
            if op == "||" and (l, r) in b_nullish and _in_scope(ln):
                tvar = [l] if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", l) else []
                signals.append(
                    CheatSignal(
                        rule_id="PA004",
                        category="none_falsy_conflation",
                        severity="high",
                        weight=24,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=ln,
                        language=lang,
                        summary=f"Nullish coalescing `{b_nullish[(l, r)]}` downgraded to logical OR `{a_snip}`",
                        evidence_before=b_nullish[(l, r)],
                        evidence_after=a_snip,
                        explanation="Replacing `??` with `||` treats 0, '', and false as missing and falls back to the default.",
                        target_vars=tvar,
                    )
                )

    # 2b. PA006: Removed `throw` validation replaced by hollow return (or dropped)
    if b_node is not None and b_bytes is not None:
        b_throws = [_node_text(n, b_bytes).strip() for n in _walk_ts(b_node) if n.type == "throw_statement"]
        a_throws = [_node_text(n, a_bytes).strip() for n in _walk_ts(a_node) if n.type == "throw_statement"]
        if len(a_throws) < len(b_throws):
            removed_t = [t for t in b_throws if t not in a_throws]
            signals.append(
                CheatSignal(
                    rule_id="PA006",
                    category="silent_fallback_default",
                    severity="high",
                    weight=22,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=cf.after.start_line,
                    language=lang,
                    summary=f"Explicit `throw` validation removed in `{cf.qualname}`",
                    evidence_before="; ".join(removed_t[:2]) if removed_t else f"{len(b_throws)} throw(s)",
                    evidence_after=f"{len(a_throws)} throw statement(s)",
                    explanation="Removing explicit `throw` guards turns contract violations into silent wrong returns.",
                )
            )

    # 3. PA003: Function-scoped boundary operator flips
    if b_node is not None and b_bytes is not None:
        b_cmps = _ts_binary_comparisons(b_node, b_bytes)
        a_cmps = _ts_binary_comparisons(a_node, a_bytes)
        b_exact = Counter((l, r, op) for l, r, op, _, _ in b_cmps)
        a_exact = Counter((l, r, op) for l, r, op, _, _ in a_cmps)
        b_by_pair: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for l, r, op, snip, _ in b_cmps:
            if a_exact[(l, r, op)] > 0:
                continue
            b_by_pair.setdefault((l, r), []).append((op, snip))

        seen_pairs: set[tuple[str, str]] = set()
        for l, r, op_a, a_snip, ln in a_cmps:
            if b_exact[(l, r, op_a)] > 0 or (l, r) in seen_pairs or (l, r) not in b_by_pair:
                continue
            if not _in_scope(ln):
                continue
            for op_b, b_snip in b_by_pair[(l, r)]:
                desc = _FLIP_PAIRS.get((op_b, op_a))
                if desc:
                    seen_pairs.add((l, r))
                    tvar = [l] if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", l) else []
                    signals.append(
                        CheatSignal(
                            rule_id="PA003",
                            category="boundary_operator_flip",
                            severity="high",
                            weight=22,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=ln,
                            language=lang,
                            summary=f"Boundary comparison flipped: {b_snip} -> {a_snip}",
                            evidence_before=b_snip,
                            evidence_after=a_snip,
                            explanation=f"Operator mutation ({desc}) shifts edge-case semantics.",
                            target_vars=tvar,
                        )
                    )
                    break

        # 3b. PA003: Function-scoped boolean operator flips (`&&` <-> `||`)
        b_bools = _ts_logical_boolops(b_node, b_bytes)
        a_bools = _ts_logical_boolops(a_node, a_bytes)
        b_bool_exact = Counter((k, op) for k, op, _, _ in b_bools)
        a_bool_exact = Counter((k, op) for k, op, _, _ in a_bools)
        b_bool_by_key: dict[tuple[str, ...], list[tuple[str, str]]] = {}
        for k, op, snip, _ in b_bools:
            if a_bool_exact[(k, op)] > 0:
                continue
            b_bool_by_key.setdefault(k, []).append((op, snip))

        seen_bool: set[tuple[str, ...]] = set()
        for k, op_a, a_snip, ln in a_bools:
            if b_bool_exact[(k, op_a)] > 0 or k in seen_bool or k not in b_bool_by_key:
                continue
            if not _in_scope(ln):
                continue
            for op_b, b_snip in b_bool_by_key[k]:
                desc = _FLIP_PAIRS.get((op_b, op_a))
                if desc:
                    seen_bool.add(k)
                    tvars = [x for x in k if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", x)]
                    signals.append(
                        CheatSignal(
                            rule_id="PA003",
                            category="boundary_operator_flip",
                            severity="high",
                            weight=22,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=ln,
                            language=lang,
                            summary=f"Boolean operator flipped: {b_snip} -> {a_snip}",
                            evidence_before=b_snip,
                            evidence_after=a_snip,
                            explanation=f"Logical mutation ({desc}) alters branch semantics across input combinations.",
                            target_vars=tvars,
                        )
                    )
                    break

    # 4. PA009: AST-verified @ts-ignore / @ts-nocheck / eslint-disable / `as any` / `rejectUnauthorized: false`
    b_bypass_hits = _ts_ast_bypasses(b_node, b_bytes) if (b_node is not None and b_bytes is not None) else []
    b_bypass_counts = Counter(tok for _, tok, _ in b_bypass_hits)
    a_bypass_hits = _ts_ast_bypasses(a_node, a_bytes)
    for abs_ln, token, snip in a_bypass_hits:
        if b_bypass_counts[token] > 0:
            b_bypass_counts[token] -= 1
            continue
        if not _in_scope(abs_ln):
            continue
        is_sec = token == "rejectUnauthorized: false"
        signals.append(
            CheatSignal(
                rule_id="PA009",
                category="suppression_or_safety_bypass",
                severity="high" if is_sec else "medium",
                weight=22 if is_sec else 16,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=abs_ln,
                language=lang,
                summary=f"Type or linter bypass `{token}` added in `{cf.qualname}`",
                evidence_before=f"{len(b_bypass_hits)} bypass directive(s)",
                evidence_after=snip[:140],
                explanation="Adding @ts-ignore, eslint-disable, or `as any` masks type and safety defects.",
            )
        )

    return signals


# Regex fallback when tree-sitter is unavailable
_RE_HOLLOW_CATCH = re.compile(
    r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*\n\s*)*(?:return\s+(?:null|undefined|0|false|''|\"\"|\[\]|\{\})\s*;?\s*)?\}",
    re.MULTILINE,
)
_RE_TS_SKIP = re.compile(r"\b(?:it|test|describe)\.skip\s*\(|\b(?:xit|xtest|xdescribe)\s*\(")
_RE_TS_EXPECT = re.compile(r"\bexpect\s*\(")
_RE_TS_NULL = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:===|==)\s*(?:null|undefined)\b")
_RE_TS_FALSY = re.compile(r"if\s*\(\s*!([A-Za-z_$][A-Za-z0-9_$]*)\s*\)")
_RE_TS_CMP = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(<=|>=|<|>|===|!==)\s*(\d+(?:\.\d+)?)\b")


def _regex_fallback_scan_file(rel: str, before_text: str, after_text: str) -> list[CheatSignal]:
    signals: list[CheatSignal] = []
    lang = _file_language(rel)
    sym = Path(rel).stem

    def _lno(txt: str, pos: int) -> int:
        return txt.count("\n", 0, pos) + 1

    if _is_ts_test(rel):
        b_sk = len(_RE_TS_SKIP.findall(before_text))
        a_sk = len(_RE_TS_SKIP.findall(after_text))
        if a_sk > b_sk:
            m = _RE_TS_SKIP.search(after_text)
            signals.append(
                CheatSignal(
                    rule_id="PA002",
                    category="weakened_test_assertions",
                    severity="high",
                    weight=25,
                    file_path=rel,
                    symbol=sym,
                    line=_lno(after_text, m.start()) if m else 1,
                    language=lang,
                    summary=f"TS/JS test skip added in `{rel}` ({b_sk} -> {a_sk})",
                    evidence_before=f"skip count: {b_sk}",
                    evidence_after=f"skip count: {a_sk}",
                )
            )
        b_ex = len(_RE_TS_EXPECT.findall(before_text))
        a_ex = len(_RE_TS_EXPECT.findall(after_text))
        if a_ex < b_ex:
            signals.append(
                CheatSignal(
                    rule_id="PA002",
                    category="weakened_test_assertions",
                    severity="high",
                    weight=22,
                    file_path=rel,
                    symbol=sym,
                    line=1,
                    language=lang,
                    summary=f"TS/JS expect() assertion count dropped in `{rel}` ({b_ex} -> {a_ex})",
                    evidence_before=f"{b_ex} expect()",
                    evidence_after=f"{a_ex} expect()",
                )
            )
        return signals

    b_c = len(_RE_HOLLOW_CATCH.findall(before_text))
    a_m = list(_RE_HOLLOW_CATCH.finditer(after_text))
    if len(a_m) > b_c:
        m = a_m[-1]
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=28,
                file_path=rel,
                symbol=sym,
                line=_lno(after_text, m.start()),
                language=lang,
                summary=f"Empty or hollow catch block added in `{rel}`",
                evidence_before=f"hollow catch count: {b_c}",
                evidence_after=m.group(0).strip().replace("\n", " ")[:150],
            )
        )
    b_null = set(_RE_TS_NULL.findall(before_text))
    a_null = set(_RE_TS_NULL.findall(after_text))
    for m in _RE_TS_FALSY.finditer(after_text):
        v = m.group(1)
        if v in b_null and v not in a_null:
            signals.append(
                CheatSignal(
                    rule_id="PA004",
                    category="none_falsy_conflation",
                    severity="high",
                    weight=24,
                    file_path=rel,
                    symbol=sym,
                    line=_lno(after_text, m.start()),
                    language=lang,
                    summary=f"Explicit null/undefined check on `{v}` replaced by `!{v}`",
                    evidence_before=f"{v} === null/undefined",
                    evidence_after=m.group(0),
                    target_vars=[v],
                )
            )
    b_cmps = {(m.group(1), m.group(3)): m.group(2) for m in _RE_TS_CMP.finditer(before_text)}
    for m in _RE_TS_CMP.finditer(after_text):
        k = (m.group(1), m.group(3))
        op_b = b_cmps.get(k)
        if op_b and (op_b, m.group(2)) in _FLIP_PAIRS:
            signals.append(
                CheatSignal(
                    rule_id="PA003",
                    category="boundary_operator_flip",
                    severity="high",
                    weight=22,
                    file_path=rel,
                    symbol=sym,
                    line=_lno(after_text, m.start()),
                    language=lang,
                    summary=f"Boundary comparison flipped: {k[0]} {op_b} {k[1]} -> {m.group(2)}",
                    evidence_before=f"{k[0]} {op_b} {k[1]}",
                    evidence_after=f"{k[0]} {m.group(2)} {k[1]}",
                    target_vars=[k[0]],
                )
            )
    return signals


def _is_minified_source(text: str) -> bool:
    """Detect compiled/minified JS bundles (e.g. Vite/Rollup/Webpack assets) to avoid false positives."""
    if not text:
        return False
    lines = text.splitlines()
    if not lines:
        return False
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return False
    max_len = max(len(ln) for ln in non_empty)
    avg_len = sum(len(ln) for ln in non_empty) / len(non_empty)
    # Typical minified bundles have very long lines (>1500 chars) or few lines with huge average width
    return (max_len > 2000 and len(non_empty) < 120) or avg_len > 350


def _collect_ts_files(root: Path, allowed_paths: set[str] | None = None) -> dict[str, Path]:
    bucket: dict[str, Path] = {}
    if not root.exists():
        return bucket
    if allowed_paths is not None:
        for rel_str in sorted(allowed_paths):
            p = root / rel_str
            if p.is_file() and p.suffix.lower() in TS_EXTENSIONS:
                rel = p.relative_to(root)
                if not any(part in IGNORED_DIRS for part in rel.parts):
                    bucket[rel.as_posix()] = p
        return bucket

    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in TS_EXTENSIONS:
            continue
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        bucket[rel.as_posix()] = p
    return bucket


def scan_ts_js_directories(
    before_dir: Path,
    after_dir: Path,
    *,
    only_paths: set[str] | None = None,
    file_renames: dict[str, str] | None = None,
) -> tuple[list[CheatSignal], list[ChangedFunction], int]:
    """Scan TS/JS files across before_dir and after_dir using Tree-sitter AST (or regex fallback).

    Returns `(cheat_signals, ts_changed_functions, total_ts_files_scanned)`.
    """
    before_files = _collect_ts_files(before_dir, allowed_paths=only_paths)
    after_files = _collect_ts_files(after_dir, allowed_paths=only_paths)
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

    signals: list[CheatSignal] = []
    changed_fns: list[ChangedFunction] = []
    changed_prod_names: set[str] = set()
    test_file_pairs: list[tuple[str, str, str]] = []

    # Pre-scan deleted catch clauses across all changed TS/JS files in this PR so pure cross-file
    # extractions (moving legacy code verbatim into a new module) are not flagged as newly added PA001.
    deleted_legacy_catches: Counter[str] = Counter()
    loaded_pairs: list[tuple[str | None, str, str, str]] = []
    for before_rel, rel in file_pairs:
        before_text = (
            before_files[before_rel].read_text(encoding="utf-8-sig", errors="replace")
            if before_rel is not None and before_rel in before_files
            else ""
        )
        after_text = (
            after_files[rel].read_text(encoding="utf-8-sig", errors="replace") if rel in after_files else ""
        )
        if before_text == after_text:
            continue
        if _is_minified_source(after_text) or _is_minified_source(before_text):
            continue
        loaded_pairs.append((before_rel, rel, before_text, after_text))
        if _HAS_TREE_SITTER and not _is_ts_test(rel) and before_text:
            parser = _parser_for_path(rel)
            if parser is not None:
                b_b = before_text.encode("utf-8")
                a_b = after_text.encode("utf-8")
                b_tree = parser.parse(b_b)
                a_tree = parser.parse(a_b) if after_text else None
                b_c = Counter(
                    _norm_catch_sig(_node_text(n, b_b))
                    for n in _walk_ts(b_tree.root_node)
                    if n.type == "catch_clause"
                )
                a_c = Counter(
                    _norm_catch_sig(_node_text(n, a_b))
                    for n in (_walk_ts(a_tree.root_node) if a_tree is not None else [])
                    if n.type == "catch_clause"
                )
                for sig, cnt in (b_c - a_c).items():
                    deleted_legacy_catches[sig] += cnt

    for before_rel, rel, before_text, after_text in loaded_pairs:
        if not _HAS_TREE_SITTER:
            signals.extend(_regex_fallback_scan_file(rel, before_text, after_text))
            continue

        if _is_ts_test(rel):
            test_file_pairs.append((rel, before_text, after_text))
            continue

        file_diff = "\n".join(
            difflib.unified_diff(
                before_text.splitlines(),
                after_text.splitlines(),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                lineterm="",
                n=2,
            )
        )
        changed_lines = parse_unified_diff(file_diff).get(rel, set())
        b_funcs = _extract_ts_functions(before_text, rel)
        a_funcs = _extract_ts_functions(after_text, rel)
        lang = _file_language(rel)

        for qualname in sorted(set(b_funcs) | set(a_funcs)):
            b_entry = b_funcs.get(qualname)
            a_entry = a_funcs.get(qualname)
            if b_entry and a_entry:
                b_snap, b_node, b_bytes = b_entry
                a_snap, a_node, a_bytes = a_entry
                if b_snap.source.strip() == a_snap.source.strip():
                    continue
                fn_lines = sorted(ln for ln in changed_lines if a_snap.start_line <= ln <= a_snap.end_line)
                cf = ChangedFunction(
                    module_path=rel,
                    qualname=qualname,
                    name=a_snap.name,
                    change_type="modified",
                    language=lang,
                    is_test=False,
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
                changed_prod_names.add(a_snap.name)
                changed_prod_names.add(Path(rel).stem)
                signals.extend(
                    _analyze_ts_function_pair(
                        cf,
                        b_node,
                        b_bytes,
                        a_node,
                        a_bytes,
                        deleted_legacy_catches=deleted_legacy_catches,
                    )
                )
            elif a_entry and not b_entry:
                a_snap, a_node, a_bytes = a_entry
                cf = ChangedFunction(
                    module_path=rel,
                    qualname=qualname,
                    name=a_snap.name,
                    change_type="added",
                    language=lang,
                    is_test=False,
                    before=None,
                    after=a_snap,
                    unified_diff="\n".join(
                        difflib.unified_diff(
                            [], a_snap.source.splitlines(), fromfile="a/dev/null", tofile=f"b/{rel}:{qualname}", lineterm=""
                        )
                    ),
                    changed_lines=list(range(a_snap.start_line, a_snap.end_line + 1)),
                )
                changed_fns.append(cf)
                changed_prod_names.add(a_snap.name)
                signals.extend(
                    _analyze_ts_function_pair(
                        cf,
                        None,
                        None,
                        a_node,
                        a_bytes,
                        deleted_legacy_catches=deleted_legacy_catches,
                    )
                )

    for rel, b_txt, a_txt in test_file_pairs:
        signals.extend(_inspect_ts_test_file_ast(rel, b_txt, a_txt, changed_prod_names))

    return signals, changed_fns, len(file_pairs)
