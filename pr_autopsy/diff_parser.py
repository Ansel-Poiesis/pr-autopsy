"""Diff parsing (directory pair & fast Git archive snapshots) and Python AST function mapping."""

from __future__ import annotations

import ast
import difflib
import io
import json
import posixpath
import re
import shutil
import subprocess
import tempfile
import textwrap
import threading
import tokenize
from pathlib import Path
from typing import Any

from pr_autopsy.models import ChangedFunction, FunctionSnapshot, ParameterSpec

IGNORED_DIRS = frozenset(
    {
        "__pycache__",
        ".git",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".references",
        ".runtime",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        "htmlcov",
        ".tox",
        ".eggs",
    }
)

# Extensions materialized from Git snapshots (covers Python, TS/JS, Go, and runtime config/text/data assets)
_SNAPSHOT_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".mod",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".txt",
        ".md",
        ".csv",
        ".sql",
        ".svg",
        ".html",
        ".css",
        ".graphql",
        ".gql",
        ".xml",
    }
)
_TS_CODE_EXTENSIONS = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
_ANCESTOR_CONFIG_NAMES = frozenset(
    {".pr-autopsy.toml", "package.json", "tsconfig.json", "jsconfig.json", "go.mod", "pyproject.toml"}
)
_TS_IMPORT_SPEC_RE = re.compile(
    r"""(?:import|export)\s+(?:type\s+)?(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]|"""
    r"""\b(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)""",
    re.MULTILINE,
)
_MAX_CLOSURE_EXTRA_FILES = 256
_SKIP_FILENAMES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "uv.lock"})
_MAX_ASSET_BYTES = 512 * 1024  # Skip >512 KB generated/lock/binary blobs during Git snapshot materialization
_MAX_IMPORTED_JSON_BYTES = 6 * 1024 * 1024  # Allow up to 6 MB for explicitly imported relative .json assets

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DIRECTIVE_COMMENT_RE = re.compile(
    r"^\s*#\s*(?:type:\s*ignore\b|noqa\b|pylint:\s*disable\b|nosec\b|pragma:\s*no\s+cover\b|pr-autopsy:\s*allow\b)",
    re.IGNORECASE,
)


def _extract_directive_comments(source: str) -> list[str]:
    """Extract only real Python COMMENT tokens starting with checker/autopsy directives."""
    if "#" not in source:
        return []
    found: list[str] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(textwrap.dedent(source)).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT and _DIRECTIVE_COMMENT_RE.match(tok.string):
                found.append(tok.string.strip())
    except (tokenize.TokenError, IndentationError):
        pass
    return found


def _has_suppression_comment_delta(before_source: str, after_source: str) -> bool:
    if before_source == after_source:
        return False
    if "#" not in before_source and "#" not in after_source:
        return False
    return _extract_directive_comments(before_source) != _extract_directive_comments(after_source)


def is_test_path(rel_path: str) -> bool:
    """Return True if a normalized POSIX relative path looks like a test file."""
    parts = [p.lower() for p in Path(rel_path).parts]
    filename = parts[-1] if parts else ""
    if any(p in {"test", "tests", "__tests__"} for p in parts[:-1]):
        return True
    return (
        filename.startswith("test_")
        or filename.endswith("_test.py")
        or filename.endswith("_test.go")
        or ".test." in filename
        or ".spec." in filename
    )


def parse_unified_diff(diff_text: str) -> dict[str, set[int]]:
    """Parse a unified diff and return added/modified 1-based line numbers per new file path."""
    changed_by_file: dict[str, set[int]] = {}
    current_file: str | None = None
    new_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            path_part = raw_line[4:].split("\t", 1)[0].strip()
            if path_part == "/dev/null":
                current_file = None
                continue
            if path_part.startswith("b/"):
                path_part = path_part[2:]
            current_file = path_part.replace("\\", "/")
            changed_by_file.setdefault(current_file, set())
            continue
        if raw_line.startswith("--- "):
            continue
        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            new_line = int(hunk_match.group(3))
            continue
        if current_file is None:
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            changed_by_file[current_file].add(new_line)
            new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        elif raw_line.startswith(" "):
            new_line += 1

    return changed_by_file


_PARAM_WRAPPER_CALLS = frozenset({"Option", "Argument", "Query", "Path", "Header", "Cookie", "Body"})


def _safe_literal(node: ast.AST | None) -> tuple[bool, Any]:
    if node is None:
        return False, None
    # Unwrap Typer/FastAPI/Click `Option(default, ...)` / `Argument(default, ...)`
    if isinstance(node, ast.Call):
        fn_name = ""
        if isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            fn_name = node.func.id
        if fn_name in _PARAM_WRAPPER_CALLS:
            default_arg: ast.AST | None = node.args[0] if node.args else None
            if default_arg is None:
                for kw in node.keywords:
                    if kw.arg == "default":
                        default_arg = kw.value
                        break
            if default_arg is not None:
                if isinstance(default_arg, ast.Constant) and default_arg.value is Ellipsis:
                    return False, None
                node = default_arg
    try:
        return True, ast.literal_eval(node)
    except Exception:
        return False, None


def _extract_parameters(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    is_method: bool,
    is_staticmethod: bool,
    is_classmethod: bool,
) -> list[ParameterSpec]:
    args = node.args
    posonly = list(args.posonlyargs)
    regular = list(args.args)
    num_posonly = len(posonly)
    pos_args = posonly + regular
    if is_method and not is_staticmethod and pos_args:
        first_name = pos_args[0].arg
        if (is_classmethod and first_name == "cls") or (not is_classmethod and first_name == "self"):
            pos_args = pos_args[1:]
            if num_posonly > 0:
                num_posonly -= 1

    num_pos = len(pos_args)
    num_defaults = len(args.defaults)
    default_offset = num_pos - num_defaults

    specs: list[ParameterSpec] = []
    for idx, arg in enumerate(pos_args):
        default_node = args.defaults[idx - default_offset] if idx >= default_offset else None
        has_default = default_node is not None
        ok_lit, lit_val = _safe_literal(default_node)
        specs.append(
            ParameterSpec(
                name=arg.arg,
                annotation=ast.unparse(arg.annotation) if arg.annotation is not None else None,
                has_default=has_default,
                default_value=lit_val if ok_lit else None,
                default_repr=ast.unparse(default_node) if default_node is not None else None,
                kind="posonly" if idx < num_posonly else "positional",
            )
        )

    for arg, default_node in zip(args.kwonlyargs, args.kw_defaults):
        has_default = default_node is not None
        ok_lit, lit_val = _safe_literal(default_node)
        specs.append(
            ParameterSpec(
                name=arg.arg,
                annotation=ast.unparse(arg.annotation) if arg.annotation is not None else None,
                has_default=has_default,
                default_value=lit_val if ok_lit else None,
                default_repr=ast.unparse(default_node) if default_node is not None else None,
                kind="kwonly",
            )
        )

    if args.vararg is not None:
        specs.append(
            ParameterSpec(
                name=args.vararg.arg,
                annotation=ast.unparse(args.vararg.annotation) if args.vararg.annotation else None,
                kind="vararg",
            )
        )
    if args.kwarg is not None:
        specs.append(
            ParameterSpec(
                name=args.kwarg.arg,
                annotation=ast.unparse(args.kwarg.annotation) if args.kwarg.annotation else None,
                kind="varkw",
            )
        )
    return specs


def _extract_class_init_params(cls_node: ast.ClassDef) -> tuple[list[ParameterSpec], bool]:
    """Extract constructor parameters from `__init__` or dataclass/Pydantic class annotations."""
    decorators = [_decorator_text(d) for d in cls_node.decorator_list]
    is_dc = any("dataclass" in d for d in decorators)
    base_names = {ast.unparse(b) for b in cls_node.bases}
    is_pydantic = any("BaseModel" in b for b in base_names)

    for item in cls_node.body:
        if isinstance(item, ast.FunctionDef) and item.name == "__init__":
            return _extract_parameters(item, True, False, False), is_dc

    if is_dc or is_pydantic:
        field_specs: list[ParameterSpec] = []
        for item in cls_node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                fname = item.target.id
                if fname.startswith("_"):
                    continue
                ann = ast.unparse(item.annotation) if item.annotation else None
                if ann and ("ClassVar" in ann or "Final" in ann):
                    continue
                has_def = item.value is not None
                ok_lit, lit_val = _safe_literal(item.value)
                field_specs.append(
                    ParameterSpec(
                        name=fname,
                        annotation=ann,
                        has_default=has_def,
                        default_value=lit_val if ok_lit else None,
                        default_repr=ast.unparse(item.value) if item.value is not None else None,
                        kind="positional",
                    )
                )
        return field_specs, is_dc or is_pydantic

    return [], False


def _decorator_text(dec: ast.expr) -> str:
    try:
        return ast.unparse(dec)
    except Exception:
        return ""


def _format_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    params: list[ParameterSpec],
) -> str:
    rendered: list[str] = []
    for p in params:
        prefix = "*" if p.kind == "vararg" else ("**" if p.kind == "varkw" else "")
        seg = f"{prefix}{p.name}"
        if p.annotation:
            seg += f": {p.annotation}"
        if p.has_default and p.default_repr is not None:
            seg += f" = {p.default_repr}"
        rendered.append(seg)
    ret = f" -> {ast.unparse(node.returns)}" if node.returns is not None else ""
    async_kw = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
    return f"{async_kw}def {node.name}({', '.join(rendered)}){ret}"


def _decorator_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names: list[str] = []
    for dec in node.decorator_list:
        txt = _decorator_text(dec)
        if txt:
            names.append(txt)
    return names


def extract_functions_from_source(source: str, file_path: str) -> dict[str, FunctionSnapshot]:
    """Recursively parse Python source into a map of qualname -> FunctionSnapshot.

    Supports top-level functions, methods, nested classes, and nested local helper functions.
    """
    if not source.strip():
        return {}
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return {}

    lines = source.splitlines()
    file_is_test = is_test_path(file_path)
    snapshots: dict[str, FunctionSnapshot] = {}

    def _walk_body(
        body: list[ast.stmt],
        class_prefix: str | None = None,
        fn_prefix: str | None = None,
        class_init_params: list[ParameterSpec] | None = None,
        is_dc_class: bool = False,
    ) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_nested = fn_prefix is not None
                if fn_prefix:
                    qualname = f"{fn_prefix}.<locals>.{node.name}"
                elif class_prefix:
                    qualname = f"{class_prefix}.{node.name}"
                else:
                    qualname = node.name

                decorators = _decorator_names(node)
                is_static = any(d.split("(")[0].endswith("staticmethod") for d in decorators)
                is_cls = any(d.split("(")[0].endswith("classmethod") for d in decorators)
                is_prop = any(d.split("(")[0] == "property" or d.split("(")[0].endswith(".cached_property") for d in decorators)
                is_method = class_prefix is not None and not is_nested

                dec_lines = [getattr(d, "lineno", node.lineno) for d in node.decorator_list]
                start_line = min(dec_lines + [node.lineno])
                end_line = getattr(node, "end_lineno", node.lineno)
                fn_source = "\n".join(lines[start_line - 1 : end_line])

                params = _extract_parameters(node, is_method, is_static, is_cls)
                sig_text = _format_signature(node, params)
                fn_is_test = (file_is_test or node.name.startswith("test_")) and not is_nested

                snapshots[qualname] = FunctionSnapshot(
                    qualname=qualname,
                    name=node.name,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    source=fn_source,
                    signature_text=sig_text,
                    language="python",
                    is_test=fn_is_test,
                    is_async=isinstance(node, ast.AsyncFunctionDef),
                    is_method=is_method,
                    is_staticmethod=is_static,
                    is_classmethod=is_cls,
                    is_property=is_prop,
                    is_nested=is_nested,
                    is_dataclass_method=is_dc_class and is_method,
                    decorators=decorators,
                    parameters=params,
                    class_init_params=list(class_init_params or []) if is_method else [],
                    return_annotation=ast.unparse(node.returns) if node.returns is not None else None,
                )

                # Recurse into nested functions inside this function
                _walk_body(
                    node.body,
                    class_prefix=None,
                    fn_prefix=qualname,
                    class_init_params=None,
                    is_dc_class=False,
                )

            elif isinstance(node, ast.ClassDef):
                nested_cls_prefix = f"{class_prefix}.{node.name}" if class_prefix else node.name
                if fn_prefix:
                    nested_cls_prefix = f"{fn_prefix}.<locals>.{node.name}"
                init_params, is_dc = _extract_class_init_params(node)
                _walk_body(
                    node.body,
                    class_prefix=nested_cls_prefix,
                    fn_prefix=None,
                    class_init_params=init_params,
                    is_dc_class=is_dc,
                )

    _walk_body(tree.body)
    return snapshots


def _collect_py_files(root: Path, allowed_paths: set[str] | None = None) -> dict[str, Path]:
    result: dict[str, Path] = {}
    if not root.exists():
        return result
    if allowed_paths is not None:
        for rel_str in sorted(allowed_paths):
            if not rel_str.endswith(".py"):
                continue
            candidate = root / rel_str
            if candidate.is_file():
                rel = candidate.relative_to(root)
                if not any(part in IGNORED_DIRS for part in rel.parts):
                    result[rel.as_posix()] = candidate
        return result

    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        result[rel.as_posix()] = path
    return result


def _function_unified_diff(before_source: str, after_source: str, label: str) -> str:
    diff_lines = list(
        difflib.unified_diff(
            before_source.splitlines(),
            after_source.splitlines(),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            lineterm="",
            n=2,
        )
    )
    return "\n".join(diff_lines)


def _normalize_ast_dump(source: str) -> str:
    try:
        return ast.dump(ast.parse(source), include_attributes=False)
    except SyntaxError:
        return source.strip()


def _body_similarity(src_a: str, src_b: str) -> float:
    """Estimate normalized body similarity (ignoring function name) to detect test/fn renames."""
    lines_a = [ln.strip() for ln in src_a.splitlines()[1:] if ln.strip()]
    lines_b = [ln.strip() for ln in src_b.splitlines()[1:] if ln.strip()]
    if not lines_a or not lines_b:
        return 0.0
    return difflib.SequenceMatcher(None, lines_a, lines_b).ratio()


def parse_directory_pair(
    before_dir: Path,
    after_dir: Path,
    *,
    only_paths: set[str] | None = None,
    file_renames: dict[str, str] | None = None,
) -> tuple[list[ChangedFunction], int]:
    """Compare two directories of Python files and map every changed function/test.

    Supports both cross-file renames (`git mv` via `file_renames`: new_path -> old_path)
    and intra-file function/test renames so refactoring never triggers false PA002 deletions.
    """
    before_files = _collect_py_files(before_dir, allowed_paths=only_paths)
    after_files = _collect_py_files(after_dir, allowed_paths=only_paths)
    renames = {k.replace("\\", "/"): v.replace("\\", "/") for k, v in (file_renames or {}).items()}
    consumed_before_paths = set(renames.values())

    # Build (before_rel_or_none, after_rel) pairs
    file_pairs: list[tuple[str | None, str]] = []
    for after_rel in sorted(after_files):
        if after_rel in renames and renames[after_rel] in before_files:
            file_pairs.append((renames[after_rel], after_rel))
        elif after_rel in before_files:
            file_pairs.append((after_rel, after_rel))
        else:
            file_pairs.append((None, after_rel))
    for before_rel in sorted(before_files):
        if before_rel not in after_files and before_rel not in consumed_before_paths:
            file_pairs.append((before_rel, before_rel))

    changed_functions: list[ChangedFunction] = []

    for before_rel, rel_path in file_pairs:
        before_text = (
            before_files[before_rel].read_text(encoding="utf-8-sig", errors="replace")
            if before_rel is not None and before_rel in before_files
            else ""
        )
        after_text = (
            after_files[rel_path].read_text(encoding="utf-8-sig", errors="replace")
            if rel_path in after_files
            else ""
        )
        if before_text == after_text:
            continue

        file_diff = "\n".join(
            difflib.unified_diff(
                before_text.splitlines(),
                after_text.splitlines(),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                lineterm="",
                n=2,
            )
        )
        changed_lines_map = parse_unified_diff(file_diff)
        file_changed_lines = changed_lines_map.get(rel_path, set())

        before_funcs = extract_functions_from_source(before_text, rel_path)
        after_funcs = extract_functions_from_source(after_text, rel_path)

        # Pair intra-file renamed functions/tests before classifying added vs deleted
        deleted_only = [q for q in before_funcs if q not in after_funcs]
        added_only = [q for q in after_funcs if q not in before_funcs]
        rename_pairs: dict[str, str] = {}  # after_qualname -> before_qualname
        matched_before: set[str] = set()

        for a_q in added_only:
            a_snap = after_funcs[a_q]
            best_b: str | None = None
            best_score = 0.0
            for b_q in deleted_only:
                if b_q in matched_before:
                    continue
                b_snap = before_funcs[b_q]
                if b_snap.is_test != a_snap.is_test:
                    continue
                sim = _body_similarity(b_snap.source, a_snap.source)
                if sim > best_score and sim >= 0.62:
                    best_score = sim
                    best_b = b_q
            if best_b is not None:
                rename_pairs[a_q] = best_b
                matched_before.add(best_b)

        # Modified (same qualname)
        common_qualnames = sorted(
            set(before_funcs) & set(after_funcs),
            key=lambda q: (after_funcs[q].start_line, q),
        )
        for qualname in common_qualnames:
            b_snap = before_funcs[qualname]
            a_snap = after_funcs[qualname]
            if (
                _normalize_ast_dump(b_snap.source) == _normalize_ast_dump(a_snap.source)
                and not _has_suppression_comment_delta(b_snap.source, a_snap.source)
            ):
                continue
            fn_lines = sorted(
                ln for ln in file_changed_lines if a_snap.start_line <= ln <= a_snap.end_line
            )
            changed_functions.append(
                ChangedFunction(
                    module_path=rel_path,
                    qualname=qualname,
                    name=a_snap.name,
                    change_type="modified",
                    language="python",
                    is_test=b_snap.is_test or a_snap.is_test,
                    before=b_snap,
                    after=a_snap,
                    unified_diff=_function_unified_diff(
                        b_snap.source, a_snap.source, f"{rel_path}:{qualname}"
                    ),
                    changed_lines=fn_lines,
                )
            )

        # Renamed pairs -> treat as modified with renamed_from metadata
        for a_q, b_q in sorted(rename_pairs.items(), key=lambda kv: after_funcs[kv[0]].start_line):
            b_snap = before_funcs[b_q]
            a_snap = after_funcs[a_q]
            fn_lines = sorted(
                ln for ln in file_changed_lines if a_snap.start_line <= ln <= a_snap.end_line
            )
            changed_functions.append(
                ChangedFunction(
                    module_path=rel_path,
                    qualname=a_q,
                    name=a_snap.name,
                    change_type="modified",
                    language="python",
                    is_test=b_snap.is_test or a_snap.is_test,
                    before=b_snap,
                    after=a_snap,
                    renamed_from=b_q,
                    unified_diff=_function_unified_diff(
                        b_snap.source, a_snap.source, f"{rel_path}:{b_q}->{a_q}"
                    ),
                    changed_lines=fn_lines,
                )
            )

        # Pure additions
        for a_q in sorted(q for q in added_only if q not in rename_pairs):
            a_snap = after_funcs[a_q]
            changed_functions.append(
                ChangedFunction(
                    module_path=rel_path,
                    qualname=a_q,
                    name=a_snap.name,
                    change_type="added",
                    language="python",
                    is_test=a_snap.is_test,
                    before=None,
                    after=a_snap,
                    unified_diff=_function_unified_diff("", a_snap.source, f"{rel_path}:{a_q}"),
                    changed_lines=list(range(a_snap.start_line, a_snap.end_line + 1)),
                )
            )

        # Pure deletions
        for b_q in sorted(q for q in deleted_only if q not in matched_before):
            b_snap = before_funcs[b_q]
            changed_functions.append(
                ChangedFunction(
                    module_path=rel_path,
                    qualname=b_q,
                    name=b_snap.name,
                    change_type="deleted",
                    language="python",
                    is_test=b_snap.is_test,
                    before=b_snap,
                    after=None,
                    unified_diff=_function_unified_diff(b_snap.source, "", f"{rel_path}:{b_q}"),
                    changed_lines=[],
                )
            )

    return changed_functions, len(file_pairs)


def _git_output(repo_dir: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def get_git_commit_message(repo_dir: Path, head_ref: str = "HEAD") -> str:
    """Return full commit subject/message for `head_ref` (empty string for WORKTREE or on error)."""
    if head_ref.upper() == "WORKTREE":
        return ""
    try:
        return _git_output(repo_dir, ["log", "-1", "--format=%B", head_ref]).strip()
    except Exception:
        return ""


def _ancestor_config_paths(rel_paths: set[str]) -> set[str]:
    """Return repo-relative POSIX paths of ancestor config files (tsconfig.json, package.json, etc.)."""
    needed: set[str] = set(_ANCESTOR_CONFIG_NAMES)
    for rel_str in rel_paths:
        cur = Path(rel_str).parent
        while str(cur) not in ("", "."):
            cur_posix = cur.as_posix()
            for name in _ANCESTOR_CONFIG_NAMES:
                needed.add(f"{cur_posix}/{name}")
            cur = cur.parent
    return needed


def _strip_json_comments(raw: str) -> str:
    cleaned = re.sub(r"//[^\n]*", "", raw)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)
    return re.sub(r",\s*([}\]])", r"\1", cleaned)


def _load_tsconfig_aliases_from_dir(dest_dir: Path) -> list[tuple[str, str, dict[str, list[str]], list[str]]]:
    """Scan materialized tsconfig.json / package.json files for path aliases and `extends` targets.

    Returns list of `(config_dir_posix, base_dir_posix, paths_map, extends_paths)` sorted deepest-first.
    """
    entries: list[tuple[str, str, dict[str, list[str]], list[str]]] = []
    for cfg_name in ("tsconfig.json", "jsconfig.json"):
        for cfg_path in dest_dir.rglob(cfg_name):
            try:
                rel_dir = cfg_path.parent.relative_to(dest_dir).as_posix()
                if rel_dir == ".":
                    rel_dir = ""
                parsed = json.loads(_strip_json_comments(cfg_path.read_text(encoding="utf-8-sig", errors="replace")))
            except Exception:
                continue
            if not isinstance(parsed, dict):
                continue
            co = parsed.get("compilerOptions") if isinstance(parsed.get("compilerOptions"), dict) else {}
            base_url = co.get("baseUrl") if isinstance(co.get("baseUrl"), str) else "."
            base_dir = posixpath.normpath(posixpath.join(rel_dir, base_url)) if rel_dir else posixpath.normpath(base_url)
            if base_dir == ".":
                base_dir = ""
            paths_raw = co.get("paths") if isinstance(co.get("paths"), dict) else {}
            paths_map: dict[str, list[str]] = {}
            for pat, targets in paths_raw.items():
                if isinstance(pat, str) and isinstance(targets, list):
                    paths_map[pat] = [t for t in targets if isinstance(t, str)]
            ext_list: list[str] = []
            ext_val = parsed.get("extends")
            if isinstance(ext_val, str) and ext_val.startswith("."):
                ext_list.append(ext_val)
            elif isinstance(ext_val, list):
                ext_list.extend(x for x in ext_val if isinstance(x, str) and x.startswith("."))
            entries.append((rel_dir, base_dir, paths_map, ext_list))

    # Also read package.json `#` subpath imports
    for pkg_path in dest_dir.rglob("package.json"):
        try:
            rel_dir = pkg_path.parent.relative_to(dest_dir).as_posix()
            if rel_dir == ".":
                rel_dir = ""
            parsed = json.loads(pkg_path.read_text(encoding="utf-8-sig", errors="replace"))
        except Exception:
            continue
        if not isinstance(parsed, dict) or not isinstance(parsed.get("imports"), dict):
            continue
        paths_map = {}
        for pat, target_val in parsed["imports"].items():
            if not isinstance(pat, str):
                continue
            if isinstance(target_val, str):
                paths_map[pat] = [target_val]
            elif isinstance(target_val, dict):
                chosen = target_val.get("import") or target_val.get("default")
                if isinstance(chosen, str):
                    paths_map[pat] = [chosen]
        if paths_map:
            entries.append((rel_dir, rel_dir, paths_map, []))

    entries.sort(key=lambda item: len(item[0]), reverse=True)
    return entries


def _strip_leading_dot_slash(path_str: str) -> str:
    """Strip leading `./` and `/` prefixes WITHOUT stripping leading dots on hidden dirs like `.claude/`."""
    s = path_str
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def _resolve_ts_candidate_in_index(base_posix: str, repo_index: set[str]) -> str | None:
    norm = _strip_leading_dot_slash(posixpath.normpath(base_posix))
    if not norm or norm == "." or norm.startswith(".."):
        return None
    if norm in repo_index:
        return norm
    # TypeScript NodeNext `.js` -> `.ts`/`.tsx`/`.mts` remap
    for from_ext, to_exts in (
        (".js", (".ts", ".tsx", ".mts")),
        (".jsx", (".tsx", ".ts")),
        (".mjs", (".mts", ".ts")),
        (".cjs", (".cts", ".ts")),
    ):
        if norm.endswith(from_ext):
            stem = norm[: -len(from_ext)]
            for alt in to_exts:
                cand = stem + alt
                if cand in repo_index:
                    return cand
    # Extensionless file probing
    for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json"):
        cand = norm + ext
        if cand in repo_index:
            return cand
    # Directory index probing
    for idx in ("index.ts", "index.tsx", "index.mts", "index.js", "index.mjs", "index.cjs"):
        cand = f"{norm}/{idx}"
        if cand in repo_index:
            return cand
    return None


def _discover_import_closure_targets(
    dest_dir: Path,
    seed_rel_paths: set[str],
    repo_index: set[str],
    already_selected: set[str],
    *,
    traverse_selected_out: set[str] | None = None,
    skip_py_scan: bool = False,
) -> list[str]:
    """Inspect materialized source/config files to discover intra-repo import closure dependencies."""
    extra: list[str] = []
    seen_extra: set[str] = set()
    aliases = _load_tsconfig_aliases_from_dir(dest_dir)

    def _enqueue(rel: str | None) -> None:
        if not rel or rel not in repo_index:
            return
        if rel in already_selected:
            if traverse_selected_out is not None and Path(rel).suffix.lower() in _TS_CODE_EXTENSIONS:
                traverse_selected_out.add(rel)
            return
        if rel not in seen_extra:
            seen_extra.add(rel)
            extra.append(rel)

    # Pull `extends` parent tsconfig files if referenced
    for cfg_dir, _, _, ext_list in aliases:
        for ext_spec in ext_list:
            joined = posixpath.normpath(posixpath.join(cfg_dir, ext_spec)) if cfg_dir else posixpath.normpath(ext_spec)
            joined = _strip_leading_dot_slash(joined)
            if joined in repo_index:
                _enqueue(joined)
            elif f"{joined}.json" in repo_index:
                _enqueue(f"{joined}.json")

    for rel_str in sorted(seed_rel_paths):
        full = dest_dir / rel_str
        if not full.is_file():
            continue
        suf = full.suffix.lower()
        rel_dir = Path(rel_str).parent.as_posix()
        if rel_dir == ".":
            rel_dir = ""

        if suf in _TS_CODE_EXTENSIONS:
            try:
                src = full.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for m in _TS_IMPORT_SPEC_RE.finditer(src):
                raw_spec = (m.group(1) or m.group(2) or "").strip()
                if not raw_spec:
                    continue
                clean_spec = raw_spec[:-4] if raw_spec.endswith("?raw") else raw_spec
                if clean_spec.startswith(("./", "../")):
                    joined = posixpath.normpath(posixpath.join(rel_dir, clean_spec)) if rel_dir else posixpath.normpath(clean_spec)
                    _enqueue(_resolve_ts_candidate_in_index(joined, repo_index))
                else:
                    # Try matching nearest tsconfig paths / package.json `#` imports
                    for cfg_dir, base_dir, paths_map, _ in aliases:
                        if cfg_dir and not (rel_dir == cfg_dir or rel_dir.startswith(cfg_dir + "/")):
                            continue
                        matched = False
                        for pat, targets in paths_map.items():
                            if pat == clean_spec:
                                for t in targets:
                                    joined = posixpath.normpath(posixpath.join(base_dir, t)) if base_dir else posixpath.normpath(t)
                                    hit = _resolve_ts_candidate_in_index(joined, repo_index)
                                    if hit:
                                        _enqueue(hit)
                                        matched = True
                            elif "*" in pat:
                                pre, post = pat.split("*", 1)
                                if clean_spec.startswith(pre) and clean_spec.endswith(post):
                                    star = clean_spec[len(pre) : len(clean_spec) - len(post) if post else len(clean_spec)]
                                    for t in targets:
                                        mapped = t.replace("*", star)
                                        joined = posixpath.normpath(posixpath.join(base_dir, mapped)) if base_dir else posixpath.normpath(mapped)
                                        hit = _resolve_ts_candidate_in_index(joined, repo_index)
                                        if hit:
                                            _enqueue(hit)
                                            matched = True
                        if matched:
                            break
                        if base_dir and not clean_spec.startswith("#"):
                            joined = posixpath.normpath(posixpath.join(base_dir, clean_spec))
                            hit = _resolve_ts_candidate_in_index(joined, repo_index)
                            if hit:
                                _enqueue(hit)
                                break

        elif suf == ".py" and not skip_py_scan:
            try:
                tree = ast.parse(full.read_text(encoding="utf-8-sig", errors="replace"))
            except (OSError, SyntaxError):
                continue
            rel_parts = list(Path(rel_str).parent.parts)

            def _try_py_mod(mod_parts: list[str]) -> None:
                if not mod_parts:
                    return
                for prefix in ([], ["src"]):
                    cand_parts = [*prefix, *mod_parts]
                    as_file = "/".join(cand_parts) + ".py"
                    as_pkg = "/".join(cand_parts) + "/__init__.py"
                    if as_file in repo_index:
                        _enqueue(as_file)
                    if as_pkg in repo_index:
                        _enqueue(as_pkg)
                    # Materialize package __init__.py chain for valid imports
                    for depth in range(1, len(cand_parts)):
                        init_p = "/".join(cand_parts[:depth]) + "/__init__.py"
                        if init_p in repo_index:
                            _enqueue(init_p)

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        _try_py_mod(alias.name.split("."))
                elif isinstance(node, ast.ImportFrom):
                    mod_parts = node.module.split(".") if node.module else []
                    if node.level > 0:
                        up = node.level - 1
                        base_parts = rel_parts[: len(rel_parts) - up] if up <= len(rel_parts) else []
                        full_parts = [*base_parts, *mod_parts]
                        _try_py_mod(full_parts)
                        for alias in node.names:
                            if alias.name != "*":
                                _try_py_mod([*full_parts, alias.name])
                    elif mod_parts:
                        _try_py_mod(mod_parts)
                        for alias in node.names:
                            if alias.name != "*":
                                _try_py_mod([*mod_parts, alias.name])

    return extra


def _stream_git_cat_file_batch(repo_dir: Path, selected: list[tuple[str, Path]]) -> None:
    """Stream `git cat-file --batch` directly to disk without buffering the full repo in RAM."""
    if not selected:
        return
    proc = subprocess.Popen(
        ["git", "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(repo_dir),
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def _feed_oids() -> None:
        try:
            for oid, _ in selected:
                proc.stdin.write((oid + "\n").encode("ascii"))
            proc.stdin.flush()
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    feeder = threading.Thread(target=_feed_oids, daemon=True)
    feeder.start()
    try:
        for _oid, out_path in selected:
            header = proc.stdout.readline()
            if not header:
                break
            parts = header.decode("ascii", errors="replace").strip().split()
            if len(parts) >= 3 and parts[1] == "blob":
                remaining = int(parts[2])
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with out_path.open("wb") as fh:
                    while remaining > 0:
                        chunk = proc.stdout.read(min(65536, remaining))
                        if not chunk:
                            break
                        fh.write(chunk)
                        remaining -= len(chunk)
                proc.stdout.read(1)  # trailing LF
    finally:
        feeder.join(timeout=10.0)
        stderr_data = proc.stderr.read()
        proc.stdout.close()
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            err = stderr_data.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git cat-file --batch failed: {err}")


def _materialize_git_ref_batch(
    repo_dir: Path,
    ref: str,
    dest_dir: Path,
    changed_paths: set[str] | None = None,
) -> None:
    """Materialize filtered source/config blobs + 2-hop import closure from a Git ref via streaming `cat-file --batch`.

    Scopes extraction around `changed_paths`, ancestor `tsconfig.json`/`package.json`, relative
    imports (`.ts`/`.js`/`.py`), and text assets (`with { type: "text" }` / `?raw` `.md`) so both
    monorepo sub-packages and large repos materialize reliably with bounded RAM.
    """
    ls_proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", "ls-tree", "-r", "-l", "-z", ref],
        cwd=str(repo_dir),
        capture_output=True,
        check=False,
    )
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git ls-tree {ref} failed: {err}")

    changed_norm = {p.replace("\\", "/") for p in (changed_paths or set())}
    ancestor_cfgs = _ancestor_config_paths(changed_norm)
    changed_py_roots = {Path(p).parts[0] for p in changed_norm if p.endswith(".py") and Path(p).parts}
    changed_ts_dirs = {Path(p).parent.as_posix() for p in changed_norm if Path(p).suffix.lower() in _TS_CODE_EXTENSIONS}
    changed_ts_roots = {
        Path(p).parts[0]
        for p in changed_norm
        if Path(p).suffix.lower() in _TS_CODE_EXTENSIONS and Path(p).parts
    }
    has_py_changes = any(p.endswith(".py") for p in changed_norm)
    has_ts_changes = bool(changed_ts_dirs)

    raw_entries: list[tuple[str, str, Path]] = []
    oid_by_rel: dict[str, str] = {}
    out_by_rel: dict[str, Path] = {}
    dest_resolved = dest_dir.resolve()
    total_py_blobs = 0
    total_ts_blobs = 0

    for rec in ls_proc.stdout.split(b"\x00"):
        if not rec or b"\t" not in rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        meta_parts = meta_b.decode("ascii", errors="replace").split()
        if len(meta_parts) < 4 or meta_parts[1] != "blob":
            continue
        oid = meta_parts[2]
        try:
            size = int(meta_parts[3])
        except ValueError:
            continue

        rel_str = path_b.decode("utf-8", errors="replace")
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            continue
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if rel.name.lower() in _SKIP_FILENAMES:
            continue
        suf = rel.suffix.lower()
        if suf and suf not in _SNAPSHOT_EXTENSIONS and rel.name not in _ANCESTOR_CONFIG_NAMES:
            continue
        max_allowed = _MAX_IMPORTED_JSON_BYTES if suf == ".json" else _MAX_ASSET_BYTES
        if size > max_allowed:
            continue

        out_path = dest_resolved / rel

        if suf == ".py":
            total_py_blobs += 1
        elif suf in _TS_CODE_EXTENSIONS:
            total_ts_blobs += 1
        if size <= _MAX_ASSET_BYTES:
            raw_entries.append((oid, rel_str, rel))
        oid_by_rel[rel_str] = oid
        out_by_rel[rel_str] = out_path

    materialize_all_py = has_py_changes and total_py_blobs <= 1500
    materialize_all_ts = has_ts_changes and total_ts_blobs <= 800

    selected: list[tuple[str, Path]] = []
    selected_rels: set[str] = set()
    for oid, rel_str, rel in raw_entries:
        is_cfg = rel_str in ancestor_cfgs
        is_changed = rel_str in changed_norm
        is_needed_py = has_py_changes and rel.suffix.lower() == ".py" and (
            materialize_all_py
            or not changed_py_roots
            or len(rel.parts) == 1
            or rel.parts[0] in changed_py_roots
        )
        is_sibling_ts = rel.suffix.lower() in _TS_CODE_EXTENSIONS and (
            materialize_all_ts
            or rel.parent.as_posix() in changed_ts_dirs
            or (len(rel.parts) >= 2 and rel.parts[0] in changed_ts_roots)
        )
        if not (is_changed or is_cfg or is_needed_py or is_sibling_ts):
            continue
        selected.append((oid, out_by_rel[rel_str]))
        selected_rels.add(rel_str)

    if not selected:
        return

    _stream_git_cat_file_batch(repo_dir, selected)

    # 3-hop Import Closure Pass starting strictly from changed files (avoids parsing 1000s of already-selected siblings)
    repo_index = set(oid_by_rel.keys())
    has_unmaterialized_py = any(r.endswith(".py") and r not in selected_rels for r in repo_index)
    frontier = {
        r
        for r in (changed_norm & selected_rels)
        if Path(r).suffix.lower() in (_TS_CODE_EXTENSIONS | ({"py"} if False else ({".py"} if has_unmaterialized_py else set())))
    }
    visited_frontier: set[str] = set()
    extra_fetched = 0
    for _hop in range(3):
        frontier = frontier - visited_frontier
        if not frontier or extra_fetched >= _MAX_CLOSURE_EXTRA_FILES:
            break
        visited_frontier.update(frontier)
        traversed_selected_ts: set[str] = set()
        discovered = _discover_import_closure_targets(
            dest_resolved,
            frontier,
            repo_index,
            selected_rels,
            traverse_selected_out=traversed_selected_ts,
            skip_py_scan=not has_unmaterialized_py,
        )
        wave_rels: list[str] = []
        if discovered:
            budget_left = _MAX_CLOSURE_EXTRA_FILES - extra_fetched
            wave_rels = discovered[:budget_left]
            extra_cfgs = [
                c for c in _ancestor_config_paths(set(wave_rels))
                if c in repo_index and c not in selected_rels and c not in wave_rels
            ]
            wave_rels.extend(extra_cfgs[: max(0, budget_left - len(wave_rels))])
            wave_batch = [(oid_by_rel[r], out_by_rel[r]) for r in wave_rels if r in oid_by_rel]
            if wave_batch:
                _stream_git_cat_file_batch(repo_dir, wave_batch)
                selected_rels.update(wave_rels)
                extra_fetched += len(wave_rels)
        next_frontier = {
            r for r in wave_rels if Path(r).suffix.lower() in (_TS_CODE_EXTENSIONS | ({".py"} if has_unmaterialized_py else set()))
        } | traversed_selected_ts
        if not next_frontier:
            break
        frontier = next_frontier


def _materialize_worktree_snapshot(
    repo_dir: Path,
    dest_dir: Path,
    changed_paths: set[str],
) -> None:
    """Copy scoped live working-tree files + import closure (tracked + untracked changed files) into dest_dir."""
    changed_norm = {p.replace("\\", "/") for p in changed_paths}
    ancestor_cfgs = _ancestor_config_paths(changed_norm)
    changed_py_roots = {Path(p).parts[0] for p in changed_norm if p.endswith(".py") and Path(p).parts}
    changed_ts_dirs = {
        Path(p).parent.as_posix()
        for p in changed_norm
        if Path(p).suffix.lower() in _TS_CODE_EXTENSIONS
    }
    changed_ts_roots = {
        Path(p).parts[0]
        for p in changed_norm
        if Path(p).suffix.lower() in _TS_CODE_EXTENSIONS and Path(p).parts
    }
    has_py_changes = any(p.endswith(".py") for p in changed_norm)
    has_ts_changes = bool(changed_ts_dirs)
    dest_resolved = dest_dir.resolve()
    repo_resolved = repo_dir.resolve()

    # Collect tracked + untracked-non-ignored paths via `git ls-files`
    ls_out = _git_output(repo_resolved, ["ls-files", "-co", "--exclude-standard"])
    candidates = sorted({ln.strip().replace("\\", "/") for ln in ls_out.splitlines() if ln.strip()} | changed_norm)
    total_py = sum(1 for p in candidates if p.endswith(".py"))
    total_ts = sum(1 for p in candidates if Path(p).suffix.lower() in _TS_CODE_EXTENSIONS)
    materialize_all_py = has_py_changes and total_py <= 1500
    materialize_all_ts = has_ts_changes and total_ts <= 800

    valid_repo_files: dict[str, tuple[Path, Path]] = {}
    closure_only_rels: set[str] = set()
    for rel_str in candidates:
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            continue
        if any(part in IGNORED_DIRS for part in rel.parts) or rel.name.lower() in _SKIP_FILENAMES:
            continue
        suf = rel.suffix.lower()
        if suf and suf not in _SNAPSHOT_EXTENSIONS and rel.name not in _ANCESTOR_CONFIG_NAMES:
            continue
        src = (repo_resolved / rel).resolve()
        if not src.is_file():
            continue
        try:
            fsize = src.stat().st_size
            max_allowed = _MAX_IMPORTED_JSON_BYTES if suf == ".json" else _MAX_ASSET_BYTES
            if fsize > max_allowed:
                continue
        except OSError:
            continue
        out_path = (dest_resolved / rel).resolve()
        try:
            out_path.relative_to(dest_resolved)
        except ValueError:
            continue
        valid_repo_files[rel_str] = (src, out_path)
        if fsize > _MAX_ASSET_BYTES:
            closure_only_rels.add(rel_str)

    selected_rels: set[str] = set()
    for rel_str, (src, out_path) in valid_repo_files.items():
        if rel_str in closure_only_rels:
            continue
        rel = Path(rel_str)
        is_cfg = rel_str in ancestor_cfgs
        is_changed = rel_str in changed_norm
        is_needed_py = has_py_changes and rel.suffix.lower() == ".py" and (
            materialize_all_py
            or not changed_py_roots
            or len(rel.parts) == 1
            or rel.parts[0] in changed_py_roots
        )
        is_sibling_ts = rel.suffix.lower() in _TS_CODE_EXTENSIONS and (
            materialize_all_ts
            or rel.parent.as_posix() in changed_ts_dirs
            or (len(rel.parts) >= 2 and rel.parts[0] in changed_ts_roots)
        )
        if not (is_changed or is_cfg or is_needed_py or is_sibling_ts):
            continue
        out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out_path)
        selected_rels.add(rel_str)

    # 3-hop Import Closure Pass for worktree snapshot (scoped from changed files)
    repo_index = set(valid_repo_files.keys())
    has_unmaterialized_py = any(r.endswith(".py") and r not in selected_rels for r in repo_index)
    frontier = {
        r
        for r in (changed_norm & selected_rels)
        if Path(r).suffix.lower() in (_TS_CODE_EXTENSIONS | ({".py"} if has_unmaterialized_py else set()))
    }
    visited_frontier: set[str] = set()
    extra_copied = 0
    for _hop in range(3):
        frontier = frontier - visited_frontier
        if not frontier or extra_copied >= _MAX_CLOSURE_EXTRA_FILES:
            break
        visited_frontier.update(frontier)
        traversed_selected_ts: set[str] = set()
        discovered = _discover_import_closure_targets(
            dest_resolved,
            frontier,
            repo_index,
            selected_rels,
            traverse_selected_out=traversed_selected_ts,
            skip_py_scan=not has_unmaterialized_py,
        )
        wave_rels: list[str] = []
        if discovered:
            budget_left = _MAX_CLOSURE_EXTRA_FILES - extra_copied
            wave_rels = discovered[:budget_left]
            extra_cfgs = [
                c for c in _ancestor_config_paths(set(wave_rels))
                if c in repo_index and c not in selected_rels and c not in wave_rels
            ]
            wave_rels.extend(extra_cfgs[: max(0, budget_left - len(wave_rels))])
            for r in wave_rels:
                src, out_path = valid_repo_files[r]
                out_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, out_path)
            selected_rels.update(wave_rels)
            extra_copied += len(wave_rels)
        next_frontier = {
            r for r in wave_rels if Path(r).suffix.lower() in (_TS_CODE_EXTENSIONS | ({".py"} if has_unmaterialized_py else set()))
        } | traversed_selected_ts
        if not next_frontier:
            break
        frontier = next_frontier


def get_git_changed_paths_and_renames(
    repo_dir: Path,
    base_ref: str,
    head_ref: str,
) -> tuple[set[str], dict[str, str]]:
    """Return `(changed_paths, file_renames_new_to_old)` between `base_ref` and `head_ref`.

    Supports `head_ref == "WORKTREE"` to compare `base_ref` (e.g. `HEAD`) against uncommitted edits.
    """
    is_worktree = head_ref.upper() == "WORKTREE"
    diff_args = ["diff", "--name-status", "-M", base_ref] if is_worktree else [
        "diff", "--name-status", "-M", base_ref, head_ref
    ]
    out = _git_output(repo_dir, diff_args)
    paths: set[str] = set()
    renames: dict[str, str] = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0].strip()
        if len(parts) == 2:
            paths.add(parts[1].strip().replace("\\", "/"))
        elif len(parts) >= 3:
            old_p = parts[1].strip().replace("\\", "/")
            new_p = parts[2].strip().replace("\\", "/")
            paths.add(old_p)
            paths.add(new_p)
            if status.startswith("R"):
                renames[new_p] = old_p

    if is_worktree:
        # Include untracked non-ignored source files in working tree
        untracked = _git_output(repo_dir, ["ls-files", "--others", "--exclude-standard"])
        for ln in untracked.splitlines():
            p = ln.strip().replace("\\", "/")
            if p and Path(p).suffix.lower() in _SNAPSHOT_EXTENSIONS:
                paths.add(p)

    return paths, renames


def get_git_changed_paths(repo_dir: Path, base_ref: str, head_ref: str) -> set[str]:
    """Backwards-compatible wrapper returning only changed paths."""
    paths, _ = get_git_changed_paths_and_renames(repo_dir, base_ref, head_ref)
    return paths


def materialize_git_snapshots(
    repo_dir: Path,
    base_ref: str,
    head_ref: str,
) -> tuple[tempfile.TemporaryDirectory[str], Path, Path, set[str], dict[str, str]]:
    """Materialize filtered multi-language snapshots for two Git refs (or WORKTREE)."""
    changed_paths, file_renames = get_git_changed_paths_and_renames(repo_dir, base_ref, head_ref)
    tmp = tempfile.TemporaryDirectory(prefix="pr_autopsy_git_")
    tmp_root = Path(tmp.name)
    before_dir = tmp_root / "before"
    after_dir = tmp_root / "after"
    before_dir.mkdir(parents=True, exist_ok=True)
    after_dir.mkdir(parents=True, exist_ok=True)

    _materialize_git_ref_batch(repo_dir, base_ref, before_dir, changed_paths=changed_paths)
    if head_ref.upper() == "WORKTREE":
        _materialize_worktree_snapshot(repo_dir, after_dir, changed_paths=changed_paths)
    else:
        _materialize_git_ref_batch(repo_dir, head_ref, after_dir, changed_paths=changed_paths)
    return tmp, before_dir, after_dir, changed_paths, file_renames


def collect_test_literals(
    root_dir: Path,
    *,
    only_paths: set[str] | None = None,
) -> set[Any]:
    """Collect non-trivial literal constants from test files to spot hardcoded shortcuts."""
    literals: set[Any] = set()
    allowed_norm = {p.replace("\\", "/") for p in only_paths} if only_paths is not None else None
    for rel_path, file_path in _collect_py_files(root_dir).items():
        if not is_test_path(rel_path):
            continue
        if allowed_norm is not None and rel_path.replace("\\", "/") not in allowed_norm:
            continue
        try:
            tree = ast.parse(file_path.read_text(encoding="utf-8-sig", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str)):
                val = node.value
                if isinstance(val, bool):
                    continue
                if isinstance(val, (int, float)) and val in (0, 1, -1, 0.0, 1.0):
                    continue
                if isinstance(val, str) and len(val) < 3:
                    continue
                literals.add(val)
    return literals
