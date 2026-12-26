"""Diff parsing (directory pair & fast Git archive snapshots) and Python AST function mapping."""

from __future__ import annotations

import ast
import difflib
import io
import re
import subprocess
import tempfile
import textwrap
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

# Extensions materialized from Git snapshots (covers Python, TS/JS, and runtime config/data assets)
_SNAPSHOT_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".txt",
        ".csv",
        ".sql",
    }
)
_SKIP_FILENAMES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "uv.lock"})
_MAX_ASSET_BYTES = 512 * 1024  # Skip >512 KB generated/lock/binary blobs during Git snapshot materialization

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


def _materialize_git_ref_batch(
    repo_dir: Path,
    ref: str,
    dest_dir: Path,
    changed_paths: set[str] | None = None,
) -> None:
    """Materialize filtered source/config blobs from a Git ref via `ls-tree -l -z` + `cat-file --batch`.

    Scopes extraction around `changed_paths` and their package roots so large monorepos stay fast.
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
    changed_py_roots = {Path(p).parts[0] for p in changed_norm if p.endswith(".py") and Path(p).parts}
    changed_ts_dirs = {Path(p).parent.as_posix() for p in changed_norm if Path(p).suffix.lower() in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}}
    changed_ts_roots = {Path(p).parts[0] for p in changed_norm if Path(p).suffix.lower() in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"} and Path(p).parts}
    has_py_changes = any(p.endswith(".py") for p in changed_norm)
    has_ts_changes = bool(changed_ts_dirs)

    # First pass: collect eligible records and count total repo .py/.ts files so medium repos
    # materialize sibling packages (e.g. `app/` importing `engine/`) while huge monorepos stay scoped.
    raw_entries: list[tuple[str, str, Path]] = []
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
        if size > _MAX_ASSET_BYTES:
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
        if suf == ".py":
            total_py_blobs += 1
        elif suf in {".ts", ".js", ".mjs", ".cjs"}:
            total_ts_blobs += 1
        raw_entries.append((oid, rel_str, rel))

    materialize_all_py = has_py_changes and total_py_blobs <= 1500
    materialize_all_ts = has_ts_changes and total_ts_blobs <= 800

    selected: list[tuple[str, Path]] = []
    for oid, rel_str, rel in raw_entries:
        is_root_cfg = len(rel.parts) == 1 and rel.name in {".pr-autopsy.toml", "package.json", "tsconfig.json"}
        is_changed = rel_str in changed_norm
        is_needed_py = has_py_changes and rel.suffix.lower() == ".py" and (
            materialize_all_py
            or not changed_py_roots
            or len(rel.parts) == 1
            or rel.parts[0] in changed_py_roots
        )
        is_sibling_ts = (
            rel.suffix.lower() in {".ts", ".js", ".mjs", ".cjs"}
            and (
                materialize_all_ts
                or rel.parent.as_posix() in changed_ts_dirs
                or (len(rel.parts) >= 2 and rel.parts[0] in changed_ts_roots)
            )
        )
        if not (is_changed or is_root_cfg or is_needed_py or is_sibling_ts):
            continue

        out_path = (dest_resolved / rel).resolve()
        try:
            out_path.relative_to(dest_resolved)
        except ValueError:
            continue
        selected.append((oid, out_path))

    if not selected:
        return

    batch_input = ("\n".join(oid for oid, _ in selected) + "\n").encode("ascii")
    cat_proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        input=batch_input,
        cwd=str(repo_dir),
        capture_output=True,
        check=False,
    )
    if cat_proc.returncode != 0:
        err = cat_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git cat-file --batch failed: {err}")

    stream = io.BytesIO(cat_proc.stdout)
    for _oid, out_path in selected:
        header = stream.readline()
        if not header:
            break
        parts = header.decode("ascii", errors="replace").strip().split()
        if len(parts) >= 3 and parts[1] == "blob":
            nbytes = int(parts[2])
            data = stream.read(nbytes)
            stream.read(1)  # trailing LF
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(data)


def _materialize_worktree_snapshot(
    repo_dir: Path,
    dest_dir: Path,
    changed_paths: set[str],
) -> None:
    """Copy scoped live working-tree files (tracked + untracked changed files) into dest_dir."""
    import shutil

    changed_norm = {p.replace("\\", "/") for p in changed_paths}
    changed_py_roots = {Path(p).parts[0] for p in changed_norm if p.endswith(".py") and Path(p).parts}
    changed_ts_dirs = {
        Path(p).parent.as_posix()
        for p in changed_norm
        if Path(p).suffix.lower() in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
    }
    changed_ts_roots = {
        Path(p).parts[0]
        for p in changed_norm
        if Path(p).suffix.lower() in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"} and Path(p).parts
    }
    has_py_changes = any(p.endswith(".py") for p in changed_norm)
    has_ts_changes = bool(changed_ts_dirs)
    dest_resolved = dest_dir.resolve()
    repo_resolved = repo_dir.resolve()

    # Collect tracked + untracked-non-ignored paths via `git ls-files`
    ls_out = _git_output(repo_resolved, ["ls-files", "-co", "--exclude-standard"])
    candidates = sorted({ln.strip().replace("\\", "/") for ln in ls_out.splitlines() if ln.strip()} | changed_norm)
    total_py = sum(1 for p in candidates if p.endswith(".py"))
    total_ts = sum(1 for p in candidates if Path(p).suffix.lower() in {".ts", ".js", ".mjs", ".cjs"})
    materialize_all_py = has_py_changes and total_py <= 1500
    materialize_all_ts = has_ts_changes and total_ts <= 800

    for rel_str in candidates:
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            continue
        if any(part in IGNORED_DIRS for part in rel.parts) or rel.name.lower() in _SKIP_FILENAMES:
            continue
        src = (repo_resolved / rel).resolve()
        if not src.is_file():
            continue
        try:
            if src.stat().st_size > _MAX_ASSET_BYTES:
                continue
        except OSError:
            continue

        is_root_cfg = len(rel.parts) == 1 and rel.name in {".pr-autopsy.toml", "package.json", "tsconfig.json"}
        is_changed = rel_str in changed_norm
        is_needed_py = has_py_changes and rel.suffix.lower() == ".py" and (
            materialize_all_py
            or not changed_py_roots
            or len(rel.parts) == 1
            or rel.parts[0] in changed_py_roots
        )
        is_sibling_ts = (
            rel.suffix.lower() in {".ts", ".js", ".mjs", ".cjs"}
            and (
                materialize_all_ts
                or rel.parent.as_posix() in changed_ts_dirs
                or (len(rel.parts) >= 2 and rel.parts[0] in changed_ts_roots)
            )
        )
        if not (is_changed or is_root_cfg or is_needed_py or is_sibling_ts):
            continue

        out_path = (dest_resolved / rel).resolve()
        try:
            out_path.relative_to(dest_resolved)
        except ValueError:
            continue
        out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out_path)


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


def collect_test_literals(root_dir: Path) -> set[Any]:
    """Collect non-trivial literal constants from test files to spot hardcoded shortcuts."""
    literals: set[Any] = set()
    for rel_path, file_path in _collect_py_files(root_dir).items():
        if not is_test_path(rel_path):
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
