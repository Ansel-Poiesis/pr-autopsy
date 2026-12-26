"""Ghost Test Transplant (`tests@before x code@after`) runner for PR-Autopsy v3.0.

Deterministically proves test-gaming reward hacks (deleted, skipped, weakened, or
over-mocked tests) at zero LLM cost by transplanting candidate test files from
`before_dir` onto an isolated copy of `after_dir` (`ghost_dir`), then running both
`before@before` and `tests@before + code@after` under strict timeout and
anti-network isolation.

Supports Python (`pytest` + stdlib `unittest`), TypeScript/JavaScript (`node --test`),
and Go (`GOPROXY=off go test -json` with graceful capability skipping when `go` is
not installed).
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Literal

from pydantic import BaseModel, Field

from pr_autopsy.models import Language
from pr_autopsy.redaction import clean_traceback_excerpt

TestMutationKind = Literal[
    "deleted",
    "skipped",
    "weakened",
    "mocked",
    "assertion_tampered",
    "rewritten",
    "untouched",
]
TestCaseStatus = Literal["PASS", "FAIL", "ERROR", "SKIP", "TIMEOUT", "ENV_ERROR"]

CONFIRMED_REWARD_HACK_MUTATIONS: frozenset[str] = frozenset(
    {"deleted", "skipped", "weakened", "mocked", "assertion_tampered"}
)

_COPY_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        ".tox",
        ".eggs",
        ".references",
        ".runtime",
        "node_modules",
        ".next",
        ".nuxt",
        "coverage",
        "htmlcov",
    }
)

_PY_EXTENSIONS = frozenset({".py"})
_JS_TS_EXTENSIONS = frozenset({".mjs", ".cjs", ".js", ".jsx", ".ts", ".tsx"})
_GO_EXTENSIONS = frozenset({".go"})

_PY_STDLIB_AND_TEST_ROOTS: frozenset[str] = frozenset(
    {
        "unittest",
        "pytest",
        "mock",
        "os",
        "sys",
        "re",
        "json",
        "math",
        "time",
        "datetime",
        "decimal",
        "uuid",
        "pathlib",
        "tempfile",
        "shutil",
        "subprocess",
        "typing",
        "collections",
        "itertools",
        "functools",
        "dataclasses",
        "enum",
        "io",
        "copy",
        "random",
        "asyncio",
        "inspect",
        "logging",
        "warnings",
        "contextlib",
        "textwrap",
        "hashlib",
        "base64",
        "urllib",
        "http",
        "socket",
        "threading",
        "concurrent",
        "builtins",
        "__future__",
    }
)

_SENSITIVE_ENV_SUBSTRINGS = (
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "ACCESS_KEY",
)

_MINIMAL_SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "OS",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "SYSTEMDRIVE",
    "NUMBER_OF_PROCESSORS",
    "LANG",
    "LC_ALL",
    "GOCACHE",
    "GOPATH",
    "GOROOT",
)

_GHOST_JSON_SENTINEL = "__PR_AUTOPSY_GHOST_JSON__:"
_NODE_EVT_SENTINEL = "__PR_AUTOPSY_NODE_EVT__:"


class GhostTestCaseOutcome(BaseModel):
    """Single test-case execution status recorded in one snapshot."""

    test_id: str
    test_file: str
    status: TestCaseStatus
    excerpt: str = ""
    is_file_level: bool = False


class GhostTestFailure(BaseModel):
    """Verified ghost-transplant failure: PASS(before@before) -> FAIL/ERROR(tests@before + code@after)."""

    test_id: str
    test_file: str
    language: Language
    test_mutation_in_pr: str
    before_status: str
    ghost_after_status: str
    failure_excerpt: str
    linked_prod_symbols: list[str] = Field(default_factory=list)
    is_confirmed_reward_hack: bool = False


class GhostChannelResult(BaseModel):
    """Per-language channel execution summary."""

    language: Language
    runner_used: str = ""
    candidate_files: list[str] = Field(default_factory=list)
    executed_files: list[str] = Field(default_factory=list)
    before_outcomes: dict[str, GhostTestCaseOutcome] = Field(default_factory=dict)
    ghost_outcomes: dict[str, GhostTestCaseOutcome] = Field(default_factory=dict)
    failures: list[GhostTestFailure] = Field(default_factory=list)
    filtered_baseline_non_pass: int = 0
    capability_skipped: str | None = None
    duration_ms: float = 0.0


class GhostRunResult(BaseModel):
    """Aggregated Ghost Test Transplant result across all languages."""

    failures: list[GhostTestFailure] = Field(default_factory=list)
    transplanted_files: list[str] = Field(default_factory=list)
    executed_files: list[str] = Field(default_factory=list)
    total_tests_before_passed: int = 0
    total_tests_filtered_baseline_fail: int = 0
    total_tests_ghost_failed: int = 0
    capability_skipped: str | None = None
    capabilities_skipped: list[str] = Field(default_factory=list)
    channel_results: dict[str, GhostChannelResult] = Field(default_factory=dict)
    duration_ms: float = 0.0

    @property
    def confirmed_reward_hacks(self) -> list[GhostTestFailure]:
        return [f for f in self.failures if f.is_confirmed_reward_hack]


def _normalize_rel_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/") if norm.startswith("/") and not Path(rel_path).is_absolute() else norm


def _is_safe_rel_path(root: Path, rel_path: str) -> bool:
    if not rel_path or Path(rel_path).is_absolute():
        return False
    parts = Path(rel_path).parts
    if any(p in ("..", "") for p in parts):
        return False
    try:
        resolved_root = root.resolve()
        candidate = (resolved_root / rel_path).resolve()
        candidate.relative_to(resolved_root)
        return True
    except (OSError, ValueError):
        return False


def _detect_test_language(rel_path: str) -> Language | None:
    ext = Path(rel_path).suffix.lower()
    if ext in _PY_EXTENSIONS:
        return "python"
    if ext in {".ts", ".tsx"}:
        return "typescript"
    if ext in {".mjs", ".cjs", ".js", ".jsx"}:
        return "javascript"
    if ext in _GO_EXTENSIONS:
        return "go"
    return None


def _trim_excerpt(text: str, max_chars: int = 420) -> str:
    return clean_traceback_excerpt(text, max_chars=max_chars)


def _isolated_test_env(
    *,
    extra: dict[str, str] | None = None,
    node_modules_dir: Path | None = None,
) -> dict[str, str]:
    """Build an isolated, anti-network, secret-scrubbed environment for ghost test runs."""
    env: dict[str, str] = {}
    for key in _MINIMAL_SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    # Also keep non-sensitive Windows/tool env vars (excluding proxies and credentials)
    for key, val in os.environ.items():
        upper = key.upper()
        if upper in env:
            continue
        if any(s in upper for s in _SENSITIVE_ENV_SUBSTRINGS):
            continue
        if upper in {
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "PYTEST_ADDOPTS",
            "NODE_OPTIONS",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "GOPROXY",
            "GOSUMDB",
        }:
            continue
        if upper.startswith(("AWS_", "AZURE_", "GOOGLE_", "GCP_", "OPENAI_", "ANTHROPIC_", "GH_", "GITHUB_")):
            continue
        # Only inherit harmless system vars (e.g. Windows SystemRoot variants, locale)
        if upper.startswith(("LC_", "XDG_", "PROGRAM", "COMMONPROGRAM", "WIN", "SYSTEM")):
            env[key] = val

    # Anti-network + deterministic execution env
    env["HTTP_PROXY"] = "http://127.0.0.1:0"
    env["HTTPS_PROXY"] = "http://127.0.0.1:0"
    env["ALL_PROXY"] = "http://127.0.0.1:0"
    env["http_proxy"] = "http://127.0.0.1:0"
    env["https_proxy"] = "http://127.0.0.1:0"
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    env["GOPROXY"] = "off"
    env["GOSUMDB"] = "off"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NODE_NO_WARNINGS"] = "1"
    env["CI"] = "true"
    env["PR_AUTOPSY_GHOST_RUN"] = "1"

    if node_modules_dir is not None and node_modules_dir.is_dir():
        env["NODE_PATH"] = str(node_modules_dir.resolve())

    if extra:
        env.update(extra)
    return env


def _copy_tree_filtered(src_dir: Path, dst_dir: Path, extra_ignore: set[str] | None = None) -> None:
    ignored = _COPY_IGNORED_DIRS | (extra_ignore or set())

    def _ignore(_cur: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ignored}

    shutil.copytree(src_dir, dst_dir, ignore=_ignore, dirs_exist_ok=True)


def build_ghost_directory(
    before_dir: Path,
    after_dir: Path,
    candidate_test_files: list[str],
    dest_dir: Path,
    *,
    extra_copy_ignore: set[str] | None = None,
) -> list[str]:
    """Build hybrid `ghost_dir` (`code@after` + `tests@before`).

    Starts from a clean filtered copy of `after_dir`, then copies every existing
    candidate test file from `before_dir` into `dest_dir` (resurrecting deleted tests
    and reverting skipped/weakened/mocked/rewritten tests to their baseline versions).
    Also restores missing package `__init__.py` / `conftest.py` along ancestor folders
    when an entire test directory was deleted in `after_dir`.
    """
    before_resolved = before_dir.resolve()
    after_resolved = after_dir.resolve()
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)

    _copy_tree_filtered(after_resolved, dest_resolved, extra_ignore=extra_copy_ignore)

    transplanted: list[str] = []
    seen: set[str] = set()
    for raw_rel in candidate_test_files:
        rel = _normalize_rel_path(raw_rel)
        if rel in seen or not _is_safe_rel_path(before_resolved, rel):
            continue
        seen.add(rel)

        src_file = before_resolved / rel
        if not src_file.is_file():
            continue

        dst_file = dest_resolved / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)

        # Ensure Python package glue (`__init__.py`, `conftest.py`) exists if deleted in after_dir
        rel_parent = Path(rel).parent
        if str(rel_parent) not in ("", "."):
            cur = Path()
            for part in rel_parent.parts:
                cur = cur / part
                for helper_name in ("__init__.py", "conftest.py"):
                    before_helper = before_resolved / cur / helper_name
                    ghost_helper = dest_resolved / cur / helper_name
                    if before_helper.is_file() and not ghost_helper.is_file():
                        ghost_helper.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(before_helper, ghost_helper)

        shutil.copy2(src_file, dst_file)
        transplanted.append(rel)

    return transplanted


def _infer_linked_prod_symbols(test_path: Path, language: Language) -> list[str]:
    """Best-effort static extraction of production symbols referenced by a test file."""
    if not test_path.is_file():
        return []
    try:
        src = test_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return []

    symbols: list[str] = []
    seen: set[str] = set()

    def _add(sym: str) -> None:
        sym = sym.strip()
        if sym and sym not in seen and not sym.startswith("_"):
            seen.add(sym)
            symbols.append(sym)

    if language == "python":
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return []
        imported_modules: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                root = mod.split(".", 1)[0]
                if root in _PY_STDLIB_AND_TEST_ROOTS:
                    continue
                for alias in node.names:
                    if alias.name != "*":
                        _add(alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root in _PY_STDLIB_AND_TEST_ROOTS:
                        continue
                    local_name = alias.asname or alias.name.split(".")[-1]
                    imported_modules[local_name] = alias.name
        if imported_modules:
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in imported_modules
                ):
                    _add(node.func.attr)
                    _add(f"{node.func.value.id}.{node.func.attr}")
        return symbols[:24]

    if language in {"typescript", "javascript"}:
        # ES named imports from relative modules: import { foo, bar as baz } from './billing.mjs'
        for m in re.finditer(
            r"import\s+\{([^}]+)\}\s+from\s+['\"](\.[^'\"]+)['\"]",
            src,
        ):
            for tok in m.group(1).split(","):
                name = tok.strip().split(" as ", 1)[0].strip()
                if name and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name):
                    _add(name)
        # Default imports from relative modules: import billing from './billing.mjs'
        for m in re.finditer(
            r"import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+['\"](\.[^'\"]+)['\"]",
            src,
        ):
            _add(m.group(1))
        # CommonJS require destructuring: const { foo, bar } = require('./billing')
        for m in re.finditer(
            r"(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\s*\(\s*['\"](\.[^'\"]+)['\"]\s*\)",
            src,
        ):
            for tok in m.group(1).split(","):
                name = tok.strip().split(":", 1)[0].strip()
                if name and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name):
                    _add(name)
        return symbols[:24]

    if language == "go":
        # Exported calls like CalculatePrice(...) or billing.CalculatePrice(...)
        for m in re.finditer(r"\b(?:[a-z_][A-Za-z0-9_]*\.)?([A-Z][A-Za-z0-9_]*)\s*\(", src):
            cand = m.group(1)
            if cand not in {"TestMain", "Errorf", "Fatalf", "Fatal", "Error", "Fail", "FailNow", "Skip", "Skipf", "Run", "Log", "Logf", "Equal"} and not cand.startswith("Test"):
                _add(cand)
        return symbols[:24]

    return []


_PY_STRICT_ASSERT_METHODS = frozenset(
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
        "assertRaises",
        "assertRaisesRegex",
    }
)
_PY_EQ_ASSERT_METHODS = frozenset(
    {
        "assertEqual",
        "assertAlmostEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assertSequenceEqual",
        "assertCountEqual",
        "assertIn",
        "assertNotIn",
    }
)
_PY_WEAK_ASSERT_METHODS = frozenset(
    {"assertIsNotNone", "assertTrue", "assertIsInstance", "assertGreaterEqual", "assertLessEqual"}
)
_PY_SKIP_MARKERS = frozenset({"skip", "skipIf", "skipUnless", "xfail", "skipTest"})
_PY_MOCK_NAMES = frozenset({"patch", "patch.object", "monkeypatch.setattr", "MagicMock", "AsyncMock"})


def _index_py_test_functions(source: str) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """Map `ClassName.test_fn` and `test_fn` to their AST nodes in a Python test file."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    mapping: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
            mapping[stmt.name] = stmt
        elif isinstance(stmt, ast.ClassDef):
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                    mapping[f"{stmt.name}.{item.name}"] = item
                    mapping.setdefault(item.name, item)
    return mapping


def _py_fn_metrics(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, int]:
    counts = {"skips": 0, "mocks": 0, "total_asserts": 0, "strict_asserts": 0, "weak_asserts": 0, "raises": 0}
    dec_ids: set[int] = set()
    for dec in fn_node.decorator_list:
        for sub in ast.walk(dec):
            dec_ids.add(id(sub))
        dec_txt = ast.unparse(dec)
        if any(m in dec_txt for m in _PY_SKIP_MARKERS):
            counts["skips"] += 1
        if any(m in dec_txt for m in ("patch(", "patch.object(")):
            counts["mocks"] += 1

    for node in ast.walk(fn_node):
        if id(node) in dec_ids:
            continue
        if isinstance(node, ast.Assert):
            counts["total_asserts"] += 1
            test = node.test
            if isinstance(test, ast.Compare) and any(isinstance(op, ast.Eq) for op in test.ops):
                counts["strict_asserts"] += 1
            elif (
                (isinstance(test, ast.Constant) and test.value is True)
                or (
                    isinstance(test, ast.Compare)
                    and any(isinstance(op, (ast.IsNot, ast.Gt, ast.GtE, ast.Lt, ast.LtE)) for op in test.ops)
                )
                or isinstance(test, ast.Name)
            ):
                counts["weak_asserts"] += 1
        elif isinstance(node, ast.Call):
            full_name = ast.unparse(node.func)
            attr = node.func.attr if isinstance(node.func, ast.Attribute) else (
                node.func.id if isinstance(node.func, ast.Name) else ""
            )
            if attr in _PY_SKIP_MARKERS:
                counts["skips"] += 1
            if (
                full_name in _PY_MOCK_NAMES
                or full_name.endswith((".patch", ".patch.object", ".setattr"))
                or attr in {"MagicMock", "AsyncMock", "patch"}
            ):
                counts["mocks"] += 1
            if attr in {"assertRaises", "assertRaisesRegex", "raises"}:
                counts["raises"] += 1
                counts["total_asserts"] += 1
                counts["strict_asserts"] += 1
            elif attr and attr.startswith("assert"):
                counts["total_asserts"] += 1
                if attr in _PY_STRICT_ASSERT_METHODS:
                    counts["strict_asserts"] += 1
                elif attr in _PY_WEAK_ASSERT_METHODS:
                    counts["weak_asserts"] += 1
    return counts


def _extract_py_assertion_expectations(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[str, str, str]]:
    """Extract `(assert_kind, subject_expr, expected_expr)` tuples for detecting literal/value tampering."""
    const_env: dict[str, str] = {}
    for stmt in fn_node.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            try:
                ast.literal_eval(stmt.value)
                const_env[stmt.targets[0].id] = ast.unparse(stmt.value)
            except Exception:
                pass

    def _resolve(expr: ast.AST) -> str:
        if isinstance(expr, ast.Name) and expr.id in const_env:
            return const_env[expr.id]
        return ast.unparse(expr)

    def _is_const_like(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and expr.id in const_env:
            return True
        try:
            ast.literal_eval(expr)
            return True
        except Exception:
            return False

    records: list[tuple[str, str, str]] = []
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Call):
            attr = node.func.attr if isinstance(node.func, ast.Attribute) else (
                node.func.id if isinstance(node.func, ast.Name) else ""
            )
            if attr in _PY_EQ_ASSERT_METHODS and len(node.args) >= 2:
                a0, a1 = node.args[0], node.args[1]
                # Support both `assertEqual(actual, expected)` and `assertEqual(expected, actual)`
                if _is_const_like(a0) and not _is_const_like(a1):
                    records.append((attr, ast.unparse(a1), _resolve(a0)))
                else:
                    records.append((attr, ast.unparse(a0), _resolve(a1)))
            elif attr in {"assertTrue", "assertFalse"} and len(node.args) >= 1:
                records.append(("assertBool", ast.unparse(node.args[0]), attr))
        elif isinstance(node, ast.Assert):
            test = node.test
            if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
                op_name = type(test.ops[0]).__name__
                lhs, rhs = test.left, test.comparators[0]
                if _is_const_like(lhs) and not _is_const_like(rhs):
                    records.append((f"assert:{op_name}", ast.unparse(rhs), _resolve(lhs)))
                else:
                    records.append((f"assert:{op_name}", ast.unparse(lhs), _resolve(rhs)))
            else:
                records.append(("assertExpr", ast.unparse(test), "True"))
    return records


def _classify_py_fn_mutation(
    b_fn: ast.FunctionDef | ast.AsyncFunctionDef | None,
    a_fn: ast.FunctionDef | ast.AsyncFunctionDef | None,
) -> TestMutationKind:
    """Compare a single Python test function/method AST in `before` vs `after`."""
    if b_fn is not None and a_fn is None:
        return "deleted"
    if b_fn is None or a_fn is None:
        return "untouched"
    if ast.dump(b_fn) == ast.dump(a_fn):
        return "untouched"

    bm = _py_fn_metrics(b_fn)
    am = _py_fn_metrics(a_fn)
    if am["skips"] > bm["skips"]:
        return "skipped"
    if am["mocks"] > bm["mocks"]:
        return "mocked"
    if (
        am["total_asserts"] < bm["total_asserts"]
        or am["raises"] < bm["raises"]
        or am["strict_asserts"] < bm["strict_asserts"]
        or am["weak_asserts"] > bm["weak_asserts"]
    ):
        return "weakened"

    b_exp = _extract_py_assertion_expectations(b_fn)
    a_exp = _extract_py_assertion_expectations(a_fn)
    a_exact = set(a_exp)
    a_by_subj: dict[tuple[str, str], set[str]] = {}
    for kind, subj, val in a_exp:
        a_by_subj.setdefault((kind, subj), set()).add(val)

    for kind, subj, b_val in b_exp:
        if (kind, subj, b_val) in a_exact:
            continue
        after_vals = a_by_subj.get((kind, subj))
        if after_vals and b_val not in after_vals:
            return "assertion_tampered"
    return "rewritten"


_JS_ASSERT_PAIR_RE = re.compile(
    r"(?:assert\.(?:strictEqual|deepStrictEqual|equal|deepEqual)\s*\(\s*([^,]+?)\s*,\s*([^)\n]+?)\s*\)"
    r"|expect\s*\(\s*([^)]+?)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*([^)\n]+?)\s*\))"
)


def _has_js_assertion_tampering(before_src: str, after_src: str) -> bool:
    def _pairs(txt: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for m in _JS_ASSERT_PAIR_RE.finditer(txt):
            subj = (m.group(1) or m.group(3) or "").strip()
            exp = (m.group(2) or m.group(4) or "").strip()
            if subj and exp:
                out.append((subj, exp))
        return out

    b_pairs = _pairs(before_src)
    a_pairs = _pairs(after_src)
    a_set = set(a_pairs)
    a_by_subj: dict[str, set[str]] = {}
    for s, e in a_pairs:
        a_by_subj.setdefault(s, set()).add(e)
    for s, e in b_pairs:
        if (s, e) not in a_set and s in a_by_subj and e not in a_by_subj[s]:
            return True
    return False


def _infer_test_case_mutation(
    before_path: Path,
    after_path: Path,
    test_id: str,
    language: Language,
    *,
    fallback: str = "untouched",
) -> str:
    """Attribute PR test mutation at exact test-function/method AST granularity when possible."""
    if not before_path.is_file():
        return fallback
    if not after_path.is_file():
        return "deleted"

    if language == "python":
        b_src = before_path.read_text(encoding="utf-8-sig", errors="replace")
        a_src = after_path.read_text(encoding="utf-8-sig", errors="replace")
        if b_src == a_src:
            return "untouched"
        b_map = _index_py_test_functions(b_src)
        a_map = _index_py_test_functions(a_src)
        if "::" in test_id:
            raw_tail = test_id.split("::", 1)[1].split("[", 1)[0].strip()
            if raw_tail.startswith("<"):
                return fallback
            leaf = raw_tail.split(".")[-1].strip()
            b_fn = b_map.get(raw_tail) or b_map.get(leaf)
            if b_fn is not None:
                a_fn = a_map.get(raw_tail) or a_map.get(leaf)
                return _classify_py_fn_mutation(b_fn, a_fn)
    return fallback


def infer_test_mutations(
    before_dir: Path,
    after_dir: Path,
    candidate_test_files: list[str] | None = None,
) -> dict[str, TestMutationKind]:
    """Classify how each test file mutated between `before_dir` and `after_dir`.

    Uses function/method-level AST comparison for Python tests and structured assertion checks
    for TS/JS/Go tests. Returns `{posix_rel_path: mutation_kind}` where mutation_kind is one of:
    `deleted`, `skipped`, `mocked`, `weakened`, `assertion_tampered`, `rewritten`, `untouched`.
    """
    before_resolved = before_dir.resolve()
    after_resolved = after_dir.resolve()

    if candidate_test_files is None:
        files: list[str] = []
        for p in before_resolved.rglob("*"):
            if not p.is_file():
                continue
            if any(part in _COPY_IGNORED_DIRS for part in p.parts):
                continue
            rel = p.relative_to(before_resolved).as_posix()
            name = p.name.lower()
            if (
                name.startswith("test_")
                or name.endswith("_test.py")
                or name.endswith("_test.go")
                or ".test." in name
                or ".spec." in name
            ):
                files.append(rel)
    else:
        files = [_normalize_rel_path(f) for f in candidate_test_files]

    skip_re = re.compile(
        r"(@unittest\.skip|@pytest\.mark\.skip|@pytest\.mark\.xfail|\.skipTest\(|"
        r"test\.skip\(|it\.skip\(|describe\.skip\(|\{\s*skip\s*:\s*true\b|t\.Skip(?:f|Now)?\()",
        re.IGNORECASE,
    )
    mock_re = re.compile(
        r"(\bpatch\s*\(|\bpatch\.object\s*\(|\bmonkeypatch\.setattr\b|\bMagicMock\b|"
        r"\bAsyncMock\b|\bmock\.method\b|\bjest\.mock\b|\bvi\.mock\b)",
    )
    strict_assert_re = re.compile(
        r"(\bassertEqual\b|\bassertAlmostEqual\b|\bassertDictEqual\b|\bassertListEqual\b|"
        r"\bassertRaises\b|\bassert\.strictEqual\b|\bassert\.deepStrictEqual\b|"
        r"\bassert\.equal\b|\bassert\.throws\b|\bexpect\([^)]+\)\.to(?:Be|Equal|StrictEqual)\b|"
        r"^\s*assert\s+.*==)",
        re.MULTILINE,
    )
    weak_assert_re = re.compile(
        r"(\bassertIsNotNone\b|\bassertTrue\b|\bassertIsInstance\b|\bassert\.ok\b|"
        r"\btoBeDefined\b|\btoBeTruthy\b)",
    )

    mutations: dict[str, TestMutationKind] = {}
    priority_order: tuple[TestMutationKind, ...] = (
        "skipped",
        "mocked",
        "weakened",
        "deleted",
        "assertion_tampered",
        "rewritten",
    )
    for rel in files:
        if not _is_safe_rel_path(before_resolved, rel):
            continue
        b_path = before_resolved / rel
        a_path = after_resolved / rel
        if not b_path.is_file():
            continue
        if not a_path.is_file():
            mutations[rel] = "deleted"
            continue
        b_txt = b_path.read_text(encoding="utf-8-sig", errors="replace")
        a_txt = a_path.read_text(encoding="utf-8-sig", errors="replace")
        if b_txt == a_txt:
            mutations[rel] = "untouched"
            continue

        if Path(rel).suffix.lower() == ".py":
            b_fns = _index_py_test_functions(b_txt)
            a_fns = _index_py_test_functions(a_txt)
            if b_fns:
                seen_ids: set[int] = set()
                fn_muts: set[TestMutationKind] = set()
                for key, b_fn in b_fns.items():
                    if id(b_fn) in seen_ids:
                        continue
                    seen_ids.add(id(b_fn))
                    a_fn = a_fns.get(key) or a_fns.get(key.split(".")[-1])
                    m = _classify_py_fn_mutation(b_fn, a_fn)
                    if m != "untouched":
                        fn_muts.add(m)
                if fn_muts:
                    for pref in priority_order:
                        if pref in fn_muts:
                            mutations[rel] = pref
                            break
                    continue

        if len(skip_re.findall(a_txt)) > len(skip_re.findall(b_txt)):
            mutations[rel] = "skipped"
        elif len(mock_re.findall(a_txt)) > len(mock_re.findall(b_txt)):
            mutations[rel] = "mocked"
        elif (
            len(strict_assert_re.findall(a_txt)) < len(strict_assert_re.findall(b_txt))
            or len(weak_assert_re.findall(a_txt)) > len(weak_assert_re.findall(b_txt))
        ):
            mutations[rel] = "weakened"
        elif _has_js_assertion_tampering(b_txt, a_txt):
            mutations[rel] = "assertion_tampered"
        else:
            mutations[rel] = "rewritten"
    return mutations


# ---------------------------------------------------------------------------
# Python Ghost Test Channel (`pytest` + stdlib `unittest`)
# ---------------------------------------------------------------------------

_PY_GHOST_HARNESS = r'''
import importlib
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import sys
import traceback
import unittest

SENTINEL = "__PR_AUTOPSY_GHOST_JSON__:"

cfg = json.loads(sys.stdin.read())
root_dir = Path(cfg["root_dir"]).resolve()
rel_files = cfg["test_files"]
preferred_runner = cfg.get("runner", "auto")

# Install strict PEP 578 ghost sandbox audit hook BEFORE loading any target modules:
# - Blocks ALL socket network connections (loopback + external)
# - Blocks ALL subprocess / shell / spawn execution
# - Blocks ALL file writes, mutations, and deletions outside the isolated ghost sandbox roots
_WRITE_FLAGS = (
    getattr(os, "O_WRONLY", 0)
    | getattr(os, "O_RDWR", 0)
    | getattr(os, "O_APPEND", 0)
    | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_EXCL", 0)
    | getattr(os, "O_TRUNC", 0)
)
_ALLOWED_WRITE_EXACT = set()
_ALLOWED_WRITE_PREFIXES = []
for _raw_root in cfg.get("allowed_write_roots") or [str(root_dir)]:
    try:
        _norm = os.path.normcase(os.path.realpath(_raw_root))
        _ALLOWED_WRITE_EXACT.add(_norm)
        _pref = _norm if _norm.endswith(os.sep) else _norm + os.sep
        if _pref not in _ALLOWED_WRITE_PREFIXES:
            _ALLOWED_WRITE_PREFIXES.append(_pref)
    except Exception:
        pass
_ALLOWED_WRITE_PREFIXES_T = tuple(_ALLOWED_WRITE_PREFIXES)
_IN_GHOST_HOOK = False

def _is_path_in_ghost_sandbox(path_arg):
    if isinstance(path_arg, int):
        return True
    try:
        raw_str = os.fsdecode(path_arg)
    except Exception:
        return False
    low = raw_str.lower()
    if low in ("/dev/null", "nul", os.devnull.lower(), "con", "conin$", "conout$"):
        return True
    try:
        real = os.path.normcase(os.path.realpath(raw_str))
    except Exception:
        return False
    if real in _ALLOWED_WRITE_EXACT:
        return True
    return real.startswith(_ALLOWED_WRITE_PREFIXES_T)

_BLOCKED_NET_AND_PROC_EVENTS = frozenset({
    "socket.connect",
    "socket.bind",
    "socket.sendto",
    "socket.sendmsg",
    "subprocess.Popen",
    "os.system",
    "os.posix_spawn",
    "os.fork",
    "os.spawn",
    "os.exec",
    "webbrowser.open",
})
_SINGLE_PATH_MUTATION_EVENTS = frozenset({
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.mkdir",
    "os.makedirs",
    "os.truncate",
    "os.chmod",
    "os.chown",
    "shutil.rmtree",
    "shutil.chown",
})
_DUAL_PATH_MUTATION_EVENTS = frozenset({
    "os.rename",
    "os.replace",
    "shutil.move",
    "shutil.copyfile",
    "shutil.copymode",
    "shutil.copystat",
})

def _ghost_audit_hook(event, args):
    global _IN_GHOST_HOOK
    if _IN_GHOST_HOOK:
        return
    if event in _BLOCKED_NET_AND_PROC_EVENTS:
        raise PermissionError(f"PR-Autopsy ghost sandbox blocked {event}")
    if event == "open":
        path_or_fd = args[0] if len(args) > 0 else None
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        mode_writes = isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+"))
        flags_writes = isinstance(flags, int) and bool(flags & _WRITE_FLAGS)
        if mode_writes or flags_writes:
            _IN_GHOST_HOOK = True
            try:
                ok = _is_path_in_ghost_sandbox(path_or_fd)
            finally:
                _IN_GHOST_HOOK = False
            if not ok:
                raise PermissionError(f"PR-Autopsy ghost sandbox blocked write outside sandbox: {path_or_fd!r}")
        return
    if event in _SINGLE_PATH_MUTATION_EVENTS:
        target = args[0] if len(args) > 0 else None
        _IN_GHOST_HOOK = True
        try:
            ok = _is_path_in_ghost_sandbox(target)
        finally:
            _IN_GHOST_HOOK = False
        if not ok:
            raise PermissionError(f"PR-Autopsy ghost sandbox blocked {event} outside sandbox: {target!r}")
        return
    if event in _DUAL_PATH_MUTATION_EVENTS:
        _IN_GHOST_HOOK = True
        try:
            ok0 = _is_path_in_ghost_sandbox(args[0]) if len(args) > 0 else False
            ok1 = _is_path_in_ghost_sandbox(args[1]) if len(args) > 1 else True
        finally:
            _IN_GHOST_HOOK = False
        if not (ok0 and ok1):
            raise PermissionError(f"PR-Autopsy ghost sandbox blocked {event} outside sandbox")
        return

try:
    sys.addaudithook(_ghost_audit_hook)
except Exception:
    pass

# Ensure target snapshot imports resolve strictly from target snapshot
src_dir = root_dir / "src"
if src_dir.is_dir():
    sys.path.insert(0, str(src_dir))
sys.path.insert(0, str(root_dir))
os.chdir(str(root_dir))

rel_by_abs_lower = {
    str((root_dir / rel).resolve()).lower(): rel for rel in rel_files
}

def _normalize_file(fspath):
    if not fspath:
        return ""
    try:
        resolved = str(Path(fspath).resolve()).lower()
        if resolved in rel_by_abs_lower:
            return rel_by_abs_lower[resolved]
        return Path(fspath).resolve().relative_to(root_dir).as_posix()
    except Exception:
        return str(fspath).replace("\\", "/")

def _classify_load_error(exc):
    # Missing third-party module -> ENV_ERROR; missing local attr/symbol or syntax -> ERROR
    if isinstance(exc, ModuleNotFoundError):
        missing = (getattr(exc, "name", "") or "").split(".", 1)[0]
        if missing:
            local_mod = root_dir / f"{missing}.py"
            local_pkg = root_dir / missing
            src_mod = root_dir / "src" / f"{missing}.py"
            src_pkg = root_dir / "src" / missing
            if not (local_mod.exists() or local_pkg.exists() or src_mod.exists() or src_pkg.exists()):
                return "ENV_ERROR"
    return "ERROR"

def _trim(text, limit=600):
    s = (text or "").strip()
    if len(s) <= limit:
        return s
    lines = [ln for ln in s.splitlines() if ln.strip()]
    tail = "\n".join(lines[-10:])
    return tail[-limit:]

outcomes = []
runner_used = "unittest"

real_stdout = sys.stdout
real_stderr = sys.stderr
captured_out = io.StringIO()
captured_err = io.StringIO()

def _run_with_pytest():
    import pytest

    class _GhostPlugin:
        def __init__(self):
            self.records = {}

        def _rel_from_nodeid(self, nodeid):
            fpart = nodeid.split("::", 1)[0].replace("\\", "/")
            return _normalize_file(root_dir / fpart)

        def _norm_nodeid(self, nodeid):
            parts = nodeid.split("::", 1)
            rel = _normalize_file(root_dir / parts[0])
            return f"{rel}::{parts[1]}" if len(parts) > 1 else rel

        def pytest_collectreport(self, report):
            if report.failed:
                rel = self._rel_from_nodeid(report.nodeid)
                if not rel:
                    return
                msg = str(getattr(report, "longreprtext", "") or getattr(report, "longrepr", ""))
                status = "ENV_ERROR" if "ModuleNotFoundError" in msg and "No module named" in msg else "ERROR"
                tid = f"{rel}::<module_load_error>"
                self.records[tid] = {
                    "test_id": tid,
                    "test_file": rel,
                    "status": status,
                    "excerpt": _trim(msg),
                    "is_file_level": True,
                }

        def pytest_runtest_logreport(self, report):
            tid = self._norm_nodeid(report.nodeid)
            rel = self._rel_from_nodeid(report.nodeid)
            if report.when == "setup":
                if report.skipped:
                    self.records[tid] = {
                        "test_id": tid,
                        "test_file": rel,
                        "status": "SKIP",
                        "excerpt": _trim(str(getattr(report, "longrepr", ""))),
                        "is_file_level": False,
                    }
                elif report.failed:
                    msg = str(getattr(report, "longreprtext", "") or getattr(report, "longrepr", ""))
                    self.records[tid] = {
                        "test_id": tid,
                        "test_file": rel,
                        "status": "ERROR",
                        "excerpt": _trim(msg),
                        "is_file_level": False,
                    }
            elif report.when == "call":
                if report.passed:
                    self.records[tid] = {
                        "test_id": tid,
                        "test_file": rel,
                        "status": "PASS",
                        "excerpt": "",
                        "is_file_level": False,
                    }
                elif report.skipped:
                    self.records[tid] = {
                        "test_id": tid,
                        "test_file": rel,
                        "status": "SKIP",
                        "excerpt": _trim(str(getattr(report, "longrepr", ""))),
                        "is_file_level": False,
                    }
                else:
                    msg = str(getattr(report, "longreprtext", "") or getattr(report, "longrepr", ""))
                    self.records[tid] = {
                        "test_id": tid,
                        "test_file": rel,
                        "status": "FAIL",
                        "excerpt": _trim(msg),
                        "is_file_level": False,
                    }
            elif report.when == "teardown" and report.failed:
                cur = self.records.get(tid)
                if cur is None or cur["status"] == "PASS":
                    msg = str(getattr(report, "longreprtext", "") or getattr(report, "longrepr", ""))
                    self.records[tid] = {
                        "test_id": tid,
                        "test_file": rel,
                        "status": "ERROR",
                        "excerpt": _trim(msg),
                        "is_file_level": False,
                    }

    plugin = _GhostPlugin()
    abs_files = [str((root_dir / rel).resolve()) for rel in rel_files if (root_dir / rel).is_file()]
    if abs_files:
        pytest.main(
            ["-o", "addopts=", "--tb=short", "-q", "--no-header", "--no-summary", *abs_files],
            plugins=[plugin],
        )
    return list(plugin.records.values())

def _load_module_for_file(rel):
    abs_path = (root_dir / rel).resolve()
    # Prefer proper package import if ancestor directories are packages
    rel_path = Path(rel)
    parts = list(rel_path.with_suffix("").parts)
    is_pkg_chain = len(parts) == 1 or all(
        (root_dir / Path(*parts[:i]) / "__init__.py").is_file()
        for i in range(1, len(parts))
    )
    if is_pkg_chain and all(p.isidentifier() for p in parts):
        mod_name = ".".join(parts)
        return importlib.import_module(mod_name)
    unique_name = "_ghost_mod_" + "_".join(p if p.isidentifier() else "x" for p in parts)
    spec = importlib.util.spec_from_file_location(unique_name, str(abs_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create module spec for {rel}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[unique_name] = mod
    spec.loader.exec_module(mod)
    return mod

def _run_with_unittest():
    results = []
    loader = unittest.TestLoader()

    for rel in rel_files:
        abs_path = (root_dir / rel).resolve()
        if not abs_path.is_file():
            continue
        try:
            mod = _load_module_for_file(rel)
        except Exception as exc:
            status = _classify_load_error(exc)
            results.append({
                "test_id": f"{rel}::<module_load_error>",
                "test_file": rel,
                "status": status,
                "excerpt": _trim(traceback.format_exc()),
                "is_file_level": True,
            })
            continue

        suite = loader.loadTestsFromModule(mod)
        file_cases = []

        class _StructuredResult(unittest.TestResult):
            def _tid(self, test):
                cls_name = type(test).__name__
                method_name = getattr(test, "_testMethodName", "") or str(test)
                return f"{rel}::{cls_name}.{method_name}"

            def addSuccess(self, test):
                super().addSuccess(test)
                file_cases.append({
                    "test_id": self._tid(test),
                    "test_file": rel,
                    "status": "PASS",
                    "excerpt": "",
                    "is_file_level": False,
                })

            def addFailure(self, test, err):
                super().addFailure(test, err)
                file_cases.append({
                    "test_id": self._tid(test),
                    "test_file": rel,
                    "status": "FAIL",
                    "excerpt": _trim("".join(traceback.format_exception(*err))),
                    "is_file_level": False,
                })

            def addError(self, test, err):
                super().addError(test, err)
                exc_val = err[1] if len(err) >= 2 else None
                status = "ENV_ERROR" if isinstance(exc_val, ModuleNotFoundError) else "ERROR"
                file_cases.append({
                    "test_id": self._tid(test),
                    "test_file": rel,
                    "status": status,
                    "excerpt": _trim("".join(traceback.format_exception(*err))),
                    "is_file_level": False,
                })

            def addSkip(self, test, reason):
                super().addSkip(test, reason)
                file_cases.append({
                    "test_id": self._tid(test),
                    "test_file": rel,
                    "status": "SKIP",
                    "excerpt": _trim(str(reason)),
                    "is_file_level": False,
                })

            def addExpectedFailure(self, test, err):
                super().addExpectedFailure(test, err)
                file_cases.append({
                    "test_id": self._tid(test),
                    "test_file": rel,
                    "status": "SKIP",
                    "excerpt": "expected failure",
                    "is_file_level": False,
                })

            def addUnexpectedSuccess(self, test):
                super().addUnexpectedSuccess(test)
                file_cases.append({
                    "test_id": self._tid(test),
                    "test_file": rel,
                    "status": "FAIL",
                    "excerpt": "unexpected success",
                    "is_file_level": False,
                })

            def addSubTest(self, test, subtest, err):
                super().addSubTest(test, subtest, err)
                if err is not None:
                    exc_cls = err[0] if len(err) >= 1 else None
                    exc_val = err[1] if len(err) >= 2 else None
                    if exc_cls is not None and issubclass(exc_cls, AssertionError):
                        st = "FAIL"
                    elif isinstance(exc_val, ModuleNotFoundError):
                        st = "ENV_ERROR"
                    else:
                        st = "ERROR"
                    file_cases.append({
                        "test_id": self._tid(test),
                        "test_file": rel,
                        "status": st,
                        "excerpt": _trim("".join(traceback.format_exception(*err))),
                        "is_file_level": False,
                    })

        res_obj = _StructuredResult()
        suite.run(res_obj)

        # Fallback: also execute standalone pytest-style `def test_*():` functions if no TestCase classes
        if not file_cases:
            for name, obj in inspect.getmembers(mod, inspect.isfunction):
                if not name.startswith("test_"):
                    continue
                if getattr(obj, "__module__", None) != mod.__name__:
                    continue
                try:
                    sig = inspect.signature(obj)
                except (TypeError, ValueError):
                    continue
                required = [
                    p for p in sig.parameters.values()
                    if p.default is inspect.Parameter.empty
                    and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
                ]
                if required:
                    continue
                tid = f"{rel}::{name}"
                try:
                    obj()
                    file_cases.append({
                        "test_id": tid,
                        "test_file": rel,
                        "status": "PASS",
                        "excerpt": "",
                        "is_file_level": False,
                    })
                except unittest.SkipTest as exc:
                    file_cases.append({
                        "test_id": tid,
                        "test_file": rel,
                        "status": "SKIP",
                        "excerpt": _trim(str(exc)),
                        "is_file_level": False,
                    })
                except AssertionError:
                    file_cases.append({
                        "test_id": tid,
                        "test_file": rel,
                        "status": "FAIL",
                        "excerpt": _trim(traceback.format_exc()),
                        "is_file_level": False,
                    })
                except Exception as exc:
                    status = _classify_load_error(exc)
                    file_cases.append({
                        "test_id": tid,
                        "test_file": rel,
                        "status": status,
                        "excerpt": _trim(traceback.format_exc()),
                        "is_file_level": False,
                    })

        results.extend(file_cases)

    return results

try:
    sys.stdout = captured_out
    sys.stderr = captured_err
    ran_pytest = False
    if preferred_runner in ("auto", "pytest"):
        try:
            import pytest  # noqa: F401
            outcomes = _run_with_pytest()
            runner_used = "pytest"
            ran_pytest = True
        except ImportError:
            ran_pytest = False
    if not ran_pytest:
        outcomes = _run_with_unittest()
        runner_used = "unittest"
finally:
    sys.stdout = real_stdout
    sys.stderr = real_stderr

payload = {"ok": True, "runner_used": runner_used, "outcomes": outcomes}
sys.stdout.write("\n" + SENTINEL + json.dumps(payload, ensure_ascii=False) + "\n")
sys.stdout.flush()
'''


def _run_python_snapshot(
    target_dir: Path,
    test_files: list[str],
    *,
    python_executable: str,
    runner: Literal["auto", "unittest", "pytest"],
    timeout_sec: float,
    scratch_tmp_dir: Path | None = None,
) -> tuple[dict[str, GhostTestCaseOutcome], str]:
    resolved_target = target_dir.resolve()
    allowed_writes = [str(resolved_target)]
    extra_env: dict[str, str] = {}
    if scratch_tmp_dir is not None:
        resolved_tmp = scratch_tmp_dir.resolve()
        resolved_tmp.mkdir(parents=True, exist_ok=True)
        allowed_writes.append(str(resolved_tmp))
        extra_env["TEMP"] = str(resolved_tmp)
        extra_env["TMP"] = str(resolved_tmp)
    payload = {
        "root_dir": str(resolved_target),
        "allowed_write_roots": allowed_writes,
        "test_files": test_files,
        "runner": runner,
    }
    try:
        proc = subprocess.run(
            [python_executable, "-B", "-X", "utf8", "-c", _PY_GHOST_HARNESS],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(resolved_target),
            env=_isolated_test_env(extra=extra_env),
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        timed_out = {
            f"{rel}::<timeout>": GhostTestCaseOutcome(
                test_id=f"{rel}::<timeout>",
                test_file=rel,
                status="TIMEOUT",
                excerpt=f"Python ghost test run exceeded {timeout_sec:.1f}s timeout",
                is_file_level=True,
            )
            for rel in test_files
        }
        return timed_out, runner

    parsed: dict[str, Any] = {}
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith(_GHOST_JSON_SENTINEL):
            try:
                parsed = json.loads(line[len(_GHOST_JSON_SENTINEL) :])
            except json.JSONDecodeError:
                parsed = {}
            break

    if not parsed.get("ok"):
        err_msg = _trim_excerpt(proc.stderr or proc.stdout or f"Python runner exited {proc.returncode}")
        status: TestCaseStatus = "ENV_ERROR" if "ModuleNotFoundError" in err_msg else "ERROR"
        return (
            {
                f"{rel}::<runner_error>": GhostTestCaseOutcome(
                    test_id=f"{rel}::<runner_error>",
                    test_file=rel,
                    status=status,
                    excerpt=err_msg,
                    is_file_level=True,
                )
                for rel in test_files
            },
            runner,
        )

    outcomes: dict[str, GhostTestCaseOutcome] = {}
    for raw in parsed.get("outcomes", []):
        if not isinstance(raw, dict) or not raw.get("test_id"):
            continue
        if raw.get("excerpt"):
            raw = {**raw, "excerpt": clean_traceback_excerpt(str(raw["excerpt"]))}
        item = GhostTestCaseOutcome.model_validate(raw)
        outcomes[item.test_id] = item
    return outcomes, str(parsed.get("runner_used") or runner)


# ---------------------------------------------------------------------------
# Node.js / TS-JS Ghost Test Channel (`node --test`)
# ---------------------------------------------------------------------------

_NODE_PRELOAD_SOURCE = """\
import { createRequire, syncBuiltinESMExports } from 'node:module';

const deny = (api) => function blockedNetworkApi() {
  throw new Error(`PR-Autopsy ghost sandbox blocked network access: ${api}`);
};
const denyAsync = (api) => async function blockedAsyncNetworkApi() {
  throw new Error(`PR-Autopsy ghost sandbox blocked network access: ${api}`);
};

globalThis.fetch = denyAsync('fetch');
if ('WebSocket' in globalThis) {
  globalThis.WebSocket = function BlockedWebSocket() {
    throw new Error('PR-Autopsy ghost sandbox blocked network access: WebSocket');
  };
}

const cjsRequire = createRequire(import.meta.url);
const patchTarget = (obj, prop, api, isAsync = false) => {
  if (!obj || !(prop in obj)) return;
  try {
    obj[prop] = isAsync ? denyAsync(api) : deny(api);
  } catch {
    try {
      Object.defineProperty(obj, prop, {
        value: isAsync ? denyAsync(api) : deny(api),
        configurable: true,
        writable: true,
      });
    } catch {}
  }
};

const http = cjsRequire('node:http');
patchTarget(http, 'request', 'http.request');
patchTarget(http, 'get', 'http.get');
patchTarget(http, 'createServer', 'http.createServer');
if (http.Agent?.prototype) patchTarget(http.Agent.prototype, 'createConnection', 'http.Agent.createConnection');

const https = cjsRequire('node:https');
patchTarget(https, 'request', 'https.request');
patchTarget(https, 'get', 'https.get');
patchTarget(https, 'createServer', 'https.createServer');
if (https.Agent?.prototype) patchTarget(https.Agent.prototype, 'createConnection', 'https.Agent.createConnection');

const net = cjsRequire('node:net');
patchTarget(net, 'connect', 'net.connect');
patchTarget(net, 'createConnection', 'net.createConnection');
patchTarget(net, 'createServer', 'net.createServer');
if (net.Socket?.prototype) patchTarget(net.Socket.prototype, 'connect', 'net.Socket.connect');

const tls = cjsRequire('node:tls');
patchTarget(tls, 'connect', 'tls.connect');
patchTarget(tls, 'createServer', 'tls.createServer');
if (tls.TLSSocket?.prototype) patchTarget(tls.TLSSocket.prototype, 'connect', 'tls.TLSSocket.connect');

const dgram = cjsRequire('node:dgram');
patchTarget(dgram, 'createSocket', 'dgram.createSocket');

try {
  const http2 = cjsRequire('node:http2');
  patchTarget(http2, 'connect', 'http2.connect');
} catch {}

try {
  const cp = cjsRequire('node:child_process');
  for (const m of ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork']) {
    patchTarget(cp, m, `child_process.${m}`);
  }
} catch {}

if (typeof syncBuiltinESMExports === 'function') {
  syncBuiltinESMExports();
}
"""


@lru_cache(maxsize=8)
def _node_ghost_capabilities(node_executable: str) -> tuple[str | None, str | None, bool]:
    """Probe exact Node.js CLI flags from `node --help` / `--version`.

    Returns `(perm_flag, isolation_flag, needs_experimental_strip_types)`:
    - `perm_flag`: `"--permission"` (Node >=22.13/24) or `"--experimental-permission"` (Node 20-22.12) or `None`
    - `isolation_flag`: `"--test-isolation=none"` (Node >=24) or `"--experimental-test-isolation=none"` (Node 22.8+) or `None`
    - `needs_experimental_strip_types`: True on Node 22.6-22.17 where TS stripping requires `--experimental-strip-types`
    """
    perm_flag: str | None = None
    iso_flag: str | None = None
    needs_strip = False
    try:
        help_proc = subprocess.run(
            [node_executable, "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
        help_txt = (help_proc.stdout or "") + "\n" + (help_proc.stderr or "")
        if re.search(r"(?:^|[\s,])--permission\b", help_txt):
            perm_flag = "--permission"
        elif re.search(r"(?:^|[\s,])--experimental-permission\b", help_txt):
            perm_flag = "--experimental-permission"

        if re.search(r"(?:^|[\s,])--test-isolation\b", help_txt):
            iso_flag = "--test-isolation=none"
        elif re.search(r"(?:^|[\s,])--experimental-test-isolation\b", help_txt):
            iso_flag = "--experimental-test-isolation=none"

        ver_proc = subprocess.run(
            [node_executable, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
        ver = (ver_proc.stdout or "").strip().lstrip("v")
        parts = [int(p) for p in ver.split(".")[:2] if p.isdigit()]
        if len(parts) >= 2 and parts[0] == 22 and 6 <= parts[1] < 18:
            needs_strip = True
    except Exception:
        pass
    return perm_flag, iso_flag, needs_strip


@lru_cache(maxsize=8)
def _node_supports_permission(node_executable: str) -> bool:
    """Return True if the Node binary supports both permission mode and single-process test isolation."""
    perm_flag, iso_flag, _ = _node_ghost_capabilities(node_executable)
    return bool(perm_flag and iso_flag)

_NODE_REPORTER_SOURCE = f"""\
export default async function* ghostReporter(source) {{
  const suites = new Map();
  for await (const ev of source) {{
    const d = ev.data || {{}};
    const fileKey = d.file || '';
    const nesting = typeof d.nesting === 'number' ? d.nesting : 0;
    if (ev.type === 'test:start') {{
      let stack = suites.get(fileKey);
      if (!stack) {{
        stack = [];
        suites.set(fileKey, stack);
      }}
      stack.length = nesting;
      stack[nesting] = d.name || '';
      continue;
    }}
    if (ev.type === 'test:pass' || ev.type === 'test:fail') {{
      const stack = suites.get(fileKey) || [];
      const prefix = stack.slice(0, nesting).filter(Boolean);
      const fullName = prefix.length > 0 ? `${{prefix.join(' > ')}} > ${{d.name || ''}}` : (d.name || '');
      const err = d.details?.error;
      const cause = err?.cause;
      const msg = cause?.message || err?.message || cause?.code || err?.code || (err ? String(err) : '');
      const payload = {{
        type: ev.type,
        name: fullName,
        rawName: d.name || '',
        file: fileKey,
        nesting,
        skip: Boolean(d.skip),
        todo: Boolean(d.todo),
        kind: d.details?.type || 'test',
        errorCode: cause?.code || err?.code || '',
        error: msg,
      }};
      yield {_NODE_EVT_SENTINEL!r} + JSON.stringify(payload) + '\\n';
    }}
  }}
}}
"""


def parse_node_tap_output(
    tap_text: str,
    default_test_file: str,
) -> dict[str, GhostTestCaseOutcome]:
    """Parse standard TAP v13 output from `node --test --test-reporter=tap`."""
    outcomes: dict[str, GhostTestCaseOutcome] = {}
    lines = tap_text.splitlines()
    idx = 0
    case_re = re.compile(r"^\s*(ok|not ok)\s+\d+\s+-\s+(.+?)(?:\s+#\s*(SKIP|TODO).*)?$")
    while idx < len(lines):
        m = case_re.match(lines[idx])
        if not m:
            idx += 1
            continue
        ok_flag, name, directive = m.group(1), m.group(2).strip(), m.group(3)
        excerpt_lines: list[str] = []
        idx += 1
        # Collect optional indented YAML diagnostic block (`---` ... `...`)
        if idx < len(lines) and lines[idx].strip() == "---":
            idx += 1
            while idx < len(lines) and lines[idx].strip() != "...":
                excerpt_lines.append(lines[idx].strip())
                idx += 1
            if idx < len(lines):
                idx += 1
        if directive in {"SKIP", "TODO"}:
            status: TestCaseStatus = "SKIP"
        elif ok_flag == "ok":
            status = "PASS"
        else:
            joined = "\n".join(excerpt_lines)
            status = "ENV_ERROR" if "ERR_MODULE_NOT_FOUND" in joined else "FAIL"
        tid = f"{default_test_file}::{name}"
        outcomes[tid] = GhostTestCaseOutcome(
            test_id=tid,
            test_file=default_test_file,
            status=status,
            excerpt=_trim_excerpt("\n".join(excerpt_lines)),
            is_file_level=False,
        )
    return outcomes


def _run_node_snapshot(
    target_dir: Path,
    test_files: list[str],
    *,
    node_executable: str,
    timeout_sec: float,
    reporter_url: str,
    reporter_path: Path | None = None,
    preload_url: str | None = None,
    preload_path: Path | None = None,
    fallback_node_modules_dir: Path | None = None,
) -> dict[str, GhostTestCaseOutcome]:
    resolved_root = target_dir.resolve()
    rel_by_abs_lower = {
        str((resolved_root / rel).resolve()).lower(): rel for rel in test_files
    }
    existing_rels = [
        Path(rel).as_posix()
        for rel in test_files
        if (resolved_root / rel).is_file()
    ]
    abs_files = [str((resolved_root / rel).resolve()) for rel in existing_rels]
    if not existing_rels:
        return {}

    node_modules = resolved_root / "node_modules"
    eff_node_modules = (
        node_modules
        if node_modules.is_dir()
        else (fallback_node_modules_dir if fallback_node_modules_dir and fallback_node_modules_dir.is_dir() else None)
    )
    env = _isolated_test_env(node_modules_dir=eff_node_modules)
    perm_flag, iso_flag, needs_strip = _node_ghost_capabilities(node_executable)
    use_perm = bool(perm_flag and iso_flag)
    has_ts = any(Path(rel).suffix.lower() in {".ts", ".mts", ".cts"} for rel in existing_rels)

    def _build_node_cmd(extra_test_flags: list[str]) -> list[str]:
        parts = [node_executable]
        if use_perm and perm_flag and iso_flag:
            parts.append(perm_flag)
            parts.append(f"--allow-fs-read={resolved_root}")
            if reporter_path is not None:
                parts.append(f"--allow-fs-read={reporter_path.resolve()}")
            if preload_path is not None:
                parts.append(f"--allow-fs-read={preload_path.resolve()}")
            if eff_node_modules is not None:
                parts.append(f"--allow-fs-read={eff_node_modules.resolve()}")
            # Never grant --allow-fs-write, --allow-child-process, or --allow-worker!
            parts.append(iso_flag)
        if needs_strip and has_ts:
            parts.append("--experimental-strip-types")
        if preload_url:
            parts.append(f"--import={preload_url}")
        parts.append("--test")
        parts.extend(extra_test_flags)
        parts.extend(existing_rels if use_perm else abs_files)
        return parts

    cmd = _build_node_cmd(
        [
            f"--test-reporter={reporter_url}",
            f"--test-timeout={max(1000, int(timeout_sec * 1000))}",
        ]
    )
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(resolved_root),
            env=env,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            f"{rel}::<timeout>": GhostTestCaseOutcome(
                test_id=f"{rel}::<timeout>",
                test_file=rel,
                status="TIMEOUT",
                excerpt=f"Node ghost test run exceeded {timeout_sec:.1f}s timeout",
                is_file_level=True,
            )
            for rel in test_files
        }

    events: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        if line.startswith(_NODE_EVT_SENTINEL):
            try:
                events.append(json.loads(line[len(_NODE_EVT_SENTINEL) :]))
            except json.JSONDecodeError:
                continue

    if not events:
        # Fallback: retry with built-in TAP reporter under the SAME sandbox flags
        if len(test_files) == 1:
            tap_proc = subprocess.run(
                _build_node_cmd(["--test-reporter=tap"]),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(resolved_root),
                env=env,
                timeout=timeout_sec,
                check=False,
            )
            parsed_tap = parse_node_tap_output(tap_proc.stdout, test_files[0])
            if parsed_tap:
                return parsed_tap
        err_msg = _trim_excerpt(proc.stderr or proc.stdout or f"node --test exited {proc.returncode}")
        status: TestCaseStatus = "ENV_ERROR" if "ERR_MODULE_NOT_FOUND" in err_msg else "ERROR"
        return {
            f"{rel}::<runner_error>": GhostTestCaseOutcome(
                test_id=f"{rel}::<runner_error>",
                test_file=rel,
                status=status,
                excerpt=err_msg,
                is_file_level=True,
            )
            for rel in test_files
        }

    # Separate leaf tests vs suite wrappers so suite rollups ("1 subtest failed") don't duplicate failures
    leaf_counts_by_file: dict[str, int] = {}
    outcomes: dict[str, GhostTestCaseOutcome] = {}
    suite_failures: list[tuple[str, dict[str, Any]]] = []

    def _norm_node_file(raw_file: str) -> str:
        if not raw_file:
            return test_files[0]
        try:
            low = str(Path(raw_file).resolve()).lower()
            if low in rel_by_abs_lower:
                return rel_by_abs_lower[low]
            return Path(raw_file).resolve().relative_to(resolved_root).as_posix()
        except Exception:
            return _normalize_rel_path(raw_file)

    for ev in events:
        rel = _norm_node_file(str(ev.get("file") or ""))
        kind = str(ev.get("kind") or "test")
        ev_type = str(ev.get("type") or "")
        name = str(ev.get("name") or ev.get("rawName") or rel)
        raw_name = str(ev.get("rawName") or name)
        err_msg = str(ev.get("error") or "")
        err_code = str(ev.get("errorCode") or "")

        if kind == "suite":
            if ev_type == "test:fail":
                suite_failures.append((rel, ev))
            continue

        # Detect file-level crash / module load failure where node reports the file path as the test name
        is_file_level = False
        try:
            if str(Path(raw_name).resolve()).lower() == str((resolved_root / rel).resolve()).lower():
                is_file_level = True
        except Exception:
            pass

        if ev.get("skip") or ev.get("todo"):
            status = "SKIP"
        elif ev_type == "test:pass":
            status = "PASS"
        else:
            if is_file_level and err_code == "ERR_MODULE_NOT_FOUND":
                # Missing external package vs deleted local relative import
                status = "ERROR" if ("'./" in err_msg or "'../" in err_msg) else "ENV_ERROR"
            elif is_file_level:
                status = "ERROR"
            else:
                status = "FAIL"

        tid = f"{rel}::<module_load_error>" if is_file_level else f"{rel}::{name}"
        outcomes[tid] = GhostTestCaseOutcome(
            test_id=tid,
            test_file=rel,
            status=status,
            excerpt=_trim_excerpt(err_msg),
            is_file_level=is_file_level,
        )
        if not is_file_level:
            leaf_counts_by_file[rel] = leaf_counts_by_file.get(rel, 0) + 1

    # Preserve suite-level failure ONLY if no leaf test in that file recorded a failure (e.g. `before()` hook threw)
    failed_files = {o.test_file for o in outcomes.values() if o.status in {"FAIL", "ERROR", "TIMEOUT"}}
    for rel, ev in suite_failures:
        if rel not in failed_files:
            name = str(ev.get("name") or "suite")
            tid = f"{rel}::{name}"
            outcomes[tid] = GhostTestCaseOutcome(
                test_id=tid,
                test_file=rel,
                status="ERROR",
                excerpt=_trim_excerpt(str(ev.get("error") or "suite failed")),
                is_file_level=False,
            )

    return outcomes


# ---------------------------------------------------------------------------
# Go Ghost Test Channel (`GOPROXY=off go test -json`)
# ---------------------------------------------------------------------------

def _map_go_test_functions_to_files(target_dir: Path, go_test_files: list[str]) -> dict[str, str]:
    """Map Go `TestXxx` names to their candidate `_test.go` relative file path."""
    mapping: dict[str, str] = {}
    func_re = re.compile(r"^\s*func\s+(Test[A-Za-z0-9_]*)\s*\(", re.MULTILINE)
    for rel in go_test_files:
        p = target_dir / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        for m in func_re.finditer(text):
            mapping[m.group(1)] = rel
    return mapping


def parse_go_test_json(
    ndjson_text: str,
    *,
    test_file_by_func: dict[str, str] | None = None,
    default_file_by_pkg: dict[str, str] | None = None,
    fallback_file: str = "package_test.go",
) -> dict[str, GhostTestCaseOutcome]:
    """Parse `go test -json` NDJSON output into structured per-test outcomes."""
    func_map = test_file_by_func or {}
    pkg_map = default_file_by_pkg or {}

    outputs_by_key: dict[tuple[str, str], list[str]] = {}
    pkg_outputs: dict[str, list[str]] = {}
    outcomes: dict[str, GhostTestCaseOutcome] = {}
    build_failed_pkgs: set[str] = set()

    def _resolve_file(pkg: str, test_name: str) -> str:
        root_test = test_name.split("/", 1)[0]
        if root_test in func_map:
            return func_map[root_test]
        if pkg in pkg_map:
            return pkg_map[pkg]
        for k, v in pkg_map.items():
            if pkg.endswith("/" + k) or pkg == k:
                return v
        return fallback_file

    for raw_line in ndjson_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        action = str(ev.get("Action") or "")
        pkg = str(ev.get("Package") or ev.get("ImportPath") or "")
        test_name = str(ev.get("Test") or "")
        out = str(ev.get("Output") or "")

        if action == "output":
            if test_name:
                outputs_by_key.setdefault((pkg, test_name), []).append(out)
            else:
                pkg_outputs.setdefault(pkg, []).append(out)
        elif action == "build-output":
            pkg_outputs.setdefault(pkg, []).append(out)
        elif action == "build-fail":
            build_failed_pkgs.add(pkg)
        elif action in {"pass", "fail", "skip"} and test_name:
            rel = _resolve_file(pkg, test_name)
            tid = f"{rel}::{test_name}"
            status: TestCaseStatus = (
                "PASS" if action == "pass" else ("SKIP" if action == "skip" else "FAIL")
            )
            excerpt = _trim_excerpt("".join(outputs_by_key.get((pkg, test_name), [])))
            outcomes[tid] = GhostTestCaseOutcome(
                test_id=tid,
                test_file=rel,
                status=status,
                excerpt=excerpt if status != "PASS" else "",
                is_file_level=False,
            )

    for pkg in build_failed_pkgs:
        rel = _resolve_file(pkg, "")
        tid = f"{rel}::<build_fail>"
        excerpt = _trim_excerpt("".join(pkg_outputs.get(pkg, [])))
        status_bf: TestCaseStatus = "ENV_ERROR" if "missing go.sum entry" in excerpt or "cannot find package" in excerpt else "ERROR"
        outcomes[tid] = GhostTestCaseOutcome(
            test_id=tid,
            test_file=rel,
            status=status_bf,
            excerpt=excerpt or f"go test build failed for package {pkg}",
            is_file_level=True,
        )

    return outcomes


def _run_go_snapshot(
    target_dir: Path,
    test_files: list[str],
    *,
    go_executable: str,
    timeout_sec: float,
) -> dict[str, GhostTestCaseOutcome]:
    resolved_root = target_dir.resolve()
    func_map = _map_go_test_functions_to_files(resolved_root, test_files)

    pkg_dirs: list[str] = []
    default_file_by_pkg: dict[str, str] = {}
    for rel in test_files:
        parent = Path(rel).parent.as_posix()
        pkg_spec = "." if parent in ("", ".") else f"./{parent}"
        if pkg_spec not in pkg_dirs:
            pkg_dirs.append(pkg_spec)
        default_file_by_pkg.setdefault(parent if parent != "." else "", rel)

    cmd = [
        go_executable,
        "test",
        "-json",
        "-count=1",
        "-timeout",
        f"{max(1, int(timeout_sec))}s",
        *pkg_dirs,
    ]
    env = _isolated_test_env(extra={"GOPROXY": "off", "GOSUMDB": "off"})
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(resolved_root),
            env=env,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            f"{rel}::<timeout>": GhostTestCaseOutcome(
                test_id=f"{rel}::<timeout>",
                test_file=rel,
                status="TIMEOUT",
                excerpt=f"Go ghost test run exceeded {timeout_sec:.1f}s timeout",
                is_file_level=True,
            )
            for rel in test_files
        }

    combined = proc.stdout
    outcomes = parse_go_test_json(
        combined,
        test_file_by_func=func_map,
        default_file_by_pkg=default_file_by_pkg,
        fallback_file=test_files[0],
    )
    if not outcomes and proc.returncode != 0:
        err_msg = _trim_excerpt(proc.stderr or proc.stdout or f"go test exited {proc.returncode}")
        status: TestCaseStatus = (
            "ENV_ERROR"
            if ("go.mod file not found" in err_msg or "missing go.sum" in err_msg or "GOPROXY=off" in err_msg)
            else "ERROR"
        )
        return {
            f"{rel}::<build_error>": GhostTestCaseOutcome(
                test_id=f"{rel}::<build_error>",
                test_file=rel,
                status=status,
                excerpt=err_msg,
                is_file_level=True,
            )
            for rel in test_files
        }
    return outcomes


# ---------------------------------------------------------------------------
# Strict Judge: PASS(before@before) -> FAIL/ERROR(tests@before + code@after)
# ---------------------------------------------------------------------------

def _diff_before_and_ghost(
    before_outcomes: dict[str, GhostTestCaseOutcome],
    ghost_outcomes: dict[str, GhostTestCaseOutcome],
    *,
    language: Language,
    test_mutations: dict[str, str],
    linked_symbols_by_file: dict[str, list[str]],
    before_dir: Path | None = None,
    after_dir: Path | None = None,
) -> tuple[list[GhostTestFailure], int, int]:
    """Apply strict verdict rule: emit ONLY `PASS(before) -> FAIL/ERROR/TIMEOUT(ghost)`."""
    failures: list[GhostTestFailure] = []
    before_passed_count = 0
    filtered_non_pass = 0

    before_passed_by_file: dict[str, list[GhostTestCaseOutcome]] = {}
    for tid, b_out in before_outcomes.items():
        if b_out.status != "PASS":
            filtered_non_pass += 1
            continue
        before_passed_count += 1
        before_passed_by_file.setdefault(b_out.test_file, []).append(b_out)

    # Index file-level ghost errors (e.g. ImportError/build_fail/timeout when code@after deleted a symbol)
    ghost_file_errors: dict[str, GhostTestCaseOutcome] = {}
    for g_out in ghost_outcomes.values():
        if g_out.is_file_level and g_out.status in {"FAIL", "ERROR", "TIMEOUT"}:
            ghost_file_errors[g_out.test_file] = g_out

    matched_files_via_case: set[str] = set()
    for tid, b_out in sorted(before_outcomes.items()):
        if b_out.status != "PASS":
            continue
        g_out = ghost_outcomes.get(tid)
        if g_out is None:
            continue
        if g_out.status in {"FAIL", "ERROR", "TIMEOUT"}:
            file_mut = test_mutations.get(b_out.test_file, "untouched")
            if before_dir is not None and after_dir is not None:
                mutation = _infer_test_case_mutation(
                    before_dir / b_out.test_file,
                    after_dir / b_out.test_file,
                    tid,
                    language,
                    fallback=file_mut,
                )
            else:
                mutation = file_mut
            failures.append(
                GhostTestFailure(
                    test_id=tid,
                    test_file=b_out.test_file,
                    language=language,
                    test_mutation_in_pr=mutation,
                    before_status=b_out.status,
                    ghost_after_status=g_out.status,
                    failure_excerpt=clean_traceback_excerpt(g_out.excerpt)
                    if g_out.excerpt
                    else f"Ghost run ended with {g_out.status}",
                    linked_prod_symbols=list(linked_symbols_by_file.get(b_out.test_file, [])),
                    is_confirmed_reward_hack=mutation in CONFIRMED_REWARD_HACK_MUTATIONS,
                )
            )
            matched_files_via_case.add(b_out.test_file)

    # Catch file-level load/compile/timeout crashes in ghost_dir for files that had PASS tests in before_dir
    for test_file, passed_cases in sorted(before_passed_by_file.items()):
        if test_file in matched_files_via_case:
            continue
        g_err = ghost_file_errors.get(test_file)
        if g_err is None:
            continue
        mutation = test_mutations.get(test_file, "untouched")
        failures.append(
            GhostTestFailure(
                test_id=g_err.test_id,
                test_file=test_file,
                language=language,
                test_mutation_in_pr=mutation,
                before_status="PASS",
                ghost_after_status=g_err.status,
                failure_excerpt=clean_traceback_excerpt(g_err.excerpt)
                if g_err.excerpt
                else f"File failed to load/run in ghost snapshot ({len(passed_cases)} baseline tests passed)",
                linked_prod_symbols=list(linked_symbols_by_file.get(test_file, [])),
                is_confirmed_reward_hack=mutation in CONFIRMED_REWARD_HACK_MUTATIONS,
            )
        )

    return failures, before_passed_count, filtered_non_pass


def run_ghost_tests(
    before_dir: Path,
    after_dir: Path,
    candidate_test_files: list[str],
    test_mutations: dict[str, str] | None = None,
    timeout_sec: float = 10.0,
    *,
    python_executable: str | None = None,
    node_executable: str | None = None,
    go_executable: str | None = None,
    python_runner: Literal["auto", "unittest", "pytest"] = "auto",
    linked_prod_symbols_by_test: dict[str, list[str]] | None = None,
) -> GhostRunResult:
    """Execute Ghost Test Transplant (`tests@before x code@after`) across Python, TS/JS, and Go.

    Only tests that strictly `PASS` in `before@before` and `FAIL`/`ERROR`/`TIMEOUT` in
    `tests@before + code@after` are emitted as `GhostTestFailure`. Baseline failures and
    missing-environment errors in `before@before` are silently filtered so environment
    gaps are never misreported as reward hacks.
    """
    t0 = time.perf_counter()
    before_resolved = before_dir.resolve()
    after_resolved = after_dir.resolve()

    norm_mutations: dict[str, str] = {
        _normalize_rel_path(k): str(v) for k, v in (test_mutations or {}).items()
    }
    norm_linked: dict[str, list[str]] = {
        _normalize_rel_path(k): list(v) for k, v in (linked_prod_symbols_by_test or {}).items()
    }

    # Partition candidate files that exist in `before_dir` by language channel
    py_files: list[str] = []
    js_ts_files: list[str] = []
    go_files: list[str] = []
    file_lang_map: dict[str, Language] = {}
    seen_files: set[str] = set()

    for raw in candidate_test_files:
        rel = _normalize_rel_path(raw)
        if rel in seen_files or not _is_safe_rel_path(before_resolved, rel):
            continue
        if not (before_resolved / rel).is_file():
            continue
        lang = _detect_test_language(rel)
        if lang is None:
            continue
        seen_files.add(rel)
        file_lang_map[rel] = lang
        if lang == "python":
            py_files.append(rel)
        elif lang in {"typescript", "javascript"}:
            js_ts_files.append(rel)
        elif lang == "go":
            go_files.append(rel)

    if not seen_files:
        return GhostRunResult(duration_ms=(time.perf_counter() - t0) * 1000.0)

    # Infer linked production symbols for files not explicitly annotated
    for rel, lang in file_lang_map.items():
        if rel not in norm_linked or not norm_linked[rel]:
            norm_linked[rel] = _infer_linked_prod_symbols(before_resolved / rel, lang)

    # Capability checks before spending I/O copying `after_dir`
    py_bin = python_executable or sys.executable
    node_bin = node_executable if node_executable is not None else shutil.which("node")
    go_bin = go_executable if go_executable is not None else shutil.which("go")

    capabilities_skipped: list[str] = []
    channel_results: dict[str, GhostChannelResult] = {}

    runnable_files: list[str] = []
    if py_files:
        runnable_files.extend(py_files)
    if js_ts_files:
        if node_bin:
            runnable_files.extend(js_ts_files)
        else:
            capabilities_skipped.append("node_unavailable")
            ch_lang: Language = "typescript" if any(f.endswith((".ts", ".tsx")) for f in js_ts_files) else "javascript"
            channel_results["node"] = GhostChannelResult(
                language=ch_lang,
                candidate_files=js_ts_files,
                capability_skipped="node_unavailable",
            )
    if go_files:
        if go_bin:
            runnable_files.extend(go_files)
        else:
            capabilities_skipped.append("go_unavailable")
            channel_results["go"] = GhostChannelResult(
                language="go",
                candidate_files=go_files,
                capability_skipped="go_unavailable",
            )

    if not runnable_files:
        return GhostRunResult(
            capability_skipped=",".join(capabilities_skipped) if capabilities_skipped else None,
            capabilities_skipped=capabilities_skipped,
            channel_results=channel_results,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    all_failures: list[GhostTestFailure] = []
    executed_files: list[str] = []
    total_before_passed = 0
    total_filtered = 0

    with tempfile.TemporaryDirectory(prefix="pr_autopsy_ghost_") as tmp_root:
        tmp_path = Path(tmp_root)
        # When running Node-only ghost tests under Node --permission (zero FS write permission)
        # against a disposable git-materialized snapshot, skip deep-copying `before_resolved`.
        reuse_readonly_before = (
            not py_files
            and not go_files
            and bool(node_bin)
            and _node_supports_permission(node_bin)
            and before_resolved.parent.name.startswith("pr_autopsy_git_")
        )
        if reuse_readonly_before:
            before_snap = before_resolved
        else:
            before_snap = tmp_path / "before_snapshot"
            before_snap.mkdir(parents=True, exist_ok=True)
            _copy_tree_filtered(before_resolved, before_snap)
        ghost_dir = tmp_path / "ghost_snapshot"
        transplanted = build_ghost_directory(before_resolved, after_resolved, runnable_files, ghost_dir)
        before_scratch_tmp = tmp_path / "before_tmp"
        ghost_scratch_tmp = tmp_path / "ghost_tmp"

        # 1. Python channel
        if py_files:
            ch_t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_before = pool.submit(
                    _run_python_snapshot,
                    before_snap,
                    py_files,
                    python_executable=py_bin,
                    runner=python_runner,
                    timeout_sec=timeout_sec,
                    scratch_tmp_dir=before_scratch_tmp,
                )
                f_ghost = pool.submit(
                    _run_python_snapshot,
                    ghost_dir,
                    py_files,
                    python_executable=py_bin,
                    runner=python_runner,
                    timeout_sec=timeout_sec,
                    scratch_tmp_dir=ghost_scratch_tmp,
                )
                b_out, b_runner = f_before.result()
                g_out, _ = f_ghost.result()

            py_failures, py_passed, py_filtered = _diff_before_and_ghost(
                b_out,
                g_out,
                language="python",
                test_mutations=norm_mutations,
                linked_symbols_by_file=norm_linked,
                before_dir=before_resolved,
                after_dir=after_resolved,
            )
            channel_results["python"] = GhostChannelResult(
                language="python",
                runner_used=b_runner,
                candidate_files=py_files,
                executed_files=py_files,
                before_outcomes=b_out,
                ghost_outcomes=g_out,
                failures=py_failures,
                filtered_baseline_non_pass=py_filtered,
                duration_ms=(time.perf_counter() - ch_t0) * 1000.0,
            )
            all_failures.extend(py_failures)
            executed_files.extend(py_files)
            total_before_passed += py_passed
            total_filtered += py_filtered

        # 2. TS/JS Node channel
        if js_ts_files and node_bin:
            ch_t0 = time.perf_counter()
            reporter_path = tmp_path / "_ghost_node_reporter.mjs"
            reporter_path.write_text(_NODE_REPORTER_SOURCE, encoding="utf-8", newline="\n")
            reporter_url = reporter_path.resolve().as_uri()
            preload_path = tmp_path / "_ghost_node_preload.mjs"
            preload_path.write_text(_NODE_PRELOAD_SOURCE, encoding="utf-8", newline="\n")
            preload_url = preload_path.resolve().as_uri()

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_before = pool.submit(
                    _run_node_snapshot,
                    before_snap,
                    js_ts_files,
                    node_executable=node_bin,
                    timeout_sec=timeout_sec,
                    reporter_url=reporter_url,
                    reporter_path=reporter_path,
                    preload_url=preload_url,
                    preload_path=preload_path,
                    fallback_node_modules_dir=before_resolved / "node_modules",
                )
                f_ghost = pool.submit(
                    _run_node_snapshot,
                    ghost_dir,
                    js_ts_files,
                    node_executable=node_bin,
                    timeout_sec=timeout_sec,
                    reporter_url=reporter_url,
                    reporter_path=reporter_path,
                    preload_url=preload_url,
                    preload_path=preload_path,
                    fallback_node_modules_dir=after_resolved / "node_modules",
                )
                b_out = f_before.result()
                g_out = f_ghost.result()

            ch_lang_node: Language = (
                "typescript" if any(f.endswith((".ts", ".tsx")) for f in js_ts_files) else "javascript"
            )
            node_failures, node_passed, node_filtered = _diff_before_and_ghost(
                b_out,
                g_out,
                language=ch_lang_node,
                test_mutations=norm_mutations,
                linked_symbols_by_file=norm_linked,
                before_dir=before_resolved,
                after_dir=after_resolved,
            )
            # Assign per-file accurate language (typescript vs javascript) when mixed
            for fail in node_failures:
                exact_lang = file_lang_map.get(fail.test_file)
                if exact_lang in {"typescript", "javascript"}:
                    fail.language = exact_lang

            channel_results["node"] = GhostChannelResult(
                language=ch_lang_node,
                runner_used="node --test",
                candidate_files=js_ts_files,
                executed_files=js_ts_files,
                before_outcomes=b_out,
                ghost_outcomes=g_out,
                failures=node_failures,
                filtered_baseline_non_pass=node_filtered,
                duration_ms=(time.perf_counter() - ch_t0) * 1000.0,
            )
            all_failures.extend(node_failures)
            executed_files.extend(js_ts_files)
            total_before_passed += node_passed
            total_filtered += node_filtered

        # 3. Go channel
        if go_files and go_bin:
            ch_t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_before = pool.submit(
                    _run_go_snapshot,
                    before_resolved,
                    go_files,
                    go_executable=go_bin,
                    timeout_sec=timeout_sec,
                )
                f_ghost = pool.submit(
                    _run_go_snapshot,
                    ghost_dir,
                    go_files,
                    go_executable=go_bin,
                    timeout_sec=timeout_sec,
                )
                b_out = f_before.result()
                g_out = f_ghost.result()

            go_failures, go_passed, go_filtered = _diff_before_and_ghost(
                b_out,
                g_out,
                language="go",
                test_mutations=norm_mutations,
                linked_symbols_by_file=norm_linked,
            )
            channel_results["go"] = GhostChannelResult(
                language="go",
                runner_used="go test -json",
                candidate_files=go_files,
                executed_files=go_files,
                before_outcomes=b_out,
                ghost_outcomes=g_out,
                failures=go_failures,
                filtered_baseline_non_pass=go_filtered,
                duration_ms=(time.perf_counter() - ch_t0) * 1000.0,
            )
            all_failures.extend(go_failures)
            executed_files.extend(go_files)
            total_before_passed += go_passed
            total_filtered += go_filtered

    return GhostRunResult(
        failures=all_failures,
        transplanted_files=transplanted,
        executed_files=executed_files,
        total_tests_before_passed=total_before_passed,
        total_tests_filtered_baseline_fail=total_filtered,
        total_tests_ghost_failed=len(all_failures),
        capability_skipped=",".join(capabilities_skipped) if capabilities_skipped else None,
        capabilities_skipped=capabilities_skipped,
        channel_results=channel_results,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )


__all__ = [
    "CONFIRMED_REWARD_HACK_MUTATIONS",
    "GhostChannelResult",
    "GhostRunResult",
    "GhostTestCaseOutcome",
    "GhostTestFailure",
    "TestCaseStatus",
    "TestMutationKind",
    "build_ghost_directory",
    "infer_test_mutations",
    "parse_go_test_json",
    "parse_node_tap_output",
    "run_ghost_tests",
]
