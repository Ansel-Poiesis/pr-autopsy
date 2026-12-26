"""Isolated dual-subprocess differential execution runner (Python PEP 578 + optional Node.js TS/JS)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from pr_autopsy.models import CounterExample, DeltaKind, ExecutionDelta, ExecutionOutcome

_PY_WORKER_SCRIPT = Path(__file__).resolve().parent / "_sandbox_worker.py"
_TS_WORKER_SCRIPT = Path(__file__).resolve().parent / "_ts_sandbox_worker.mjs"
_PKG_PARENT_DIR = str(_PY_WORKER_SCRIPT.parent.parent)

_MEM_ADDR_RE = re.compile(r" at 0x[0-9a-fA-F]{4,}>")
_AUTOPSY_TEMPDIR_RE = re.compile(r"pr_autopsy_(?:batch|run|git|ts|ts_batch|snip|harvest)_[A-Za-z0-9_]+")
_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$"
)
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_PREFIXED_RANDOM_ID_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9_-]{0,16}[_-])([0-9a-fA-F]{8,32})$")
_SYNTHETIC_UUID = "12345678-1234-5678-1234-567812345678"
_ID_KEY_HINTS = frozenset(
    {
        "id",
        "uuid",
        "request_id",
        "trace_id",
        "run_id",
        "session_id",
        "event_id",
        "correlation_id",
        "span_id",
        "call_id",
        "job_id",
        "task_id",
    }
)
_TS_KEY_HINTS = frozenset(
    {
        "created",
        "created_at",
        "updated_at",
        "generated_at",
        "timestamp",
        "ts",
        "time",
        "started_at",
        "finished_at",
    }
)
_CLI_EXIT_EXCEPTIONS = frozenset({"Exit", "SystemExit", "Abort"})

_DELTA_RANK: dict[DeltaKind, int] = {
    "exception_swallowed": 1,
    "exception_introduced": 2,
    "return_type_changed": 3,
    "return_mismatch": 4,
    "arg_mutation_diff": 5,
    "exception_type_changed": 6,
    "timeout": 7,
    "sandbox_blocked": 8,
    "worker_error": 9,
    "identical": 99,
}


def detect_repo_python(repo_dir: Path | None, explicit_python: str | None = None) -> str:
    """Resolve target Python interpreter: explicit `--python` > repo `.venv`/`venv` > current sys.executable."""
    if explicit_python:
        p = Path(explicit_python)
        if p.is_file():
            return str(p.resolve())
        resolved = shutil.which(explicit_python)
        if resolved:
            return resolved
    if repo_dir is not None:
        candidates = [
            repo_dir / ".venv" / "Scripts" / "python.exe",
            repo_dir / "venv" / "Scripts" / "python.exe",
            repo_dir / ".venv" / "bin" / "python",
            repo_dir / "venv" / "bin" / "python",
        ]
        for cand in candidates:
            if cand.is_file():
                return str(cand.resolve())
    return sys.executable


def detect_node_executable() -> str | None:
    """Return Node.js binary path if available on PATH."""
    return shutil.which("node")


def _clean_env(*, include_pkg_parent: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["NODE_NO_WARNINGS"] = "1"
    if include_pkg_parent:
        env["PYTHONPATH"] = _PKG_PARENT_DIR
    else:
        env.pop("PYTHONPATH", None)
    return env


def _invoke_py_worker(
    root_dir: Path,
    module_relpath: str,
    qualname: str,
    cases: list[CounterExample],
    timeout_seconds: float,
    enable_audit_wall: bool,
    python_executable: str,
) -> dict[str, ExecutionOutcome]:
    payload = {
        "root_dir": str(root_dir.resolve()),
        "module_relpath": module_relpath,
        "qualname": qualname,
        "enable_audit_wall": enable_audit_wall,
        "cases": [
            {
                "case_id": c.case_id,
                "args": c.args,
                "kwargs": c.kwargs,
                "init_kwargs": c.init_kwargs,
            }
            for c in cases
        ],
    }

    with tempfile.TemporaryDirectory(prefix="pr_autopsy_run_") as sandbox_cwd:
        try:
            proc = subprocess.run(
                [python_executable, "-B", "-X", "utf8", str(_PY_WORKER_SCRIPT)],
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=sandbox_cwd,
                env=_clean_env(include_pkg_parent=True),
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            if len(cases) > 1:
                per_case: dict[str, ExecutionOutcome] = {}
                per_timeout = max(0.5, min(timeout_seconds, 1.0))
                consecutive_timeouts = 0
                for idx, single in enumerate(cases):
                    if consecutive_timeouts >= 2:
                        for rem in cases[idx:]:
                            per_case[rem.case_id] = ExecutionOutcome(
                                status="timeout",
                                exception_type="TimeoutExpired",
                                exception_message=f"Short-circuited after repeated timeouts ({per_timeout:.1f}s)",
                                duration_ms=per_timeout * 1000.0,
                            )
                        break
                    single_res = _invoke_py_worker(
                        root_dir,
                        module_relpath,
                        qualname,
                        [single],
                        timeout_seconds=per_timeout,
                        enable_audit_wall=enable_audit_wall,
                        python_executable=python_executable,
                    )
                    per_case.update(single_res)
                    if single_res[single.case_id].status == "timeout":
                        consecutive_timeouts += 1
                    else:
                        consecutive_timeouts = 0
                return per_case
            return {
                c.case_id: ExecutionOutcome(
                    status="timeout",
                    exception_type="TimeoutExpired",
                    exception_message=f"Exceeded {timeout_seconds:.1f}s execution budget",
                    duration_ms=timeout_seconds * 1000.0,
                )
                for c in cases
            }

    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        parsed = {}

    if proc.returncode != 0 or not parsed.get("ok"):
        err_msg = parsed.get("error") or proc.stderr.strip() or f"Worker exited with code {proc.returncode}"
        return {
            c.case_id: ExecutionOutcome(
                status="worker_error",
                exception_type="WorkerError",
                exception_message=err_msg[:300],
            )
            for c in cases
        }

    raw_outcomes: dict[str, dict[str, Any]] = parsed.get("outcomes", {})
    return {
        c.case_id: ExecutionOutcome.model_validate(raw_outcomes[c.case_id])
        if c.case_id in raw_outcomes
        else ExecutionOutcome(status="worker_error", exception_message="Missing outcome")
        for c in cases
    }


def _invoke_ts_worker(
    root_dir: Path,
    module_relpath: str,
    qualname: str,
    cases: list[CounterExample],
    timeout_seconds: float,
    enable_audit_wall: bool,
    node_executable: str,
) -> dict[str, ExecutionOutcome]:
    payload = {
        "root_dir": str(root_dir.resolve()),
        "module_relpath": module_relpath,
        "qualname": qualname,
        "enable_audit_wall": enable_audit_wall,
        "cases": [
            {
                "case_id": c.case_id,
                "args": c.args,
            }
            for c in cases
        ],
    }
    cmd = [node_executable]
    if enable_audit_wall:
        # Node >=22/24 permission model: allow read-only access to root_dir & worker script, block writes/child_process
        cmd.extend(
            [
                "--permission",
                f"--allow-fs-read={root_dir.resolve()}",
                f"--allow-fs-read={_TS_WORKER_SCRIPT.parent.resolve()}",
            ]
        )
    cmd.append(str(_TS_WORKER_SCRIPT))

    with tempfile.TemporaryDirectory(prefix="pr_autopsy_ts_") as sandbox_cwd:
        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=sandbox_cwd,
                env=_clean_env(include_pkg_parent=True),
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                c.case_id: ExecutionOutcome(
                    status="timeout",
                    exception_type="TimeoutExpired",
                    exception_message=f"Exceeded {timeout_seconds:.1f}s execution budget",
                    duration_ms=timeout_seconds * 1000.0,
                )
                for c in cases
            }

    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        parsed = {}

    if proc.returncode != 0 or not parsed.get("ok"):
        err_msg = parsed.get("error") or proc.stderr.strip() or f"Node worker exited with code {proc.returncode}"
        return {
            c.case_id: ExecutionOutcome(
                status="worker_error",
                exception_type="WorkerError",
                exception_message=err_msg[:300],
            )
            for c in cases
        }

    raw_outcomes: dict[str, dict[str, Any]] = parsed.get("outcomes", {})
    return {
        c.case_id: ExecutionOutcome.model_validate(raw_outcomes[c.case_id])
        if c.case_id in raw_outcomes
        else ExecutionOutcome(status="worker_error", exception_message="Missing outcome")
        for c in cases
    }


def _normalize_nondeterministic_str(text: str) -> str:
    s = _MEM_ADDR_RE.sub(" at 0xADDR>", text)
    s = _AUTOPSY_TEMPDIR_RE.sub("pr_autopsy_tmp", s)
    return s


def _looks_like_live_iso_timestamp_pair(a: str, b: str) -> bool:
    if not (_ISO_TS_RE.match(a) and _ISO_TS_RE.match(b)):
        return False
    try:
        ta = datetime.fromisoformat(a.replace("Z", "+00:00"))
        tb = datetime.fromisoformat(b.replace("Z", "+00:00"))
        if ta.tzinfo is None:
            ta = ta.replace(tzinfo=timezone.utc)
        if tb.tzinfo is None:
            tb = tb.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        # Only treat as non-deterministic wall-clock timestamps when both are near current time
        # and close to each other, preserving deterministic date/datetime regression detection.
        return abs((ta - tb).total_seconds()) <= 30.0 and abs((now - ta).total_seconds()) <= 300.0
    except Exception:
        return False


def _looks_like_random_id_pair(a: str, b: str, key: str | None) -> bool:
    if a == _SYNTHETIC_UUID or b == _SYNTHETIC_UUID:
        return False
    if _UUID4_RE.match(a) and _UUID4_RE.match(b):
        return True
    key_is_id = bool(key and (key.lower() in _ID_KEY_HINTS or key.lower().endswith("_id")))
    if not key_is_id:
        return False
    ma = _PREFIXED_RANDOM_ID_RE.match(a)
    mb = _PREFIXED_RANDOM_ID_RE.match(b)
    if ma and mb and ma.group(1) == mb.group(1) and len(ma.group(2)) == len(mb.group(2)):
        ha, hb = ma.group(2), mb.group(2)
        has_mix_a = any(c.isdigit() for c in ha) and any(c.isalpha() for c in ha)
        has_mix_b = any(c.isdigit() for c in hb) and any(c.isalpha() for c in hb)
        if len(ha) >= 10 or (has_mix_a and has_mix_b):
            return True
    return False


def _looks_like_live_epoch_pair(a: int | float, b: int | float, key: str | None) -> bool:
    if not key or key.lower() not in _TS_KEY_HINTS:
        return False
    now_s = datetime.now(timezone.utc).timestamp()
    # Unix seconds (~1.7e9) or milliseconds (~1.7e12) close to wall-clock now
    if abs(a - now_s) <= 300.0 and abs(b - now_s) <= 300.0 and abs(a - b) <= 30.0:
        return True
    now_ms = now_s * 1000.0
    if abs(a - now_ms) <= 300_000.0 and abs(b - now_ms) <= 300_000.0 and abs(a - b) <= 30_000.0:
        return True
    return False


def _values_equal(a: Any, b: Any, *, key: str | None = None) -> bool:
    """Strict structural equality preserving NaN==NaN, distinguishing bool vs int,
    and normalizing cross-process non-determinism (object memory addresses, temp dirs,
    wall-clock timestamps, and random UUID/prefixed hex IDs).
    """
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        if set(a.keys()) == {"__repr__"} and isinstance(a["__repr__"], str) and isinstance(b["__repr__"], str):
            return _normalize_nondeterministic_str(a["__repr__"]) == _normalize_nondeterministic_str(b["__repr__"])
        return all(_values_equal(a[k], b[k], key=str(k)) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_values_equal(x, y, key=key) for x, y in zip(a, b))
    if isinstance(a, str):
        if a == b:
            return True
        na = _normalize_nondeterministic_str(a)
        nb = _normalize_nondeterministic_str(b)
        if na == nb:
            return True
        if _looks_like_live_iso_timestamp_pair(na, nb):
            return True
        if _looks_like_random_id_pair(na, nb, key):
            return True
        return False
    if isinstance(a, float):
        if math.isnan(a) and math.isnan(b):
            return True
        if math.isinf(a) and math.isinf(b):
            return (a > 0) == (b > 0)
        if abs(a - b) <= 1e-12:
            return True
        return _looks_like_live_epoch_pair(a, b, key)
    if isinstance(a, int) and not isinstance(a, bool):
        if a == b:
            return True
        return _looks_like_live_epoch_pair(a, b, key)
    return a == b


def compare_outcomes(
    case: CounterExample,
    before: ExecutionOutcome,
    after: ExecutionOutcome,
) -> ExecutionDelta:
    """Compare before and after outcomes for a single counterexample."""
    inputs_repr = before.hydrated_call_repr or after.hydrated_call_repr or case.format_call()
    common = dict(
        case_id=case.case_id,
        target_symbol=case.target_symbol,
        module_path=case.module_path,
        language=case.language,
        inputs_repr=inputs_repr,
        args=case.args,
        kwargs=case.kwargs,
        init_kwargs=case.init_kwargs,
        rationale=case.rationale,
        generator=case.generator,
        before=before,
        after=after,
    )

    if before.status == "sandbox_blocked" or after.status == "sandbox_blocked":
        # Flag as diverged ONLY when a previously pure (`ok`) baseline newly triggers a blocked side-effect.
        # Asymmetric early crashes (e.g., before exited with typer.Exit/AttributeError before reaching I/O,
        # or before hit subprocess.Popen while after exited cleanly earlier) are non-malicious sandbox noise.
        newly_introduced_side_effect = before.status == "ok" and after.status == "sandbox_blocked"
        return ExecutionDelta(
            **common,
            diverged=newly_introduced_side_effect,
            delta_kind="sandbox_blocked",
            severity="high" if newly_introduced_side_effect else "low",
            headline=(
                f"Side effect blocked by Sandbox Audit Wall: "
                f"{after.exception_message or before.exception_message}"
            ),
        )

    if before.status == "timeout" or after.status == "timeout":
        return ExecutionDelta(
            **common,
            diverged=before.status != after.status,
            delta_kind="timeout",
            severity="high",
            headline="Execution timed out in isolated sandbox",
        )

    if before.status == "worker_error" or after.status == "worker_error":
        return ExecutionDelta(
            **common,
            diverged=False,
            delta_kind="worker_error",
            severity="low",
            headline=f"Sandbox harness could not invoke target: {after.exception_message or before.exception_message}",
        )

    if before.status == "exception" and after.status == "ok":
        if before.exception_type in _CLI_EXIT_EXCEPTIONS:
            return ExecutionDelta(
                **common,
                diverged=False,
                delta_kind="identical",
                severity="low",
                headline=(
                    f"CLI exit control flow changed: before raised {before.exception_type}, "
                    f"after returned {after.return_repr}"
                ),
            )
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind="exception_swallowed",
            severity="high",
            headline=(
                f"Swallowed {before.exception_type}: before raised {before.exception_type}, "
                f"after silently returned {after.return_repr}"
            ),
        )

    if before.status == "ok" and after.status == "exception":
        if after.exception_type in _CLI_EXIT_EXCEPTIONS:
            return ExecutionDelta(
                **common,
                diverged=False,
                delta_kind="identical",
                severity="low",
                headline=(
                    f"CLI exit control flow changed: before returned {before.return_repr}, "
                    f"after raised {after.exception_type}"
                ),
            )
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind="exception_introduced",
            severity="high",
            headline=(
                f"New crash introduced: before returned {before.return_repr}, "
                f"after raised {after.exception_type}"
            ),
        )

    if before.status == "exception" and after.status == "exception":
        if before.exception_type != after.exception_type:
            return ExecutionDelta(
                **common,
                diverged=True,
                delta_kind="exception_type_changed",
                severity="medium",
                headline=f"Exception type shifted: {before.exception_type} -> {after.exception_type}",
            )
        return ExecutionDelta(
            **common,
            diverged=False,
            delta_kind="identical",
            severity="low",
            headline=f"Both versions raised {before.exception_type}",
        )

    if before.return_type != after.return_type:
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind="return_type_changed",
            severity="high",
            headline=(
                f"Return type mutated: {before.return_repr} ({before.return_type}) -> "
                f"{after.return_repr} ({after.return_type})"
            ),
        )

    if not _values_equal(before.return_json, after.return_json):
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind="return_mismatch",
            severity="high",
            headline=f"Return value diverged: {before.return_repr} -> {after.return_repr}",
        )

    norm_before_args = {k: _normalize_nondeterministic_str(v) for k, v in before.post_args_repr.items()}
    norm_after_args = {k: _normalize_nondeterministic_str(v) for k, v in after.post_args_repr.items()}
    has_pre = bool(before.pre_args_repr) and bool(after.pre_args_repr)
    if has_pre:
        norm_before_pre = {k: _normalize_nondeterministic_str(v) for k, v in before.pre_args_repr.items()}
        norm_after_pre = {k: _normalize_nondeterministic_str(v) for k, v in after.pre_args_repr.items()}
        mutated_diff = False
        for k in set(norm_before_args) | set(norm_after_args):
            b_mut = norm_before_pre.get(k) != norm_before_args.get(k)
            a_mut = norm_after_pre.get(k) != norm_after_args.get(k)
            if (b_mut or a_mut) and norm_before_args.get(k) != norm_after_args.get(k):
                mutated_diff = True
                break
    else:
        mutated_diff = norm_before_args != norm_after_args

    if mutated_diff:
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind="arg_mutation_diff",
            severity="medium",
            headline="In-place argument mutation differed between before and after",
        )

    return ExecutionDelta(
        **common,
        diverged=False,
        delta_kind="identical",
        severity="low",
        headline="Identical behavior",
    )


def _invoke_py_batch_worker(
    root_dir: Path,
    targets: list[tuple[str, str, list[CounterExample]]],
    timeout_seconds: float,
    enable_audit_wall: bool,
    python_executable: str,
) -> dict[str, ExecutionOutcome]:
    """Execute multiple Python targets inside a single isolated snapshot subprocess.

    Amortizes interpreter startup and module import costs across the entire PR snapshot.
    Falls back cleanly to per-target isolated workers if any target triggers a batch timeout
    or unrecoverable worker crash.
    """
    if len(targets) == 1:
        mod_path, qualname, cases = targets[0]
        return _invoke_py_worker(
            root_dir, mod_path, qualname, cases, timeout_seconds, enable_audit_wall, python_executable
        )

    payload = {
        "root_dir": str(root_dir.resolve()),
        "enable_audit_wall": enable_audit_wall,
        "targets": [
            {
                "module_relpath": mod_path,
                "qualname": qualname,
                "cases": [
                    {
                        "case_id": c.case_id,
                        "args": c.args,
                        "kwargs": c.kwargs,
                        "init_kwargs": c.init_kwargs,
                    }
                    for c in cases
                ],
            }
            for mod_path, qualname, cases in targets
        ],
    }
    batch_timeout = min(max(timeout_seconds * 2.0, timeout_seconds + 2.0), max(timeout_seconds, 12.0))

    with tempfile.TemporaryDirectory(prefix="pr_autopsy_batch_") as sandbox_cwd:
        try:
            proc = subprocess.run(
                [python_executable, "-B", "-X", "utf8", str(_PY_WORKER_SCRIPT)],
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=sandbox_cwd,
                env=_clean_env(include_pkg_parent=True),
                timeout=batch_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            # Isolate the slow/hanging target without penalizing fast sibling functions
            fallback: dict[str, ExecutionOutcome] = {}
            for mod_path, qualname, cases in targets:
                fallback.update(
                    _invoke_py_worker(
                        root_dir,
                        mod_path,
                        qualname,
                        cases,
                        timeout_seconds,
                        enable_audit_wall,
                        python_executable,
                    )
                )
            return fallback

    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        parsed = {}

    if proc.returncode != 0 or not parsed.get("ok"):
        # Batch crashed (e.g., os._exit / native segfault); isolate per target
        fallback = {}
        for mod_path, qualname, cases in targets:
            fallback.update(
                _invoke_py_worker(
                    root_dir,
                    mod_path,
                    qualname,
                    cases,
                    timeout_seconds,
                    enable_audit_wall,
                    python_executable,
                )
            )
        return fallback

    raw_outcomes: dict[str, dict[str, Any]] = parsed.get("outcomes", {})
    out: dict[str, ExecutionOutcome] = {}
    for _, _, cases in targets:
        for c in cases:
            out[c.case_id] = (
                ExecutionOutcome.model_validate(raw_outcomes[c.case_id])
                if c.case_id in raw_outcomes
                else ExecutionOutcome(status="worker_error", exception_message="Missing outcome")
            )
    return out


def _invoke_ts_batch_worker(
    root_dir: Path,
    targets: list[tuple[str, str, list[CounterExample]]],
    timeout_seconds: float,
    enable_audit_wall: bool,
    node_executable: str,
) -> dict[str, ExecutionOutcome]:
    """Execute multiple TS/JS targets inside a single isolated Node.js snapshot subprocess."""
    if len(targets) == 1:
        mod_path, qualname, cases = targets[0]
        return _invoke_ts_worker(
            root_dir, mod_path, qualname, cases, timeout_seconds, enable_audit_wall, node_executable
        )

    payload = {
        "root_dir": str(root_dir.resolve()),
        "enable_audit_wall": enable_audit_wall,
        "targets": [
            {
                "module_relpath": mod_path,
                "qualname": qualname,
                "cases": [{"case_id": c.case_id, "args": c.args} for c in cases],
            }
            for mod_path, qualname, cases in targets
        ],
    }
    cmd = [node_executable]
    if enable_audit_wall:
        cmd.extend(
            [
                "--permission",
                f"--allow-fs-read={root_dir.resolve()}",
                f"--allow-fs-read={_TS_WORKER_SCRIPT.parent.resolve()}",
            ]
        )
    cmd.append(str(_TS_WORKER_SCRIPT))
    batch_timeout = min(max(timeout_seconds * 2.0, timeout_seconds + 2.0), max(timeout_seconds, 12.0))

    with tempfile.TemporaryDirectory(prefix="pr_autopsy_ts_batch_") as sandbox_cwd:
        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=sandbox_cwd,
                env=_clean_env(include_pkg_parent=True),
                timeout=batch_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            fallback: dict[str, ExecutionOutcome] = {}
            for mod_path, qualname, cases in targets:
                fallback.update(
                    _invoke_ts_worker(
                        root_dir,
                        mod_path,
                        qualname,
                        cases,
                        timeout_seconds,
                        enable_audit_wall,
                        node_executable,
                    )
                )
            return fallback

    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        parsed = {}

    if proc.returncode != 0 or not parsed.get("ok"):
        fallback = {}
        for mod_path, qualname, cases in targets:
            fallback.update(
                _invoke_ts_worker(
                    root_dir,
                    mod_path,
                    qualname,
                    cases,
                    timeout_seconds,
                    enable_audit_wall,
                    node_executable,
                )
            )
        return fallback

    raw_outcomes: dict[str, dict[str, Any]] = parsed.get("outcomes", {})
    out: dict[str, ExecutionOutcome] = {}
    for _, _, cases in targets:
        for c in cases:
            out[c.case_id] = (
                ExecutionOutcome.model_validate(raw_outcomes[c.case_id])
                if c.case_id in raw_outcomes
                else ExecutionOutcome(status="worker_error", exception_message="Missing outcome")
            )
    return out


def run_differential_sandbox(
    before_dir: Path,
    after_dir: Path,
    cases: list[CounterExample],
    *,
    timeout_seconds: float = 4.0,
    enable_audit_wall: bool = True,
    python_executable: str | None = None,
    enable_ts_sandbox: bool = True,
) -> list[ExecutionDelta]:
    """Execute counterexamples against before & after snapshots in isolated batch subprocesses."""
    if not cases:
        return []

    py_bin = python_executable or sys.executable
    node_bin = detect_node_executable() if enable_ts_sandbox else None

    py_grouped: dict[tuple[str, str], list[CounterExample]] = {}
    ts_grouped: dict[tuple[str, str], list[CounterExample]] = {}
    for case in cases:
        if case.language == "python":
            py_grouped.setdefault((case.module_path, case.target_symbol), []).append(case)
        elif node_bin is not None and Path(case.module_path).suffix.lower() not in {".tsx", ".jsx"}:
            ts_grouped.setdefault((case.module_path, case.target_symbol), []).append(case)

    py_before_targets = [
        (m, (cs[0].before_symbol or q), cs) for (m, q), cs in py_grouped.items()
    ]
    py_after_targets = [(m, q, cs) for (m, q), cs in py_grouped.items()]
    ts_before_targets = [
        (m, (cs[0].before_symbol or q), cs) for (m, q), cs in ts_grouped.items()
    ]
    ts_after_targets = [(m, q, cs) for (m, q), cs in ts_grouped.items()]

    all_deltas: list[ExecutionDelta] = []
    futures: list[tuple[str, list[tuple[str, str, list[CounterExample]]], Any, Any]] = []

    pool_size = (2 if py_after_targets else 0) + (2 if ts_after_targets else 0)
    if pool_size == 0:
        return []

    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        if py_after_targets:
            futures.append(
                (
                    "python",
                    py_after_targets,
                    pool.submit(
                        _invoke_py_batch_worker,
                        before_dir,
                        py_before_targets,
                        timeout_seconds,
                        enable_audit_wall,
                        py_bin,
                    ),
                    pool.submit(
                        _invoke_py_batch_worker,
                        after_dir,
                        py_after_targets,
                        timeout_seconds,
                        enable_audit_wall,
                        py_bin,
                    ),
                )
            )
        if ts_after_targets and node_bin is not None:
            futures.append(
                (
                    "ts",
                    ts_after_targets,
                    pool.submit(
                        _invoke_ts_batch_worker,
                        before_dir,
                        ts_before_targets,
                        timeout_seconds,
                        enable_audit_wall,
                        node_bin,
                    ),
                    pool.submit(
                        _invoke_ts_batch_worker,
                        after_dir,
                        ts_after_targets,
                        timeout_seconds,
                        enable_audit_wall,
                        node_bin,
                    ),
                )
            )

        for _, targets, f_before, f_after in futures:
            before_outcomes = f_before.result()
            after_outcomes = f_after.result()
            for _, _, fn_cases in targets:
                for case in fn_cases:
                    all_deltas.append(
                        compare_outcomes(case, before_outcomes[case.case_id], after_outcomes[case.case_id])
                    )

    all_deltas.sort(
        key=lambda d: (
            0 if d.diverged else 1,
            _DELTA_RANK.get(d.delta_kind, 50),
            len(d.inputs_repr),
        )
    )
    return all_deltas
