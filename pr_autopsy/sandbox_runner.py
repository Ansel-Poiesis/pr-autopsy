"""Isolated dual-subprocess differential execution runner (Python PEP 578 + optional Node.js TS/JS)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from pr_autopsy.models import CounterExample, DeltaKind, ExecutionDelta, ExecutionOutcome

_PY_WORKER_SCRIPT = Path(__file__).resolve().parent / "_sandbox_worker.py"
_TS_WORKER_SCRIPT = Path(__file__).resolve().parent / "_ts_sandbox_worker.mjs"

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


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["NODE_NO_WARNINGS"] = "1"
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
                env=_clean_env(),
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
                env=_clean_env(),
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


def _values_equal(a: Any, b: Any) -> bool:
    """Strict structural equality preserving NaN==NaN and distinguishing bool vs int."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_values_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_values_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, float):
        if math.isnan(a) and math.isnan(b):
            return True
        if math.isinf(a) and math.isinf(b):
            return (a > 0) == (b > 0)
        return abs(a - b) <= 1e-12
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
        return ExecutionDelta(
            **common,
            diverged=before.status != after.status,
            delta_kind="sandbox_blocked",
            severity="high" if after.status == "sandbox_blocked" and before.status != "sandbox_blocked" else "medium",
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

    if before.post_args_repr != after.post_args_repr:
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
    """Execute counterexamples against before & after snapshots in isolated subprocesses."""
    if not cases:
        return []

    py_bin = python_executable or sys.executable
    node_bin = detect_node_executable() if enable_ts_sandbox else None

    grouped: dict[tuple[str, str, str], list[CounterExample]] = {}
    for case in cases:
        grouped.setdefault((case.language, case.module_path, case.target_symbol), []).append(case)

    def _run_group(group_item: tuple[tuple[str, str, str], list[CounterExample]]) -> list[ExecutionDelta]:
        (lang, module_path, qualname), fn_cases = group_item
        if lang == "python":
            with ThreadPoolExecutor(max_workers=2) as pair_pool:
                f_before = pair_pool.submit(
                    _invoke_py_worker,
                    before_dir,
                    module_path,
                    qualname,
                    fn_cases,
                    timeout_seconds,
                    enable_audit_wall,
                    py_bin,
                )
                f_after = pair_pool.submit(
                    _invoke_py_worker,
                    after_dir,
                    module_path,
                    qualname,
                    fn_cases,
                    timeout_seconds,
                    enable_audit_wall,
                    py_bin,
                )
                before_outcomes = f_before.result()
                after_outcomes = f_after.result()
        elif node_bin is not None:
            if Path(module_path).suffix.lower() in {".tsx", ".jsx"}:
                return []
            with ThreadPoolExecutor(max_workers=2) as pair_pool:
                f_before = pair_pool.submit(
                    _invoke_ts_worker,
                    before_dir,
                    module_path,
                    qualname,
                    fn_cases,
                    timeout_seconds,
                    enable_audit_wall,
                    node_bin,
                )
                f_after = pair_pool.submit(
                    _invoke_ts_worker,
                    after_dir,
                    module_path,
                    qualname,
                    fn_cases,
                    timeout_seconds,
                    enable_audit_wall,
                    node_bin,
                )
                before_outcomes = f_before.result()
                after_outcomes = f_after.result()
        else:
            return []

        return [
            compare_outcomes(case, before_outcomes[case.case_id], after_outcomes[case.case_id])
            for case in fn_cases
        ]

    all_deltas: list[ExecutionDelta] = []
    items = list(grouped.items())
    if len(items) <= 1:
        for it in items:
            all_deltas.extend(_run_group(it))
    else:
        max_workers = min(4, len(items), max(1, (os.cpu_count() or 2)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for group_deltas in pool.map(_run_group, items):
                all_deltas.extend(group_deltas)

    all_deltas.sort(
        key=lambda d: (
            0 if d.diverged else 1,
            _DELTA_RANK.get(d.delta_kind, 50),
            len(d.inputs_repr),
        )
    )
    return all_deltas
