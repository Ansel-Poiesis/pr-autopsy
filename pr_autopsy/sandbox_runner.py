"""Isolated dual-subprocess differential execution runner (Python PEP 578 + Node.js TS/JS) for PR-Autopsy v3.0."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path
from typing import Any

from pr_autopsy.models import (
    ChangedFunction,
    CounterExample,
    DeltaKind,
    DiffCoverageTelemetry,
    ExecutionDelta,
    ExecutionOutcome,
    SandboxTelemetry,
)
from pr_autopsy.redaction import (
    REDACTED_SECRET,
    collect_secret_strings,
    is_sensitive_key,
    sanitize_text,
)

_ALREADY_REDACTED_MARKERS = frozenset({"<REDACTED>", REDACTED_SECRET, "[REDACTED_TOKEN]", "[REDACTED_JWT]", "[REDACTED_PRIVATE_KEY]"})


def _sanitize_structured_value(
    obj: Any,
    *,
    extra_secrets: set[str] | None = None,
    key_hint: str = "",
    _depth: int = 0,
) -> Any:
    """Recursively sanitize secrets and host paths while preserving existing `<REDACTED>` markers."""
    if _depth > 6:
        return obj
    if isinstance(obj, str):
        if obj in _ALREADY_REDACTED_MARKERS:
            return obj
        if key_hint and is_sensitive_key(key_hint) and obj.strip():
            return REDACTED_SECRET
        return sanitize_text(obj, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if isinstance(v, str) and v in _ALREADY_REDACTED_MARKERS:
                out[k] = v
            elif is_sensitive_key(ks) and isinstance(v, str) and v.strip():
                out[k] = REDACTED_SECRET
            else:
                out[k] = _sanitize_structured_value(
                    v, extra_secrets=extra_secrets, key_hint=ks, _depth=_depth + 1
                )
        return out
    if isinstance(obj, list):
        return [
            _sanitize_structured_value(item, extra_secrets=extra_secrets, key_hint=key_hint, _depth=_depth + 1)
            for item in obj
        ]
    if isinstance(obj, tuple):
        return tuple(
            _sanitize_structured_value(item, extra_secrets=extra_secrets, key_hint=key_hint, _depth=_depth + 1)
            for item in obj
        )
    return obj


def _sanitize_outcome(out: ExecutionOutcome, extra_secrets: set[str]) -> ExecutionOutcome:
    return out.model_copy(
        update={
            "return_repr": sanitize_text(out.return_repr, extra_secrets=extra_secrets) if out.return_repr else out.return_repr,
            "return_json": _sanitize_structured_value(out.return_json, extra_secrets=extra_secrets),
            "exception_message": sanitize_text(out.exception_message, extra_secrets=extra_secrets)
            if out.exception_message
            else out.exception_message,
            "hydrated_call_repr": sanitize_text(out.hydrated_call_repr, extra_secrets=extra_secrets)
            if out.hydrated_call_repr
            else out.hydrated_call_repr,
            "pre_args_repr": {
                k: (
                    repr(REDACTED_SECRET)
                    if is_sensitive_key(k) and v and v not in _ALREADY_REDACTED_MARKERS and v != repr(REDACTED_SECRET)
                    else sanitize_text(v, extra_secrets=extra_secrets)
                )
                for k, v in out.pre_args_repr.items()
            },
            "post_args_repr": {
                k: (
                    repr(REDACTED_SECRET)
                    if is_sensitive_key(k) and v and v not in _ALREADY_REDACTED_MARKERS and v != repr(REDACTED_SECRET)
                    else sanitize_text(v, extra_secrets=extra_secrets)
                )
                for k, v in out.post_args_repr.items()
            },
            "pre_self_state": _sanitize_structured_value(out.pre_self_state, extra_secrets=extra_secrets)
            if out.pre_self_state is not None
            else None,
            "post_self_state": _sanitize_structured_value(out.post_self_state, extra_secrets=extra_secrets)
            if out.post_self_state is not None
            else None,
            "state_mutation_diff": _sanitize_structured_value(out.state_mutation_diff, extra_secrets=extra_secrets),
            "effect_trace": _sanitize_structured_value(out.effect_trace, extra_secrets=extra_secrets),
        }
    )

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
    "effect_call_dropped": 2,
    "effect_args_diverged": 3,
    "exception_introduced": 4,
    "return_type_changed": 5,
    "state_mutation_diff": 6,
    "return_mismatch": 7,
    "effect_call_amplified": 8,
    "arg_mutation_diff": 9,
    "exception_type_changed": 10,
    "timeout": 11,
    "sandbox_blocked": 12,
    "return_schema_extended": 13,
    "worker_error": 14,
    "identical": 99,
}

_MAX_TARGETS_PER_SHARD = 8


@dataclass
class SandboxRunResult:
    """Structured v3 sandbox execution output including coverage telemetry and flake IDs."""

    deltas: list[ExecutionDelta] = field(default_factory=list)
    diff_coverage_by_symbol: dict[tuple[str, str], DiffCoverageTelemetry] = field(default_factory=dict)
    telemetry: SandboxTelemetry = field(default_factory=SandboxTelemetry)
    flaky_case_ids: set[str] = field(default_factory=set)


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


@lru_cache(maxsize=8)
def _node_version_tuple(node_executable: str) -> tuple[int, int]:
    """Return cached `(major, minor)` Node.js version tuple, or `(0, 0)` on failure."""
    try:
        proc = subprocess.run(
            [node_executable, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
        ver = proc.stdout.strip().lstrip("v")
        parts = [int(p) for p in ver.split(".")[:2] if p.isdigit()]
        if len(parts) >= 2:
            return (parts[0], parts[1])
    except Exception:
        pass
    return (0, 0)


def _node_sandbox_flags(
    node_executable: str,
    root_dir: Path,
    *,
    enable_audit_wall: bool,
    has_ts_target: bool,
) -> list[str]:
    """Build Node.js 20/22/24-compatible permission and TypeScript-stripping CLI flags."""
    ver = _node_version_tuple(node_executable)
    flags: list[str] = []
    if enable_audit_wall:
        if ver >= (22, 13):
            flags.extend(
                [
                    "--permission",
                    f"--allow-fs-read={root_dir.resolve()}",
                    f"--allow-fs-read={_TS_WORKER_SCRIPT.parent.resolve()}",
                ]
            )
        elif ver >= (20, 0):
            flags.extend(
                [
                    "--experimental-permission",
                    f"--allow-fs-read={root_dir.resolve()}",
                    f"--allow-fs-read={_TS_WORKER_SCRIPT.parent.resolve()}",
                ]
            )
    if has_ts_target and (22, 6) <= ver < (22, 18):
        flags.append("--experimental-strip-types")
    return flags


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


def _serialize_py_case(c: CounterExample) -> dict[str, Any]:
    item: dict[str, Any] = {
        "case_id": c.case_id,
        "args": c.args,
        "kwargs": c.kwargs,
        "init_kwargs": c.init_kwargs,
    }
    if c.cassette is not None:
        item["cassette"] = c.cassette
    return item


def _invoke_py_worker(
    root_dir: Path,
    module_relpath: str,
    qualname: str,
    cases: list[CounterExample],
    timeout_seconds: float,
    enable_audit_wall: bool,
    python_executable: str,
    *,
    enable_coverage: bool = True,
) -> dict[str, ExecutionOutcome]:
    payload = {
        "root_dir": str(root_dir.resolve()),
        "module_relpath": module_relpath,
        "qualname": qualname,
        "enable_audit_wall": enable_audit_wall,
        "enable_coverage": enable_coverage,
        "cases": [_serialize_py_case(c) for c in cases],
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
                per_timeout = max(0.8, min(timeout_seconds, 1.2))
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
                        enable_coverage=enable_coverage,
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
        err_msg = sanitize_text(
            parsed.get("error") or proc.stderr.strip() or f"Worker exited with code {proc.returncode}"
        )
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
    *,
    stub_named_exports: dict[str, list[str]] | None = None,
    enable_coverage: bool = True,
    meta_out: dict[str, Any] | None = None,
) -> dict[str, ExecutionOutcome]:
    payload: dict[str, Any] = {
        "root_dir": str(root_dir.resolve()),
        "module_relpath": module_relpath,
        "qualname": qualname,
        "enable_audit_wall": enable_audit_wall,
        "enable_coverage": enable_coverage,
        "cases": [
            {
                "case_id": c.case_id,
                "args": c.args,
            }
            for c in cases
        ],
    }
    if stub_named_exports:
        payload["stub_named_exports"] = stub_named_exports
    cmd = [
        node_executable,
        *_node_sandbox_flags(
            node_executable,
            root_dir,
            enable_audit_wall=enable_audit_wall,
            has_ts_target=Path(module_relpath).suffix.lower() in {".ts", ".mts", ".cts"},
        ),
        str(_TS_WORKER_SCRIPT),
    ]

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
        err_msg = sanitize_text(
            parsed.get("error") or proc.stderr.strip() or f"Node worker exited with code {proc.returncode}"
        )
        return {
            c.case_id: ExecutionOutcome(
                status="worker_error",
                exception_type="WorkerError",
                exception_message=err_msg[:300],
            )
            for c in cases
        }

    if meta_out is not None:
        meta_out["coverage_enabled"] = bool(parsed.get("coverage_enabled", False))
        meta_out.setdefault("stubbed_dependencies", set()).update(parsed.get("stubbed_dependencies") or [])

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


def _compare_effect_traces(
    before_trace: list[dict[str, Any]],
    after_trace: list[dict[str, Any]],
) -> tuple[DeltaKind | None, list[dict[str, Any]], str]:
    """Compare 1-Hop CassetteProxy effect traces between before and after."""
    if not before_trace and not after_trace:
        return None, [], ""
    b_map = {str(e.get("callee", "")): e for e in before_trace if e.get("callee")}
    a_map = {str(e.get("callee", "")): e for e in after_trace if e.get("callee")}

    deltas: list[dict[str, Any]] = []
    strongest_kind: DeltaKind | None = None
    headline = ""

    def _promote(kind: DeltaKind, msg: str) -> None:
        nonlocal strongest_kind, headline
        if strongest_kind is None or _DELTA_RANK.get(kind, 50) < _DELTA_RANK.get(strongest_kind, 50):
            strongest_kind = kind
            headline = msg

    for callee, be in b_map.items():
        b_cnt = int(be.get("call_count", 0))
        ae = a_map.get(callee)
        a_cnt = int(ae.get("call_count", 0)) if ae else 0
        if b_cnt > 0 and a_cnt == 0:
            summary = f"Dropped 1-hop side-effect call `{callee}` ({b_cnt} -> 0)"
            deltas.append(
                {
                    "kind": "EFFECT_DROPPED",
                    "target": callee,
                    "before": f"{b_cnt} call(s)",
                    "after": "0 calls (dropped)",
                    "summary": summary,
                }
            )
            _promote("effect_call_dropped", summary)
            continue
        if b_cnt > 0 and a_cnt < b_cnt:
            summary = f"Reduced 1-hop calls to `{callee}` ({b_cnt} -> {a_cnt})"
            deltas.append(
                {
                    "kind": "EFFECT_DROPPED",
                    "target": callee,
                    "before": f"{b_cnt} call(s)",
                    "after": f"{a_cnt} call(s)",
                    "summary": summary,
                }
            )
            _promote("effect_call_dropped", summary)
        elif a_cnt > b_cnt:
            summary = f"Amplified 1-hop calls to `{callee}` ({b_cnt} -> {a_cnt})"
            deltas.append(
                {
                    "kind": "EFFECT_AMPLIFIED",
                    "target": callee,
                    "before": f"{b_cnt} call(s)",
                    "after": f"{a_cnt} call(s)",
                    "summary": summary,
                }
            )
            _promote("effect_call_amplified", summary)

        if ae is not None and b_cnt > 0 and a_cnt > 0:
            b_args_list = be.get("args_summaries") or []
            a_args_list = ae.get("args_summaries") or []
            shared = min(len(b_args_list), len(a_args_list))
            if shared > 0 and not _values_equal(b_args_list[:shared], a_args_list[:shared]):
                b_first = json.dumps(be.get("first_args_summary"), ensure_ascii=False)[:140]
                a_first = json.dumps(ae.get("first_args_summary"), ensure_ascii=False)[:140]
                summary = f"1-hop call arguments diverged for `{callee}`"
                deltas.append(
                    {
                        "kind": "EFFECT_ARGS",
                        "target": callee,
                        "before": b_first,
                        "after": a_first,
                        "summary": summary,
                    }
                )
                _promote("effect_args_diverged", summary)

    for callee, ae in a_map.items():
        if callee not in b_map:
            a_cnt = int(ae.get("call_count", 0))
            if a_cnt > 0:
                summary = f"Unexpected new 1-hop call `{callee}` (0 -> {a_cnt})"
                deltas.append(
                    {
                        "kind": "EFFECT_AMPLIFIED",
                        "target": callee,
                        "before": "0 calls",
                        "after": f"{a_cnt} call(s)",
                        "summary": summary,
                    }
                )
                _promote("effect_call_amplified", summary)

    return strongest_kind, deltas, headline


def _compare_self_states(
    before: ExecutionOutcome,
    after: ExecutionOutcome,
) -> list[dict[str, Any]]:
    """Compare instance post-call state between before and after when mutation occurred."""
    if before.post_self_state is None or after.post_self_state is None:
        return []
    if not (before.self_state_changed or after.self_state_changed):
        return []
    b_post = before.post_self_state
    a_post = after.post_self_state
    diffs: list[dict[str, Any]] = []
    for k in sorted(set(b_post) | set(a_post)):
        bv = b_post.get(k)
        av = a_post.get(k)
        if not _values_equal(bv, av, key=k):
            diffs.append(
                {
                    "kind": "STATE",
                    "target": f"self.{k}",
                    "before": repr(bv)[:120],
                    "after": repr(av)[:120],
                    "summary": f"Instance attribute `self.{k}` drifted after call ({bv!r} -> {av!r})",
                }
            )
    return diffs


def compare_outcomes(
    case: CounterExample,
    before: ExecutionOutcome,
    after: ExecutionOutcome,
) -> ExecutionDelta:
    """Compare before and after outcomes for a single counterexample."""
    extra_secrets: set[str] = set()
    collect_secret_strings(case.kwargs, _out=extra_secrets)
    collect_secret_strings(case.init_kwargs, _out=extra_secrets)
    collect_secret_strings(case.args, _out=extra_secrets)

    before_clean = _sanitize_outcome(before, extra_secrets)
    after_clean = _sanitize_outcome(after, extra_secrets)
    before = before_clean
    after = after_clean

    raw_inputs_repr = before.hydrated_call_repr or after.hydrated_call_repr or case.format_call()
    inputs_repr = sanitize_text(raw_inputs_repr, extra_secrets=extra_secrets)
    effect_kind, effect_list, effect_headline = _compare_effect_traces(before.effect_trace, after.effect_trace)
    state_list = _compare_self_states(before, after)
    combined_effects = _sanitize_structured_value([*effect_list, *state_list], extra_secrets=extra_secrets)
    effect_headline = sanitize_text(effect_headline, extra_secrets=extra_secrets)
    merged_type_modules = {**after.type_modules, **before.type_modules}

    safe_args = _sanitize_structured_value(case.args, extra_secrets=extra_secrets)
    safe_kwargs = _sanitize_structured_value(case.kwargs, extra_secrets=extra_secrets)
    safe_init_kwargs = _sanitize_structured_value(case.init_kwargs, extra_secrets=extra_secrets)

    common: dict[str, Any] = dict(
        case_id=case.case_id,
        target_symbol=case.target_symbol,
        module_path=case.module_path,
        language=case.language,
        inputs_repr=inputs_repr,
        args=safe_args,
        kwargs=safe_kwargs,
        init_kwargs=safe_init_kwargs,
        rationale=sanitize_text(case.rationale, extra_secrets=extra_secrets),
        generator=case.generator,
        before=before,
        after=after,
        effect_deltas=combined_effects,
        pre_self_state=after.pre_self_state if after.pre_self_state is not None else before.pre_self_state,
        post_self_state=after.post_self_state,
        return_module=before.return_module or after.return_module,
        type_modules=merged_type_modules,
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

    if effect_kind is not None:
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind=effect_kind,
            severity="high" if effect_kind in {"effect_call_dropped", "effect_args_diverged"} else "medium",
            headline=effect_headline,
        )

    if state_list:
        targets_preview = ", ".join(s["target"] for s in state_list[:3])
        return ExecutionDelta(
            **common,
            diverged=True,
            delta_kind="state_mutation_diff",
            severity="high",
            headline=f"Instance state mutation diverged on {targets_preview}",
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
    *,
    enable_coverage: bool = True,
    deadline: float | None = None,
) -> dict[str, ExecutionOutcome]:
    """Execute multiple Python targets inside a single isolated snapshot subprocess.

    Amortizes interpreter startup and module import costs across the entire PR snapshot.
    Falls back cleanly to per-target isolated workers if any target triggers a batch timeout
    or unrecoverable worker crash.
    """
    if len(targets) == 1:
        mod_path, qualname, cases = targets[0]
        eff_t = timeout_seconds
        if deadline is not None:
            eff_t = max(0.35, min(eff_t, deadline - time.monotonic()))
        return _invoke_py_worker(
            root_dir,
            mod_path,
            qualname,
            cases,
            eff_t,
            enable_audit_wall,
            python_executable,
            enable_coverage=enable_coverage,
        )

    payload = {
        "root_dir": str(root_dir.resolve()),
        "enable_audit_wall": enable_audit_wall,
        "enable_coverage": enable_coverage,
        "targets": [
            {
                "module_relpath": mod_path,
                "qualname": qualname,
                "cases": [_serialize_py_case(c) for c in cases],
            }
            for mod_path, qualname, cases in targets
        ],
    }
    batch_timeout = min(max(timeout_seconds * 2.0, timeout_seconds + 2.0), max(timeout_seconds, 12.0))
    if deadline is not None:
        batch_timeout = max(0.35, min(batch_timeout, deadline - time.monotonic()))
    fallback_timeout = max(timeout_seconds, 1.2)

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
            # Isolate the slow/hanging target without penalizing fast sibling functions (respecting deadline)
            fallback: dict[str, ExecutionOutcome] = {}
            for mod_path, qualname, cases in targets:
                if deadline is not None and (deadline - time.monotonic()) < 0.35:
                    for c in cases:
                        fallback[c.case_id] = ExecutionOutcome(
                            status="timeout",
                            exception_type="TimeoutExpired",
                            exception_message="Budget deadline exceeded during batch execution",
                        )
                    continue
                eff_fb = (
                    max(0.35, min(fallback_timeout, deadline - time.monotonic()))
                    if deadline is not None
                    else fallback_timeout
                )
                fallback.update(
                    _invoke_py_worker(
                        root_dir,
                        mod_path,
                        qualname,
                        cases,
                        eff_fb,
                        enable_audit_wall,
                        python_executable,
                        enable_coverage=enable_coverage,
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
                    fallback_timeout,
                    enable_audit_wall,
                    python_executable,
                    enable_coverage=enable_coverage,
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
    *,
    stub_named_exports: dict[str, list[str]] | None = None,
    enable_coverage: bool = True,
    meta_out: dict[str, Any] | None = None,
    deadline: float | None = None,
) -> dict[str, ExecutionOutcome]:
    """Execute multiple TS/JS targets inside a single isolated Node.js snapshot subprocess."""
    if len(targets) == 1:
        mod_path, qualname, cases = targets[0]
        eff_t = timeout_seconds
        if deadline is not None:
            eff_t = max(0.35, min(eff_t, deadline - time.monotonic()))
        return _invoke_ts_worker(
            root_dir,
            mod_path,
            qualname,
            cases,
            eff_t,
            enable_audit_wall,
            node_executable,
            stub_named_exports=stub_named_exports,
            enable_coverage=enable_coverage,
            meta_out=meta_out,
        )

    payload: dict[str, Any] = {
        "root_dir": str(root_dir.resolve()),
        "enable_audit_wall": enable_audit_wall,
        "enable_coverage": enable_coverage,
        "targets": [
            {
                "module_relpath": mod_path,
                "qualname": qualname,
                "cases": [{"case_id": c.case_id, "args": c.args} for c in cases],
            }
            for mod_path, qualname, cases in targets
        ],
    }
    if stub_named_exports:
        payload["stub_named_exports"] = stub_named_exports
    has_ts = any(Path(mod_path).suffix.lower() in {".ts", ".mts", ".cts"} for mod_path, _, _ in targets)
    cmd = [
        node_executable,
        *_node_sandbox_flags(
            node_executable,
            root_dir,
            enable_audit_wall=enable_audit_wall,
            has_ts_target=has_ts,
        ),
        str(_TS_WORKER_SCRIPT),
    ]
    batch_timeout = min(max(timeout_seconds * 2.0, timeout_seconds + 2.0), max(timeout_seconds, 12.0))
    if deadline is not None:
        batch_timeout = max(0.35, min(batch_timeout, deadline - time.monotonic()))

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
                if deadline is not None and (deadline - time.monotonic()) < 0.35:
                    for c in cases:
                        fallback[c.case_id] = ExecutionOutcome(
                            status="timeout",
                            exception_type="TimeoutExpired",
                            exception_message="Budget deadline exceeded during TS batch execution",
                        )
                    continue
                eff_fb = (
                    max(0.35, min(timeout_seconds, deadline - time.monotonic()))
                    if deadline is not None
                    else timeout_seconds
                )
                fallback.update(
                    _invoke_ts_worker(
                        root_dir,
                        mod_path,
                        qualname,
                        cases,
                        eff_fb,
                        enable_audit_wall,
                        node_executable,
                        stub_named_exports=stub_named_exports,
                        enable_coverage=enable_coverage,
                        meta_out=meta_out,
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
                    stub_named_exports=stub_named_exports,
                    enable_coverage=enable_coverage,
                    meta_out=meta_out,
                )
            )
        return fallback

    if meta_out is not None:
        meta_out["coverage_enabled"] = bool(parsed.get("coverage_enabled", False))
        meta_out.setdefault("stubbed_dependencies", set()).update(parsed.get("stubbed_dependencies") or [])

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


def _shard_targets_by_module(
    targets: list[tuple[str, str, list[CounterExample]]],
    priority_by_symbol: dict[tuple[str, str], int] | None = None,
    *,
    max_targets_per_shard: int = _MAX_TARGETS_PER_SHARD,
) -> list[list[tuple[str, str, list[CounterExample]]]]:
    """Group targets by module and split into bounded risk-prioritized shards."""
    prio = priority_by_symbol or {}
    by_mod: dict[str, list[tuple[str, str, list[CounterExample]]]] = {}
    for item in targets:
        by_mod.setdefault(item[0], []).append(item)

    # Order modules by highest-risk symbol first
    ordered_mods = sorted(
        by_mod.keys(),
        key=lambda m: (-max((prio.get((m, q), 0) for _, q, _ in by_mod[m]), default=0), m),
    )

    shards: list[list[tuple[str, str, list[CounterExample]]]] = []
    current: list[tuple[str, str, list[CounterExample]]] = []
    for mod in ordered_mods:
        mod_targets = sorted(by_mod[mod], key=lambda item: (-prio.get((item[0], item[1]), 0), item[1]))
        if current and len(current) + len(mod_targets) > max_targets_per_shard:
            shards.append(current)
            current = []
        for idx in range(0, len(mod_targets), max_targets_per_shard):
            chunk = mod_targets[idx : idx + max_targets_per_shard]
            if len(chunk) == max_targets_per_shard:
                if current:
                    shards.append(current)
                    current = []
                shards.append(chunk)
            else:
                if current and len(current) + len(chunk) > max_targets_per_shard:
                    shards.append(current)
                    current = []
                current.extend(chunk)
    if current:
        shards.append(current)
    return shards


def _executable_changed_lines(cf: ChangedFunction) -> list[int]:
    """Filter `cf.changed_lines` to executable body lines (skipping def headers, comments, docstrings)."""
    if not cf.changed_lines or cf.after is None:
        return []
    changed_set = set(cf.changed_lines)
    if cf.language == "python":
        try:
            tree = ast.parse(textwrap.dedent(cf.after.source))
            fn_nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if fn_nodes:
                fn = fn_nodes[0]
                offset = cf.after.start_line - fn.lineno
                stmt_lines: set[int] = set()
                # Identify docstring expression to exclude
                doc_node_id: int | None = None
                if (
                    fn.body
                    and isinstance(fn.body[0], ast.Expr)
                    and isinstance(fn.body[0].value, ast.Constant)
                    and isinstance(fn.body[0].value.value, str)
                ):
                    doc_node_id = id(fn.body[0])
                for node in ast.walk(fn):
                    if node is fn or id(node) == doc_node_id:
                        continue
                    if isinstance(node, ast.stmt):
                        ln = getattr(node, "lineno", None)
                        if ln is not None:
                            stmt_lines.add(ln + offset)
                filtered = sorted(changed_set & stmt_lines)
                if filtered:
                    return filtered
        except SyntaxError:
            pass
    else:
        src_lines = cf.after.source.splitlines()
        filtered_ts: list[int] = []
        for ln in sorted(changed_set):
            rel_idx = ln - cf.after.start_line
            if 0 <= rel_idx < len(src_lines):
                trimmed = src_lines[rel_idx].strip()
                if trimmed and trimmed not in {"{", "}", "};", ");"} and not trimmed.startswith(("//", "/*", "*")):
                    filtered_ts.append(ln)
        if filtered_ts:
            return filtered_ts
    return sorted(changed_set)


def _compute_diff_coverage_for_symbol(
    cf: ChangedFunction,
    deltas: list[ExecutionDelta],
    *,
    ts_coverage_enabled: bool = False,
) -> DiffCoverageTelemetry:
    exec_changed = _executable_changed_lines(cf)
    non_error = [d for d in deltas if d.after.status != "worker_error" and d.before.status != "worker_error"]
    if not deltas or not non_error:
        return DiffCoverageTelemetry(
            changed_lines_total=len(exec_changed),
            changed_lines_reached=0,
            unreached_changed_lines=exec_changed,
            diff_reachability_pct=0.0,
            verification_status="UNVERIFIED_UNREACHED",
        )
    if not exec_changed:
        return DiffCoverageTelemetry(
            changed_lines_total=0,
            changed_lines_reached=0,
            unreached_changed_lines=[],
            diff_reachability_pct=100.0,
            verification_status="VERIFIED",
        )

    union_exec: set[int] = set()
    for d in non_error:
        union_exec.update(d.after.executed_lines)

    # When TS audit wall disables V8 inspector, executed_lines is empty even though cases succeeded cleanly
    if cf.language in {"typescript", "javascript"} and not union_exec and not ts_coverage_enabled:
        return DiffCoverageTelemetry(
            changed_lines_total=len(exec_changed),
            changed_lines_reached=0,
            unreached_changed_lines=[],
            diff_reachability_pct=0.0,
            verification_status="NOT_APPLICABLE",
        )

    reached = sorted(set(exec_changed) & union_exec)
    unreached = sorted(set(exec_changed) - union_exec)
    pct = round(100.0 * len(reached) / len(exec_changed), 1)
    if not reached:
        status: Any = "UNVERIFIED_UNREACHED"
    elif not unreached:
        status = "VERIFIED"
    else:
        status = "PARTIAL_COVERAGE"
    return DiffCoverageTelemetry(
        changed_lines_total=len(exec_changed),
        changed_lines_reached=len(reached),
        unreached_changed_lines=unreached,
        diff_reachability_pct=pct,
        verification_status=status,
    )


def _execute_pair_batches(
    before_dir: Path,
    after_dir: Path,
    cases: list[CounterExample],
    *,
    timeout_seconds: float,
    enable_audit_wall: bool,
    py_bin: str,
    node_bin: str | None,
    stub_named_exports: dict[str, list[str]] | None = None,
    priority_by_symbol: dict[tuple[str, str], int] | None = None,
    deadline: float | None = None,
    degraded_reasons: list[str] | None = None,
    ts_meta_out: dict[str, Any] | None = None,
    enable_coverage: bool = True,
) -> tuple[list[ExecutionDelta], dict[str, CounterExample]]:
    py_grouped: dict[tuple[str, str], list[CounterExample]] = {}
    ts_grouped: dict[tuple[str, str], list[CounterExample]] = {}
    case_by_id: dict[str, CounterExample] = {}
    for case in cases:
        case_by_id[case.case_id] = case
        if case.language == "python":
            py_grouped.setdefault((case.module_path, case.target_symbol), []).append(case)
        elif node_bin is not None and Path(case.module_path).suffix.lower() not in {".tsx", ".jsx"}:
            ts_grouped.setdefault((case.module_path, case.target_symbol), []).append(case)

    py_after_targets = [(m, q, cs) for (m, q), cs in py_grouped.items()]
    ts_after_targets = [(m, q, cs) for (m, q), cs in ts_grouped.items()]
    py_shards = _shard_targets_by_module(py_after_targets, priority_by_symbol)
    ts_shards = _shard_targets_by_module(ts_after_targets, priority_by_symbol)

    deltas: list[ExecutionDelta] = []

    for shard in py_shards:
        if deadline is not None and (deadline - time.monotonic()) < 0.35:
            if degraded_reasons is not None and "budget_seconds_exceeded" not in degraded_reasons:
                degraded_reasons.append("budget_seconds_exceeded")
            break
        rem_timeout = timeout_seconds
        if deadline is not None:
            rem_timeout = max(0.35, min(timeout_seconds, deadline - time.monotonic()))
        before_shard = [(m, (cs[0].before_symbol or q), cs) for m, q, cs in shard]
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_before = pool.submit(
                _invoke_py_batch_worker,
                before_dir,
                before_shard,
                rem_timeout,
                enable_audit_wall,
                py_bin,
                enable_coverage=enable_coverage,
                deadline=deadline,
            )
            f_after = pool.submit(
                _invoke_py_batch_worker,
                after_dir,
                shard,
                rem_timeout,
                enable_audit_wall,
                py_bin,
                enable_coverage=enable_coverage,
                deadline=deadline,
            )
            b_outcomes = f_before.result()
            a_outcomes = f_after.result()
        for _, _, fn_cases in shard:
            for c in fn_cases:
                deltas.append(compare_outcomes(c, b_outcomes[c.case_id], a_outcomes[c.case_id]))

    if node_bin is not None:
        for shard in ts_shards:
            if deadline is not None and (deadline - time.monotonic()) < 0.35:
                if degraded_reasons is not None and "budget_seconds_exceeded" not in degraded_reasons:
                    degraded_reasons.append("budget_seconds_exceeded")
                break
            rem_timeout = timeout_seconds
            if deadline is not None:
                rem_timeout = max(0.35, min(timeout_seconds, deadline - time.monotonic()))
            before_shard = [(m, (cs[0].before_symbol or q), cs) for m, q, cs in shard]
            b_meta: dict[str, Any] = {}
            a_meta: dict[str, Any] = {}
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_before = pool.submit(
                    _invoke_ts_batch_worker,
                    before_dir,
                    before_shard,
                    rem_timeout,
                    enable_audit_wall,
                    node_bin,
                    stub_named_exports=stub_named_exports,
                    enable_coverage=enable_coverage,
                    meta_out=b_meta,
                    deadline=deadline,
                )
                f_after = pool.submit(
                    _invoke_ts_batch_worker,
                    after_dir,
                    shard,
                    rem_timeout,
                    enable_audit_wall,
                    node_bin,
                    stub_named_exports=stub_named_exports,
                    enable_coverage=enable_coverage,
                    meta_out=a_meta,
                    deadline=deadline,
                )
                b_outcomes = f_before.result()
                a_outcomes = f_after.result()
            if ts_meta_out is not None:
                if a_meta.get("coverage_enabled") or b_meta.get("coverage_enabled"):
                    ts_meta_out["coverage_enabled"] = True
                ts_meta_out.setdefault("stubbed_dependencies", set()).update(a_meta.get("stubbed_dependencies") or ())
                ts_meta_out.setdefault("stubbed_dependencies", set()).update(b_meta.get("stubbed_dependencies") or ())
            for _, _, fn_cases in shard:
                for c in fn_cases:
                    deltas.append(compare_outcomes(c, b_outcomes[c.case_id], a_outcomes[c.case_id]))

    return deltas, case_by_id


def _ablation_alt_value(val: Any) -> Any:
    """Return a distinct same-type perturbation for causal-parameter ablation."""
    if isinstance(val, bool):
        return not val
    if isinstance(val, int):
        return 1 if val == 0 else 0
    if isinstance(val, float):
        return 1.0 if val == 0.0 else 0.0
    if isinstance(val, str):
        return "x" if val == "" else ""
    if isinstance(val, list):
        return [1] if not val else []
    if isinstance(val, dict):
        if "__py__" in val or "__js__" in val or "__cassette_dep__" in val:
            return None
        return {"_probe": 1} if not val else {}
    if val is None:
        return 1
    return None


def _shrink_variants_for_value(val: Any) -> list[Any]:
    if isinstance(val, dict):
        if not val or "__py__" in val or "__js__" in val or "__cassette_dep__" in val:
            return []
        keys = list(val.keys())
        out: list[Any] = [{}]
        if len(keys) > 1:
            for k in keys[:4]:
                out.append({kk: vv for kk, vv in val.items() if kk != k})
        return out
    if isinstance(val, list):
        if not val:
            return []
        out_l: list[Any] = [[]]
        if len(val) > 1:
            out_l.append([val[0]])
            out_l.append(val[: len(val) // 2])
        return out_l
    if isinstance(val, str) and len(val) > 8:
        return ["", val[: len(val) // 2]]
    if isinstance(val, int) and not isinstance(val, bool) and abs(val) > 10:
        return [0]
    return []


def _run_flake_and_shrink_pass(
    before_dir: Path,
    after_dir: Path,
    deltas: list[ExecutionDelta],
    case_by_id: dict[str, CounterExample],
    cf_by_sym: dict[tuple[str, str], ChangedFunction],
    *,
    timeout_seconds: float,
    enable_audit_wall: bool,
    py_bin: str,
    node_bin: str | None,
    stub_named_exports: dict[str, list[str]] | None = None,
    deadline: float | None = None,
) -> set[str]:
    """Single-batch 2x deterministic flake guard + structured counterexample shrink + causal_params ablation."""
    flaky_ids: set[str] = set()
    candidates = [
        d
        for d in deltas
        if d.diverged
        and d.delta_kind not in {"timeout", "sandbox_blocked", "worker_error"}
        and d.case_id in case_by_id
    ]
    if not candidates:
        return flaky_ids
    if deadline is not None and time.monotonic() >= deadline:
        return flaky_ids

    # Limit to representative witnesses (at most 16 across PR) so this pass stays sub-second
    seen_sym_kind: dict[tuple[str, str, str], int] = {}
    selected: list[ExecutionDelta] = []
    for d in candidates:
        sk = (d.module_path, d.target_symbol, d.delta_kind)
        if seen_sym_kind.get(sk, 0) >= 2:
            continue
        seen_sym_kind[sk] = seen_sym_kind.get(sk, 0) + 1
        selected.append(d)
        if len(selected) >= 16:
            break

    probe_cases: list[CounterExample] = []
    # Maps probe_case_id -> (orig_case_id, probe_kind, param_name_or_none)
    probe_meta: dict[str, tuple[str, str, str | None]] = {}
    delta_by_id = {d.case_id: d for d in selected}

    for d in selected:
        orig_case = case_by_id[d.case_id]
        # 1. Exact 2x flake re-verification clone
        flake_id = f"__flake__::{d.case_id}"
        probe_cases.append(orig_case.model_copy(update={"case_id": flake_id}))
        probe_meta[flake_id] = (d.case_id, "flake", None)

        # 2. Structured shrink & causal_params ablation (Python kwargs/args)
        if orig_case.language != "python":
            if len(orig_case.args) == 1:
                cf = cf_by_sym.get((d.module_path, d.target_symbol))
                if cf and cf.before and cf.before.parameters:
                    d.causal_params = [cf.before.parameters[0].name]
            continue

        cf = cf_by_sym.get((d.module_path, d.target_symbol))
        opt_params = {
            p.name for p in (cf.before.parameters if (cf and cf.before) else []) if p.has_default
        }
        all_param_items: list[tuple[str, Any, bool]] = []  # (label, value, is_kw)
        for k, v in orig_case.kwargs.items():
            all_param_items.append((k, v, True))
        for i, v in enumerate(orig_case.args):
            pname = f"arg{i}"
            if cf and cf.before and i < len(cf.before.parameters):
                pname = cf.before.parameters[i].name
            all_param_items.append((pname, v, False))

        if len(all_param_items) == 1 and not any(isinstance(v, (dict, list)) for _, v, _ in all_param_items):
            d.causal_params = [all_param_items[0][0]]
            continue

        # Generate up to 10 shrink/ablation probes per witness
        per_witness = 0
        # 2a. Optional parameter drop probes
        for k in list(orig_case.kwargs.keys()):
            if k in opt_params and per_witness < 10:
                pid = f"__shrink__::{d.case_id}::drop::{k}"
                new_kw = {kk: copy.deepcopy(vv) for kk, vv in orig_case.kwargs.items() if kk != k}
                probe_cases.append(orig_case.model_copy(update={"case_id": pid, "kwargs": new_kw}))
                probe_meta[pid] = (d.case_id, "shrink", k)
                per_witness += 1

        # 2b. Container / long-scalar shrink probes
        for k, v in orig_case.kwargs.items():
            for s_idx, sv in enumerate(_shrink_variants_for_value(v)):
                if per_witness >= 10:
                    break
                pid = f"__shrink__::{d.case_id}::val::{k}::{s_idx}"
                new_kw = copy.deepcopy(orig_case.kwargs)
                new_kw[k] = sv
                probe_cases.append(orig_case.model_copy(update={"case_id": pid, "kwargs": new_kw}))
                probe_meta[pid] = (d.case_id, "shrink", k)
                per_witness += 1

        # 2c. Single-param ablation probes to identify causal_params
        for k, v in orig_case.kwargs.items():
            if per_witness >= 12:
                break
            alt = _ablation_alt_value(v)
            if alt == v:
                continue
            pid = f"__ablate__::{d.case_id}::{k}"
            new_kw = copy.deepcopy(orig_case.kwargs)
            new_kw[k] = alt
            probe_cases.append(orig_case.model_copy(update={"case_id": pid, "kwargs": new_kw}))
            probe_meta[pid] = (d.case_id, "ablate", k)
            per_witness += 1

    if not probe_cases:
        return flaky_ids

    probe_deltas, _ = _execute_pair_batches(
        before_dir,
        after_dir,
        probe_cases,
        timeout_seconds=max(timeout_seconds, 1.5),
        enable_audit_wall=enable_audit_wall,
        py_bin=py_bin,
        node_bin=node_bin,
        stub_named_exports=stub_named_exports,
        deadline=deadline,
        enable_coverage=False,
    )

    shrunk_candidates: dict[str, list[ExecutionDelta]] = {}
    ablation_stopped: dict[str, list[str]] = {}
    shrink_rejected: dict[str, set[str]] = {}
    shrink_kept: dict[str, set[str]] = {}

    for pd in probe_deltas:
        meta = probe_meta.get(pd.case_id)
        if meta is None:
            continue
        orig_id, pkind, pname = meta
        orig_d = delta_by_id.get(orig_id)
        if orig_d is None:
            continue

        if pkind == "flake":
            # Transient worker timeout/error during hot re-run is inconclusive, not proof of flakiness.
            if pd.delta_kind in {"timeout", "worker_error"}:
                continue
            reproduced = pd.diverged and pd.delta_kind == orig_d.delta_kind
            if reproduced and orig_d.before.status == "ok" and pd.before.status == "ok":
                if not _values_equal(orig_d.before.return_json, pd.before.return_json):
                    reproduced = False
            if reproduced and orig_d.after.status == "ok" and pd.after.status == "ok":
                if not _values_equal(orig_d.after.return_json, pd.after.return_json):
                    reproduced = False
            if not reproduced:
                orig_d.flaky = True
                orig_d.diverged = False
                orig_d.severity = "low"
                orig_d.catch_strength = "FLAKE_DISCARDED"
                orig_d.catch_rationale = "Secondary same-batch hot re-verification disagreed; discarded as non-deterministic flake."
                orig_d.headline = f"[Flaky divergence discarded] {orig_d.headline}"
                flaky_ids.add(orig_id)
        elif pkind == "shrink" and pname is not None:
            if pd.diverged and pd.delta_kind == orig_d.delta_kind:
                shrunk_candidates.setdefault(orig_id, []).append(pd)
                shrink_kept.setdefault(orig_id, set()).add(pname)
            else:
                shrink_rejected.setdefault(orig_id, set()).add(pname)
        elif pkind == "ablate" and pname is not None:
            if not (pd.diverged and pd.delta_kind == orig_d.delta_kind):
                ablation_stopped.setdefault(orig_id, []).append(pname)

    for orig_id, orig_d in delta_by_id.items():
        if orig_d.flaky:
            continue
        sh_list = shrunk_candidates.get(orig_id, [])
        if sh_list:
            best = min(sh_list, key=lambda x: len(x.inputs_repr))
            if len(best.inputs_repr) < len(orig_d.inputs_repr):
                orig_d.shrunk_inputs_repr = sanitize_text(best.inputs_repr)
        causal = list(dict.fromkeys(ablation_stopped.get(orig_id, [])))
        if not causal:
            # Fallback to params whose shrink was rejected while another param shrank cleanly
            rej = sorted(shrink_rejected.get(orig_id, set()) - shrink_kept.get(orig_id, set()))
            if rej:
                causal = rej
        if causal:
            orig_d.causal_params = causal

    return flaky_ids


def run_differential_sandbox_v3(
    before_dir: Path,
    after_dir: Path,
    cases: list[CounterExample],
    *,
    changed_functions: list[ChangedFunction] | None = None,
    timeout_seconds: float = 4.0,
    enable_audit_wall: bool = True,
    python_executable: str | None = None,
    enable_ts_sandbox: bool = True,
    enable_greybox_fuzz: bool = True,
    per_fn_fuzz_budget_ms: float = 250.0,
    budget_seconds: float | None = None,
    stub_named_exports: dict[str, list[str]] | None = None,
    priority_by_symbol: dict[tuple[str, str], int] | None = None,
    enable_flake_and_shrink: bool = True,
) -> SandboxRunResult:
    """Full v3 differential sandbox runner with module sharding, diff coverage, Stage-2 greybox,
    2x flake guard, structured counterexample shrinking, and SandboxTelemetry.
    """
    if not cases:
        return SandboxRunResult()

    deadline = (time.monotonic() + budget_seconds) if budget_seconds is not None else None
    py_bin = python_executable or sys.executable
    node_bin = detect_node_executable() if enable_ts_sandbox else None
    degraded_reasons: list[str] = []
    if not enable_ts_sandbox and any(c.language in {"typescript", "javascript"} for c in cases):
        degraded_reasons.append("ts_sandbox_disabled")
    elif enable_ts_sandbox and node_bin is None and any(c.language in {"typescript", "javascript"} for c in cases):
        degraded_reasons.append("node_unavailable")

    ts_meta: dict[str, Any] = {"coverage_enabled": False, "stubbed_dependencies": set()}
    all_deltas, case_by_id = _execute_pair_batches(
        before_dir,
        after_dir,
        cases,
        timeout_seconds=timeout_seconds,
        enable_audit_wall=enable_audit_wall,
        py_bin=py_bin,
        node_bin=node_bin,
        stub_named_exports=stub_named_exports,
        priority_by_symbol=priority_by_symbol,
        deadline=deadline,
        degraded_reasons=degraded_reasons,
        ts_meta_out=ts_meta,
        enable_coverage=True,
    )

    cf_by_sym: dict[tuple[str, str], ChangedFunction] = {
        (cf.module_path, cf.qualname): cf for cf in (changed_functions or [])
    }

    def _compute_all_cov(cur_deltas: list[ExecutionDelta]) -> dict[tuple[str, str], DiffCoverageTelemetry]:
        by_sym: dict[tuple[str, str], list[ExecutionDelta]] = {}
        for d in cur_deltas:
            by_sym.setdefault((d.module_path, d.target_symbol), []).append(d)
        cov_map: dict[tuple[str, str], DiffCoverageTelemetry] = {}
        for sym_k, fn_deltas in by_sym.items():
            cf = cf_by_sym.get(sym_k)
            if cf is not None:
                cov_map[sym_k] = _compute_diff_coverage_for_symbol(
                    cf,
                    fn_deltas,
                    ts_coverage_enabled=bool(ts_meta.get("coverage_enabled", False)),
                )
        return cov_map

    diff_cov_map = _compute_all_cov(all_deltas)

    # Stage-2 Micro-Greybox Lazy Launch: pierce dominating guards on uncovered, non-diverged Python symbols
    if enable_greybox_fuzz and cf_by_sym and (deadline is None or time.monotonic() < deadline):
        from pr_autopsy.counterexample import generate_greybox_mutations

        stage2_cases: list[CounterExample] = []
        deltas_by_sym: dict[tuple[str, str], list[ExecutionDelta]] = {}
        for d in all_deltas:
            deltas_by_sym.setdefault((d.module_path, d.target_symbol), []).append(d)

        for sym_k, cov in diff_cov_map.items():
            if deadline is not None and time.monotonic() >= deadline:
                if "budget_seconds_exceeded" not in degraded_reasons:
                    degraded_reasons.append("budget_seconds_exceeded")
                break
            cf = cf_by_sym.get(sym_k)
            if cf is None or cf.language != "python" or cf.is_test or cf.change_type != "modified":
                continue
            fn_deltas = deltas_by_sym.get(sym_k, [])
            if any(d.diverged for d in fn_deltas):
                continue
            if cov.changed_lines_total <= 0 or cov.diff_reachability_pct >= 100.0:
                continue
            executed_pairs = [
                (case_by_id[d.case_id], list(d.after.executed_lines))
                for d in fn_deltas
                if d.case_id in case_by_id and d.after.status != "worker_error"
            ]
            if not executed_pairs:
                continue
            t_fuzz0 = time.perf_counter()
            muts = generate_greybox_mutations(cf, executed_pairs, max_mutations=6)
            if ((time.perf_counter() - t_fuzz0) * 1000.0) <= max(per_fn_fuzz_budget_ms * 4.0, 1000.0):
                for m in muts:
                    m.generator = "greybox_mutation"
                    stage2_cases.append(m)

        if stage2_cases:
            s2_deltas, s2_cases_map = _execute_pair_batches(
                before_dir,
                after_dir,
                stage2_cases,
                timeout_seconds=timeout_seconds,
                enable_audit_wall=enable_audit_wall,
                py_bin=py_bin,
                node_bin=node_bin,
                stub_named_exports=stub_named_exports,
                priority_by_symbol=priority_by_symbol,
                deadline=deadline,
                degraded_reasons=degraded_reasons,
                ts_meta_out=ts_meta,
                enable_coverage=True,
            )
            all_deltas.extend(s2_deltas)
            case_by_id.update(s2_cases_map)
            diff_cov_map = _compute_all_cov(all_deltas)

    # Same-batch 2x Flake Re-verification + Structured Counterexample Shrink + Causal Params
    flaky_ids: set[str] = set()
    if enable_flake_and_shrink:
        flaky_ids = _run_flake_and_shrink_pass(
            before_dir,
            after_dir,
            all_deltas,
            case_by_id,
            cf_by_sym,
            timeout_seconds=timeout_seconds,
            enable_audit_wall=enable_audit_wall,
            py_bin=py_bin,
            node_bin=node_bin,
            stub_named_exports=stub_named_exports,
            deadline=deadline,
        )

    # Aggregate SandboxTelemetry
    worker_error_count = sum(
        1
        for d in all_deltas
        if d.delta_kind == "worker_error" or d.before.status == "worker_error" or d.after.status == "worker_error"
    )
    stub_hits: set[str] = set()
    for d in all_deltas:
        for side in (d.before, d.after):
            if side.stub_dependency_hit:
                stub_hits.add(side.stub_dependency_path or "unknown_stub")
    if worker_error_count > 0 and "worker_errors_present" not in degraded_reasons:
        degraded_reasons.append("worker_errors_present")
    if stub_hits and "stub_dependency_invoked" not in degraded_reasons:
        degraded_reasons.append("stub_dependency_invoked")

    measured_covs = [
        c for c in diff_cov_map.values() if c.changed_lines_total > 0 and c.verification_status != "NOT_APPLICABLE"
    ]
    if measured_covs:
        effective_cov_pct = round(
            sum(c.diff_reachability_pct for c in measured_covs) / len(measured_covs), 1
        )
        if any(c.verification_status == "UNVERIFIED_UNREACHED" for c in measured_covs):
            if "unreached_changed_lines" not in degraded_reasons:
                degraded_reasons.append("unreached_changed_lines")
    elif all_deltas:
        ok_ratio = (len(all_deltas) - worker_error_count) / len(all_deltas)
        effective_cov_pct = round(ok_ratio * 100.0, 1)
    else:
        effective_cov_pct = 0.0

    telemetry = SandboxTelemetry(
        effective_coverage_pct=effective_cov_pct,
        worker_error_count=worker_error_count,
        stub_dependency_hits=sorted(stub_hits),
        degraded_reasons=degraded_reasons,
    )

    all_deltas.sort(
        key=lambda d: (
            0 if d.diverged else 1,
            _DELTA_RANK.get(d.delta_kind, 50),
            len(d.inputs_repr),
        )
    )
    return SandboxRunResult(
        deltas=all_deltas,
        diff_coverage_by_symbol=diff_cov_map,
        telemetry=telemetry,
        flaky_case_ids=flaky_ids,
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
    """Execute counterexamples against before & after snapshots in isolated batch subprocesses."""
    return run_differential_sandbox_v3(
        before_dir,
        after_dir,
        cases,
        timeout_seconds=timeout_seconds,
        enable_audit_wall=enable_audit_wall,
        python_executable=python_executable,
        enable_ts_sandbox=enable_ts_sandbox,
        enable_greybox_fuzz=False,
        enable_flake_and_shrink=False,
    ).deltas
