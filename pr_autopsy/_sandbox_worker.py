"""Standalone isolated worker process for executing Python counterexamples under PEP 578 Audit Wall.

Security & execution improvements in v2.0:
- Installs the PEP 578 `sys.addaudithook` BEFORE importing target PR modules (blocking import-time
  file writes, network requests, and subprocess execution while permitting read-only module loading).
- Supports `async def` functions via `asyncio.run(...)`.
- Supports parameterized class instantiation (`init_kwargs`), dataclass/Pydantic methods, staticmethods,
  classmethods, and nested classes (`Outer.Inner.method`).
- Dedicated WORKER_ERROR_EXIT_CODE = 35 separates harness/import failures from target exceptions.
"""

from __future__ import annotations

import ast
import asyncio
import builtins
import contextlib
import copy
import dataclasses
import datetime
import decimal
import enum
import importlib
import importlib.util
import inspect
import io
import json
import math
import os
import re
import site
import sys
import time
import traceback
import typing
import uuid
from pathlib import Path
from typing import Any, Callable

WORKER_ERROR_EXIT_CODE = 35
_MAX_JSON_NODES = 2500
_MAX_STR_LEN = 4096

try:
    from pr_autopsy.redaction import (
        REDACTED_SECRET as _REDACTED_SECRET,
        collect_secret_strings as _collect_secret_strings,
        is_sensitive_key as _is_sensitive_key,
        redact_secrets as _redact_secrets_text,
        sanitize_text as _sanitize_text_fn,
    )
except Exception:  # pragma: no cover - standalone fallback if package parent unavailable
    _REDACTED_SECRET = "[REDACTED_SECRET]"
    _FALLBACK_SENSITIVE_KEY_RE = re.compile(
        r"(?i)(?:^|_|-)(?:password|passwd|pwd|passphrase|secret|api_?key|access_?key|"
        r"private_?key|signing_?key|token|credential|credentials|auth_?header|authorization|bearer|cookie|session_?id|dsn)(?:$|_|-)"
    )
    _FALLBACK_NON_SECRET_SUFFIX_RE = re.compile(
        r"(?i)(?:_count|_len|_length|_size|_limit|_max|_min|_budget|_used|_expired|_valid|_present|_enabled|_required)$"
    )
    _FALLBACK_SECRET_VAL_RES = (
        re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"),
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        re.compile(r"\beyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{6,}\b"),
    )
    _FALLBACK_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-_=]{12,}(?:\.[A-Za-z0-9\-_=]+){0,2})\b")

    def _is_sensitive_key(key: str) -> bool:
        if not key or not isinstance(key, str):
            return False
        if _FALLBACK_NON_SECRET_SUFFIX_RE.search(key.strip()):
            return False
        return bool(_FALLBACK_SENSITIVE_KEY_RE.search(key.strip()))

    def _collect_secret_strings(obj: Any, key_hint: str = "", *, min_len: int = 6, _depth: int = 0, _out: set[str] | None = None) -> set[str]:
        out = _out if _out is not None else set()
        if _depth > 5:
            return out
        if isinstance(obj, str):
            s = obj.strip()
            if _is_sensitive_key(key_hint) and len(s) >= min_len:
                out.add(obj)
                if s != obj:
                    out.add(s)
            return out
        if isinstance(obj, dict):
            for k, v in obj.items():
                _collect_secret_strings(v, str(k), min_len=min_len, _depth=_depth + 1, _out=out)
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                _collect_secret_strings(item, key_hint, min_len=min_len, _depth=_depth + 1, _out=out)
        return out

    def _redact_secrets_text(text: str, *, extra_secrets: Any = None) -> str:
        if not text or not isinstance(text, str):
            return text
        s = text
        if extra_secrets:
            for sec in sorted({str(x) for x in extra_secrets if isinstance(x, str) and len(x) >= 6}, key=len, reverse=True):
                if sec in s:
                    s = s.replace(sec, _REDACTED_SECRET)
        s = _FALLBACK_BEARER_RE.sub(r"\1[REDACTED_TOKEN]", s)
        for pat in _FALLBACK_SECRET_VAL_RES:
            s = pat.sub(_REDACTED_SECRET, s)
        return s

    def _sanitize_text_fn(text: str, *, repo_root: str = "", extra_secrets: Any = None) -> str:
        return _redact_secrets_text(text, extra_secrets=extra_secrets)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:token|secret|password|passwd|api_?key|authorization|auth_?header|bearer|credential|private_?key)",
    re.IGNORECASE,
)

_BUILTIN_SCALAR_METHOD_NAMES: frozenset[str] = frozenset(
    m
    for cls in (str, int, float, bool, bytes, list, dict, set, tuple)
    for m in dir(cls)
    if not m.startswith("__")
)
_BUILTIN_NON_SERVICE_TYPES = (
    str,
    int,
    float,
    bool,
    bytes,
    list,
    dict,
    set,
    frozenset,
    tuple,
    Path,
    decimal.Decimal,
    uuid.UUID,
    datetime.datetime,
    datetime.date,
)
_MODULE_AST_CACHE: dict[str, ast.Module | None] = {}

_BLOCKED_OPEN_FLAGS = (
    os.O_WRONLY
    | os.O_RDWR
    | os.O_APPEND
    | os.O_CREAT
    | os.O_EXCL
    | os.O_TRUNC
)

_BLOCKED_EXACT_EVENTS = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.posix_spawn",
        "os.fork",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.rename",
        "os.replace",
        "os.mkdir",
        "os.makedirs",
        "os.chmod",
        "os.chown",
        "os.truncate",
        "socket.connect",
        "socket.bind",
        "socket.getaddrinfo",
        "socket.sendmsg",
        "socket.sendto",
        "urllib.Request",
        "webbrowser.open",
        "winreg.CreateKey",
        "winreg.DeleteKey",
        "winreg.DeleteValue",
        "winreg.SetValue",
        "winreg.SaveKey",
    }
)

_BLOCKED_PREFIXES = (
    "shutil.",
    "ftplib.",
    "smtplib.",
    "imaplib.",
    "poplib.",
    "http.client.",
)

_WALL_ACTIVE = False
_HOOK_INSTALLED = False
_IN_AUDIT_HOOK = False
_ALLOWED_READ_ROOTS: tuple[str, ...] = ()
_ALLOWED_READ_EXACT: frozenset[str] = frozenset()


class SandboxViolationError(RuntimeError):
    """Raised when target code attempts a blocked side effect inside the audit wall."""


def _configure_read_allowlist(root_dir: str) -> None:
    """Precompute normalized read-only directory allowlist before activating PEP 578 wall."""
    global _ALLOWED_READ_ROOTS, _ALLOWED_READ_EXACT
    raw_dirs: list[str] = [
        root_dir,
        os.getcwd(),
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        os.path.dirname(os.__file__),
    ]
    try:
        raw_dirs.extend(site.getsitepackages())
    except Exception:
        pass
    try:
        user_site = site.getusersitepackages()
        if user_site and user_site in sys.path:
            raw_dirs.append(user_site)
    except Exception:
        pass
    # Include existing site-packages / stdlib entries already configured on sys.path
    # (never empty/relative cwd markers or arbitrary user workspaces).
    worker_dir = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(__file__))))
    for entry in list(sys.path):
        if not entry or entry in (".", "./"):
            continue
        norm_entry = os.path.normcase(os.path.realpath(entry))
        if norm_entry == worker_dir:
            continue
        low = norm_entry.replace("\\", "/")
        if any(
            tok in low
            for tok in ("site-packages", "dist-packages", "/lib/python", "/lib/", "/dlls", ".venv/", "/venv/", "python3")
        ):
            raw_dirs.append(entry)

    # Standard OS read-only timezone metadata on POSIX
    if os.name != "nt":
        raw_dirs.extend(["/usr/share/zoneinfo", "/usr/lib/python", "/usr/local/lib/python"])

    prefixes: list[str] = []
    exact: set[str] = {
        os.path.normcase("/dev/null"),
        os.path.normcase("nul"),
        os.path.normcase(os.devnull),
        os.path.normcase("/dev/urandom"),
        os.path.normcase("/etc/localtime"),
    }
    seen_prefixes: set[str] = set()
    for d in raw_dirs:
        if not d:
            continue
        try:
            real = os.path.normcase(os.path.realpath(d))
        except Exception:
            continue
        if not real:
            continue
        exact.add(real)
        pref = real if real.endswith(os.sep) else real + os.sep
        if pref not in seen_prefixes:
            seen_prefixes.add(pref)
            prefixes.append(pref)

    _ALLOWED_READ_ROOTS = tuple(prefixes)
    _ALLOWED_READ_EXACT = frozenset(exact)


def _is_read_path_allowed(path_or_fd: Any) -> bool:
    if isinstance(path_or_fd, int):
        return True
    try:
        raw_str = os.fsdecode(path_or_fd)
    except Exception:
        return False
    low = raw_str.lower()
    if low in ("/dev/null", "nul", "/dev/urandom", "con", "conin$", "conout$"):
        return True
    if os.path.normcase(raw_str) in _ALLOWED_READ_EXACT:
        return True
    try:
        real = os.path.normcase(os.path.realpath(raw_str))
    except Exception:
        return False
    if real in _ALLOWED_READ_EXACT:
        return True
    return real.startswith(_ALLOWED_READ_ROOTS)


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    global _IN_AUDIT_HOOK
    if not _WALL_ACTIVE or _IN_AUDIT_HOOK:
        return
    if event == "open":
        path_or_fd = args[0] if len(args) > 0 else None
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        if isinstance(path_or_fd, (str, bytes, os.PathLike)):
            try:
                if os.fsdecode(path_or_fd).lower() in ("/dev/null", "nul"):
                    return
            except Exception:
                pass
        mode_writes = isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+"))
        flags_writes = isinstance(flags, int) and bool(flags & _BLOCKED_OPEN_FLAGS)
        if mode_writes or flags_writes:
            raise SandboxViolationError(f"Blocked file write via open({path_or_fd!r}, mode={mode!r})")
        _IN_AUDIT_HOOK = True
        try:
            allowed = _is_read_path_allowed(path_or_fd)
        finally:
            _IN_AUDIT_HOOK = False
        if not allowed:
            raise SandboxViolationError(f"Blocked out-of-sandbox file read via open({path_or_fd!r})")
        return

    if event == "msvcrt.open_osfhandle":
        flags = args[1] if len(args) > 1 else 0
        if isinstance(flags, int) and bool(flags & _BLOCKED_OPEN_FLAGS):
            raise SandboxViolationError(f"Blocked OS handle write via {event}")
        return

    if event in _BLOCKED_EXACT_EVENTS or event.startswith(_BLOCKED_PREFIXES):
        raise SandboxViolationError(f"Blocked side-effect audit event: {event}")


def _install_audit_hook() -> None:
    global _HOOK_INSTALLED
    if not _HOOK_INSTALLED:
        sys.addaudithook(_audit_hook)
        _HOOK_INSTALLED = True


def _truncate_str(text: str, limit: int = _MAX_STR_LEN) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "...<truncated>"


def _json_safe(value: Any, depth: int = 0, _budget: list[int] | None = None) -> Any:
    budget = _budget if _budget is not None else [0]
    if budget[0] >= _MAX_JSON_NODES:
        return "<truncated>"
    budget[0] += 1
    if depth > 6:
        return _truncate_str(repr(value))
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        return _truncate_str(value)
    if isinstance(value, decimal.Decimal):
        return {"__py__": "decimal", "v": str(value)}
    if isinstance(value, datetime.datetime):
        return {"__py__": "datetime", "v": value.isoformat()}
    if isinstance(value, datetime.date):
        return {"__py__": "date", "v": value.isoformat()}
    if isinstance(value, uuid.UUID):
        return {"__py__": "uuid", "v": str(value)}
    if isinstance(value, enum.Enum):
        return {"__enum__": f"{type(value).__qualname__}.{value.name}", "v": _json_safe(value.value, depth + 1, budget)}
    if isinstance(value, float):
        if math.isnan(value):
            return {"__float__": "NaN"}
        if math.isinf(value):
            return {"__float__": "Inf" if value > 0 else "-Inf"}
        return value
    if isinstance(value, list):
        out_list: list[Any] = []
        for v in value:
            if budget[0] >= _MAX_JSON_NODES:
                out_list.append("<truncated>")
                break
            out_list.append(_json_safe(v, depth + 1, budget))
        return out_list
    if isinstance(value, tuple):
        return {"__tuple__": [_json_safe(v, depth + 1, budget) for v in value]}
    if isinstance(value, (set, frozenset)):
        return {"__set__": sorted((_json_safe(v, depth + 1, budget) for v in value), key=repr)}
    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            if budget[0] >= _MAX_JSON_NODES:
                break
            out_dict[str(k)] = _json_safe(v, depth + 1, budget)
        return out_dict
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        try:
            return {
                "__dataclass__": type(value).__qualname__,
                "fields": _json_safe(dataclasses.asdict(value), depth + 1, budget),
            }
        except Exception:
            return {"__repr__": _truncate_str(repr(value))}
    if hasattr(value, "model_dump") and callable(value.model_dump):
        try:
            return {
                "__model__": type(value).__qualname__,
                "fields": _json_safe(value.model_dump(), depth + 1, budget),
            }
        except Exception:
            return {"__repr__": _truncate_str(repr(value))}
    return {"__repr__": _truncate_str(repr(value))}


def _redact_value(
    value: Any,
    key_hint: str | None = None,
    depth: int = 0,
    *,
    extra_secrets: set[str] | None = None,
) -> Any:
    """Recursively redact sensitive fields and secret value patterns in JSON-safe values."""
    if key_hint and _is_sensitive_key(key_hint):
        return "<REDACTED>"
    if depth > 6:
        return value
    if isinstance(value, str):
        return _sanitize_text_fn(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        return {
            str(k): (
                "<REDACTED>"
                if _is_sensitive_key(str(k))
                else _redact_value(v, None, depth + 1, extra_secrets=extra_secrets)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(v, None, depth + 1, extra_secrets=extra_secrets) for v in value]
    return value


def _decode_sentinel(value: Any) -> Any:
    """Hydrate typed `{"__py__": ...}` sentinels back into real Python objects."""
    if isinstance(value, dict):
        if "__py__" in value:
            kind = value["__py__"]
            v = value.get("v")
            try:
                if kind == "decimal":
                    return decimal.Decimal(str(v))
                if kind == "datetime":
                    return datetime.datetime.fromisoformat(str(v))
                if kind == "date":
                    return datetime.date.fromisoformat(str(v))
                if kind == "uuid":
                    return uuid.UUID(str(v))
                if kind == "path":
                    return Path(str(v))
                if kind == "set":
                    return set(_decode_sentinel(x) for x in (v or []))
            except Exception:
                return v
        return {k: _decode_sentinel(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_sentinel(v) for v in value]
    return value


def _unwrap_optional(ann: Any) -> Any:
    origin = typing.get_origin(ann)
    if origin is typing.Union or str(origin) == "<class 'types.UnionType'>":
        args = [a for a in typing.get_args(ann) if a is not type(None)]
        if len(args) == 1:
            return args[0]
    return ann


def _synthesize_default_for_hint(ann: Any, depth: int = 0) -> Any:
    """Synthesize a safe default Python instance for a live runtime type hint (supports nested dataclasses)."""
    if depth > 4 or ann is None or ann is inspect.Parameter.empty:
        return 1
    target = _unwrap_optional(ann)
    origin = typing.get_origin(target)
    if origin is not None:
        args = typing.get_args(target)
        if origin in (list, typing.Sequence, typing.Iterable, typing.MutableSequence):
            elem = _synthesize_default_for_hint(args[0], depth + 1) if args else "sample"
            return [elem]
        if origin is tuple:
            if args and len(args) == 2 and args[1] is Ellipsis:
                return (_synthesize_default_for_hint(args[0], depth + 1),)
            if args:
                return tuple(_synthesize_default_for_hint(a, depth + 1) for a in args)
            return ()
        if origin in (set, frozenset):
            elem = _synthesize_default_for_hint(args[0], depth + 1) if args else "sample"
            return frozenset({elem}) if origin is frozenset else {elem}
        if origin in (dict, typing.Mapping, typing.MutableMapping):
            k = _synthesize_default_for_hint(args[0], depth + 1) if len(args) >= 1 else "a"
            v = _synthesize_default_for_hint(args[1], depth + 1) if len(args) >= 2 else 1
            return {k: v}
        return 1

    if not isinstance(target, type) or target is typing.Any or target is object:
        return 1
    if target is bool:
        return True
    if target is int:
        return 1
    if target is float:
        return 1.0
    if target is str:
        return "sample"
    if target is bytes:
        return b"sample"
    if target is decimal.Decimal:
        return decimal.Decimal("10.00")
    if target is datetime.datetime:
        return datetime.datetime(2026, 6, 15, 12, 0, 0)
    if target is datetime.date:
        return datetime.date(2026, 6, 15)
    if target is uuid.UUID:
        return uuid.UUID("12345678-1234-5678-1234-567812345678")
    if issubclass(target, Path):
        return target("sample.txt")
    if issubclass(target, enum.Enum):
        members = list(target)
        if members:
            return members[0]
    if dataclasses.is_dataclass(target):
        return _hydrate_dataclass(target, {}, depth + 1)
    if hasattr(target, "model_validate") and hasattr(target, "model_fields"):
        return _hydrate_pydantic_model(target, {}, depth + 1)
    return 1


def _hydrate_dataclass(target: type[Any], overrides: dict[str, Any], depth: int = 0) -> Any:
    hints = typing.get_type_hints(target) if hasattr(target, "__annotations__") else {}
    field_vals: dict[str, Any] = {}
    for f in dataclasses.fields(target):
        if not f.init:
            continue
        f_hint = hints.get(f.name)
        if f.name in overrides:
            field_vals[f.name] = _coerce_value_to_hint(overrides[f.name], f_hint, depth + 1)
        elif f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING:
            field_vals[f.name] = _synthesize_default_for_hint(f_hint, depth + 1)
    return target(**field_vals)


def _hydrate_pydantic_model(target: type[Any], overrides: dict[str, Any], depth: int = 0) -> Any:
    try:
        hints = typing.get_type_hints(target)
    except Exception:
        hints = {}
    model_fields = getattr(target, "model_fields", {}) or {}
    payload: dict[str, Any] = {}
    for fname, finfo in model_fields.items():
        f_hint = hints.get(fname, getattr(finfo, "annotation", None))
        if fname in overrides:
            payload[fname] = _coerce_value_to_hint(overrides[fname], f_hint, depth + 1)
        elif hasattr(finfo, "is_required") and finfo.is_required():
            payload[fname] = _synthesize_default_for_hint(f_hint, depth + 1)
    return target.model_validate(payload)


def _coerce_value_to_hint(val: Any, ann: Any, depth: int = 0) -> Any:
    """Best-effort hydration of synthesized values against live runtime type hints."""
    if depth > 4 or val is None or ann is None or ann is inspect.Parameter.empty:
        return val
    target = _unwrap_optional(ann)
    origin = typing.get_origin(target)
    if origin is not None:
        args = typing.get_args(target)
        if origin in (list, typing.Sequence, typing.Iterable, typing.MutableSequence) and isinstance(val, list):
            if args:
                return [_coerce_value_to_hint(item, args[0], depth + 1) for item in val]
            return val
        if origin in (dict, typing.Mapping, typing.MutableMapping) and isinstance(val, dict):
            if len(args) == 2:
                return {
                    _coerce_value_to_hint(k, args[0], depth + 1): _coerce_value_to_hint(v, args[1], depth + 1)
                    for k, v in val.items()
                }
            return val
        return val
    if not isinstance(target, type) or target is typing.Any or target is object:
        return val
    try:
        if isinstance(val, target):
            return val
    except TypeError:
        return val
    try:
        if target is decimal.Decimal and isinstance(val, (int, float, str)) and not isinstance(val, bool):
            return decimal.Decimal(str(val))
        if target is datetime.datetime and isinstance(val, str):
            return datetime.datetime.fromisoformat(val)
        if target is datetime.date and isinstance(val, str):
            return datetime.date.fromisoformat(val)
        if target is uuid.UUID and isinstance(val, str):
            return uuid.UUID(val)
        if issubclass(target, Path) and isinstance(val, str):
            return target(val)
        if issubclass(target, enum.Enum):
            for member in target:
                if member.value == val or member.name == val:
                    return member
            members = list(target)
            if members:
                return members[0]
        if dataclasses.is_dataclass(target):
            overrides = val if isinstance(val, dict) else {}
            return _hydrate_dataclass(target, overrides, depth + 1)
        if hasattr(target, "model_validate") and hasattr(target, "model_fields"):
            overrides = val if isinstance(val, dict) else {}
            return _hydrate_pydantic_model(target, overrides, depth + 1)
    except Exception:
        return val
    return val


def _is_framework_param_descriptor(obj: Any) -> bool:
    """Detect Typer/FastAPI/Click default descriptor wrappers (OptionInfo, ArgumentInfo, Query, etc.)."""
    if obj is None or obj is inspect.Parameter.empty:
        return False
    cls = type(obj)
    mod = getattr(cls, "__module__", "") or ""
    if mod.startswith(("typer.", "fastapi.", "click.")):
        return hasattr(obj, "default")
    return cls.__name__ in {"OptionInfo", "ArgumentInfo"} and hasattr(obj, "default")


def _hydrate_call_inputs(fn: Any, args: list[Any], kwargs: dict[str, Any]) -> tuple[list[Any], dict[str, Any]]:
    decoded_args = [_decode_sentinel(a) for a in args]
    decoded_kwargs = {k: _decode_sentinel(v) for k, v in kwargs.items()}
    try:
        sig = inspect.signature(fn)
    except Exception:
        return decoded_args, decoded_kwargs
    try:
        hints = typing.get_type_hints(fn)
    except Exception:
        hints = {}

    param_list = list(sig.parameters.values())
    hydrated_args = [
        _coerce_value_to_hint(val, hints.get(param_list[i].name)) if i < len(param_list) else val
        for i, val in enumerate(decoded_args)
    ]
    hydrated_kwargs = {
        k: _coerce_value_to_hint(v, hints.get(k))
        for k, v in decoded_kwargs.items()
    }

    # Unwrap Typer/FastAPI/Click OptionInfo/ArgumentInfo default descriptors for omitted params
    # so direct invocation of `@app.command` functions uses real default values instead of OptionInfo objects.
    bound_pos_names = {param_list[i].name for i in range(min(len(hydrated_args), len(param_list)))}
    for p in param_list:
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if p.name in bound_pos_names or p.name in hydrated_kwargs:
            continue
        if _is_framework_param_descriptor(p.default):
            raw_default = getattr(p.default, "default", None)
            if raw_default is Ellipsis:
                hydrated_kwargs[p.name] = _synthesize_default_for_hint(hints.get(p.name))
            else:
                hydrated_kwargs[p.name] = _coerce_value_to_hint(raw_default, hints.get(p.name))

    return hydrated_args, hydrated_kwargs


def _load_target_module(root_dir: str, module_relpath: str) -> Any:
    root = Path(root_dir).resolve()
    src_dir = root / "src"
    if src_dir.is_dir() and str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    rel = Path(module_relpath)
    full_path = (root / rel).resolve()
    if not full_path.exists():
        raise FileNotFoundError(f"Target module not found: {full_path}")

    parts = list(rel.with_suffix("").parts)
    # Support standard `src/<pkg>/...` layout cleanly
    pkg_base = root
    pkg_parts = list(parts)
    if len(pkg_parts) >= 2 and pkg_parts[0] == "src" and src_dir.is_dir():
        pkg_base = src_dir
        pkg_parts = pkg_parts[1:]

    is_pkg = all((pkg_base / Path(*pkg_parts[:i]) / "__init__.py").exists() for i in range(1, len(pkg_parts)))
    if is_pkg and pkg_parts:
        module_name = ".".join(pkg_parts)
        return importlib.import_module(module_name)

    safe_name = f"_pr_autopsy_target_{abs(hash(str(full_path)))}"
    spec = importlib.util.spec_from_file_location(safe_name, str(full_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to build module spec for {full_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[safe_name] = module
    spec.loader.exec_module(module)
    return module


class EffectTraceRecorder:
    """Records 1-Hop dependency invocations with redacted argument summaries for differential auditing."""

    _MAX_SUMMARIES_PER_CALLEE = 32

    def __init__(self) -> None:
        self._order: list[str] = []
        self._entries: dict[str, dict[str, Any]] = {}
        self._seq: int = 0
        self._secrets: set[str] = set()

    def add_secrets(self, secrets: typing.Iterable[str]) -> None:
        for s in secrets:
            if isinstance(s, str) and len(s) >= 6:
                self._secrets.add(s)

    def record(self, callee: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        idx = self._seq
        self._seq += 1
        _collect_secret_strings(kwargs, _out=self._secrets)
        entry = self._entries.get(callee)
        if entry is None:
            entry = {
                "callee": callee,
                "call_count": 0,
                "args_summaries": [],
                "first_args_summary": None,
                "sequence_indices": [],
            }
            self._entries[callee] = entry
            self._order.append(callee)

        entry["call_count"] += 1
        if len(entry["sequence_indices"]) < self._MAX_SUMMARIES_PER_CALLEE:
            entry["sequence_indices"].append(idx)
        if len(entry["args_summaries"]) < self._MAX_SUMMARIES_PER_CALLEE:
            summary = {
                "args": [_redact_value(_json_safe(a), extra_secrets=self._secrets) for a in args],
                "kwargs": {
                    str(k): _redact_value(_json_safe(v), key_hint=str(k), extra_secrets=self._secrets)
                    for k, v in kwargs.items()
                },
            }
            if entry["first_args_summary"] is None:
                entry["first_args_summary"] = summary
            entry["args_summaries"].append(summary)

    def to_effect_trace(self, extra_secrets: set[str] | None = None) -> list[dict[str, Any]]:
        merged = self._secrets | (extra_secrets or set())
        if not merged:
            return [self._entries[callee] for callee in self._order]
        out: list[dict[str, Any]] = []
        for callee in self._order:
            e = self._entries[callee]
            out.append(
                {
                    **e,
                    "first_args_summary": _redact_value(e["first_args_summary"], extra_secrets=merged),
                    "args_summaries": _redact_value(e["args_summaries"], extra_secrets=merged),
                }
            )
        return out


def _hydrate_cassette_exception(exc_spec: Any) -> BaseException:
    if isinstance(exc_spec, dict):
        exc_type_name = str(exc_spec.get("type") or "RuntimeError")
        exc_msg = str(exc_spec.get("message") or "")
    else:
        exc_type_name = "RuntimeError"
        exc_msg = str(exc_spec)
    exc_cls = getattr(builtins, exc_type_name, None)
    if isinstance(exc_cls, type) and issubclass(exc_cls, BaseException):
        try:
            return exc_cls(exc_msg)
        except Exception:
            return RuntimeError(f"{exc_type_name}: {exc_msg}")
    return RuntimeError(f"{exc_type_name}: {exc_msg}")


def _interaction_args_sig(args: Any, kwargs: Any) -> str:
    safe_args = [_redact_value(_json_safe(a)) for a in (args or ())]
    safe_kwargs = {
        str(k): _redact_value(_json_safe(v), key_hint=str(k))
        for k, v in (kwargs or {}).items()
    }
    return json.dumps({"a": safe_args, "k": safe_kwargs}, sort_keys=True, ensure_ascii=False)


class CassetteProxy:
    """Offline 1-Hop dependency replay proxy that records calls into EffectTraceRecorder."""

    def __init__(
        self,
        prefix: str,
        interactions_by_callee: dict[str, list[dict[str, Any]]],
        recorder: EffectTraceRecorder,
        *,
        cursors: dict[str, int] | None = None,
        fallback_return: Any = None,
    ) -> None:
        object.__setattr__(self, "_prefix", prefix)
        object.__setattr__(self, "_interactions_by_callee", interactions_by_callee)
        object.__setattr__(self, "_recorder", recorder)
        object.__setattr__(self, "_cursors", cursors if cursors is not None else {})
        object.__setattr__(self, "_fallback_return", fallback_return)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        child_prefix = f"{self._prefix}.{name}" if self._prefix else name
        return CassetteProxy(
            child_prefix,
            self._interactions_by_callee,
            self._recorder,
            cursors=self._cursors,
            fallback_return=self._fallback_return,
        )

    def _lookup_interactions(self) -> tuple[str, list[dict[str, Any]]]:
        callees: dict[str, list[dict[str, Any]]] = self._interactions_by_callee
        prefix: str = self._prefix
        if prefix in callees:
            return prefix, callees[prefix]
        if prefix.startswith("self."):
            stripped = prefix[5:]
            if stripped in callees:
                return stripped, callees[stripped]
        else:
            prefixed = f"self.{prefix}"
            if prefixed in callees:
                return prefixed, callees[prefixed]
        # Match by tail attribute if unique (e.g. `requests.post` vs `post`)
        tail = prefix.rsplit(".", 1)[-1]
        matches = [k for k in callees if k == tail or k.endswith(f".{tail}")]
        if len(matches) == 1:
            return matches[0], callees[matches[0]]
        return prefix, []

    def _select_interaction(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any] | None:
        key, items = self._lookup_interactions()
        if not items:
            return None
        call_sig = _interaction_args_sig(args, kwargs)
        cursors: dict[str, int] = self._cursors
        cur_idx = cursors.get(key, 0)
        # Prefer exact argument match starting from current cursor, then anywhere in list
        for offset in range(len(items)):
            idx = (cur_idx + offset) % len(items)
            cand = items[idx]
            cand_sig = _interaction_args_sig(cand.get("args", []), cand.get("kwargs", {}))
            if cand_sig == call_sig:
                cursors[key] = idx + 1
                return cand
        # Fallback: sequential replay clamped to last recorded interaction (preserves amplification tracing)
        chosen_idx = min(cur_idx, len(items) - 1)
        cursors[key] = cur_idx + 1
        return items[chosen_idx]

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._recorder.record(self._prefix, args, kwargs)
        matched = self._select_interaction(args, kwargs)
        if matched is None:
            return copy.deepcopy(self._fallback_return)
        exc_spec = matched.get("exception")
        is_async = bool(matched.get("is_async", False))
        if exc_spec:
            exc_obj = _hydrate_cassette_exception(exc_spec)
            if is_async:
                async def _raise_async() -> Any:
                    raise exc_obj

                return _raise_async()
            raise exc_obj
        ret_val = copy.deepcopy(_decode_sentinel(matched.get("return_value")))
        if is_async:
            async def _ret_async() -> Any:
                return ret_val

            return _ret_async()
        return ret_val

    def __repr__(self) -> str:
        return f"<CassetteProxy {self._prefix}>"


def _parse_cassette_interactions(cassette: Any) -> list[dict[str, Any]]:
    if not cassette:
        return []
    if isinstance(cassette, list):
        return [it for it in cassette if isinstance(it, dict) and it.get("callee")]
    if isinstance(cassette, dict):
        raw = cassette.get("interactions", [])
        if isinstance(raw, list):
            return [it for it in raw if isinstance(it, dict) and it.get("callee")]
    return []


@contextlib.contextmanager
def _cassette_runtime_scope(
    module: Any,
    cassette: Any,
    module_relpath: str = "",
) -> typing.Iterator[tuple[EffectTraceRecorder, dict[str, CassetteProxy], dict[str, CassetteProxy]]]:
    """Prepare 1-Hop CassetteProxies and temporary module boundary patches with guaranteed restoration."""
    recorder = EffectTraceRecorder()
    interactions = _parse_cassette_interactions(cassette)
    if not interactions:
        yield recorder, {}, {}
        return

    by_callee: dict[str, list[dict[str, Any]]] = {}
    self_attr_names: set[str] = set()
    arg_dep_names: set[str] = set()
    module_specs: dict[tuple[str, str], str] = {}

    for it in interactions:
        callee = str(it["callee"])
        by_callee.setdefault(callee, []).append(it)
        kind = str(it.get("kind") or "")
        if kind == "self_attr" or (not kind and callee.startswith("self.")):
            attr = str(it.get("attr") or "").strip()
            if not attr and callee.startswith("self."):
                parts = callee.split(".")
                if len(parts) >= 2:
                    attr = parts[1]
            if attr:
                self_attr_names.add(attr)
        elif kind == "arg_dep":
            pname = str(it.get("param_name") or "").strip()
            if not pname:
                pname = callee.split(".", 1)[0]
            if pname:
                arg_dep_names.add(pname)
        elif kind == "module_boundary":
            mod_name = str(it.get("module") or "").strip()
            attr_name = str(it.get("attr") or "").strip()
            if not attr_name and "." in callee:
                mod_name = mod_name or callee.rsplit(".", 1)[0]
                attr_name = callee.rsplit(".", 1)[1]
            elif not attr_name:
                attr_name = callee
            if attr_name:
                module_specs[(mod_name, attr_name)] = callee

    cursors: dict[str, int] = {}
    self_proxies = {
        attr: CassetteProxy(f"self.{attr}", by_callee, recorder, cursors=cursors)
        for attr in sorted(self_attr_names)
    }
    arg_proxies = {
        pname: CassetteProxy(pname, by_callee, recorder, cursors=cursors)
        for pname in sorted(arg_dep_names)
    }

    saved_patches: list[tuple[Any, str, bool, Any]] = []
    patched_ids: set[tuple[int, str]] = set()

    def _patch_attr(owner: Any, attr_name: str, replacement: Any) -> None:
        key = (id(owner), attr_name)
        if key in patched_ids:
            return
        existed = hasattr(owner, attr_name)
        orig = getattr(owner, attr_name, None) if existed else None
        try:
            setattr(owner, attr_name, replacement)
            saved_patches.append((owner, attr_name, existed, orig))
            patched_ids.add(key)
        except Exception:
            pass

    try:
        target_mod_aliases = {"<target>", getattr(module, "__name__", "")}
        if module_relpath:
            target_mod_aliases.add(_relpath_to_module_name(module_relpath))
            target_mod_aliases.add(Path(module_relpath).stem)
        for (mod_name, attr_name), callee in module_specs.items():
            proxy = CassetteProxy(callee, by_callee, recorder, cursors=cursors)
            # 1. Patch loaded module in sys.modules if present
            if mod_name and mod_name in sys.modules:
                _patch_attr(sys.modules[mod_name], attr_name, proxy)
            # 2. Patch target module direct symbol binding (e.g. `from requests import post` or local helper)
            if not mod_name or mod_name in target_mod_aliases:
                if hasattr(module, attr_name):
                    _patch_attr(module, attr_name, proxy)
            else:
                if hasattr(module, attr_name):
                    bound = getattr(module, attr_name, None)
                    bound_mod = getattr(bound, "__module__", "") or ""
                    if bound_mod == mod_name or bound_mod.startswith(mod_name + "."):
                        _patch_attr(module, attr_name, proxy)
                # 3. Also check imported module aliases on target module (`import foo.bar as fb`)
                for val in list(vars(module).values()):
                    if inspect.ismodule(val):
                        vname = getattr(val, "__name__", "")
                        if vname == mod_name or vname.endswith(f".{mod_name}"):
                            _patch_attr(val, attr_name, proxy)

        yield recorder, self_proxies, arg_proxies
    finally:
        for owner, attr_name, existed, orig in reversed(saved_patches):
            try:
                if existed:
                    setattr(owner, attr_name, orig)
                else:
                    delattr(owner, attr_name)
            except Exception:
                pass


class _ScopedLineTracer:
    """Zero-noise scoped line coverage tracker: prefers PEP 669 `sys.monitoring` on 3.12+,
    falls back to O(1)-filtered `sys.settrace` on Python <= 3.11.
    """

    def __init__(self, target_file: str, target_code: Any = None) -> None:
        self.target_file = target_file
        self.target_code = target_code
        self.lines: set[int] = set()
        self._file_match_cache: dict[str, bool] = {}
        self._active = False
        self._use_monitoring = False
        self._tool_id: int | None = None
        self._prev_trace: Any = None

    def _matches_code(self, code: Any) -> bool:
        if code is self.target_code:
            return True
        if not self.target_file:
            return False
        co_fn = getattr(code, "co_filename", "")
        hit = self._file_match_cache.get(co_fn)
        if hit is not None:
            return hit
        try:
            matched = os.path.normcase(os.path.realpath(co_fn)) == self.target_file
        except Exception:
            matched = False
        self._file_match_cache[co_fn] = matched
        return matched

    def _trace_line(self, frame: Any, event: str, arg: Any) -> Any:
        if event == "line":
            self.lines.add(frame.f_lineno)
        return self._trace_line

    def _trace_call(self, frame: Any, event: str, arg: Any) -> Any:
        if event == "call" and self._matches_code(frame.f_code):
            return self._trace_line
        return None

    def _start_monitoring(self) -> bool:
        mon = getattr(sys, "monitoring", None)
        if mon is None or not hasattr(mon, "use_tool_id"):
            return False
        candidate_ids = [getattr(mon, "PROFILER_ID", 2), 1, 3, 4, 5]
        chosen_id: int | None = None
        for tid in candidate_ids:
            try:
                if mon.get_tool(tid) is None:
                    mon.use_tool_id(tid, "pr_autopsy_cov")
                    chosen_id = tid
                    break
            except Exception:
                continue
        if chosen_id is None:
            return False

        events = mon.events

        def _on_line(code: Any, line_number: int) -> Any:
            if self._matches_code(code):
                self.lines.add(line_number)
            return getattr(mon, "DISABLE", None) if not self._matches_code(code) else None

        try:
            mon.register_callback(chosen_id, events.LINE, _on_line)
            if self.target_code is not None and hasattr(mon, "set_local_events"):
                mon.set_local_events(chosen_id, self.target_code, events.LINE)
            else:
                mon.set_events(chosen_id, events.LINE)
            self._tool_id = chosen_id
            self._use_monitoring = True
            return True
        except Exception:
            try:
                mon.set_events(chosen_id, 0)
                mon.free_tool_id(chosen_id)
            except Exception:
                pass
            return False

    def start(self) -> None:
        if self._active:
            return
        self._active = True
        if self._start_monitoring():
            return
        self._prev_trace = sys.gettrace()
        sys.settrace(self._trace_call)

    def stop(self) -> list[int]:
        if not self._active:
            return sorted(self.lines)
        self._active = False
        if self._use_monitoring and self._tool_id is not None:
            mon = getattr(sys, "monitoring", None)
            if mon is not None:
                try:
                    if self.target_code is not None and hasattr(mon, "set_local_events"):
                        mon.set_local_events(self._tool_id, self.target_code, 0)
                    mon.set_events(self._tool_id, 0)
                    mon.register_callback(self._tool_id, mon.events.LINE, None)
                except Exception:
                    pass
                try:
                    mon.free_tool_id(self._tool_id)
                except Exception:
                    pass
            self._tool_id = None
            self._use_monitoring = False
        else:
            sys.settrace(self._prev_trace)
            self._prev_trace = None
        return sorted(self.lines)


def _collect_instance_raw_attrs(instance: Any) -> dict[str, Any]:
    raw_items: dict[str, Any] = {}
    if instance is None or isinstance(instance, CassetteProxy):
        return raw_items
    inst_dict = getattr(instance, "__dict__", None)
    if isinstance(inst_dict, dict):
        for k, v in inst_dict.items():
            raw_items[str(k)] = v
    for cls in type(instance).__mro__:
        slots = getattr(cls, "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for sname in slots:
            if sname in ("__dict__", "__weakref__") or sname in raw_items:
                continue
            try:
                raw_items[str(sname)] = getattr(instance, sname)
            except AttributeError:
                continue
    return raw_items


def _snapshot_instance_state(
    instance: Any,
    *,
    extra_secrets: set[str] | None = None,
) -> dict[str, Any] | None:
    """Return a deterministic, redacted JSON-safe snapshot of an object's instance attributes."""
    if instance is None or isinstance(instance, CassetteProxy):
        return None
    raw_items = _collect_instance_raw_attrs(instance)

    snap: dict[str, Any] = {}
    for k in sorted(raw_items):
        if k.startswith("__") and k.endswith("__"):
            continue
        v = raw_items[k]
        if isinstance(v, CassetteProxy):
            continue
        if callable(v) and not isinstance(v, type):
            continue
        snap[k] = _redact_value(_json_safe(v), key_hint=k, extra_secrets=extra_secrets)
    return snap


def _get_module_ast(module: Any) -> ast.Module | None:
    mod_file = getattr(module, "__file__", None)
    if not mod_file:
        return None
    key = str(mod_file)
    if key in _MODULE_AST_CACHE:
        return _MODULE_AST_CACHE[key]
    try:
        src = Path(mod_file).read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(src)
    except Exception:
        tree = None
    _MODULE_AST_CACHE[key] = tree
    return tree


def _extract_self_dep_calls(module: Any, qualname: str) -> dict[str, set[str]]:
    """Lightweight AST scan extracting `{dep_attr: {method_name, ...}}` for `self.<dep>.<method>(...)` calls."""
    if "." not in qualname:
        return {}
    tree = _get_module_ast(module)
    if tree is None:
        return {}
    parts = qualname.split(".")
    cls_parts, method_name = parts[:-1], parts[-1]
    container: ast.AST = tree
    for cname in cls_parts:
        found_cls: ast.ClassDef | None = None
        for stmt in getattr(container, "body", []):
            if isinstance(stmt, ast.ClassDef) and stmt.name == cname:
                found_cls = stmt
                break
        if found_cls is None:
            return {}
        container = found_cls

    target_fns: list[ast.AST] = []
    for stmt in getattr(container, "body", []):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name in (method_name, "__init__"):
            target_fns.append(stmt)

    dep_calls: dict[str, set[str]] = {}
    for fn_node in target_fns:
        for node in ast.walk(fn_node):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Attribute)
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "self"
            ):
                dep_attr = func.value.attr
                dep_method = func.attr
                if not dep_attr.startswith("__") and not dep_method.startswith("__"):
                    dep_calls.setdefault(dep_attr, set()).add(dep_method)
    return dep_calls


def _is_annotated_builtin_non_service(owner_cls: type[Any] | None, dep_attr: str) -> bool:
    if owner_cls is None or not hasattr(owner_cls, "__init__"):
        return False
    try:
        hints = typing.get_type_hints(owner_cls.__init__)
    except Exception:
        return False
    ann = hints.get(dep_attr)
    if ann is None or ann is typing.Any or ann is object:
        return False
    unwrapped = _unwrap_optional(ann)
    origin = typing.get_origin(unwrapped)
    if origin in (list, dict, set, frozenset, tuple, typing.Sequence, typing.Mapping, typing.Iterable):
        return True
    if isinstance(unwrapped, type):
        try:
            return issubclass(unwrapped, _BUILTIN_NON_SERVICE_TYPES)
        except TypeError:
            return False
    return False


def _auto_mount_di_proxies(
    module: Any,
    qualname: str,
    instance: Any,
    owner_cls: type[Any] | None,
    recorder: EffectTraceRecorder,
) -> None:
    """Auto-mount silent recording CassetteProxies for DI service attributes (`self.<dep>.<method>(...)`)
    when no external cassette is active and the attribute is `None` or a synthesized scalar placeholder.
    """
    if instance is None or "." not in qualname:
        return
    dep_calls = _extract_self_dep_calls(module, qualname)
    if not dep_calls:
        return
    cursors: dict[str, int] = {}
    for dep_attr, called_methods in sorted(dep_calls.items()):
        cur_val = getattr(instance, dep_attr, None)
        if isinstance(cur_val, CassetteProxy):
            continue
        if cur_val is not None and not isinstance(cur_val, (int, float, str, bool)):
            continue
        if cur_val is not None and any(hasattr(cur_val, m) for m in called_methods):
            continue
        if cur_val is None:
            if _is_annotated_builtin_non_service(owner_cls, dep_attr):
                continue
            if called_methods.issubset(_BUILTIN_SCALAR_METHOD_NAMES):
                continue
        proxy = CassetteProxy(f"self.{dep_attr}", {}, recorder, cursors=cursors)
        try:
            setattr(instance, dep_attr, proxy)
        except Exception:
            continue


def _compute_state_mutation_diff(
    pre_state: dict[str, Any] | None,
    post_state: dict[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    if pre_state is None or post_state is None or pre_state == post_state:
        return {}
    diff: dict[str, dict[str, Any]] = {}
    for k in sorted(set(pre_state) | set(post_state)):
        before_v = pre_state.get(k)
        after_v = post_state.get(k)
        if before_v != after_v or (k in pre_state) != (k in post_state):
            diff[k] = {"before": before_v, "after": after_v}
    return diff


def _relpath_to_module_name(module_relpath: str) -> str:
    parts = list(Path(module_relpath).with_suffix("").parts)
    if len(parts) >= 2 and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _normalize_module_name(mod_name: str | None, module_relpath: str = "") -> str | None:
    if not mod_name:
        return None
    if mod_name.startswith("_pr_autopsy_target_") and module_relpath:
        return _relpath_to_module_name(module_relpath)
    return mod_name


def _collect_type_modules(values: list[Any], module_relpath: str = "") -> dict[str, str]:
    """Collect `{ClassName: real_cls.__module__}` for custom non-builtin classes across inputs/outputs."""
    found: dict[str, str] = {}
    seen_ids: set[int] = set()

    def _visit(val: Any, depth: int) -> None:
        if depth > 5 or val is None or isinstance(val, CassetteProxy):
            return
        if isinstance(val, type):
            mod = _normalize_module_name(getattr(val, "__module__", None), module_relpath)
            if mod and mod != "builtins":
                found.setdefault(val.__name__, mod)
            return
        if isinstance(val, (bool, int, float, str, bytes)):
            return
        vid = id(val)
        if vid in seen_ids:
            return
        seen_ids.add(vid)
        cls = type(val)
        mod = _normalize_module_name(getattr(cls, "__module__", None), module_relpath)
        if mod and mod != "builtins" and not inspect.isroutine(val) and not inspect.ismodule(val):
            found.setdefault(cls.__name__, mod)
        if isinstance(val, (list, tuple, set, frozenset)):
            for item in list(val)[:32]:
                _visit(item, depth + 1)
        elif isinstance(val, dict):
            for k, v in list(val.items())[:32]:
                _visit(k, depth + 1)
                _visit(v, depth + 1)
        elif dataclasses.is_dataclass(val) and not isinstance(val, type):
            for f in dataclasses.fields(val):
                try:
                    _visit(getattr(val, f.name), depth + 1)
                except Exception:
                    continue
        elif hasattr(val, "model_fields") and hasattr(val, "model_dump"):
            for fname in list(getattr(val, "model_fields", {}))[:32]:
                try:
                    _visit(getattr(val, fname), depth + 1)
                except Exception:
                    continue

    for v in values:
        _visit(v, 0)
    return dict(sorted(found.items()))


def _resolve_callable_with_instance(
    module: Any,
    qualname: str,
    init_kwargs: dict[str, Any] | None = None,
    self_proxies: dict[str, CassetteProxy] | None = None,
) -> tuple[Any, Any | None, type[Any] | None]:
    if "." not in qualname:
        return getattr(module, qualname), None, None

    parts = qualname.split(".")
    obj: Any = module
    for cls_part in parts[:-1]:
        obj = getattr(obj, cls_part)

    owner_cls = obj if isinstance(obj, type) else type(obj)
    method_name = parts[-1]
    raw_attr = inspect.getattr_static(obj, method_name)
    if isinstance(raw_attr, (staticmethod, classmethod)):
        return getattr(obj, method_name), None, owner_cls

    kw = {k: _decode_sentinel(v) for k, v in (init_kwargs or {}).items()}
    proxies = self_proxies or {}
    # Inject matching CassetteProxies into constructor kwargs when expected or marked by sentinel
    try:
        sig = inspect.signature(obj)
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        sig_params = set(sig.parameters)
    except Exception:
        has_varkw = True
        sig_params = set()

    for attr_name, proxy in proxies.items():
        cur_val = kw.get(attr_name)
        is_placeholder = isinstance(cur_val, dict) and ("__cassette__" in cur_val or "__cassette_dep__" in cur_val)
        if is_placeholder or (attr_name not in kw and attr_name in sig_params):
            kw[attr_name] = proxy

    if kw:
        try:
            hints = typing.get_type_hints(obj.__init__) if hasattr(obj, "__init__") else {}
            if not has_varkw and sig_params:
                kw = {
                    k: (v if isinstance(v, CassetteProxy) else _coerce_value_to_hint(v, hints.get(k)))
                    for k, v in kw.items()
                    if k in sig_params
                }
        except Exception:
            pass
        instance = obj(**kw)
    else:
        instance = obj()

    # Attach any remaining self.<dep> cassette proxies directly onto the instance
    for attr_name, proxy in proxies.items():
        if not hasattr(instance, attr_name) or isinstance(getattr(instance, attr_name, None), type(None)):
            try:
                setattr(instance, attr_name, proxy)
            except Exception:
                pass
        elif not isinstance(getattr(instance, attr_name, None), CassetteProxy):
            try:
                setattr(instance, attr_name, proxy)
            except Exception:
                pass

    # Support @property / cached_property cleanly as a zero-arg callable
    if isinstance(raw_attr, property) or type(raw_attr).__name__ == "cached_property":
        return lambda: getattr(instance, method_name), instance, owner_cls

    return getattr(instance, method_name), instance, owner_cls


def _resolve_callable(module: Any, qualname: str, init_kwargs: dict[str, Any] | None = None) -> Any:
    fn, _, _ = _resolve_callable_with_instance(module, qualname, init_kwargs)
    return fn


def _invoke_callable(
    fn: Any,
    call_args: list[Any],
    call_kwargs: dict[str, Any],
    loop: asyncio.AbstractEventLoop | None = None,
) -> Any:
    if inspect.iscoroutinefunction(fn):
        coro = fn(*call_args, **call_kwargs)
        return loop.run_until_complete(coro) if loop is not None else asyncio.run(coro)
    res = fn(*call_args, **call_kwargs)
    if inspect.isawaitable(res):
        return loop.run_until_complete(res) if loop is not None else asyncio.run(res)
    return res


def _py_code_repr(val: Any, depth: int = 0) -> str:
    """Format a hydrated Python object as clean, executable Python syntax."""
    if depth > 4:
        return repr(val)
    if val is None or isinstance(val, (bool, int, str)):
        return repr(val)
    if isinstance(val, CassetteProxy):
        return repr(val)
    if isinstance(val, float):
        if math.isnan(val):
            return "float('nan')"
        if math.isinf(val):
            return "float('inf')" if val > 0 else "float('-inf')"
        return repr(val)
    if isinstance(val, decimal.Decimal):
        return f"Decimal({str(val)!r})"
    if isinstance(val, datetime.datetime):
        return f"datetime.fromisoformat({val.isoformat()!r})"
    if isinstance(val, datetime.date):
        return f"date.fromisoformat({val.isoformat()!r})"
    if isinstance(val, uuid.UUID):
        return f"UUID({str(val)!r})"
    if isinstance(val, Path):
        return f"Path({val.as_posix()!r})"
    if isinstance(val, enum.Enum):
        return f"{type(val).__name__}.{val.name}"
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        parts = [f"{f.name}={_py_code_repr(getattr(val, f.name), depth + 1)}" for f in dataclasses.fields(val)]
        return f"{type(val).__name__}({', '.join(parts)})"
    if isinstance(val, list):
        return "[" + ", ".join(_py_code_repr(x, depth + 1) for x in val) + "]"
    if isinstance(val, tuple):
        if len(val) == 1:
            return f"({_py_code_repr(val[0], depth + 1)},)"
        return "(" + ", ".join(_py_code_repr(x, depth + 1) for x in val) + ")"
    if isinstance(val, set):
        if not val:
            return "set()"
        return "{" + ", ".join(_py_code_repr(x, depth + 1) for x in sorted(val, key=repr)) + "}"
    if isinstance(val, dict):
        return "{" + ", ".join(f"{k!r}: {_py_code_repr(v, depth + 1)}" for k, v in val.items()) + "}"
    return repr(val)


def _format_hydrated_call(
    qualname: str,
    init_kwargs: dict[str, Any],
    call_args: list[Any],
    call_kwargs: dict[str, Any],
    *,
    is_instance_method: bool = False,
    extra_secrets: set[str] | None = None,
) -> str:
    def _safe_arg_repr(val: Any, key_hint: str = "") -> str:
        if key_hint and _is_sensitive_key(key_hint) and isinstance(val, str) and val.strip():
            return repr(_REDACTED_SECRET)
        return _sanitize_text_fn(_py_code_repr(val), extra_secrets=extra_secrets)

    parts = [_safe_arg_repr(a) for a in call_args]
    parts.extend(f"{k}={_safe_arg_repr(v, k)}" for k, v in call_kwargs.items())
    if "." in qualname and (init_kwargs or is_instance_method):
        cls_name, method_name = qualname.rsplit(".", 1)
        init_parts = [f"{k}={_safe_arg_repr(v, k)}" for k, v in init_kwargs.items()]
        return f"{cls_name}({', '.join(init_parts)}).{method_name}({', '.join(parts)})"
    return f"{qualname}({', '.join(parts)})"


# ---------------------------------------------------------------------------
# In-process lightweight structured counterexample shrinker (<=20 calls / <15ms)
# ---------------------------------------------------------------------------


def _is_typed_sentinel_dict(val: Any) -> bool:
    return isinstance(val, dict) and ("__py__" in val or "__js__" in val or "__cassette__" in val or "__cassette_dep__" in val)


def _is_neutral_value(val: Any) -> bool:
    if val is None or val is False or val == 0 or val == 0.0 or val == "" or val == [] or val == {}:
        return True
    return False


def _perturbation_for_ablation(val: Any) -> Any:
    """Return one simple distinct value of compatible type to test whether a param is causal."""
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
        if _is_typed_sentinel_dict(val):
            return None
        return {"_probe": 1} if not val else {}
    if val is None:
        return 1
    return None


def _scalar_shrink_candidates(val: Any) -> list[Any]:
    out: list[Any] = []
    if isinstance(val, bool):
        if val is True:
            out.append(False)
        return out
    if isinstance(val, int):
        if val == 0:
            return []
        cands = [0]
        if val < 0:
            cands.extend([abs(val), -1, val // 2])
        else:
            cands.extend([1, val // 2, val - 1])
        seen: set[int] = {val}
        for c in cands:
            if c not in seen and abs(c) <= abs(val):
                seen.add(c)
                out.append(c)
        return out
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val) or val == 0.0:
            return []
        cands_f = [0.0, 1.0 if val > 0 else -1.0, float(int(val)), round(val, 2), val / 2.0]
        seen_f: set[float] = {val}
        for c in cands_f:
            if c not in seen_f and abs(c) <= abs(val):
                seen_f.add(c)
                out.append(c)
        return out
    if isinstance(val, str):
        if val == "":
            return []
        mid = len(val) // 2
        cands_s = [""]
        if len(val) > 1:
            cands_s.extend([val[:mid], val[mid:], val[:1], val[:-1]])
        seen_s: set[str] = {val}
        for c in cands_s:
            if c not in seen_s and len(c) < len(val):
                seen_s.add(c)
                out.append(c)
        return out
    return out


def _container_shrink_candidates(val: Any) -> list[Any]:
    if isinstance(val, list):
        n = len(val)
        if n == 0:
            return []
        cands: list[Any] = [[]]
        if n > 1:
            mid = n // 2
            cands.append(val[:mid])
            cands.append(val[mid:])
            if n > 2:
                cands.append([val[0]])
                cands.append([val[-1]])
            cands.append(val[:-1])
            cands.append(val[1:])
        return cands
    if isinstance(val, dict):
        if not val or _is_typed_sentinel_dict(val):
            return []
        keys = list(val.keys())
        n = len(keys)
        cands_d: list[Any] = [{}]
        if n > 2:
            mid = n // 2
            cands_d.append({k: val[k] for k in keys[:mid]})
            cands_d.append({k: val[k] for k in keys[mid:]})
        if n > 1:
            for k in keys:
                cands_d.append({kk: vv for kk, vv in val.items() if kk != k})
        return cands_d
    return []


def shrink_counterexample(
    predicate: Callable[[list[Any], dict[str, Any], dict[str, Any]], bool],
    args: list[Any] | None = None,
    kwargs: dict[str, Any] | None = None,
    init_kwargs: dict[str, Any] | None = None,
    *,
    optional_params: set[str] | frozenset[str] | None = None,
    param_defaults: dict[str, Any] | None = None,
    max_calls: int = 20,
    time_budget_ms: float = 15.0,
) -> dict[str, Any]:
    """Structured minimal counterexample shrinker bounded by `max_calls` (<=20) and `time_budget_ms` (<15ms).

    Shrinks optional fields, lists (ddmin halves/singletons), dicts (irrelevant keys), and scalars,
    while inferring `causal_params: list[str]` from shrink rejections + targeted ablation.
    """
    t0 = time.perf_counter()
    orig_args = copy.deepcopy(args or [])
    orig_kwargs = copy.deepcopy(kwargs or {})
    orig_init = copy.deepcopy(init_kwargs or {})

    cur_args = copy.deepcopy(orig_args)
    cur_kwargs = copy.deepcopy(orig_kwargs)
    cur_init = copy.deepcopy(orig_init)

    calls_used = 0
    # Track per-parameter evidence: did any change succeed (proving flexibility) vs fail (proving sensitivity)?
    param_changed_and_kept: set[str] = set()
    param_change_rejected: set[str] = set()
    dropped_params: set[str] = set()

    def _budget_ok() -> bool:
        if calls_used >= max_calls:
            return False
        return ((time.perf_counter() - t0) * 1000.0) < time_budget_ms

    def _probe(
        cand_args: list[Any],
        cand_kwargs: dict[str, Any],
        cand_init: dict[str, Any],
        param_label: str | None = None,
    ) -> bool:
        nonlocal calls_used
        if not _budget_ok():
            return False
        calls_used += 1
        try:
            ok = bool(predicate(copy.deepcopy(cand_args), copy.deepcopy(cand_kwargs), copy.deepcopy(cand_init)))
        except Exception:
            ok = False
        if param_label is not None:
            if ok:
                param_changed_and_kept.add(param_label)
            else:
                param_change_rejected.add(param_label)
        return ok

    # Phase 1: Drop optional kwargs / init_kwargs that are not needed to reproduce divergence
    opt_set = set(optional_params or ())
    defaults = param_defaults or {}
    ordered_kw_keys = [k for k in list(cur_kwargs) if k in opt_set] + [
        k for k in list(cur_kwargs) if k not in opt_set
    ]
    for k in ordered_kw_keys:
        if not _budget_ok():
            break
        # Try dropping optional params (and if optional_params wasn't given, probe dropping cautiously)
        if optional_params is not None and k not in opt_set:
            continue
        cand_kw = {kk: vv for kk, vv in cur_kwargs.items() if kk != k}
        if _probe(cur_args, cand_kw, cur_init, param_label=k):
            cur_kwargs = cand_kw
            dropped_params.add(k)
        elif k in defaults and cur_kwargs.get(k) != defaults[k] and _budget_ok():
            cand_kw2 = dict(cur_kwargs)
            cand_kw2[k] = copy.deepcopy(defaults[k])
            if _probe(cur_args, cand_kw2, cur_init, param_label=k):
                cur_kwargs = cand_kw2

    # Phase 2: Iterative structured shrinking of containers & scalars
    def _shrink_value_in_place(
        getter: Callable[[], Any],
        setter: Callable[[Any], None],
        label: str,
    ) -> bool:
        improved_any = False
        while _budget_ok():
            val = getter()
            cands = _container_shrink_candidates(val) if isinstance(val, (list, dict)) else _scalar_shrink_candidates(val)
            step_improved = False
            for cand in cands:
                if not _budget_ok():
                    break
                prev = copy.deepcopy(val)
                setter(copy.deepcopy(cand))
                if _probe(cur_args, cur_kwargs, cur_init, param_label=label):
                    step_improved = True
                    improved_any = True
                    break
                setter(prev)
            if not step_improved:
                break

        # Recurse 1 level into surviving dict values or list elements if budget permits
        val = getter()
        if isinstance(val, dict) and not _is_typed_sentinel_dict(val) and _budget_ok():
            for dk in list(val.keys()):
                if not _budget_ok():
                    break
                dv = val[dk]
                sub_cands = (
                    _container_shrink_candidates(dv)
                    if isinstance(dv, (list, dict))
                    else _scalar_shrink_candidates(dv)
                )
                for sc in sub_cands:
                    if not _budget_ok():
                        break
                    prev_v = copy.deepcopy(val[dk])
                    val[dk] = copy.deepcopy(sc)
                    if _probe(cur_args, cur_kwargs, cur_init, param_label=label):
                        improved_any = True
                        break
                    val[dk] = prev_v
        elif isinstance(val, list) and _budget_ok():
            for idx in range(min(len(val), 4)):
                if not _budget_ok():
                    break
                item = val[idx]
                sub_cands = (
                    _container_shrink_candidates(item)
                    if isinstance(item, (list, dict))
                    else _scalar_shrink_candidates(item)
                )
                for sc in sub_cands:
                    if not _budget_ok():
                        break
                    prev_i = copy.deepcopy(val[idx])
                    val[idx] = copy.deepcopy(sc)
                    if _probe(cur_args, cur_kwargs, cur_init, param_label=label):
                        improved_any = True
                        break
                    val[idx] = prev_i
        return improved_any

    # Shrink kwargs (containers first, then scalars)
    kw_keys_by_complexity = sorted(
        list(cur_kwargs.keys()),
        key=lambda k: (0 if isinstance(cur_kwargs[k], (list, dict)) else 1, k),
    )
    for k in kw_keys_by_complexity:
        if not _budget_ok():
            break
        _shrink_value_in_place(
            lambda key=k: cur_kwargs[key],
            lambda nv, key=k: cur_kwargs.__setitem__(key, nv),
            k,
        )

    # Shrink positional args
    for i in range(len(cur_args)):
        if not _budget_ok():
            break
        _shrink_value_in_place(
            lambda idx=i: cur_args[idx],
            lambda nv, idx=i: cur_args.__setitem__(idx, nv),
            f"arg{i}",
        )

    # Shrink init_kwargs
    for ik in list(cur_init.keys()):
        if not _budget_ok():
            break
        _shrink_value_in_place(
            lambda key=ik: cur_init[key],
            lambda nv, key=ik: cur_init.__setitem__(key, nv),
            f"self.{ik}",
        )

    # Phase 3: Infer causal_params with minimal extra calls
    causal_params: list[str] = []

    def _classify_param(
        label: str,
        cur_val: Any,
        apply_probe: Callable[[Any], tuple[list[Any], dict[str, Any], dict[str, Any]]],
    ) -> None:
        if label in dropped_params:
            return
        # If parameter could NOT be shrunk to neutral value and we saw at least one rejection -> causal!
        if label in param_change_rejected and not _is_neutral_value(cur_val):
            causal_params.append(label)
            return
        # If we already proved two distinct values (original != current) both reproduce -> likely non-causal,
        # UNLESS a shrink step was also rejected (e.g. list shrank from 5 to 1 but couldn't shrink to 0!)
        if label in param_change_rejected and label in param_changed_and_kept:
            if not _is_neutral_value(cur_val):
                causal_params.append(label)
                return
        if label in param_changed_and_kept and _is_neutral_value(cur_val) and label not in param_change_rejected:
            return
        # Parameter started at neutral value (e.g. 0, "", []) or wasn't probed yet: run 1 ablation check
        if _budget_ok():
            alt = _perturbation_for_ablation(cur_val)
            p_args, p_kw, p_init = apply_probe(alt)
            still_fails = _probe(p_args, p_kw, p_init)
            if not still_fails:
                causal_params.append(label)
        elif label in param_change_rejected:
            causal_params.append(label)

    for k in list(cur_kwargs.keys()):
        _classify_param(
            k,
            cur_kwargs[k],
            lambda alt, key=k: (cur_args, {**cur_kwargs, key: alt}, cur_init),
        )
    for i in range(len(cur_args)):
        _classify_param(
            f"arg{i}",
            cur_args[i],
            lambda alt, idx=i: ([alt if j == idx else v for j, v in enumerate(cur_args)], cur_kwargs, cur_init),
        )
    for ik in list(cur_init.keys()):
        _classify_param(
            f"self.{ik}",
            cur_init[ik],
            lambda alt, key=ik: (cur_args, cur_kwargs, {**cur_init, key: alt}),
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    shrunk = (cur_args != orig_args) or (cur_kwargs != orig_kwargs) or (cur_init != orig_init)
    return {
        "args": cur_args,
        "kwargs": cur_kwargs,
        "init_kwargs": cur_init,
        "causal_params": causal_params,
        "shrunk": shrunk,
        "calls_used": calls_used,
        "elapsed_ms": elapsed_ms,
    }


def make_divergence_predicate(
    before_fn: Callable[..., Any],
    after_fn: Callable[..., Any],
) -> Callable[[list[Any], dict[str, Any], dict[str, Any]], bool]:
    """Build an in-process divergence predicate comparing two callables on `(args, kwargs, init_kwargs)`."""

    def _run(fn: Callable[..., Any], a: list[Any], kw: dict[str, Any]) -> tuple[str, Any]:
        try:
            return ("ok", fn(*a, **kw))
        except BaseException as exc:  # noqa: BLE001
            if isinstance(exc, KeyboardInterrupt):
                raise
            return ("exc", type(exc).__qualname__)

    def _pred(a: list[Any], kw: dict[str, Any], _ikw: dict[str, Any]) -> bool:
        sb, vb = _run(before_fn, copy.deepcopy(a), copy.deepcopy(kw))
        sa, va = _run(after_fn, copy.deepcopy(a), copy.deepcopy(kw))
        if sb != sa:
            return True
        if sb == "exc":
            return vb != va
        return type(vb) is not type(va) or vb != va

    return _pred


def _execute_case(
    module: Any,
    qualname: str,
    args: list[Any],
    kwargs: dict[str, Any],
    init_kwargs: dict[str, Any],
    use_wall: bool,
    loop: asyncio.AbstractEventLoop | None = None,
    *,
    module_relpath: str = "",
    enable_coverage: bool = True,
    cassette: Any = None,
) -> dict[str, Any]:
    global _WALL_ACTIVE
    call_args = copy.deepcopy(args)
    call_kwargs = copy.deepcopy(kwargs)
    call_init = copy.deepcopy(init_kwargs)
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    hydrated_call: str | None = None
    pre_self_state: dict[str, Any] | None = None
    post_self_state: dict[str, Any] | None = None
    target_class_module: str | None = None
    type_modules: dict[str, str] = {}
    executed_lines: list[int] = []
    effect_trace: list[dict[str, Any]] = []
    instance: Any = None
    owner_cls: type[Any] | None = None
    secret_literals: set[str] = set()
    _collect_secret_strings(call_kwargs, _out=secret_literals)
    _collect_secret_strings(call_init, _out=secret_literals)
    target_file = ""
    raw_mod_file = getattr(module, "__file__", None)
    if raw_mod_file:
        try:
            target_file = os.path.normcase(os.path.realpath(raw_mod_file))
        except Exception:
            target_file = ""

    def _harvest_sig_default_secrets(callable_obj: Any) -> None:
        if callable_obj is None:
            return
        try:
            sig = inspect.signature(callable_obj)
        except Exception:
            return
        for p in sig.parameters.values():
            if p.default is not inspect.Parameter.empty and _is_sensitive_key(p.name):
                _collect_secret_strings(p.default, p.name, _out=secret_literals)

    t0 = time.perf_counter()

    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            with _cassette_runtime_scope(module, cassette, module_relpath=module_relpath) as (
                recorder,
                self_proxies,
                arg_proxies,
            ):
                if use_wall:
                    _WALL_ACTIVE = True
                tracer: _ScopedLineTracer | None = None
                try:
                    fn, instance, owner_cls = _resolve_callable_with_instance(
                        module,
                        qualname,
                        call_init,
                        self_proxies=self_proxies,
                    )
                    if owner_cls is not None:
                        target_class_module = _normalize_module_name(
                            getattr(owner_cls, "__module__", None),
                            module_relpath,
                        )
                        _harvest_sig_default_secrets(getattr(owner_cls, "__init__", None))
                    _harvest_sig_default_secrets(fn)
                    call_args, call_kwargs = _hydrate_call_inputs(fn, call_args, call_kwargs)
                    _collect_secret_strings(call_kwargs, _out=secret_literals)
                    # Inject 1-Hop arg dependency CassetteProxies safely according to signature
                    if arg_proxies:
                        try:
                            fn_sig = inspect.signature(fn)
                            fn_params = list(fn_sig.parameters.values())
                            fn_param_names = {p.name for p in fn_params}
                            fn_has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in fn_params)
                        except Exception:
                            fn_params = []
                            fn_param_names = set()
                            fn_has_varkw = True
                        pos_index_by_name = {
                            p.name: idx
                            for idx, p in enumerate(fn_params)
                            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                        }
                        for pname, proxy in arg_proxies.items():
                            pos_idx = pos_index_by_name.get(pname)
                            if pos_idx is not None and pos_idx < len(call_args):
                                call_args[pos_idx] = proxy
                            elif pname in fn_param_names or fn_has_varkw:
                                call_kwargs[pname] = proxy

                    # Default-mode 1-Hop DI auto-tracking: mount recording CassetteProxy on None/scalar service deps
                    if instance is not None and not self_proxies:
                        _auto_mount_di_proxies(module, qualname, instance, owner_cls, recorder)

                    _collect_secret_strings(_collect_instance_raw_attrs(instance), _out=secret_literals)
                    recorder.add_secrets(secret_literals)

                    decoded_init = {k: _decode_sentinel(v) for k, v in call_init.items()}
                    _collect_secret_strings(decoded_init, _out=secret_literals)
                    hydrated_call = _format_hydrated_call(
                        qualname,
                        decoded_init,
                        call_args,
                        call_kwargs,
                        is_instance_method=(instance is not None),
                        extra_secrets=secret_literals,
                    )
                    pre_args = {
                        f"arg{i}": _sanitize_text_fn(_py_code_repr(v), extra_secrets=secret_literals)
                        for i, v in enumerate(call_args)
                    }
                    pre_args.update(
                        {
                            k: (
                                repr(_REDACTED_SECRET)
                                if _is_sensitive_key(k) and isinstance(v, str) and v.strip()
                                else _sanitize_text_fn(_py_code_repr(v), extra_secrets=secret_literals)
                            )
                            for k, v in call_kwargs.items()
                        }
                    )
                    pre_self_state = _snapshot_instance_state(instance, extra_secrets=secret_literals)

                    if enable_coverage:
                        try:
                            unwrapped_fn = inspect.unwrap(fn)
                        except Exception:
                            unwrapped_fn = fn
                        fn_code = getattr(unwrapped_fn, "__code__", None)
                        tracer = _ScopedLineTracer(target_file=target_file, target_code=fn_code)
                        tracer.start()
                    try:
                        result = _invoke_callable(fn, call_args, call_kwargs, loop=loop)
                    finally:
                        if tracer is not None:
                            executed_lines = tracer.stop()
                        _collect_secret_strings(_collect_instance_raw_attrs(instance), _out=secret_literals)
                        secret_literals.update(recorder._secrets)
                        post_self_state = _snapshot_instance_state(instance, extra_secrets=secret_literals)
                        effect_trace = recorder.to_effect_trace(extra_secrets=secret_literals)
                finally:
                    _WALL_ACTIVE = False
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _collect_secret_strings(result, _out=secret_literals)
        if pre_self_state is not None:
            pre_self_state = _redact_value(pre_self_state, extra_secrets=secret_literals)
        if post_self_state is not None:
            post_self_state = _redact_value(post_self_state, extra_secrets=secret_literals)
        if hydrated_call is not None:
            hydrated_call = _sanitize_text_fn(hydrated_call, extra_secrets=secret_literals)
        post_args = {
            f"arg{i}": _sanitize_text_fn(_py_code_repr(v), extra_secrets=secret_literals)
            for i, v in enumerate(call_args)
        }
        post_args.update(
            {
                k: (
                    repr(_REDACTED_SECRET)
                    if _is_sensitive_key(k) and isinstance(v, str) and v.strip()
                    else _sanitize_text_fn(_py_code_repr(v), extra_secrets=secret_literals)
                )
                for k, v in call_kwargs.items()
            }
        )
        state_diff = _compute_state_mutation_diff(pre_self_state, post_self_state)
        self_changed = bool(state_diff)
        ret_module = _normalize_module_name(getattr(type(result), "__module__", None), module_relpath)
        type_modules = _collect_type_modules(
            [owner_cls, result, *call_args, *call_kwargs.values(), *decoded_init.values()],
            module_relpath=module_relpath,
        )
        return {
            "status": "ok",
            "return_repr": _sanitize_text_fn(_py_code_repr(result), extra_secrets=secret_literals),
            "return_type": type(result).__qualname__,
            "return_module": ret_module,
            "target_class_module": target_class_module,
            "type_modules": type_modules,
            "return_json": _redact_value(_json_safe(result), extra_secrets=secret_literals),
            "exception_type": None,
            "exception_message": None,
            "pre_args_repr": pre_args,
            "post_args_repr": post_args,
            "pre_self_state": pre_self_state,
            "post_self_state": post_self_state,
            "self_state_changed": self_changed,
            "state_mutation_diff": state_diff,
            "executed_lines": executed_lines,
            "effect_trace": effect_trace,
            "hydrated_call_repr": hydrated_call,
            "duration_ms": round(elapsed_ms, 3),
        }
    except SandboxViolationError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        state_diff = _compute_state_mutation_diff(pre_self_state, post_self_state)
        return {
            "status": "sandbox_blocked",
            "return_repr": None,
            "return_type": None,
            "return_module": None,
            "target_class_module": target_class_module,
            "type_modules": type_modules,
            "return_json": None,
            "exception_type": type(exc).__qualname__,
            "exception_message": _sanitize_text_fn(str(exc), extra_secrets=secret_literals),
            "post_args_repr": {},
            "pre_self_state": pre_self_state,
            "post_self_state": post_self_state,
            "self_state_changed": bool(state_diff),
            "state_mutation_diff": state_diff,
            "executed_lines": executed_lines,
            "effect_trace": effect_trace,
            "hydrated_call_repr": hydrated_call,
            "duration_ms": round(elapsed_ms, 3),
        }
    except BaseException as exc:  # noqa: BLE001
        if isinstance(exc, KeyboardInterrupt):
            raise
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        state_diff = _compute_state_mutation_diff(pre_self_state, post_self_state)
        return {
            "status": "exception",
            "return_repr": None,
            "return_type": None,
            "return_module": None,
            "target_class_module": target_class_module,
            "type_modules": type_modules,
            "return_json": None,
            "exception_type": type(exc).__qualname__,
            "exception_message": _sanitize_text_fn(str(exc), extra_secrets=secret_literals),
            "post_args_repr": {},
            "pre_self_state": pre_self_state,
            "post_self_state": post_self_state,
            "self_state_changed": bool(state_diff),
            "state_mutation_diff": state_diff,
            "executed_lines": executed_lines,
            "effect_trace": effect_trace,
            "hydrated_call_repr": hydrated_call,
            "duration_ms": round(elapsed_ms, 3),
        }


def _sanitize_worker_sys_path() -> None:
    """Remove `pr_autopsy/` script directory from sys.path so internal modules (`engine.py`, `config.py`,
    `models.py`, `cli.py`) never shadow target repository packages of the same name.
    Keep the `pr_autopsy` package parent only at the very end of sys.path if present.
    """
    worker_dir = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(__file__))))
    pkg_parent = os.path.normcase(os.path.realpath(os.path.dirname(worker_dir)))
    cleaned: list[str] = []
    deferred_parent: list[str] = []
    for entry in sys.path:
        if not entry:
            continue
        norm = os.path.normcase(os.path.realpath(entry))
        if norm == worker_dir:
            continue
        if norm == pkg_parent:
            deferred_parent.append(entry)
            continue
        cleaned.append(entry)
    cleaned.extend(deferred_parent)
    sys.path[:] = cleaned


def main() -> int:
    global _WALL_ACTIVE
    sys.dont_write_bytecode = True
    _sanitize_worker_sys_path()
    try:
        raw_input = sys.stdin.read()
        if not raw_input.strip():
            return 0
        payload = json.loads(raw_input)
        root_dir = payload["root_dir"]
        use_wall = bool(payload.get("enable_audit_wall", True))
        enable_coverage = bool(payload.get("enable_coverage", True))
        default_cassette = payload.get("cassette")

        # Support both Snapshot-Batch payloads (`targets: [...]`) and legacy single-target payloads.
        raw_targets = payload.get("targets")
        if raw_targets is None:
            raw_targets = [
                {
                    "module_relpath": payload["module_relpath"],
                    "qualname": payload["qualname"],
                    "cases": payload["cases"],
                    "cassette": payload.get("cassette"),
                }
            ]

        # Pre-allocate an event loop BEFORE activating the PEP 578 audit wall so
        # async functions execute cleanly without tripping internal loop socket setup.
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        if use_wall:
            _configure_read_allowlist(root_dir)
            _install_audit_hook()

        module_cache: dict[str, tuple[str, Any]] = {}
        outcomes: dict[str, dict[str, Any]] = {}
        try:
            for target in raw_targets:
                module_relpath = target["module_relpath"]
                qualname = target["qualname"]
                cases = target.get("cases", [])
                target_cassette = target.get("cassette", default_cassette)

                if module_relpath not in module_cache:
                    if use_wall:
                        _WALL_ACTIVE = True
                    try:
                        mod = _load_target_module(root_dir, module_relpath)
                        module_cache[module_relpath] = ("ok", mod)
                    except SandboxViolationError as exc:
                        module_cache[module_relpath] = ("sandbox_blocked", exc)
                    except BaseException as exc:  # noqa: BLE001
                        if isinstance(exc, KeyboardInterrupt):
                            raise
                        module_cache[module_relpath] = ("worker_error", exc)
                    finally:
                        _WALL_ACTIVE = False
                    if module_cache[module_relpath][0] == "ok":
                        _get_module_ast(module_cache[module_relpath][1])

                mod_status, mod_val = module_cache[module_relpath]
                if mod_status == "sandbox_blocked":
                    exc = mod_val
                    for c in cases:
                        outcomes[c["case_id"]] = {
                            "status": "sandbox_blocked",
                            "return_repr": None,
                            "return_type": None,
                            "return_module": None,
                            "target_class_module": None,
                            "type_modules": {},
                            "return_json": None,
                            "exception_type": type(exc).__qualname__,
                            "exception_message": f"Import-time violation: {exc}",
                            "post_args_repr": {},
                            "pre_self_state": None,
                            "post_self_state": None,
                            "self_state_changed": False,
                            "state_mutation_diff": {},
                            "executed_lines": [],
                            "effect_trace": [],
                            "duration_ms": 0.0,
                        }
                    continue
                if mod_status == "worker_error":
                    exc = mod_val
                    for c in cases:
                        outcomes[c["case_id"]] = {
                            "status": "worker_error",
                            "return_repr": None,
                            "return_type": None,
                            "return_module": None,
                            "target_class_module": None,
                            "type_modules": {},
                            "return_json": None,
                            "exception_type": type(exc).__qualname__,
                            "exception_message": f"{type(exc).__qualname__}: {exc}",
                            "post_args_repr": {},
                            "pre_self_state": None,
                            "post_self_state": None,
                            "self_state_changed": False,
                            "state_mutation_diff": {},
                            "executed_lines": [],
                            "effect_trace": [],
                            "duration_ms": 0.0,
                        }
                    continue

                module = mod_val
                for case in cases:
                    case_cassette = case.get("cassette", target_cassette)
                    outcomes[case["case_id"]] = _execute_case(
                        module,
                        qualname,
                        case.get("args", []),
                        case.get("kwargs", {}),
                        case.get("init_kwargs", {}),
                        use_wall,
                        loop=loop,
                        module_relpath=module_relpath,
                        enable_coverage=enable_coverage,
                        cassette=case_cassette,
                    )
        finally:
            _WALL_ACTIVE = False
            loop.close()

        sys.stdout.write(json.dumps({"ok": True, "outcomes": outcomes}, ensure_ascii=False))
        sys.stdout.flush()
        return 0
    except Exception as exc:  # noqa: BLE001
        _WALL_ACTIVE = False
        err_payload = {
            "ok": False,
            "error": f"{type(exc).__qualname__}: {exc}",
            "traceback": traceback.format_exc(),
        }
        sys.stdout.write(json.dumps(err_payload, ensure_ascii=False))
        sys.stdout.flush()
        return WORKER_ERROR_EXIT_CODE


if __name__ == "__main__":
    sys.exit(main())
