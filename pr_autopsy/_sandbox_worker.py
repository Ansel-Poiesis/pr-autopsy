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

import asyncio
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
import site
import sys
import time
import traceback
import typing
import uuid
from pathlib import Path
from typing import Any

WORKER_ERROR_EXIT_CODE = 35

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


def _json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return repr(value)
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, decimal.Decimal):
        return {"__py__": "decimal", "v": str(value)}
    if isinstance(value, datetime.datetime):
        return {"__py__": "datetime", "v": value.isoformat()}
    if isinstance(value, datetime.date):
        return {"__py__": "date", "v": value.isoformat()}
    if isinstance(value, uuid.UUID):
        return {"__py__": "uuid", "v": str(value)}
    if isinstance(value, enum.Enum):
        return {"__enum__": f"{type(value).__qualname__}.{value.name}", "v": _json_safe(value.value, depth + 1)}
    if isinstance(value, float):
        if math.isnan(value):
            return {"__float__": "NaN"}
        if math.isinf(value):
            return {"__float__": "Inf" if value > 0 else "-Inf"}
        return value
    if isinstance(value, list):
        return [_json_safe(v, depth + 1) for v in value]
    if isinstance(value, tuple):
        return {"__tuple__": [_json_safe(v, depth + 1) for v in value]}
    if isinstance(value, (set, frozenset)):
        return {"__set__": sorted((_json_safe(v, depth + 1) for v in value), key=repr)}
    if isinstance(value, dict):
        return {str(k): _json_safe(v, depth + 1) for k, v in value.items()}
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        try:
            return {"__dataclass__": type(value).__qualname__, "fields": _json_safe(dataclasses.asdict(value), depth + 1)}
        except Exception:
            return {"__repr__": repr(value)}
    if hasattr(value, "model_dump") and callable(value.model_dump):
        try:
            return {"__model__": type(value).__qualname__, "fields": _json_safe(value.model_dump(), depth + 1)}
        except Exception:
            return {"__repr__": repr(value)}
    return {"__repr__": repr(value)}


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


def _resolve_callable(module: Any, qualname: str, init_kwargs: dict[str, Any] | None = None) -> Any:
    if "." not in qualname:
        return getattr(module, qualname)

    parts = qualname.split(".")
    obj: Any = module
    for cls_part in parts[:-1]:
        obj = getattr(obj, cls_part)

    method_name = parts[-1]
    raw_attr = inspect.getattr_static(obj, method_name)
    if isinstance(raw_attr, (staticmethod, classmethod)):
        return getattr(obj, method_name)

    kw = {k: _decode_sentinel(v) for k, v in (init_kwargs or {}).items()}
    if kw:
        try:
            hints = typing.get_type_hints(obj.__init__) if hasattr(obj, "__init__") else {}
            sig = inspect.signature(obj)
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            if not has_varkw:
                kw = {k: _coerce_value_to_hint(v, hints.get(k)) for k, v in kw.items() if k in sig.parameters}
        except Exception:
            pass
        instance = obj(**kw)
    else:
        instance = obj()

    # Support @property / cached_property cleanly as a zero-arg callable
    if isinstance(raw_attr, property) or type(raw_attr).__name__ == "cached_property":
        return lambda: getattr(instance, method_name)

    return getattr(instance, method_name)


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
) -> str:
    parts = [_py_code_repr(a) for a in call_args]
    parts.extend(f"{k}={_py_code_repr(v)}" for k, v in call_kwargs.items())
    if init_kwargs and "." in qualname:
        cls_name, method_name = qualname.split(".", 1)
        init_parts = [f"{k}={_py_code_repr(v)}" for k, v in init_kwargs.items()]
        return f"{cls_name}({', '.join(init_parts)}).{method_name}({', '.join(parts)})"
    return f"{qualname}({', '.join(parts)})"


def _execute_case(
    module: Any,
    qualname: str,
    args: list[Any],
    kwargs: dict[str, Any],
    init_kwargs: dict[str, Any],
    use_wall: bool,
    loop: asyncio.AbstractEventLoop | None = None,
) -> dict[str, Any]:
    global _WALL_ACTIVE
    call_args = copy.deepcopy(args)
    call_kwargs = copy.deepcopy(kwargs)
    call_init = copy.deepcopy(init_kwargs)
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    hydrated_call: str | None = None
    t0 = time.perf_counter()

    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            if use_wall:
                _WALL_ACTIVE = True
            try:
                fn = _resolve_callable(module, qualname, call_init)
                call_args, call_kwargs = _hydrate_call_inputs(fn, call_args, call_kwargs)
                decoded_init = {k: _decode_sentinel(v) for k, v in call_init.items()}
                hydrated_call = _format_hydrated_call(qualname, decoded_init, call_args, call_kwargs)
                pre_args = {f"arg{i}": _py_code_repr(v) for i, v in enumerate(call_args)}
                pre_args.update({k: _py_code_repr(v) for k, v in call_kwargs.items()})
                result = _invoke_callable(fn, call_args, call_kwargs, loop=loop)
            finally:
                _WALL_ACTIVE = False
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        post_args = {f"arg{i}": _py_code_repr(v) for i, v in enumerate(call_args)}
        post_args.update({k: _py_code_repr(v) for k, v in call_kwargs.items()})
        return {
            "status": "ok",
            "return_repr": _py_code_repr(result),
            "return_type": type(result).__qualname__,
            "return_json": _json_safe(result),
            "exception_type": None,
            "exception_message": None,
            "pre_args_repr": pre_args,
            "post_args_repr": post_args,
            "hydrated_call_repr": hydrated_call,
            "duration_ms": round(elapsed_ms, 3),
        }
    except SandboxViolationError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "status": "sandbox_blocked",
            "return_repr": None,
            "return_type": None,
            "return_json": None,
            "exception_type": type(exc).__qualname__,
            "exception_message": str(exc),
            "post_args_repr": {},
            "hydrated_call_repr": hydrated_call,
            "duration_ms": round(elapsed_ms, 3),
        }
    except BaseException as exc:  # noqa: BLE001
        if isinstance(exc, KeyboardInterrupt):
            raise
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "status": "exception",
            "return_repr": None,
            "return_type": None,
            "return_json": None,
            "exception_type": type(exc).__qualname__,
            "exception_message": str(exc),
            "post_args_repr": {},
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

        # Support both Snapshot-Batch payloads (`targets: [...]`) and legacy single-target payloads.
        raw_targets = payload.get("targets")
        if raw_targets is None:
            raw_targets = [
                {
                    "module_relpath": payload["module_relpath"],
                    "qualname": payload["qualname"],
                    "cases": payload["cases"],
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

                mod_status, mod_val = module_cache[module_relpath]
                if mod_status == "sandbox_blocked":
                    exc = mod_val
                    for c in cases:
                        outcomes[c["case_id"]] = {
                            "status": "sandbox_blocked",
                            "return_repr": None,
                            "return_type": None,
                            "return_json": None,
                            "exception_type": type(exc).__qualname__,
                            "exception_message": f"Import-time violation: {exc}",
                            "post_args_repr": {},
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
                            "return_json": None,
                            "exception_type": type(exc).__qualname__,
                            "exception_message": f"{type(exc).__qualname__}: {exc}",
                            "post_args_repr": {},
                            "duration_ms": 0.0,
                        }
                    continue

                module = mod_val
                for case in cases:
                    outcomes[case["case_id"]] = _execute_case(
                        module,
                        qualname,
                        case.get("args", []),
                        case.get("kwargs", {}),
                        case.get("init_kwargs", {}),
                        use_wall,
                        loop=loop,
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
