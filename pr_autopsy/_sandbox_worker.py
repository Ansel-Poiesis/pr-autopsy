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
import importlib
import importlib.util
import inspect
import io
import json
import math
import os
import sys
import time
import traceback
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


class SandboxViolationError(RuntimeError):
    """Raised when target code attempts a blocked side effect inside the audit wall."""


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    if not _WALL_ACTIVE:
        return
    if event == "open":
        path_or_fd = args[0] if len(args) > 0 else None
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        if str(path_or_fd).lower() in ("/dev/null", "nul"):
            return
        mode_writes = isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+"))
        flags_writes = isinstance(flags, int) and bool(flags & _BLOCKED_OPEN_FLAGS)
        if mode_writes or flags_writes:
            raise SandboxViolationError(f"Blocked file write via open({path_or_fd!r}, mode={mode!r})")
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
    if isinstance(value, dict):
        return {str(k): _json_safe(v, depth + 1) for k, v in value.items()}
    return {"__repr__": repr(value)}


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

    kw = dict(init_kwargs or {})
    if kw:
        try:
            sig = inspect.signature(obj)
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            if not has_varkw:
                kw = {k: v for k, v in kw.items() if k in sig.parameters}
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
    t0 = time.perf_counter()

    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            if use_wall:
                _WALL_ACTIVE = True
            try:
                fn = _resolve_callable(module, qualname, call_init)
                result = _invoke_callable(fn, call_args, call_kwargs, loop=loop)
            finally:
                _WALL_ACTIVE = False
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        post_args = {f"arg{i}": repr(v) for i, v in enumerate(call_args)}
        post_args.update({k: repr(v) for k, v in call_kwargs.items()})
        return {
            "status": "ok",
            "return_repr": repr(result),
            "return_type": type(result).__qualname__,
            "return_json": _json_safe(result),
            "exception_type": None,
            "exception_message": None,
            "post_args_repr": post_args,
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
            "duration_ms": round(elapsed_ms, 3),
        }


def main() -> int:
    global _WALL_ACTIVE
    sys.dont_write_bytecode = True
    try:
        raw_input = sys.stdin.read()
        if not raw_input.strip():
            return 0
        payload = json.loads(raw_input)
        root_dir = payload["root_dir"]
        module_relpath = payload["module_relpath"]
        qualname = payload["qualname"]
        cases = payload["cases"]
        use_wall = bool(payload.get("enable_audit_wall", True))

        # Pre-allocate an event loop BEFORE activating the PEP 578 audit wall so
        # async functions execute cleanly without tripping internal loop socket setup.
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        if use_wall:
            _install_audit_hook()
            _WALL_ACTIVE = True
        try:
            module = _load_target_module(root_dir, module_relpath)
        except SandboxViolationError as exc:
            _WALL_ACTIVE = False
            loop.close()
            outcomes = {
                c["case_id"]: {
                    "status": "sandbox_blocked",
                    "return_repr": None,
                    "return_type": None,
                    "return_json": None,
                    "exception_type": type(exc).__qualname__,
                    "exception_message": f"Import-time violation: {exc}",
                    "post_args_repr": {},
                    "duration_ms": 0.0,
                }
                for c in cases
            }
            sys.stdout.write(json.dumps({"ok": True, "outcomes": outcomes}, ensure_ascii=False))
            sys.stdout.flush()
            return 0
        finally:
            _WALL_ACTIVE = False

        outcomes: dict[str, dict[str, Any]] = {}
        try:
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
