"""Runtime test seed recorder & 1-Hop callee boundary carver using `sys.setprofile`.

Runs the baseline test suite (`unittest` or `pytest`) under a lightweight profile hook
to capture:
1. Real-world call kwargs & class instance state (`runtime_seed`)
2. Optional 1-Hop dependency call carvings (`HermeticCassette`) across:
   - `self.<dep>.*` injected collaborator attributes
   - Non-data object parameters passed into the target function
   - Common I/O / external module boundaries (and `unittest.mock` patched boundaries)
Automatically redacts sensitive fields (`token`/`secret`/`password`/`api_key`/etc.).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from pr_autopsy.models import ChangedFunction

SENSITIVE_KEY_RE = re.compile(
    r"(?:token|secret|password|passwd|api_?key|authorization|credential|private_?key)",
    re.IGNORECASE,
)


def redact_sensitive_data(value: Any, key_hint: str | None = None, depth: int = 0) -> Any:
    """Recursively redact sensitive fields (`token`, `secret`, `password`, `api_key`, etc.)."""
    if key_hint and SENSITIVE_KEY_RE.search(key_hint):
        return "<REDACTED>"
    if depth > 6:
        return value
    if isinstance(value, dict):
        return {
            str(k): (
                "<REDACTED>"
                if SENSITIVE_KEY_RE.search(str(k))
                else redact_sensitive_data(v, None, depth + 1)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_sensitive_data(v, None, depth + 1) for v in value]
    return value


class CassetteInteraction(BaseModel):
    """One recorded 1-Hop callee boundary invocation with redacted args & return value."""

    callee: str
    kind: Literal["self_attr", "arg_dep", "module_boundary"] = "self_attr"
    param_name: str | None = None
    module: str | None = None
    attr: str | None = None
    args: list[Any] = Field(default_factory=list)
    kwargs: dict[str, Any] = Field(default_factory=dict)
    return_value: Any = None
    exception: dict[str, str] | None = None
    is_async: bool = False


class HermeticCassette(BaseModel):
    """Self-contained offline replay cassette carved from baseline test execution."""

    version: str = "cassette.v1"
    module_path: str
    target_symbol: str
    kwargs: dict[str, Any] = Field(default_factory=dict)
    init_kwargs: dict[str, Any] = Field(default_factory=dict)
    interactions: list[CassetteInteraction] = Field(default_factory=list)

    def to_worker_cassette(self) -> dict[str, Any]:
        """Convert to the payload format consumed directly by `_sandbox_worker.py`."""
        return {
            "version": self.version,
            "module_path": self.module_path,
            "target_symbol": self.target_symbol,
            "interactions": [i.model_dump() for i in self.interactions],
        }


_RECORDER_HARNESS = r'''
import dataclasses
import datetime
import decimal
import enum
import inspect
import json
import math
import os
import re
import sys
import unittest
import uuid
from pathlib import Path

cfg = json.loads(sys.stdin.read())
root_dir = Path(cfg["root_dir"]).resolve()
target_files = {str((root_dir / p).resolve()).lower(): p for p in cfg["target_files"]}
target_names = set(cfg["target_names"])
max_per_fn = int(cfg.get("max_per_fn", 5))
runner = cfg.get("runner", "auto")
record_cassettes = bool(cfg.get("record_cassettes", False))

_SENSITIVE_RE = re.compile(
    r"(?:token|secret|password|passwd|api_?key|authorization|credential|private_?key)",
    re.IGNORECASE,
)

_IO_BOUNDARY_MODULES = (
    "requests",
    "httpx",
    "urllib",
    "http.client",
    "aiohttp",
    "sqlite3",
    "psycopg",
    "psycopg2",
    "pymysql",
    "sqlalchemy",
    "redis",
    "pymongo",
    "boto3",
    "botocore",
    "smtplib",
    "subprocess",
    "socket",
    "shutil",
    "pathlib",
    "os",
)

src_dir = root_dir / "src"
if src_dir.is_dir():
    sys.path.insert(0, str(src_dir))
sys.path.insert(0, str(root_dir))
recorded = {}
seen_keys = {}
cassettes = {}
seen_cassette_keys = {}
active_stack = []
pending_hops = {}

def _is_sensitive_key(k):
    return bool(k and _SENSITIVE_RE.search(str(k)))

def _to_json_safe(val, depth=0, key_hint=None):
    if key_hint and _is_sensitive_key(key_hint):
        return "<REDACTED>", True
    if depth > 4:
        return None, False
    if val is None or isinstance(val, (bool, int, str)):
        return val, True
    if isinstance(val, decimal.Decimal):
        return {"__py__": "decimal", "v": str(val)}, True
    if isinstance(val, datetime.datetime):
        return {"__py__": "datetime", "v": val.isoformat()}, True
    if isinstance(val, datetime.date):
        return {"__py__": "date", "v": val.isoformat()}, True
    if isinstance(val, uuid.UUID):
        return {"__py__": "uuid", "v": str(val)}, True
    if isinstance(val, Path):
        return {"__py__": "path", "v": str(val)}, True
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return None, False
        return val, True
    if isinstance(val, enum.Enum):
        return _to_json_safe(val.value, depth + 1)
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        try:
            return _to_json_safe(dataclasses.asdict(val), depth + 1)
        except Exception:
            return None, False
    if hasattr(val, "model_dump") and callable(val.model_dump):
        try:
            return _to_json_safe(val.model_dump(), depth + 1)
        except Exception:
            return None, False
    if isinstance(val, (list, tuple)):
        out = []
        for item in val[:32]:
            v, ok = _to_json_safe(item, depth + 1)
            if not ok:
                return None, False
            out.append(v)
        return out, True
    if isinstance(val, dict):
        out = {}
        for k, v in list(val.items())[:32]:
            if not isinstance(k, str):
                return None, False
            if _is_sensitive_key(k):
                out[k] = "<REDACTED>"
                continue
            sv, ok = _to_json_safe(v, depth + 1, key_hint=k)
            if not ok:
                return None, False
            out[k] = sv
        return out, True
    return None, False

def _safe_summary(val, key_hint=None):
    sv, ok = _to_json_safe(val, key_hint=key_hint)
    if ok:
        return sv
    return repr(val)[:256]

def _is_non_data_dep(val):
    if val is None or isinstance(val, (bool, int, float, str, bytes, list, tuple, dict, set, frozenset)):
        return False
    if isinstance(val, (decimal.Decimal, datetime.date, datetime.datetime, uuid.UUID, Path, enum.Enum)):
        return False
    if dataclasses.is_dataclass(val) or (hasattr(val, "model_dump") and callable(val.model_dump)):
        return False
    return True

def _is_io_boundary_module(mod_name):
    if not mod_name:
        return False
    for pref in _IO_BOUNDARY_MODULES:
        if mod_name == pref or mod_name.startswith(pref + "."):
            return True
    return False

def _resolve_mock_chain(mock_obj, dep_map):
    """Walk `_mock_parent` chain on unittest.mock objects to check if rooted in `dep_map`."""
    chain = []
    cur = mock_obj
    for _ in range(8):
        if cur is None:
            return None, []
        if id(cur) in dep_map:
            chain.reverse()
            return dep_map[id(cur)], chain
        mname = getattr(cur, "_mock_name", None)
        if mname:
            chain.append(str(mname))
        cur = getattr(cur, "_mock_parent", None)
    return None, []

def _extract_callee_args(frame, code, is_mock_call=False):
    args_out = []
    kwargs_out = {}
    if is_mock_call:
        raw_args = frame.f_locals.get("args", ())
        raw_kw = frame.f_locals.get("kwargs", {})
        if isinstance(raw_args, (list, tuple)):
            args_out = [_safe_summary(a) for a in raw_args[:16]]
        if isinstance(raw_kw, dict):
            kwargs_out = {str(k): _safe_summary(v, key_hint=str(k)) for k, v in list(raw_kw.items())[:16]}
        return args_out, kwargs_out

    arg_names = list(code.co_varnames[: code.co_argcount + code.co_kwonlyargcount])
    start_i = 1 if (arg_names and arg_names[0] in ("self", "cls")) else 0
    for pname in arg_names[start_i : code.co_argcount]:
        if pname in frame.f_locals:
            args_out.append(_safe_summary(frame.f_locals[pname], key_hint=pname))
    for pname in arg_names[code.co_argcount :]:
        if pname in frame.f_locals:
            kwargs_out[pname] = _safe_summary(frame.f_locals[pname], key_hint=pname)
    idx = code.co_argcount + code.co_kwonlyargcount
    if code.co_flags & 0x04 and idx < len(code.co_varnames):  # CO_VARARGS
        va = frame.f_locals.get(code.co_varnames[idx], ())
        if isinstance(va, (list, tuple)):
            args_out.extend(_safe_summary(a) for a in va[:16])
        idx += 1
    if code.co_flags & 0x08 and idx < len(code.co_varnames):  # CO_VARKEYWORDS
        vk = frame.f_locals.get(code.co_varnames[idx], {})
        if isinstance(vk, dict):
            for k, v in list(vk.items())[:16]:
                kwargs_out[str(k)] = _safe_summary(v, key_hint=str(k))
    return args_out, kwargs_out

def _profile(frame, event, arg):
    code = frame.f_code
    name = code.co_name

    if event == "call":
        # 1. Check if entering a target changed function
        if name in target_names:
            try:
                fname = str(Path(code.co_filename).resolve()).lower()
            except Exception:
                fname = ""
            rel = target_files.get(fname)
            if rel is not None:
                arg_names = list(code.co_varnames[: code.co_argcount + code.co_kwonlyargcount])
                qualname = name
                init_kwargs = {}
                self_dep_ids = {}
                arg_dep_ids = {}
                start_idx = 0
                if arg_names and arg_names[0] == "self" and "self" in frame.f_locals:
                    inst = frame.f_locals["self"]
                    qualname = f"{type(inst).__name__}.{name}"
                    start_idx = 1
                    inst_dict = getattr(inst, "__dict__", {})
                    if isinstance(inst_dict, dict):
                        for k, v in inst_dict.items():
                            sv, ok = _to_json_safe(v, key_hint=k)
                            if ok:
                                if not k.startswith("_"):
                                    init_kwargs[k] = sv
                            elif record_cassettes and _is_non_data_dep(v):
                                self_dep_ids[id(v)] = k
                elif arg_names and arg_names[0] == "cls" and "cls" in frame.f_locals:
                    cls_obj = frame.f_locals["cls"]
                    qualname = f"{getattr(cls_obj, '__name__', 'Cls')}.{name}"
                    start_idx = 1

                bucket_key = f"{rel}::{qualname}"
                kwargs_plain = {}
                kwargs_cassette = {}
                plain_ok = True
                cassette_ok = True
                for pname in arg_names[start_idx:]:
                    if pname not in frame.f_locals:
                        plain_ok = False
                        cassette_ok = False
                        break
                    raw_val = frame.f_locals[pname]
                    sv, ok = _to_json_safe(raw_val, key_hint=pname)
                    if ok:
                        kwargs_plain[pname] = sv
                        kwargs_cassette[pname] = sv
                    else:
                        plain_ok = False
                        if record_cassettes and _is_non_data_dep(raw_val):
                            arg_dep_ids[id(raw_val)] = pname
                            kwargs_cassette[pname] = {"__cassette_dep__": pname}
                        else:
                            cassette_ok = False

                if plain_ok:
                    bucket = recorded.setdefault(bucket_key, [])
                    if len(bucket) < max_per_fn:
                        sig_key = json.dumps({"k": kwargs_plain, "i": init_kwargs}, sort_keys=True)
                        seen = seen_keys.setdefault(bucket_key, set())
                        if sig_key not in seen:
                            seen.add(sig_key)
                            bucket.append({"kwargs": kwargs_plain, "init_kwargs": init_kwargs})

                if record_cassettes and cassette_ok:
                    c_bucket = cassettes.setdefault(bucket_key, [])
                    if len(c_bucket) < max_per_fn:
                        active_stack.append(
                            {
                                "frame_id": id(frame),
                                "bucket_key": bucket_key,
                                "module_path": rel,
                                "target_symbol": qualname,
                                "kwargs": kwargs_cassette,
                                "init_kwargs": init_kwargs,
                                "self_dep_ids": self_dep_ids,
                                "arg_dep_ids": arg_dep_ids,
                                "target_globals": frame.f_globals,
                                "target_mod_name": frame.f_globals.get("__name__", ""),
                                "interactions": [],
                            }
                        )
                return

        # 2. Check if this is a direct 1-Hop boundary call from an active target frame
        if record_cassettes and active_stack and frame.f_back is not None:
            top = active_stack[-1]
            if id(frame.f_back) != top["frame_id"]:
                return
            if len(top["interactions"]) >= 64:
                return

            callee_mod = frame.f_globals.get("__name__", "")
            callee_self = frame.f_locals.get("self")
            is_mock_call = callee_mod == "unittest.mock" and name == "__call__"
            inter = None

            # 2a. `self.<dep>.*` method call (concrete collaborator or MagicMock)
            if callee_self is not None and id(callee_self) in top["self_dep_ids"] and not is_mock_call:
                dep_attr = top["self_dep_ids"][id(callee_self)]
                c_args, c_kw = _extract_callee_args(frame, code, is_mock_call=False)
                inter = {
                    "callee": f"self.{dep_attr}.{name}",
                    "kind": "self_attr",
                    "param_name": None,
                    "module": None,
                    "attr": dep_attr,
                    "args": c_args,
                    "kwargs": c_kw,
                    "return_value": None,
                    "exception": None,
                    "is_async": bool(code.co_flags & 0x80),
                }
            elif is_mock_call and callee_self is not None:
                dep_attr, chain = _resolve_mock_chain(callee_self, top["self_dep_ids"])
                if dep_attr is not None:
                    suffix = "." + ".".join(chain) if chain else ""
                    c_args, c_kw = _extract_callee_args(frame, code, is_mock_call=True)
                    inter = {
                        "callee": f"self.{dep_attr}{suffix}",
                        "kind": "self_attr",
                        "param_name": None,
                        "module": None,
                        "attr": dep_attr,
                        "args": c_args,
                        "kwargs": c_kw,
                        "return_value": None,
                        "exception": None,
                        "is_async": False,
                    }
                else:
                    pname, chain = _resolve_mock_chain(callee_self, top["arg_dep_ids"])
                    if pname is not None:
                        suffix = "." + ".".join(chain) if chain else ""
                        c_args, c_kw = _extract_callee_args(frame, code, is_mock_call=True)
                        inter = {
                            "callee": f"{pname}{suffix}",
                            "kind": "arg_dep",
                            "param_name": pname,
                            "module": None,
                            "attr": chain[-1] if chain else None,
                            "args": c_args,
                            "kwargs": c_kw,
                            "return_value": None,
                            "exception": None,
                            "is_async": False,
                        }
                    else:
                        # Patched module-level mock (e.g. `@patch("mod.send_email")`)
                        matched_global = None
                        for gk, gv in list(top["target_globals"].items()):
                            if gv is callee_self:
                                matched_global = gk
                                break
                        mock_attr = matched_global or getattr(callee_self, "_mock_name", None)
                        if mock_attr:
                            c_args, c_kw = _extract_callee_args(frame, code, is_mock_call=True)
                            inter = {
                                "callee": str(mock_attr),
                                "kind": "module_boundary",
                                "module": top["target_mod_name"],
                                "attr": str(mock_attr),
                                "param_name": None,
                                "args": c_args,
                                "kwargs": c_kw,
                                "return_value": None,
                                "exception": None,
                                "is_async": False,
                            }

            # 2b. Injected non-data object parameter method (`arg_dep`)
            if inter is None and callee_self is not None and id(callee_self) in top["arg_dep_ids"]:
                pname = top["arg_dep_ids"][id(callee_self)]
                c_args, c_kw = _extract_callee_args(frame, code, is_mock_call=False)
                inter = {
                    "callee": f"{pname}.{name}",
                    "kind": "arg_dep",
                    "param_name": pname,
                    "module": None,
                    "attr": name,
                    "args": c_args,
                    "kwargs": c_kw,
                    "return_value": None,
                    "exception": None,
                    "is_async": bool(code.co_flags & 0x80),
                }

            # 2c. Common I/O or external module boundary function call
            if inter is None and _is_io_boundary_module(callee_mod) and not name.startswith("_"):
                c_args, c_kw = _extract_callee_args(frame, code, is_mock_call=False)
                inter = {
                    "callee": f"{callee_mod}.{name}",
                    "kind": "module_boundary",
                    "param_name": None,
                    "module": callee_mod,
                    "attr": name,
                    "args": c_args,
                    "kwargs": c_kw,
                    "return_value": None,
                    "exception": None,
                    "is_async": bool(code.co_flags & 0x80),
                }

            if inter is not None:
                pending_hops[id(frame)] = (top, inter)
        return

    if event == "return":
        if record_cassettes:
            hop_entry = pending_hops.pop(id(frame), None)
            if hop_entry is not None:
                top, inter = hop_entry
                exc_type, exc_val, _ = sys.exc_info()
                if arg is None and exc_type is not None:
                    inter["exception"] = {
                        "type": exc_type.__name__,
                        "message": str(exc_val)[:300],
                    }
                else:
                    inter["return_value"] = _safe_summary(arg)
                top["interactions"].append(inter)
                return

            if active_stack and id(frame) == active_stack[-1]["frame_id"]:
                top = active_stack.pop()
                bkey = top["bucket_key"]
                c_bucket = cassettes.setdefault(bkey, [])
                if len(c_bucket) < max_per_fn:
                    entry_obj = {
                        "version": "cassette.v1",
                        "module_path": top["module_path"],
                        "target_symbol": top["target_symbol"],
                        "kwargs": top["kwargs"],
                        "init_kwargs": top["init_kwargs"],
                        "interactions": top["interactions"],
                    }
                    csig = json.dumps(entry_obj, sort_keys=True)
                    cseen = seen_cassette_keys.setdefault(bkey, set())
                    if csig not in cseen:
                        cseen.add(csig)
                        c_bucket.append(entry_obj)

old_stdout = sys.stdout
old_stderr = sys.stderr
try:
    with open(os.devnull, "w", encoding="utf-8") as devnull:
        sys.stdout = devnull
        sys.stderr = devnull
        sys.setprofile(_profile)
        ran_pytest = False
        if runner in ("auto", "pytest"):
            try:
                import pytest
                pytest.main(["-q", "--no-header", "--tb=no", str(root_dir)])
                ran_pytest = True
            except Exception:
                ran_pytest = False
        if not ran_pytest and runner in ("auto", "unittest"):
            loader = unittest.TestLoader()
            suite = loader.discover(str(root_dir), pattern="test*.py")
            unittest.TextTestRunner(stream=devnull, verbosity=0).run(suite)
finally:
    sys.setprofile(None)
    sys.stdout = old_stdout
    sys.stderr = old_stderr

sys.stdout.write(json.dumps({"ok": True, "recorded": recorded, "cassettes": cassettes}, ensure_ascii=False))
sys.stdout.flush()
'''


def _run_recorder_subprocess(
    before_dir: Path,
    changed_functions: list[ChangedFunction],
    *,
    python_executable: str | None = None,
    runner: str = "auto",
    timeout_seconds: float = 15.0,
    max_per_fn: int = 5,
    record_cassettes: bool = False,
) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], dict[tuple[str, str], list[HermeticCassette]], int]:
    if runner == "off":
        return {}, {}, 0

    py_targets = [
        cf
        for cf in changed_functions
        if cf.language == "python" and not cf.is_test and cf.change_type == "modified"
    ]
    if not py_targets:
        return {}, {}, 0

    target_files = sorted({cf.module_path for cf in py_targets})
    target_names = sorted({cf.name for cf in py_targets})
    payload = {
        "root_dir": str(before_dir.resolve()),
        "target_files": target_files,
        "target_names": target_names,
        "max_per_fn": max_per_fn,
        "runner": runner,
        "record_cassettes": record_cassettes,
    }

    py_bin = python_executable or sys.executable
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env.pop("PYTHONPATH", None)

    with tempfile.TemporaryDirectory(prefix="pr_autopsy_harvest_") as cwd:
        try:
            proc = subprocess.run(
                [py_bin, "-B", "-X", "utf8", "-c", _RECORDER_HARNESS],
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
                env=env,
                timeout=timeout_seconds,
                check=False,
            )
        except Exception:
            return {}, {}, 0

    if proc.returncode != 0 or not proc.stdout.strip():
        return {}, {}, 0

    try:
        parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        return {}, {}, 0

    raw_recorded = parsed.get("recorded", {})
    raw_cassettes = parsed.get("cassettes", {})

    seeds_result: dict[tuple[str, str], list[dict[str, Any]]] = {}
    total_seeds = 0
    if isinstance(raw_recorded, dict):
        for key_str, items in raw_recorded.items():
            if "::" not in key_str or not isinstance(items, list):
                continue
            rel, qual = key_str.split("::", 1)
            clean_items = [
                redact_sensitive_data(it)
                for it in items
                if isinstance(it, dict) and isinstance(it.get("kwargs"), dict)
            ]
            if clean_items:
                seeds_result[(rel, qual)] = clean_items
                total_seeds += len(clean_items)

    cassettes_result: dict[tuple[str, str], list[HermeticCassette]] = {}
    if record_cassettes and isinstance(raw_cassettes, dict):
        for key_str, items in raw_cassettes.items():
            if "::" not in key_str or not isinstance(items, list):
                continue
            rel, qual = key_str.split("::", 1)
            parsed_cassettes: list[HermeticCassette] = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                try:
                    redacted_it = redact_sensitive_data(it)
                    parsed_cassettes.append(HermeticCassette.model_validate(redacted_it))
                except Exception:
                    continue
            if parsed_cassettes:
                cassettes_result[(rel, qual)] = parsed_cassettes

    return seeds_result, cassettes_result, total_seeds


def harvest_runtime_seeds_and_cassettes(
    before_dir: Path,
    changed_functions: list[ChangedFunction],
    *,
    python_executable: str | None = None,
    runner: str = "auto",
    timeout_seconds: float = 15.0,
    max_per_fn: int = 5,
    record_cassettes: bool = True,
) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], dict[tuple[str, str], list[HermeticCassette]], int]:
    """Execute baseline tests in an isolated subprocess to capture runtime seeds AND 1-Hop HermeticCassettes.

    Returns `(seeds_by_(module_path, qualname), cassettes_by_(module_path, qualname), total_seeds_captured)`.
    Always fails soft so test-environment quirks never break inspection.
    """
    return _run_recorder_subprocess(
        before_dir,
        changed_functions,
        python_executable=python_executable,
        runner=runner,
        timeout_seconds=timeout_seconds,
        max_per_fn=max_per_fn,
        record_cassettes=record_cassettes,
    )


def harvest_runtime_test_seeds(
    before_dir: Path,
    changed_functions: list[ChangedFunction],
    *,
    python_executable: str | None = None,
    runner: str = "auto",
    timeout_seconds: float = 15.0,
    max_per_fn: int = 5,
) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], int]:
    """Execute baseline tests in an isolated subprocess to capture concrete call kwargs.

    Returns `(seeds_by_(module_path, qualname), total_seeds_captured)`.
    Always fails soft (returns empty dict) so test-environment quirks never break inspection.
    """
    seeds, _, total = _run_recorder_subprocess(
        before_dir,
        changed_functions,
        python_executable=python_executable,
        runner=runner,
        timeout_seconds=timeout_seconds,
        max_per_fn=max_per_fn,
        record_cassettes=False,
    )
    return seeds, total
