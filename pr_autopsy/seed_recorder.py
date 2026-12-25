"""Runtime test seed recorder using `sys.setprofile` inside an isolated subprocess.

Runs the baseline test suite (`unittest` or `pytest`) under a lightweight profile hook
to capture real-world call kwargs (and class instance state) for changed functions.
Captured seeds solve the blind-input problem for complex business signatures without
modifying target test files.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from pr_autopsy.models import ChangedFunction

_RECORDER_HARNESS = r'''
import dataclasses
import datetime
import decimal
import enum
import inspect
import json
import math
import os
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

src_dir = root_dir / "src"
if src_dir.is_dir():
    sys.path.insert(0, str(src_dir))
sys.path.insert(0, str(root_dir))
recorded = {}
seen_keys = {}

def _to_json_safe(val, depth=0):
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
            sv, ok = _to_json_safe(v, depth + 1)
            if not ok:
                return None, False
            out[k] = sv
        return out, True
    return None, False

def _profile(frame, event, arg):
    if event != "call":
        return
    code = frame.f_code
    name = code.co_name
    if name not in target_names:
        return
    fname = str(Path(code.co_filename).resolve()).lower()
    rel = target_files.get(fname)
    if rel is None:
        return

    arg_names = list(code.co_varnames[: code.co_argcount + code.co_kwonlyargcount])
    qualname = name
    init_kwargs = {}
    start_idx = 0
    if arg_names and arg_names[0] == "self" and "self" in frame.f_locals:
        inst = frame.f_locals["self"]
        qualname = f"{type(inst).__name__}.{name}"
        start_idx = 1
        inst_dict = getattr(inst, "__dict__", {})
        if isinstance(inst_dict, dict):
            for k, v in inst_dict.items():
                if not k.startswith("_"):
                    sv, ok = _to_json_safe(v)
                    if ok:
                        init_kwargs[k] = sv
    elif arg_names and arg_names[0] == "cls" and "cls" in frame.f_locals:
        cls_obj = frame.f_locals["cls"]
        qualname = f"{getattr(cls_obj, '__name__', 'Cls')}.{name}"
        start_idx = 1

    bucket_key = f"{rel}::{qualname}"
    bucket = recorded.setdefault(bucket_key, [])
    if len(bucket) >= max_per_fn:
        return

    kwargs = {}
    for pname in arg_names[start_idx:]:
        if pname not in frame.f_locals:
            return
        sv, ok = _to_json_safe(frame.f_locals[pname])
        if not ok:
            return
        kwargs[pname] = sv

    sig_key = json.dumps({"k": kwargs, "i": init_kwargs}, sort_keys=True)
    seen = seen_keys.setdefault(bucket_key, set())
    if sig_key in seen:
        return
    seen.add(sig_key)
    bucket.append({"kwargs": kwargs, "init_kwargs": init_kwargs})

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

sys.stdout.write(json.dumps({"ok": True, "recorded": recorded}, ensure_ascii=False))
sys.stdout.flush()
'''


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
    if runner == "off":
        return {}, 0

    py_targets = [
        cf
        for cf in changed_functions
        if cf.language == "python" and not cf.is_test and cf.change_type == "modified"
    ]
    if not py_targets:
        return {}, 0

    target_files = sorted({cf.module_path for cf in py_targets})
    target_names = sorted({cf.name for cf in py_targets})
    payload = {
        "root_dir": str(before_dir.resolve()),
        "target_files": target_files,
        "target_names": target_names,
        "max_per_fn": max_per_fn,
        "runner": runner,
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
            return {}, 0

    if proc.returncode != 0 or not proc.stdout.strip():
        return {}, 0

    try:
        parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        return {}, 0

    raw_recorded = parsed.get("recorded", {})
    if not isinstance(raw_recorded, dict):
        return {}, 0

    result: dict[tuple[str, str], list[dict[str, Any]]] = {}
    total = 0
    for key_str, items in raw_recorded.items():
        if "::" not in key_str or not isinstance(items, list):
            continue
        rel, qual = key_str.split("::", 1)
        clean_items = [it for it in items if isinstance(it, dict) and isinstance(it.get("kwargs"), dict)]
        if clean_items:
            result[(rel, qual)] = clean_items
            total += len(clean_items)
    return result, total
