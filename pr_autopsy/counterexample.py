"""Adversarial counterexample synthesizer (runtime seeds + test seeds + AST boundaries + pluggable LLM)."""

from __future__ import annotations

import ast
import copy
import datetime
import json
import os
import re
import textwrap
from pathlib import Path
from typing import Any, Protocol

from pr_autopsy.diff_parser import IGNORED_DIRS, is_test_path
from pr_autopsy.models import ChangedFunction, CheatSignal, CounterExample, ParameterSpec

_TS_NUM_CMP_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<=|>=|<|>|===|!==|==|!=)\s*(-?\d+(?:\.\d+)?)\b")
_TS_DIV_RE = re.compile(r"/\s*([A-Za-z_$][A-Za-z0-9_$]*)\b")
_TS_VAR_CMP_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(<=|>=|<|>|===|!==)\s*([A-Za-z_$][A-Za-z0-9_$]*)\b")
_TS_MUL_CMP_RE = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\*\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(<=|>=|<|>)\s*([A-Za-z_$][A-Za-z0-9_$]*|-?\d+(?:\.\d+)?)\b"
)
_TS_LEN_CMP_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.length\s*(<=|>=|<|>|===|!==)\s*([A-Za-z_$][A-Za-z0-9_$]*|\d+)\b")
_TS_REGEX_TEST_RE = re.compile(r"/((?:\\/|[^/\n])+)/[a-z]*\.test\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)")
_TS_STR_MATCH_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.match\s*\(\s*/((?:\\/|[^/\n])+)/[a-z]*\s*\)")
_TS_STR_PREF_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\.(startsWith|endsWith)\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")


class CounterExampleGenerator(Protocol):
    """Pluggable interface for custom or LLM-assisted counterexample synthesis."""

    def generate(
        self,
        changed_fn: ChangedFunction,
        signals: list[CheatSignal],
        seed_kwargs_list: list[dict[str, Any]],
        max_cases: int = 4,
    ) -> list[CounterExample]:
        ...


class OpenAICounterExampleGenerator:
    """Optional LLM counterexample generator using the OpenAI SDK (opt-in, zero-hallucination filtered)."""

    def __init__(self, model: str = "gpt-4.1-mini", api_key: str | None = None) -> None:
        self.model = model
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY")

    def generate(
        self,
        changed_fn: ChangedFunction,
        signals: list[CheatSignal],
        seed_kwargs_list: list[dict[str, Any]],
        max_cases: int = 4,
    ) -> list[CounterExample]:
        if not self.api_key or changed_fn.before is None or changed_fn.after is None:
            return []
        try:
            from openai import OpenAI
        except Exception:
            return []

        client = OpenAI(api_key=self.api_key)
        seed_hint = json.dumps(seed_kwargs_list[:2], ensure_ascii=False) if seed_kwargs_list else "[]"
        sig_hint = "; ".join(f"{s.rule_id}: {s.summary}" for s in signals[:4]) or "none"
        prompt = (
            f"You are a differential testing engineer analyzing a {changed_fn.language} change.\n"
            f"Return JSON {{\"cases\": [{{\"kwargs\": {{...}}, \"rationale\": \"...\"}}]}} "
            f"with up to {max_cases} JSON-serializable kwargs dicts most likely to trigger behavioral "
            "divergence, swallowed exceptions, or boundary off-by-one shifts.\n"
            f"Known realistic seeds: {seed_hint}\n"
            f"Static signals: {sig_hint}\n\n"
            f"BEFORE:\n{changed_fn.before.source}\n\nAFTER:\n{changed_fn.after.source}"
        )
        try:
            resp = client.chat.completions.create(
                model=self.model,
                temperature=0.1,
                response_format={"type": "json_object"},
                messages=[{"role": "user", "content": prompt}],
            )
            raw = resp.choices[0].message.content or "{}"
            data = json.loads(raw)
        except Exception:
            return []

        results: list[CounterExample] = []
        for idx, item in enumerate(data.get("cases", [])[:max_cases], start=1):
            kwargs = item.get("kwargs")
            if not isinstance(kwargs, dict):
                continue
            results.append(
                CounterExample(
                    case_id=f"{changed_fn.qualname}:llm:{idx}",
                    target_symbol=changed_fn.qualname,
                    module_path=changed_fn.module_path,
                    language=changed_fn.language,
                    kwargs=kwargs,
                    rationale=str(item.get("rationale") or "LLM adversarial probe"),
                    generator="llm",
                )
            )
        return results


def _safe_eval_literal(node: ast.AST) -> tuple[bool, Any]:
    try:
        val = ast.literal_eval(node)
        json.dumps(val)
        return True, val
    except Exception:
        return False, None


def extract_test_call_seeds(
    root_dir: Path,
    *,
    target_names: set[str] | None = None,
) -> dict[str, list[tuple[list[Any], dict[str, Any]]]]:
    """Scan Python test files under root_dir for concrete literal function calls as baselines."""
    seeds: dict[str, list[tuple[list[Any], dict[str, Any]]]] = {}
    if not root_dir.exists():
        return seeds
    if target_names is not None and not target_names:
        return seeds

    for py_file in sorted(root_dir.rglob("*.py")):
        rel = py_file.relative_to(root_dir)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if not is_test_path(rel.as_posix()):
            continue
        try:
            raw_text = py_file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        if target_names is not None and not any(
            (f"{name}(" in raw_text or f"{name} (" in raw_text) for name in target_names
        ):
            continue
        try:
            tree = ast.parse(raw_text)
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn_name: str | None = None
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if not fn_name or fn_name.startswith("assert"):
                continue
            if target_names is not None and fn_name not in target_names:
                continue

            pos_vals: list[Any] = []
            kw_vals: dict[str, Any] = {}
            valid = True
            for arg in node.args:
                ok, val = _safe_eval_literal(arg)
                if not ok:
                    valid = False
                    break
                pos_vals.append(val)
            if not valid:
                continue
            for kw in node.keywords:
                if kw.arg is None:
                    valid = False
                    break
                ok, val = _safe_eval_literal(kw.value)
                if not ok:
                    valid = False
                    break
                kw_vals[kw.arg] = val
            if valid and (pos_vals or kw_vals):
                seeds.setdefault(fn_name, []).append((pos_vals, kw_vals))
    return seeds


def _bind_seed_to_kwargs(
    params: list[ParameterSpec],
    pos_vals: list[Any],
    kw_vals: dict[str, Any],
) -> dict[str, Any] | None:
    pos_params = [p for p in params if p.kind in {"posonly", "positional"}]
    all_names = {p.name for p in params if p.kind in {"posonly", "positional", "kwonly"}}
    if len(pos_vals) > len(pos_params):
        return None
    bound: dict[str, Any] = {}
    for p, val in zip(pos_params, pos_vals):
        bound[p.name] = val
    for k, v in kw_vals.items():
        if k not in all_names:
            return None
        bound[k] = v
    for p in params:
        if p.name not in bound and p.has_default and p.default_repr is not None:
            bound[p.name] = p.default_value
    required = [p.name for p in params if p.kind in {"posonly", "positional", "kwonly"} and not p.has_default]
    if any(r not in bound for r in required):
        return None
    return bound


def _norm_type(annotation: str | None) -> str:
    if not annotation:
        return ""
    return annotation.replace(" ", "").lower()


def _is_optional(annotation: str | None) -> bool:
    norm = _norm_type(annotation)
    return "optional[" in norm or "|none" in norm or "none|" in norm or "|undefined" in norm or "|null" in norm


def _base_type(annotation: str | None) -> str:
    norm = _norm_type(annotation)
    if norm.startswith("optional[") and norm.endswith("]"):
        norm = norm[len("optional[") : -1]
    for part in norm.split("|"):
        if part and part not in {"none", "null", "undefined"}:
            return part
    return norm


def _split_top_level_args(inner: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in inner:
        if ch in "([<":
            depth += 1
        elif ch in ")]>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _sample_for_elem_type(elem: str) -> Any:
    eb = _base_type(elem)
    if eb in {"str", "string"}:
        return "sample"
    if eb in {"float", "number"}:
        return 1.0
    if eb in {"bool", "boolean"}:
        return True
    if eb == "int":
        return 1
    if eb in {"decimal", "decimal.decimal"}:
        return {"__py__": "decimal", "v": "10.00"}
    if eb in {"path", "pathlib.path"}:
        return {"__py__": "path", "v": "sample.txt"}
    if eb.startswith("dict") or eb.startswith("record<"):
        return {"a": 1}
    if eb.startswith("list") or eb.endswith("[]"):
        return ["sample"]
    return 1


def _is_ts_synthesizable_type(annotation: str | None) -> bool:
    """Return True if a TS/JS parameter annotation can be safely synthesized without bogus TypeErrors."""
    if not annotation or not annotation.strip():
        return True
    raw = annotation.strip()
    if "=>" in raw:
        return False
    parts = [p.strip() for p in raw.split("|") if p.strip()]
    for part in parts:
        low = part.lower().replace(" ", "")
        if low in {"null", "undefined", "void"}:
            continue
        if low in {"number", "string", "boolean", "any", "unknown", "object"}:
            return True
        if low.startswith(("array<", "readonlyarray<", "record<")) or low.endswith("[]"):
            return True
        if (part.startswith(("'", '"')) and part.endswith(("'", '"'))) or re.match(r"^-?\d+(?:\.\d+)?$", low):
            return True
        if part.startswith("{") and part.endswith("}"):
            # Inline data shape without method signatures
            if "(" not in part:
                return True
    return False


def _infer_value_for_key_name(key: str, type_hint: str | None = None) -> Any:
    """Infer a realistic JSON-safe sample value from a dict/object field name and optional type hint."""
    if type_hint:
        tb = _base_type(type_hint)
        if tb in {"bool", "boolean"}:
            return True
        if tb == "int":
            return 5
        if tb in {"float", "number"}:
            return 100.0
        if tb in {"str", "string"}:
            pass  # refine via key name below
        elif tb.startswith("list") or tb.endswith("[]") or tb.startswith("array<"):
            return ["item"]
        elif tb.startswith("dict") or tb.startswith("record"):
            return {"a": 1}

    kl = key.lower()
    if kl.startswith(("is_", "has_", "allow_", "enable_", "verified", "active")) or kl in {
        "verified",
        "active",
        "enabled",
        "admin",
        "ok",
        "valid",
    }:
        return True
    if "email" in kl:
        return "user@example.com"
    if "uuid" in kl:
        return "12345678-1234-4678-8234-567812345678"
    if "url" in kl or "uri" in kl or "endpoint" in kl:
        return "https://example.com/api"
    if "date" in kl:
        return "2026-06-15"
    if "time" in kl or kl.endswith("_at"):
        return "2026-06-15T12:00:00Z"
    if any(k in kl for k in ("amount", "price", "total", "cost", "rate", "fee", "balance", "income", "debt")):
        return 100.0
    if any(k in kl for k in ("count", "qty", "quantity", "days", "nights", "num", "size", "limit", "score", "age", "retries")):
        return 5
    if any(k in kl for k in ("items", "values", "rows", "records", "tags", "list")):
        return ["item"]
    if type_hint and _base_type(type_hint) in {"str", "string"}:
        return "sample"
    if any(k in kl for k in ("name", "role", "status", "tier", "code", "currency", "region", "type", "mode", "id", "key", "token")):
        return "standard"
    return 10 if (not type_hint or _base_type(type_hint) in {"any", "unknown"}) else _sample_for_elem_type(type_hint)


def _parse_inline_ts_object_annotation(annotation: str | None) -> dict[str, Any] | None:
    """Parse inline TS object annotation `{ a: number; b?: string }` into a realistic dict sample."""
    if not annotation:
        return None
    raw = annotation.strip()
    if not (raw.startswith("{") and raw.endswith("}")):
        return None
    inner = raw[1:-1].strip()
    if not inner:
        return {}
    result: dict[str, Any] = {}
    for part in re.split(r"[;,]", inner):
        tok = part.strip()
        if not tok or ":" not in tok:
            continue
        k_raw, t_raw = tok.split(":", 1)
        key = k_raw.strip().rstrip("?").strip("'\"")
        if not key:
            continue
        result[key] = _infer_value_for_key_name(key, t_raw.strip())
    return result


def _default_baseline_value(param: ParameterSpec) -> Any:
    if param.has_default and param.default_value is not None:
        # Merge inline TS object annotation keys when default is `{}` (common for destructured `{ a, b } = {}`)
        if isinstance(param.default_value, dict) and not param.default_value:
            parsed_obj = _parse_inline_ts_object_annotation(param.annotation)
            if parsed_obj:
                return parsed_obj
        return param.default_value
    parsed_inline = _parse_inline_ts_object_annotation(param.annotation)
    if parsed_inline is not None:
        return parsed_inline
    btype = _base_type(param.annotation)
    lname = param.name.lower()

    if btype in {"bool", "boolean"} or lname.startswith(("is_", "has_", "allow_", "enable_")):
        return True
    if btype == "int":
        if "score" in lname:
            return 85
        if "day" in lname or "night" in lname:
            return 5
        return 3
    if btype in {"float", "number"}:
        if "rate" in lname or "ratio" in lname:
            return 0.1
        if "day" in lname or "night" in lname:
            return 5
        return 100.0
    if btype in {"str", "string"}:
        if "region" in lname or "city" in lname:
            return "CN-STANDARD"
        return "sample"
    if btype in {"decimal", "decimal.decimal"}:
        return {"__py__": "decimal", "v": "100.00"}
    if btype in {"datetime", "datetime.datetime"}:
        return {"__py__": "datetime", "v": "2026-06-15T12:00:00"}
    if btype in {"date", "datetime.date"}:
        return {"__py__": "date", "v": "2026-06-15"}
    if btype in {"uuid", "uuid.uuid"}:
        return {"__py__": "uuid", "v": "12345678-1234-5678-1234-567812345678"}
    if btype in {"path", "pathlib.path"}:
        return {"__py__": "path", "v": "sample.txt"}
    if btype.startswith(("set[", "frozenset[")) and btype.endswith("]"):
        inner = btype[btype.index("[") + 1 : -1]
        el = _sample_for_elem_type(inner)
        if isinstance(el, str):
            return {"__py__": "set", "v": ["a", "b"]}
        return {"__py__": "set", "v": [1, 2]}
    if btype in {"set", "frozenset"}:
        return {"__py__": "set", "v": [1, 2]}
    if btype.startswith(("list[", "sequence[", "iterable[", "mutablesequence[", "array<", "readonlyarray<")):
        open_ch = "[" if "[" in btype else "<"
        close_ch = "]" if open_ch == "[" else ">"
        inner = btype[btype.index(open_ch) + 1 : -1] if btype.endswith(close_ch) else ""
        el = _sample_for_elem_type(inner)
        if isinstance(el, str):
            return ["sample", "item"]
        if isinstance(el, bool):
            return [True, False]
        if isinstance(el, float):
            return [1.0, 2.0]
        if isinstance(el, dict):
            return [el]
        return [1, 2, 3]
    if btype.endswith("[]"):
        el = _sample_for_elem_type(btype[:-2])
        if isinstance(el, str):
            return ["sample", "item"]
        if isinstance(el, bool):
            return [True, False]
        if isinstance(el, float):
            return [1.0, 2.0]
        return [1, 2, 3]
    if btype == "list" or btype.startswith("list"):
        return [1, 2, 3]
    if btype.startswith(("dict[", "mapping[", "mutablemapping[", "record<")):
        open_ch = "[" if "[" in btype else "<"
        close_ch = "]" if open_ch == "[" else ">"
        inner = btype[btype.index(open_ch) + 1 : -1] if btype.endswith(close_ch) else ""
        parts = _split_top_level_args(inner)
        val_sample = _sample_for_elem_type(parts[1]) if len(parts) >= 2 else 1
        return {"a": val_sample}
    if btype.startswith("dict") or btype.startswith("record"):
        return {"a": 1}
    if btype.startswith("tuple[") and btype.endswith("]"):
        parts = _split_top_level_args(btype[len("tuple[") : -1])
        if parts and parts[-1] == "...":
            el = _sample_for_elem_type(parts[0])
            return [el, el]
        if parts:
            return [_sample_for_elem_type(p) for p in parts]
    if btype.startswith("tuple"):
        return [1, 2]
    if any(k in lname for k in ("amount", "price", "total", "cost", "rate", "fee", "discount")):
        return 100.0
    if any(k in lname for k in ("count", "days", "nights", "num", "size", "limit", "score", "qty")):
        return 5
    if any(k in lname for k in ("name", "region", "code", "text", "key", "id", "mode")):
        return "standard"
    if any(k in lname for k in ("items", "values", "rows", "records", "list")):
        return [1, 2]
    return 1


def _default_init_kwargs(changed_fn: ChangedFunction) -> dict[str, Any]:
    """Synthesize safe constructor kwargs for parameterized classes & dataclasses."""
    if changed_fn.before is None or not changed_fn.before.is_method:
        return {}
    if changed_fn.before.is_staticmethod or changed_fn.before.is_classmethod:
        return {}
    init_params = [
        p
        for p in changed_fn.before.class_init_params
        if p.kind in {"positional", "kwonly"} and not p.has_default
    ]
    if not init_params:
        return {}
    return {p.name: _default_baseline_value(p) for p in init_params}


def _edge_values_for_param(param: ParameterSpec) -> list[tuple[Any, str]]:
    btype = _base_type(param.annotation)
    edges: list[tuple[Any, str]] = []
    if _is_optional(param.annotation) or param.has_default:
        edges.append((None, f"Optional param `{param.name}` set to None/null"))
    if btype == "int":
        edges.extend([(0, f"Zero boundary on `{param.name}`"), (-1, f"Negative boundary on `{param.name}`")])
    elif btype in {"float", "number"}:
        edges.extend([(0.0, f"Zero number on `{param.name}`"), (-1.0, f"Negative number on `{param.name}`")])
    elif btype in {"str", "string"}:
        edges.append(("", f"Empty string on `{param.name}`"))
    elif btype in {"bool", "boolean"}:
        edges.extend([(False, f"False branch on `{param.name}`"), (True, f"True branch on `{param.name}`")])
    elif btype in {"decimal", "decimal.decimal"}:
        edges.extend(
            [
                ({"__py__": "decimal", "v": "0"}, f"Zero Decimal on `{param.name}`"),
                ({"__py__": "decimal", "v": "-1.00"}, f"Negative Decimal on `{param.name}`"),
            ]
        )
    elif btype in {"datetime", "datetime.datetime"}:
        edges.append(({"__py__": "datetime", "v": "2020-01-01T00:00:00"}, f"Historical datetime on `{param.name}`"))
    elif btype in {"date", "datetime.date"}:
        edges.append(({"__py__": "date", "v": "2020-01-01"}, f"Historical date on `{param.name}`"))
    elif btype.startswith(("set[", "frozenset[")) or btype in {"set", "frozenset"}:
        edges.append(({"__py__": "set", "v": []}, f"Empty set on `{param.name}`"))
    elif btype.startswith("list") or btype.endswith("[]"):
        edges.append(([], f"Empty list on `{param.name}`"))
    elif btype.startswith("dict") or btype.startswith("record") or (btype.startswith("{") and btype.endswith("}")):
        edges.append(({}, f"Empty dict/object on `{param.name}`"))
    else:
        edges.extend([(0, f"Zero probe on `{param.name}`"), (None, f"None probe on `{param.name}`")])
    return edges


def _extract_attr_chain(node: ast.AST, param_names: set[str]) -> tuple[str, list[str]] | None:
    """Unwrap chained attribute access `parcel.dims.length_cm` -> `('parcel', ['dims', 'length_cm'])`."""
    attrs: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        attrs.append(cur.attr)
        cur = cur.value
    if attrs and isinstance(cur, ast.Name) and cur.id in param_names:
        attrs.reverse()
        return cur.id, attrs
    return None


def _build_nested_override(attr_path: list[str], value: Any) -> dict[str, Any]:
    nested: Any = value
    for attr in reversed(attr_path):
        nested = {attr: nested}
    return nested


def _has_blocking_daemon_loop(source: str, fn_name: str) -> bool:
    """Detect blocking infinite/daemon polling loops (`while True`, `while not self._stop.wait(...)`, `serve_forever`)."""
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return False
    daemon_names = {"_loop", "serve_forever", "run_forever", "listen_forever", "watch_loop", "poll_loop", "event_loop"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn_txt = ast.unparse(node.func)
            if fn_txt.endswith((".serve_forever", ".run_forever", "uvicorn.run")):
                return True
        if isinstance(node, ast.While):
            if fn_name in daemon_names:
                return True
            test = node.test
            if isinstance(test, ast.Constant) and test.value is True:
                return True
            test_txt = ast.unparse(test)
            if ".wait(" in test_txt or ".is_set()" in test_txt or "_running" in test_txt or ".running" in test_txt:
                return True
    return False


def _is_cli_command_entrypoint(changed_fn: ChangedFunction) -> bool:
    """Return True if a Python function is a Typer/Click CLI `@app.command` entrypoint whose parameters
    rely on CLI framework validation (e.g. `typer.Argument(..., exists=True)` / `typer.Option(...)`).
    Static AST rules still scan these functions in full, but blind direct calls bypass CLI validation.
    """
    if changed_fn.language != "python":
        return False
    snaps = [s for s in (changed_fn.before, changed_fn.after) if s is not None]
    for snap in snaps:
        is_cmd_dec = any(
            d.split("(")[0].endswith((".command", ".callback")) or d.split("(")[0] in {"command", "click.command"}
            for d in snap.decorators
        )
        if not is_cmd_dec:
            continue
        has_cli_param = any(
            p.default_repr and any(tok in p.default_repr for tok in ("Option(", "Argument(", "click."))
            for p in snap.parameters
        )
        if has_cli_param or snap.return_annotation in (None, "None"):
            return True
    return False


def _is_preexisting_daemon_loop(changed_fn: ChangedFunction) -> bool:
    """Return True if BOTH before and after are preexisting blocking daemon/server loops.

    Never skips functions where an infinite loop was newly introduced in `after`!
    """
    if changed_fn.language != "python" or changed_fn.before is None or changed_fn.after is None:
        return False
    return _has_blocking_daemon_loop(changed_fn.before.source, changed_fn.name) and _has_blocking_daemon_loop(
        changed_fn.after.source, changed_fn.name
    )


def _extract_ast_probes(
    sources: list[str],
    param_names: set[str],
    self_attr_values: dict[str, Any] | None = None,
) -> tuple[dict[str, list[tuple[Any, str]]], set[str]]:
    """Extract comparison boundary constants (including chained comparisons, nested `param.a.b`
    dataclass fields, and `self.<attr>` defaults) and division denominators."""
    per_param: dict[str, list[tuple[Any, str]]] = {}
    denominators: set[str] = set()
    self_vals = self_attr_values or {}

    def _resolve_bound(node: ast.AST) -> tuple[bool, Any]:
        if isinstance(node, ast.Constant):
            return True, node.value
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "self"
            and node.attr in self_vals
        ):
            return True, self_vals[node.attr]
        return False, None

    def _unwrap_const(expr: ast.AST) -> tuple[bool, Any]:
        if isinstance(expr, ast.Constant):
            return True, expr.value
        if (
            isinstance(expr, ast.UnaryOp)
            and isinstance(expr.op, ast.USub)
            and isinstance(expr.operand, ast.Constant)
            and isinstance(expr.operand.value, (int, float))
            and not isinstance(expr.operand.value, bool)
        ):
            return True, -expr.operand.value
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "Decimal"
            and len(expr.args) == 1
            and isinstance(expr.args[0], ast.Constant)
        ):
            raw = expr.args[0].value
            try:
                return True, float(raw) if "." in str(raw) else int(raw)
            except Exception:
                return False, None
        return _resolve_bound(expr)

    def _emit_bound_values(target: str, attr_path: list[str] | None, const_val: Any) -> None:
        label = f"{target}.{'.'.join(attr_path)}" if attr_path else target

        def _wrap(v: Any) -> Any:
            return _build_nested_override(attr_path, v) if attr_path else v

        if isinstance(const_val, bool):
            per_param.setdefault(target, []).append((_wrap(const_val), f"Boolean boundary `{label}={const_val!r}`"))
        elif isinstance(const_val, int):
            per_param.setdefault(target, []).extend(
                [
                    (_wrap(const_val), f"Exact AST boundary `{label}={const_val}`"),
                    (_wrap(const_val - 1), f"AST boundary-1 `{label}={const_val - 1}`"),
                    (_wrap(const_val + 1), f"AST boundary+1 `{label}={const_val + 1}`"),
                ]
            )
        elif isinstance(const_val, float):
            per_param.setdefault(target, []).extend(
                [
                    (_wrap(const_val), f"Exact AST boundary `{label}={const_val}`"),
                    (_wrap(round(const_val - 1.0, 6)), f"AST boundary-1 `{label}`"),
                    (_wrap(round(const_val + 1.0, 6)), f"AST boundary+1 `{label}`"),
                ]
            )
        elif isinstance(const_val, str):
            per_param.setdefault(target, []).extend(
                [
                    (_wrap(const_val), f"Exact string branch `{label}={const_val!r}`"),
                    (_wrap(""), f"Empty string boundary on `{label}`"),
                ]
            )
        elif const_val is None:
            per_param.setdefault(target, []).extend(
                [
                    (_wrap(0), f"Falsy zero vs None probe on `{label}`"),
                    (_wrap(None), f"Explicit None probe on `{label}`"),
                ]
            )

    for src in sources:
        if not src:
            continue
        try:
            tree = ast.parse(textwrap.dedent(src))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Compare) and node.ops and len(node.ops) == len(node.comparators):
                operands = [node.left, *node.comparators]
                for left, right in zip(operands, operands[1:]):
                    ok_r, val_r = _unwrap_const(right)
                    ok_l, val_l = _unwrap_const(left)
                    if isinstance(left, ast.Name) and left.id in param_names and ok_r:
                        _emit_bound_values(left.id, None, val_r)
                    elif isinstance(right, ast.Name) and right.id in param_names and ok_l:
                        _emit_bound_values(right.id, None, val_l)
                    else:
                        chain_l = _extract_attr_chain(left, param_names)
                        if chain_l is not None and ok_r:
                            _emit_bound_values(chain_l[0], chain_l[1], val_r)
                            continue
                        chain_r = _extract_attr_chain(right, param_names)
                        if chain_r is not None and ok_l:
                            _emit_bound_values(chain_r[0], chain_r[1], val_l)

            elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                for sub in ast.walk(node.right):
                    if isinstance(sub, ast.Name) and sub.id in param_names:
                        denominators.add(sub.id)

    return per_param, denominators


def _extract_ts_probes(
    sources: list[str],
    param_names: set[str],
) -> tuple[dict[str, list[tuple[Any, str]]], set[str]]:
    """Extract numeric boundary literals and divisor variables from TS/JS function source."""
    per_param: dict[str, list[tuple[Any, str]]] = {}
    denominators: set[str] = set()
    for src in sources:
        for m in _TS_NUM_CMP_RE.finditer(src):
            var, raw_num = m.group(1), m.group(2)
            if var not in param_names:
                continue
            val: int | float = float(raw_num) if "." in raw_num else int(raw_num)
            per_param.setdefault(var, []).extend(
                [
                    (val, f"Exact TS boundary `{var}={val}`"),
                    (val - 1, f"TS boundary-1 `{var}={val - 1}`"),
                    (val + 1, f"TS boundary+1 `{var}={val + 1}`"),
                ]
            )
        for m in _TS_DIV_RE.finditer(src):
            if m.group(1) in param_names:
                denominators.add(m.group(1))
    return per_param, denominators


def _canonical_key(kwargs: dict[str, Any], init_kwargs: dict[str, Any] | None = None) -> str:
    return json.dumps(
        {
            "k": {k: [type(v).__name__, v] for k, v in sorted(kwargs.items())},
            "i": {k: [type(v).__name__, v] for k, v in sorted((init_kwargs or {}).items())},
        },
        sort_keys=True,
        default=repr,
    )


# ---------------------------------------------------------------------------
# Layer 3: Zero-Dependency Lightweight Regex & Format String Synthesizer
# ---------------------------------------------------------------------------

_REALISTIC_FORMAT_PROTOTYPES: tuple[str, ...] = (
    "user@example.com",
    "2026-06-15",
    "2026-06-15T12:00:00Z",
    "2026-06-15T12:00:00",
    "12345678-1234-4678-8234-567812345678",
    "https://example.com/api",
    "http://example.com/path",
    "v1.2.3",
    "1.2.3",
    "USD",
    "CN-STANDARD",
    "12345",
)


def _pick_char_from_class(body: str) -> str:
    negated = body.startswith("^")
    raw = body[1:] if negated else body
    allowed: list[str] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "d":
                allowed.extend(["5", "0", "1"])
            elif nxt == "w":
                allowed.extend(["a", "0", "_"])
            elif nxt == "s":
                allowed.append(" ")
            else:
                allowed.append(nxt)
            i += 2
            continue
        if i + 2 < len(raw) and raw[i + 1] == "-" and raw[i + 2] != "]":
            start_c, end_c = raw[i], raw[i + 2]
            if ord(start_c) <= ord(end_c):
                allowed.append(start_c)
                if ord(start_c) + 1 <= ord(end_c):
                    allowed.append(chr(ord(start_c) + 1))
            i += 3
            continue
        allowed.append(ch)
        i += 1

    if negated:
        banned = set(allowed)
        for cand in "a0xZ_-.":
            if cand not in banned:
                return cand
        return "a"
    return allowed[0] if allowed else "a"


def _synthesize_from_regex_ast(pattern: str, max_depth: int = 8) -> str:
    """Zero-dependency lightweight recursive generator for common validation regexes."""
    pos = 0
    n = len(pattern)

    def _parse_alternation(depth: int) -> str:
        nonlocal pos
        if depth > max_depth:
            return ""
        branches: list[str] = [_parse_sequence(depth)]
        while pos < n and pattern[pos] == "|":
            pos += 1
            branches.append(_parse_sequence(depth))
        for b in branches:
            if b:
                return b
        return branches[0] if branches else ""

    def _parse_quantifier() -> int:
        nonlocal pos
        if pos >= n:
            return 1
        ch = pattern[pos]
        if ch == "?":
            pos += 1
            if pos < n and pattern[pos] == "?":
                pos += 1
            return 1
        if ch == "*":
            pos += 1
            if pos < n and pattern[pos] == "?":
                pos += 1
            return 1
        if ch == "+":
            pos += 1
            if pos < n and pattern[pos] == "?":
                pos += 1
            return 2
        if ch == "{":
            m = re.match(r"\{(\d+)(?:,(\d*))?\}\??", pattern[pos:])
            if m:
                pos += m.end()
                lo = int(m.group(1))
                return max(0, min(lo, 32))
        return 1

    def _parse_sequence(depth: int) -> str:
        nonlocal pos
        parts: list[str] = []
        while pos < n and pattern[pos] not in (")", "|"):
            ch = pattern[pos]
            if ch in ("^", "$"):
                pos += 1
                continue
            if ch == "\\":
                pos += 1
                if pos >= n:
                    break
                esc = pattern[pos]
                pos += 1
                if esc in ("b", "B", "A", "Z"):
                    continue
                if esc == "d":
                    atom = "5"
                elif esc == "D":
                    atom = "a"
                elif esc == "w":
                    atom = "a"
                elif esc == "W":
                    atom = "-"
                elif esc == "s":
                    atom = " "
                elif esc == "S":
                    atom = "a"
                elif esc == "n":
                    atom = "\n"
                elif esc == "t":
                    atom = "\t"
                else:
                    atom = esc
                parts.append(atom * _parse_quantifier())
            elif ch == "[":
                pos += 1
                start = pos
                if pos < n and pattern[pos] == "^":
                    pos += 1
                if pos < n and pattern[pos] == "]":
                    pos += 1
                while pos < n and pattern[pos] != "]":
                    if pattern[pos] == "\\" and pos + 1 < n:
                        pos += 2
                    else:
                        pos += 1
                cls_body = pattern[start:pos]
                if pos < n and pattern[pos] == "]":
                    pos += 1
                atom = _pick_char_from_class(cls_body)
                parts.append(atom * _parse_quantifier())
            elif ch == "(":
                pos += 1
                # Handle non-capturing `(?:...)`, named `(?P<name>...)`, flags, or lookarounds
                is_lookaround = False
                if pos < n and pattern[pos] == "?":
                    if pattern[pos : pos + 2] == "?:":
                        pos += 2
                    elif pattern[pos : pos + 3] == "?P<":
                        end_gt = pattern.find(">", pos + 3)
                        pos = end_gt + 1 if end_gt >= 0 else pos + 3
                    elif pattern[pos : pos + 2] in ("?=", "?!"):
                        is_lookaround = True
                        pos += 2
                    elif pattern[pos : pos + 3] in ("?<=", "?<!"):
                        is_lookaround = True
                        pos += 3
                    else:
                        # Skip inline flag prefix `(?i)` / `(?i:...)`
                        m_flag = re.match(r"\?[aiLmsux]+(:)?", pattern[pos:])
                        if m_flag:
                            pos += m_flag.end()
                            if not m_flag.group(1):
                                if pos < n and pattern[pos] == ")":
                                    pos += 1
                                continue
                inner = _parse_alternation(depth + 1)
                if pos < n and pattern[pos] == ")":
                    pos += 1
                rep = _parse_quantifier()
                if not is_lookaround:
                    parts.append(inner * rep)
            elif ch == ".":
                pos += 1
                parts.append("a" * _parse_quantifier())
            else:
                pos += 1
                parts.append(ch * _parse_quantifier())
        return "".join(parts)

    return _parse_alternation(0)


def synthesize_regex_pair(pattern: str) -> tuple[str, str] | None:
    """Synthesize a verified `(matching_string, non_matching_string)` pair for `pattern` with zero deps."""
    if not pattern or len(pattern) > 256:
        return None
    try:
        compiled = re.compile(pattern)
    except re.error:
        return None

    good: str | None = None
    for proto in _REALISTIC_FORMAT_PROTOTYPES:
        if compiled.fullmatch(proto) is not None:
            good = proto
            break
    if good is None:
        cand = _synthesize_from_regex_ast(pattern)
        if compiled.fullmatch(cand) is not None or compiled.search(cand) is not None:
            good = cand
    if good is None:
        return None

    bad_candidates = [
        "!!!INVALID!!!",
        "",
        "not-matching-format",
        good + "!!!",
        "@@@" + good,
        "0",
    ]
    bad: str | None = None
    for bc in bad_candidates:
        if compiled.search(bc) is None:
            bad = bc
            break
    if bad is None:
        for bc in bad_candidates:
            if compiled.fullmatch(bc) is None:
                bad = bc
                break
    if bad is None:
        bad = "" if good != "" else "!"
    return good, bad


def _extract_format_string_probes(
    sources: list[str],
    param_by_name: dict[str, ParameterSpec],
    *,
    is_ts: bool = False,
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, str]]:
    """Extract compliant/violating string pairs from regex, prefix/suffix, date/UUID/email checks.

    Returns `(per_param_probes, preferred_compliant_baseline)`.
    """
    probes: dict[str, list[tuple[str, str]]] = {}
    compliant_defaults: dict[str, str] = {}
    param_names = set(param_by_name)

    def _add_pair(pname: str, good: str, bad: str, label: str, *, set_baseline: bool = True) -> None:
        if pname not in param_names:
            return
        btype = _base_type(param_by_name[pname].annotation)
        if btype and btype not in {"str", "string", "any", "unknown"}:
            return
        probes.setdefault(pname, []).extend(
            [
                (good, f"Format-compliant {label} for `{pname}`"),
                (bad, f"Format-violating {label} for `{pname}`"),
            ]
        )
        if set_baseline and pname not in compliant_defaults:
            compliant_defaults[pname] = good

    if is_ts:
        for src in sources:
            for m in _TS_REGEX_TEST_RE.finditer(src):
                pat, var = m.group(1), m.group(2)
                if var in param_names:
                    pair = synthesize_regex_pair(pat)
                    if pair:
                        _add_pair(var, pair[0], pair[1], f"regex /{pat}/")
            for m in _TS_STR_MATCH_RE.finditer(src):
                var, pat = m.group(1), m.group(2)
                if var in param_names:
                    pair = synthesize_regex_pair(pat)
                    if pair:
                        _add_pair(var, pair[0], pair[1], f"regex /{pat}/")
            for m in _TS_STR_PREF_RE.finditer(src):
                var, kind, lit = m.group(1), m.group(2), m.group(3)
                if var in param_names:
                    if kind == "startsWith":
                        _add_pair(var, f"{lit}sample", "other_value", f"prefix `{lit}`")
                    else:
                        _add_pair(var, f"sample{lit}", "other_value", f"suffix `{lit}`")
    else:
        for src in sources:
            if not src:
                continue
            try:
                tree = ast.parse(textwrap.dedent(src))
            except SyntaxError:
                continue

            # Collect local compiled regexes: `pat = re.compile(r"...")` or `PAT = r"..."`
            local_regex: dict[str, str] = {}
            for n in ast.walk(tree):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    tname = n.targets[0].id
                    if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                        local_regex[tname] = n.value.value
                    elif (
                        isinstance(n.value, ast.Call)
                        and isinstance(n.value.func, ast.Attribute)
                        and n.value.func.attr == "compile"
                        and n.value.args
                        and isinstance(n.value.args[0], ast.Constant)
                        and isinstance(n.value.args[0].value, str)
                    ):
                        local_regex[tname] = n.value.args[0].value

            for n in ast.walk(tree):
                if isinstance(n, ast.Call):
                    # re.match(pat, var) / re.fullmatch(pat, var) / re.search(pat, var)
                    if (
                        isinstance(n.func, ast.Attribute)
                        and n.func.attr in {"match", "fullmatch", "search"}
                    ):
                        if (
                            isinstance(n.func.value, ast.Name)
                            and n.func.value.id == "re"
                            and len(n.args) >= 2
                            and isinstance(n.args[1], ast.Name)
                            and n.args[1].id in param_names
                        ):
                            pat_node = n.args[0]
                            pat_str = (
                                pat_node.value
                                if isinstance(pat_node, ast.Constant) and isinstance(pat_node.value, str)
                                else (local_regex.get(pat_node.id) if isinstance(pat_node, ast.Name) else None)
                            )
                            if pat_str:
                                pair = synthesize_regex_pair(pat_str)
                                if pair:
                                    _add_pair(n.args[1].id, pair[0], pair[1], f"re.{n.func.attr}({pat_str!r})")
                        elif (
                            isinstance(n.func.value, ast.Name)
                            and n.func.value.id in local_regex
                            and len(n.args) >= 1
                            and isinstance(n.args[0], ast.Name)
                            and n.args[0].id in param_names
                        ):
                            pat_str = local_regex[n.func.value.id]
                            pair = synthesize_regex_pair(pat_str)
                            if pair:
                                _add_pair(n.args[0].id, pair[0], pair[1], f"regex({pat_str!r})")
                    # var.startswith("PRE_") / var.endswith(".json") / var.isdigit() / var.split(":")
                    if (
                        isinstance(n.func, ast.Attribute)
                        and isinstance(n.func.value, ast.Name)
                        and n.func.value.id in param_names
                    ):
                        var = n.func.value.id
                        attr = n.func.attr
                        if attr == "startswith" and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                            pre = n.args[0].value
                            _add_pair(var, f"{pre}sample", "invalid_prefix", f"prefix `{pre}`")
                        elif attr == "endswith" and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                            suf = n.args[0].value
                            _add_pair(var, f"sample{suf}", "invalid_suffix", f"suffix `{suf}`")
                        elif attr == "isdigit":
                            _add_pair(var, "12345", "12abc", "numeric string")
                        elif attr == "split" and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                            sep = n.args[0].value
                            if sep:
                                _add_pair(var, f"part1{sep}part2", "noseparator", f"delimited `{sep}`", set_baseline=False)
                    # datetime.fromisoformat(var) / date.fromisoformat(var) / strptime(var, fmt) / UUID(var)
                    fn_name = (
                        n.func.attr
                        if isinstance(n.func, ast.Attribute)
                        else (n.func.id if isinstance(n.func, ast.Name) else "")
                    )
                    if fn_name in {"fromisoformat", "strptime"} and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id in param_names:
                        var = n.args[0].id
                        is_dt = (
                            isinstance(n.func, ast.Attribute)
                            and isinstance(n.func.value, ast.Name)
                            and n.func.value.id == "datetime"
                        ) or (len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) and "%H" in str(n.args[1].value))
                        good_dt = "2026-06-15T12:00:00" if is_dt else "2026-06-15"
                        _add_pair(var, good_dt, "not-a-date", "ISO date/datetime")
                    elif fn_name == "UUID" and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id in param_names:
                        _add_pair(n.args[0].id, "12345678-1234-4678-8234-567812345678", "not-a-uuid", "UUID")

                elif isinstance(n, ast.Compare) and len(n.ops) == 1 and len(n.comparators) == 1:
                    if isinstance(n.ops[0], (ast.In, ast.NotIn)):
                        if (
                            isinstance(n.left, ast.Constant)
                            and isinstance(n.left.value, str)
                            and isinstance(n.comparators[0], ast.Name)
                            and n.comparators[0].id in param_names
                        ):
                            sub = n.left.value
                            var = n.comparators[0].id
                            if sub == "@":
                                _add_pair(var, "user@example.com", "invalid-email", "email")
                            elif sub:
                                _add_pair(var, f"pre{sub}post", "no_match_token", f"substring `{sub}`", set_baseline=False)

    # Fallback semantic format pairs from parameter names (without altering baseline unless needed)
    for pname, pspec in param_by_name.items():
        if pname in probes:
            continue
        btype = _base_type(pspec.annotation)
        if btype not in {"str", "string", ""}:
            continue
        lname = pname.lower()
        if "email" in lname:
            _add_pair(pname, "user@example.com", "not-an-email", "email name hint", set_baseline=False)
        elif "uuid" in lname:
            _add_pair(pname, "12345678-1234-4678-8234-567812345678", "not-a-uuid", "UUID name hint", set_baseline=False)
        elif "date" in lname and btype in {"str", "string"}:
            _add_pair(pname, "2026-06-15", "2026-13-45", "date name hint", set_baseline=False)
        elif "url" in lname:
            _add_pair(pname, "https://example.com/api", "not-a-url", "URL name hint", set_baseline=False)

    return probes, compliant_defaults


# ---------------------------------------------------------------------------
# Layer 2: Dict Key Schema Extraction & Merging
# ---------------------------------------------------------------------------


def _extract_dict_key_schemas(
    sources: list[str],
    param_by_name: dict[str, ParameterSpec],
    *,
    is_ts: bool = False,
    caller_dict_keys: dict[str, list[str]] | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[tuple[dict[str, Any], str]]], dict[str, dict[str, Any]]]:
    """Extract accessed dict keys (`d["k"]`, `d.get("k", default)`, `"k" in d`) and element schemas.

    Returns `(merged_schemas_by_param, key_boundary_probes_by_param, list_elem_schemas_by_param)`.
    """
    schemas: dict[str, dict[str, Any]] = {}
    key_probes: dict[str, list[tuple[dict[str, Any], str]]] = {}
    list_elem_schemas: dict[str, dict[str, Any]] = {}
    param_names = set(param_by_name)

    def _is_dict_compatible(pname: str) -> bool:
        btype = _base_type(param_by_name[pname].annotation)
        if not btype or btype in {"any", "unknown", "object"}:
            return True
        return btype.startswith(("dict", "mapping", "mutablemapping", "record", "{"))

    # Seed from caller_seeds `dict_keys_used`
    for pname, keys in (caller_dict_keys or {}).items():
        if pname in param_names and _is_dict_compatible(pname):
            slot = schemas.setdefault(pname, {})
            for k in keys:
                if isinstance(k, str) and k and k not in slot:
                    slot[k] = _infer_value_for_key_name(k)

    # Seed from inline TS object annotations `{ a: number; b?: string }`
    for pname, pspec in param_by_name.items():
        parsed = _parse_inline_ts_object_annotation(pspec.annotation)
        if parsed:
            slot = schemas.setdefault(pname, {})
            for k, v in parsed.items():
                slot.setdefault(k, v)

    if is_ts:
        for src in sources:
            for pname in param_names:
                if not _is_dict_compatible(pname):
                    continue
                slot = schemas.setdefault(pname, {})
                for m in re.finditer(rf"\b{re.escape(pname)}(?:\?\.|\.)([A-Za-z_$][A-Za-z0-9_$]*)\b", src):
                    k = m.group(1)
                    if k not in {"length", "map", "filter", "reduce", "forEach", "slice", "push", "pop", "includes", "join", "toString"}:
                        slot.setdefault(k, _infer_value_for_key_name(k))
                for m in re.finditer(rf"\b{re.escape(pname)}\s*\[\s*['\"]([^'\"]+)['\"]\s*\]", src):
                    k = m.group(1)
                    slot.setdefault(k, _infer_value_for_key_name(k))
        schemas = {k: v for k, v in schemas.items() if v}
        return schemas, key_probes, list_elem_schemas

    for src in sources:
        if not src:
            continue
        try:
            tree = ast.parse(textwrap.dedent(src))
        except SyntaxError:
            continue

        # Track `for item in param:` loop variable -> param name for list[dict] schema inference
        loop_var_to_param: dict[str, str] = {}
        for n in ast.walk(tree):
            if isinstance(n, (ast.For, ast.AsyncFor)):
                if isinstance(n.target, ast.Name) and isinstance(n.iter, ast.Name) and n.iter.id in param_names:
                    loop_var_to_param[n.target.id] = n.iter.id
            elif isinstance(n, ast.comprehension):
                if isinstance(n.target, ast.Name) and isinstance(n.iter, ast.Name) and n.iter.id in param_names:
                    loop_var_to_param[n.target.id] = n.iter.id

        def _record_key(var_name: str, key: str, value: Any | None = None, *, overwrite: bool = False) -> None:
            if var_name in param_names and _is_dict_compatible(var_name):
                slot = schemas.setdefault(var_name, {})
                if overwrite or key not in slot:
                    slot[key] = value if value is not None else _infer_value_for_key_name(key)
            elif var_name in loop_var_to_param:
                parent_p = loop_var_to_param[var_name]
                slot = list_elem_schemas.setdefault(parent_p, {})
                if overwrite or key not in slot:
                    slot[key] = value if value is not None else _infer_value_for_key_name(key)

        for n in ast.walk(tree):
            # 1. Subscript: d["key"] and nested d["outer"]["inner"]
            if isinstance(n, ast.Subscript):
                if isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                    k = n.slice.value
                    if isinstance(n.value, ast.Name):
                        _record_key(n.value.id, k)
                    elif (
                        isinstance(n.value, ast.Subscript)
                        and isinstance(n.value.value, ast.Name)
                        and isinstance(n.value.slice, ast.Constant)
                        and isinstance(n.value.slice.value, str)
                    ):
                        outer_var = n.value.value.id
                        outer_k = n.value.slice.value
                        if outer_var in param_names and _is_dict_compatible(outer_var):
                            outer_slot = schemas.setdefault(outer_var, {})
                            if not isinstance(outer_slot.get(outer_k), dict):
                                outer_slot[outer_k] = {}
                            outer_slot[outer_k].setdefault(k, _infer_value_for_key_name(k))

            # 2. Method access: d.get("key", default), d.pop("key", ...), d.setdefault("key", ...)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name):
                var = n.func.value.id
                if n.func.attr in {"get", "pop", "setdefault"} and n.args:
                    if isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                        k = n.args[0].value
                        def_val = None
                        if len(n.args) >= 2:
                            ok, lit = _safe_eval_literal(n.args[1])
                            if ok and lit is not None:
                                def_val = lit
                        _record_key(var, k, def_val, overwrite=(def_val is not None))

            # 3. Membership test: "key" in d
            elif isinstance(n, ast.Compare) and len(n.ops) == 1 and len(n.comparators) == 1:
                if (
                    isinstance(n.ops[0], (ast.In, ast.NotIn))
                    and isinstance(n.left, ast.Constant)
                    and isinstance(n.left.value, str)
                    and isinstance(n.comparators[0], ast.Name)
                ):
                    _record_key(n.comparators[0].id, n.left.value)

                # 4. Comparison on dict key value: d["score"] >= 80 or d.get("status") == "vip"
                l, r = n.left, n.comparators[0]
                for side_expr, const_expr in ((l, r), (r, l)):
                    ok_c, cval = _safe_eval_literal(const_expr)
                    if not ok_c or cval is None:
                        continue
                    target_var: str | None = None
                    target_key: str | None = None
                    if (
                        isinstance(side_expr, ast.Subscript)
                        and isinstance(side_expr.value, ast.Name)
                        and isinstance(side_expr.slice, ast.Constant)
                        and isinstance(side_expr.slice.value, str)
                    ):
                        target_var, target_key = side_expr.value.id, side_expr.slice.value
                    elif (
                        isinstance(side_expr, ast.Call)
                        and isinstance(side_expr.func, ast.Attribute)
                        and side_expr.func.attr == "get"
                        and isinstance(side_expr.func.value, ast.Name)
                        and side_expr.args
                        and isinstance(side_expr.args[0], ast.Constant)
                        and isinstance(side_expr.args[0].value, str)
                    ):
                        target_var, target_key = side_expr.func.value.id, side_expr.args[0].value

                    if target_var and target_key and target_var in param_names and _is_dict_compatible(target_var):
                        _record_key(target_var, target_key, cval, overwrite=True)
                        if isinstance(cval, bool):
                            key_probes.setdefault(target_var, []).extend(
                                [
                                    ({target_key: cval}, f"Dict key boundary `{target_var}[{target_key!r}]={cval!r}`"),
                                    ({target_key: not cval}, f"Dict key flipped `{target_var}[{target_key!r}]={not cval!r}`"),
                                ]
                            )
                        elif isinstance(cval, (int, float)):
                            delta = 1 if isinstance(cval, int) else 1.0
                            key_probes.setdefault(target_var, []).extend(
                                [
                                    ({target_key: cval}, f"Exact dict key boundary `{target_var}[{target_key!r}]={cval}`"),
                                    ({target_key: cval - delta}, f"Dict key boundary-1 `{target_var}[{target_key!r}]={cval - delta}`"),
                                    ({target_key: cval + delta}, f"Dict key boundary+1 `{target_var}[{target_key!r}]={cval + delta}`"),
                                ]
                            )
                        elif isinstance(cval, str):
                            key_probes.setdefault(target_var, []).extend(
                                [
                                    ({target_key: cval}, f"Exact dict key string `{target_var}[{target_key!r}]={cval!r}`"),
                                    ({target_key: ""}, f"Empty dict key string `{target_var}[{target_key!r}]`"),
                                ]
                            )

    schemas = {k: v for k, v in schemas.items() if v}
    return schemas, key_probes, list_elem_schemas


# ---------------------------------------------------------------------------
# Layer 1: Multi-Parameter Coupled Condition Inversion
# ---------------------------------------------------------------------------


def _coerce_numeric_for_param(val: int | float, pspec: ParameterSpec) -> Any:
    btype = _base_type(pspec.annotation)
    if btype in {"decimal", "decimal.decimal"}:
        return {"__py__": "decimal", "v": str(val)}
    if btype == "int":
        return int(round(val))
    if btype in {"float", "number"}:
        return float(val)
    return val


def _extract_numeric_val(val: Any) -> int | float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return val
    if isinstance(val, dict) and val.get("__py__") == "decimal":
        try:
            s = str(val["v"])
            return float(s) if "." in s else int(s)
        except Exception:
            return None
    return None


def _is_date_like_param(pspec: ParameterSpec, baseline_val: Any) -> str | None:
    """Return `'datetime_sentinel'`, `'date_sentinel'`, `'datetime_str'`, `'date_str'`, or None."""
    btype = _base_type(pspec.annotation)
    if btype in {"datetime", "datetime.datetime"} or (
        isinstance(baseline_val, dict) and baseline_val.get("__py__") == "datetime"
    ):
        return "datetime_sentinel"
    if btype in {"date", "datetime.date"} or (
        isinstance(baseline_val, dict) and baseline_val.get("__py__") == "date"
    ):
        return "date_sentinel"
    lname = pspec.name.lower()
    if isinstance(baseline_val, str) and re.match(r"^\d{4}-\d{2}-\d{2}T", baseline_val):
        return "datetime_str"
    if isinstance(baseline_val, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", baseline_val):
        return "date_str"
    if any(tok in lname for tok in ("date", "start_at", "end_at", "timestamp")) and btype in {"str", "string", ""}:
        return "date_str"
    return None


def _make_date_triplet(kind: str) -> tuple[Any, Any, Any]:
    """Return `(earlier, equal, later)` ordered values matching `kind`."""
    if kind == "datetime_sentinel":
        return (
            {"__py__": "datetime", "v": "2026-06-10T12:00:00"},
            {"__py__": "datetime", "v": "2026-06-15T12:00:00"},
            {"__py__": "datetime", "v": "2026-06-20T12:00:00"},
        )
    if kind == "date_sentinel":
        return (
            {"__py__": "date", "v": "2026-06-10"},
            {"__py__": "date", "v": "2026-06-15"},
            {"__py__": "date", "v": "2026-06-20"},
        )
    if kind == "datetime_str":
        return ("2026-06-10T12:00:00", "2026-06-15T12:00:00", "2026-06-20T12:00:00")
    return ("2026-06-10", "2026-06-15", "2026-06-20")


def _build_collection_of_length(
    pspec: ParameterSpec,
    baseline_val: Any,
    length: int,
    elem_schema: dict[str, Any] | None = None,
) -> Any:
    length = max(0, min(length, 32))
    btype = _base_type(pspec.annotation)
    if btype in {"str", "string"} or isinstance(baseline_val, str):
        return "a" * length
    if btype.startswith(("set", "frozenset")) or (isinstance(baseline_val, dict) and baseline_val.get("__py__") == "set"):
        return {"__py__": "set", "v": list(range(1, length + 1))}
    if btype.startswith(("dict", "mapping", "record")) or (isinstance(baseline_val, dict) and "__py__" not in baseline_val):
        return {f"k{i}": i + 1 for i in range(length)}
    if elem_schema:
        return [copy.deepcopy(elem_schema) for _ in range(length)]
    if isinstance(baseline_val, list) and baseline_val:
        template = baseline_val[0]
        if isinstance(template, (int, float)) and not isinstance(template, bool):
            return [type(template)(i + 1) for i in range(length)]
        if isinstance(template, str):
            return [f"item_{i}" for i in range(length)]
        return [copy.deepcopy(template) for _ in range(length)]
    if btype.startswith(("list[str", "sequence[str", "array<string")) or btype == "string[]":
        return [f"item_{i}" for i in range(length)]
    return list(range(1, length + 1))


def _extract_coupled_probes(
    sources: list[str],
    param_by_name: dict[str, ParameterSpec],
    baseline: dict[str, Any],
    *,
    is_ts: bool = False,
    list_elem_schemas: dict[str, dict[str, Any]] | None = None,
) -> list[tuple[int, dict[str, Any], str]]:
    """Invert multi-parameter coupled conditions (`a < b`, `start_date > end_date`,
    `price * qty >= threshold`, `len(xs) >= k`) into concrete `(priority, overrides, rationale)` tuples.
    """
    out: list[tuple[int, dict[str, Any], str]] = []
    param_names = set(param_by_name)
    elem_schemas = list_elem_schemas or {}

    def _emit_two_var_ordering(v1: str, v2: str) -> None:
        if v1 == v2 or v1 not in param_names or v2 not in param_names:
            return
        dk1 = _is_date_like_param(param_by_name[v1], baseline.get(v1))
        dk2 = _is_date_like_param(param_by_name[v2], baseline.get(v2))
        if dk1 or dk2:
            kind = dk1 or dk2 or "date_str"
            earlier, mid, later = _make_date_triplet(kind)
            out.append((1, {v1: mid, v2: mid}, f"Coupled equal date boundary `{v1} == {v2}`"))
            out.append((2, {v1: earlier, v2: mid}, f"Coupled ordered date `{v1} < {v2}`"))
            out.append((2, {v1: later, v2: mid}, f"Coupled inverted date `{v1} > {v2}`"))
            return

        n2 = _extract_numeric_val(baseline.get(v2))
        n1 = _extract_numeric_val(baseline.get(v1))
        if n1 is not None or n2 is not None:
            pivot = n2 if n2 is not None else (n1 if n1 is not None else 10)
            step = 1 if isinstance(pivot, int) else 1.0
            out.append(
                (
                    1,
                    {
                        v1: _coerce_numeric_for_param(pivot, param_by_name[v1]),
                        v2: _coerce_numeric_for_param(pivot, param_by_name[v2]),
                    },
                    f"Coupled equal boundary `{v1} == {v2}`",
                )
            )
            out.append(
                (
                    2,
                    {
                        v1: _coerce_numeric_for_param(pivot - step, param_by_name[v1]),
                        v2: _coerce_numeric_for_param(pivot, param_by_name[v2]),
                    },
                    f"Coupled ordering `{v1} < {v2}`",
                )
            )
            out.append(
                (
                    2,
                    {
                        v1: _coerce_numeric_for_param(pivot + step, param_by_name[v1]),
                        v2: _coerce_numeric_for_param(pivot, param_by_name[v2]),
                    },
                    f"Coupled ordering `{v1} > {v2}`",
                )
            )
        else:
            b2 = baseline.get(v2, "b")
            out.append((1, {v1: copy.deepcopy(b2), v2: copy.deepcopy(b2)}, f"Coupled equal boundary `{v1} == {v2}`"))
            if isinstance(b2, str):
                out.append((2, {v1: "a_low", v2: "m_mid"}, f"Coupled ordering `{v1} < {v2}`"))
                out.append((2, {v1: "z_high", v2: "m_mid"}, f"Coupled ordering `{v1} > {v2}`"))

    def _emit_mul_coupled(p1: str, p2: str, target_param: str | None, target_const: int | float | None) -> None:
        if p1 not in param_names or p2 not in param_names:
            return
        if target_param is not None and target_param in param_names:
            t_val = _extract_numeric_val(baseline.get(target_param))
            if t_val is None or t_val <= 0:
                t_val = 100
        elif target_const is not None:
            t_val = target_const
        else:
            return
        # Solve p1 * p2 == t_val cleanly
        q = 2
        if isinstance(t_val, int) and t_val % 2 == 0 and t_val != 0:
            v1_eq: int | float = t_val // 2
            v2_eq: int | float = 2
        elif _base_type(param_by_name[p1].annotation) == "int" and _base_type(param_by_name[p2].annotation) == "int":
            v1_eq = int(t_val)
            v2_eq = 1
        else:
            v1_eq = round(float(t_val) / q, 6)
            v2_eq = q

        eq_map: dict[str, Any] = {
            p1: _coerce_numeric_for_param(v1_eq, param_by_name[p1]),
            p2: _coerce_numeric_for_param(v2_eq, param_by_name[p2]),
        }
        below_map = dict(eq_map)
        above_map = dict(eq_map)
        if target_param is not None and target_param in param_names:
            eq_map[target_param] = _coerce_numeric_for_param(t_val, param_by_name[target_param])
            below_map[target_param] = _coerce_numeric_for_param(t_val + 1, param_by_name[target_param])
            above_map[target_param] = _coerce_numeric_for_param(max(0, t_val - 1), param_by_name[target_param])
            rhs_label = target_param
        else:
            below_map[p1] = _coerce_numeric_for_param(v1_eq - 1, param_by_name[p1])
            above_map[p1] = _coerce_numeric_for_param(v1_eq + 1, param_by_name[p1])
            rhs_label = str(t_val)

        out.append((1, eq_map, f"Coupled product exact boundary `{p1} * {p2} == {rhs_label}`"))
        out.append((2, below_map, f"Coupled product below `{p1} * {p2} < {rhs_label}`"))
        out.append((2, above_map, f"Coupled product above `{p1} * {p2} > {rhs_label}`"))

    def _emit_len_coupled(seq_param: str, k_param: str | None, k_const: int | None) -> None:
        if seq_param not in param_names:
            return
        if k_param is not None and k_param in param_names:
            k_base = _extract_numeric_val(baseline.get(k_param))
            k = max(1, min(int(k_base) if k_base is not None else 3, 10))
            rhs_label = k_param
        elif k_const is not None:
            k = max(0, min(int(k_const), 16))
            rhs_label = str(k)
        else:
            return
        es = elem_schemas.get(seq_param)
        for target_len, prio, rel_desc in (
            (k, 1, f"exact `len({seq_param}) == {rhs_label}`"),
            (max(0, k - 1), 2, f"below `len({seq_param}) < {rhs_label}`"),
            (k + 1, 2, f"above `len({seq_param}) > {rhs_label}`"),
        ):
            ov: dict[str, Any] = {
                seq_param: _build_collection_of_length(param_by_name[seq_param], baseline.get(seq_param), target_len, es)
            }
            if k_param is not None and k_param in param_names:
                ov[k_param] = _coerce_numeric_for_param(k, param_by_name[k_param])
            out.append((prio, ov, f"Coupled length boundary {rel_desc}"))

    if is_ts:
        for src in sources:
            for m in _TS_MUL_CMP_RE.finditer(src):
                p1, p2, _, rhs = m.group(1), m.group(2), m.group(3), m.group(4)
                if rhs in param_names:
                    _emit_mul_coupled(p1, p2, rhs, None)
                else:
                    try:
                        c = float(rhs) if "." in rhs else int(rhs)
                        _emit_mul_coupled(p1, p2, None, c)
                    except ValueError:
                        pass
            for m in _TS_LEN_CMP_RE.finditer(src):
                seq, _, rhs = m.group(1), m.group(2), m.group(3)
                if rhs in param_names:
                    _emit_len_coupled(seq, rhs, None)
                elif rhs.isdigit():
                    _emit_len_coupled(seq, None, int(rhs))
            for m in _TS_VAR_CMP_RE.finditer(src):
                _emit_two_var_ordering(m.group(1), m.group(3))
        return out

    for src in sources:
        if not src:
            continue
        try:
            tree = ast.parse(textwrap.dedent(src))
        except SyntaxError:
            continue

        # 1-hop local alias map (`total = price * qty`) so `if total >= threshold:` also solves!
        local_aliases: dict[str, ast.AST] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                local_aliases[n.targets[0].id] = n.value

        def _expand(expr: ast.AST) -> ast.AST:
            if isinstance(expr, ast.Name) and expr.id not in param_names and expr.id in local_aliases:
                return local_aliases[expr.id]
            return expr

        def _len_arg_param(expr: ast.AST) -> str | None:
            e = _expand(expr)
            if (
                isinstance(e, ast.Call)
                and isinstance(e.func, ast.Name)
                and e.func.id == "len"
                and len(e.args) == 1
                and isinstance(e.args[0], ast.Name)
                and e.args[0].id in param_names
            ):
                return e.args[0].id
            return None

        for n in ast.walk(tree):
            if not (isinstance(n, ast.Compare) and len(n.ops) == len(n.comparators)):
                continue
            operands = [n.left, *n.comparators]
            for raw_l, raw_r in zip(operands, operands[1:]):
                l, r = _expand(raw_l), _expand(raw_r)

                # 1. Direct two-param ordering: `a < b`, `start_date > end_date`
                if isinstance(l, ast.Name) and isinstance(r, ast.Name) and l.id in param_names and r.id in param_names:
                    _emit_two_var_ordering(l.id, r.id)
                    continue

                # 2. Length coupled constraints: `len(xs) >= k`, `len(xs) >= 3`, `len(xs) == len(ys)`
                lp_l = _len_arg_param(l)
                lp_r = _len_arg_param(r)
                if lp_l and lp_r and lp_l != lp_r:
                    for k_len, prio, desc in ((2, 1, "equal"), (1, 2, "shorter"), (3, 2, "longer")):
                        out.append(
                            (
                                prio,
                                {
                                    lp_l: _build_collection_of_length(param_by_name[lp_l], baseline.get(lp_l), k_len, elem_schemas.get(lp_l)),
                                    lp_r: _build_collection_of_length(param_by_name[lp_r], baseline.get(lp_r), 2, elem_schemas.get(lp_r)),
                                },
                                f"Coupled length {desc} `len({lp_l})` vs `len({lp_r})`",
                            )
                        )
                    continue
                if lp_l:
                    if isinstance(r, ast.Name) and r.id in param_names:
                        _emit_len_coupled(lp_l, r.id, None)
                    elif isinstance(r, ast.Constant) and isinstance(r.value, int) and not isinstance(r.value, bool):
                        _emit_len_coupled(lp_l, None, r.value)
                    continue
                if lp_r:
                    if isinstance(l, ast.Name) and l.id in param_names:
                        _emit_len_coupled(lp_r, l.id, None)
                    elif isinstance(l, ast.Constant) and isinstance(l.value, int) and not isinstance(l.value, bool):
                        _emit_len_coupled(lp_r, None, l.value)
                    continue

                # 3. Arithmetic coupled constraints: `price * qty >= threshold`, `a + b >= limit`, `a - b < margin`
                for bin_side, other_side in ((l, r), (r, l)):
                    if not isinstance(bin_side, ast.BinOp):
                        continue
                    bl, br = _expand(bin_side.left), _expand(bin_side.right)
                    target_param = other_side.id if isinstance(other_side, ast.Name) and other_side.id in param_names else None
                    ok_tc, tc_val = _safe_eval_literal(other_side)
                    target_const = tc_val if (ok_tc and isinstance(tc_val, (int, float)) and not isinstance(tc_val, bool)) else None
                    if target_param is None and target_const is None:
                        continue

                    if isinstance(bl, ast.Name) and isinstance(br, ast.Name) and bl.id in param_names and br.id in param_names:
                        if isinstance(bin_side.op, ast.Mult):
                            _emit_mul_coupled(bl.id, br.id, target_param, target_const)
                        elif isinstance(bin_side.op, (ast.Add, ast.Sub)):
                            t_num = (
                                _extract_numeric_val(baseline.get(target_param))
                                if target_param is not None
                                else target_const
                            )
                            if t_num is None:
                                t_num = 100
                            if isinstance(bin_side.op, ast.Add):
                                v2 = t_num // 2 if isinstance(t_num, int) else round(t_num / 2.0, 6)
                                v1 = t_num - v2
                                op_sym = "+"
                            else:
                                v2 = 10
                                v1 = t_num + v2
                                op_sym = "-"
                            eq_m: dict[str, Any] = {
                                bl.id: _coerce_numeric_for_param(v1, param_by_name[bl.id]),
                                br.id: _coerce_numeric_for_param(v2, param_by_name[br.id]),
                            }
                            lo_m = dict(eq_m)
                            hi_m = dict(eq_m)
                            lo_m[bl.id] = _coerce_numeric_for_param(v1 - 1, param_by_name[bl.id])
                            hi_m[bl.id] = _coerce_numeric_for_param(v1 + 1, param_by_name[bl.id])
                            if target_param is not None:
                                eq_m[target_param] = _coerce_numeric_for_param(t_num, param_by_name[target_param])
                                lo_m[target_param] = _coerce_numeric_for_param(t_num, param_by_name[target_param])
                                hi_m[target_param] = _coerce_numeric_for_param(t_num, param_by_name[target_param])
                            rhs_lbl = target_param or str(t_num)
                            out.append((1, eq_m, f"Coupled arithmetic exact `{bl.id} {op_sym} {br.id} == {rhs_lbl}`"))
                            out.append((2, lo_m, f"Coupled arithmetic below `{bl.id} {op_sym} {br.id} < {rhs_lbl}`"))
                            out.append((2, hi_m, f"Coupled arithmetic above `{bl.id} {op_sym} {br.id} > {rhs_lbl}`"))
                    # Also handle `param * const >= other_param` (e.g. `income <= debt * 2`)
                    elif isinstance(bin_side.op, ast.Mult) and target_param is not None:
                        for vnode, cnode in ((bl, br), (br, bl)):
                            if (
                                isinstance(vnode, ast.Name)
                                and vnode.id in param_names
                                and isinstance(cnode, ast.Constant)
                                and isinstance(cnode.value, (int, float))
                                and not isinstance(cnode.value, bool)
                                and cnode.value != 0
                            ):
                                base_v = _extract_numeric_val(baseline.get(vnode.id)) or 10
                                prod = base_v * cnode.value
                                out.append(
                                    (
                                        1,
                                        {
                                            vnode.id: _coerce_numeric_for_param(base_v, param_by_name[vnode.id]),
                                            target_param: _coerce_numeric_for_param(prod, param_by_name[target_param]),
                                        },
                                        f"Coupled scaled exact `{target_param} == {vnode.id} * {cnode.value}`",
                                    )
                                )
                                out.append(
                                    (
                                        2,
                                        {
                                            vnode.id: _coerce_numeric_for_param(base_v, param_by_name[vnode.id]),
                                            target_param: _coerce_numeric_for_param(prod + 1, param_by_name[target_param]),
                                        },
                                        f"Coupled scaled above `{target_param} > {vnode.id} * {cnode.value}`",
                                    )
                                )
                                break

    return out


# ---------------------------------------------------------------------------
# Layer 4: Dominating-Guard Korel Branch-Distance Greybox Mutator
# ---------------------------------------------------------------------------


def _eval_simple_expr(expr: ast.AST, env: dict[str, Any]) -> tuple[bool, Any]:
    """Safely evaluate a pure Python AST expression against concrete parameter values."""
    if isinstance(expr, ast.Constant):
        return True, expr.value
    if isinstance(expr, ast.Name):
        if expr.id in env:
            val = env[expr.id]
            num = _extract_numeric_val(val)
            return True, (num if num is not None else val)
        return False, None
    if isinstance(expr, ast.UnaryOp):
        ok, v = _eval_simple_expr(expr.operand, env)
        if not ok:
            return False, None
        if isinstance(expr.op, ast.USub) and isinstance(v, (int, float)):
            return True, -v
        if isinstance(expr.op, ast.UAdd) and isinstance(v, (int, float)):
            return True, +v
        if isinstance(expr.op, ast.Not):
            return True, not bool(v)
        return False, None
    if isinstance(expr, ast.BinOp):
        ok1, v1 = _eval_simple_expr(expr.left, env)
        ok2, v2 = _eval_simple_expr(expr.right, env)
        if not (ok1 and ok2):
            return False, None
        try:
            if isinstance(expr.op, ast.Add):
                return True, v1 + v2
            if isinstance(expr.op, ast.Sub):
                return True, v1 - v2
            if isinstance(expr.op, ast.Mult):
                return True, v1 * v2
            if isinstance(expr.op, ast.Div) and v2 != 0:
                return True, v1 / v2
            if isinstance(expr.op, ast.FloorDiv) and v2 != 0:
                return True, v1 // v2
            if isinstance(expr.op, ast.Mod) and v2 != 0:
                return True, v1 % v2
        except Exception:
            return False, None
        return False, None
    if isinstance(expr, ast.Subscript):
        ok_b, base = _eval_simple_expr(expr.value, env)
        ok_s, sl = _eval_simple_expr(expr.slice, env)
        if ok_b and ok_s:
            try:
                return True, base[sl]
            except Exception:
                return False, None
        return False, None
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id == "len" and len(expr.args) == 1:
            ok_a, av = _eval_simple_expr(expr.args[0], env)
            if ok_a and hasattr(av, "__len__"):
                return True, len(av)
        if isinstance(expr.func, ast.Attribute):
            ok_o, obj = _eval_simple_expr(expr.func.value, env)
            if ok_o and expr.func.attr == "get" and isinstance(obj, dict) and expr.args:
                ok_k, kv = _eval_simple_expr(expr.args[0], env)
                if ok_k:
                    def_v = None
                    if len(expr.args) >= 2:
                        _, def_v = _eval_simple_expr(expr.args[1], env)
                    return True, obj.get(kv, def_v)
            if ok_o and expr.func.attr in {"startswith", "endswith"} and isinstance(obj, str) and expr.args:
                ok_a, av = _eval_simple_expr(expr.args[0], env)
                if ok_a and isinstance(av, str):
                    return True, (obj.startswith(av) if expr.func.attr == "startswith" else obj.endswith(av))
            if (
                isinstance(expr.func.value, ast.Name)
                and expr.func.value.id == "re"
                and expr.func.attr in {"match", "fullmatch", "search"}
                and len(expr.args) >= 2
            ):
                ok_p, pat = _eval_simple_expr(expr.args[0], env)
                ok_s, s = _eval_simple_expr(expr.args[1], env)
                if ok_p and ok_s and isinstance(pat, str) and isinstance(s, str):
                    try:
                        fn = getattr(re, expr.func.attr)
                        return True, bool(fn(pat, s))
                    except re.error:
                        return False, None
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        vals = []
        for elt in expr.elts:
            ok_e, ev = _eval_simple_expr(elt, env)
            if not ok_e:
                return False, None
            vals.append(ev)
        return True, (set(vals) if isinstance(expr, ast.Set) else vals)
    return False, None


def compute_branch_distance(cond: ast.AST, env: dict[str, Any], *, want_truth: bool = True) -> float:
    """Compute Korel branch distance (`0.0` when `cond` already evaluates to `want_truth`, `> 0.0` otherwise)."""
    if isinstance(cond, ast.UnaryOp) and isinstance(cond.op, ast.Not):
        return compute_branch_distance(cond.operand, env, want_truth=not want_truth)

    if isinstance(cond, ast.BoolOp):
        if isinstance(cond.op, ast.And):
            if want_truth:
                return sum(compute_branch_distance(v, env, want_truth=True) for v in cond.values)
            return min(compute_branch_distance(v, env, want_truth=False) for v in cond.values)
        if isinstance(cond.op, ast.Or):
            if want_truth:
                return min(compute_branch_distance(v, env, want_truth=True) for v in cond.values)
            return sum(compute_branch_distance(v, env, want_truth=False) for v in cond.values)

    if isinstance(cond, ast.Compare) and len(cond.ops) == 1 and len(cond.comparators) == 1:
        ok_l, lv = _eval_simple_expr(cond.left, env)
        ok_r, rv = _eval_simple_expr(cond.comparators[0], env)
        if ok_l and ok_r:
            op = cond.ops[0]
            if isinstance(lv, (int, float)) and not isinstance(lv, bool) and isinstance(rv, (int, float)) and not isinstance(rv, bool):
                # Map negated comparisons when want_truth is False
                if not want_truth:
                    neg_map = {
                        ast.Lt: ast.GtE,
                        ast.LtE: ast.Gt,
                        ast.Gt: ast.LtE,
                        ast.GtE: ast.Lt,
                        ast.Eq: ast.NotEq,
                        ast.NotEq: ast.Eq,
                    }
                    op_cls = neg_map.get(type(op))
                    if op_cls is not None:
                        op = op_cls()
                if isinstance(op, ast.Lt):
                    return 0.0 if lv < rv else float(lv - rv) + 1.0
                if isinstance(op, ast.LtE):
                    return 0.0 if lv <= rv else float(lv - rv)
                if isinstance(op, ast.Gt):
                    return 0.0 if lv > rv else float(rv - lv) + 1.0
                if isinstance(op, ast.GtE):
                    return 0.0 if lv >= rv else float(rv - lv)
                if isinstance(op, ast.Eq):
                    return 0.0 if lv == rv else float(abs(lv - rv))
                if isinstance(op, ast.NotEq):
                    return 0.0 if lv != rv else 1.0
            try:
                if isinstance(op, ast.Eq):
                    sat = lv == rv
                elif isinstance(op, ast.NotEq):
                    sat = lv != rv
                elif isinstance(op, ast.Lt):
                    sat = lv < rv
                elif isinstance(op, ast.LtE):
                    sat = lv <= rv
                elif isinstance(op, ast.Gt):
                    sat = lv > rv
                elif isinstance(op, ast.GtE):
                    sat = lv >= rv
                elif isinstance(op, ast.In):
                    sat = lv in rv
                elif isinstance(op, ast.NotIn):
                    sat = lv not in rv
                elif isinstance(op, ast.Is):
                    sat = lv is rv
                elif isinstance(op, ast.IsNot):
                    sat = lv is not rv
                else:
                    sat = False
                return 0.0 if (sat == want_truth) else 1.0
            except Exception:
                return 10.0

    ok_e, ev = _eval_simple_expr(cond, env)
    if ok_e:
        return 0.0 if (bool(ev) == want_truth) else 1.0
    return 10.0


def _stmt_always_terminates(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
        return True
    if isinstance(last, ast.If) and last.orelse:
        return _stmt_always_terminates(last.body) and _stmt_always_terminates(last.orelse)
    return False


def _stmt_span(stmt: ast.stmt, line_offset: int) -> tuple[int, int]:
    s = getattr(stmt, "lineno", 1) + line_offset
    e = getattr(stmt, "end_lineno", getattr(stmt, "lineno", 1)) + line_offset
    return s, e


def _extract_dominating_guards(
    source: str,
    start_line: int,
    target_line: int,
) -> list[tuple[int, ast.AST, bool, int]]:
    """Extract dominating `if` guards along the AST path to `target_line`.

    Returns ordered list of `(guard_line, cond_ast, want_truth, guard_body_end_line)`.
    """
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return []
    fn_nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if not fn_nodes:
        return []
    fn = fn_nodes[0]
    line_offset = start_line - fn.lineno
    guards: list[tuple[int, ast.AST, bool, int]] = []

    def _walk_block(stmts: list[ast.stmt]) -> bool:
        for st in stmts:
            s_ln, e_ln = _stmt_span(st, line_offset)
            if s_ln > target_line:
                return False
            if isinstance(st, ast.If):
                g_ln = st.lineno + line_offset
                body_end = max((_stmt_span(b, line_offset)[1] for b in st.body), default=g_ln)
                # Target is strictly inside `if` body -> cond must be True
                if st.body:
                    b_start = _stmt_span(st.body[0], line_offset)[0]
                    if b_start <= target_line <= body_end:
                        guards.append((g_ln, st.test, True, body_end))
                        _walk_block(st.body)
                        return True
                # Target is strictly inside `else` / `elif` branch -> cond must be False
                if st.orelse:
                    o_start = _stmt_span(st.orelse[0], line_offset)[0]
                    o_end = max(_stmt_span(o, line_offset)[1] for o in st.orelse)
                    if o_start <= target_line <= o_end:
                        guards.append((g_ln, st.test, False, o_end))
                        _walk_block(st.orelse)
                        return True
                # Guard precedes target_line and early-exits in `if` body -> cond must be False!
                if e_ln < target_line and _stmt_always_terminates(st.body) and not st.orelse:
                    guards.append((g_ln, st.test, False, body_end))
                elif e_ln < target_line and st.orelse and _stmt_always_terminates(st.orelse) and not _stmt_always_terminates(st.body):
                    guards.append((g_ln, st.test, True, body_end))
            elif isinstance(st, (ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                if s_ln <= target_line <= e_ln:
                    _walk_block(getattr(st, "body", []))
                    return True
            elif s_ln <= target_line <= e_ln:
                return True
        return False

    _walk_block(fn.body)
    return guards


def _solve_condition_into_kwargs(
    cond: ast.AST,
    want_truth: bool,
    cur_kwargs: dict[str, Any],
    param_by_name: dict[str, ParameterSpec],
    local_regex: dict[str, str],
) -> bool:
    """Mutate `cur_kwargs` in-place to satisfy `(cond, want_truth)`. Returns True if mutated."""
    if compute_branch_distance(cond, cur_kwargs, want_truth=want_truth) == 0.0:
        return False

    if isinstance(cond, ast.UnaryOp) and isinstance(cond.op, ast.Not):
        return _solve_condition_into_kwargs(cond.operand, not want_truth, cur_kwargs, param_by_name, local_regex)

    if isinstance(cond, ast.BoolOp):
        if (isinstance(cond.op, ast.And) and want_truth) or (isinstance(cond.op, ast.Or) and not want_truth):
            changed = False
            sub_want = want_truth
            for v in cond.values:
                if _solve_condition_into_kwargs(v, sub_want, cur_kwargs, param_by_name, local_regex):
                    changed = True
            return changed
        # `A or B` wanting True, or `A and B` wanting False: satisfy the closest sub-branch
        ranked = sorted(
            cond.values,
            key=lambda v: compute_branch_distance(v, cur_kwargs, want_truth=want_truth),
        )
        for v in ranked:
            if _solve_condition_into_kwargs(v, want_truth, cur_kwargs, param_by_name, local_regex):
                return True
        return False

    # 1. Plain truthiness: `if x:` / `if not x:`
    if isinstance(cond, ast.Name) and cond.id in param_by_name:
        pspec = param_by_name[cond.id]
        btype = _base_type(pspec.annotation)
        if want_truth:
            cur_kwargs[cond.id] = _default_baseline_value(pspec)
            if not bool(cur_kwargs[cond.id]):
                cur_kwargs[cond.id] = True if btype in {"bool", "boolean"} else ("valid" if btype in {"str", "string"} else 1)
        else:
            cur_kwargs[cond.id] = False if btype in {"bool", "boolean"} else ("" if btype in {"str", "string"} else 0)
        return True

    # 2. Dict truthiness: `if user.get("verified"):` / `if user["active"]:`
    if (
        isinstance(cond, ast.Call)
        and isinstance(cond.func, ast.Attribute)
        and cond.func.attr == "get"
        and isinstance(cond.func.value, ast.Name)
        and cond.func.value.id in param_by_name
        and cond.args
        and isinstance(cond.args[0], ast.Constant)
        and isinstance(cond.args[0].value, str)
    ):
        dname, dkey = cond.func.value.id, cond.args[0].value
        base_d = dict(cur_kwargs.get(dname)) if isinstance(cur_kwargs.get(dname), dict) else {}
        base_d[dkey] = True if want_truth else False
        cur_kwargs[dname] = base_d
        return True

    if (
        isinstance(cond, ast.Subscript)
        and isinstance(cond.value, ast.Name)
        and cond.value.id in param_by_name
        and isinstance(cond.slice, ast.Constant)
        and isinstance(cond.slice.value, str)
    ):
        dname, dkey = cond.value.id, cond.slice.value
        base_d = dict(cur_kwargs.get(dname)) if isinstance(cur_kwargs.get(dname), dict) else {}
        base_d[dkey] = True if want_truth else False
        cur_kwargs[dname] = base_d
        return True

    # 3. String prefix/suffix/regex calls
    if isinstance(cond, ast.Call) and isinstance(cond.func, ast.Attribute):
        attr = cond.func.attr
        if isinstance(cond.func.value, ast.Name) and cond.func.value.id in param_by_name:
            var = cond.func.value.id
            if attr == "startswith" and cond.args and isinstance(cond.args[0], ast.Constant) and isinstance(cond.args[0].value, str):
                pre = cond.args[0].value
                cur_kwargs[var] = f"{pre}sample" if want_truth else "other_prefix"
                return True
            if attr == "endswith" and cond.args and isinstance(cond.args[0], ast.Constant) and isinstance(cond.args[0].value, str):
                suf = cond.args[0].value
                cur_kwargs[var] = f"sample{suf}" if want_truth else "other_suffix"
                return True
            if attr == "isdigit":
                cur_kwargs[var] = "12345" if want_truth else "abc"
                return True
        if attr in {"match", "fullmatch", "search"}:
            pat_str: str | None = None
            var_name: str | None = None
            if (
                isinstance(cond.func.value, ast.Name)
                and cond.func.value.id == "re"
                and len(cond.args) >= 2
                and isinstance(cond.args[1], ast.Name)
                and cond.args[1].id in param_by_name
            ):
                var_name = cond.args[1].id
                p0 = cond.args[0]
                pat_str = p0.value if isinstance(p0, ast.Constant) and isinstance(p0.value, str) else (
                    local_regex.get(p0.id) if isinstance(p0, ast.Name) else None
                )
            elif (
                isinstance(cond.func.value, ast.Name)
                and cond.func.value.id in local_regex
                and len(cond.args) >= 1
                and isinstance(cond.args[0], ast.Name)
                and cond.args[0].id in param_by_name
            ):
                var_name = cond.args[0].id
                pat_str = local_regex[cond.func.value.id]
            if pat_str and var_name:
                pair = synthesize_regex_pair(pat_str)
                if pair:
                    cur_kwargs[var_name] = pair[0] if want_truth else pair[1]
                    return True

    # 4. Comparison: `x op expr`, `len(xs) op expr`, `d["k"] op expr`, `x in set`
    if isinstance(cond, ast.Compare) and len(cond.ops) == 1 and len(cond.comparators) == 1:
        op = cond.ops[0]
        left, right = cond.left, cond.comparators[0]
        if not want_truth:
            neg_map = {
                ast.Lt: ast.GtE,
                ast.LtE: ast.Gt,
                ast.Gt: ast.LtE,
                ast.GtE: ast.Lt,
                ast.Eq: ast.NotEq,
                ast.NotEq: ast.Eq,
                ast.In: ast.NotIn,
                ast.NotIn: ast.In,
                ast.Is: ast.IsNot,
                ast.IsNot: ast.Is,
            }
            op_cls = neg_map.get(type(op))
            if op_cls is not None:
                op = op_cls()

        # 4a. `"key" in d` or `"@" in email` or `x in {"a", "b"}`
        if isinstance(op, (ast.In, ast.NotIn)):
            want_in = isinstance(op, ast.In)
            if isinstance(left, ast.Constant) and isinstance(left.value, str) and isinstance(right, ast.Name) and right.id in param_by_name:
                target = right.id
                btype = _base_type(param_by_name[target].annotation)
                if btype.startswith(("dict", "mapping")) or isinstance(cur_kwargs.get(target), dict):
                    base_d = dict(cur_kwargs.get(target) or {})
                    if want_in:
                        base_d.setdefault(left.value, _infer_value_for_key_name(left.value))
                    else:
                        base_d.pop(left.value, None)
                    cur_kwargs[target] = base_d
                    return True
                cur_kwargs[target] = (
                    ("user@example.com" if left.value == "@" else f"pre{left.value}post")
                    if want_in
                    else "plain_token"
                )
                return True
            if isinstance(left, ast.Name) and left.id in param_by_name:
                ok_r, rv = _eval_simple_expr(right, cur_kwargs)
                if ok_r and isinstance(rv, (list, tuple, set)) and rv:
                    first = next(iter(rv))
                    if want_in:
                        cur_kwargs[left.id] = first
                    else:
                        cur_kwargs[left.id] = f"not_{first}" if isinstance(first, str) else (
                            max((x for x in rv if isinstance(x, (int, float))), default=0) + 99
                        )
                    return True

        # 4b. `len(xs) op rhs`
        if (
            isinstance(left, ast.Call)
            and isinstance(left.func, ast.Name)
            and left.func.id == "len"
            and len(left.args) == 1
            and isinstance(left.args[0], ast.Name)
            and left.args[0].id in param_by_name
        ):
            ok_r, rv = _eval_simple_expr(right, cur_kwargs)
            if ok_r and isinstance(rv, (int, float)):
                k = int(rv)
                seq_p = left.args[0].id
                if isinstance(op, ast.Gt):
                    target_len = k + 1
                elif isinstance(op, (ast.GtE, ast.Eq)):
                    target_len = max(0, k)
                elif isinstance(op, ast.Lt):
                    target_len = max(0, k - 1)
                elif isinstance(op, ast.LtE):
                    target_len = max(0, k)
                else:
                    target_len = k + 1
                cur_kwargs[seq_p] = _build_collection_of_length(
                    param_by_name[seq_p], cur_kwargs.get(seq_p), target_len
                )
                return True

        # 4c. `d["k"] op rhs` / `d.get("k") op rhs`
        d_var: str | None = None
        d_key: str | None = None
        if (
            isinstance(left, ast.Subscript)
            and isinstance(left.value, ast.Name)
            and left.value.id in param_by_name
            and isinstance(left.slice, ast.Constant)
            and isinstance(left.slice.value, str)
        ):
            d_var, d_key = left.value.id, left.slice.value
        elif (
            isinstance(left, ast.Call)
            and isinstance(left.func, ast.Attribute)
            and left.func.attr == "get"
            and isinstance(left.func.value, ast.Name)
            and left.func.value.id in param_by_name
            and left.args
            and isinstance(left.args[0], ast.Constant)
            and isinstance(left.args[0].value, str)
        ):
            d_var, d_key = left.func.value.id, left.args[0].value

        if d_var and d_key:
            ok_r, rv = _eval_simple_expr(right, cur_kwargs)
            if ok_r:
                base_d = dict(cur_kwargs.get(d_var)) if isinstance(cur_kwargs.get(d_var), dict) else {}
                if isinstance(op, (ast.Eq, ast.Is)):
                    base_d[d_key] = rv
                elif isinstance(op, (ast.NotEq, ast.IsNot)):
                    base_d[d_key] = (not rv) if isinstance(rv, bool) else (
                        (rv + 1) if isinstance(rv, (int, float)) else ("other" if rv != "other" else "alt")
                    )
                elif isinstance(rv, (int, float)) and not isinstance(rv, bool):
                    if isinstance(op, ast.Gt):
                        base_d[d_key] = rv + 1
                    elif isinstance(op, ast.GtE):
                        base_d[d_key] = rv
                    elif isinstance(op, ast.Lt):
                        base_d[d_key] = rv - 1
                    elif isinstance(op, ast.LtE):
                        base_d[d_key] = rv
                cur_kwargs[d_var] = base_d
                return True

        # 4d. `param op rhs_expr` (including coupled `income > debt * 2`, `score >= 80`, `x is not None`)
        def _solve_var_vs_val(vname: str, target_val: Any, cmp_op: ast.cmpop) -> bool:
            pspec = param_by_name[vname]
            if isinstance(cmp_op, (ast.Is, ast.Eq)):
                cur_kwargs[vname] = target_val
                return True
            if isinstance(cmp_op, (ast.IsNot, ast.NotEq)):
                if target_val is None:
                    cur_kwargs[vname] = _default_baseline_value(pspec)
                elif isinstance(target_val, bool):
                    cur_kwargs[vname] = not target_val
                elif isinstance(target_val, (int, float)):
                    cur_kwargs[vname] = _coerce_numeric_for_param(target_val + 1, pspec)
                else:
                    cur_kwargs[vname] = "other" if target_val != "other" else "alt"
                return True
            if isinstance(target_val, (int, float)) and not isinstance(target_val, bool):
                step = 1 if _base_type(pspec.annotation) == "int" or isinstance(target_val, int) else 1.0
                if isinstance(cmp_op, ast.Gt):
                    cur_kwargs[vname] = _coerce_numeric_for_param(target_val + step, pspec)
                    return True
                if isinstance(cmp_op, ast.GtE):
                    cur_kwargs[vname] = _coerce_numeric_for_param(target_val, pspec)
                    return True
                if isinstance(cmp_op, ast.Lt):
                    cur_kwargs[vname] = _coerce_numeric_for_param(target_val - step, pspec)
                    return True
                if isinstance(cmp_op, ast.LtE):
                    cur_kwargs[vname] = _coerce_numeric_for_param(target_val, pspec)
                    return True
            return False

        if isinstance(left, ast.Name) and left.id in param_by_name:
            ok_r, rv = _eval_simple_expr(right, cur_kwargs)
            if ok_r:
                return _solve_var_vs_val(left.id, rv, op)
        if isinstance(right, ast.Name) and right.id in param_by_name:
            ok_l, lv = _eval_simple_expr(left, cur_kwargs)
            if ok_l:
                flip_map = {
                    ast.Lt: ast.Gt,
                    ast.LtE: ast.GtE,
                    ast.Gt: ast.Lt,
                    ast.GtE: ast.LtE,
                    ast.Eq: ast.Eq,
                    ast.NotEq: ast.NotEq,
                }
                f_cls = flip_map.get(type(op))
                if f_cls is not None:
                    return _solve_var_vs_val(right.id, lv, f_cls())

    return False


def generate_greybox_mutations(
    changed_fn: ChangedFunction,
    executed_cases: list[tuple[CounterExample, list[int]]],
    *,
    max_mutations: int = 8,
) -> list[CounterExample]:
    """Dominating-guard Korel branch-distance greybox mutator.

    Given a `ChangedFunction` and previously executed `(CounterExample, executed_lines)` pairs,
    identifies uncovered changed lines, extracts dominating `if` guards, scores seeds by
    `(guards_passed, Korel branch distance)`, and synthesizes targeted mutations that satisfy
    blocking guards (plus chained remaining guards) to pierce deep guarded branches.
    """
    if changed_fn.after is None or not executed_cases or max_mutations <= 0:
        return []
    snap = changed_fn.after
    params = [p for p in snap.parameters if p.kind in {"posonly", "positional", "kwonly"}]
    if not params:
        return []
    param_by_name = {p.name: p for p in params}
    param_order = [p.name for p in params]
    posonly_order = [p.name for p in params if p.kind == "posonly"]
    is_ts = changed_fn.language in {"typescript", "javascript"}

    # Determine uncovered target lines
    covered_all: set[int] = set()
    for _, lines in executed_cases:
        covered_all.update(lines)
    candidate_targets = sorted(changed_fn.changed_lines) if changed_fn.changed_lines else [snap.end_line]
    uncovered_targets = [ln for ln in candidate_targets if ln not in covered_all]
    target_line = uncovered_targets[0] if uncovered_targets else candidate_targets[0]

    def _case_to_full_kwargs(ce: CounterExample) -> dict[str, Any]:
        kw = {p.name: _default_baseline_value(p) for p in params}
        for i, val in enumerate(ce.args):
            if i < len(param_order):
                kw[param_order[i]] = copy.deepcopy(val)
        for k, v in ce.kwargs.items():
            if k in param_by_name:
                kw[k] = copy.deepcopy(v)
        return kw

    seen_keys: set[str] = set()
    for ce, _ in executed_cases:
        seen_keys.add(_canonical_key(_case_to_full_kwargs(ce), ce.init_kwargs))

    if is_ts:
        # Lightweight TS guard fallback: extract `if (...)` numeric/prefix checks preceding target_line
        return []

    guards = _extract_dominating_guards(snap.source, snap.start_line, target_line)
    if not guards:
        return []

    # Collect local regex aliases inside function for `re.match` guard solving
    local_regex: dict[str, str] = {}
    try:
        fn_tree = ast.parse(textwrap.dedent(snap.source))
        for n in ast.walk(fn_tree):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                    local_regex[n.targets[0].id] = n.value.value
                elif (
                    isinstance(n.value, ast.Call)
                    and isinstance(n.value.func, ast.Attribute)
                    and n.value.func.attr == "compile"
                    and n.value.args
                    and isinstance(n.value.args[0], ast.Constant)
                    and isinstance(n.value.args[0].value, str)
                ):
                    local_regex[n.targets[0].id] = n.value.args[0].value
    except SyntaxError:
        fn_tree = None

    # Score each executed seed by guards passed + Korel branch distance on the blocking guard
    scored_seeds: list[tuple[int, float, int, CounterExample, dict[str, Any], int]] = []
    for ce, exec_lines in executed_cases:
        full_kw = _case_to_full_kwargs(ce)
        exec_set = set(exec_lines)
        blocking_idx = 0
        passed_count = 0
        for idx, (g_ln, g_cond, want_t, _) in enumerate(guards):
            dist = compute_branch_distance(g_cond, full_kw, want_truth=want_t)
            if dist == 0.0 and (not exec_set or g_ln in exec_set):
                passed_count += 1
                blocking_idx = idx + 1
            else:
                blocking_idx = idx
                break
        if blocking_idx >= len(guards):
            blocking_idx = len(guards) - 1
        _, blk_cond, blk_want, _ = guards[blocking_idx]
        blk_dist = compute_branch_distance(blk_cond, full_kw, want_truth=blk_want)
        max_ln = max(exec_lines) if exec_lines else snap.start_line
        scored_seeds.append((-passed_count, blk_dist, abs(target_line - max_ln), ce, full_kw, blocking_idx))

    scored_seeds.sort(key=lambda item: (item[0], item[1], item[2]))

    # Extract AST boundary probes on the target line itself (if it's a comparison)
    target_line_probes: list[tuple[str, Any]] = []
    if fn_tree is not None:
        fn_nodes = [n for n in fn_tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        if fn_nodes:
            offset = snap.start_line - fn_nodes[0].lineno
            for n in ast.walk(fn_nodes[0]):
                if isinstance(n, ast.Compare) and (n.lineno + offset) == target_line and len(n.ops) == 1 and len(n.comparators) == 1:
                    l, r = n.left, n.comparators[0]
                    if isinstance(l, ast.Name) and l.id in param_by_name and isinstance(r, ast.Constant) and isinstance(r.value, (int, float)) and not isinstance(r.value, bool):
                        target_line_probes.append((l.id, r.value))

    mutations: list[CounterExample] = []

    def _emit_mutation(kw_map: dict[str, Any], init_kw: dict[str, Any], rationale: str) -> None:
        if len(mutations) >= max_mutations:
            return
        key = _canonical_key(kw_map, init_kw)
        if key in seen_keys:
            return
        seen_keys.add(key)
        if posonly_order:
            a_list = [kw_map[name] for name in posonly_order]
            c_kw = {k: v for k, v in kw_map.items() if k not in posonly_order}
        else:
            a_list = []
            c_kw = kw_map
        mutations.append(
            CounterExample(
                case_id=f"{changed_fn.qualname}:gb:{len(mutations) + 1}",
                target_symbol=changed_fn.qualname,
                before_symbol=changed_fn.renamed_from,
                module_path=changed_fn.module_path,
                language=changed_fn.language,
                args=a_list,
                kwargs=c_kw,
                init_kwargs=dict(init_kw),
                rationale=rationale,
                generator="ast_boundary",
            )
        )

    for _, _, _, seed_ce, base_kw, blk_idx in scored_seeds[:3]:
        if len(mutations) >= max_mutations:
            break

        # Strategy A: Chained solve of ALL remaining dominating guards from `blk_idx` to `target_line`
        chained_kw = copy.deepcopy(base_kw)
        solved_lines: list[int] = []
        for g_ln, g_cond, want_t, _ in guards[blk_idx:]:
            if _solve_condition_into_kwargs(g_cond, want_t, chained_kw, param_by_name, local_regex):
                solved_lines.append(g_ln)
        if solved_lines:
            lbl = ",".join(f"L{ln}" for ln in solved_lines)
            _emit_mutation(
                chained_kw,
                seed_ce.init_kwargs,
                f"Greybox mutation: satisfy dominating guard(s) {lbl} to reach L{target_line}",
            )
            # Also pair with exact boundary value at target_line if compatible with guards!
            for tp_name, tp_val in target_line_probes:
                bound_kw = copy.deepcopy(chained_kw)
                bound_kw[tp_name] = _coerce_numeric_for_param(tp_val, param_by_name[tp_name])
                # Re-verify dominating guards after setting target boundary; re-solve dependent params if needed
                for _, g_cond, want_t, _ in guards:
                    if compute_branch_distance(g_cond, bound_kw, want_truth=want_t) > 0.0:
                        _solve_condition_into_kwargs(g_cond, want_t, bound_kw, param_by_name, local_regex)
                _emit_mutation(
                    bound_kw,
                    seed_ce.init_kwargs,
                    f"Greybox mutation: pierce guards {lbl} + exact boundary `{tp_name}={tp_val}` at L{target_line}",
                )

        # Strategy B: Single-step hill-climb solving ONLY the immediate blocking guard
        step_kw = copy.deepcopy(base_kw)
        blk_ln, blk_cond, blk_want, _ = guards[blk_idx]
        if _solve_condition_into_kwargs(blk_cond, blk_want, step_kw, param_by_name, local_regex):
            _emit_mutation(
                step_kw,
                seed_ce.init_kwargs,
                f"Greybox mutation: flip blocking guard L{blk_ln} toward L{target_line}",
            )

    return mutations


def _normalize_caller_seeds(
    caller_seeds: list[Any] | None,
    params: list[ParameterSpec],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Normalize `CallerSeedCandidate` objects or raw dicts into bound kwargs + dict key hints."""
    bound_seeds: list[dict[str, Any]] = []
    dict_keys_by_param: dict[str, list[str]] = {}
    if not caller_seeds:
        return bound_seeds, dict_keys_by_param

    pos_params = [p for p in params if p.kind in {"posonly", "positional"}]
    param_names = {p.name for p in params}

    for item in caller_seeds:
        if isinstance(item, dict):
            kw_lits = item.get("kwargs_literals") or item.get("kwargs") or {}
            arg_lits = item.get("args_literals") or item.get("args") or []
            dkeys = item.get("dict_keys_used") or {}
        else:
            kw_lits = getattr(item, "kwargs_literals", None) or {}
            arg_lits = getattr(item, "args_literals", None) or []
            dkeys = getattr(item, "dict_keys_used", None) or {}

        if isinstance(dkeys, dict):
            for ak, klist in dkeys.items():
                if not isinstance(klist, list):
                    continue
                pname: str | None = None
                if ak in param_names:
                    pname = ak
                elif isinstance(ak, str) and ak.isdigit():
                    idx = int(ak)
                    if 0 <= idx < len(pos_params):
                        pname = pos_params[idx].name
                if pname:
                    bucket = dict_keys_by_param.setdefault(pname, [])
                    for k in klist:
                        if isinstance(k, str) and k not in bucket:
                            bucket.append(k)

        clean_args: list[Any] = []
        valid_args = True
        for a in arg_lits if isinstance(arg_lits, list) else []:
            if isinstance(a, dict) and a.get("__dyn__"):
                valid_args = False
                break
            clean_args.append(a)
        clean_kw = {
            k: v
            for k, v in (kw_lits.items() if isinstance(kw_lits, dict) else [])
            if k in param_names and not (isinstance(v, dict) and v.get("__dyn__"))
        }
        if valid_args and (clean_args or clean_kw):
            bound = _bind_seed_to_kwargs(params, clean_args, clean_kw)
            if bound is not None:
                bound_seeds.append(bound)
            elif clean_kw:
                full = {p.name: _default_baseline_value(p) for p in params}
                full.update(clean_kw)
                bound_seeds.append(full)

    return bound_seeds, dict_keys_by_param


def synthesize_counterexamples_split(
    changed_fn: ChangedFunction,
    signals: list[CheatSignal],
    test_seeds_by_name: dict[str, list[tuple[list[Any], dict[str, Any]]]] | None = None,
    runtime_seeds: list[dict[str, Any]] | None = None,
    llm_generator: CounterExampleGenerator | None = None,
    max_cases: int = 16,
    *,
    caller_seeds: list[Any] | None = None,
    cassette_seeds: list[Any] | None = None,
) -> tuple[list[CounterExample], list[CounterExample]]:
    """Synthesize prioritized counterexamples with 4-layer penetration:
    1. Multi-parameter coupled condition inversion (`a < b`, `start_date > end_date`, `price * qty >= threshold`, `len(xs) >= k`)
    2. Dict key Schema extraction & merging (`d["key"]`, `d.get("key")`, inline TS object shapes)
    3. Zero-dependency regex & format string generation (email/date/UUID/prefix/`re.match` compliant + violating pairs)
    4. Realistic seed injection (`runtime_seeds`, `cassette_seeds`, `caller_seeds`, static test seeds)

    Returns `(deterministic_cases, llm_candidate_cases)` so callers can run
    zero-hallucination verification on LLM candidates separately.
    """
    if changed_fn.is_test or changed_fn.before is None or changed_fn.after is None:
        return [], []
    if changed_fn.before.is_nested or changed_fn.after.is_nested:
        return [], []
    if _is_preexisting_daemon_loop(changed_fn):
        return [], []
    if _is_cli_command_entrypoint(changed_fn):
        return [], []

    params = [
        p
        for p in changed_fn.before.parameters
        if p.kind in {"posonly", "positional", "kwonly"}
    ]
    posonly_order = [p.name for p in params if p.kind == "posonly"]
    is_ts = changed_fn.language in {"typescript", "javascript"}
    if is_ts:
        for p in params:
            if not p.has_default and not _is_optional(p.annotation) and not _is_ts_synthesizable_type(p.annotation):
                return [], []
    default_init = _default_init_kwargs(changed_fn) if not is_ts else {}

    if not params:
        # For zero-arg methods or @property methods, probe constructor/self.<attr> boundaries!
        init_specs = [
            p
            for p in changed_fn.before.class_init_params
            if p.kind in {"posonly", "positional", "kwonly"}
        ] if (not is_ts and changed_fn.before.is_method) else []
        if init_specs:
            base_init = {p.name: _default_baseline_value(p) for p in init_specs}
            base_init.update(default_init)
            init_names = {p.name for p in init_specs}
            # Extract boundaries comparing `self.<attr>` against constants
            attr_probes: dict[str, list[tuple[Any, str]]] = {}
            for src in (changed_fn.before.source, changed_fn.after.source):
                try:
                    t = ast.parse(textwrap.dedent(src))
                except SyntaxError:
                    continue
                for n in ast.walk(t):
                    if isinstance(n, ast.Compare) and len(n.ops) == 1 and len(n.comparators) == 1:
                        l, r = n.left, n.comparators[0]
                        if (
                            isinstance(l, ast.Attribute)
                            and isinstance(l.value, ast.Name)
                            and l.value.id == "self"
                            and l.attr in init_names
                            and isinstance(r, ast.Constant)
                            and isinstance(r.value, (int, float))
                            and not isinstance(r.value, bool)
                        ):
                            v = r.value
                            attr_probes.setdefault(l.attr, []).extend(
                                [
                                    (v, f"Exact AST boundary `self.{l.attr}={v}`"),
                                    (v - 1, f"AST boundary-1 `self.{l.attr}={v - 1}`"),
                                    (v + 1, f"AST boundary+1 `self.{l.attr}={v + 1}`"),
                                ]
                            )
            zero_cases: list[CounterExample] = []
            seen_init: set[str] = set()
            candidates_init: list[tuple[dict[str, Any], str, str]] = []
            for aname, plist in attr_probes.items():
                for val, rat in plist:
                    ik = dict(base_init)
                    ik[aname] = val
                    candidates_init.append((ik, rat, "ast_boundary"))
            candidates_init.append((base_init, "Default instance baseline call", "type_edge"))
            for p in init_specs:
                for val, rat in _edge_values_for_param(p):
                    ik = dict(base_init)
                    ik[p.name] = val
                    candidates_init.append((ik, rat, "type_edge"))
            for ik, rat, gen in candidates_init:
                key = _canonical_key({}, ik)
                if key in seen_init:
                    continue
                seen_init.add(key)
                zero_cases.append(
                    CounterExample(
                        case_id=f"{changed_fn.qualname}:{len(zero_cases) + 1}",
                        target_symbol=changed_fn.qualname,
                        before_symbol=changed_fn.renamed_from,
                        module_path=changed_fn.module_path,
                        language=changed_fn.language,
                        args=[],
                        kwargs={},
                        init_kwargs=ik,
                        rationale=rat,
                        generator=gen,  # type: ignore[arg-type]
                    )
                )
                if len(zero_cases) >= max_cases:
                    break
            return zero_cases, []

        return [
            CounterExample(
                case_id=f"{changed_fn.qualname}:0",
                target_symbol=changed_fn.qualname,
                before_symbol=changed_fn.renamed_from,
                module_path=changed_fn.module_path,
                language=changed_fn.language,
                args=[],
                kwargs={},
                init_kwargs=default_init,
                rationale="Zero-argument baseline call",
                generator="type_edge",
            )
        ], []

    param_by_name = {p.name: p for p in params}
    param_names = set(param_by_name)
    param_order = [p.name for p in params]
    sources = [changed_fn.before.source, changed_fn.after.source]

    # 1. Realistic baselines: runtime harvested seeds -> cassette seeds -> caller seeds -> static test seeds -> type defaults
    runtime_seed_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for entry in runtime_seeds or []:
        kw = entry.get("kwargs")
        ikw = entry.get("init_kwargs") or {}
        if isinstance(kw, dict) and all(k in param_names for k in kw):
            full_kw = {p.name: _default_baseline_value(p) for p in params}
            full_kw.update(kw)
            runtime_seed_pairs.append((full_kw, dict(ikw) if isinstance(ikw, dict) else {}))

    cassette_seed_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for entry in cassette_seeds or []:
        if isinstance(entry, dict):
            kw = entry.get("kwargs")
            ikw = entry.get("init_kwargs") or {}
        else:
            kw = getattr(entry, "kwargs", None)
            ikw = getattr(entry, "init_kwargs", None) or {}
        if isinstance(kw, dict) and all(k in param_names for k in kw):
            full_kw = {p.name: _default_baseline_value(p) for p in params}
            full_kw.update(kw)
            cassette_seed_pairs.append((full_kw, dict(ikw) if isinstance(ikw, dict) else {}))

    caller_seed_list, caller_dict_keys = _normalize_caller_seeds(caller_seeds, params)

    static_seed_list: list[dict[str, Any]] = []
    if test_seeds_by_name and not is_ts:
        for pos_vals, kw_vals in test_seeds_by_name.get(changed_fn.name, []):
            bound = _bind_seed_to_kwargs(params, pos_vals, kw_vals)
            if bound is not None:
                static_seed_list.append(bound)

    default_baseline = {p.name: _default_baseline_value(p) for p in params}
    has_real_seed = bool(runtime_seed_pairs or cassette_seed_pairs or caller_seed_list or static_seed_list)
    if runtime_seed_pairs:
        baseline = dict(default_baseline)
        baseline.update(runtime_seed_pairs[0][0])
        baseline_init = dict(runtime_seed_pairs[0][1] or default_init)
    elif cassette_seed_pairs:
        baseline = dict(default_baseline)
        baseline.update(cassette_seed_pairs[0][0])
        baseline_init = dict(cassette_seed_pairs[0][1] or default_init)
    elif caller_seed_list:
        baseline = dict(default_baseline)
        baseline.update(caller_seed_list[0])
        baseline_init = dict(default_init)
    elif static_seed_list:
        baseline = dict(default_baseline)
        baseline.update(static_seed_list[0])
        baseline_init = dict(default_init)
    else:
        baseline = dict(default_baseline)
        baseline_init = dict(default_init)

    # Layer 2: Dict key Schema extraction & merging into baseline
    dict_schemas, dict_key_probes, list_elem_schemas = _extract_dict_key_schemas(
        sources,
        param_by_name,
        is_ts=is_ts,
        caller_dict_keys=caller_dict_keys,
    )
    for dparam, schema_dict in dict_schemas.items():
        cur_val = baseline.get(dparam)
        if isinstance(cur_val, dict) and "__py__" not in cur_val:
            merged = dict(schema_dict)
            if cur_val != {"a": 1}:
                merged.update(cur_val)
            baseline[dparam] = merged
        elif not has_real_seed:
            baseline[dparam] = dict(schema_dict)
    for lparam, es in list_elem_schemas.items():
        if not has_real_seed and isinstance(baseline.get(lparam), list):
            baseline[lparam] = [copy.deepcopy(es), copy.deepcopy(es)]

    # Layer 3: Format/regex string detection (upgrade baseline string when explicit regex/format check exists)
    format_probes, compliant_str_defaults = _extract_format_string_probes(sources, param_by_name, is_ts=is_ts)
    if not has_real_seed:
        for sparam, good_str in compliant_str_defaults.items():
            baseline[sparam] = good_str

    candidates: list[tuple[int, dict[str, Any], dict[str, Any], str, str]] = []

    def _add(priority: int, kwargs: dict[str, Any], rationale: str, gen: str, ikw: dict[str, Any] | None = None) -> None:
        candidates.append((priority, copy.deepcopy(kwargs), dict(ikw if ikw is not None else baseline_init), rationale, gen))

    # 2. Cheat-signal targeted probes (priority = 1)
    fn_signals = [s for s in signals if s.symbol == changed_fn.qualname and s.file_path == changed_fn.module_path]
    for sig in fn_signals:
        if sig.trigger_kwargs:
            combo = dict(baseline)
            combo.update({k: v for k, v in sig.trigger_kwargs.items() if k in param_names})
            _add(1, combo, f"Targets {sig.rule_id} ({sig.category}) literal shortcut", "cheat_targeted")
        for var in sig.target_vars:
            if var not in param_names:
                continue
            p = param_by_name[var]
            btype = _base_type(p.annotation)
            if sig.rule_id == "PA004":
                falsy_val: Any = (
                    ""
                    if btype in {"str", "string"}
                    else ([] if btype.startswith("list") else (0.0 if btype in {"float", "number"} else 0))
                )
                case_falsy = dict(baseline)
                case_falsy[var] = falsy_val
                _add(1, case_falsy, f"Targets {sig.rule_id}: falsy `{var}={falsy_val!r}` vs None/null", "cheat_targeted")
                case_none = dict(baseline)
                case_none[var] = None
                _add(2, case_none, f"Targets {sig.rule_id}: explicit `{var}=None` baseline", "cheat_targeted")

    # 3. AST boundary constants (including self.<attr> from class init/defaults) and division denominators
    self_attr_values: dict[str, Any] = {}
    if changed_fn.before and changed_fn.before.is_method:
        for ip in changed_fn.before.class_init_params:
            if ip.has_default and ip.default_value is not None:
                self_attr_values[ip.name] = ip.default_value
        self_attr_values.update(baseline_init)
    ast_probes, denominators = (
        _extract_ts_probes(sources, param_names)
        if is_ts
        else _extract_ast_probes(sources, param_names, self_attr_values=self_attr_values)
    )

    for denom in sorted(denominators):
        p = param_by_name[denom]
        zero_val: Any = 0.0 if _base_type(p.annotation) in {"float", "number"} else 0
        c0 = dict(baseline)
        c0[denom] = zero_val
        _add(1, c0, f"Zero denominator probe on `{denom}`", "ast_boundary")
        cneg = dict(baseline)
        cneg[denom] = -1 if isinstance(zero_val, int) else -1.0
        _add(2, cneg, f"Negative denominator probe on `{denom}`", "ast_boundary")

    for pname, value_list in ast_probes.items():
        target_btype = _base_type(param_by_name[pname].annotation)
        for val, rationale in value_list:
            if target_btype in {"decimal", "decimal.decimal"} and isinstance(val, (int, float)) and not isinstance(val, bool):
                val = {"__py__": "decimal", "v": str(val)}
            elif target_btype == "float" and isinstance(val, int) and not isinstance(val, bool):
                val = float(val)
            case = dict(baseline)
            case[pname] = val
            _add(2, case, rationale, "ast_boundary")

    # 3b. Layer 1: Multi-parameter coupled condition probes
    for prio, overrides, rationale in _extract_coupled_probes(
        sources,
        param_by_name,
        baseline,
        is_ts=is_ts,
        list_elem_schemas=list_elem_schemas,
    ):
        case = dict(baseline)
        case.update(overrides)
        _add(prio, case, rationale, "ast_boundary")

    # 3c. Layer 2: Dict key Schema probes (full schema + key boundaries + single-missing-key KeyError probe)
    for dparam, schema_dict in dict_schemas.items():
        full_case = dict(baseline)
        full_case[dparam] = copy.deepcopy(schema_dict)
        _add(1, full_case, f"Merged dict schema probe for `{dparam}` ({', '.join(sorted(schema_dict)[:4])})", "ast_boundary")
        for key_override, rationale in dict_key_probes.get(dparam, [])[:6]:
            kcase = dict(baseline)
            base_d = dict(schema_dict)
            if isinstance(kcase.get(dparam), dict) and "__py__" not in kcase[dparam]:
                base_d.update(kcase[dparam])
            base_d.update(key_override)
            kcase[dparam] = base_d
            _add(1, kcase, rationale, "ast_boundary")
        if len(schema_dict) >= 1:
            first_key = next(iter(schema_dict))
            missing_d = {k: v for k, v in schema_dict.items() if k != first_key}
            mcase = dict(baseline)
            mcase[dparam] = missing_d
            _add(2, mcase, f"Dict schema missing-key probe (omits `{first_key}` from `{dparam}`)", "ast_boundary")

    # 3d. Layer 3: Format & regex compliant / violating string pairs
    for sparam, pair_list in format_probes.items():
        for sval, rationale in pair_list[:4]:
            scase = dict(baseline)
            scase[sparam] = sval
            _add(2, scase, rationale, "ast_boundary")

    # 4. Pairwise exact-boundary combination
    if len(ast_probes) >= 2:
        combo = dict(baseline)
        for pname, value_list in ast_probes.items():
            if value_list:
                combo[pname] = value_list[0][0]
        _add(2, combo, "Simultaneous exact AST boundaries across parameters", "ast_boundary")

    # 4b. Always include baseline call itself
    _add(3, baseline, "Baseline call across default/seed inputs", "type_edge")

    # 5. Recorded runtime seeds, cassette seeds, caller seeds & static test seeds
    for idx, (rkw, rikw) in enumerate(runtime_seed_pairs[:4], start=1):
        _add(2, rkw, f"Runtime seed #{idx} recorded from test execution", "runtime_seed", ikw=rikw or baseline_init)
    for idx, (ckw, cikw) in enumerate(cassette_seed_pairs[:4], start=1):
        _add(2, ckw, f"Cassette seed #{idx} carved from 1-hop baseline recording", "runtime_seed", ikw=cikw or baseline_init)
    for idx, call_kw_seed in enumerate(caller_seed_list[:4], start=1):
        _add(2, call_kw_seed, f"Caller seed #{idx} harvested from cross-file call graph", "test_seed")
    for idx, seed_kw in enumerate(static_seed_list[:3], start=1):
        _add(3, seed_kw, f"Baseline seed #{idx} extracted from unit tests", "test_seed")

    # 6. Type-annotation edge probes (priority = 4)
    for p in params:
        for val, rationale in _edge_values_for_param(p):
            if is_ts and val is None and (p.has_default or _is_optional(p.annotation)):
                case_undef = dict(baseline)
                case_undef[p.name] = {"__js__": "undefined"}
                _add(3, case_undef, f"Optional TS param `{p.name}` set to undefined", "type_edge")
            case = dict(baseline)
            case[p.name] = val
            _add(4, case, rationale, "type_edge")

    # Deduplicate while preserving highest priority
    candidates.sort(key=lambda item: (item[0], len(repr(item[1]))))
    unique_cases: list[CounterExample] = []
    seen: set[str] = set()
    def _fallback_param_value(name: str) -> Any:
        if name in baseline:
            return baseline[name]
        if name in default_baseline:
            return default_baseline[name]
        p_spec = param_by_name.get(name)
        if p_spec is not None:
            return _default_baseline_value(p_spec)
        return {"__js__": "undefined"} if is_ts else None

    for _, kwargs, ikw, rationale, gen in candidates:
        key = _canonical_key(kwargs, ikw)
        if key in seen:
            continue
        seen.add(key)
        if is_ts:
            args_list = [kwargs[name] if name in kwargs else _fallback_param_value(name) for name in param_order]
            call_kw: dict[str, Any] = {}
        elif posonly_order:
            args_list = [kwargs[name] if name in kwargs else _fallback_param_value(name) for name in posonly_order]
            call_kw = {k: v for k, v in kwargs.items() if k not in posonly_order}
        else:
            args_list = []
            call_kw = kwargs
        unique_cases.append(
            CounterExample(
                case_id=f"{changed_fn.qualname}:{len(unique_cases) + 1}",
                target_symbol=changed_fn.qualname,
                before_symbol=changed_fn.renamed_from,
                module_path=changed_fn.module_path,
                language=changed_fn.language,
                args=args_list,
                kwargs=call_kw,
                init_kwargs={} if is_ts else ikw,
                rationale=rationale,
                generator=gen,  # type: ignore[arg-type]
            )
        )
        if len(unique_cases) >= max_cases:
            break

    # 7. Optional pluggable LLM probes (returned separately for zero-hallucination filtering)
    llm_candidates: list[CounterExample] = []
    if llm_generator is not None:
        all_seed_kws = (
            [kw for kw, _ in runtime_seed_pairs]
            + [kw for kw, _ in cassette_seed_pairs]
            + caller_seed_list
            + static_seed_list
        )
        raw_llm = llm_generator.generate(changed_fn, fn_signals, all_seed_kws, max_cases=4)
        for lc in raw_llm:
            key = _canonical_key(lc.kwargs, lc.init_kwargs or baseline_init)
            if key in seen:
                continue
            seen.add(key)
            if is_ts and lc.kwargs and not lc.args:
                lc.args = [lc.kwargs.get(name, _fallback_param_value(name)) for name in param_order]
                lc.kwargs = {}
            elif not is_ts and not lc.init_kwargs and baseline_init:
                lc.init_kwargs = dict(baseline_init)
            llm_candidates.append(lc)

    return unique_cases, llm_candidates


def synthesize_counterexamples(
    changed_fn: ChangedFunction,
    signals: list[CheatSignal],
    test_seeds_by_name: dict[str, list[tuple[list[Any], dict[str, Any]]]] | None = None,
    runtime_seeds: list[dict[str, Any]] | None = None,
    llm_generator: CounterExampleGenerator | None = None,
    max_cases: int = 16,
    *,
    caller_seeds: list[Any] | None = None,
    cassette_seeds: list[Any] | None = None,
) -> list[CounterExample]:
    """Backwards-compatible flat list wrapper around `synthesize_counterexamples_split`."""
    det, llm = synthesize_counterexamples_split(
        changed_fn,
        signals,
        test_seeds_by_name=test_seeds_by_name,
        runtime_seeds=runtime_seeds,
        llm_generator=llm_generator,
        max_cases=max_cases,
        caller_seeds=caller_seeds,
        cassette_seeds=cassette_seeds,
    )
    return det + llm
