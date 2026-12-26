"""Adversarial counterexample synthesizer (runtime seeds + test seeds + AST boundaries + pluggable LLM)."""

from __future__ import annotations

import ast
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


def extract_test_call_seeds(root_dir: Path) -> dict[str, list[tuple[list[Any], dict[str, Any]]]]:
    """Scan Python test files under root_dir for concrete literal function calls as baselines."""
    seeds: dict[str, list[tuple[list[Any], dict[str, Any]]]] = {}
    if not root_dir.exists():
        return seeds

    for py_file in sorted(root_dir.rglob("*.py")):
        rel = py_file.relative_to(root_dir)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if not is_test_path(rel.as_posix()):
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8-sig", errors="replace"))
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


def _default_baseline_value(param: ParameterSpec) -> Any:
    if param.has_default and param.default_value is not None:
        return param.default_value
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
    elif btype.startswith("dict"):
        edges.append(({}, f"Empty dict on `{param.name}`"))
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


def synthesize_counterexamples_split(
    changed_fn: ChangedFunction,
    signals: list[CheatSignal],
    test_seeds_by_name: dict[str, list[tuple[list[Any], dict[str, Any]]]] | None = None,
    runtime_seeds: list[dict[str, Any]] | None = None,
    llm_generator: CounterExampleGenerator | None = None,
    max_cases: int = 16,
) -> tuple[list[CounterExample], list[CounterExample]]:
    """Synthesize prioritized counterexamples.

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

    # 1. Realistic baselines: runtime harvested seeds (highest fidelity) -> static test seeds -> type defaults
    runtime_seed_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for entry in runtime_seeds or []:
        kw = entry.get("kwargs")
        ikw = entry.get("init_kwargs") or {}
        if isinstance(kw, dict) and all(k in param_names for k in kw):
            full_kw = {p.name: _default_baseline_value(p) for p in params}
            full_kw.update(kw)
            runtime_seed_pairs.append((full_kw, dict(ikw) if isinstance(ikw, dict) else {}))

    static_seed_list: list[dict[str, Any]] = []
    if test_seeds_by_name and not is_ts:
        for pos_vals, kw_vals in test_seeds_by_name.get(changed_fn.name, []):
            bound = _bind_seed_to_kwargs(params, pos_vals, kw_vals)
            if bound is not None:
                static_seed_list.append(bound)

    if runtime_seed_pairs:
        baseline, baseline_init = dict(runtime_seed_pairs[0][0]), dict(runtime_seed_pairs[0][1] or default_init)
    elif static_seed_list:
        baseline, baseline_init = dict(static_seed_list[0]), dict(default_init)
    else:
        baseline = {p.name: _default_baseline_value(p) for p in params}
        baseline_init = dict(default_init)

    candidates: list[tuple[int, dict[str, Any], dict[str, Any], str, str]] = []

    def _add(priority: int, kwargs: dict[str, Any], rationale: str, gen: str, ikw: dict[str, Any] | None = None) -> None:
        candidates.append((priority, dict(kwargs), dict(ikw if ikw is not None else baseline_init), rationale, gen))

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
    sources = [changed_fn.before.source, changed_fn.after.source]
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

    # 4. Pairwise exact-boundary combination
    if len(ast_probes) >= 2:
        combo = dict(baseline)
        for pname, value_list in ast_probes.items():
            if value_list:
                combo[pname] = value_list[0][0]
        _add(2, combo, "Simultaneous exact AST boundaries across parameters", "ast_boundary")

    # 4b. Always include baseline call itself + equal-operand probe for var1 op var2 comparisons
    _add(3, baseline, "Baseline call across default/seed inputs", "type_edge")
    if not is_ts:
        for src in sources:
            try:
                t = ast.parse(textwrap.dedent(src))
            except SyntaxError:
                continue
            for n in ast.walk(t):
                if isinstance(n, ast.Compare) and len(n.ops) == 1 and len(n.comparators) == 1:
                    l, r = n.left, n.comparators[0]
                    if (
                        isinstance(l, ast.Name)
                        and isinstance(r, ast.Name)
                        and l.id in param_names
                        and r.id in param_names
                        and l.id != r.id
                    ):
                        eq_case = dict(baseline)
                        eq_case[l.id] = baseline[r.id]
                        _add(2, eq_case, f"Equal-operand boundary `{l.id} == {r.id}`", "ast_boundary")

    # 5. Recorded runtime seeds (priority = 2) & static test seeds (priority = 3)
    for idx, (rkw, rikw) in enumerate(runtime_seed_pairs[:4], start=1):
        _add(2, rkw, f"Runtime seed #{idx} recorded from test execution", "runtime_seed", ikw=rikw or baseline_init)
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
    for _, kwargs, ikw, rationale, gen in candidates:
        key = _canonical_key(kwargs, ikw)
        if key in seen:
            continue
        seen.add(key)
        if is_ts:
            args_list = [kwargs[name] for name in param_order]
            call_kw: dict[str, Any] = {}
        elif posonly_order:
            args_list = [kwargs[name] for name in posonly_order]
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
        all_seed_kws = [kw for kw, _ in runtime_seed_pairs] + static_seed_list
        raw_llm = llm_generator.generate(changed_fn, fn_signals, all_seed_kws, max_cases=4)
        for lc in raw_llm:
            key = _canonical_key(lc.kwargs, lc.init_kwargs or baseline_init)
            if key in seen:
                continue
            seen.add(key)
            if is_ts and lc.kwargs and not lc.args:
                lc.args = [lc.kwargs.get(name, baseline[name]) for name in param_order]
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
) -> list[CounterExample]:
    """Backwards-compatible flat list wrapper around `synthesize_counterexamples_split`."""
    det, llm = synthesize_counterexamples_split(
        changed_fn,
        signals,
        test_seeds_by_name=test_seeds_by_name,
        runtime_seeds=runtime_seeds,
        llm_generator=llm_generator,
        max_cases=max_cases,
    )
    return det + llm
