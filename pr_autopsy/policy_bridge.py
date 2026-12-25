"""Optional DriftRadar `invariants.v1.json` bridge for policy-aware PR interrogation (PA007)."""

from __future__ import annotations

import ast
import json
import math
import textwrap
from pathlib import Path
from typing import Any

from pr_autopsy.diff_parser import IGNORED_DIRS
from pr_autopsy.models import ChangedFunction, CheatSignal, CounterExample


def load_invariants_manifest(path: Path) -> list[dict[str, Any]]:
    """Load canonical invariants from a DriftRadar `invariants.v1.json` file."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if data.get("schema_version") != "invariants.v1":
        raise ValueError(f"Unsupported invariants schema_version: {data.get('schema_version')!r}")
    entries = data.get("canonical_invariants", [])
    return entries if isinstance(entries, list) else []


def _norm_ident(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def _matches_invariant(name: str, inv: dict[str, Any]) -> bool:
    norm = _norm_ident(name)
    aliases = {_norm_ident(a) for a in inv.get("code_aliases", [])}
    aliases.update(_norm_ident(k) for k in inv.get("yaml_keys", []))
    ck = _norm_ident(str(inv.get("concept_key", "")).replace(".", "_"))
    aliases.add(ck)
    if norm in aliases:
        return True
    return any(len(a) >= 6 and (a in norm or norm in a) for a in aliases)


def _extract_module_constants(py_path: Path) -> dict[str, tuple[Any, int, str]]:
    """Return module-level constant assignments -> (literal_value, lineno, line_text)."""
    result: dict[str, tuple[Any, int, str]] = {}
    if not py_path.is_file():
        return result
    lines = py_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return result

    for node in tree.body:
        target_name: str | None = None
        val_node: ast.AST | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            val_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            val_node = node.value
        if target_name and isinstance(val_node, ast.Constant):
            lineno = getattr(node, "lineno", 1)
            excerpt = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ast.unparse(node)
            result[target_name] = (val_node.value, lineno, excerpt)
    return result


def detect_policy_drift_signals(
    before_dir: Path,
    after_dir: Path,
    changed_functions: list[ChangedFunction],
    invariants: list[dict[str, Any]],
) -> list[CheatSignal]:
    """Detect PA007 signals where PR code changes drift from DriftRadar authoritative invariants."""
    if not invariants:
        return []

    signals: list[CheatSignal] = []
    seen: set[tuple[str, str, str]] = set()

    # 1. Check modified module-level constants across touched Python files
    after_py_files = [
        p
        for p in sorted(after_dir.rglob("*.py"))
        if p.is_file() and not any(part in IGNORED_DIRS for part in p.relative_to(after_dir).parts)
    ]
    for after_file in after_py_files:
        rel = after_file.relative_to(after_dir).as_posix()
        before_file = before_dir / rel
        before_consts = _extract_module_constants(before_file)
        after_consts = _extract_module_constants(after_file)

        for cname, (after_val, lineno, after_line) in after_consts.items():
            before_entry = before_consts.get(cname)
            before_val = before_entry[0] if before_entry else None
            if before_entry is not None and before_val == after_val:
                continue

            for inv in invariants:
                if not _matches_invariant(cname, inv):
                    continue
                dim = inv.get("dimension")
                auth_src = inv.get("authoritative_source", {})
                auth_loc = f"{auth_src.get('path', 'policy')}:{auth_src.get('line_start', 1)}"
                auth_disp = inv.get("display", str(inv.get("value")))

                drifted = False
                if dim == "boolean" and isinstance(after_val, bool):
                    expected_allow = inv.get("operator") == "allow"
                    drifted = after_val != expected_allow
                elif dim in {"currency", "duration", "rate"} and isinstance(after_val, (int, float)) and not isinstance(after_val, bool):
                    expected = inv.get("comparable_value")
                    if expected is None:
                        expected = inv.get("value")
                    if isinstance(expected, (int, float)):
                        comp_after = float(after_val) * 100.0 if (dim == "rate" and 0.0 < float(after_val) <= 1.0) else float(after_val)
                        drifted = not math.isclose(comp_after, float(expected), rel_tol=0.0, abs_tol=1e-6)

                if drifted:
                    dedup_key = (rel, cname, str(inv.get("concept_key")))
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    signals.append(
                        CheatSignal(
                            rule_id="PA007",
                            category="policy_invariant_drift",
                            severity="high",
                            weight=28,
                            file_path=rel,
                            symbol=cname,
                            line=lineno,
                            language="python",
                            summary=(
                                f"PR value `{cname} = {after_val!r}` violates policy invariant "
                                f"`{inv.get('concept_key')}` ({auth_disp})"
                            ),
                            evidence_before=before_entry[2] if before_entry else f"Policy {auth_loc}: {auth_disp}",
                            evidence_after=after_line,
                            explanation=(
                                f"Authoritative invariant ({auth_loc}) specifies `{auth_disp}`, "
                                f"but this PR sets `{cname}` to `{after_val!r}`."
                            ),
                            target_vars=[cname],
                        )
                    )

    # 2. Check modified function comparisons against DriftRadar numeric thresholds
    for cf in changed_functions:
        if cf.is_test or cf.after is None or cf.language != "python":
            continue
        try:
            tree = ast.parse(textwrap.dedent(cf.after.source))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if not (isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1):
                continue
            left, right = node.left, node.comparators[0]
            var_name: str | None = None
            const_val: Any = None
            if isinstance(left, ast.Name) and isinstance(right, ast.Constant):
                var_name, const_val = left.id, right.value
            elif isinstance(right, ast.Name) and isinstance(left, ast.Constant):
                var_name, const_val = right.id, left.value
            if var_name is None or not isinstance(const_val, (int, float)) or isinstance(const_val, bool):
                continue

            for inv in invariants:
                dim = inv.get("dimension")
                if dim not in {"currency", "duration", "rate"}:
                    continue
                if not _matches_invariant(var_name, inv):
                    continue
                expected = inv.get("comparable_value")
                if expected is None:
                    expected = inv.get("value")
                if not isinstance(expected, (int, float)):
                    continue
                comp_val = float(const_val) * 100.0 if (dim == "rate" and 0.0 < float(const_val) <= 1.0) else float(const_val)
                if math.isclose(comp_val, float(expected), rel_tol=0.0, abs_tol=1e-6):
                    continue
                dedup_key = (cf.module_path, cf.qualname, str(inv.get("concept_key")))
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                auth_src = inv.get("authoritative_source", {})
                auth_loc = f"{auth_src.get('path', 'policy')}:{auth_src.get('line_start', 1)}"
                auth_disp = inv.get("display", str(expected))
                line = cf.after.start_line + getattr(node, "lineno", 1) - 1
                signals.append(
                    CheatSignal(
                        rule_id="PA007",
                        category="policy_invariant_drift",
                        severity="high",
                        weight=26,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=line,
                        language="python",
                        summary=(
                            f"Guard `{ast.unparse(node)}` drifts from policy invariant "
                            f"`{inv.get('concept_key')}` ({auth_disp})"
                        ),
                        evidence_before=f"Policy {auth_loc}: {auth_disp}",
                        evidence_after=ast.unparse(node),
                        explanation=(
                            f"Modified function `{cf.qualname}` compares `{var_name}` against `{const_val}`, "
                            f"diverging from authoritative baseline `{auth_disp}`."
                        ),
                        target_vars=[var_name],
                    )
                )

    return signals


def synthesize_policy_counterexamples(
    changed_fn: ChangedFunction,
    invariants: list[dict[str, Any]],
    baseline_kwargs: dict[str, Any],
    max_cases: int = 4,
) -> list[CounterExample]:
    """Synthesize counterexamples seeded from policy thresholds & witness values."""
    if not invariants or changed_fn.is_test or changed_fn.before is None or changed_fn.after is None:
        return []

    params = [p for p in changed_fn.before.parameters if p.kind in {"positional", "kwonly"}]
    cases: list[CounterExample] = []

    for param in params:
        for inv in invariants:
            if not _matches_invariant(param.name, inv):
                continue
            dim = inv.get("dimension")
            concept = str(inv.get("concept_key", "policy"))
            probes: list[tuple[Any, str]] = []

            for w in inv.get("witness_values", [])[:2]:
                if isinstance(w, (int, float)):
                    val = int(round(w)) if (param.annotation or "").lower().startswith("int") else float(w)
                    probes.append((val, f"Policy witness value for `{concept}`"))

            base_val = inv.get("value")
            if dim in {"currency", "duration"} and isinstance(base_val, (int, float)):
                is_int = (param.annotation or "").lower().startswith("int")
                v = int(round(base_val)) if is_int else float(base_val)
                probes.append((v, f"Policy boundary `{concept}={v}`"))
                probes.append((v + 1 if is_int else round(v + 1.0, 2), f"Policy boundary+1 `{concept}`"))

            for val, rationale in probes:
                kw = dict(baseline_kwargs)
                kw[param.name] = val
                cases.append(
                    CounterExample(
                        case_id=f"{changed_fn.qualname}:policy:{len(cases) + 1}",
                        target_symbol=changed_fn.qualname,
                        module_path=changed_fn.module_path,
                        language=changed_fn.language,
                        kwargs=kw,
                        rationale=rationale,
                        generator="policy_invariant",
                    )
                )
                if len(cases) >= max_cases:
                    return cases
    return cases
