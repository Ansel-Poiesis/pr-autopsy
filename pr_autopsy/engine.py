"""End-to-end PR-Autopsy v3.0 orchestration engine.

Integrates all four v3 pillars into a single deterministic pipeline:
- Pillar A: Cross-file semantic call graph, 2-hop blast radius, caller seeds & PA011 fusion
- Pillar B: Ghost Test Transplant (`tests@before x code@after`) & RubFake strong-catch adjudicator
- Pillar C: 4-layer counterexample penetration, Stage-2 micro-greybox, 1-Hop HermeticCassette
            effect tracing, 2x flake guard, structured shrinking & diff coverage telemetry
- Pillar D: Behavior Diff Card v3.0 HTML workbench, SARIF PA011, Sticky PR Comment & MCP v3
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import textwrap
import time
from typing import Any

from pr_autopsy.call_graph import (
    BlastRadiusInfo,
    CrossFileBreakFinding,
    build_blast_radius,
    detect_cross_file_contract_breaks,
)
from pr_autopsy.catch_classifier import (
    AddedTestAssertion,
    classify_deltas,
    classify_pr_intent,
    extract_added_test_assertions,
)
from pr_autopsy.cheat_detector import compute_silent_lie_score, detect_cheat_signals
from pr_autopsy.config import AutopsyConfig, apply_config_and_suppressions, load_config
from pr_autopsy.counterexample import (
    CounterExampleGenerator,
    OpenAICounterExampleGenerator,
    extract_test_call_seeds,
    synthesize_counterexamples_split,
)
from pr_autopsy.diff_parser import (
    IGNORED_DIRS,
    collect_test_literals,
    get_git_commit_message,
    is_test_path,
    materialize_git_snapshots,
    parse_directory_pair,
)
from pr_autopsy.ghost_runner import (
    GhostRunResult,
    GhostTestFailure,
    infer_test_mutations,
    run_ghost_tests,
)
from pr_autopsy.go_detector import scan_go_directories
from pr_autopsy.models import (
    AutopsyReport,
    BehaviorDiffCard,
    ChangedFunction,
    CheatSignal,
    CounterExample,
    DiffCoverageTelemetry,
    ExecutionDelta,
    Language,
    SandboxTelemetry,
    SuppressedSignal,
    Verdict,
)
from pr_autopsy.policy_bridge import (
    detect_policy_drift_signals,
    load_invariants_manifest,
    synthesize_policy_counterexamples,
)
from pr_autopsy.redaction import (
    REDACTED_SECRET,
    clean_traceback_excerpt,
    collect_secret_strings,
    is_sensitive_key,
    sanitize_host_paths,
    sanitize_text,
)
from pr_autopsy.sandbox_runner import (
    SandboxRunResult,
    detect_repo_python,
    run_differential_sandbox,
    run_differential_sandbox_v3,
)
from pr_autopsy.seed_recorder import (
    HermeticCassette,
    harvest_runtime_seeds_and_cassettes,
)
from pr_autopsy.ts_detector import (
    TS_EXTENSIONS,
    extract_ts_export_and_imports,
    scan_ts_js_directories,
)

_INLINE_ALLOW_DYNAMIC_MAP: dict[str, frozenset[str]] = {
    "PA001": frozenset({"exception_swallowed", "return_mismatch", "return_type_changed"}),
    "PA006": frozenset({"exception_swallowed", "return_mismatch", "return_type_changed"}),
    "PA003": frozenset({"return_mismatch", "return_type_changed"}),
    "PA004": frozenset({"return_mismatch", "return_type_changed"}),
    "PA005": frozenset({"return_mismatch", "return_type_changed"}),
    "PA007": frozenset({"return_mismatch", "return_type_changed"}),
    "PA-DYN": frozenset(
        {
            "return_mismatch",
            "return_type_changed",
            "exception_swallowed",
            "exception_introduced",
            "exception_type_changed",
            "arg_mutation_diff",
            "state_mutation_diff",
            "effect_call_dropped",
            "effect_args_diverged",
            "effect_call_amplified",
        }
    ),
    "ALL": frozenset(
        {
            "return_mismatch",
            "return_type_changed",
            "exception_swallowed",
            "exception_introduced",
            "exception_type_changed",
            "arg_mutation_diff",
            "state_mutation_diff",
            "effect_call_dropped",
            "effect_args_diverged",
            "effect_call_amplified",
        }
    ),
}

_DEFENSIVE_GUARD_EXC_TYPES = frozenset({"ValueError"})
_TEST_FILE_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go"})
_CRITICAL_DELTA_KINDS = frozenset(
    {"exception_swallowed", "effect_call_dropped", "effect_args_diverged"}
)
_HIGH_BONUS_DELTA_KINDS = frozenset(
    {
        "exception_swallowed",
        "exception_introduced",
        "return_type_changed",
        "effect_call_dropped",
        "effect_args_diverged",
    }
)
_MED_BONUS_DELTA_KINDS = frozenset(
    {
        "return_mismatch",
        "timeout",
        "sandbox_blocked",
        "state_mutation_diff",
        "effect_call_amplified",
    }
)
_CATCH_RISK_MULT: dict[str, float] = {
    "STRONG_CATCH": 1.0,
    "WEAK_CATCH_UNVERIFIED": 0.45,
    "INTENT_ALIGNED": 0.0,
    "FLAKE_DISCARDED": 0.0,
}


def _extract_guarded_raise_types(source: str) -> list[str]:
    """Return exception class names raised inside explicit `if ...: raise Exc(...)` guards."""
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return []
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        for stmt in node.body:
            if isinstance(stmt, ast.Raise) and stmt.exc is not None:
                exc_expr = stmt.exc
                if isinstance(exc_expr, ast.Call):
                    exc_expr = exc_expr.func
                if isinstance(exc_expr, ast.Name):
                    found.append(exc_expr.id)
                elif isinstance(exc_expr, ast.Attribute):
                    found.append(exc_expr.attr)
    return found


def _has_newly_added_guarded_raise(cf: ChangedFunction | None, exc_type: str | None) -> bool:
    if cf is None or cf.language != "python" or cf.before is None or cf.after is None or not exc_type:
        return False
    b_guards = _extract_guarded_raise_types(cf.before.source)
    a_guards = _extract_guarded_raise_types(cf.after.source)
    return a_guards.count(exc_type) > b_guards.count(exc_type)


def _reconcile_deltas_with_suppressions_and_guards(
    all_deltas: list[ExecutionDelta],
    changed_functions: list[ChangedFunction],
    cheat_signals: list[CheatSignal],
    suppressed_signals: list[SuppressedSignal],
) -> None:
    """Reconcile sandbox divergences against audited inline exemptions and explicit defensive guards.

    1. Inline `pr-autopsy: allow <RULE> reason="..."` exemptions accepted for a symbol also exempt
       the directly corresponding expected behavioral delta kinds (never `sandbox_blocked` or `timeout`).
    2. Newly added explicit `if <cond>: raise ValueError(...)` input validation guards on a clean
       symbol (0 active static signals) are distinguished from unintentional runtime crashes.
    """
    inline_rules_by_sym: dict[tuple[str, str], list[str]] = {}
    for sup in suppressed_signals:
        if sup.source == "inline_comment":
            inline_rules_by_sym.setdefault((sup.file_path, sup.symbol), []).append(sup.rule_id.upper())

    active_signal_syms = {(s.file_path, s.symbol) for s in cheat_signals}
    cf_by_sym = {(cf.module_path, cf.qualname): cf for cf in changed_functions}

    for delta in all_deltas:
        if not delta.diverged:
            continue
        sym_key = (delta.module_path, delta.target_symbol)

        # 1. Audited inline exemption linkage
        allowed_rules = inline_rules_by_sym.get(sym_key, [])
        matched_rule: str | None = None
        for rid in allowed_rules:
            covered_kinds = _INLINE_ALLOW_DYNAMIC_MAP.get(rid, frozenset())
            if delta.delta_kind in covered_kinds:
                matched_rule = rid
                break
        if matched_rule is not None:
            delta.diverged = False
            delta.severity = "low"
            delta.catch_strength = "INTENT_ALIGNED"
            delta.catch_rationale = f"Exempted via audited inline `pr-autopsy: allow {matched_rule}`."
            delta.headline = f"{delta.headline} [Exempted via inline allow {matched_rule}]"
            continue

        # 2. Explicit defensive validation guard (`if x < 0: raise ValueError(...)`) vs accidental crash
        if (
            delta.delta_kind == "exception_introduced"
            and delta.after.exception_type in _DEFENSIVE_GUARD_EXC_TYPES
            and sym_key not in active_signal_syms
            and _has_newly_added_guarded_raise(cf_by_sym.get(sym_key), delta.after.exception_type)
        ):
            delta.diverged = False
            delta.severity = "low"
            delta.catch_strength = "INTENT_ALIGNED"
            delta.catch_rationale = (
                f"Explicit defensive input validation guard (`raise {delta.after.exception_type}`) added on clean symbol."
            )
            delta.headline = (
                f"Defensive validation guard added: explicitly raises {delta.after.exception_type} on invalid input"
            )


def _is_actionable_delta(delta: ExecutionDelta) -> bool:
    return (
        delta.diverged
        and not delta.flaky
        and delta.catch_strength not in {"INTENT_ALIGNED", "FLAKE_DISCARDED"}
    )


def _collect_test_files_in_dir(root: Path, allowed_paths: set[str] | None = None) -> dict[str, Path]:
    found: dict[str, Path] = {}
    if not root.is_dir():
        return found
    if allowed_paths is not None:
        for rel_str in sorted(allowed_paths):
            norm = rel_str.replace("\\", "/")
            if not is_test_path(norm) or Path(norm).suffix.lower() not in _TEST_FILE_EXTS:
                continue
            cand = root / norm
            if cand.is_file():
                rel = cand.relative_to(root)
                if not any(part in IGNORED_DIRS for part in rel.parts):
                    found[rel.as_posix()] = cand
        return found
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in _TEST_FILE_EXTS:
            continue
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        rel_posix = rel.as_posix()
        if is_test_path(rel_posix):
            found[rel_posix] = p
    return found


def _extract_all_added_test_assertions(
    before_dir: Path,
    after_dir: Path,
    *,
    only_paths: set[str] | None = None,
) -> list[AddedTestAssertion]:
    """Extract newly added positive test assertions across all changed/added test files."""
    b_tests = _collect_test_files_in_dir(before_dir, allowed_paths=only_paths)
    a_tests = _collect_test_files_in_dir(after_dir, allowed_paths=only_paths)
    assertions: list[AddedTestAssertion] = []
    for rel in sorted(a_tests):
        suf = Path(rel).suffix.lower()
        if suf == ".py":
            lang = "python"
        elif suf in TS_EXTENSIONS:
            lang = "typescript" if suf in {".ts", ".tsx"} else "javascript"
        else:
            continue
        a_src = a_tests[rel].read_text(encoding="utf-8-sig", errors="replace")
        b_src = b_tests[rel].read_text(encoding="utf-8-sig", errors="replace") if rel in b_tests else ""
        if a_src == b_src:
            continue
        assertions.extend(extract_added_test_assertions(b_src, a_src, language=lang))
    return assertions


def _refine_ghost_failure_symbols(
    before_dir: Path,
    failures: list[GhostTestFailure],
    changed_prod_names: set[str],
) -> None:
    """Narrow each Python GhostTestFailure's `linked_prod_symbols` to the specific failing test function."""
    parsed_files: dict[str, dict[str, list[str]]] = {}
    for gf in failures:
        if gf.language != "python":
            continue
        if gf.test_file not in parsed_files:
            fn_calls: dict[str, list[str]] = {}
            full = before_dir / gf.test_file
            if full.is_file():
                try:
                    tree = ast.parse(full.read_text(encoding="utf-8-sig", errors="replace"))

                    def _collect_called(fn_node: ast.AST) -> list[str]:
                        called: list[str] = []
                        seen: set[str] = set()
                        for sub in ast.walk(fn_node):
                            if isinstance(sub, ast.Call):
                                cname = (
                                    sub.func.id
                                    if isinstance(sub.func, ast.Name)
                                    else (sub.func.attr if isinstance(sub.func, ast.Attribute) else "")
                                )
                                if cname and not cname.startswith(("assert", "_")) and cname not in seen:
                                    seen.add(cname)
                                    called.append(cname)
                        return called

                    for stmt in tree.body:
                        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            fn_calls[stmt.name] = _collect_called(stmt)
                        elif isinstance(stmt, ast.ClassDef):
                            for item in stmt.body:
                                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                    called = _collect_called(item)
                                    fn_calls[f"{stmt.name}.{item.name}"] = called
                                    fn_calls.setdefault(item.name, called)
                except (OSError, SyntaxError):
                    pass
            parsed_files[gf.test_file] = fn_calls

        raw_tail = gf.test_id.split("::")[-1].split("[", 1)[0].strip()
        leaf_test = raw_tail.split(".")[-1].strip()
        fn_calls_map = parsed_files.get(gf.test_file, {})
        called_in_fn = fn_calls_map.get(raw_tail)
        if called_in_fn is None:
            called_in_fn = fn_calls_map.get(leaf_test)
        if called_in_fn is not None:
            matched_prod = [c for c in called_in_fn if c in changed_prod_names]
            if matched_prod:
                gf.linked_prod_symbols = matched_prod
            elif called_in_fn:
                gf.linked_prod_symbols = called_in_fn


def _match_ghost_failures_to_symbol(
    ghost_failures: list[GhostTestFailure],
    symbol: str,
) -> list[GhostTestFailure]:
    leaf = symbol.split(".")[-1]
    matched: list[GhostTestFailure] = []
    for gf in ghost_failures:
        if any(s == symbol or s.split(".")[-1] == leaf for s in gf.linked_prod_symbols):
            matched.append(gf)
    return matched


def _collect_ts_stub_named_exports(after_dir: Path, changed_functions: list[ChangedFunction]) -> dict[str, list[str]]:
    merged: dict[str, set[str]] = {}
    ts_files = sorted({cf.module_path for cf in changed_functions if cf.language in {"typescript", "javascript"} and not cf.is_test})
    for rel in ts_files:
        full = after_dir / rel
        if not full.is_file():
            continue
        try:
            src = full.read_text(encoding="utf-8-sig", errors="replace")
            info = extract_ts_export_and_imports(src, rel)
            for spec, names in (info.get("third_party_imports") or {}).items():
                if isinstance(names, list):
                    merged.setdefault(spec, set()).update(str(n) for n in names if n)
        except Exception:
            continue
    return {k: sorted(v) for k, v in merged.items() if v}


def _attach_cassettes_to_cases(
    cf: ChangedFunction,
    cases: list[CounterExample],
    cassettes: list[HermeticCassette],
) -> list[CounterExample]:
    """Attach recorded 1-Hop HermeticCassette payloads onto matching CounterExamples."""
    useful = [c for c in cassettes if c.interactions]
    if not useful:
        return cases

    primary = useful[0]
    primary_worker = primary.to_worker_cassette()
    self_attrs = {
        str(it.attr or (it.callee.split(".")[1] if it.callee.startswith("self.") and len(it.callee.split(".")) >= 2 else ""))
        for it in primary.interactions
        if it.kind == "self_attr"
    } - {""}
    arg_deps = {
        str(it.param_name or it.callee.split(".", 1)[0])
        for it in primary.interactions
        if it.kind == "arg_dep"
    } - {""}
    has_module_boundary = any(it.kind == "module_boundary" for it in primary.interactions)

    def _clean_init(ikw: dict[str, Any], rec_ikw: dict[str, Any]) -> dict[str, Any]:
        cleaned = dict(ikw)
        for attr in self_attrs:
            if attr in cleaned and attr not in rec_ikw:
                cleaned[attr] = {"__cassette_dep__": attr}
        return cleaned

    def _kw_key(kw: dict[str, Any], ikw: dict[str, Any]) -> str:
        return repr((sorted(kw.items()), sorted(ikw.items())))

    cass_by_key: dict[str, HermeticCassette] = {}
    for c in useful:
        cass_by_key[_kw_key(c.kwargs, c.init_kwargs)] = c

    attached_keys: set[str] = set()
    for case in cases:
        k = _kw_key(case.kwargs, case.init_kwargs)
        matched = cass_by_key.get(k)
        if matched is not None:
            case.cassette = matched.to_worker_cassette()
            case.init_kwargs = _clean_init(case.init_kwargs, matched.init_kwargs)
            attached_keys.add(k)
        elif self_attrs or has_module_boundary or any(
            isinstance(v, dict) and "__cassette_dep__" in v for v in case.kwargs.values()
        ):
            case.cassette = primary_worker
            case.init_kwargs = _clean_init(case.init_kwargs, primary.init_kwargs)
            for ad in arg_deps:
                if ad in case.kwargs and not (isinstance(case.kwargs[ad], dict) and "__cassette_dep__" in case.kwargs[ad]):
                    case.kwargs[ad] = {"__cassette_dep__": ad}

    # Guarantee every carved cassette with interactions has at least one direct replay CounterExample
    out_cases = list(cases)
    for idx, c in enumerate(useful, start=1):
        k = _kw_key(c.kwargs, c.init_kwargs)
        if k in attached_keys:
            continue
        out_cases.insert(
            0,
            CounterExample(
                case_id=f"{cf.qualname}:cassette:{idx}",
                target_symbol=cf.qualname,
                before_symbol=cf.renamed_from,
                module_path=cf.module_path,
                language=cf.language,
                args=[],
                kwargs=dict(c.kwargs),
                init_kwargs=_clean_init(c.init_kwargs, c.init_kwargs),
                rationale=f"1-Hop HermeticCassette replay #{idx} carved from baseline test",
                generator="runtime_seed",
                cassette=c.to_worker_cassette(),
            ),
        )
    return out_cases


_DASH_ALLOW_RE = re.compile(
    r"(?:#|//)\s*pr-autopsy:\s*allow\s+([A-Za-z0-9_,\-\s]+?)\s+--\s+(.+)$",
    re.IGNORECASE,
)
_ENGINE_ALREADY_REDACTED = frozenset(
    {"<REDACTED>", REDACTED_SECRET, "[REDACTED_TOKEN]", "[REDACTED_JWT]", "[REDACTED_PRIVATE_KEY]"}
)


def _apply_config_and_extended_suppressions(
    raw_signals: list[CheatSignal],
    after_dir: Path,
    cfg: AutopsyConfig,
) -> tuple[list[CheatSignal], list[SuppressedSignal]]:
    """Apply `.pr-autopsy.toml` + inline suppressions supporting both `reason=\"...\"` and `-- <reason>`."""
    active, suppressed = apply_config_and_suppressions(raw_signals, after_dir, cfg)
    if not active:
        return active, suppressed

    dash_cache: dict[str, list[tuple[int, frozenset[str], str]]] = {}

    def _get_dash_allows(rel_path: str) -> list[tuple[int, frozenset[str], str]]:
        if rel_path not in dash_cache:
            entries: list[tuple[int, frozenset[str], str]] = []
            full = after_dir / rel_path
            if full.is_file():
                text = full.read_text(encoding="utf-8-sig", errors="replace")
                for lineno, line in enumerate(text.splitlines(), start=1):
                    m = _DASH_ALLOW_RE.search(line)
                    if not m:
                        continue
                    rules = frozenset(
                        tok.strip().upper()
                        for tok in re.split(r"[,\s]+", m.group(1))
                        if tok.strip()
                    )
                    reason = m.group(2).strip().strip("\"'").strip()
                    if rules and len(reason) >= cfg.min_suppression_reason_chars:
                        entries.append((lineno, rules, reason))
            dash_cache[rel_path] = entries
        return dash_cache[rel_path]

    still_active: list[CheatSignal] = []
    for sig in active:
        matched_reason: str | None = None
        for lineno, rules, reason in _get_dash_allows(sig.file_path):
            rule_match = sig.rule_id.upper() in rules or "ALL" in rules
            line_match = lineno in (sig.line, sig.line - 1) or lineno <= 2
            if rule_match and line_match:
                matched_reason = reason
                break
        if matched_reason is not None:
            suppressed.append(
                SuppressedSignal(
                    rule_id=sig.rule_id,
                    file_path=sig.file_path,
                    symbol=sig.symbol,
                    line=sig.line,
                    reason=matched_reason,
                    source="inline_comment",
                )
            )
        else:
            still_active.append(sig)
    return still_active, suppressed


def _sanitize_structured_preserving_markers(
    obj: Any,
    *,
    repo_root: str,
    extra_secrets: set[str],
    key_hint: str = "",
    _depth: int = 0,
) -> Any:
    if _depth > 6:
        return obj
    if isinstance(obj, str):
        if obj in _ENGINE_ALREADY_REDACTED:
            return obj
        if key_hint and is_sensitive_key(key_hint) and obj.strip():
            return REDACTED_SECRET
        return sanitize_text(obj, repo_root=repo_root, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if isinstance(v, str) and v in _ENGINE_ALREADY_REDACTED:
                out[k] = v
            elif is_sensitive_key(ks) and isinstance(v, str) and v.strip():
                out[k] = REDACTED_SECRET
            else:
                out[k] = _sanitize_structured_preserving_markers(
                    v, repo_root=repo_root, extra_secrets=extra_secrets, key_hint=ks, _depth=_depth + 1
                )
        return out
    if isinstance(obj, list):
        return [
            _sanitize_structured_preserving_markers(
                item, repo_root=repo_root, extra_secrets=extra_secrets, key_hint=key_hint, _depth=_depth + 1
            )
            for item in obj
        ]
    return obj


def _sanitize_report_in_place(report: AutopsyReport, *, repo_root: str = "") -> None:
    """Scrub all credential literals and local developer paths across every field of `AutopsyReport`."""
    secrets: set[str] = set()
    for cf in report.changed_functions:
        for snap in (cf.before, cf.after):
            if snap is None:
                continue
            for p in (*snap.parameters, *snap.class_init_params):
                if is_sensitive_key(p.name):
                    collect_secret_strings(p.default_value, p.name, _out=secrets)
                    if p.default_repr:
                        raw_dr = p.default_repr.strip().strip("\"'")
                        collect_secret_strings(raw_dr, p.name, _out=secrets)
    for d in report.execution_deltas:
        collect_secret_strings(d.kwargs, _out=secrets)
        collect_secret_strings(d.init_kwargs, _out=secrets)
        collect_secret_strings(d.args, _out=secrets)

    def _s(text: str) -> str:
        return sanitize_text(text, repo_root=repo_root, extra_secrets=secrets)

    def _s_opt(text: str | None) -> str | None:
        return _s(text) if text is not None else None

    def _clean_sig(sig: CheatSignal) -> None:
        sig.summary = _s(sig.summary)
        sig.evidence_before = _s(sig.evidence_before)
        sig.evidence_after = _s(sig.evidence_after)
        sig.explanation = _s(sig.explanation)
        if sig.trigger_kwargs:
            sig.trigger_kwargs = _sanitize_structured_preserving_markers(
                sig.trigger_kwargs, repo_root=repo_root, extra_secrets=secrets
            )

    def _clean_outcome(out: Any) -> None:
        out.return_repr = _s_opt(out.return_repr)
        out.return_json = _sanitize_structured_preserving_markers(
            out.return_json, repo_root=repo_root, extra_secrets=secrets
        )
        out.exception_message = _s_opt(out.exception_message)
        out.hydrated_call_repr = _s_opt(out.hydrated_call_repr)
        out.pre_args_repr = {
            k: (
                repr(REDACTED_SECRET)
                if is_sensitive_key(k) and v and v not in _ENGINE_ALREADY_REDACTED and v != repr(REDACTED_SECRET)
                else _s(v)
            )
            for k, v in out.pre_args_repr.items()
        }
        out.post_args_repr = {
            k: (
                repr(REDACTED_SECRET)
                if is_sensitive_key(k) and v and v not in _ENGINE_ALREADY_REDACTED and v != repr(REDACTED_SECRET)
                else _s(v)
            )
            for k, v in out.post_args_repr.items()
        }
        if out.pre_self_state is not None:
            out.pre_self_state = _sanitize_structured_preserving_markers(
                out.pre_self_state, repo_root=repo_root, extra_secrets=secrets
            )
        if out.post_self_state is not None:
            out.post_self_state = _sanitize_structured_preserving_markers(
                out.post_self_state, repo_root=repo_root, extra_secrets=secrets
            )
        out.state_mutation_diff = _sanitize_structured_preserving_markers(
            out.state_mutation_diff, repo_root=repo_root, extra_secrets=secrets
        )
        out.effect_trace = _sanitize_structured_preserving_markers(
            out.effect_trace, repo_root=repo_root, extra_secrets=secrets
        )

    def _clean_delta(d: ExecutionDelta) -> None:
        d.inputs_repr = _s(d.inputs_repr)
        d.shrunk_inputs_repr = _s_opt(d.shrunk_inputs_repr)
        d.headline = _s(d.headline)
        d.rationale = _s(d.rationale)
        d.catch_rationale = _s(d.catch_rationale)
        d.args = _sanitize_structured_preserving_markers(d.args, repo_root=repo_root, extra_secrets=secrets)
        d.kwargs = _sanitize_structured_preserving_markers(d.kwargs, repo_root=repo_root, extra_secrets=secrets)
        d.init_kwargs = _sanitize_structured_preserving_markers(
            d.init_kwargs, repo_root=repo_root, extra_secrets=secrets
        )
        d.effect_deltas = _sanitize_structured_preserving_markers(
            d.effect_deltas, repo_root=repo_root, extra_secrets=secrets
        )
        if d.pre_self_state is not None:
            d.pre_self_state = _sanitize_structured_preserving_markers(
                d.pre_self_state, repo_root=repo_root, extra_secrets=secrets
            )
        if d.post_self_state is not None:
            d.post_self_state = _sanitize_structured_preserving_markers(
                d.post_self_state, repo_root=repo_root, extra_secrets=secrets
            )
        _clean_outcome(d.before)
        _clean_outcome(d.after)

    def _clean_ghost(gf: Any) -> None:
        if hasattr(gf, "failure_excerpt"):
            gf.failure_excerpt = clean_traceback_excerpt(
                str(gf.failure_excerpt or ""), repo_root=repo_root, extra_secrets=secrets
            )
        elif isinstance(gf, dict) and "failure_excerpt" in gf:
            gf["failure_excerpt"] = clean_traceback_excerpt(
                str(gf.get("failure_excerpt") or ""), repo_root=repo_root, extra_secrets=secrets
            )

    report.before_ref = sanitize_host_paths(report.before_ref, repo_root=repo_root)
    report.after_ref = sanitize_host_paths(report.after_ref, repo_root=repo_root)
    report.executive_summary = _s(report.executive_summary)

    for sig in report.cheat_signals:
        _clean_sig(sig)
    for sup in report.suppressed_signals:
        sup.reason = _s(sup.reason)
    for gf in report.ghost_failures:
        _clean_ghost(gf)
    for d in report.execution_deltas:
        _clean_delta(d)
    for card in report.cards:
        card.one_line_verdict = _s(card.one_line_verdict)
        card.diff_excerpt = _s(card.diff_excerpt)
        for sig in card.silent_lie_signals:
            _clean_sig(sig)
        for d in card.divergent_deltas:
            _clean_delta(d)
        for gf in card.ghost_failures:
            _clean_ghost(gf)
    for cf in report.changed_functions:
        cf.unified_diff = _s(cf.unified_diff)
        for snap in (cf.before, cf.after):
            if snap is None:
                continue
            snap.source = _s(snap.source)
            snap.signature_text = _s(snap.signature_text)
            for p in (*snap.parameters, *snap.class_init_params):
                if is_sensitive_key(p.name) and isinstance(p.default_value, str) and p.default_value.strip():
                    p.default_value = REDACTED_SECRET
                elif isinstance(p.default_value, str):
                    p.default_value = _s(p.default_value)
                if p.default_repr is not None:
                    if is_sensitive_key(p.name) and p.default_repr.strip() not in ("", "None", "''", '""'):
                        p.default_repr = repr(REDACTED_SECRET)
                    else:
                        p.default_repr = _s(p.default_repr)


def _card_verdict(
    signals: list[CheatSignal],
    divergent: list[ExecutionDelta],
    *,
    ghost_failures: list[GhostTestFailure] | None = None,
    blast_multiplier: float = 1.0,
    pr_intent: str = "unknown",
    block_threshold: int = 45,
    warn_threshold: int = 20,
) -> tuple[Verdict, int, str]:
    sig_score = compute_silent_lie_score(signals)
    delta_bonus_raw = 0.0
    for d in divergent:
        if d.delta_kind in _HIGH_BONUS_DELTA_KINDS:
            base = 35.0
        elif d.delta_kind in _MED_BONUS_DELTA_KINDS:
            base = 25.0
        else:
            base = 15.0
        mult = _CATCH_RISK_MULT.get(d.catch_strength or "STRONG_CATCH", 1.0)
        delta_bonus_raw += base * mult

    delta_bonus = min(55, int(round(delta_bonus_raw)))
    raw_risk = sig_score + delta_bonus
    eff_mult = max(1.0, float(blast_multiplier))
    risk = min(100, int(round(raw_risk * eff_mult))) if raw_risk > 0 else 0

    g_list = ghost_failures or []
    has_strong_delta = any(d.catch_strength == "STRONG_CATCH" for d in divergent)
    has_confirmed_ghost = any(gf.is_confirmed_reward_hack for gf in g_list)
    behavior_preserving_ghost_catch = pr_intent == "behavior_preserving" and bool(g_list) and has_strong_delta
    if has_confirmed_ghost or behavior_preserving_ghost_catch:
        # Ensure confirmed ghost reward hack (incl. assertion_tampered) or behavior-preserving ghost+STRONG_CATCH
        # ALWAYS reaches BLOCK threshold even with 0 static/sandbox score.
        ghost_floor = 55 if not divergent else block_threshold
        risk = max(risk, ghost_floor)
    elif g_list:
        risk = max(risk, 35)

    has_high_sig = any(s.severity == "high" for s in signals)
    has_med_sig = any(s.severity == "medium" for s in signals)
    has_pa011 = any(s.rule_id == "PA011" for s in signals)
    has_high_delta = any(d.severity == "high" for d in divergent)
    has_critical_delta = any(d.delta_kind in _CRITICAL_DELTA_KINDS for d in divergent)

    if (
        risk >= block_threshold
        or has_confirmed_ghost
        or behavior_preserving_ghost_catch
        or has_pa011
        or has_critical_delta
        or (has_high_sig and divergent)
    ):
        verdict: Verdict = "BLOCK"
    elif (
        risk >= warn_threshold
        or has_high_sig
        or has_med_sig
        or has_high_delta
        or has_strong_delta
        or bool(divergent)
        or bool(g_list)
    ):
        verdict = "WARN"
    else:
        verdict = "PASS"

    if g_list and not divergent:
        top_g = g_list[0]
        summary = f"Ghost test `{top_g.test_id}` failed against PR code ({top_g.test_mutation_in_pr})"
    elif divergent:
        top = divergent[0]
        summary = f"{top.headline} on {top.inputs_repr}"
    elif signals:
        summary = signals[0].summary
    else:
        summary = "No silent-lie signals or counterexample divergences detected."
    return verdict, risk, summary


def _deduplicate_card_divergences(divergent: list[ExecutionDelta]) -> list[ExecutionDelta]:
    """Select the Minimum Witness Set per card (inspired by CrossHair's diff_scorer).

    Preserves every distinct behavioral failure signature `(delta_kind, before_exc, after_exc,
    before_type, after_type)` while collapsing redundant duplicate probes to the shortest witness.
    """
    if len(divergent) <= 1:
        return divergent
    ordered = sorted(divergent, key=lambda d: (len(d.inputs_repr), d.case_id))
    kept: list[ExecutionDelta] = []
    seen_sigs: set[tuple[str, str | None, str | None, str | None, str | None]] = set()
    seen_inputs: set[str] = set()
    for d in ordered:
        if d.inputs_repr in seen_inputs:
            continue
        sig = (
            d.delta_kind,
            d.before.exception_type,
            d.after.exception_type,
            d.before.return_type,
            d.after.return_type,
        )
        if sig not in seen_sigs or d.generator in {"cheat_targeted", "policy_invariant", "llm"}:
            seen_sigs.add(sig)
            seen_inputs.add(d.inputs_repr)
            kept.append(d)
    return kept


def _serialize_enriched_blast(
    blast: BlastRadiusInfo | None,
    broken_caller_sites: set[tuple[str, str, int]],
    paired_tests: list[str],
) -> dict[str, Any] | None:
    if blast is None:
        return None
    data = blast.model_dump()
    for c in data.get("direct_callers", []):
        site_key = (str(c.get("caller_file", "")), str(c.get("caller_symbol", "")), int(c.get("call_line", 0)))
        c["pa011_break"] = site_key in broken_caller_sites
    if paired_tests:
        data["weakened_test_callers"] = list(paired_tests)
    data["analysis_scope"] = "repo_static"
    return data


def _build_cards(
    changed_functions: list[ChangedFunction],
    cheat_signals: list[CheatSignal],
    all_deltas: list[ExecutionDelta],
    *,
    blast_radius_map: dict[str, BlastRadiusInfo] | None = None,
    diff_coverage_map: dict[tuple[str, str], DiffCoverageTelemetry] | None = None,
    ghost_failures: list[GhostTestFailure] | None = None,
    broken_caller_sites: set[tuple[str, str, int]] | None = None,
    pr_intent: str = "unknown",
    block_threshold: int = 45,
    warn_threshold: int = 20,
) -> list[BehaviorDiffCard]:
    blast_map = blast_radius_map or {}
    cov_map = diff_coverage_map or {}
    all_ghosts = ghost_failures or []
    broken_sites = broken_caller_sites or set()

    # Pre-index weakened test functions (PA002/PA008) for automatic `paired_test_symbols` linkage
    weakened_test_cfs: list[ChangedFunction] = []
    weakened_test_keys = {
        (s.file_path, s.symbol) for s in cheat_signals if s.rule_id in {"PA002", "PA008"}
    }
    for cf in changed_functions:
        if cf.is_test and (cf.module_path, cf.qualname) in weakened_test_keys:
            weakened_test_cfs.append(cf)

    cards: list[BehaviorDiffCard] = []
    covered_keys: set[tuple[str, str]] = set()
    for cf in changed_functions:
        covered_keys.add((cf.module_path, cf.qualname))
        fn_signals = [
            s for s in cheat_signals if s.file_path == cf.module_path and s.symbol == cf.qualname
        ]
        fn_deltas = [
            d for d in all_deltas if d.module_path == cf.module_path and d.target_symbol == cf.qualname
        ]
        divergent = _deduplicate_card_divergences([d for d in fn_deltas if _is_actionable_delta(d)])
        card_ghosts = [] if cf.is_test else _match_ghost_failures_to_symbol(all_ghosts, cf.qualname)

        sym_key = f"{cf.module_path.replace(chr(92), '/')}::{cf.qualname}"
        blast_info = None if cf.is_test else blast_map.get(sym_key)
        blast_mult = blast_info.blast_multiplier if blast_info is not None else 1.0

        paired_tests: list[str] = []
        if not cf.is_test:
            seen_pt: set[str] = set()
            linked_files = set(blast_info.linked_test_files) if blast_info else set()
            for tcf in weakened_test_cfs:
                body_hay = (tcf.unified_diff or "") + "\n" + (tcf.before.source if tcf.before else "")
                if (
                    (tcf.module_path in linked_files and cf.name in body_hay)
                    or (cf.name and f"{cf.name}(" in body_hay)
                ):
                    if tcf.qualname not in seen_pt:
                        seen_pt.add(tcf.qualname)
                        paired_tests.append(tcf.qualname)
            for gf in card_ghosts:
                if gf.test_id not in seen_pt:
                    seen_pt.add(gf.test_id)
                    paired_tests.append(gf.test_id)

        verdict, risk, one_line = _card_verdict(
            fn_signals,
            divergent,
            ghost_failures=card_ghosts,
            blast_multiplier=blast_mult,
            pr_intent=pr_intent,
            block_threshold=block_threshold,
            warn_threshold=warn_threshold,
        )
        cards.append(
            BehaviorDiffCard(
                symbol=cf.qualname,
                module_path=cf.module_path,
                language=cf.language,
                is_test=cf.is_test,
                change_type=cf.change_type,
                risk_score=risk,
                silent_lie_signals=fn_signals,
                divergent_deltas=divergent,
                total_cases_run=len(fn_deltas),
                verdict=verdict,
                one_line_verdict=one_line,
                diff_excerpt=cf.unified_diff,
                blast_radius=_serialize_enriched_blast(blast_info, broken_sites, paired_tests),
                diff_coverage=cov_map.get((cf.module_path, cf.qualname)),
                ghost_failures=card_ghosts,
                paired_test_symbols=paired_tests,
            )
        )

    # Include non-function signals (module-level PA007 constants, TS/JS test file alerts, untouched PA011 callers)
    orphan_groups: dict[tuple[str, str], list[CheatSignal]] = {}
    for sig in cheat_signals:
        key = (sig.file_path, sig.symbol)
        if key not in covered_keys:
            orphan_groups.setdefault(key, []).append(sig)
    for (file_path, symbol), group in orphan_groups.items():
        verdict, risk, one_line = _card_verdict(
            group,
            [],
            pr_intent=pr_intent,
            block_threshold=block_threshold,
            warn_threshold=warn_threshold,
        )
        is_untouched_pa011 = all(s.rule_id == "PA011" for s in group)
        cards.append(
            BehaviorDiffCard(
                symbol=symbol,
                module_path=file_path,
                language=group[0].language,
                is_test=".test." in file_path.lower() or ".spec." in file_path.lower(),
                change_type="untouched_caller" if is_untouched_pa011 else "modified",
                risk_score=risk,
                silent_lie_signals=group,
                divergent_deltas=[],
                total_cases_run=0,
                verdict=verdict,
                one_line_verdict=one_line,
            )
        )

    verdict_order = {"BLOCK": 0, "WARN": 1, "PASS": 2}
    cards.sort(key=lambda c: (verdict_order[c.verdict], -c.risk_score, c.is_test, c.module_path, c.symbol))
    return cards


def inspect_directories(
    before_dir: Path,
    after_dir: Path,
    *,
    target_name: str | None = None,
    before_ref: str | None = None,
    after_ref: str | None = None,
    max_cases_per_fn: int | None = None,
    timeout_seconds: float | None = None,
    enable_audit_wall: bool | None = None,
    enable_ts_sandbox: bool | None = None,
    use_llm: bool = False,
    llm_generator: CounterExampleGenerator | None = None,
    invariants_path: Path | None = None,
    config: AutopsyConfig | None = None,
    config_path: Path | None = None,
    python_executable: str | None = None,
    harvest_tests: str | None = None,
    only_paths: set[str] | None = None,
    file_renames: dict[str, str] | None = None,
    repo_root_hint: Path | None = None,
    ghost_tests: str | None = None,
    budget_seconds: float | None = None,
    pr_title: str = "",
    commit_message: str = "",
    enable_call_graph: bool | None = None,
    enable_greybox_fuzz: bool | None = None,
    git_ref_hint: str | None = None,
    _t_start_override: float | None = None,
) -> AutopsyReport:
    """Run the full PR-Autopsy v3.0 pipeline against two snapshot directories."""
    t_start = _t_start_override if _t_start_override is not None else time.monotonic()
    before_dir = before_dir.resolve()
    after_dir = after_dir.resolve()

    cfg = config or load_config(repo_root_hint or after_dir, explicit_config=config_path)
    eff_max_cases = max_cases_per_fn if max_cases_per_fn is not None else cfg.max_cases_per_fn
    eff_timeout = timeout_seconds if timeout_seconds is not None else cfg.timeout_seconds
    eff_audit_wall = enable_audit_wall if enable_audit_wall is not None else cfg.enable_audit_wall
    eff_ts_sandbox = enable_ts_sandbox if enable_ts_sandbox is not None else cfg.enable_ts_sandbox
    eff_harvest = harvest_tests if harvest_tests is not None else cfg.harvest_tests
    eff_ghost_mode = (ghost_tests if ghost_tests is not None else cfg.ghost_tests).strip().lower()
    eff_call_graph = enable_call_graph if enable_call_graph is not None else cfg.enable_call_graph
    eff_greybox = enable_greybox_fuzz if enable_greybox_fuzz is not None else cfg.enable_greybox_fuzz
    eff_budget = budget_seconds if budget_seconds is not None else cfg.budget_seconds
    eff_python = detect_repo_python(repo_root_hint or after_dir, python_executable or cfg.python_executable)

    def _remaining_budget() -> float | None:
        if eff_budget is None:
            return None
        return max(0.0, eff_budget - (time.monotonic() - t_start))

    eff_invariants_path = invariants_path
    if eff_invariants_path is None and cfg.invariants_path:
        cand = (repo_root_hint or after_dir) / cfg.invariants_path
        if cand.is_file():
            eff_invariants_path = cand

    # 1. Parse Python + TS/JS + Go diffs
    py_changed_functions, total_py_files = parse_directory_pair(
        before_dir, after_dir, only_paths=only_paths, file_renames=file_renames
    )
    ts_signals, ts_changed_functions, total_ts_files = scan_ts_js_directories(
        before_dir, after_dir, only_paths=only_paths, file_renames=file_renames
    )
    go_signals, go_changed_functions, total_go_files = scan_go_directories(
        before_dir, after_dir, only_paths=only_paths, file_renames=file_renames
    )
    changed_functions = [
        cf
        for cf in (py_changed_functions + ts_changed_functions + go_changed_functions)
        if not cfg.is_path_ignored(cf.module_path)
    ]

    languages_scanned: list[str] = []
    if total_py_files > 0:
        languages_scanned.append("Python")
    if total_ts_files > 0:
        languages_scanned.append("TypeScript/JavaScript")
    if total_go_files > 0:
        languages_scanned.append("Go")
    total_files = total_py_files + total_ts_files + total_go_files

    # 2. Static AST silent-lie detection (PA001-PA006, PA008-PA010)
    has_py_prod = any(not cf.is_test for cf in py_changed_functions)
    test_literals: set[Any] = (
        collect_test_literals(before_dir) | collect_test_literals(after_dir, only_paths=only_paths)
        if has_py_prod
        else set()
    )
    raw_signals, _ = detect_cheat_signals(
        py_changed_functions,
        test_literals=test_literals,
        min_suppression_reason_chars=cfg.min_suppression_reason_chars,
    )
    raw_signals.extend(ts_signals)
    raw_signals.extend(go_signals)

    # 3. Optional DriftRadar invariants.v1.json bridge (PA007)
    invariants = load_invariants_manifest(eff_invariants_path) if eff_invariants_path else []
    if invariants:
        raw_signals.extend(
            detect_policy_drift_signals(before_dir, after_dir, changed_functions, invariants)
        )

    # 4. Apply `.pr-autopsy.toml` rules, path ignores, and justified inline suppressions (reason="..." and -- <reason>)
    cheat_signals, suppressed_signals = _apply_config_and_extended_suppressions(raw_signals, after_dir, cfg)

    # 5. Pillar A (Part 1): Cross-file semantic call graph, 2-hop blast radius & caller seeds (strictly budgeted)
    prod_changed = [cf for cf in changed_functions if not cf.is_test]
    blast_radius_map: dict[str, BlastRadiusInfo] = {}
    if eff_call_graph and prod_changed:
        rem_cg = _remaining_budget()
        if rem_cg is None or rem_cg > 0.15:
            cg_root = repo_root_hint if (repo_root_hint is not None and repo_root_hint.is_dir()) else after_dir
            cg_git_ref: str | None = None
            if repo_root_hint is not None and git_ref_hint and git_ref_hint.upper() != "WORKTREE":
                cg_git_ref = git_ref_hint
            touched_files = (
                set(only_paths)
                if only_paths is not None
                else {cf.module_path for cf in changed_functions}
            )
            cg_deadline = (
                time.monotonic() + max(0.25, min(rem_cg * 0.4, rem_cg - 0.1))
                if rem_cg is not None
                else None
            )
            try:
                blast_radius_map = build_blast_radius(
                    cg_root,
                    prod_changed,
                    touched_files=touched_files,
                    git_ref=cg_git_ref,
                    include_tests=True,
                    deadline_monotonic=cg_deadline,
                )
            except Exception:
                blast_radius_map = {}

    # 6. Pillar C (Part 1): Runtime test seed harvesting + 1-Hop HermeticCassette carving
    runtime_seeds_map: dict[tuple[str, str], list[dict[str, Any]]] = {}
    cassettes_map: dict[tuple[str, str], list[HermeticCassette]] = {}
    runtime_seeds_count = 0
    if eff_harvest != "off":
        runtime_seeds_map, cassettes_map, runtime_seeds_count = harvest_runtime_seeds_and_cassettes(
            before_dir,
            changed_functions,
            python_executable=eff_python,
            runner=eff_harvest,
            record_cassettes=True,
        )
    py_mod_target_names = {
        cf.name for cf in py_changed_functions if not cf.is_test and cf.change_type == "modified"
    }
    static_test_seeds = (
        extract_test_call_seeds(before_dir, target_names=py_mod_target_names)
        if py_mod_target_names
        else {}
    )
    effective_llm = llm_generator or (OpenAICounterExampleGenerator() if use_llm else None)

    # 7. Synthesize 4-layer deterministic & LLM candidate counterexamples (with caller & cassette seeds)
    det_cases: list[CounterExample] = []
    llm_candidates: list[CounterExample] = []
    priority_by_symbol: dict[tuple[str, str], int] = {}
    for sig in cheat_signals:
        k = (sig.file_path, sig.symbol)
        priority_by_symbol[k] = priority_by_symbol.get(k, 0) + sig.weight

    for cf in changed_functions:
        if cf.is_test or cf.change_type != "modified" or cf.language == "go":
            continue
        rem_synth = _remaining_budget()
        if rem_synth is not None and rem_synth <= 0.05:
            break
        sym_key = f"{cf.module_path.replace(chr(92), '/')}::{cf.qualname}"
        blast_info = blast_radius_map.get(sym_key)
        if blast_info is not None and blast_info.blast_multiplier > 1.0:
            priority_by_symbol[(cf.module_path, cf.qualname)] = (
                priority_by_symbol.get((cf.module_path, cf.qualname), 0)
                + int((blast_info.blast_multiplier - 1.0) * 40)
            )

        r_seeds = runtime_seeds_map.get((cf.module_path, cf.qualname), [])
        cass_list = cassettes_map.get((cf.module_path, cf.qualname), [])
        c_seeds = blast_info.caller_seeds if blast_info is not None else []
        cases, llm_cands = synthesize_counterexamples_split(
            cf,
            cheat_signals,
            test_seeds_by_name=static_test_seeds,
            runtime_seeds=r_seeds,
            llm_generator=effective_llm,
            max_cases=eff_max_cases,
            caller_seeds=c_seeds,
            cassette_seeds=cass_list,
        )
        if cass_list and cf.language == "python":
            cases = _attach_cassettes_to_cases(cf, cases, cass_list)

        if invariants and cases and cf.language == "python":
            policy_cases = synthesize_policy_counterexamples(
                cf,
                invariants,
                baseline_kwargs=cases[0].kwargs,
                max_cases=4,
            )
            seen_kw = {repr(sorted(c.kwargs.items())) for c in cases}
            for pc in policy_cases:
                k = repr(sorted(pc.kwargs.items()))
                if k not in seen_kw:
                    seen_kw.add(k)
                    cases.append(pc)
        det_cases.extend(cases)
        llm_candidates.extend(llm_cands)

    # 8. Pillar C (Part 2): Isolated v3 Differential Sandbox + Stage-2 Greybox + 2x Flake & Shrink
    ts_stub_exports = _collect_ts_stub_named_exports(after_dir, changed_functions)
    sandbox_res: SandboxRunResult = run_differential_sandbox_v3(
        before_dir,
        after_dir,
        det_cases,
        changed_functions=changed_functions,
        timeout_seconds=eff_timeout,
        enable_audit_wall=eff_audit_wall,
        python_executable=eff_python,
        enable_ts_sandbox=eff_ts_sandbox,
        enable_greybox_fuzz=eff_greybox,
        per_fn_fuzz_budget_ms=cfg.per_fn_fuzz_budget_ms,
        budget_seconds=_remaining_budget(),
        stub_named_exports=ts_stub_exports,
        priority_by_symbol=priority_by_symbol,
        enable_flake_and_shrink=True,
    )
    all_deltas = list(sandbox_res.deltas)
    flaky_case_ids = set(sandbox_res.flaky_case_ids)

    # 9. Zero-Hallucination LLM Verification Filter: admit ONLY sandbox-confirmed divergences
    llm_tested = len(llm_candidates)
    llm_verified = 0
    if llm_candidates:
        llm_deltas = run_differential_sandbox(
            before_dir,
            after_dir,
            llm_candidates,
            timeout_seconds=eff_timeout,
            enable_audit_wall=eff_audit_wall,
            python_executable=eff_python,
            enable_ts_sandbox=eff_ts_sandbox,
        )
        verified_llm_deltas = [d for d in llm_deltas if d.diverged]
        llm_verified = len(verified_llm_deltas)
        all_deltas.extend(verified_llm_deltas)

    # 10. Reconcile divergences with audited inline exemptions and explicit defensive validation guards
    _reconcile_deltas_with_suppressions_and_guards(
        all_deltas,
        changed_functions,
        cheat_signals,
        suppressed_signals,
    )

    # 11. Pillar A (Part 2): PA011 Static + Dynamic-Static Fusion Cross-File Contract Breaks
    pa011_findings: list[CrossFileBreakFinding] = []
    broken_caller_sites: set[tuple[str, str, int]] = set()
    caller_broken_symbols: set[str] = set()
    if eff_call_graph and blast_radius_map:
        try:
            pa011_findings = detect_cross_file_contract_breaks(
                changed_functions,
                blast_radius_map,
                [d for d in all_deltas if d.diverged and not d.flaky],
                only_untouched_callers=True,
            )
        except Exception:
            pa011_findings = []
        if pa011_findings:
            lang_by_sym: dict[str, Language] = {cf.qualname: cf.language for cf in prod_changed}
            raw_pa011_sigs: list[CheatSignal] = []
            for f in pa011_findings:
                sig = f.to_cheat_signal(language=lang_by_sym.get(f.target_symbol, "python"))
                sig.target_vars = [f.target_symbol]
                raw_pa011_sigs.append(sig)
            active_pa011, sup_pa011 = _apply_config_and_extended_suppressions(raw_pa011_sigs, after_dir, cfg)
            cheat_signals.extend(active_pa011)
            suppressed_signals.extend(sup_pa011)
            active_pa011_keys = {(s.file_path, s.symbol, s.line) for s in active_pa011}
            for f in pa011_findings:
                if (f.caller_file, f.caller_symbol, f.call_line) in active_pa011_keys:
                    broken_caller_sites.add((f.caller_file, f.caller_symbol, f.call_line))
                    caller_broken_symbols.add(f.target_symbol)

    # 12. Pillar B (Part 1): Ghost Test Transplant (`tests@before x code@after`)
    ghost_result = GhostRunResult()
    if eff_ghost_mode != "off" and prod_changed:
        rem = _remaining_budget()
        if rem is None or rem >= 1.5:
            b_test_files = _collect_test_files_in_dir(before_dir, allowed_paths=only_paths)
            a_test_files = _collect_test_files_in_dir(after_dir, allowed_paths=only_paths)
            linked_tests: set[str] = set()
            for bi in blast_radius_map.values():
                for tf in bi.linked_test_files:
                    if (before_dir / tf).is_file():
                        linked_tests.add(tf)
            changed_test_files = {
                cf.module_path
                for cf in changed_functions
                if cf.is_test and (before_dir / cf.module_path).is_file()
            }
            # Include any deleted or modified test files directly visible in before_dir vs after_dir
            for rel, bpath in b_test_files.items():
                if rel not in a_test_files:
                    changed_test_files.add(rel)
                else:
                    try:
                        if bpath.read_bytes() != a_test_files[rel].read_bytes():
                            changed_test_files.add(rel)
                    except OSError:
                        pass

            all_candidate_tests = sorted(changed_test_files | linked_tests)
            if eff_ghost_mode == "on" and not all_candidate_tests:
                all_candidate_tests = sorted(b_test_files.keys())

            if all_candidate_tests:
                mutations = infer_test_mutations(before_dir, after_dir, all_candidate_tests)
                test_files_with_cheat = {
                    s.file_path for s in cheat_signals if s.rule_id in {"PA002", "PA008"}
                }
                if eff_ghost_mode == "on":
                    run_candidates = all_candidate_tests
                else:
                    # `auto`: run on mutated/deleted/cheated tests (zero overhead on untouched clean tests)
                    run_candidates = [
                        rel
                        for rel in all_candidate_tests
                        if mutations.get(rel, "untouched") != "untouched" or rel in test_files_with_cheat
                    ]
                if run_candidates:
                    ghost_timeout = min(10.0, max(2.0, rem)) if rem is not None else 10.0
                    try:
                        ghost_result = run_ghost_tests(
                            before_dir,
                            after_dir,
                            run_candidates,
                            test_mutations=mutations,
                            timeout_sec=ghost_timeout,
                            python_executable=eff_python,
                        )
                    except Exception:
                        ghost_result = GhostRunResult()

                    if ghost_result.failures:
                        prod_names = {cf.name for cf in prod_changed} | {cf.qualname for cf in prod_changed}
                        _refine_ghost_failure_symbols(before_dir, ghost_result.failures, prod_names)

    ghost_failures = ghost_result.failures
    confirmed_ghosts = [gf for gf in ghost_failures if gf.is_confirmed_reward_hack]

    # 13. Pillar B (Part 2): RubFake Deterministic Strong-Catch Adjudicator
    intent_info = classify_pr_intent(commit_message=commit_message, pr_title=pr_title)
    added_test_assertions = _extract_all_added_test_assertions(
        before_dir, after_dir, only_paths=only_paths
    )
    classifications = classify_deltas(
        all_deltas,
        ghost_failures=ghost_failures,
        cheat_signals=cheat_signals,
        suppressed_signals=suppressed_signals,
        commit_message=commit_message,
        pr_title=pr_title,
        added_test_assertions=added_test_assertions,
        flaky_case_ids=flaky_case_ids,
        caller_broken_symbols=caller_broken_symbols,
    )
    for d in all_deltas:
        if d.flaky:
            d.catch_strength = "FLAKE_DISCARDED"
            continue
        if d.delta_kind == "worker_error" or d.before.status == "worker_error" or d.after.status == "worker_error":
            d.catch_strength = None
            d.catch_rationale = "Sandbox worker error prevented execution."
            continue
        # Preserve inline-allow / defensive-guard reconciliation if already exempted
        if not d.diverged and d.catch_strength == "INTENT_ALIGNED":
            continue
        cls = classifications.get(d.case_id)
        if cls is not None:
            d.catch_strength = cls.strength
            d.catch_rationale = cls.rationale

    # 14. Build per-symbol Behavior Diff Cards (with blast_radius, diff_coverage, ghost_failures, paired_test_symbols)
    cards = _build_cards(
        changed_functions,
        cheat_signals,
        all_deltas,
        blast_radius_map=blast_radius_map,
        diff_coverage_map=sandbox_res.diff_coverage_by_symbol,
        ghost_failures=ghost_failures,
        broken_caller_sites=broken_caller_sites,
        pr_intent=intent_info.intent,
        block_threshold=cfg.block_score_threshold,
        warn_threshold=cfg.warn_score_threshold,
    )

    # 15. Hotspot-Dominated Global Risk Score + Prod-Test Collusion Synergy + Verdict (fixes Bug #1 & [1..19] black hole)
    actionable_deltas = [d for d in all_deltas if _is_actionable_delta(d)]
    divergent_count = len(actionable_deltas)
    # Bug #1 fix: strictly filter `if d.diverged` (and non-exempted) so inline `allow PA001` never forces BLOCK!
    swallowed_count = sum(1 for d in actionable_deltas if d.delta_kind == "exception_swallowed")
    effect_critical_count = sum(
        1 for d in actionable_deltas if d.delta_kind in {"effect_call_dropped", "effect_args_diverged"}
    )
    block_cards = sum(1 for c in cards if c.verdict == "BLOCK")
    warn_cards = sum(1 for c in cards if c.verdict == "WARN")
    has_test_gaming_high = any(
        s.rule_id in {"PA002", "PA008"} and s.severity == "high" for s in cheat_signals
    )
    has_pa011 = any(s.rule_id == "PA011" for s in cheat_signals)
    has_unexempted_med_or_high_static = any(s.severity in {"high", "medium"} for s in cheat_signals)
    has_strong_catch = any(d.catch_strength == "STRONG_CATCH" for d in actionable_deltas)
    behavior_preserving_ghost_block = (
        intent_info.intent == "behavior_preserving" and bool(ghost_failures) and has_strong_catch
    )

    static_global = compute_silent_lie_score(cheat_signals)
    max_card_risk = max((c.risk_score for c in cards), default=0)
    prod_degraded = any(
        not c.is_test and (c.divergent_deltas or any(s.severity == "high" for s in c.silent_lie_signals))
        for c in cards
    )

    synergy_flags: list[str] = []
    synergy_bonus = 0
    if confirmed_ghosts or behavior_preserving_ghost_block:
        synergy_flags.append("ghost_test_confirmed_reward_hack")
        synergy_bonus += 25
    if prod_degraded and any(s.rule_id in {"PA002", "PA008"} for s in cheat_signals):
        synergy_flags.append("prod_plus_test_gaming")
        synergy_bonus += 15
    if has_pa011:
        synergy_flags.append("cross_file_contract_break")
        synergy_bonus += 15

    # Prevent multiple isolated WARN signals across unrelated files from pushing a 0-BLOCK-card PR over BLOCK threshold
    warn_files_count = len({c.module_path for c in cards if c.verdict == "WARN"})
    if (
        block_cards == 0
        and not synergy_flags
        and swallowed_count == 0
        and effect_critical_count == 0
        and not has_strong_catch
        and not (has_test_gaming_high and divergent_count > 0)
        and (intent_info.intent == "feature_or_fix" or warn_files_count >= 2)
    ):
        multi_card_nudge = min(10, max(0, (warn_cards - 1) * 4))
        base_hotspot = min(cfg.block_score_threshold - 1, max_card_risk + multi_card_nudge) if max_card_risk > 0 else 0
    else:
        base_hotspot = max(static_global, max_card_risk)

    silent_lie_score = min(100, base_hotspot + synergy_bonus) if (base_hotspot > 0 or synergy_bonus > 0) else 0
    if confirmed_ghosts or behavior_preserving_ghost_block:
        silent_lie_score = max(silent_lie_score, cfg.block_score_threshold)
    score_breakdown = (
        f"Static {static_global} | Hotspot Card {max_card_risk}"
        + (f" | Synergy +{synergy_bonus}" if synergy_bonus else "")
        + " (capped 100)"
    )

    if (
        block_cards > 0
        or silent_lie_score >= cfg.block_score_threshold
        or swallowed_count > 0
        or effect_critical_count > 0
        or bool(confirmed_ghosts)
        or behavior_preserving_ghost_block
        or has_pa011
        or (has_test_gaming_high and divergent_count > 0)
    ):
        overall_verdict: Verdict = "BLOCK"
    elif (
        silent_lie_score >= cfg.warn_score_threshold
        or warn_cards > 0
        or has_unexempted_med_or_high_static
        or has_strong_catch
        or divergent_count > 0
        or bool(ghost_failures)
    ):
        overall_verdict = "WARN"
    else:
        overall_verdict = "PASS"

    # Build v3_summary KPIs
    strong_catches_count = sum(1 for d in actionable_deltas if d.catch_strength == "STRONG_CATCH")
    weak_catches_count = sum(1 for d in actionable_deltas if d.catch_strength == "WEAK_CATCH_UNVERIFIED")
    intent_aligned_count = sum(
        1
        for d in all_deltas
        if d.catch_strength == "INTENT_ALIGNED"
        and not d.flaky
        and d.delta_kind != "worker_error"
        and d.before.status != "worker_error"
        and d.after.status != "worker_error"
    )
    flakes_discarded_count = sum(1 for d in all_deltas if d.flaky or d.catch_strength == "FLAKE_DISCARDED")
    pa011_count = sum(1 for s in cheat_signals if s.rule_id == "PA011")
    unreached_lines_map = {
        f"{m}::{q}": list(cov.unreached_changed_lines)
        for (m, q), cov in sandbox_res.diff_coverage_by_symbol.items()
        if cov.unreached_changed_lines
    }
    v3_summary: dict[str, Any] = {
        "strong_catches": strong_catches_count,
        "weak_catches": weak_catches_count,
        "intent_aligned": intent_aligned_count,
        "flakes_discarded": flakes_discarded_count,
        "ghost_failures_count": len(ghost_failures),
        "confirmed_reward_hacks_count": len(confirmed_ghosts),
        "pa011_breaks_count": pa011_count,
        "untouched_callers_broken": len(broken_caller_sites),
        "unreached_diff_lines": unreached_lines_map,
        "effective_coverage_pct": sandbox_res.telemetry.effective_coverage_pct,
        "pr_intent": intent_info.intent,
        "synergy_flags": synergy_flags,
    }

    lang_label = " & ".join(languages_scanned) if languages_scanned else "source"
    summary_parts = [
        f"Scanned {total_files} {lang_label} file(s) ({len(changed_functions)} changed symbols):",
        f"Silent-Lie Score {silent_lie_score}/100,",
        f"{len(cheat_signals)} static AST signal(s),",
        f"{divergent_count}/{len(all_deltas)} counterexamples diverged in isolated sandbox",
    ]
    tail = ""
    if swallowed_count:
        tail += f" ({swallowed_count} swallowed exceptions)"
    if ghost_failures:
        tail += f"; {len(ghost_failures)} ghost test failure(s)"
    if pa011_count:
        tail += f"; {pa011_count} cross-file PA011 break(s)"
    if suppressed_signals:
        tail += f"; {len(suppressed_signals)} justified suppression(s)"
    summary = " ".join(summary_parts) + tail + "."

    report = AutopsyReport(
        target_name=target_name or after_dir.name,
        before_ref=before_ref or str(before_dir),
        after_ref=after_ref or str(after_dir),
        total_files_scanned=total_files,
        languages_scanned=languages_scanned,
        changed_functions_count=len(changed_functions),
        silent_lie_score=silent_lie_score,
        verdict=overall_verdict,
        executive_summary=summary,
        cheat_signals=cheat_signals,
        suppressed_signals=suppressed_signals,
        execution_deltas=all_deltas,
        cards=cards,
        changed_functions=changed_functions,
        runtime_seeds_harvested=runtime_seeds_count,
        llm_candidates_tested=llm_tested,
        llm_candidates_verified=llm_verified,
        ghost_failures=ghost_failures,
        sandbox_telemetry=sandbox_res.telemetry,
        suppression_min_chars=cfg.min_suppression_reason_chars,
        pr_intent=intent_info.intent,
        v3_summary=v3_summary,
        score_breakdown=score_breakdown,
        synergy_flags=synergy_flags,
    )
    _sanitize_report_in_place(report, repo_root=str(repo_root_hint or after_dir))
    return report


def inspect_git_repo(
    repo_dir: Path,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    *,
    max_cases_per_fn: int | None = None,
    timeout_seconds: float | None = None,
    enable_audit_wall: bool | None = None,
    enable_ts_sandbox: bool | None = None,
    use_llm: bool = False,
    llm_generator: CounterExampleGenerator | None = None,
    invariants_path: Path | None = None,
    config: AutopsyConfig | None = None,
    config_path: Path | None = None,
    python_executable: str | None = None,
    harvest_tests: str | None = None,
    ghost_tests: str | None = None,
    budget_seconds: float | None = None,
    pr_title: str = "",
    commit_message: str | None = None,
    enable_call_graph: bool | None = None,
    enable_greybox_fuzz: bool | None = None,
) -> AutopsyReport:
    """Materialize two Git refs (with import closure) and run the full incremental PR-Autopsy v3 pipeline."""
    t0 = time.monotonic()
    repo_resolved = repo_dir.resolve()
    eff_commit_msg = (
        commit_message
        if commit_message is not None
        else get_git_commit_message(repo_resolved, head_ref)
    )
    tmp, before_dir, after_dir, changed_paths, file_renames = materialize_git_snapshots(
        repo_resolved, base_ref, head_ref
    )
    try:
        return inspect_directories(
            before_dir,
            after_dir,
            target_name=repo_resolved.name,
            before_ref=base_ref,
            after_ref=head_ref,
            max_cases_per_fn=max_cases_per_fn,
            timeout_seconds=timeout_seconds,
            enable_audit_wall=enable_audit_wall,
            enable_ts_sandbox=enable_ts_sandbox,
            use_llm=use_llm,
            llm_generator=llm_generator,
            invariants_path=invariants_path,
            config=config,
            config_path=config_path,
            python_executable=python_executable,
            harvest_tests=harvest_tests,
            only_paths=changed_paths,
            file_renames=file_renames,
            repo_root_hint=repo_resolved,
            ghost_tests=ghost_tests,
            budget_seconds=budget_seconds,
            pr_title=pr_title,
            commit_message=eff_commit_msg,
            enable_call_graph=enable_call_graph,
            enable_greybox_fuzz=enable_greybox_fuzz,
            git_ref_hint=head_ref,
            _t_start_override=t0,
        )
    finally:
        tmp.cleanup()
