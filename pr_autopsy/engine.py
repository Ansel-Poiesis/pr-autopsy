"""End-to-end PR-Autopsy v2.4 orchestration engine."""

from __future__ import annotations

import ast
from pathlib import Path
import textwrap

from pr_autopsy.cheat_detector import compute_silent_lie_score, detect_cheat_signals
from pr_autopsy.config import AutopsyConfig, apply_config_and_suppressions, load_config
from pr_autopsy.counterexample import (
    CounterExampleGenerator,
    OpenAICounterExampleGenerator,
    extract_test_call_seeds,
    synthesize_counterexamples_split,
)
from pr_autopsy.diff_parser import (
    collect_test_literals,
    materialize_git_snapshots,
    parse_directory_pair,
)
from pr_autopsy.go_detector import scan_go_directories
from pr_autopsy.models import (
    AutopsyReport,
    BehaviorDiffCard,
    ChangedFunction,
    CheatSignal,
    CounterExample,
    ExecutionDelta,
    SuppressedSignal,
    Verdict,
)
from pr_autopsy.policy_bridge import (
    detect_policy_drift_signals,
    load_invariants_manifest,
    synthesize_policy_counterexamples,
)
from pr_autopsy.sandbox_runner import detect_repo_python, run_differential_sandbox
from pr_autopsy.seed_recorder import harvest_runtime_test_seeds
from pr_autopsy.ts_detector import scan_ts_js_directories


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
        }
    ),
}

_DEFENSIVE_GUARD_EXC_TYPES = frozenset({"ValueError"})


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
            delta.headline = (
                f"Defensive validation guard added: explicitly raises {delta.after.exception_type} on invalid input"
            )


def _card_verdict(
    signals: list[CheatSignal],
    divergent: list[ExecutionDelta],
    *,
    block_threshold: int = 45,
    warn_threshold: int = 20,
) -> tuple[Verdict, int, str]:
    sig_score = compute_silent_lie_score(signals)
    delta_bonus = 0
    for d in divergent:
        if d.delta_kind in {"exception_swallowed", "exception_introduced", "return_type_changed"}:
            delta_bonus += 35
        elif d.delta_kind in {"return_mismatch", "timeout", "sandbox_blocked"}:
            delta_bonus += 25
        else:
            delta_bonus += 15
    risk = min(100, sig_score + min(55, delta_bonus))

    has_high_sig = any(s.severity == "high" for s in signals)
    has_high_delta = any(d.severity == "high" for d in divergent)

    if risk >= block_threshold or (has_high_sig and divergent) or any(
        d.delta_kind == "exception_swallowed" for d in divergent
    ):
        verdict: Verdict = "BLOCK"
    elif risk >= warn_threshold or has_high_sig or has_high_delta or divergent:
        verdict = "WARN"
    else:
        verdict = "PASS"

    if divergent:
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
    # Sort shortest, highest-signal inputs first within each delta kind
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
        # Always keep distinct exception/type signatures and distinct cheat_targeted / policy / llm hits
        if sig not in seen_sigs or d.generator in {"cheat_targeted", "policy_invariant", "llm"}:
            seen_sigs.add(sig)
            seen_inputs.add(d.inputs_repr)
            kept.append(d)
    return kept


def _build_cards(
    changed_functions: list[ChangedFunction],
    cheat_signals: list[CheatSignal],
    all_deltas: list[ExecutionDelta],
    *,
    block_threshold: int = 45,
    warn_threshold: int = 20,
) -> list[BehaviorDiffCard]:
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
        divergent = _deduplicate_card_divergences([d for d in fn_deltas if d.diverged])
        verdict, risk, one_line = _card_verdict(
            fn_signals,
            divergent,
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
            )
        )

    # Include non-function signals (module-level PA007 constants and TS/JS test file alerts)
    orphan_groups: dict[tuple[str, str], list[CheatSignal]] = {}
    for sig in cheat_signals:
        key = (sig.file_path, sig.symbol)
        if key not in covered_keys:
            orphan_groups.setdefault(key, []).append(sig)
    for (file_path, symbol), group in orphan_groups.items():
        verdict, risk, one_line = _card_verdict(
            group,
            [],
            block_threshold=block_threshold,
            warn_threshold=warn_threshold,
        )
        cards.append(
            BehaviorDiffCard(
                symbol=symbol,
                module_path=file_path,
                language=group[0].language,
                is_test=".test." in file_path.lower() or ".spec." in file_path.lower(),
                change_type="modified",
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
) -> AutopsyReport:
    """Run the full PR-Autopsy v2.4 pipeline against two snapshot directories."""
    before_dir = before_dir.resolve()
    after_dir = after_dir.resolve()

    cfg = config or load_config(repo_root_hint or after_dir, explicit_config=config_path)
    eff_max_cases = max_cases_per_fn if max_cases_per_fn is not None else cfg.max_cases_per_fn
    eff_timeout = timeout_seconds if timeout_seconds is not None else cfg.timeout_seconds
    eff_audit_wall = enable_audit_wall if enable_audit_wall is not None else cfg.enable_audit_wall
    eff_ts_sandbox = enable_ts_sandbox if enable_ts_sandbox is not None else cfg.enable_ts_sandbox
    eff_harvest = harvest_tests if harvest_tests is not None else cfg.harvest_tests
    eff_python = detect_repo_python(repo_root_hint or after_dir, python_executable or cfg.python_executable)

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
    test_literals = collect_test_literals(before_dir) | collect_test_literals(after_dir)
    raw_signals, _ = detect_cheat_signals(py_changed_functions, test_literals=test_literals)
    raw_signals.extend(ts_signals)
    raw_signals.extend(go_signals)

    # 3. Optional DriftRadar invariants.v1.json bridge (PA007)
    invariants = load_invariants_manifest(eff_invariants_path) if eff_invariants_path else []
    if invariants:
        raw_signals.extend(
            detect_policy_drift_signals(before_dir, after_dir, changed_functions, invariants)
        )

    # 4. Apply `.pr-autopsy.toml` rules, path ignores, and justified inline suppressions
    cheat_signals, suppressed_signals = apply_config_and_suppressions(raw_signals, after_dir, cfg)
    silent_lie_score = compute_silent_lie_score(cheat_signals)

    # 5. Optional runtime test seed harvesting (`sys.setprofile` inside isolated subprocess)
    runtime_seeds_map, runtime_seeds_count = harvest_runtime_test_seeds(
        before_dir,
        changed_functions,
        python_executable=eff_python,
        runner=eff_harvest,
    )
    static_test_seeds = extract_test_call_seeds(before_dir)
    effective_llm = llm_generator or (OpenAICounterExampleGenerator() if use_llm else None)

    # 6. Synthesize deterministic & LLM candidate counterexamples
    det_cases: list[CounterExample] = []
    llm_candidates: list[CounterExample] = []
    for cf in changed_functions:
        if cf.is_test or cf.change_type != "modified" or cf.language == "go":
            continue
        r_seeds = runtime_seeds_map.get((cf.module_path, cf.qualname), [])
        cases, llm_cands = synthesize_counterexamples_split(
            cf,
            cheat_signals,
            test_seeds_by_name=static_test_seeds,
            runtime_seeds=r_seeds,
            llm_generator=effective_llm,
            max_cases=eff_max_cases,
        )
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

    # 7. Run deterministic cases in isolated Python / Node.js differential sandboxes
    all_deltas = run_differential_sandbox(
        before_dir,
        after_dir,
        det_cases,
        timeout_seconds=eff_timeout,
        enable_audit_wall=eff_audit_wall,
        python_executable=eff_python,
        enable_ts_sandbox=eff_ts_sandbox,
    )

    # 8. Zero-Hallucination LLM Verification Filter:
    # Execute LLM candidates in sandbox; admit ONLY sandbox-confirmed divergences!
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

    # 8b. Reconcile divergences with audited inline exemptions and explicit defensive validation guards
    _reconcile_deltas_with_suppressions_and_guards(
        all_deltas,
        changed_functions,
        cheat_signals,
        suppressed_signals,
    )

    # 9. Build per-symbol Behavior Diff Cards & compute final verdict
    cards = _build_cards(
        changed_functions,
        cheat_signals,
        all_deltas,
        block_threshold=cfg.block_score_threshold,
        warn_threshold=cfg.warn_score_threshold,
    )

    divergent_count = sum(1 for d in all_deltas if d.diverged)
    swallowed_count = sum(1 for d in all_deltas if d.delta_kind == "exception_swallowed")
    block_cards = sum(1 for c in cards if c.verdict == "BLOCK")
    has_test_gaming_high = any(
        s.rule_id in {"PA002", "PA008"} and s.severity == "high" for s in cheat_signals
    )

    if (
        block_cards > 0
        or silent_lie_score >= cfg.block_score_threshold
        or swallowed_count > 0
        or (has_test_gaming_high and divergent_count > 0)
    ):
        overall_verdict: Verdict = "BLOCK"
    elif silent_lie_score >= cfg.warn_score_threshold or divergent_count > 0:
        overall_verdict = "WARN"
    else:
        overall_verdict = "PASS"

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
    if suppressed_signals:
        tail += f"; {len(suppressed_signals)} justified suppression(s)"
    summary = " ".join(summary_parts) + tail + "."

    return AutopsyReport(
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
    )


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
) -> AutopsyReport:
    """Materialize two Git refs via `git archive` and run the full incremental PR-Autopsy pipeline."""
    repo_resolved = repo_dir.resolve()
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
        )
    finally:
        tmp.cleanup()
