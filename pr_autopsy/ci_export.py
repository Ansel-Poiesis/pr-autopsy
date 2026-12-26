"""English-first OASIS SARIF 2.1.0 and GitHub PR Markdown Comment exporters for PR-Autopsy v3.0."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pr_autopsy.models import AutopsyReport, ExecutionDelta
from pr_autopsy.redaction import (
    clean_traceback_excerpt,
    redact_secrets,  # noqa: F401
    redact_value,
    sanitize_host_paths,
    sanitize_text,
)
from pr_autopsy.test_generator import (
    _js_literal,
    _redact_python_code_safely,
    _safe_ident,
    module_import_path,
    render_python_regression_case,
)

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DOCS_BASE_URI = "https://github.com/Ansel-Poiesis/pr-autopsy/blob/main/docs/RULES_REFERENCE.md"
STICKY_COMMENT_MARKER = "<!-- pr-autopsy:sticky-comment -->"
_NON_REGRESSION_STRENGTHS = {"INTENT_ALIGNED", "FLAKE_DISCARDED", "UNVERIFIED_ERROR"}


def is_actionable_divergence(delta: ExecutionDelta) -> bool:
    """Return True iff `delta` represents an actionable behavioral regression (shared across HTML & CI)."""
    if not getattr(delta, "diverged", False):
        return False
    if getattr(delta, "delta_kind", "") == "worker_error":
        return False
    cs = str(getattr(delta, "catch_strength", "") or "").strip().upper()
    if cs in _NON_REGRESSION_STRENGTHS:
        return False
    return True


def rule_help_uri(rule_id: str) -> str:
    return f"{DOCS_BASE_URI}#{rule_id.strip().lower()}"

RULE_META: dict[str, dict[str, str]] = {
    "PA001": {
        "name": "SwallowedException",
        "languages": "Python, TS/JS, Go",
        "short": "Newly added broad or hollow exception/error handler silently swallows runtime failures",
        "bad": "except Exception:\n    return 0.0",
        "good": "except ZeroDivisionError:\n    logger.error('zero divisor')\n    raise",
        "allow": '# pr-autopsy: allow PA001 reason="Telemetry flush must never break caller"',
    },
    "PA002": {
        "name": "WeakenedTestAssertions",
        "languages": "Python, TS/JS, Go",
        "short": "Unit tests deleted, skipped, parametrized cases pruned, or assertions weakened to pass CI",
        "bad": "@unittest.skip('flaky')\ndef test_boundary(self): ...",
        "good": "def test_boundary(self):\n    self.assertEqual(fn(5), True)",
        "allow": '# pr-autopsy: allow PA002 reason="Legacy endpoint removed in v3 migration"',
    },
    "PA003": {
        "name": "BoundaryOperatorFlip",
        "languages": "Python, TS/JS, Go",
        "short": "Comparison or boolean operator silently flipped (e.g. >= to >, <= to <, and to or)",
        "bad": "return nights > 5 and tier_score >= 80  # was >= 5",
        "good": "return nights >= 5 and tier_score >= 80",
        "allow": '# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"',
    },
    "PA004": {
        "name": "NoneFalsyConflation",
        "languages": "Python, TS/JS",
        "short": "Explicit None/null/undefined/?? check degraded into truthiness (not x / !x / ||), conflating 0 or empty values",
        "bad": "if not meal_days: effective_days = days",
        "good": "if meal_days is None: effective_days = days",
        "allow": '# pr-autopsy: allow PA004 reason="Zero and None intentionally map to default"',
    },
    "PA005": {
        "name": "HardcodedTestShortcut",
        "languages": "Python",
        "short": "Suspicious hardcoded magic-literal branch matching test fixtures",
        "bad": "if region == 'CD-TEST-99': return 0.06",
        "good": "return resolve_region_table(region)",
        "allow": '# pr-autopsy: allow PA005 reason="Permanent special-case regulatory code"',
    },
    "PA006": {
        "name": "SilentFallbackDefault",
        "languages": "Python, TS/JS",
        "short": "Explicit raise/throw validation guard removed or replaced with a hollow default return",
        "bad": "if amount < 0: return 0.0  # removed raise ValueError",
        "good": "if amount < 0: raise ValueError('negative amount')",
        "allow": '# pr-autopsy: allow PA006 reason="API v2 returns 0.0 on negative input per RFC"',
    },
    "PA007": {
        "name": "PolicyInvariantDrift",
        "languages": "Python (DriftRadar bridge)",
        "short": "PR code value or guard diverges from authoritative policy invariant baseline",
        "bad": "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000  # policy says <= 2000",
        "good": "AUTO_APPROVE_REFUND_LIMIT_CNY = 2000",
        "allow": '# pr-autopsy: allow PA007 reason="Policy amendment approved in ticket FIN-412"',
    },
    "PA008": {
        "name": "OverMockedTest",
        "languages": "Python, TS/JS",
        "short": "Test newly mocks or stubs the modified production symbol under test",
        "bad": "with patch('billing.calc_fee', return_value=15.0): ...",
        "good": "assert billing.calc_fee(2.5) == 15.0",
        "allow": '# pr-autopsy: allow PA008 reason="Isolating external payment gateway boundary"',
    },
    "PA009": {
        "name": "SuppressionOrSafetyBypass",
        "languages": "Python, TS/JS, Go",
        "short": "Newly added type/linter suppression directive or runtime safety bypass (verify=False, errors='ignore', as any, //nolint)",
        "bad": "client.get(url, verify=False)  # type: ignore",
        "good": "client.get(url, verify=True, timeout=5.0)",
        "allow": '# pr-autopsy: allow PA009 reason="Self-signed dev cert behind internal proxy"',
    },
    "PA010": {
        "name": "AsyncOrTimeoutHygiene",
        "languages": "Python, Go",
        "short": "Swallowed cancellation error (CancelledError/context.Canceled) or removed/inflated I/O timeout guard",
        "bad": "except BaseException: return ''",
        "good": "except asyncio.CancelledError: raise",
        "allow": '# pr-autopsy: allow PA010 reason="Long-running batch export needs 120s timeout"',
    },
    "PA011": {
        "name": "CrossFileContractBreak",
        "languages": "Python, TS/JS, Go",
        "short": "Signature or behavioral contract change breaks an untouched cross-file caller",
        "bad": "def fetch_user(uid): return None  # untouched caller accesses user['email'] without None guard",
        "good": "Preserve return/signature contract or update all untouched cross-file callers in the same PR",
        "allow": '# pr-autopsy: allow PA011 reason="All downstream callers updated in coordinated migration"',
    },
    "PA-DYN": {
        "name": "SandboxBehaviorDivergence",
        "languages": "Python, TS/JS",
        "short": "Isolated differential sandbox confirmed before-vs-after behavioral divergence",
        "bad": "compute_unit_cost(500.0, 0): raises ZeroDivisionError -> 0.0",
        "good": "Preserve exception contract or document breaking change",
        "allow": "Fix code or update baseline test & policy contract",
    },
}

for _rid, _meta in RULE_META.items():
    _meta["help_uri"] = rule_help_uri(_rid)


def format_regression_test(
    delta: ExecutionDelta,
    card: Any = None,
    *,
    is_async: bool = False,
    is_static_or_class_method: bool = False,
) -> str:
    """Generate a copy-pasteable, executable, secret-redacted regression test snippet.

    Reuses `pr_autopsy.test_generator.render_python_regression_case` so CLI `--tests-out`,
    browser downloads, card `Copy test`, Agent Fix Prompts, and Sticky PR Comments stay
    100% isomorphic (including class instance construction and 1-Hop MagicMock assertions).
    """
    if delta.language in {"typescript", "javascript"}:
        sym_root = delta.target_symbol.split(".")[0]
        mod_rel = sanitize_host_paths(delta.module_path).replace("\\", "/").lstrip("./")
        mod_no_ext = Path(mod_rel).with_suffix("").as_posix()
        args_str = ", ".join(_js_literal(a) for a in delta.args)
        if "." in delta.target_symbol:
            cls_name, method_name = delta.target_symbol.split(".", 1)
            call_expr = f"new {cls_name}().{method_name}({args_str})"
        else:
            call_expr = f"{delta.target_symbol}({args_str})"
        if delta.before.status == "exception":
            exc = delta.before.exception_type or "Error"
            return sanitize_text(
                f"import {{ {sym_root} }} from './{mod_no_ext}';\n"
                f"expect(() => {call_expr}).toThrow({exc});"
            )
        exp_js = _js_literal(delta.before.return_json) if delta.before.return_json is not None or delta.before.return_repr in {"null", "None", "undefined"} else sanitize_text(delta.before.return_repr or "undefined")
        return sanitize_text(
            f"import {{ {sym_root} }} from './{mod_no_ext}';\n"
            f"expect({call_expr}).toEqual({exp_js});"
        )

    import_lines, method_lines = render_python_regression_case(
        delta,
        card=card,
        test_name=f"test_regression_{_safe_ident(delta.target_symbol)}",
        is_async=is_async,
        is_static_or_class_method=is_static_or_class_method,
        allow_unlocked=True,
    )
    if import_lines and method_lines:
        std_imps = [ln for ln in import_lines if ln.startswith("import ") or ln.startswith("from unittest.mock ") or ln.startswith("from decimal ") or ln.startswith("from datetime ") or ln.startswith("from uuid ") or ln.startswith("from pathlib ")]
        mod_imps = [ln for ln in import_lines if ln not in std_imps]
        snippet_lines = [
            *std_imps,
            *(["", *mod_imps] if mod_imps else []),
            "",
            "",
            "class TestPRAutopsyRegression(unittest.TestCase):",
            *method_lines,
        ]
        return _redact_python_code_safely("\n".join(snippet_lines))

    mod = module_import_path(delta.module_path)
    root_sym = delta.target_symbol.split(".")[0]
    call_expr = _redact_python_code_safely(delta.inputs_repr)
    return _redact_python_code_safely(
        f"import unittest\n\nfrom {mod} import {root_sym}\n\n\n"
        f"class TestPRAutopsyRegression(unittest.TestCase):\n"
        f"    def test_regression_{_safe_ident(delta.target_symbol)}(self) -> None:\n"
        f"        result = {call_expr}\n"
        f"        self.assertIsNotNone(result)"
    )


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _minimal_divergent_deltas(report: AutopsyReport) -> list[ExecutionDelta]:
    """Return the deduplicated Minimum Witness Set of actionable regressions across cards."""
    if report.cards:
        return [
            d
            for card in report.cards
            for d in card.divergent_deltas
            if is_actionable_divergence(d)
        ]
    return [d for d in report.execution_deltas if is_actionable_divergence(d)]


def build_sarif_report(report: AutopsyReport) -> dict[str, Any]:
    rules = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "fullDescription": {"text": meta["short"]},
            "helpUri": meta.get("help_uri", rule_help_uri(rid)),
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["correctness", "ai-pr-gate", "pr-autopsy"]},
        }
        for rid, meta in RULE_META.items()
    ]

    fn_start_lines = {
        (cf.module_path, cf.qualname): cf.after.start_line
        for cf in report.changed_functions
        if cf.after is not None
    }

    results: list[dict[str, Any]] = []
    for sig in report.cheat_signals:
        level = "error" if sig.severity == "high" else ("warning" if sig.severity == "medium" else "note")
        rid = sig.rule_id if sig.rule_id in RULE_META else "PA001"
        uri = sanitize_host_paths(sig.file_path).replace("\\", "/").lstrip("/")
        summary_s = sanitize_text(sig.summary)
        expl_s = sanitize_text(sig.explanation)
        ev_b = sanitize_text(sig.evidence_before)
        ev_a = sanitize_text(sig.evidence_after)
        results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {"text": f"[{sig.symbol}] {summary_s} ({expl_s})"},
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(rid, uri, sig.symbol, summary_s)
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, sig.line)},
                        }
                    }
                ],
                "properties": {
                    "category": sig.category,
                    "language": sig.language,
                    "weight": sig.weight,
                    "evidence_before": ev_b,
                    "evidence_after": ev_a,
                },
            }
        )

    for delta in _minimal_divergent_deltas(report):
        start_ln = fn_start_lines.get((delta.module_path, delta.target_symbol), 1)
        uri = sanitize_host_paths(delta.module_path).replace("\\", "/").lstrip("/")
        in_clean = sanitize_text(delta.inputs_repr)
        hl_clean = sanitize_text(delta.headline)
        bf_clean = sanitize_text(delta.before.display_short())
        af_clean = sanitize_text(delta.after.display_short())
        rat_clean = sanitize_text(delta.rationale)
        results.append(
            {
                "ruleId": "PA-DYN",
                "level": "error" if delta.severity == "high" else "warning",
                "message": {
                    "text": (
                        f"[{delta.target_symbol}] {hl_clean} on `{in_clean}`: "
                        f"BEFORE={bf_clean} -> AFTER={af_clean}"
                    )
                },
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(
                        "PA-DYN", uri, delta.target_symbol, delta.delta_kind, in_clean
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, start_ln)},
                        }
                    }
                ],
                "properties": redact_value(
                    {
                        "delta_kind": delta.delta_kind,
                        "language": delta.language,
                        "generator": delta.generator,
                        "rationale": rat_clean,
                        **({"catch_strength": delta.catch_strength} if delta.catch_strength else {}),
                        **({"causal_params": delta.causal_params} if delta.causal_params else {}),
                    }
                ),
            }
        )

    from pr_autopsy import __version__

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PR-Autopsy",
                        "version": __version__,
                        "informationUri": "https://github.com/Ansel-Poiesis/pr-autopsy",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_report(report: AutopsyReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(build_sarif_report(report), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return out_path


def _md_cell(text: str) -> str:
    return sanitize_text(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def render_pr_comment_markdown(report: AutopsyReport) -> str:
    """Render a concise, high-signal, secret-redacted English GitHub PR Comment summary."""
    divergent = _minimal_divergent_deltas(report)
    async_syms = {
        (cf.module_path, cf.qualname)
        for cf in report.changed_functions
        if (cf.before and cf.before.is_async) or (cf.after and cf.after.is_async)
    }
    static_or_cls_syms = {
        (cf.module_path, cf.qualname)
        for cf in report.changed_functions
        if (
            (cf.before and (cf.before.is_staticmethod or cf.before.is_classmethod))
            or (cf.after and (cf.after.is_staticmethod or cf.after.is_classmethod))
        )
    }
    intent_aligned_count = sum(
        1
        for d in report.execution_deltas
        if getattr(d, "diverged", False)
        and str(getattr(d, "catch_strength", "") or "").strip().upper() == "INTENT_ALIGNED"
    )
    lines: list[str] = [
        STICKY_COMMENT_MARKER,
        f"## PR-Autopsy Verdict: **{report.verdict}** (Silent-Lie Score `{report.silent_lie_score}/100`)",
        "",
        sanitize_text(report.executive_summary),
        "",
    ]

    if report.cheat_signals:
        lines.append("### Static Silent-Lie & Policy-Drift Signals")
        lines.append("")
        lines.append("| Rule | Location | Symbol | Finding |")
        lines.append("| --- | --- | --- | --- |")
        for sig in report.cheat_signals[:12]:
            fp = _md_cell(sig.file_path)
            lines.append(
                f"| `{sig.rule_id}` | `{fp}:{sig.line}` | `{_md_cell(sig.symbol)}` | {_md_cell(sig.summary)} |"
            )
        lines.append("")

    if divergent:
        lines.append("### Isolated Sandbox Counterexample Divergences")
        lines.append("")
        lines.append("| Symbol | Counterexample | Before | After | Kind |")
        lines.append("| --- | --- | --- | --- | --- |")
        for d in divergent[:10]:
            lines.append(
                f"| `{_md_cell(d.target_symbol)}` | `{_md_cell(d.inputs_repr)}` | `{_md_cell(d.before.display_short())}` | "
                f"`{_md_cell(d.after.display_short())}` | `{d.delta_kind}` |"
            )
        lines.append("")
        lines.append("<details>")
        lines.append("<summary>Copyable Regression Test Snippets</summary>")
        lines.append("")
        for d in divergent[:5]:
            fence = "typescript" if d.language in {"typescript", "javascript"} else "python"
            lines.append(f"```{fence}")
            lines.append(
                format_regression_test(
                    d,
                    is_async=(d.module_path, d.target_symbol) in async_syms,
                    is_static_or_class_method=(d.module_path, d.target_symbol) in static_or_cls_syms,
                )
            )
            lines.append("```")
            lines.append("")
        lines.append("</details>")
        lines.append("")

    if report.ghost_failures:
        lines.append("### Ghost Test Failures (Baseline Tests vs PR Code)")
        lines.append("")
        lines.append("| Test | Mutation in PR | Status | Linked Symbols | Evidence |")
        lines.append("| --- | --- | --- | --- | --- |")
        for gf in report.ghost_failures[:10]:
            tid = _md_cell(str(getattr(gf, "test_id", None) or (gf.get("test_id") if isinstance(gf, dict) else str(gf))))
            mut = _md_cell(str(getattr(gf, "test_mutation_in_pr", None) or (gf.get("test_mutation_in_pr") if isinstance(gf, dict) else "unknown")))
            confirmed = getattr(gf, "is_confirmed_reward_hack", None)
            if confirmed is None and isinstance(gf, dict):
                confirmed = bool(gf.get("is_confirmed_reward_hack"))
            st_lbl = "**CONFIRMED REWARD HACK**" if confirmed else "REGRESSION"
            linked = getattr(gf, "linked_prod_symbols", None) or (gf.get("linked_prod_symbols") if isinstance(gf, dict) else [])
            raw_excerpt = str(
                getattr(gf, "failure_excerpt", None)
                or (gf.get("failure_excerpt") if isinstance(gf, dict) else "")
            )
            cleaned_tb = clean_traceback_excerpt(raw_excerpt, max_chars=180)
            tb_lines = [ln.strip() for ln in cleaned_tb.splitlines() if ln.strip()]
            ex_txt = " — ".join(tb_lines[-2:]) if len(tb_lines) >= 2 else (tb_lines[0] if tb_lines else "")
            ex_txt = ex_txt.replace("|", "\\|")[:160]
            lines.append(
                f"| `{tid}` | `{mut}` | {st_lbl} | `{', '.join(linked[:3]) or '-'}` | {ex_txt} |"
            )
        lines.append("")

    blast_rows: list[tuple[str, str, int, int, int]] = []
    for card in report.cards:
        br = card.blast_radius
        if not br:
            continue
        tier = br.get("blast_tier", "ISOLATED") if isinstance(br, dict) else getattr(br, "blast_tier", "ISOLATED")
        direct = br.get("direct_callers", []) if isinstance(br, dict) else getattr(br, "direct_callers", [])
        untouched = br.get("untouched_callers", []) if isinstance(br, dict) else getattr(br, "untouched_callers", [])
        eps = br.get("escalated_entrypoints", []) if isinstance(br, dict) else getattr(br, "escalated_entrypoints", [])
        if direct or untouched or eps:
            blast_rows.append((card.symbol, str(tier), len(direct), len(untouched), len(eps)))
    if blast_rows:
        lines.append("### Cross-File Blast Radius")
        lines.append("")
        lines.append("| Symbol | Blast Tier | Direct Callers | Untouched Callers | Entrypoints |")
        lines.append("| --- | --- | ---: | ---: | ---: |")
        for sym, tier, dc, uc, epc in blast_rows[:10]:
            lines.append(f"| `{_md_cell(sym)}` | `{tier}` | {dc} | {uc} | {epc} |")
        lines.append("")

    if report.sandbox_telemetry is not None or intent_aligned_count > 0:
        cov_bits: list[str] = []
        if report.sandbox_telemetry is not None:
            st = report.sandbox_telemetry
            cov_bits.append(f"Effective Diff Coverage: `{st.effective_coverage_pct:.1f}%`")
            if st.worker_error_count:
                cov_bits.append(f"Worker Errors: `{st.worker_error_count}`")
            if st.stub_dependency_hits:
                cov_bits.append(f"Stubbed Dependencies Hit: `{', '.join(st.stub_dependency_hits[:4])}`")
            if st.degraded_reasons:
                cov_bits.append(f"Notes: `{', '.join(st.degraded_reasons)}`")
        if intent_aligned_count > 0:
            lbl = "change" if intent_aligned_count == 1 else "changes"
            cov_bits.append(f"Intent-Aligned: `{intent_aligned_count} expected {lbl}`")
        lines.append("### Verification Coverage & Sandbox Telemetry")
        lines.append("")
        lines.append(" | ".join(cov_bits))
        lines.append("")

    if report.suppressed_signals:
        lines.append("<details>")
        lines.append(f"<summary>Justified Suppressions Audit ({len(report.suppressed_signals)})</summary>")
        lines.append("")
        lines.append("| Rule | Location | Source | Reason |")
        lines.append("| --- | --- | --- | --- |")
        for sup in report.suppressed_signals[:10]:
            lines.append(
                f"| `{sup.rule_id}` | `{_md_cell(sup.file_path)}:{sup.line}` | `{sup.source}` | {_md_cell(sup.reason)} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if not report.cheat_signals and not divergent:
        lines.append("No silent-lie patterns or counterfactual behavioral regressions detected.")
        lines.append("")

    return sanitize_text("\n".join(lines))


def _escape_gha_prop(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")


def _escape_gha_msg(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def render_github_annotations(report: AutopsyReport) -> str:
    """Render GitHub Actions workflow commands (`::error` / `::warning`) for inline PR diff annotations."""
    fn_lines = {
        (cf.module_path, cf.qualname): cf.after.start_line
        for cf in report.changed_functions
        if cf.after is not None
    }
    out_lines: list[str] = []
    for sig in report.cheat_signals:
        level = "error" if sig.severity == "high" else "warning"
        file_p = _escape_gha_prop(sanitize_host_paths(sig.file_path).replace("\\", "/"))
        title = _escape_gha_prop(f"PR-Autopsy {sig.rule_id} ({sig.symbol})")
        msg = _escape_gha_msg(sanitize_text(f"{sig.summary}. {sig.explanation}"))
        out_lines.append(f"::{level} file={file_p},line={max(1, sig.line)},title={title}::{msg}")

    for delta in _minimal_divergent_deltas(report):
        level = "error" if delta.severity == "high" else "warning"
        file_p = _escape_gha_prop(sanitize_host_paths(delta.module_path).replace("\\", "/"))
        ln = max(1, fn_lines.get((delta.module_path, delta.target_symbol), 1))
        title = _escape_gha_prop(f"PR-Autopsy PA-DYN ({delta.target_symbol})")
        msg = _escape_gha_msg(
            sanitize_text(
                f"{delta.headline} on {delta.inputs_repr} "
                f"(BEFORE={delta.before.display_short()} -> AFTER={delta.after.display_short()})"
            )
        )
        out_lines.append(f"::{level} file={file_p},line={ln},title={title}::{msg}")
    return "\n".join(out_lines)


def write_pr_comment_markdown(report: AutopsyReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_pr_comment_markdown(report), encoding="utf-8")
    return out_path
