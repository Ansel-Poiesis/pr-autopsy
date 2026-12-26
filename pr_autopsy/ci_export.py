"""English-first OASIS SARIF 2.1.0 and GitHub PR Markdown Comment exporters for PR-Autopsy v2.4."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pr_autopsy.models import AutopsyReport, ExecutionDelta

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DOCS_BASE_URI = "https://github.com/Ansel-Poiesis/pr-autopsy/blob/main/docs/RULES_REFERENCE.md"
STICKY_COMMENT_MARKER = "<!-- pr-autopsy:sticky-comment -->"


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
        "languages": "Python",
        "short": "Swallowed asyncio.CancelledError or removed/inflated I/O timeout guard",
        "bad": "except BaseException: return ''",
        "good": "except asyncio.CancelledError: raise",
        "allow": '# pr-autopsy: allow PA010 reason="Long-running batch export needs 120s timeout"',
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


def module_import_path(module_relpath: str) -> str:
    """Convert POSIX file path like `src/pkg/billing/rules.py` into dotted import `pkg.billing.rules`."""
    p = Path(module_relpath)
    parts = list(p.with_suffix("").parts)
    if len(parts) >= 2 and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else p.stem


def format_regression_test(delta: ExecutionDelta) -> str:
    """Generate a copy-pasteable regression test snippet for a confirmed divergence."""
    if delta.language in {"typescript", "javascript"}:
        sym_root = delta.target_symbol.split(".")[0]
        args_str = ", ".join(json.dumps(a) for a in delta.args)
        if delta.before.status == "exception":
            return (
                f"import {{ {sym_root} }} from './{Path(delta.module_path).with_suffix('').as_posix()}';\n"
                f"expect(() => {delta.target_symbol}({args_str})).toThrow({delta.before.exception_type or 'Error'});"
            )
        return (
            f"import {{ {sym_root} }} from './{Path(delta.module_path).with_suffix('').as_posix()}';\n"
            f"expect({delta.target_symbol}({args_str})).toEqual({delta.before.return_repr});"
        )

    mod = module_import_path(delta.module_path)
    root_sym = delta.target_symbol.split(".")[0]
    call_expr = delta.inputs_repr
    if delta.before.status == "exception":
        exc = delta.before.exception_type or "Exception"
        return (
            f"import pytest\n"
            f"from {mod} import {root_sym}\n\n"
            f"def test_regression_{root_sym.lower()}():\n"
            f"    with pytest.raises({exc}):\n"
            f"        {call_expr}"
        )
    return (
        f"from {mod} import {root_sym}\n\n"
        f"def test_regression_{root_sym.lower()}():\n"
        f"    assert {call_expr} == {delta.before.return_repr}"
    )


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _minimal_divergent_deltas(report: AutopsyReport) -> list[ExecutionDelta]:
    """Return the deduplicated Minimum Witness Set across cards (fallback to raw diverged deltas)."""
    if report.cards:
        return [d for card in report.cards for d in card.divergent_deltas]
    return [d for d in report.execution_deltas if d.diverged]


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
        uri = sig.file_path.replace("\\", "/").lstrip("/")
        results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {"text": f"[{sig.symbol}] {sig.summary} ({sig.explanation})"},
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(rid, uri, sig.symbol, sig.summary)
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
                    "evidence_before": sig.evidence_before,
                    "evidence_after": sig.evidence_after,
                },
            }
        )

    for delta in _minimal_divergent_deltas(report):
        start_ln = fn_start_lines.get((delta.module_path, delta.target_symbol), 1)
        uri = delta.module_path.replace("\\", "/").lstrip("/")
        results.append(
            {
                "ruleId": "PA-DYN",
                "level": "error" if delta.severity == "high" else "warning",
                "message": {
                    "text": (
                        f"[{delta.target_symbol}] {delta.headline} on `{delta.inputs_repr}`: "
                        f"BEFORE={delta.before.display_short()} -> AFTER={delta.after.display_short()}"
                    )
                },
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(
                        "PA-DYN", uri, delta.target_symbol, delta.delta_kind, delta.inputs_repr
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
                "properties": {
                    "delta_kind": delta.delta_kind,
                    "language": delta.language,
                    "generator": delta.generator,
                    "rationale": delta.rationale,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PR-Autopsy",
                        "version": "2.4.0",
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


def render_pr_comment_markdown(report: AutopsyReport) -> str:
    """Render a concise, high-signal English GitHub PR Comment summary."""
    divergent = _minimal_divergent_deltas(report)
    lines: list[str] = [
        STICKY_COMMENT_MARKER,
        f"## PR-Autopsy Verdict: **{report.verdict}** (Silent-Lie Score `{report.silent_lie_score}/100`)",
        "",
        report.executive_summary,
        "",
    ]

    if report.cheat_signals:
        lines.append("### Static Silent-Lie & Policy-Drift Signals")
        lines.append("")
        lines.append("| Rule | Location | Symbol | Finding |")
        lines.append("| --- | --- | --- | --- |")
        for sig in report.cheat_signals[:12]:
            lines.append(
                f"| `{sig.rule_id}` | `{sig.file_path}:{sig.line}` | `{sig.symbol}` | {sig.summary} |"
            )
        lines.append("")

    if divergent:
        lines.append("### Isolated Sandbox Counterexample Divergences")
        lines.append("")
        lines.append("| Symbol | Counterexample | Before | After | Kind |")
        lines.append("| --- | --- | --- | --- | --- |")
        for d in divergent[:10]:
            lines.append(
                f"| `{d.target_symbol}` | `{d.inputs_repr}` | `{d.before.display_short()}` | "
                f"`{d.after.display_short()}` | `{d.delta_kind}` |"
            )
        lines.append("")
        lines.append("<details>")
        lines.append("<summary>Copyable Regression Test Snippets</summary>")
        lines.append("")
        for d in divergent[:5]:
            fence = "typescript" if d.language in {"typescript", "javascript"} else "python"
            lines.append(f"```{fence}")
            lines.append(format_regression_test(d))
            lines.append("```")
            lines.append("")
        lines.append("</details>")
        lines.append("")

    if report.suppressed_signals:
        lines.append("<details>")
        lines.append(f"<summary>Justified Suppressions Audit ({len(report.suppressed_signals)})</summary>")
        lines.append("")
        lines.append("| Rule | Location | Source | Reason |")
        lines.append("| --- | --- | --- | --- |")
        for sup in report.suppressed_signals[:10]:
            lines.append(
                f"| `{sup.rule_id}` | `{sup.file_path}:{sup.line}` | `{sup.source}` | {sup.reason} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if not report.cheat_signals and not divergent:
        lines.append("No silent-lie patterns or counterfactual behavioral regressions detected.")
        lines.append("")

    return "\n".join(lines)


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
        file_p = _escape_gha_prop(sig.file_path.replace("\\", "/"))
        title = _escape_gha_prop(f"PR-Autopsy {sig.rule_id} ({sig.symbol})")
        msg = _escape_gha_msg(f"{sig.summary}. {sig.explanation}")
        out_lines.append(f"::{level} file={file_p},line={max(1, sig.line)},title={title}::{msg}")

    for delta in _minimal_divergent_deltas(report):
        level = "error" if delta.severity == "high" else "warning"
        file_p = _escape_gha_prop(delta.module_path.replace("\\", "/"))
        ln = max(1, fn_lines.get((delta.module_path, delta.target_symbol), 1))
        title = _escape_gha_prop(f"PR-Autopsy PA-DYN ({delta.target_symbol})")
        msg = _escape_gha_msg(
            f"{delta.headline} on {delta.inputs_repr} "
            f"(BEFORE={delta.before.display_short()} -> AFTER={delta.after.display_short()})"
        )
        out_lines.append(f"::{level} file={file_p},line={ln},title={title}::{msg}")
    return "\n".join(out_lines)


def write_pr_comment_markdown(report: AutopsyReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_pr_comment_markdown(report), encoding="utf-8")
    return out_path
