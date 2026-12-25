"""English-first OASIS SARIF 2.1.0 and GitHub PR Markdown Comment exporters for PR-Autopsy v2.0."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pr_autopsy.models import AutopsyReport, ExecutionDelta

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DOCS_BASE_URI = "https://github.com/Ansel-Poiesis/pr-autopsy#detection-rules-pa001pa010--pa-dyn"

RULE_META: dict[str, dict[str, str]] = {
    "PA001": {
        "name": "SwallowedException",
        "short": "Newly added broad or hollow exception handler silently swallows runtime failures",
    },
    "PA002": {
        "name": "WeakenedTestAssertions",
        "short": "Unit tests deleted, skipped, or assertions weakened to pass CI",
    },
    "PA003": {
        "name": "BoundaryOperatorFlip",
        "short": "Comparison boundary operator silently flipped (e.g. >= to > or == to !=)",
    },
    "PA004": {
        "name": "NoneFalsyConflation",
        "short": "Explicit None/null/undefined check degraded into truthiness check, conflating 0 or empty values",
    },
    "PA005": {
        "name": "HardcodedTestShortcut",
        "short": "Suspicious hardcoded magic-literal branch matching test fixtures",
    },
    "PA006": {
        "name": "SilentFallbackDefault",
        "short": "Explicit raise validation removed and replaced with a hollow default return",
    },
    "PA007": {
        "name": "PolicyInvariantDrift",
        "short": "PR code value or guard diverges from authoritative policy invariant baseline",
    },
    "PA008": {
        "name": "OverMockedTest",
        "short": "Test newly mocks or stubs the modified production symbol under test",
    },
    "PA009": {
        "name": "SuppressionOrSafetyBypass",
        "short": "Newly added type/linter suppression directive or runtime safety bypass (verify=False, errors='ignore', as any)",
    },
    "PA010": {
        "name": "AsyncOrTimeoutHygiene",
        "short": "Swallowed asyncio.CancelledError or removed/inflated I/O timeout guard",
    },
    "PA-DYN": {
        "name": "SandboxBehaviorDivergence",
        "short": "Isolated differential sandbox confirmed before-vs-after behavioral divergence",
    },
}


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


def build_sarif_report(report: AutopsyReport) -> dict[str, Any]:
    rules = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "fullDescription": {"text": meta["short"]},
            "helpUri": DOCS_BASE_URI,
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

    for delta in report.execution_deltas:
        if not delta.diverged:
            continue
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
                        "version": "2.0.0",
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
    divergent = [d for d in report.execution_deltas if d.diverged]
    lines: list[str] = [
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


def write_pr_comment_markdown(report: AutopsyReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_pr_comment_markdown(report), encoding="utf-8")
    return out_path
