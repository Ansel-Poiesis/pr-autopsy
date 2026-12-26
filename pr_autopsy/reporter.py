"""Terminal (Rich), JSON, and single-file interactive English HTML '30-Second Behavior Diff Card' reporters."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pr_autopsy.ci_export import format_regression_test
from pr_autopsy.models import AutopsyReport, BehaviorDiffCard
from pr_autopsy.reporter_v3 import render_html_report_v3, write_html_report_v3
from pr_autopsy.test_generator import (
    generate_regression_test_module,
    generate_ts_regression_test_module,
)

_LARGE_PR_CARD_THRESHOLD = 25
_MAX_DIFF_CHARS_PER_CARD = 6000

_VERDICT_STYLES = {
    "BLOCK": "bold white on red3",
    "WARN": "bold black on yellow3",
    "PASS": "bold white on green4",
}

_DELTA_LABELS = {
    "exception_swallowed": "SWALLOWED EXCEPTION",
    "exception_introduced": "NEW CRASH",
    "return_type_changed": "TYPE DRIFT",
    "return_mismatch": "VALUE DIVERGED",
    "arg_mutation_diff": "ARG MUTATION",
    "state_mutation_diff": "STATE MUTATION",
    "effect_call_dropped": "EFFECT DROPPED",
    "effect_args_diverged": "EFFECT ARGS DRIFT",
    "effect_call_amplified": "EFFECT AMPLIFIED",
    "return_schema_extended": "SCHEMA EXTENDED",
    "exception_type_changed": "EXC TYPE CHANGED",
    "timeout": "TIMEOUT",
    "sandbox_blocked": "SIDE-EFFECT BLOCKED",
}

_LANG_BADGE = {
    "python": "PY",
    "typescript": "TS",
    "javascript": "JS",
    "go": "GO",
}


def render_terminal_report(report: AutopsyReport, console: Console | None = None) -> None:
    """Render a concise, high-signal English Rich autopsy report to the terminal."""
    out = console or Console()
    verdict_badge = Text(f" {report.verdict} ", style=_VERDICT_STYLES[report.verdict])
    diverged = [d for d in report.execution_deltas if d.diverged]

    header = Text()
    header.append_text(verdict_badge)
    header.append(f"  PR-Autopsy: {report.target_name}  ", style="bold")
    header.append(
        f"Silent-Lie Score {report.silent_lie_score}/100",
        style="bold red" if report.silent_lie_score >= 45 else "bold",
    )
    header.append(
        f"  |  AST Signals: {len(report.cheat_signals)}  |  Diverged Probes: {len(diverged)}/{len(report.execution_deltas)}"
    )
    if report.runtime_seeds_harvested:
        header.append(f"  |  Runtime Seeds: {report.runtime_seeds_harvested}", style="cyan")

    out.print(
        Panel(
            header,
            subtitle=report.executive_summary,
            border_style="red" if report.verdict == "BLOCK" else ("yellow" if report.verdict == "WARN" else "green"),
        )
    )

    if report.cheat_signals:
        sig_table = Table(title="Static AST Silent-Lie Signals", show_lines=True, expand=True)
        sig_table.add_column("Rule", style="bold red", width=6, no_wrap=True)
        sig_table.add_column("Symbol", style="bold", ratio=2)
        sig_table.add_column("Finding", ratio=2)
        sig_table.add_column("Before -> After Evidence", ratio=2, style="dim")

        for sig in report.cheat_signals:
            sig_table.add_row(
                sig.rule_id,
                f"{sig.symbol}\n[dim]{sig.file_path}:{sig.line}[/dim]",
                sig.summary,
                f"{sig.evidence_before}\n-> {sig.evidence_after}",
            )
        out.print(sig_table)

    if diverged:
        delta_table = Table(title="Counterfactual Sandbox Execution Divergences", show_lines=True, expand=True)
        delta_table.add_column("Kind", style="bold red", width=20, no_wrap=True)
        delta_table.add_column("Counterexample Input", style="bold cyan", ratio=2)
        delta_table.add_column("Before (Baseline)", style="green", ratio=1)
        delta_table.add_column("After (PR)", style="red", ratio=1)
        delta_table.add_column("Why Tested", style="dim", ratio=1)

        for d in diverged:
            label = _DELTA_LABELS.get(d.delta_kind, d.delta_kind.upper())
            delta_table.add_row(
                label,
                d.inputs_repr,
                d.before.display_short(),
                d.after.display_short(),
                d.rationale,
            )
        out.print(delta_table)

    if report.ghost_failures:
        ghost_table = Table(
            title="Ghost Test Transplant Failures (tests@before x code@after)",
            show_lines=True,
            expand=True,
        )
        ghost_table.add_column("Test", style="bold red", ratio=2)
        ghost_table.add_column("Mutation", style="bold yellow", width=12, no_wrap=True)
        ghost_table.add_column("Verdict", style="bold", width=22, no_wrap=True)
        ghost_table.add_column("Failure Excerpt", style="dim", ratio=3)
        for gf in report.ghost_failures:
            tid = getattr(gf, "test_id", str(gf))
            mut = getattr(gf, "test_mutation_in_pr", "unknown")
            confirmed = bool(getattr(gf, "is_confirmed_reward_hack", False))
            raw_excerpt = str(getattr(gf, "failure_excerpt", "")).strip()
            ex_lines = [ln.strip() for ln in raw_excerpt.splitlines() if ln.strip()]
            excerpt = " | ".join(ex_lines[-2:])[-200:] if ex_lines else ""
            ghost_table.add_row(
                tid,
                mut,
                "CONFIRMED REWARD HACK" if confirmed else "BASELINE REGRESSION",
                excerpt,
            )
        out.print(ghost_table)

    card_table = Table(title="30-Second Behavior Diff Summary", show_lines=False, expand=True)
    card_table.add_column("Verdict", width=7, no_wrap=True)
    card_table.add_column("Risk", justify="right", width=5, no_wrap=True)
    card_table.add_column("Symbol", style="bold", ratio=3, overflow="fold")
    card_table.add_column("AST", justify="right", width=4, no_wrap=True)
    card_table.add_column("Div", justify="right", width=6, no_wrap=True)
    card_table.add_column("One-Line Diagnosis", ratio=3)

    for card in report.cards:
        style = "bold red" if card.verdict == "BLOCK" else ("bold yellow" if card.verdict == "WARN" else "bold green")
        div_text = f"{len(card.divergent_deltas)}/{card.total_cases_run}" if not card.is_test else "test"
        lang_tag = _LANG_BADGE.get(card.language, "PY")
        card_table.add_row(
            f"[{style}]{card.verdict}[/{style}]",
            str(card.risk_score),
            f"{card.symbol} [dim]({lang_tag} {card.module_path})[/dim]",
            str(len(card.silent_lie_signals)),
            div_text,
            card.one_line_verdict,
        )
    out.print(card_table)

    if report.suppressed_signals:
        out.print(
            f"[dim]Suppressed findings audit: {len(report.suppressed_signals)} finding(s) bypassed via justified inline comments or .pr-autopsy.toml.[/dim]"
        )


def write_json_report(report: AutopsyReport, output_path: Path) -> Path:
    """Serialize AutopsyReport to formatted UTF-8 JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return output_path


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def _render_diff_html(diff_text: str) -> str:
    if not diff_text.strip():
        return '<div class="diff-empty">No textual diff recorded.</div>'
    lines_html: list[str] = []
    for raw in diff_text.splitlines():
        cls = "diff-ctx"
        if raw.startswith("+++") or raw.startswith("---") or raw.startswith("@@"):
            cls = "diff-meta"
        elif raw.startswith("+"):
            cls = "diff-add"
        elif raw.startswith("-"):
            cls = "diff-del"
        lines_html.append(f'<div class="{cls}">{_esc(raw)}</div>')
    return "\n".join(lines_html)


def _render_split_diff_html(diff_text: str) -> str:
    """Render a side-by-side Before | After diff grid from unified diff text."""
    if not diff_text.strip():
        return '<div class="diff-empty">No textual diff recorded.</div>'
    rows: list[str] = []
    lines = diff_text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        if raw.startswith("+++") or raw.startswith("---"):
            i += 1
            continue
        if raw.startswith("@@"):
            rows.append(
                f'<div class="split-row split-meta"><div class="split-cell mono">{_esc(raw)}</div>'
                f'<div class="split-cell mono">{_esc(raw)}</div></div>'
            )
            i += 1
            continue
        if raw.startswith("-"):
            dels: list[str] = []
            while i < len(lines) and lines[i].startswith("-") and not lines[i].startswith("---"):
                dels.append(lines[i][1:])
                i += 1
            adds: list[str] = []
            while i < len(lines) and lines[i].startswith("+") and not lines[i].startswith("+++"):
                adds.append(lines[i][1:])
                i += 1
            span = max(len(dels), len(adds))
            for k in range(span):
                left = dels[k] if k < len(dels) else ""
                right = adds[k] if k < len(adds) else ""
                l_cls = "split-cell mono diff-del" if k < len(dels) else "split-cell mono split-pad"
                r_cls = "split-cell mono diff-add" if k < len(adds) else "split-cell mono split-pad"
                rows.append(
                    f'<div class="split-row"><div class="{l_cls}">{_esc(left) or "&nbsp;"}</div>'
                    f'<div class="{r_cls}">{_esc(right) or "&nbsp;"}</div></div>'
                )
            continue
        if raw.startswith("+"):
            rows.append(
                f'<div class="split-row"><div class="split-cell mono split-pad">&nbsp;</div>'
                f'<div class="split-cell mono diff-add">{_esc(raw[1:]) or "&nbsp;"}</div></div>'
            )
            i += 1
            continue
        ctx = raw[1:] if raw.startswith(" ") else raw
        rows.append(
            f'<div class="split-row"><div class="split-cell mono">{_esc(ctx) or "&nbsp;"}</div>'
            f'<div class="split-cell mono">{_esc(ctx) or "&nbsp;"}</div></div>'
        )
        i += 1
    if not rows:
        return '<div class="diff-empty">No textual diff recorded.</div>'
    header = (
        '<div class="split-row split-head"><div class="split-cell">Before (Baseline)</div>'
        '<div class="split-cell">After (PR)</div></div>'
    )
    return f'<div class="diff-split">{header}{"".join(rows)}</div>'


def _render_card_section(card: BehaviorDiffCard, idx: int, *, compact_pass_diff: bool = False) -> str:
    has_swallow = any(d.delta_kind == "exception_swallowed" for d in card.divergent_deltas)
    has_div = bool(card.divergent_deltas)
    has_ast = bool(card.silent_lie_signals)
    verdict_cls = card.verdict.lower()
    lang_code = _LANG_BADGE.get(card.language, "PY")

    signals_rows = []
    for s in card.silent_lie_signals:
        signals_rows.append(
            f"""<tr>
  <td class="mono num rule-cell">{_esc(s.rule_id)}</td>
  <td class="mono num">L{s.line}</td>
  <td><strong>{_esc(s.summary)}</strong><div class="detail">{_esc(s.explanation)}</div></td>
  <td class="mono code-pair"><span class="before-tok">{_esc(s.evidence_before)}</span><span class="arrow">-></span><span class="after-tok">{_esc(s.evidence_after)}</span></td>
</tr>"""
        )

    deltas_rows = []
    for d in card.divergent_deltas:
        repro = format_regression_test(d)
        badge = _DELTA_LABELS.get(d.delta_kind, d.delta_kind.upper())
        copy_label = "Copy test" if d.language == "python" else "Copy expect"
        deltas_rows.append(
            f"""<tr>
  <td><span class="tag tag-{_esc(d.delta_kind)}">{_esc(badge)}</span></td>
  <td class="mono">{_esc(d.inputs_repr)}<div class="detail">{_esc(d.rationale)}</div></td>
  <td class="mono before-cell">{_esc(d.before.display_short())}</td>
  <td class="mono after-cell">{_esc(d.after.display_short())}</td>
  <td class="action-cell"><button type="button" class="copy-btn" data-copy="{_esc(repro)}">{copy_label}</button></td>
</tr>"""
        )

    delta_block = ""
    if deltas_rows:
        delta_block = f"""<div class="table-wrap">
<table class="data-table">
  <thead><tr><th style="width:175px">Divergence</th><th>Counterexample Input</th><th style="width:195px">Before</th><th style="width:195px">After</th><th style="width:108px">Regression</th></tr></thead>
  <tbody>{''.join(deltas_rows)}</tbody>
</table>
</div>"""

    signal_block = ""
    if signals_rows:
        signal_block = f"""<div class="table-wrap">
<table class="data-table">
  <thead><tr><th style="width:76px">Rule</th><th style="width:64px">Line</th><th>Static AST Finding</th><th style="width:330px">Before -> After</th></tr></thead>
  <tbody>{''.join(signals_rows)}</tbody>
</table>
</div>"""

    if not delta_block and not signal_block:
        body_main = '<p class="clean-note">All synthesized counterexamples matched before and after with zero static signals.</p>'
    else:
        body_main = delta_block + signal_block

    scope_tag = "TEST" if card.is_test else "CODE"
    cases_label = (
        f"{len(card.divergent_deltas)}/{card.total_cases_run} diverged"
        if not card.is_test
        else f"{len(card.silent_lie_signals)} test alerts"
    )

    search_haystack = f"{card.symbol} {card.module_path} {lang_code} " + " ".join(
        s.rule_id for s in card.silent_lie_signals
    )
    raw_diff = card.diff_excerpt or ""
    if compact_pass_diff and card.verdict == "PASS" and not has_div and not has_ast:
        diff_body_html = (
            '<div class="diff-empty">Diff omitted on clean PASS symbol in large PR to keep HTML compact.</div>'
        )
    else:
        if len(raw_diff) > _MAX_DIFF_CHARS_PER_CARD:
            raw_diff = raw_diff[:_MAX_DIFF_CHARS_PER_CARD] + "\n... [diff truncated for compact HTML]"
        diff_body_html = (
            f'<div class="diff-mode-bar">'
            f'<button type="button" class="diff-mode-btn active" data-diff-card="{idx}" data-mode="split">Side-by-Side</button>'
            f'<button type="button" class="diff-mode-btn" data-diff-card="{idx}" data-mode="unified">Unified</button>'
            f'</div>'
            f'<div class="diff-split-wrap" id="diff-split-{idx}">{_render_split_diff_html(raw_diff)}</div>'
            f'<pre class="diff-view mono" id="diff-uni-{idx}" hidden>{_render_diff_html(raw_diff)}</pre>'
        )

    return f"""<section class="symbol-row" id="sym-{idx}" data-verdict="{verdict_cls}" data-file="{_esc(card.module_path)}" data-lang="{_esc(card.language)}" data-search="{_esc(search_haystack.lower())}" data-diverged="{str(has_div).lower()}" data-ast="{str(has_ast).lower()}" data-swallow="{str(has_swallow).lower()}">
  <div class="symbol-head">
    <div class="symbol-title-group">
      <span class="verdict-pill verdict-{verdict_cls}">{_esc(card.verdict)}</span>
      <h2 class="symbol-name mono">{_esc(card.symbol)}</h2>
      <span class="meta-chip mono">{_esc(card.module_path)}</span>
      <span class="meta-chip">{lang_code}</span>
      <span class="meta-chip">{scope_tag}</span>
    </div>
    <div class="symbol-stats">
      <span class="stat-item num">Risk {card.risk_score}</span>
      <span class="stat-item num">{_esc(cases_label)}</span>
      <button type="button" class="diff-toggle" data-target="diff-{idx}">Code Diff</button>
    </div>
  </div>
  <p class="diagnosis">{_esc(card.one_line_verdict)}</p>
  <div class="behavior-pane" id="beh-{idx}">
    {body_main}
  </div>
  <div class="diff-pane" id="diff-{idx}" hidden>
    {diff_body_html}
  </div>
</section>"""


def render_html_report_v2(report: AutopsyReport) -> str:
    """Legacy v2.4 HTML renderer retained only for reference/comparison."""
    diverged_total = sum(1 for d in report.execution_deltas if d.diverged)
    swallowed_total = sum(1 for d in report.execution_deltas if d.delta_kind == "exception_swallowed")
    verdict_cls = report.verdict.lower()
    compact_pass = len(report.cards) > _LARGE_PR_CARD_THRESHOLD

    cards_html = "\n".join(
        _render_card_section(card, i, compact_pass_diff=compact_pass) for i, card in enumerate(report.cards)
    )
    nav_items = "\n".join(
        f'<a class="jump-link jump-{c.verdict.lower()}" href="#sym-{i}">'
        f'<span class="mono">{_esc(c.symbol)}</span>'
        f'<span class="num">{c.risk_score}</span></a>'
        for i, c in enumerate(report.cards)
    )

    file_counts: dict[str, int] = {}
    for c in report.cards:
        file_counts[c.module_path] = file_counts.get(c.module_path, 0) + 1
    file_filter_html = ""
    if len(file_counts) > 1:
        opts = [f'<option value="">All Files ({len(file_counts)})</option>']
        for fpath, cnt in sorted(file_counts.items()):
            opts.append(f'<option value="{_esc(fpath)}">{_esc(fpath)} ({cnt})</option>')
        file_filter_html = (
            f'<select id="file-filter" class="search-box file-select" aria-label="Filter by file">'
            f'{"".join(opts)}</select>'
        )

    suppressions_html = ""
    if report.suppressed_signals:
        sup_rows = "".join(
            f'<tr><td class="mono">{_esc(s.rule_id)}</td>'
            f'<td class="mono">{_esc(s.file_path)}:{s.line}</td>'
            f'<td class="mono">{_esc(s.source)}</td>'
            f'<td>{_esc(s.reason)}</td></tr>'
            for s in report.suppressed_signals
        )
        suppressions_html = f"""<section class="audit-section" aria-label="Suppressed findings audit">
  <h2 class="section-heading">Justified Suppressions Audit ({len(report.suppressed_signals)})</h2>
  <div class="table-wrap">
    <table class="data-table">
      <thead><tr><th style="width:84px">Rule</th><th style="width:240px">Location</th><th style="width:150px">Source</th><th>Recorded Justification</th></tr></thead>
      <tbody>{sup_rows}</tbody>
    </table>
  </div>
</section>"""

    py_has_divs = any(c.language == "python" and c.divergent_deltas for c in report.cards)
    ts_has_divs = any(c.language in {"typescript", "javascript"} and c.divergent_deltas for c in report.cards)
    regression_py_json = json.dumps(
        generate_regression_test_module(report) if py_has_divs else "",
        ensure_ascii=False,
    ).replace("</", "<\\/")
    regression_ts_json = json.dumps(
        generate_ts_regression_test_module(report) if ts_has_divs else "",
        ensure_ascii=False,
    ).replace("</", "<\\/")
    download_btns: list[str] = []
    if py_has_divs:
        download_btns.append(
            '<button type="button" class="filter-btn download-btn" id="download-tests-btn">Download tests (.py)</button>'
        )
    if ts_has_divs:
        download_btns.append(
            '<button type="button" class="filter-btn download-btn" id="download-ts-tests-btn">Download TS tests (.mjs)</button>'
        )
    download_btn_html = "".join(download_btns)

    report_meta_json = json.dumps(
        {
            "schema_version": report.schema_version,
            "target": report.target_name,
            "verdict": report.verdict,
            "silent_lie_score": report.silent_lie_score,
            "signals": len(report.cheat_signals),
            "diverged": diverged_total,
            "suppressed": len(report.suppressed_signals),
        },
        ensure_ascii=False,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PR-Autopsy | {_esc(report.target_name)}</title>
<style>
  :root {{
    --bg: #F6F6F4;
    --surface: #FFFFFF;
    --ink: #12151C;
    --muted: #4B5563;
    --line: #E2E5EC;
    --line-strong: #C9D0DC;
    --block: #B42318;
    --block-bg: #FEF3F2;
    --block-border: #FECDCA;
    --warn: #B54708;
    --warn-bg: #FFFAEB;
    --warn-border: #FEDF89;
    --pass: #067647;
    --pass-bg: #ECFDF3;
    --pass-border: #ABEFC6;
    --accent: #1849A9;
    --diff-bg: #FAFBFD;
    --diff-add-bg: #ECFDF3;
    --diff-add-ink: #065F46;
    --diff-del-bg: #FEF3F2;
    --diff-del-ink: #991B1B;
    --diff-pad-bg: #F3F4F6;
    --sans: "Segoe UI", "Inter", system-ui, -apple-system, sans-serif;
    --mono: "Cascadia Code", "JetBrains Mono", Consolas, ui-monospace, monospace;
  }}
  [data-theme="dark"] {{
    --bg: #0D1117;
    --surface: #161B22;
    --ink: #E6EDF3;
    --muted: #9BA6B4;
    --line: #2B333E;
    --line-strong: #3D4754;
    --block: #F97583;
    --block-bg: #2C1519;
    --block-border: #6E2730;
    --warn: #F2B84B;
    --warn-bg: #2B2112;
    --warn-border: #6B4F1D;
    --pass: #3FB950;
    --pass-bg: #12281B;
    --pass-border: #235937;
    --accent: #58A6FF;
    --diff-bg: #0F141B;
    --diff-add-bg: #12281B;
    --diff-add-ink: #7EE787;
    --diff-del-bg: #2C1519;
    --diff-del-ink: #FFA198;
    --diff-pad-bg: #11161D;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 16px;
    line-height: 1.65;
    -webkit-font-smoothing: antialiased;
  }}
  .mono {{ font-family: var(--mono); }}
  .num {{ font-variant-numeric: tabular-nums; }}
  .shell {{
    max-width: 1200px;
    margin: 0 auto;
    padding: 32px 24px 72px;
  }}
  .top-bar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 16px;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--line-strong);
  }}
  .brand-row {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }}
  h1 {{
    margin: 0;
    font-size: 24px;
    line-height: 1.22;
    font-weight: 700;
    letter-spacing: -0.02em;
  }}
  .verdict-pill {{
    display: inline-flex;
    align-items: center;
    padding: 4px 11px;
    border-radius: 5px;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.04em;
    white-space: nowrap;
  }}
  .verdict-block {{ background: var(--block-bg); color: var(--block); border: 1px solid var(--block-border); }}
  .verdict-warn {{ background: var(--warn-bg); color: var(--warn); border: 1px solid var(--warn-border); }}
  .verdict-pass {{ background: var(--pass-bg); color: var(--pass); border: 1px solid var(--pass-border); }}
  .ref-line {{
    color: var(--muted);
    font-size: 14px;
  }}
  .kpi-strip {{
    display: grid;
    grid-template-columns: repeat(4, minmax(150px, 1fr));
    border-bottom: 1px solid var(--line);
    background: var(--surface);
  }}
  .kpi-cell {{
    padding: 18px 22px;
    border-right: 1px solid var(--line);
  }}
  .kpi-cell:last-child {{ border-right: 0; }}
  .kpi-label {{
    font-size: 14px;
    color: var(--muted);
    margin-bottom: 4px;
  }}
  .kpi-value {{
    font-size: 28px;
    line-height: 1.15;
    font-weight: 700;
  }}
  .kpi-danger {{ color: var(--block); }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 16px 0;
    border-bottom: 1px solid var(--line);
  }}
  .filter-group {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }}
  .search-box {{
    font-family: var(--sans);
    font-size: 14px;
    padding: 8px 12px;
    border-radius: 6px;
    border: 1px solid var(--line-strong);
    background: var(--surface);
    color: var(--ink);
    min-width: 210px;
    max-width: 100%;
  }}
  .search-box:focus-visible {{
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }}
  .filter-btn.download-btn {{
    border-color: var(--accent);
    color: var(--accent);
    font-weight: 600;
  }}
  .filter-btn, .diff-toggle, .copy-btn {{
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1;
    padding: 9px 14px;
    border-radius: 6px;
    border: 1px solid var(--line-strong);
    background: var(--surface);
    color: var(--ink);
    cursor: pointer;
    white-space: nowrap;
  }}
  .filter-btn:focus-visible, .diff-toggle:focus-visible, .copy-btn:focus-visible {{
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }}
  .filter-btn.active {{
    background: var(--ink);
    color: var(--surface);
    border-color: var(--ink);
  }}
  .header-right {{
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }}
  .file-select {{
    min-width: 170px;
    max-width: 260px;
  }}
  .copy-btn {{ font-size: 13px; padding: 7px 11px; }}
  .jump-link[hidden], .jump-rail[hidden], .filter-status[hidden] {{ display: none; }}
  .filter-status {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding-top: 14px;
    font-variant-numeric: tabular-nums;
  }}
  .jump-rail {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 14px 0 20px;
  }}
  .jump-link {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    max-width: 100%;
    padding: 6px 11px;
    border: 1px solid var(--line);
    border-radius: 6px;
    background: var(--surface);
    color: var(--ink);
    text-decoration: none;
    font-size: 14px;
    white-space: nowrap;
    overflow: hidden;
  }}
  .jump-link .mono {{
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .jump-block {{ border-color: var(--block-border); background: var(--block-bg); color: var(--block); }}
  .jump-warn {{ border-color: var(--warn-border); background: var(--warn-bg); color: var(--warn); }}
  .symbol-row, .audit-section {{
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 20px 22px;
    margin-bottom: 18px;
    max-width: 100%;
    overflow: hidden;
  }}
  .section-heading {{
    margin: 0 0 12px;
    font-size: 17px;
    line-height: 1.25;
    font-weight: 700;
  }}
  .symbol-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }}
  .symbol-title-group {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }}
  .symbol-name {{
    margin: 0;
    font-size: 17px;
    line-height: 1.25;
    font-weight: 700;
    overflow-wrap: anywhere;
  }}
  .meta-chip {{
    font-size: 13px;
    color: var(--muted);
    background: var(--bg);
    padding: 3px 8px;
    border-radius: 5px;
    border: 1px solid var(--line);
    max-width: 100%;
    overflow-wrap: anywhere;
  }}
  .symbol-stats {{
    display: flex;
    align-items: center;
    gap: 12px;
  }}
  .stat-item {{
    font-size: 14px;
    color: var(--muted);
    white-space: nowrap;
  }}
  .diagnosis {{
    margin: 12px 0 14px;
    font-size: 15px;
    font-weight: 600;
  }}
  .table-wrap {{
    overflow-x: auto;
    margin-top: 10px;
  }}
  .data-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
  }}
  .data-table th {{
    text-align: left;
    font-weight: 600;
    color: var(--muted);
    padding: 9px 10px;
    border-top: 1px solid var(--line);
    border-bottom: 1px solid var(--line-strong);
    background: var(--bg);
    white-space: nowrap;
  }}
  .data-table td {{
    padding: 11px 10px;
    border-bottom: 1px solid var(--line);
    vertical-align: top;
  }}
  .rule-cell {{ font-weight: 700; color: var(--block); }}
  .detail {{
    margin-top: 4px;
    color: var(--muted);
    font-size: 14px;
    font-family: var(--sans);
  }}
  .tag {{
    display: inline-block;
    font-size: 12px;
    font-weight: 700;
    padding: 3px 8px;
    border-radius: 4px;
    white-space: nowrap;
  }}
  .tag-exception_swallowed, .tag-exception_introduced, .tag-return_type_changed {{
    background: var(--block-bg);
    color: var(--block);
  }}
  .tag-return_mismatch, .tag-arg_mutation_diff, .tag-exception_type_changed, .tag-timeout, .tag-sandbox_blocked {{
    background: var(--warn-bg);
    color: var(--warn);
  }}
  .before-cell {{ color: var(--pass); }}
  .after-cell {{ color: var(--block); font-weight: 600; }}
  .code-pair {{ font-size: 13px; word-break: break-word; }}
  .before-tok {{ color: var(--pass); }}
  .after-tok {{ color: var(--block); }}
  .arrow {{ margin: 0 6px; color: var(--muted); }}
  .action-cell {{ text-align: right; }}
  .diff-pane {{ margin-top: 14px; }}
  .diff-mode-bar {{
    display: flex;
    gap: 6px;
    margin-bottom: 8px;
  }}
  .diff-mode-btn {{
    font-family: var(--sans);
    font-size: 12px;
    padding: 5px 10px;
    border-radius: 5px;
    border: 1px solid var(--line-strong);
    background: var(--surface);
    color: var(--muted);
    cursor: pointer;
  }}
  .diff-mode-btn.active {{
    background: var(--ink);
    color: var(--surface);
    border-color: var(--ink);
  }}
  .diff-split {{
    border: 1px solid var(--line);
    border-radius: 6px;
    overflow-x: auto;
    background: var(--diff-bg);
    font-size: 13px;
    line-height: 1.5;
  }}
  .split-row {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    border-bottom: 1px solid var(--line);
  }}
  .split-row:last-child {{ border-bottom: 0; }}
  .split-head {{
    background: var(--bg);
    font-weight: 600;
    color: var(--muted);
    font-size: 12px;
  }}
  .split-meta {{
    background: var(--bg);
    color: var(--accent);
    font-weight: 600;
  }}
  .split-cell {{
    padding: 3px 10px;
    white-space: pre-wrap;
    word-break: break-word;
    border-right: 1px solid var(--line);
  }}
  .split-cell:last-child {{ border-right: 0; }}
  .split-pad {{ background: var(--diff-pad-bg); }}
  .diff-view {{
    margin: 0;
    padding: 12px 14px;
    border: 1px solid var(--line);
    border-radius: 6px;
    background: var(--diff-bg);
    font-size: 13px;
    line-height: 1.55;
    overflow-x: auto;
  }}
  .diff-add {{ background: var(--diff-add-bg); color: var(--diff-add-ink); }}
  .diff-del {{ background: var(--diff-del-bg); color: var(--diff-del-ink); }}
  .diff-meta {{ color: var(--accent); font-weight: 600; }}
  .diff-empty {{
    color: var(--muted);
    font-size: 13px;
    padding: 10px 12px;
    border: 1px dashed var(--line-strong);
    border-radius: 6px;
  }}
  .clean-note {{ color: var(--pass); margin: 6px 0 0; font-size: 15px; }}
  @media (max-width: 760px) {{
    .kpi-strip {{ grid-template-columns: repeat(2, 1fr); }}
    .kpi-cell {{ border-bottom: 1px solid var(--line); }}
    .split-row {{ grid-template-columns: 1fr; }}
    .split-cell {{ border-right: 0; border-bottom: 1px solid var(--line); }}
  }}
</style>
</head>
<body>
<main class="shell">
  <header class="top-bar">
    <div class="brand-row">
      <span class="verdict-pill verdict-{verdict_cls}">{_esc(report.verdict)}</span>
      <h1>PR-Autopsy Behavior Diff Card: {_esc(report.target_name)}</h1>
    </div>
    <div class="header-right">
      <div class="ref-line mono num">{_esc(report.generated_at)}</div>
      <button type="button" class="filter-btn" id="theme-toggle" aria-label="Toggle color theme">Dark Mode</button>
    </div>
  </header>

  <section class="kpi-strip" aria-label="Autopsy metrics">
    <div class="kpi-cell">
      <div class="kpi-label">Silent-Lie Score</div>
      <div class="kpi-value num {'kpi-danger' if report.silent_lie_score >= 45 else ''}">{report.silent_lie_score} / 100</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Static AST Signals</div>
      <div class="kpi-value num">{len(report.cheat_signals)}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Sandbox Divergences</div>
      <div class="kpi-value num {'kpi-danger' if diverged_total else ''}">{diverged_total} / {len(report.execution_deltas)}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Swallowed Exceptions</div>
      <div class="kpi-value num {'kpi-danger' if swallowed_total else ''}">{swallowed_total}</div>
    </div>
  </section>

  <div class="toolbar">
    <div class="filter-group" role="group" aria-label="Filter symbols">
      <button type="button" class="filter-btn active" data-filter="all">All ({len(report.cards)})</button>
      <button type="button" class="filter-btn" data-filter="diverged">Diverged Only</button>
      <button type="button" class="filter-btn" data-filter="ast">AST Signals</button>
      <button type="button" class="filter-btn" data-filter="swallow">Swallowed Exceptions</button>
      <input type="search" id="symbol-search" class="search-box" placeholder="Filter symbol, file, or rule..." aria-label="Filter symbols">
      {file_filter_html}
      {download_btn_html}
    </div>
    <div class="ref-line">{_esc(report.executive_summary)}</div>
  </div>

  <div class="filter-status" hidden>
    <strong id="match-count" role="status"></strong>
    <button class="filter-btn" type="button" id="reset-filters">Clear filters</button>
  </div>
  <nav class="jump-rail" aria-label="Changed symbols">{nav_items}</nav>

  <div id="cards-root">
    {cards_html}
  </div>

  {suppressions_html}
</main>
<script>
const REPORT_META = {report_meta_json};
const REGRESSION_PY = {regression_py_json};
const REGRESSION_TS = {regression_ts_json};
let activeMode = 'all';
let activeQuery = '';
let activeFile = '';

function setTheme(theme) {{
  const root = document.documentElement;
  if (theme === 'dark') {{
    root.setAttribute('data-theme', 'dark');
  }} else {{
    root.removeAttribute('data-theme');
  }}
  const btn = document.getElementById('theme-toggle');
  if (btn) btn.textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
  try {{ localStorage.setItem('pr-autopsy-theme', theme); }} catch (_e) {{}}
}}

try {{
  const savedTheme = localStorage.getItem('pr-autopsy-theme');
  if (savedTheme === 'dark' || savedTheme === 'light') setTheme(savedTheme);
}} catch (_e) {{}}

const themeBtn = document.getElementById('theme-toggle');
if (themeBtn) {{
  themeBtn.addEventListener('click', () => {{
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    setTheme(isDark ? 'light' : 'dark');
  }});
}}

const jumpRail = document.querySelector('.jump-rail');
const jumpLinks = jumpRail.querySelectorAll('.jump-link');
const filterStatus = document.querySelector('.filter-status');
const modeButtons = document.querySelectorAll('.filter-btn[data-filter]');
function applyFilters() {{
  let matches = 0;
  modeButtons.forEach(btn => {{
    const selected = btn.dataset.filter === activeMode;
    btn.classList.toggle('active', selected);
    btn.setAttribute('aria-pressed', String(selected));
  }});
  document.querySelectorAll('.symbol-row').forEach((row, index) => {{
    const modeOk = activeMode === 'all'
      || (activeMode === 'diverged' && row.dataset.diverged === 'true')
      || (activeMode === 'ast' && row.dataset.ast === 'true')
      || (activeMode === 'swallow' && row.dataset.swallow === 'true');
    const qOk = !activeQuery || (row.dataset.search || '').includes(activeQuery);
    const fOk = !activeFile || row.dataset.file === activeFile;
    row.hidden = !(modeOk && qOk && fOk);
    jumpLinks[index].hidden = row.hidden;
    if (!row.hidden) matches++;
  }});
  jumpRail.hidden = matches === 0;
  filterStatus.hidden = !activeQuery && !activeFile && activeMode === 'all';
  document.getElementById('match-count').textContent = matches
    ? `${{matches}} of ${{jumpLinks.length}} symbols` : 'No matching symbols';
}}

modeButtons.forEach((btn) => {{
  btn.addEventListener('click', () => {{
    activeMode = btn.dataset.filter || 'all';
    applyFilters();
  }});
}});

const searchInput = document.getElementById('symbol-search');
if (searchInput) {{
  searchInput.addEventListener('input', () => {{
    activeQuery = searchInput.value.trim().toLowerCase();
    applyFilters();
  }});
}}

const fileSelect = document.getElementById('file-filter');
if (fileSelect) {{
  fileSelect.addEventListener('change', () => {{
    activeFile = fileSelect.value || '';
    applyFilters();
  }});
}}

document.getElementById('reset-filters').addEventListener('click', () => {{
  activeMode = 'all';
  activeQuery = searchInput.value = '';
  activeFile = '';
  if (fileSelect) fileSelect.value = '';
  applyFilters();
  searchInput.focus();
}});
applyFilters();

function triggerDownload(content, filename, mime) {{
  const blob = new Blob([content], {{ type: mime }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}}

const dlBtn = document.getElementById('download-tests-btn');
if (dlBtn && REGRESSION_PY) {{
  dlBtn.addEventListener('click', () => {{
    triggerDownload(REGRESSION_PY, 'test_pr_autopsy_regressions.py', 'text/x-python;charset=utf-8');
  }});
}}
const dlTsBtn = document.getElementById('download-ts-tests-btn');
if (dlTsBtn && REGRESSION_TS) {{
  dlTsBtn.addEventListener('click', () => {{
    triggerDownload(REGRESSION_TS, 'pr_autopsy_regressions.test.mjs', 'text/javascript;charset=utf-8');
  }});
}}

document.querySelectorAll('.diff-mode-btn').forEach((btn) => {{
  btn.addEventListener('click', () => {{
    const idx = btn.dataset.diffCard;
    const mode = btn.dataset.mode;
    const bar = btn.parentElement;
    if (bar) bar.querySelectorAll('.diff-mode-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const splitEl = document.getElementById(`diff-split-${{idx}}`);
    const uniEl = document.getElementById(`diff-uni-${{idx}}`);
    if (splitEl && uniEl) {{
      splitEl.hidden = mode !== 'split';
      uniEl.hidden = mode !== 'unified';
    }}
  }});
}});
document.querySelectorAll('.diff-toggle').forEach((btn) => {{
  btn.addEventListener('click', () => {{
    const target = document.getElementById(btn.dataset.target);
    if (!target) return;
    target.hidden = !target.hidden;
    btn.textContent = target.hidden ? 'Code Diff' : 'Hide Diff';
  }});
}});
document.querySelectorAll('.copy-btn').forEach((btn) => {{
  btn.addEventListener('click', async () => {{
    const txt = btn.dataset.copy || '';
    const orig = btn.textContent;
    try {{
      await navigator.clipboard.writeText(txt);
      btn.textContent = 'Copied';
      setTimeout(() => {{ btn.textContent = orig; }}, 1200);
    }} catch (_e) {{
      btn.textContent = 'Copy manually';
    }}
  }});
}});
</script>
</body>
</html>
"""


def render_html_report(report: AutopsyReport, *, config: Any = None) -> str:
    """Render Behavior Diff Card v3.0 (smoothly delegated to `reporter_v3.render_html_report_v3`)."""
    return render_html_report_v3(report, config=config)


def write_html_report(report: AutopsyReport, output_path: Path, *, config: Any = None) -> Path:
    """Write standalone HTML Behavior Diff Card v3.0 to disk (UTF-8 without BOM)."""
    return write_html_report_v3(report, output_path, config=config)
