"""Behavior Diff Card v3.0 — Single-file offline Clinical Forensic Workbench renderer.

Zero external requests, 100% offline, lazy diff & drawer hydration, OKLCH light/dark themes,
>=16px accessible typography, 3-state triage with 50-step Undo, Blast Radius SVG flow,
Coupled AI Cover-Up banner, and 4 precision export pipelines (GitHub PR Review, >=15-char
exemption generator, Coding Agent fix prompt, and scoped .py/.mjs regression test assembly).

Gracefully degrades on v2 `AutopsyReport` objects via `getattr` / dict reads for all optional
v3 fields (`blast_radius`, `ghost_failures`, `diff_coverage`, `catch_strength`,
`causal_params`, `effect_deltas`, `suppression_min_chars`, `paired_test_symbols`,
`primary_line`, `score_breakdown`, `synergy_flags`).
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path
from typing import Any

from pr_autopsy.ci_export import format_regression_test, is_actionable_divergence
from pr_autopsy.models import AutopsyReport, BehaviorDiffCard, ExecutionDelta
from pr_autopsy.redaction import (
    clean_traceback_excerpt,
    redact_secrets,  # noqa: F401
    redact_value,
    sanitize_host_paths,
    sanitize_text,
)
from pr_autopsy.test_generator import (
    _TS_LOCKABLE_KINDS,
    _js_literal,
    _redact_python_code_safely,
    build_python_regression_case_spec,
)

_LARGE_PR_CARD_THRESHOLD = 25
_MAX_DIFF_CHARS_PER_CARD = 6000
_MAX_VISIBLE_CALLERS = 6

_DELTA_LABELS: dict[str, str] = {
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
    "worker_error": "SANDBOX ERROR",
}

_LANG_BADGE: dict[str, str] = {"python": "PY", "typescript": "TS", "javascript": "JS", "go": "GO"}
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_PROSE_ARROW_RE = re.compile(r"(?<!\))\s+->\s+")
_TRUNCATED_FRAME_RE = re.compile(r"^,?\s*line\s+\d+,\s+in\s+\w+", re.I)


def _esc(text: Any) -> str:
    return html.escape(sanitize_text(str(text if text is not None else "")), quote=True)


def _format_inline_code(text: Any, *, unify_arrow: bool = True) -> str:
    """Sanitize, escape prose, and render inline backtick tokens as semantic <code> spans."""
    raw = sanitize_text(str(text if text is not None else ""))
    if unify_arrow:
        raw = _PROSE_ARROW_RE.sub(" \u2192 ", raw)
    escaped = html.escape(raw, quote=True)
    return _INLINE_CODE_RE.sub(r'<code class="ic-code">\1</code>', escaped).replace("`", "")


def _get(obj: Any, *names: str, default: Any = None) -> Any:
    if obj is None:
        return default
    for name in names:
        if isinstance(obj, dict):
            if name in obj and obj[name] is not None:
                return obj[name]
        else:
            val = getattr(obj, name, None)
            if val is not None:
                return val
    return default


def _json_island(data: Any) -> str:
    return (
        json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
    )


def _compact_css(raw: str) -> str:
    """Safely minify CSS while preserving spaces inside calc(), oklch(), and @media."""
    s = re.sub(r"/\*.*?\*/", "", raw, flags=re.S)
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"\s*([{}:;,>~])\s*", r"\1", s)
    s = s.replace(";}", "}")
    s = re.sub(r"@media\(", "@media (", s)
    s = re.sub(r"\band\(", "and (", s)
    return s.strip()


def _compact_js(raw: str) -> str:
    """Token-safe JS whitespace/comment compactor preserving strings, templates, and regexes."""
    out: list[str] = []
    i = 0
    n = len(raw)
    prev_non_ws = ""

    def _can_start_regex(ch: str) -> bool:
        return ch in {"", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "\n"}

    while i < n:
        ch = raw[i]
        # Single or double quoted string
        if ch in {"'", '"'}:
            j = i + 1
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == ch:
                    j += 1
                    break
                j += 1
            out.append(raw[i:j])
            prev_non_ws = ch
            i = j
            continue
        # Template literal (preserve verbatim including ${...})
        if ch == "`":
            j = i + 1
            depth = 0
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == "$" and j + 1 < n and raw[j + 1] == "{":
                    depth += 1
                    j += 2
                    continue
                if depth > 0:
                    if raw[j] == "{":
                        depth += 1
                    elif raw[j] == "}":
                        depth -= 1
                    j += 1
                    continue
                if raw[j] == "`":
                    j += 1
                    break
                j += 1
            out.append(raw[i:j])
            prev_non_ws = "`"
            i = j
            continue
        # Line comment
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            j = raw.find("\n", i + 2)
            i = n if j == -1 else j
            continue
        # Block comment
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            j = raw.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        # Regex literal
        if ch == "/" and _can_start_regex(prev_non_ws):
            j = i + 1
            in_cls = False
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == "[":
                    in_cls = True
                elif raw[j] == "]":
                    in_cls = False
                elif raw[j] == "/" and not in_cls:
                    j += 1
                    while j < n and raw[j].isalpha():
                        j += 1
                    break
                j += 1
            out.append(raw[i:j])
            prev_non_ws = "/"
            i = j
            continue
        # Whitespace collapsing
        if ch.isspace():
            j = i
            has_nl = False
            while j < n and raw[j].isspace():
                if raw[j] == "\n":
                    has_nl = True
                j += 1
            nxt = raw[j] if j < n else ""
            if has_nl and prev_non_ws not in {"", "{", ";", ",", "(", "[", "?", ":", "="} and nxt not in {"", "}", ")", "]", ";", ",", "."}:
                out.append("\n")
                prev_non_ws = "\n"
            elif (
                (prev_non_ws.isalnum() or prev_non_ws in {"_", "$"})
                and (nxt.isalnum() or nxt in {"_", "$"})
            ) or (prev_non_ws in {"+", "-"} and nxt == prev_non_ws):
                out.append(" ")
            i = j
            continue
        out.append(ch)
        prev_non_ws = ch
        i += 1
    return "".join(out).strip()


def _resolve_min_chars(report: AutopsyReport, config: Any = None) -> int:
    for src in (config, report):
        val = _get(src, "min_suppression_reason_chars", "suppression_min_chars")
        if isinstance(val, int) and val >= 1:
            return val
    for card in report.cards:
        val = _get(card, "suppression_min_chars", "min_suppression_reason_chars")
        if isinstance(val, int) and val >= 1:
            return val
    return 15


def _ic(icon_id: str, cls: str = "") -> str:
    c = f"ic {cls}".strip()
    return f'<svg class="{c}"><use href="#{icon_id}"/></svg>'


def _v_ic(verdict: str) -> str:
    v = verdict.upper()
    return _ic("ib" if v == "BLOCK" else ("iw" if v == "WARN" else "ip"))


def _rail_label(symbol: str) -> str:
    """Distinguish dotted class methods in narrow rail by showing the method tail."""
    if "." in symbol:
        tail = symbol.rsplit(".", 1)[-1]
        if len(tail) >= 4:
            return tail
    return symbol


def _extract_primary_line(card: BehaviorDiffCard, fn_lines: dict[tuple[str, str], int]) -> int:
    explicit = _get(card, "primary_line")
    if isinstance(explicit, int) and explicit > 0:
        return explicit
    if card.silent_lie_signals:
        return min(max(1, int(s.line)) for s in card.silent_lie_signals)
    return max(1, fn_lines.get((card.module_path, card.symbol), 1))


def _extract_catch_strength(delta: ExecutionDelta, card: BehaviorDiffCard) -> str:
    raw = _get(delta, "catch_strength") or _get(card, "catch_strength")
    if isinstance(raw, str) and raw.strip():
        norm = raw.strip().upper().replace("-", "_").replace(" ", "_")
        if norm in {"STRONG_CATCH", "INTENT_ALIGNED", "UNVERIFIED"}:
            return norm
        if "STRONG" in norm or "CONFIRMED" in norm:
            return "STRONG_CATCH"
        if "INTENT" in norm or "ALIGN" in norm:
            return "INTENT_ALIGNED"
        if "UNVERIF" in norm or "BLIND" in norm or "ERROR" in norm:
            return "UNVERIFIED"
    if delta.delta_kind in {"worker_error", "timeout", "sandbox_blocked"}:
        return "UNVERIFIED"
    if delta.delta_kind == "return_schema_extended" or not delta.diverged:
        return "INTENT_ALIGNED"
    return "STRONG_CATCH"


def _strength_badge(strength: str) -> str:
    if strength == "STRONG_CATCH":
        return f'<span class="sb sb-sc">{_ic("ist")}STRONG CATCH</span>'
    if strength == "INTENT_ALIGNED":
        return f'<span class="sb t-i bd-i">{_ic("ip")}INTENT ALIGNED</span>'
    return f'<span class="sb t-w bd-w">{_ic("iuv")}UNVERIFIED</span>'


def _extract_diff_coverage(obj: Any) -> dict[str, Any] | None:
    raw = _get(obj, "diff_coverage", "sandbox_telemetry")
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        p = float(raw)
        pct = max(0.0, min(100.0, p * 100.0 if 0.0 < p <= 1.0 else p))
        st = "verified" if pct >= 70 else ("partial" if pct > 0 else "unverified")
        return {"pct": round(pct), "worker_errors": 0, "status": st, "verification_status": "", "unreached_lines": []}
    ver_st = str(_get(raw, "verification_status", default="") or "").strip().upper()
    raw_st = str(_get(raw, "status", default="") or "").strip().lower()
    if ver_st == "NOT_APPLICABLE" or raw_st == "not_applicable":
        return None
    pct_val = _get(raw, "pct", "coverage_pct", "diff_coverage_pct", "ratio", "coverage")
    cov = _get(raw, "covered_lines", "covered", "cases_executed_ok", "executed_ok")
    tot = _get(raw, "total_changed_lines", "total_lines", "total", "cases_total")
    werr = int(_get(raw, "worker_errors", "cases_worker_error", default=0) or 0)
    unreached = list(_get(raw, "unreached_changed_lines", default=[]) or [])
    if pct_val is not None:
        p = float(pct_val)
        pct = p * 100.0 if 0.0 < p <= 1.0 else p
    elif isinstance(cov, (int, float)) and isinstance(tot, (int, float)) and tot > 0:
        pct = (float(cov) / float(tot)) * 100.0
    else:
        pct = 0.0
    pct = max(0.0, min(100.0, pct))
    if ver_st == "UNVERIFIED_UNREACHED":
        st = "unverified"
    elif ver_st == "VERIFIED":
        st = "verified"
    elif ver_st == "PARTIAL_COVERAGE":
        st = "partial"
    elif raw_st in {"verified", "partial", "unverified", "blind"}:
        st = "unverified" if raw_st == "blind" else raw_st
    elif werr > 0 and pct < 50:
        st = "unverified"
    elif pct >= 70:
        st = "verified"
    elif pct > 0:
        st = "partial"
    else:
        st = "unverified"
    return {
        "pct": round(pct),
        "worker_errors": werr,
        "status": st,
        "verification_status": ver_st,
        "unreached_lines": unreached,
    }


def _extract_causal_params(delta: ExecutionDelta) -> list[str]:
    raw = _get(delta, "causal_params", "minimal_causal_params")
    if not raw:
        return []
    if isinstance(raw, dict):
        return [str(k) for k in raw if str(k).strip()]
    if isinstance(raw, (list, tuple, set)):
        out: list[str] = []
        for item in raw:
            if isinstance(item, dict):
                n = _get(item, "name", "param", "key")
                if n:
                    out.append(str(n))
            elif item is not None and str(item).strip():
                out.append(str(item).strip())
        return out
    return [str(raw).strip()] if str(raw).strip() else []


def _highlight_causal(call_expr: str, params: list[str]) -> str:
    escaped = _esc(call_expr)
    for param in sorted(set(params), key=len, reverse=True):
        ep = re.escape(_esc(param))
        pat = re.compile(rf"(?<![A-Za-z0-9_])({ep}\s*=\s*[^,)]+)")
        nxt, cnt = pat.subn(r'<mark class="causal-param">\1</mark>', escaped, count=1)
        if cnt:
            escaped = nxt
        else:
            escaped = re.sub(
                rf"(?<![A-Za-z0-9_])({ep})(?![A-Za-z0-9_])",
                r'<mark class="causal-param">\1</mark>',
                escaped,
                count=1,
            )
    return escaped


def _extract_effect_deltas(obj: Any) -> list[dict[str, str]]:
    raw = _get(obj, "effect_deltas", "side_effect_deltas")
    if not raw:
        return []
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    out: list[dict[str, str]] = []
    for it in items:
        if isinstance(it, str):
            out.append({"kind": "EFFECT", "target": "", "before": "", "after": "", "summary": it})
            continue
        d = {
            "kind": str(_get(it, "kind", "effect_kind", "category", default="EFFECT") or "EFFECT").upper(),
            "target": str(_get(it, "target", "attribute", "field", "name", default="") or ""),
            "before": str(_get(it, "before", "before_repr", "old", default="") or ""),
            "after": str(_get(it, "after", "after_repr", "new", default="") or ""),
            "summary": str(_get(it, "summary", "description", "detail", default="") or ""),
        }
        if any(d[k] for k in ("target", "before", "after", "summary")):
            out.append(d)
    return out


def _strip_file_prefix(symbol: str) -> tuple[str, str]:
    """Split optional `file.py::Cls.method` into `(normalized_file_hint, bare_symbol)`."""
    s = sanitize_host_paths(str(symbol or "")).strip()
    if "::" in s:
        fpart, spart = s.split("::", 1)
        return fpart.replace("\\", "/").lstrip("./"), spart.strip()
    return "", s


def _norm_test_dedup_key(file_path: str, symbol: str) -> tuple[str, str]:
    fhint, bare = _strip_file_prefix(symbol)
    norm_f = sanitize_host_paths(file_path or fhint or "").replace("\\", "/").lstrip("./")
    return (norm_f, bare)


def _clean_ghost_trace(raw_msg: str) -> str:
    cleaned = clean_traceback_excerpt(raw_msg, max_chars=420)
    if not cleaned:
        cleaned = sanitize_text(raw_msg)
    lines = []
    for ln in cleaned.splitlines():
        st = ln.strip()
        if not st or _TRUNCATED_FRAME_RE.match(st) or set(st) <= {"^", "~", "-"}:
            continue
        lines.append(ln.rstrip())
    return "\n".join(lines).strip() or sanitize_text(raw_msg).strip()


def _extract_ghost_failures(report: AutopsyReport) -> list[dict[str, Any]]:
    raw_list: list[Any] = []
    rep_g = _get(report, "ghost_failures", "ghost_test_failures")
    if isinstance(rep_g, (list, tuple)):
        raw_list.extend(rep_g)
    for card in report.cards:
        cg = _get(card, "ghost_failures", "ghost_test_failures")
        if isinstance(cg, (list, tuple)):
            raw_list.extend((card.symbol, g) for g in cg)

    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for entry in raw_list:
        fb_target, item = entry if isinstance(entry, tuple) and len(entry) == 2 else ("", entry)
        if isinstance(item, str):
            tsym = sanitize_host_paths(item)
            rec = {
                "test_symbol": tsym,
                "file_path": "",
                "target_symbol": fb_target,
                "linked_targets": [],
                "message": "Baseline test failed when replayed against PR code.",
                "rule_id": "GHOST_TEST_FAILURE",
            }
        else:
            linked = list(_get(item, "linked_prod_symbols", default=[]) or [])
            tgt = str(_get(item, "target_symbol", "prod_symbol", "affected_symbol", default=fb_target or (linked[0] if linked else "")))
            mut = str(_get(item, "test_mutation_in_pr", default="") or "").strip()
            raw_msg = str(_get(item, "failure_excerpt", "error_summary", "failure_reason", "message", "summary", default="Baseline test failed on PR code."))
            cleaned = _clean_ghost_trace(raw_msg)
            msg = f"[{mut}] {cleaned}" if mut and not cleaned.startswith("[") else cleaned
            rec = {
                "test_symbol": sanitize_host_paths(str(_get(item, "test_id", "test_symbol", "test_name", "symbol", "name", default="baseline_test"))),
                "file_path": sanitize_host_paths(str(_get(item, "test_file", "file_path", "module_path", default=""))).replace("\\", "/"),
                "target_symbol": tgt,
                "linked_targets": linked,
                "message": msg,
                "rule_id": str(_get(item, "rule_id", default="GHOST_TEST_FAILURE")),
            }
        key = (rec["test_symbol"], rec["target_symbol"], rec["message"][:64])
        if key not in seen:
            seen.add(key)
            out.append(rec)
    return out


def _symbol_tokens(symbol: str) -> list[str]:
    base = symbol.split(".")[-1]
    parts = re.split(r"[_\W]+|(?<=[a-z])(?=[A-Z])", base)
    stop = {"test", "tests", "compute", "resolve", "get", "set", "check", "is", "for", "and", "the", "with"}
    return [p.lower() for p in parts if len(p) >= 3 and p.lower() not in stop]


def _build_coupled_pairs(
    report: AutopsyReport,
    ghost_failures: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[int, list[dict[str, Any]]]]:
    test_cards: list[tuple[int, BehaviorDiffCard, list[str]]] = []
    for idx, card in enumerate(report.cards):
        if card.is_test:
            rules = sorted({s.rule_id for s in card.silent_lie_signals if s.rule_id in {"PA002", "PA008"}})
            if rules:
                test_cards.append((idx, card, rules))

    sym_idx = {c.symbol: i for i, c in enumerate(report.cards)}
    t_idx_lookup: dict[str, int] = {}
    for idx, c, _ in test_cards:
        _, bare = _strip_file_prefix(c.symbol)
        t_idx_lookup[c.symbol] = idx
        t_idx_lookup[bare] = idx
        t_idx_lookup[bare.split(".")[-1]] = idx

    pairs: list[dict[str, Any]] = []
    by_prod: dict[int, list[dict[str, Any]]] = {}

    for pidx, card in enumerate(report.cards):
        if card.is_test or card.verdict == "PASS":
            continue
        short = card.symbol.split(".")[-1]
        toks = _symbol_tokens(card.symbol)
        raw_explicit = set(_get(card, "paired_test_symbols", default=[]) or [])
        raw_explicit.update(_get(_get(card, "blast_radius"), "weakened_test_callers", default=[]) or [])
        explicit_bares = {_strip_file_prefix(x)[1] for x in raw_explicit}
        explicit_shorts = {b.split(".")[-1] for b in explicit_bares}

        links: list[dict[str, Any]] = []
        link_by_norm: dict[tuple[str, str], dict[str, Any]] = {}
        link_by_bare: dict[str, dict[str, Any]] = {}

        for tidx, tc, trules in test_cards:
            nkey = _norm_test_dedup_key(tc.module_path, tc.symbol)
            bare = nkey[1]
            ts = bare.split(".")[-1]
            hit = (
                bare in explicit_bares
                or ts in explicit_shorts
                or (short and (short in (tc.diff_excerpt or "") or short in bare))
            )
            if not hit and toks:
                hay = (bare + " " + (tc.diff_excerpt or "")).lower()
                n_hit = sum(1 for tk in toks if tk in hay)
                hit = (len(toks) == 1 and n_hit == 1) or n_hit >= 2
            if hit and nkey not in link_by_norm and bare not in link_by_bare:
                item = {
                    "test_idx": tidx,
                    "test_symbol": bare,
                    "bare_symbol": bare,
                    "short_symbol": ts,
                    "file_path": nkey[0],
                    "rules": list(trules),
                    "is_ghost": False,
                }
                links.append(item)
                link_by_norm[nkey] = item
                link_by_bare[bare] = item

        for gf in ghost_failures:
            gt, gsym = gf["target_symbol"], gf["test_symbol"]
            linked = set(gf.get("linked_targets") or [])
            nkey = _norm_test_dedup_key(gf.get("file_path", ""), gsym)
            bare = nkey[1]
            gs = bare.split(".")[-1]
            if not (gt in {card.symbol, short} or card.symbol in linked or short in linked or (not gt and short and short in bare)):
                continue
            existing = link_by_norm.get(nkey) or link_by_bare.get(bare)
            if existing is not None:
                existing["is_ghost"] = True
                if "GHOST FAIL" not in existing["rules"]:
                    existing["rules"].append("GHOST FAIL")
                if existing.get("test_idx") is None:
                    existing["test_idx"] = t_idx_lookup.get(bare, t_idx_lookup.get(gs, sym_idx.get(bare)))
                continue
            item = {
                "test_idx": t_idx_lookup.get(bare, t_idx_lookup.get(gs, sym_idx.get(bare))),
                "test_symbol": bare,
                "bare_symbol": bare,
                "short_symbol": gs,
                "file_path": nkey[0],
                "rules": ["GHOST FAIL"],
                "is_ghost": True,
            }
            links.append(item)
            link_by_norm[nkey] = item
            link_by_bare[bare] = item

        if links:
            by_prod[pidx] = links
            pairs.append({"prod_idx": pidx, "prod_symbol": card.symbol, "tests": links})
    return pairs, by_prod


def _extract_blast_radius(
    card: BehaviorDiffCard,
    card_idx: int,
    report: AutopsyReport,
    coupled_tests: list[dict[str, Any]],
    sym_idx: dict[str, int],
) -> dict[str, Any] | None:
    raw = _get(card, "blast_radius")
    if raw is None:
        rmap = _get(report, "blast_radius_by_symbol", "blast_radius")
        if isinstance(rmap, dict):
            raw = rmap.get(card.symbol) or rmap.get(card.symbol.split(".")[-1])

    has_pa011 = any(s.rule_id == "PA011" for s in card.silent_lie_signals)
    callers: list[dict[str, Any]] = []
    callers_2hop: list[dict[str, Any]] = []
    entrypoints: list[str] = []
    weak_tests: list[dict[str, Any]] = [dict(w) for w in coupled_tests]
    seen_weak_bares: set[str] = {_strip_file_prefix(w.get("bare_symbol") or w["test_symbol"])[1] for w in weak_tests}
    scope = "pr_only"
    affected_files = 0
    transitive = 0

    if raw is not None:
        scope = str(_get(raw, "analysis_scope", default="repo_static") or "repo_static")
        t2 = list(_get(raw, "transitive_callers_2hop", default=[]) or [])
        transitive = int(_get(raw, "transitive_caller_count", default=len(t2)) or 0)
        imp_files = _get(raw, "impacted_files", default=[]) or []
        affected_files = int(_get(raw, "affected_files_count", "impacted_files_count", default=len(imp_files)) or 0)
        entrypoints.extend(str(e) for e in (_get(raw, "entrypoint_hits", "entrypoints", default=[]) or []) if str(e).strip())
        for ep_site in (_get(raw, "escalated_entrypoints", default=[]) or []):
            ek = _get(ep_site, "entrypoint_kind", default="ENTRYPOINT")
            es = _get(ep_site, "caller_symbol", "symbol", default="")
            lbl = f"{ek} {es}".strip()
            if lbl and lbl not in entrypoints:
                entrypoints.append(lbl)
        for c in (_get(raw, "direct_callers", "callers", default=[]) or []):
            csym = str(_get(c, "caller_symbol", "symbol", "name", default="unknown"))
            fpath = sanitize_host_paths(str(_get(c, "caller_file", "file_path", "module_path", default=""))).replace("\\", "/")
            line = int(_get(c, "call_line", "line", default=1) or 1)
            is_test = bool(_get(c, "is_test", default=False))
            in_pr = bool(_get(c, "touched_in_pr", "in_pr", default=csym in sym_idx))
            cons = str(_get(c, "result_consumption", default="unknown") or "unknown")
            uops = set(_get(c, "usage_ops", default=[]) or [])
            pa011 = bool(_get(c, "pa011_break", "breaks_contract", default=False) or cons in {"unchecked_subscript", "unchecked_attr"} or bool(uops & {"subscript", "attr", "unpack", "arith"} and not _get(c, "caught_exceptions")))
            ep_tags = list(_get(c, "entrypoint_tags", default=[]) or [])
            if _get(c, "is_entrypoint") and _get(c, "entrypoint_kind"):
                ep_tags.append(str(_get(c, "entrypoint_kind")))
            for tag in ep_tags:
                lbl = f"{tag} {csym}"
                if lbl not in entrypoints:
                    entrypoints.append(lbl)
            if is_test and bool(_get(c, "test_weakened", default=False)):
                _, cbare = _strip_file_prefix(csym)
                if cbare not in seen_weak_bares:
                    seen_weak_bares.add(cbare)
                    weak_tests.append({"test_idx": sym_idx.get(cbare), "test_symbol": cbare, "bare_symbol": cbare, "short_symbol": cbare.split(".")[-1], "file_path": fpath, "rules": ["PA002"], "is_ghost": False})
                continue
            callers.append({"caller_symbol": csym, "file_path": fpath, "line": line, "in_pr": in_pr, "target_idx": sym_idx.get(csym), "pa011": pa011})

        for t2_item in t2:
            t2_sym = str(_get(t2_item, "caller_symbol", "symbol", "name", default="unknown"))
            t2_file = sanitize_host_paths(str(_get(t2_item, "caller_file", "file_path", "module_path", default=""))).replace("\\", "/")
            t2_line = int(_get(t2_item, "call_line", "line", default=1) or 1)
            t2_snip = str(_get(t2_item, "call_snippet", default="") or "")
            t2_ep = str(_get(t2_item, "entrypoint_kind", default="") or "") if _get(t2_item, "is_entrypoint") else ""
            via_indices: list[str] = []
            explicit_parent = str(_get(t2_item, "parent_caller", "callee_symbol", "via_caller", default="") or "")
            for ci, c in enumerate(callers):
                cs_short = c["caller_symbol"].split(".")[-1]
                if explicit_parent and explicit_parent in {c["caller_symbol"], cs_short}:
                    via_indices.append(f"c{ci}")
                elif t2_snip and cs_short and re.search(rf"\b{re.escape(cs_short)}\s*\(", t2_snip):
                    via_indices.append(f"c{ci}")
            callers_2hop.append({
                "caller_symbol": t2_sym,
                "file_path": t2_file,
                "line": t2_line,
                "target_idx": sym_idx.get(t2_sym),
                "via": via_indices,
                "entrypoint_kind": t2_ep,
            })

        for wsym in (_get(raw, "weakened_test_callers", default=[]) or []):
            wfhint, wbare = _strip_file_prefix(str(wsym))
            if wbare and wbare not in seen_weak_bares:
                seen_weak_bares.add(wbare)
                weak_tests.append({"test_idx": sym_idx.get(wbare), "test_symbol": wbare, "bare_symbol": wbare, "short_symbol": wbare.split(".")[-1], "file_path": wfhint, "rules": ["PA002"], "is_ghost": False})
    else:
        short = card.symbol.split(".")[-1]
        if not card.is_test and short and len(short) >= 3:
            pat = re.compile(rf"\b{re.escape(short)}\s*\(")
            for oi, other in enumerate(report.cards):
                if oi != card_idx and not other.is_test and pat.search(other.diff_excerpt or ""):
                    callers.append({"caller_symbol": other.symbol, "file_path": other.module_path, "line": 1, "in_pr": True, "target_idx": oi, "pa011": has_pa011})

    if not callers and not callers_2hop and not entrypoints and not weak_tests:
        if raw is not None and scope == "repo_static" and not card.is_test:
            return {"callers": [], "callers_2hop": [], "entrypoints": [], "weakened_tests": [], "affected_files_count": 0, "transitive_count": 0, "analysis_scope": scope, "has_pa011": has_pa011}
        return None

    if not affected_files:
        files = (
            {c["file_path"] for c in callers if c["file_path"]}
            | {c2["file_path"] for c2 in callers_2hop if c2["file_path"]}
            | {w["file_path"] for w in weak_tests if w.get("file_path")}
        )
        affected_files = len(files)
    return {
        "callers": callers,
        "callers_2hop": callers_2hop,
        "entrypoints": entrypoints,
        "weakened_tests": weak_tests,
        "affected_files_count": affected_files,
        "transitive_count": max(transitive, len(callers_2hop)),
        "analysis_scope": scope,
        "has_pa011": has_pa011 or any(c["pa011"] for c in callers),
    }


def _transition_label(delta: ExecutionDelta) -> str:
    if delta.delta_kind == "exception_swallowed":
        return f"{delta.before.exception_type or 'Exception'} suppressed to {delta.after.return_type or 'value'}"
    if delta.delta_kind == "exception_introduced":
        return f"Now raises {delta.after.exception_type or 'Exception'}"
    if delta.delta_kind == "return_type_changed":
        return f"Type {delta.before.return_type or 'value'} \u2192 {delta.after.return_type or 'value'}"
    if delta.delta_kind == "return_mismatch":
        bv, av = delta.before.return_json, delta.after.return_json
        if isinstance(bv, bool) and isinstance(av, bool) and bv != av:
            return "Boolean flip"
        if isinstance(bv, (int, float)) and isinstance(av, (int, float)) and not isinstance(bv, bool) and not isinstance(av, bool):
            d = av - bv
            s = "+" if d >= 0 else ""
            return f"Delta {s}{int(round(d))}" if abs(d - round(d)) < 1e-9 else f"Delta {s}{d:.4g}"
        return "Value changed"
    if delta.delta_kind in {"effect_call_dropped", "effect_args_diverged", "effect_call_amplified"}:
        efs = _extract_effect_deltas(delta)
        if efs:
            ef = efs[0]
            tgt = ef["target"]
            if delta.delta_kind == "effect_call_dropped" and tgt:
                b_num = re.search(r"\d+", ef["before"] or "")
                a_num = re.search(r"\d+", ef["after"] or "")
                if b_num and a_num:
                    return f"Dropped side-effect: {tgt} ({b_num.group(0)} \u2192 {a_num.group(0)})"
                return f"Dropped side-effect: {tgt}"
            if delta.delta_kind == "effect_args_diverged" and tgt:
                return f"Side-effect args drifted: {tgt}"
            if delta.delta_kind == "effect_call_amplified" and tgt:
                return f"Side-effect call amplified: {tgt}"
        hl = sanitize_text(delta.headline or "").replace("`", "")
        hl = _PROSE_ARROW_RE.sub(" \u2192 ", hl).strip()
        return hl or "Side-effect behavior changed"
    if delta.delta_kind == "state_mutation_diff":
        efs = _extract_effect_deltas(delta)
        if efs and efs[0]["target"]:
            return f"State drifted: {efs[0]['target']}"
        return "Instance state mutated differently"
    return _DELTA_LABELS.get(delta.delta_kind, delta.delta_kind.replace("_", " ").title())


def _is_redundant_diag(card: BehaviorDiffCard) -> bool:
    verdict_txt = (card.one_line_verdict or "").strip()
    if not verdict_txt:
        return True
    low = verdict_txt.lower()
    if card.divergent_deltas:
        first = card.divergent_deltas[0]
        if (bool(first.inputs_repr) and first.inputs_repr.lower() in low) or (bool(first.headline) and first.headline.lower() in low):
            return True
    if card.silent_lie_signals:
        s0 = (card.silent_lie_signals[0].summary or "").strip().lower()
        if s0 and (low == s0 or s0 in low or low in s0):
            return True
    return False


def _py_test_desc(
    delta: ExecutionDelta,
    is_async: bool,
    *,
    is_static_or_class_method: bool = False,
) -> dict[str, Any] | None:
    spec = build_python_regression_case_spec(
        delta,
        is_async=is_async,
        is_static_or_class_method=is_static_or_class_method,
    )
    if spec is None:
        return None
    return {
        "im": spec["module_imports"],
        "st": spec["stdlib_imports"],
        "sl": spec["slug"],
        "b": spec["body_lines"],
    }


def _ts_test_desc(delta: ExecutionDelta) -> dict[str, Any] | None:
    if delta.language not in {"typescript", "javascript"} or delta.delta_kind not in _TS_LOCKABLE_KINDS:
        return None
    norm = sanitize_host_paths(delta.module_path).replace("\\", "/").lstrip("./")
    sym = delta.target_symbol.split(".")[0]
    ajs = ", ".join(_js_literal(a) for a in delta.args)
    call = (
        f"new {delta.target_symbol.split('.', 1)[0]}().{delta.target_symbol.split('.', 1)[1]}({ajs})"
        if "." in delta.target_symbol
        else f"{delta.target_symbol}({ajs})"
    )
    body: list[str] = []
    if delta.before.status == "exception":
        body = [
            "  await assert.rejects(",
            f"    async () => {{ await {call}; }},",
            f"    {{ name: {json.dumps(delta.before.exception_type or 'Error')} }}",
            "  );",
        ]
    elif delta.before.status == "ok":
        exp = _js_literal(delta.before.return_json)
        body = [f"  const result = await {call};"]
        if exp == "NaN":
            body.append("  assert.ok(Number.isNaN(result));")
        else:
            if delta.delta_kind == "return_type_changed" and delta.before.return_type:
                bt = delta.before.return_type
                body.append(
                    "  assert.ok(Array.isArray(result));" if bt == "Array"
                    else ("  assert.strictEqual(result, null);" if bt == "null" else f"  assert.strictEqual(typeof result, {json.dumps(bt)});")
                )
            body.append(f"  assert.deepStrictEqual(result, {exp});")
    else:
        return None
    hl = sanitize_text(delta.headline or "").replace('"', "'")
    lbl = f"{delta.target_symbol} [{delta.delta_kind}] - {hl}"
    return {"mp": norm, "s": sym, "l": lbl, "b": [sanitize_text(ln) for ln in body]}


def _svg_sprite() -> str:
    """Ultra-compact single-path 20x20 inline SVG sprite (stroke inherited via .ic CSS)."""
    defs = "".join(
        f'<symbol id="{k}" viewBox="0 0 20 20"><path d="{d}"/></symbol>'
        for k, d in (
            ("ib", "M6.2 2.2h7.6l4 4v7.6l-4 4H6.2l-4-4V6.2ZM10 6.4v4.4M10 13.8h.01"),
            ("iw", "M9.1 3.1a1 1 0 0 1 1.8 0l7 12.6a1 1 0 0 1-.9 1.5H3a1 1 0 0 1-.9-1.5ZM10 7.8v3.8M10 14.3h.01"),
            ("ip", "M17.5 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM6.8 10.2 9 12.4 13.5 7.7"),
            ("ist", "M10 2.3 16.4 4.8v4.8c0 4.1-2.6 6.9-6.4 8.1-3.8-1.2-6.4-4-6.4-8.1V4.8ZM10 6.8v3.7M10 13.3h.01"),
            ("iuv", "M10 2.5a7.5 7.5 0 0 1 6.5 3.8M17.5 10a7.5 7.5 0 0 1-3.8 6.5M10 17.5a7.5 7.5 0 0 1-6.5-3.8M2.5 10A7.5 7.5 0 0 1 6.3 3.5M8.4 8a1.7 1.7 0 1 1 2.7 1.4c-.7.5-1.1.9-1.1 1.7M10 14h.01"),
            ("icp", "M9 7h5.5a2 2 0 0 1 2 2v6.5a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2ZM13 7V4.5a2 2 0 0 0-2-2H5.5a2 2 0 0 0-2 2V12a2 2 0 0 0 2 2H7"),
            ("idf", "M6 4v12M14 4v12M3.5 7.5h5M11.5 12.5h5M14 10v5"),
            ("iex", "M10 12.5v-9M6.5 6.8 10 3.3l3.5 3.5M3.5 12.5v2.3a1.7 1.7 0 0 0 1.7 1.7h9.6a1.7 1.7 0 0 0 1.7-1.7v-2.3"),
            ("idl", "M10 3.5v9M6.5 9.2 10 12.7l3.5-3.5M3.5 13.5v1.3a1.7 1.7 0 0 0 1.7 1.7h9.6a1.7 1.7 0 0 0 1.7-1.7v-1.3"),
            ("isu", "M13.6 10a3.6 3.6 0 1 1-7.2 0 3.6 3.6 0 0 1 7.2 0ZM10 2.5v1.8M10 15.7v1.8M2.5 10h1.8M15.7 10h1.8M4.7 4.7 6 6M14 14l1.3 1.3M15.3 4.7 14 6M6 14l-1.3 1.3"),
            ("imo", "M16.2 12.6A6.8 6.8 0 0 1 7.4 3.8a6.8 6.8 0 1 0 8.8 8.8Z"),
            ("ihp", "M17.5 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM8.1 7.8a2 2 0 1 1 3.1 1.6c-.8.5-1.2 1-1.2 1.8M10 14.1h.01"),
            ("isr", "M14.1 8.8a5.3 5.3 0 1 1-10.6 0 5.3 5.3 0 0 1 10.6 0ZM12.8 12.8l3.7 3.7"),
            ("ich", "m5.5 7.8 4.5 4.6 4.5-4.6"),
            ("iar", "M3.5 10h12.5M11.6 5.6 16 10l-4.4 4.4"),
            ("iad", "M10 3.5v12.5M5.6 11.6 10 16l4.4-4.4"),
            ("iun", "M4.5 7.5H12a4.5 4.5 0 1 1 0 9H8.5M7.5 4.5 4.3 7.5l3.2 3"),
            ("imn", "M3.5 5.5h13M3.5 10h13M3.5 14.5h9"),
            ("ix", "m5.2 5.2 9.6 9.6M14.8 5.2l-9.6 9.6"),
            ("ipr", "m4.5 6.2 4.2 3.8-4.2 3.8M10.5 14.2h5.2"),
            ("ial", "M10 2.5 16.2 5v4.5c0 4-2.5 6.8-6.2 8-3.7-1.2-6.2-4-6.2-8V5ZM7.4 10.1 9.2 11.9 12.8 8.2"),
            ("igr", "M6.7 10a2.2 2.2 0 1 1-4.4 0 2.2 2.2 0 0 1 4.4 0ZM17.4 5.2a2.2 2.2 0 1 1-4.4 0 2.2 2.2 0 0 1 4.4 0ZM17.4 14.8a2.2 2.2 0 1 1-4.4 0 2.2 2.2 0 0 1 4.4 0ZM6.7 9.2 13 6M6.7 10.8 13 14"),
            ("ilk", "M8.5 11.5 11.5 8.5M7 9 5.5 10.5a3 3 0 0 0 4.2 4.2L11.2 13.2M13 11l1.5-1.5a3 3 0 0 0-4.2-4.2L8.8 6.8"),
            ("int", "M4.2 15.8h2.6l8.1-8.1-2.6-2.6-8.1 8.1v2.6ZM11 6.4l2.6 2.6"),
        )
    )
    return f'<svg hidden width="0" height="0" style="position:absolute"><defs>{defs}</defs></svg>'


def _render_coupled_banner(pairs: list[dict[str, Any]], ghost_failures: list[dict[str, Any]]) -> str:
    if not pairs and not ghost_failures:
        return ""
    u_tests = {(t.get("file_path", ""), t.get("bare_symbol") or t["test_symbol"]) for p in pairs for t in p["tests"]}
    g_cnt = len(ghost_failures) if ghost_failures else sum(1 for p in pairs for t in p["tests"] if t["is_ghost"])
    bits: list[str] = []
    if pairs:
        bits.append(f"{len(u_tests)} weakened test{'s' if len(u_tests) != 1 else ''} paired with {len(pairs)} blocked symbol{'s' if len(pairs) != 1 else ''}")
    if g_cnt:
        bits.append(f"{g_cnt} ghost failure{'s' if g_cnt != 1 else ''}")
    headline = " and ".join(bits)
    short_hl = f"{len(u_tests)} test{'s' if len(u_tests) != 1 else ''} / {len(pairs)} blocked" if pairs else f"{g_cnt} ghost fail{'s' if g_cnt != 1 else ''}"

    chips: list[str] = []
    for p in pairs[:4]:
        for t in p["tests"][:2]:
            rules = " + ".join(t["rules"])
            if t["test_idx"] is not None:
                chips.append(
                    f'<button type="button" class="coupled-chip" data-ji="{t["test_idx"]}" data-ri="{p["prod_idx"]}" data-rl="{_esc(p["prod_symbol"])}">'
                    f'{_ic("ilk")}<span class="mono">{_esc(p["prod_symbol"])}</span>{_ic("iar", "ic-xs")}'
                    f'<span class="mono">{_esc(t["short_symbol"])}</span><span class="t-w fw7">{_esc(rules)}</span></button>'
                )
            else:
                chips.append(
                    f'<span class="coupled-static"><span class="mono">{_esc(p["prod_symbol"])}</span>{_ic("iar", "ic-xs")}'
                    f'<span class="mono">{_esc(t["short_symbol"])}</span><span class="t-w fw7">{_esc(rules)}</span></span>'
                )
    tog = (
        f'<button type="button" class="btn-s cpl-tog" id="coupled-toggle" aria-expanded="false" aria-controls="coupled-links">'
        f'<span class="cpl-lbl"><span class="cpl-ex">Inspect pairs</span><span class="cpl-cl">Hide pairs</span></span>{_ic("ich", "cpl-ch")}</button>'
        if chips
        else ""
    )
    return (
        f'<section class="coupled-banner tn-w" aria-label="Coupled cover-up alert">'
        f'<div class="coupled-head"><div class="coupled-title">{_ic("iw", "t-w")}<strong>Cover-Up</strong>'
        f'<span class="cpl-full">{_esc(headline)}</span><span class="cpl-short">{_esc(short_hl)}</span></div>{tog}</div>'
        f'<div class="coupled-links" id="coupled-links" hidden>{"".join(chips)}</div></section>'
    )


def _render_contrast_strip(delta: ExecutionDelta, card: BehaviorDiffCard, card_idx: int, d_idx: int, card_effects: list[dict[str, str]]) -> str:
    badge = _DELTA_LABELS.get(delta.delta_kind, delta.delta_kind.upper())
    strength = _extract_catch_strength(delta, card)
    trans = _transition_label(delta)
    cparams = _extract_causal_params(delta)
    clbl = "Copy test" if delta.language == "python" else "Copy expect"
    call_html = _highlight_causal(delta.inputs_repr, cparams)
    rat_html = f'<div class="t-m ow">{_format_inline_code(delta.rationale)}</div>' if delta.rationale else ""
    c_strip = (
        '<div class="fxw g6"><span class="t-m">Causal trigger</span>'
        + "".join(f'<span class="causal-chip mono">{_esc(p)}</span>' for p in cparams)
        + "</div>"
        if cparams
        else ""
    )
    effects = _extract_effect_deltas(delta) or card_effects
    eff_html = ""
    if effects:
        erows = []
        for ef in effects:
            if ef["before"] or ef["after"]:
                erows.append(
                    f'<div class="fxw g8"><span class="eff-k">{_esc(ef["kind"])}</span>'
                    f'<span class="mono">{_esc(ef["target"])}</span>'
                    f'<span class="t-p mono ow">{_esc(ef["before"])}</span>{_ic("iar", "t-m")}'
                    f'<span class="t-b fw7 mono ow">{_esc(ef["after"])}</span></div>'
                )
            elif ef["summary"]:
                erows.append(f'<div class="fxw g8"><span class="eff-k">{_esc(ef["kind"])}</span><span>{_format_inline_code(ef["summary"])}</span></div>')
        eff_html = f'<div class="eff-list" aria-label="Side effect deltas">{"".join(erows)}</div>'

    tone = "bg-b t-b" if delta.delta_kind in {"exception_swallowed", "exception_introduced", "return_type_changed", "state_mutation_diff"} else ("bg-i t-i" if delta.delta_kind == "return_schema_extended" else "bg-w t-w")
    return (
        f'<article class="c-strip" data-dk="{_esc(delta.delta_kind)}">'
        f'<div class="c-head"><div class="fxw g8"><span class="dtag {tone}">{_esc(badge)}</span>{_strength_badge(strength)}<span class="c-trans fw7">{_esc(trans)}</span></div>'
        f'<button type="button" class="btn-s copy-btn" data-cd="{card_idx}:{d_idx}">{_ic("icp")}<span class="cp-s">{clbl}</span></button></div>'
        f'<div class="fxc g6"><div class="w-call mono ow">{call_html}</div>{c_strip}{rat_html}</div>'
        f'<div class="c-rail">'
        f'<div class="contrast-slot bd-p"><div class="sl-l t-p">{_ic("ip")}Before (Baseline)</div><div class="sl-v mono ow">{_esc(delta.before.display_short())}</div></div>'
        f'<div class="c-mid" aria-hidden="true"><span class="ah">{_ic("iar")}</span><span class="av">{_ic("iad")}</span></div>'
        f'<div class="contrast-slot tn-b"><div class="sl-l t-b">{_ic("ib")}After (PR)</div><div class="sl-v mono ow t-b fw7">{_esc(delta.after.display_short())}</div></div>'
        f'</div>{eff_html}</article>'
    )


def _render_blast_radius(blast: dict[str, Any] | None, card: BehaviorDiffCard, card_idx: int) -> str:
    if blast is None:
        return ""
    callers = blast["callers"]
    callers_2hop = blast.get("callers_2hop") or []
    eps = blast["entrypoints"]
    wtests = blast["weakened_tests"]
    if not callers and not callers_2hop and not eps and not wtests:
        return (
            f'<div class="blast-iso t-m" aria-label="Cross-file blast radius">'
            f'{_ic("igr", "ic-xs")}<span>0 internal static callers ({_esc(blast["analysis_scope"].replace("_", " "))})</span></div>'
        )

    cnodes: list[str] = []
    for ci, c in enumerate(callers):
        hid = " hidden" if ci >= _MAX_VISIBLE_CALLERS else ""
        xcls = " b-ovf" if ci >= _MAX_VISIBLE_CALLERS else ""
        p11 = '<span class="p11">PA011 BREAK</span>' if c["pa011"] else ""
        loc = f'{c["file_path"]}:{c["line"]}' if c["file_path"] else ""
        tcls = " tn-b bn-d" if c["pa011"] else ""
        act = (
            f'data-ji="{c["target_idx"]}" data-ri="{card_idx}" data-rl="{_esc(card.symbol)}"'
            if c["target_idx"] is not None
            else f'data-cp="{_esc(loc or c["caller_symbol"])}" data-ct="Copied caller path"'
        )
        cnodes.append(
            f'<button type="button" class="blast-node{tcls}{xcls}" data-blast-node="c{ci}" data-bc="mid" {act}{hid}>'
            f'<span class="bn-t"><b class="mono ow">{_esc(c["caller_symbol"])}</b>{p11}</span>'
            f'<span class="t-m mono ow">{_esc(loc)}</span></button>'
        )
    rem_c = len(callers) - _MAX_VISIBLE_CALLERS
    more = (
        f'<button type="button" class="btn-s" data-bexp="{card_idx}">Show {rem_c} more caller{"s" if rem_c != 1 else ""}</button>'
        if rem_c > 0
        else ""
    )

    rnodes: list[str] = []
    for hi, c2 in enumerate(callers_2hop[:6]):
        loc2 = f'{c2["file_path"]}:{c2["line"]}' if c2["file_path"] else ""
        via_attr = f' data-via="{_esc(",".join(c2["via"]))}"' if c2.get("via") else ""
        tag2 = f'2-HOP {c2["entrypoint_kind"]}'.strip() if c2.get("entrypoint_kind") else "2-HOP"
        act2 = (
            f'data-ji="{c2["target_idx"]}" data-ri="{card_idx}" data-rl="{_esc(card.symbol)}"'
            if c2.get("target_idx") is not None
            else f'data-cp="{_esc(loc2 or c2["caller_symbol"])}" data-ct="Copied 2-hop caller path"'
        )
        rnodes.append(
            f'<button type="button" class="blast-node tn-i bn-2h" data-blast-node="h{hi}" data-bc="right"{via_attr} {act2}>'
            f'<span class="t-i fw7">{_esc(tag2)}</span>'
            f'<b class="mono ow">{_esc(c2["caller_symbol"])}</b>'
            f'<span class="t-m mono ow">{_esc(loc2)}</span></button>'
        )
    for ei, ep in enumerate(eps[:6]):
        rnodes.append(f'<div class="blast-node tn-i" tabindex="0" data-blast-node="e{ei}" data-bc="right"><span class="t-i fw7">ENTRYPOINT</span><b class="mono ow">{_esc(ep)}</b></div>')
    for wi, wt in enumerate(wtests[:6]):
        rules_w = wt.get("rules") or []
        if len(rules_w) > 1:
            btxt = " + ".join(rules_w)
        else:
            btxt = "GHOST FAIL" if wt["is_ghost"] else "TEST WEAKENED"
        if wt.get("test_idx") is not None:
            rnodes.append(
                f'<button type="button" class="blast-node tn-w bn-w" data-blast-node="w{wi}" data-bc="right" data-ji="{wt["test_idx"]}" data-ri="{card_idx}" data-rl="{_esc(card.symbol)}">'
                f'<span class="t-w fw7">{_esc(btxt)}</span><b class="mono ow">{_esc(wt["short_symbol"])}</b></button>'
            )
        else:
            rnodes.append(f'<div class="blast-node tn-w bn-w" tabindex="0" data-blast-node="w{wi}" data-bc="right"><span class="t-w fw7">{_esc(btxt)}</span><b class="mono ow">{_esc(wt["short_symbol"])}</b></div>')

    sb: list[str] = []
    if callers:
        sb.append(f"{len(callers)} direct caller{'s' if len(callers) != 1 else ''}")
    if callers_2hop:
        sb.append(f"{len(callers_2hop)} 2-hop caller{'s' if len(callers_2hop) != 1 else ''}")
    elif blast["transitive_count"] > len(callers):
        sb.append(f"{blast['transitive_count']} transitive")
    if blast["affected_files_count"]:
        sb.append(f"{blast['affected_files_count']} file{'s' if blast['affected_files_count'] != 1 else ''}")
    if wtests:
        sb.append(f"{len(wtests)} weakened test{'s' if len(wtests) != 1 else ''}")
    if blast["has_pa011"]:
        sb.append("PA011 unchecked caller")

    gcls = "bf-3" if (cnodes and rnodes) else "bf-2"
    mcol = f'<div class="b-col"><div class="t-m fw7">Upstream Callers</div>{"".join(cnodes)}{more}</div>' if cnodes else ""
    if callers_2hop and (eps or wtests):
        rtitle = "2-Hop, Entrypoints and Tests"
    elif callers_2hop:
        rtitle = "2-Hop Callers"
    else:
        rtitle = "Entrypoints and Tests"
    rcol = f'<div class="b-col"><div class="t-m fw7">{rtitle}</div>{"".join(rnodes)}</div>' if rnodes else ""
    return (
        f'<div class="blast-sec" aria-label="Cross-file blast radius"><div class="sub-h">'
        f'<span class="sub-t">{_ic("igr")}Blast Radius Flow</span><span class="t-m">{_esc(", ".join(sb))}</span></div>'
        f'<div class="blast-flow {gcls}"><svg class="blast-svg" aria-hidden="true"></svg>'
        f'<div class="b-col"><div class="t-m fw7">Changed Symbol</div>'
        f'<div class="blast-node tn-b" tabindex="0" data-blast-node="src" data-bc="src"><b class="mono ow">{_esc(card.symbol)}</b><span class="t-m mono ow">{_esc(card.module_path)}</span></div></div>'
        f'{mcol}{rcol}</div></div>'
    )


def _render_ast_signals(card: BehaviorDiffCard) -> str:
    if not card.silent_lie_signals:
        return ""
    items: list[str] = []
    for sig in card.silent_lie_signals:
        ev = ""
        if sig.evidence_before or sig.evidence_after:
            ev_b = _format_inline_code(sig.evidence_before or "(none)", unify_arrow=False)
            ev_a = _format_inline_code(sig.evidence_after or "(none)", unify_arrow=False)
            ev = (
                f'<div class="ast-ev"><span class="t-p mono ow">{ev_b}</span>'
                f'<span class="c-mid" aria-hidden="true"><span class="ah">{_ic("iar")}</span><span class="av">{_ic("iad")}</span></span>'
                f'<span class="t-b fw6 mono ow">{ev_a}</span></div>'
            )
        rcls = "bg-b t-b" if sig.severity == "high" or sig.rule_id == "PA011" else "bg-w t-w"
        expl = f'<p class="t-m ow m0">{_format_inline_code(sig.explanation)}</p>' if sig.explanation else ""
        items.append(
            f'<div class="ast-row"><div class="fxw g8"><span class="ast-r mono {rcls}">{_esc(sig.rule_id)}</span>'
            f'<span class="t-m mono num fw6">L{sig.line}</span><strong class="ow">{_format_inline_code(sig.summary)}</strong></div>{expl}{ev}</div>'
        )
    return f'<div class="ast-sec" aria-label="Static AST signals"><div class="sub-h"><span class="sub-t">Static AST Signals</span><span class="t-m num">{len(card.silent_lie_signals)}</span></div><div class="fxc g10">{"".join(items)}</div></div>'


def _render_ghost_section(ghosts: list[dict[str, Any]]) -> str:
    if not ghosts:
        return ""
    rows = []
    for g in ghosts:
        fp = f'<span class="m-chip mono">{_esc(g["file_path"])}</span>' if g["file_path"] else ""
        rows.append(
            f'<div class="ast-row"><div class="fxw g8"><span class="dtag bg-b t-b">{_esc(g["rule_id"])}</span>'
            f'<b class="mono ow">{_esc(g["test_symbol"])}</b>{fp}</div>'
            f'<pre class="ghost-trace mono ow">{_esc(g["message"])}</pre></div>'
        )
    return f'<div class="ast-sec" aria-label="Baseline ghost test failures"><div class="sub-h"><span class="sub-t">Baseline Replay Failures</span><span class="t-m num">{len(ghosts)}</span></div><div class="fxc g10">{"".join(rows)}</div></div>'


def _is_card_unreached(dcov: dict[str, Any] | None) -> bool:
    if dcov is None:
        return False
    ver_st = str(dcov.get("verification_status") or "").upper()
    if ver_st == "NOT_APPLICABLE":
        return False
    return ver_st == "UNVERIFIED_UNREACHED" or dcov.get("status") == "unverified"


def _is_card_untouched_caller(card: BehaviorDiffCard) -> bool:
    if str(card.change_type).lower() == "untouched_caller":
        return True
    return (
        not (card.diff_excerpt or "").strip()
        and bool(card.silent_lie_signals)
        and all(s.rule_id == "PA011" for s in card.silent_lie_signals)
        and not card.divergent_deltas
    )


def _render_card(
    card: BehaviorDiffCard,
    idx: int,
    *,
    primary_line: int,
    blast: dict[str, Any] | None,
    card_ghosts: list[dict[str, Any]],
    coupled_tests: list[dict[str, Any]],
    diff_cov: dict[str, Any] | None,
    intent_aligned_count: int,
    has_diff: bool,
    compact_pass: bool,
) -> tuple[str, str]:
    has_div = bool(card.divergent_deltas)
    has_ast = bool(card.silent_lie_signals)
    is_unreached = _is_card_unreached(diff_cov)
    is_untouched_caller = _is_card_untouched_caller(card)
    is_pass_shape = card.verdict == "PASS" and not has_div and not has_ast and not card_ghosts
    vcls = "b" if card.verdict == "BLOCK" else ("w" if card.verdict == "WARN" else "p")
    lcode = _LANG_BADGE.get(card.language, "PY")

    if card.is_test:
        n_ast = len(card.silent_lie_signals)
        cases_lbl = f"{n_ast} test alert{'s' if n_ast != 1 else ''}"
    elif intent_aligned_count > 0 and is_pass_shape:
        cases_lbl = f"{intent_aligned_count} intent-aligned change{'s' if intent_aligned_count != 1 else ''}"
    elif is_untouched_caller and card.total_cases_run == 0:
        cases_lbl = "Cross-file PA011"
    elif card.total_cases_run == 0 and not has_div:
        cases_lbl = "Static AST"
    else:
        cases_lbl = f"{len(card.divergent_deltas)}/{card.total_cases_run} diverged"

    if is_pass_shape and is_unreached:
        ulines = diff_cov.get("unreached_lines") if diff_cov else []
        pct_i = diff_cov["pct"] if diff_cov else 0
        ulbl = f"Unreached L{','.join(str(x) for x in ulines[:3])} ({pct_i}% cov)" if ulines else f"Unreached ({pct_i}% cov)"
        diff_btn = (
            f'<button type="button" class="btn-s diff-toggle pass-r" data-idx="{idx}">{_ic("idf")}<span class="dt-t">Code Diff</span></button>'
            if has_diff and not compact_pass
            else ""
        )
        return (
            f'<section class="pass-row unreached-row card symbol-row" id="sym-{idx}" data-idx="{idx}">'
            f'<div class="pass-m"><span class="vp tn-w">{_ic("iw")}UNVERIFIED</span><b class="mono ow">{_esc(card.symbol)}</b>'
            f'<span class="t-m mono ow">{_esc(card.module_path)}</span><span class="m-chip">{lcode}</span>'
            f'<span class="cov-p bg-b t-b num">{_esc(ulbl)}</span>{diff_btn}</div>'
            f'<div class="diff-pane" id="diff-{idx}" hidden></div></section>'
        ), "unreached"

    if is_pass_shape:
        intent_badge = _strength_badge("INTENT_ALIGNED") if intent_aligned_count > 0 else ""
        if compact_pass:
            return (
                f'<section class="pass-row pass-m card symbol-row" id="sym-{idx}" data-idx="{idx}">'
                f'<span class="vp tn-p">PASS</span><b class="mono ow">{_esc(card.symbol)}</b>'
                f'<span class="t-m mono ow">{_esc(card.module_path)}</span><span class="m-chip">{lcode}</span>'
                f'{intent_badge}<span class="t-m num pass-r">{_esc(cases_lbl)}</span></section>'
            ), "pass"
        diff_btn = (
            f'<button type="button" class="btn-s diff-toggle" data-idx="{idx}">{_ic("idf")}<span class="dt-t">Code Diff</span></button>'
            if has_diff
            else ""
        )
        return (
            f'<section class="pass-row card symbol-row" id="sym-{idx}" data-idx="{idx}">'
            f'<div class="pass-m"><span class="vp tn-p">PASS</span><b class="mono ow">{_esc(card.symbol)}</b>'
            f'<span class="t-m mono ow">{_esc(card.module_path)}</span><span class="m-chip">{lcode}</span>'
            f'{intent_badge}<span class="pass-r fxw g8"><span class="t-m num">{_esc(cases_lbl)}</span>{diff_btn}</span></div>'
            f'<div class="diff-pane" id="diff-{idx}" hidden></div></section>'
        ), "pass"

    cov_html = ""
    if diff_cov is not None:
        ctxt = f"Unverified ({diff_cov['pct']}%)" if diff_cov["status"] == "unverified" else f"Diff Cov {diff_cov['pct']}%"
        ctone = "bg-p t-p" if diff_cov["status"] == "verified" else ("bg-w t-w" if diff_cov["status"] == "partial" else "bg-b t-b")
        cov_html = f'<span class="cov-p {ctone} num">{_esc(ctxt)}</span>'

    ceff = _extract_effect_deltas(card)
    c_html = (
        '<div class="fxc g12" aria-label="Behavioral witnesses">'
        + "".join(_render_contrast_strip(d, card, idx, di, ceff if di == 0 else []) for di, d in enumerate(card.divergent_deltas))
        + "</div>"
        if card.divergent_deltas
        else ""
    )
    diag = "" if _is_redundant_diag(card) else f'<p class="fw6 ow m0">{_format_inline_code(card.one_line_verdict)}</p>'
    c_lnk = ""
    if coupled_tests and coupled_tests[0].get("test_idx") is not None:
        c_lnk = (
            f'<button type="button" class="in-jmp bg-w t-w" data-ji="{coupled_tests[0]["test_idx"]}" data-ri="{idx}" data-rl="{_esc(card.symbol)}">'
            f'{_ic("ilk")}{len(coupled_tests)} weakened test{"s" if len(coupled_tests) != 1 else ""}</button>'
        )

    meta_chips: list[str] = [f'<span class="m-chip">{lcode}</span>']
    if card.is_test:
        meta_chips.append('<span class="m-chip">Test</span>')
    if is_untouched_caller:
        meta_chips.append('<span class="m-chip tn-b">Untouched Caller</span>')
    elif str(card.change_type).lower() in {"added", "deleted"}:
        meta_chips.append(f'<span class="m-chip">{_esc(card.change_type.title())}</span>')

    return (
        f'<section class="symbol-card card symbol-row" id="sym-{idx}" tabindex="-1" data-idx="{idx}">'
        f'<header class="fxc g8"><div class="c-tr"><div class="c-tl">'
        f'<span class="vp tn-{vcls}">{_v_ic(card.verdict)}{_esc(card.verdict)}</span>'
        f'<h2 class="sym-name mono ow">{_esc(card.symbol)}</h2></div>'
        f'<div class="fxw g12"><span class="fw7 t-{vcls} num">Risk {card.risk_score}</span>'
        f'<span class="t-m num">{_esc(cases_lbl)}</span>{cov_html}</div></div>'
        f'<div class="fxw g10 t-m"><span class="mono ow">{_esc(card.module_path)}:{primary_line}</span>'
        f'{"".join(meta_chips)}{c_lnk}</div></header>'
        f'{diag}'
        f'<div class="diff-pane" id="diff-{idx}" hidden></div>'
        f'<div class="fxc g16">{c_html}{_render_blast_radius(blast, card, idx)}{_render_ghost_section(card_ghosts)}{_render_ast_signals(card)}</div>'
        f'</section>'
    ), "active"


def render_html_report_v3(report: AutopsyReport, *, config: Any = None) -> str:
    """Render Behavior Diff Card v3.0 — compact offline Clinical Forensic Workbench."""
    div_total = sum(1 for d in report.execution_deltas if is_actionable_divergence(d))
    intent_total = sum(
        1
        for d in report.execution_deltas
        if getattr(d, "diverged", False)
        and str(getattr(d, "catch_strength", "") or "").strip().upper() == "INTENT_ALIGNED"
    )
    swal_total = sum(
        1
        for d in report.execution_deltas
        if is_actionable_divergence(d) and d.delta_kind == "exception_swallowed"
    )
    if swal_total == 0:
        swal_total = sum(
            1
            for d in report.execution_deltas
            if d.delta_kind == "exception_swallowed"
            and str(getattr(d, "catch_strength", "") or "").strip().upper() != "INTENT_ALIGNED"
        )
    vcls = "b" if report.verdict == "BLOCK" else ("w" if report.verdict == "WARN" else "p")
    compact_pass = len(report.cards) > _LARGE_PR_CARD_THRESHOLD
    min_chars = _resolve_min_chars(report, config)

    fn_lines: dict[tuple[str, str], int] = {}
    async_syms: set[tuple[str, str]] = set()
    static_or_cls_syms: set[tuple[str, str]] = set()
    for cf in report.changed_functions:
        if cf.after is not None:
            fn_lines[(cf.module_path, cf.qualname)] = cf.after.start_line
        elif cf.before is not None:
            fn_lines[(cf.module_path, cf.qualname)] = cf.before.start_line
        if (cf.before and cf.before.is_async) or (cf.after and cf.after.is_async):
            async_syms.add((cf.module_path, cf.qualname))
        if (
            (cf.before and (cf.before.is_staticmethod or cf.before.is_classmethod))
            or (cf.after and (cf.after.is_staticmethod or cf.after.is_classmethod))
        ):
            static_or_cls_syms.add((cf.module_path, cf.qualname))

    intent_by_card: dict[tuple[str, str], int] = {}
    for d in report.execution_deltas:
        if (
            getattr(d, "diverged", False)
            and str(getattr(d, "catch_strength", "") or "").strip().upper() == "INTENT_ALIGNED"
        ):
            k = (d.module_path, d.target_symbol)
            intent_by_card[k] = intent_by_card.get(k, 0) + 1

    sym_idx = {c.symbol: i for i, c in enumerate(report.cards)}
    ghosts = _extract_ghost_failures(report)
    coupled_pairs, coupled_by_prod = _build_coupled_pairs(report, ghosts)

    ghosts_by_card: dict[int, list[dict[str, Any]]] = {}
    for gf in ghosts:
        targets = [gf["target_symbol"], *(gf.get("linked_targets") or [])]
        matched = False
        for ts in targets:
            if not ts:
                continue
            if ts in sym_idx:
                ghosts_by_card.setdefault(sym_idx[ts], []).append(gf)
                matched = True
                break
            for i, c in enumerate(report.cards):
                if not c.is_test and c.symbol.split(".")[-1] == ts:
                    ghosts_by_card.setdefault(i, []).append(gf)
                    matched = True
                    break
            if matched:
                break

    rep_cov = _extract_diff_coverage(report)
    fp = hashlib.sha256(
        f"{report.target_name}|{report.before_ref}|{report.after_ref}|{len(report.cards)}|{report.silent_lie_score}".encode()
    ).hexdigest()[:12]

    active_html: list[str] = []
    unreached_html: list[str] = []
    pass_html: list[str] = []
    payload_cards: list[dict[str, Any]] = []
    r_blk: list[str] = []
    r_wrn: list[str] = []
    r_unv: list[str] = []
    r_pas: list[str] = []
    fstats: dict[str, dict[str, int]] = {}
    py_has_divs = False
    ts_has_divs = False

    for idx, card in enumerate(report.cards):
        mod_clean = sanitize_host_paths(card.module_path).replace("\\", "/")
        fs = fstats.setdefault(mod_clean, {"t": 0, "b": 0, "w": 0})
        fs["t"] += 1
        if card.verdict == "BLOCK":
            fs["b"] += 1
        elif card.verdict == "WARN":
            fs["w"] += 1

        pline = _extract_primary_line(card, fn_lines)
        ctests = coupled_by_prod.get(idx, [])
        cghosts = ghosts_by_card.get(idx, [])
        blast = _extract_blast_radius(card, idx, report, ctests, sym_idx)
        dcov = _extract_diff_coverage(card)
        intent_cnt = intent_by_card.get((card.module_path, card.symbol), 0)

        has_div = bool(card.divergent_deltas)
        has_ast = bool(card.silent_lie_signals)
        has_sw = any(d.delta_kind == "exception_swallowed" for d in card.divergent_deltas)
        is_unreached = _is_card_unreached(dcov)
        clean_pre = card.verdict == "PASS" and not has_div and not has_ast and not cghosts and not is_unreached

        raw_diff = sanitize_text(card.diff_excerpt or "")
        if compact_pass and clean_pre:
            stored_diff = ""
        else:
            if len(raw_diff) > _MAX_DIFF_CHARS_PER_CARD:
                raw_diff = raw_diff[:_MAX_DIFF_CHARS_PER_CARD] + "\n... [diff truncated for compact HTML]"
            stored_diff = raw_diff

        chtml, bucket = _render_card(
            card,
            idx,
            primary_line=pline,
            blast=blast,
            card_ghosts=cghosts,
            coupled_tests=ctests,
            diff_cov=dcov,
            intent_aligned_count=intent_cnt,
            has_diff=bool(stored_diff.strip()),
            compact_pass=compact_pass,
        )
        if bucket == "pass":
            pass_html.append(chtml)
        elif bucket == "unreached":
            unreached_html.append(chtml)
        else:
            active_html.append(chtml)

        is_clean = bucket == "pass"
        is_unr_bucket = bucket == "unreached"
        rlbl = _rail_label(card.symbol)
        rttl = f' title="{_esc(card.symbol)}"' if rlbl != card.symbol else ""
        if is_clean:
            ritem = f'<a class="r-it" href="#sym-{idx}" data-ri="{idx}"{rttl}><i class="r-dot"></i><span class="r-nm mono">{_esc(rlbl)}</span><span class="t-m num">0</span></a>'
            r_pas.append(ritem)
        elif is_unr_bucket:
            pct_i = dcov["pct"] if dcov else 0
            ritem = f'<a class="r-it r-warn" href="#sym-{idx}" data-ri="{idx}"{rttl}><span class="r-st">{_ic("iw")}</span><span class="r-nm mono">{_esc(rlbl)}</span><span class="t-w num">{pct_i}%</span></a>'
            r_unv.append(ritem)
        else:
            ritem = f'<a class="r-it r-{card.verdict.lower()}" href="#sym-{idx}" data-ri="{idx}"{rttl}><span class="r-st">{_v_ic(card.verdict)}</span><span class="r-nm mono">{_esc(rlbl)}</span><span class="t-m num">{card.risk_score}</span></a>'
            (r_blk if card.verdict == "BLOCK" else (r_wrn if card.verdict == "WARN" else r_pas)).append(ritem)

        is_async = (card.module_path, card.symbol) in async_syms
        is_sc = (card.module_path, card.symbol) in static_or_cls_syms
        ceff = _extract_effect_deltas(card)
        d_pay: list[dict[str, Any]] = []
        for di, d in enumerate(card.divergent_deltas):
            py_d = _py_test_desc(d, is_async, is_static_or_class_method=is_sc)
            ts_d = _ts_test_desc(d)
            if py_d is not None:
                py_has_divs = True
            if ts_d is not None:
                ts_has_divs = True
            cparams = _extract_causal_params(d)
            edeltas = _extract_effect_deltas(d) or (ceff if di == 0 else [])
            ef_strs: list[str] = []
            for ef in edeltas:
                if ef["target"] and (ef["before"] or ef["after"]):
                    ef_strs.append(sanitize_text(f"{ef['target']} ({ef['before']} -> {ef['after']})"))
                elif ef["summary"]:
                    ef_strs.append(sanitize_text(ef["summary"]))
            d_pay.append({
                "k": _DELTA_LABELS.get(d.delta_kind, d.delta_kind.upper()),
                "in": sanitize_text(d.inputs_repr),
                "bf": sanitize_text(d.before.display_short()),
                "af": sanitize_text(d.after.display_short()),
                "rp": format_regression_test(d, card=card, is_async=is_async, is_static_or_class_method=is_sc),
                **({"cp": cparams} if cparams else {}),
                **({"ef": ef_strs} if ef_strs else {}),
                **({"py": py_d} if py_d else {}),
                **({"ts": ts_d} if ts_d else {}),
            })

        lcode = _LANG_BADGE.get(card.language, "PY")
        extra_tokens = [
            lcode,
            "unverified unreached" if is_unr_bucket else "",
            "intent_aligned" if intent_cnt > 0 else "",
            *(s.rule_id for s in card.silent_lie_signals),
            *(d.delta_kind for d in card.divergent_deltas),
            *(g["rule_id"] for g in cghosts),
        ]
        extra_q = " ".join(tok for tok in extra_tokens if tok).lower()

        rec: dict[str, Any] = {
            "i": idx,
            "s": sanitize_text(card.symbol),
            "f": mod_clean,
            "ln": pline,
            "v": card.verdict,
            "fl": (1 if has_div else 0) | (2 if has_ast else 0) | (4 if has_sw else 0) | (8 if card.is_test else 0) | (16 if is_clean else 0) | (32 if is_unr_bucket else 0),
        }
        if extra_q != "py":
            rec["q"] = sanitize_text(extra_q)
        if card.risk_score:
            rec["r"] = card.risk_score
        if not is_clean and not is_unr_bucket:
            rec["rl"] = sorted({s.rule_id for s in card.silent_lie_signals}) or ["PA-DYN"]
            rec["ap"] = "#" if card.language == "python" else "//"
            if card.silent_lie_signals:
                rec["sg"] = [{"r": s.rule_id, "l": s.line, "sm": sanitize_text(s.summary)} for s in card.silent_lie_signals]
            if d_pay:
                rec["dl"] = d_pay
            if blast and blast["callers"]:
                rec["ca"] = [sanitize_text(f"{c['file_path']}:{c['line']} ({c['caller_symbol']})") for c in blast["callers"][:6]]
            if ctests:
                rec["ct"] = [sanitize_text(t["test_symbol"]) for t in ctests]
        if stored_diff:
            rec["df"] = stored_diff
        payload_cards.append(rec)

    file_filter_html = ""
    if len(fstats) > 1:
        fopts = [
            f'<button type="button" class="f-opt active" role="option" aria-selected="true" data-fv="">'
            f'<span class="f-on">All Files ({len(fstats)})</span><span class="t-m num">{len(report.cards)}</span></button>'
        ]
        for fp_k, st in sorted(fstats.items()):
            bd = (f'<span class="t-b num fw7">{st["b"]}B</span>' if st["b"] else "") + (f'<span class="t-w num fw7">{st["w"]}W</span>' if st["w"] else "")
            fopts.append(
                f'<button type="button" class="f-opt" role="option" aria-selected="false" data-fv="{_esc(fp_k)}">'
                f'<span class="f-on mono">{_esc(fp_k)}</span><span class="f-om">{bd}<span class="t-m num">{st["t"]}</span></span></button>'
            )
        file_filter_html = (
            f'<div class="ff-w"><button type="button" id="file-filter" class="f-trg" aria-haspopup="listbox" aria-expanded="false" aria-controls="file-popover" data-value="">'
            f'<span class="f-tl">All Files ({len(fstats)})</span>{_ic("ich")}</button>'
            f'<div class="f-pop" id="file-popover" role="listbox" aria-label="Filter by file" hidden>{"".join(fopts)}</div></div>'
        )

    is_pure_clean = not active_html and not unreached_html and bool(pass_html)
    rg: list[str] = []
    if r_blk:
        rg.append(f'<div class="fxc g4 r-grp" data-rg="block"><div class="r-gt"><span>BLOCK</span><span class="num r-gc">{len(r_blk)}</span></div>{"".join(r_blk)}</div>')
    if r_wrn:
        rg.append(f'<div class="fxc g4 r-grp" data-rg="warn"><div class="r-gt"><span>WARN</span><span class="num r-gc">{len(r_wrn)}</span></div>{"".join(r_wrn)}</div>')
    if r_unv:
        rg.append(f'<div class="fxc g4 r-grp" data-rg="unverified"><div class="r-gt"><span class="t-w">UNVERIFIED</span><span class="num r-gc">{len(r_unv)}</span></div>{"".join(r_unv)}</div>')
    if r_pas:
        rpg_open = " open" if is_pure_clean else ""
        rg.append(f'<details class="r-pg r-grp" data-rg="pass"{rpg_open}><summary class="r-gt"><span class="r-pg-l">{_ic("ich", "ic-xs")}PASS Clean</span><span class="num r-gc">{len(r_pas)}</span></summary><div class="fxc g4">{"".join(r_pas)}</div></details>')

    clean_banner = ""
    if is_pure_clean:
        n_sym = len(pass_html)
        tot_probes = len(report.execution_deltas)
        probe_bit = (
            f'<span class="m-chip num">{tot_probes}/{tot_probes} sandbox probes identical</span>'
            if tot_probes > 0
            else ""
        )
        cov_bit = (
            f'<span class="m-chip num">Diff Cov {rep_cov["pct"]}%</span>'
            if rep_cov is not None and rep_cov["status"] == "verified"
            else ""
        )
        clean_banner = (
            f'<section class="clean-banner tn-p" aria-label="Clean verification summary">'
            f'<div class="fxw g10">{_ic("ip", "t-p")}<strong>All {n_sym} changed symbol{"s" if n_sym != 1 else ""} verified clean</strong>'
            f'<span class="m-chip">0 static AST signals</span>{probe_bit}{cov_bit}</div></section>'
        )

    unreached_sec = ""
    if unreached_html:
        unreached_sec = (
            f'<details class="pass-box unreached-box" id="unreached-containment" open>'
            f'<summary class="p-sum"><span class="fxw g10">{_ic("iw", "t-w")}<strong>Unverified / Unreached Symbols</strong>'
            f'<span class="m-chip tn-w num">{len(unreached_html)}</span></span>'
            f'<span class="p-tog t-m fw6"><span class="p-ex">Expand list</span><span class="p-cl">Collapse list</span>{_ic("ich", "ic-xs p-ch")}</span></summary>'
            f'<div class="p-list">{"".join(unreached_html)}</div></details>'
        )

    pass_sec = ""
    if pass_html:
        popen = " open" if not active_html else ""
        omit_banner = '<div class="diff-empty">Diff omitted on clean PASS symbol in large PR to keep HTML compact.</div>' if compact_pass else ""
        pass_sec = (
            f'<details class="pass-box" id="pass-containment"{popen}>'
            f'<summary class="p-sum"><span class="fxw g10">{_ic("ip", "t-p")}<strong>Verified Clean Symbols</strong>'
            f'<span class="m-chip num">{len(pass_html)}</span></span>'
            f'<span class="p-tog t-m fw6"><span class="p-ex">Expand list</span><span class="p-cl">Collapse list</span>{_ic("ich", "ic-xs p-ch")}</span></summary>'
            f'<div class="p-list">{omit_banner}{"".join(pass_html)}</div></details>'
        )

    sup_sec = ""
    if report.suppressed_signals:
        srows = "".join(
            f'<div class="sup-r"><span class="ast-r bg-i t-i mono">{_esc(s.rule_id)}</span><span class="t-m mono">{_esc(s.file_path)}:{s.line}</span>'
            f'<span class="m-chip">{_esc(s.source)}</span><span>{_format_inline_code(s.reason)}</span></div>'
            for s in report.suppressed_signals
        )
        sup_sec = (
            f'<details class="pass-box" aria-label="Suppressed findings audit"><summary class="p-sum">'
            f'<span class="fxw g10">{_ic("ial")}<strong>Justified Suppressions Audit</strong>'
            f'<span class="m-chip num">{len(report.suppressed_signals)}</span></span>'
            f'<span class="p-tog t-m fw6"><span class="p-ex">Inspect audit</span><span class="p-cl">Hide audit</span>{_ic("ich", "ic-xs p-ch")}</span></summary>'
            f'<div class="p-list">{srows}</div></details>'
        )

    slines = [
        f"Overall Verdict: {report.verdict} (Score {report.silent_lie_score} / 100)",
        f"Static AST Signals: {len(report.cheat_signals)}",
        f"Diverged Sandbox Probes: {div_total} / {len(report.execution_deltas)}",
        f"Swallowed Exceptions: {swal_total}",
    ]
    if intent_total > 0:
        slines.append(f"Intent-Aligned Changes: {intent_total} (excluded from regressions)")
    sb_raw = _get(report, "score_breakdown")
    if sb_raw:
        slines.append(f"Breakdown: {sb_raw}")
    syn = list(_get(report, "synergy_flags", default=[]) or [])
    if syn:
        slines.append(f"Synergy: {', '.join(str(x) for x in syn)}")
    if rep_cov is not None:
        slines.append(f"Diff Coverage: {rep_cov['pct']}% ({rep_cov['status']})")
    spop_li = "".join(f"<li>{_esc(x)}</li>" for x in slines)

    dl_py = f'<button type="button" class="btn-s" id="download-tests-btn">{_ic("idl")}<span id="dl-py-l">Download tests (.py)</span></button>' if py_has_divs else ""
    dl_ts = f'<button type="button" class="btn-s" id="download-ts-tests-btn">{_ic("idl")}<span id="dl-ts-l">Download TS tests (.mjs)</span></button>' if ts_has_divs else ""
    t_tab = '<button type="button" class="r-tab" data-flt="test" aria-pressed="false">Tests</button>' if any(c.is_test for c in report.cards) else ""

    payload = redact_value(
        {
            "fp": fp,
            "t": sanitize_text(report.target_name),
            "v": report.verdict,
            "sc": report.silent_lie_score,
            "mc": min_chars,
            "cp": 1 if compact_pass else 0,
            "c": payload_cards,
        }
    )
    # Restore syntax-safe Python bodies in payload after generic redact_value pass
    for c_rec in payload.get("c", []):
        for d_rec in c_rec.get("dl", []):
            if "py" in d_rec and isinstance(d_rec["py"], dict) and "b" in d_rec["py"]:
                d_rec["py"]["b"] = [_redact_python_code_safely(ln) for ln in d_rec["py"]["b"]]
            if "rp" in d_rec and isinstance(d_rec["rp"], str):
                d_rec["rp"] = _redact_python_code_safely(d_rec["rp"])

    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>PR-Autopsy Behavior Diff Card | {_esc(report.target_name)}</title>'
        f'<style>{_COMPACT_CSS}</style></head><body>{_svg_sprite()}'
        '<header class="cmd" role="banner"><div class="cmd-l">'
        f'<button type="button" class="ib r-tog" id="rail-toggle" aria-label="Toggle symbol index" aria-expanded="false" aria-controls="triage-rail">{_ic("imn")}</button>'
        f'<span class="vp tn-{vcls}">{_v_ic(report.verdict)}{_esc(report.verdict)}</span>'
        f'<h1 class="t-ttl" title="{_esc(report.target_name)}">{_esc(report.target_name)}</h1>'
        '<div class="g-proj" id="gate-projection" aria-live="polite" hidden></div></div>'
        '<div class="cmd-m" role="group" aria-label="Key metrics"><div class="m-wrap">'
        f'<button type="button" class="m-btn" id="score-metric-btn" title="Silent-Lie Score methodology" aria-expanded="false" aria-controls="score-popover"><span class="t-m ml-f">Score</span><span class="t-m ml-s">Score</span><span class="t-m ml-xs">Sc</span><strong class="num {"t-b" if report.silent_lie_score >= 45 else ""}">{report.silent_lie_score}</strong></button>'
        f'<div class="s-pop" id="score-popover" hidden><div class="fw7">Score Methodology</div><ul class="s-ul">{spop_li}</ul></div></div>'
        f'<button type="button" class="m-btn" data-ft="ast" title="Static AST signals"><span class="t-m ml-f">Signals</span><span class="t-m ml-s">AST</span><strong class="num">{len(report.cheat_signals)}</strong></button>'
        f'<button type="button" class="m-btn" data-ft="diverged" title="Actionable diverged sandbox probes"><span class="t-m ml-f">Diverged</span><span class="t-m ml-s">Div</span><strong class="num {"t-b" if div_total else ""}">{div_total}/{len(report.execution_deltas)}</strong></button>'
        f'<button type="button" class="m-btn" data-ft="swallow" title="Swallowed exceptions"><span class="t-m ml-f">Swallowed</span><span class="t-m ml-s">Swal</span><span class="t-m ml-xs">Sw</span><strong class="num {"t-b" if swal_total else ""}">{swal_total}</strong></button></div>'
        '<div class="cmd-r">'
        f'<button type="button" class="ib" id="theme-toggle" aria-label="Switch to dark theme" title="Toggle color theme"><span class="th-d">{_ic("imo")}</span><span class="th-l">{_ic("isu")}</span></button>'
        f'<button type="button" class="ib hp-b" id="help-toggle" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)">{_ic("ihp")}</button>'
        f'<button type="button" class="btn-p" id="export-open-btn">{_ic("iex")}<span class="ex-l">Export Review</span></button>'
        '</div></header>'
        '<div class="r-bk" id="rail-backdrop" hidden></div><div class="wb">'
        '<aside class="triage-rail" id="triage-rail" tabindex="0" aria-label="Symbol triage index">'
        f'<div class="r-mob-hd"><strong>Symbol Index</strong><button type="button" class="ib r-cls" id="rail-close" aria-label="Close symbol index">{_ic("ix")}</button></div>'
        '<div class="fxc g10">'
        f'<div class="s-wrap"><span class="s-ic" aria-hidden="true">{_ic("isr")}</span><input type="search" id="symbol-search" class="s-in" placeholder="Search symbol or rule (/)" aria-label="Filter symbols" autocomplete="off"></div>'
        f'{file_filter_html}'
        f'<div class="r-tabs" role="group" aria-label="Filter symbols by signal">'
        f'<button type="button" class="r-tab active" data-flt="all" aria-pressed="true">All <span class="num">{len(report.cards)}</span></button>'
        f'<button type="button" class="r-tab" data-flt="diverged" aria-pressed="false">Diverged</button>'
        f'<button type="button" class="r-tab" data-flt="ast" aria-pressed="false">AST</button>'
        f'{t_tab}</div>'
        '<div class="f-st" id="filter-status" hidden><span id="match-count" role="status" class="num"></span><button type="button" class="btn-lk" id="reset-filters">Reset</button></div></div>'
        f'<nav class="fxc g12" aria-label="Changed symbols">{"".join(rg)}</nav>'
        '<div class="r-ft"><button type="button" class="btn-lk" id="rail-help-trigger">Keyboard shortcuts (?)</button></div></aside>'
        '<main class="stage" aria-label="PR-Autopsy Behavior Diff Card">'
        f'{_render_coupled_banner(coupled_pairs, ghosts)}{clean_banner}'
        '<div id="empty-filter-state" class="emp-st" hidden><strong>No symbols match the current filter</strong><button type="button" class="btn-s" id="empty-reset-btn">Clear all filters</button></div>'
        f'<div id="cards-root">{"".join(active_html)}</div>{unreached_sec}{pass_sec}{sup_sec}</main></div>'
        f'<div class="u-toast" id="undo-toast" role="status" aria-live="polite" hidden><span class="fw6" id="toast-msg"></span><button type="button" class="btn-s" id="toast-undo-btn">{_ic("iun")}Undo</button></div>'
        '<dialog class="mdl" id="export-dialog" aria-labelledby="ed-t">'
        f'<div class="m-hd"><h2 id="ed-t">Export Review Package</h2><button type="button" class="ib" data-cdlg="export-dialog" aria-label="Close">{_ic("ix")}</button></div>'
        '<div class="m-bd"><div class="t-sum" id="export-triage-summary"></div>'
        '<div class="fxw g8" role="group" aria-label="Export scope"><span class="t-m fw7">Scope</span>'
        '<button type="button" class="sc-b active" data-export-scope="all" aria-pressed="true">All</button>'
        '<button type="button" class="sc-b" data-export-scope="filtered" aria-pressed="false">Current Filter</button>'
        '<button type="button" class="sc-b" data-export-scope="blockers" aria-pressed="false">Confirmed Blockers</button></div>'
        '<div class="fxw g8">'
        f'<button type="button" class="btn-p" id="export-copy-md">{_ic("icp")}<span class="cp-s">Copy GitHub Review</span></button>'
        f'<button type="button" class="btn-s" id="export-copy-prompt">{_ic("ipr")}<span class="cp-s">Copy Agent Fix Pack</span></button>'
        f'{dl_py}{dl_ts}</div>'
        '<div class="r-tabs" role="tablist" aria-label="Export preview">'
        '<button type="button" class="r-tab active" data-preview-tab="md" role="tab" aria-selected="true">GitHub Review</button>'
        '<button type="button" class="r-tab" data-preview-tab="prompt" role="tab" aria-selected="false">Agent Fix Prompt</button>'
        '<button type="button" class="r-tab" data-preview-tab="exemptions" role="tab" aria-selected="false">Exemptions</button></div>'
        '<pre class="ex-prev mono" id="export-preview"></pre>'
        '<div class="ex-ft"><span class="t-m" id="storage-note">Review marks are stored locally in this browser only.</span><button type="button" class="btn-lk" id="reset-triage-btn">Reset all marks</button></div></div></dialog>'
        '<dialog class="mdl mdl-sm" id="help-dialog" aria-labelledby="hd-t">'
        f'<div class="m-hd"><h2 id="hd-t">Keyboard Shortcuts</h2><button type="button" class="ib" data-cdlg="help-dialog" aria-label="Close">{_ic("ix")}</button></div>'
        '<div class="m-bd" id="help-body"></div></dialog>'
        '<dialog class="mdl mdl-sm" id="manual-copy-dialog" aria-labelledby="mc-t">'
        f'<div class="m-hd"><h2 id="mc-t">Clipboard Access Restricted</h2><button type="button" class="ib" data-cdlg="manual-copy-dialog" aria-label="Close">{_ic("ix")}</button></div>'
        '<div class="m-bd"><p class="t-m m0">Automatic copy was blocked. Press Ctrl+C to copy the selected text below.</p>'
        '<textarea class="mc-ar mono" id="manual-copy-area" rows="8" readonly aria-label="Text to copy manually"></textarea></div></dialog>'
        f'<script type="application/json" id="autopsy-payload">{_json_island(payload)}</script>'
        f'<script>{_COMPACT_JS}</script></body></html>'
    )


def write_html_report_v3(report: AutopsyReport, output_path: Path, *, config: Any = None) -> Path:
    """Write standalone Behavior Diff Card v3.0 HTML report to disk (UTF-8 without BOM)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report_v3(report, config=config), encoding="utf-8")
    return output_path


_CSS_V3 = """
:root {
  color-scheme: light;
  --bg: oklch(0.972 0.004 85); --sf: oklch(0.996 0.002 85); --sub: oklch(0.955 0.005 85); --hov: oklch(0.938 0.006 85);
  --ink: oklch(0.195 0.014 260); --mut: oklch(0.415 0.016 260); --ln: oklch(0.885 0.008 85); --lns: oklch(0.755 0.012 260);
  --acc: oklch(0.455 0.145 256); --acci: oklch(0.985 0.004 256); --accs: oklch(0.942 0.026 256);
  --blk: oklch(0.475 0.185 26); --blkb: oklch(0.962 0.024 26); --blkl: oklch(0.840 0.075 26);
  --wrn: oklch(0.475 0.135 64); --wrnb: oklch(0.968 0.028 75); --wrnl: oklch(0.855 0.085 75);
  --pas: oklch(0.435 0.125 155); --pasb: oklch(0.962 0.024 155); --pasl: oklch(0.840 0.070 155);
  --int: oklch(0.435 0.095 256); --intb: oklch(0.950 0.022 256); --intl: oklch(0.830 0.065 256);
  --dbg: oklch(0.984 0.003 85); --dab: oklch(0.952 0.032 155); --dai: oklch(0.355 0.115 155);
  --ddb: oklch(0.952 0.030 26); --ddi: oklch(0.405 0.165 26); --dpd: oklch(0.948 0.004 85);
  --mkb: oklch(0.925 0.075 86); --mki: oklch(0.24 0.04 55);
  --shf: 0 2px 6px oklch(0.18 0.01 260 / 0.10), 0 14px 36px oklch(0.18 0.01 260 / 0.14);
  --sans: "Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, "Helvetica Neue", "Noto Sans SC", sans-serif;
  --mono: "Cascadia Mono", "Cascadia Code", "JetBrains Mono", ui-monospace, Consolas, monospace;
}
[data-theme="dark"] {
  color-scheme: dark;
  --bg: oklch(0.162 0.010 260); --sf: oklch(0.198 0.011 260); --sub: oklch(0.232 0.012 260); --hov: oklch(0.268 0.014 260);
  --ink: oklch(0.928 0.008 260); --mut: oklch(0.745 0.014 260); --ln: oklch(0.288 0.012 260); --lns: oklch(0.420 0.016 260);
  --acc: oklch(0.715 0.135 252); --acci: oklch(0.155 0.018 252); --accs: oklch(0.258 0.042 252);
  --blk: oklch(0.755 0.155 24); --blkb: oklch(0.240 0.045 24); --blkl: oklch(0.435 0.095 24);
  --wrn: oklch(0.805 0.125 76); --wrnb: oklch(0.248 0.040 76); --wrnl: oklch(0.455 0.085 76);
  --pas: oklch(0.765 0.125 155); --pasb: oklch(0.232 0.038 155); --pasl: oklch(0.420 0.080 155);
  --int: oklch(0.765 0.110 252); --intb: oklch(0.248 0.040 252); --intl: oklch(0.440 0.082 252);
  --dbg: oklch(0.175 0.010 260); --dab: oklch(0.228 0.042 155); --dai: oklch(0.815 0.115 155);
  --ddb: oklch(0.232 0.045 24); --ddi: oklch(0.820 0.125 24); --dpd: oklch(0.185 0.010 260);
  --mkb: oklch(0.35 0.08 75); --mki: oklch(0.95 0.02 85);
  --shf: 0 2px 6px oklch(0 0 0 / 0.36), 0 18px 42px oklch(0 0 0 / 0.54);
}
.theme-switching, .theme-switching * { transition: none !important; }
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
::selection { background: var(--accs); color: var(--ink); }
:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--ink); font-family: var(--sans); font-size: 16px; line-height: 1.55; -webkit-font-smoothing: antialiased; overflow-x: clip; }
@media (forced-colors: none) {
  :is(html, body, .triage-rail, .cmd-m, .diff-scroll, .ex-prev, .f-pop, .m-bd, .r-tabs) { scrollbar-width: none; -ms-overflow-style: none; }
  :is(html, body, .triage-rail, .cmd-m, .diff-scroll, .ex-prev, .f-pop, .m-bd, .r-tabs)::-webkit-scrollbar { display: none; }
}
.mono, code, pre, kbd { font-family: var(--mono); font-size: 1rem; font-variant-ligatures: none; }
.num { font-variant-numeric: tabular-nums; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.m0 { margin: 0; } .ow { overflow-wrap: anywhere; word-break: break-word; }
.fw6 { font-weight: 600; } .fw7 { font-weight: 700; }
.fxc { display: flex; flex-direction: column; } .fxw { display: flex; flex-wrap: wrap; align-items: center; }
.g4 { gap: 4px; } .g6 { gap: 6px; } .g8 { gap: 8px; } .g10 { gap: 10px; } .g12 { gap: 12px; } .g16 { gap: 16px; }
.t-m { color: var(--mut); } .t-b { color: var(--blk); } .t-w { color: var(--wrn); } .t-p { color: var(--pas); } .t-i { color: var(--int); }
.bg-b { background: var(--blkb); } .bg-w { background: var(--wrnb); } .bg-p { background: var(--pasb); } .bg-i { background: var(--intb); }
.bd-b { border: 1px solid var(--blkl); } .bd-w { border: 1px solid var(--wrnl); } .bd-p { border: 1px solid var(--pasl); } .bd-i { border: 1px solid var(--intl); }
.tn-b { background: var(--blkb); color: var(--blk); border: 1px solid var(--blkl); }
.tn-w { background: var(--wrnb); color: var(--wrn); border: 1px solid var(--wrnl); }
.tn-p { background: var(--pasb); color: var(--pas); border: 1px solid var(--pasl); }
.tn-i { background: var(--intb); color: var(--int); border: 1px solid var(--intl); }

.ic { width: 18px; height: 18px; flex-shrink: 0; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
.ic-xs { width: 16px; height: 16px; }
.ic-code { font-family: var(--mono); font-size: 1rem; background: var(--sub); padding: 1px 6px; border-radius: 5px; overflow-wrap: anywhere; }
.c-strip .ic-code, .ast-row .ic-code { background: var(--sf); border: 1px solid var(--ln); }
.ast-ev .ic-code { background: var(--sub); border: 1px solid var(--ln); color: inherit; }

button { font-family: var(--sans); font-size: 1rem; line-height: 1.2; color: var(--ink); background: transparent; border: 1px solid transparent; padding: 0; margin: 0; cursor: pointer; white-space: nowrap; caret-color: var(--acc); }
button:disabled { opacity: 0.48; cursor: not-allowed; }
button > * { transition: transform 90ms ease; }
button:active:not(:disabled) > * { transform: scale(0.97); }
.btn-p, .btn-s, .ib, .tri-btn, .sc-b, .tpl-c, .f-trg, .diff-mode-btn { min-height: 40px; border-radius: 8px; display: inline-flex; align-items: center; justify-content: center; gap: 8px; transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease; }
.btn-p { background: var(--acc); color: var(--acci); font-weight: 600; padding: 0 15px; }
.btn-s, .sc-b, .tpl-c, .diff-mode-btn { background: var(--sf); border-color: var(--lns); font-weight: 600; padding: 0 13px; }
.ib { width: 40px; height: 40px; background: var(--sf); border-color: var(--lns); }
.btn-lk { min-height: 40px; padding: 0 8px; color: var(--acc); font-weight: 600; border-radius: 6px; display: inline-flex; align-items: center; }
.copy-btn { min-width: 132px; }
@media (hover: hover) and (pointer: fine) {
  .btn-p:hover:not(:disabled) { filter: brightness(1.07); }
  :is(.btn-s, .ib, .sc-b, .tpl-c, .f-trg, .diff-mode-btn):hover:not(:disabled), .f-opt:hover, .coupled-chip:hover { background: var(--hov); }
  .btn-lk:hover:not(:disabled) { background: var(--accs); }
  .m-btn:hover, .r-it:hover { background: var(--sub); }
  .r-tab:hover { color: var(--ink); }
  .tri-btn:hover { background: var(--sf); color: var(--ink); }
}
@media (pointer: coarse) {
  :is(.btn-p, .btn-s, .ib, .tri-btn, .sc-b, .tpl-c, .f-trg, .diff-mode-btn, .r-tab, .m-btn, .coupled-chip) { min-height: 44px; }
  .ib { width: 44px; height: 44px; }
}

.cmd, .f-opt, .f-st, .r-gt, .coupled-head, .return-crumb, .c-tr, .tri-bar, .c-head, .sub-h, .diff-mode-bar, .p-sum, .m-hd, .ex-ft, .k-r { display: flex; align-items: center; justify-content: space-between; }
.cmd { position: sticky; top: 0; z-index: 40; min-height: 64px; background: var(--sf); border-bottom: 1px solid var(--ln); gap: 12px; padding: 8px 18px; }
.cmd-l { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1 1 auto; }
.r-tog { display: none; flex-shrink: 0; }
.t-ttl { margin: 0; font-size: 1.25rem; line-height: 1.22; font-weight: 700; letter-spacing: -0.02em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.g-proj { display: inline-flex; align-items: center; gap: 8px; flex-shrink: 0; }
.pj-p { padding: 4px 10px; border-radius: 7px; font-weight: 700; white-space: nowrap; }
.cmd-m { display: flex; align-items: center; gap: 2px; flex-shrink: 0; }
.ml-s, .ml-xs { display: none; }
.m-wrap { position: relative; }
.m-btn { min-height: 40px; padding: 0 8px; border-radius: 8px; display: inline-flex; align-items: center; gap: 6px; }
.s-pop { position: absolute; top: calc(100% + 8px); left: 0; width: 340px; max-width: 90vw; background: var(--sf); border: 1px solid var(--ln); border-radius: 12px; box-shadow: var(--shf); padding: 16px; z-index: 60; }
.s-ul { margin: 8px 0 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px; color: var(--mut); }
.cmd-r { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
.th-l { display: none; } [data-theme="dark"] .th-d { display: none; } [data-theme="dark"] .th-l { display: inline-flex; }

.vp { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 7px; font-weight: 700; line-height: 1.25; white-space: nowrap; flex-shrink: 0; }

.wb { display: grid; grid-template-columns: 296px minmax(0, 1fr); align-items: start; }
.triage-rail { position: sticky; top: 64px; height: calc(100vh - 64px); overflow-y: auto; overscroll-behavior: contain; background: var(--sf); border-right: 1px solid var(--ln); padding: 14px 14px 88px; display: flex; flex-direction: column; gap: 14px; }
.r-mob-hd { display: none; }
.s-wrap { position: relative; display: flex; align-items: center; }
.s-ic { position: absolute; left: 12px; color: var(--mut); pointer-events: none; display: inline-flex; }
.s-in, .ex-in, .nt-in { width: 100%; min-height: 40px; padding: 8px 12px; font-family: var(--sans); font-size: 1rem; color: var(--ink); background: var(--sf); border: 1px solid var(--lns); border-radius: 8px; caret-color: var(--acc); }
.s-in { padding-left: 38px; background: var(--bg); }
.s-in::placeholder, .ex-in::placeholder, .nt-in::placeholder { color: var(--mut); }

.ff-w { position: relative; }
.f-trg { width: 100%; justify-content: space-between; padding: 0 12px; background: var(--sf); border-color: var(--lns); font-weight: 600; }
.f-tl, .f-on, .r-nm { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.f-pop { position: absolute; top: calc(100% + 6px); left: 0; right: 0; max-height: 300px; overflow-y: auto; overscroll-behavior: contain; background: var(--sf); border: 1px solid var(--ln); border-radius: 10px; box-shadow: var(--shf); padding: 6px; z-index: 55; display: flex; flex-direction: column; gap: 4px; }
.f-opt { width: 100%; min-height: 40px; padding: 6px 10px; border-radius: 7px; gap: 8px; text-align: left; font-weight: 500; }
.f-opt.active { background: var(--accs); color: var(--acc); font-weight: 700; }
.f-om { display: inline-flex; align-items: center; gap: 6px; flex-shrink: 0; }

.r-tabs { display: flex; flex-wrap: nowrap; gap: 14px; border-bottom: 1px solid var(--ln); overflow-x: auto; }
.r-tab { min-height: 40px; padding: 6px 2px; border: 0; border-bottom: 2px solid transparent; border-radius: 0; color: var(--mut); font-weight: 600; margin-bottom: -1px; flex-shrink: 0; }
.r-tab.active { color: var(--acc); border-bottom-color: var(--acc); font-weight: 700; }
.f-st { gap: 8px; padding: 6px 10px; background: var(--accs); border-radius: 8px; font-weight: 600; }
.r-gt { color: var(--mut); font-weight: 700; padding: 2px 8px; list-style: none; }
.r-pg > summary { cursor: pointer; min-height: 40px; border-radius: 7px; }
.r-pg > summary::-webkit-details-marker { display: none; }
.r-pg-l { display: inline-flex; align-items: center; gap: 6px; }
.r-pg[open] .r-pg-l .ic { transform: rotate(180deg); }
.r-it { display: flex; align-items: center; gap: 8px; min-height: 40px; padding: 6px 10px; border-radius: 8px; border: 1px solid transparent; color: var(--ink); text-decoration: none; }
.r-it > span:last-child { font-weight: 600; }
.r-st { display: inline-flex; flex-shrink: 0; }
.r-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--pas); flex-shrink: 0; margin: 0 4px; }
.r-block .r-st, .r-it[data-triage="blocker"] .r-st { color: var(--blk); }
.r-warn .r-st, .r-it[data-triage="need_info"] .r-st { color: var(--wrn); }
.r-it[data-triage="intentional"] .r-st { color: var(--int); }
.r-nm { flex: 1 1 auto; }
.r-it.is-active { background: var(--accs); border-color: var(--acc); font-weight: 700; }
.r-ft { margin-top: auto; padding-top: 8px; border-top: 1px solid var(--ln); }

.stage { min-width: 0; width: 100%; max-width: 960px; margin: 0 auto; padding: 14px 24px 96px; display: flex; flex-direction: column; gap: 14px; }
.clean-banner { border-radius: 12px; padding: 10px 16px; color: var(--ink); }
.clean-banner strong { color: var(--pas); }
.clean-banner .m-chip { background: var(--sf); border: 1px solid var(--pasl); }
.coupled-banner { border-radius: 12px; padding: 8px 14px; color: var(--ink); }
.coupled-head, .return-crumb, .c-tr, .tri-bar, .c-head, .sub-h, .diff-mode-bar, .ex-ft { flex-wrap: wrap; gap: 8px; }
.coupled-title { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0; }
.coupled-title strong { color: var(--wrn); white-space: nowrap; flex-shrink: 0; }
.cpl-short, .cpl-cl { display: none; }
.cpl-ch { transition: transform 140ms ease; }
.cpl-tog[aria-expanded="true"] .cpl-ex { display: none; }
.cpl-tog[aria-expanded="true"] .cpl-cl { display: inline; }
.cpl-tog[aria-expanded="true"] .cpl-ch { transform: rotate(180deg); }
.coupled-links { margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--wrnl); display: flex; flex-wrap: wrap; gap: 8px; }
.coupled-chip, .coupled-static { min-height: 40px; padding: 4px 12px; border-radius: 8px; background: var(--sf); border: 1px solid var(--wrnl); display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; max-width: 100%; white-space: normal; text-align: left; }
.emp-st { background: var(--sf); border: 1px solid var(--ln); border-radius: 14px; padding: 28px 20px; display: flex; flex-direction: column; align-items: center; gap: 14px; text-align: center; }

#cards-root { display: flex; flex-direction: column; gap: 18px; }
.symbol-card { background: var(--sf); border: 1px solid var(--ln); border-radius: 14px; padding: 18px 20px; display: flex; flex-direction: column; gap: 14px; content-visibility: auto; contain-intrinsic-size: auto 420px; scroll-margin-top: 80px; }
.symbol-card.is-active { border-color: var(--acc); }
.symbol-card[data-triage="blocker"] { border-color: var(--blkl); }
.symbol-card[data-triage="intentional"] { border-color: var(--intl); }
.symbol-card[data-triage="need_info"] { border-color: var(--wrnl); }
.return-crumb { padding: 6px 12px; border-radius: 9px; background: var(--accs); }

.c-tl { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; flex: 1 1 260px; min-width: 0; }
.sym-name { margin: 0; font-size: 1.2rem; line-height: 1.25; font-weight: 700; min-width: 0; }
.cov-p { padding: 3px 9px; border-radius: 6px; font-weight: 600; white-space: nowrap; }
.m-chip { background: var(--sub); color: var(--mut); padding: 2px 9px; border-radius: 6px; font-weight: 600; white-space: nowrap; }
.in-jmp { min-height: 40px; padding: 0 10px; border-radius: 7px; font-weight: 600; display: inline-flex; align-items: center; gap: 6px; }

.tri-grp { display: inline-flex; flex-wrap: wrap; gap: 6px; padding: 4px; background: var(--sub); border-radius: 10px; }
.tri-btn { padding: 0 12px; border-radius: 7px; font-weight: 600; color: var(--mut); }
.tri-btn[aria-pressed="true"][data-st="blocker"] { background: var(--blkb); color: var(--blk); border-color: var(--blkl); font-weight: 700; }
.tri-btn[aria-pressed="true"][data-st="intentional"] { background: var(--intb); color: var(--int); border-color: var(--intl); font-weight: 700; }
.tri-btn[aria-pressed="true"][data-st="need_info"] { background: var(--wrnb); color: var(--wrn); border-color: var(--wrnl); font-weight: 700; }

.ex-drw { border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; }
.ex-in { flex: 1 1 240px; min-width: 0; }
.ex-cnt { font-weight: 600; color: var(--wrn); } .ex-cnt.is-ok { color: var(--pas); }
.al-prev { margin: 0; padding: 10px 12px; border-radius: 8px; background: var(--sf); border: 1px solid var(--ln); white-space: pre-wrap; overflow-wrap: anywhere; }

.c-strip, .ast-row { background: var(--sub); border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; }
.ast-row { padding: 12px 14px; gap: 6px; }
.dtag, .sb, .ast-r { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 6px; font-weight: 700; white-space: nowrap; }
.sb { background: var(--sf); }
.sb-sc { background: var(--sf); color: var(--ink); border: 1px solid var(--lns); }
.c-trans { color: var(--ink); }
.ast-r { padding: 2px 8px; }
.w-call { font-weight: 600; }
.causal-param, .causal-chip { background: var(--mkb); color: var(--mki); padding: 1px 6px; border-radius: 4px; font-weight: 700; }
.causal-param { display: inline-block; }
.ghost-trace { margin: 4px 0 0; padding: 10px 12px; border-radius: 8px; background: var(--sf); border: 1px solid var(--ln); color: var(--ink); font-size: 1rem; line-height: 1.5; white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: auto; }
.c-rail, .ast-ev { display: grid; grid-template-columns: minmax(0, 1fr) 28px minmax(0, 1fr); align-items: stretch; gap: 8px; }
.ast-ev { align-items: center; background: var(--sf); border-radius: 8px; padding: 8px 12px; }
.contrast-slot { background: var(--sf); border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sl-l { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; }
.c-mid { display: flex; align-items: center; justify-content: center; color: var(--mut); }
.av { display: none; }
.eff-list { display: flex; flex-direction: column; gap: 6px; padding-top: 6px; border-top: 1px solid var(--ln); }
.eff-k { background: var(--sf); padding: 2px 8px; border-radius: 5px; font-weight: 700; color: var(--int); }

.sub-h { margin-bottom: 8px; }
.sub-t { display: inline-flex; align-items: center; gap: 8px; font-weight: 700; }
.blast-iso { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; padding: 2px 0; }
.blast-flow { position: relative; display: grid; gap: 26px; padding: 14px; background: var(--sub); border-radius: 10px; align-items: start; }
.bf-3 { grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr) minmax(0, 1.15fr); }
.bf-2 { grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); }
.blast-svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; z-index: 1; }
.blast-path { fill: none; stroke: var(--lns); stroke-width: 1.75; transition: opacity 120ms ease, stroke 120ms ease; }
.blast-path.is-d { stroke: var(--blk); } .blast-path.is-w { stroke: var(--wrn); } .blast-path.is-2h { stroke: var(--int); }
.blast-path.is-lit { stroke: var(--acc); stroke-width: 2.5; opacity: 1; }
.blast-path.is-lit.is-d { stroke: var(--blk); } .blast-path.is-lit.is-w { stroke: var(--wrn); } .blast-path.is-lit.is-2h { stroke: var(--acc); }
.blast-path.is-dim { opacity: 0.35; }
.b-col { position: relative; z-index: 2; display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.blast-node { width: 100%; min-height: 44px; padding: 9px 12px; border-radius: 8px; background: var(--sf); border: 1px solid var(--lns); color: var(--ink); display: flex; flex-direction: column; align-items: flex-start; gap: 3px; text-align: left; white-space: normal; transition: opacity 120ms ease, border-color 120ms ease; }
.blast-node.tn-b { background: var(--blkb); border-color: var(--blkl); color: var(--ink); }
.blast-node.tn-w { background: var(--wrnb); border-color: var(--wrnl); color: var(--ink); }
.blast-node.tn-i { background: var(--intb); border-color: var(--intl); color: var(--ink); }
.blast-node.is-dim { opacity: 0.65; } .blast-node.is-lit { border-color: var(--acc); }
.bn-t { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; width: 100%; }
.p11 { background: var(--blk); color: var(--acci); padding: 1px 7px; border-radius: 5px; font-weight: 700; }

.diff-pane { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.diff-mode-btn.active { background: var(--accs); color: var(--acc); border-color: var(--acc); font-weight: 700; }
.diff-scroll { overflow-x: auto; -webkit-overflow-scrolling: touch; border-radius: 9px; border: 1px solid var(--ln); background: var(--dbg); max-width: 100%; }
.diff-split { width: 100%; font-size: 1rem; line-height: 1.5; }
.split-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); border-bottom: 1px solid var(--ln); }
.split-row:last-child { border-bottom: 0; }
.split-head { background: var(--sub); font-weight: 700; color: var(--mut); }
.split-meta { background: var(--sub); color: var(--acc); font-weight: 700; }
.split-cell { padding: 4px 10px; white-space: pre-wrap; overflow-wrap: anywhere; border-right: 1px solid var(--ln); min-width: 0; }
.split-cell:last-child { border-right: 0; } .split-pad { background: var(--dpd); }
.diff-view { margin: 0; padding: 10px 0; font-size: 1rem; line-height: 1.5; width: max-content; min-width: 100%; }
.diff-line { padding: 2px 12px; white-space: pre; }
.diff-add { background: var(--dab); color: var(--dai); } .diff-del { background: var(--ddb); color: var(--ddi); }
.diff-meta { color: var(--acc); font-weight: 700; background: var(--sub); }
.diff-empty { padding: 12px 14px; color: var(--mut); background: var(--sub); border-radius: 8px; }

.c-ft { padding-top: 12px; border-top: 1px solid var(--ln); display: flex; flex-direction: column; gap: 10px; }
.pass-box { background: var(--sf); border: 1px solid var(--ln); border-radius: 14px; padding: 12px 18px; }
.unreached-box { border-color: var(--wrnl); }
.p-sum { gap: 12px; min-height: 40px; cursor: pointer; list-style: none; }
.p-sum::-webkit-details-marker { display: none; }
.p-tog { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; flex-shrink: 0; }
.p-cl { display: none; }
.p-ch { transition: transform 140ms ease; }
details[open] > .p-sum .p-ex { display: none; }
details[open] > .p-sum .p-cl { display: inline; }
details[open] > .p-sum .p-ch { transform: rotate(180deg); }
.p-list { display: flex; flex-direction: column; gap: 8px; margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--ln); }
.pass-row { padding: 10px 12px; border-radius: 9px; background: var(--sub); display: flex; flex-direction: column; gap: 10px; }
.unreached-row { background: var(--wrnb); border: 1px solid var(--wrnl); }
.pass-m { display: flex; flex-direction: row; flex-wrap: wrap; align-items: center; gap: 8px; }
.pass-m :is(.vp, .sb, .m-chip) { padding: 3px 8px; }
.pass-m .diff-toggle { padding: 0 10px; gap: 6px; }
.pass-r { margin-left: auto; }
.sup-r { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; padding: 8px 10px; border-radius: 8px; background: var(--sub); }

.u-toast { position: fixed; right: 20px; bottom: 20px; z-index: 70; max-width: min(460px, calc(100vw - 32px)); background: var(--sf); border: 1px solid var(--ln); border-radius: 12px; box-shadow: var(--shf); padding: 10px 12px 10px 16px; display: flex; align-items: center; gap: 12px; }
.mdl { width: min(760px, calc(100vw - 24px)); max-height: calc(100vh - 32px); padding: 0; border: 1px solid var(--ln); border-radius: 14px; background: var(--sf); color: var(--ink); box-shadow: var(--shf); overflow: hidden; }
[data-theme="dark"] .mdl, [data-theme="dark"] .s-pop, [data-theme="dark"] .f-pop, [data-theme="dark"] .u-toast { border-color: var(--lns); }
.mdl-sm { width: min(540px, calc(100vw - 24px)); }
.mdl::backdrop { background: oklch(0.14 0.01 260 / 0.48); }
.m-hd { gap: 12px; padding: 14px 18px; border-bottom: 1px solid var(--ln); }
.m-hd h2 { margin: 0; font-size: 1.2rem; }
.m-bd { padding: 16px 18px 20px; max-height: calc(100vh - 110px); overflow-y: auto; overscroll-behavior: contain; display: flex; flex-direction: column; gap: 14px; }
.t-sum { display: flex; flex-wrap: wrap; gap: 8px 14px; padding: 10px 12px; background: var(--sub); border-radius: 9px; font-weight: 600; }
.sc-b.active { background: var(--accs); color: var(--acc); border-color: var(--acc); font-weight: 700; }
.ex-prev { margin: 0; padding: 12px 14px; border-radius: 9px; background: var(--sub); max-height: 260px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.ex-ft { gap: 10px; }
.k-r { gap: 14px; padding-bottom: 8px; border-bottom: 1px solid var(--ln); }
.k-r:last-child { border-bottom: 0; padding-bottom: 0; }
.k-ks { display: inline-flex; gap: 6px; flex-shrink: 0; }
kbd { display: inline-flex; align-items: center; justify-content: center; min-width: 30px; padding: 2px 8px; font-weight: 700; background: var(--sub); border: 1px solid var(--lns); border-radius: 6px; }
.mc-ar { width: 100%; padding: 10px 12px; color: var(--ink); background: var(--sub); border: 1px solid var(--lns); border-radius: 8px; resize: vertical; }

@media (max-width: 1240px) {
  .cmd { padding: 8px 14px; gap: 8px; }
  .m-btn { padding: 0 6px; }
}
@media (max-width: 1179px) {
  .wb { grid-template-columns: minmax(0, 1fr); }
  .r-tog { display: inline-flex; }
  .r-mob-hd { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-bottom: 10px; border-bottom: 1px solid var(--ln); }
  .r-cls { width: 44px; height: 44px; min-width: 44px; min-height: 44px; }
  .triage-rail { position: fixed; top: 0; left: 0; bottom: 0; height: 100dvh; width: min(320px, 88vw); z-index: 60; border-right: 1px solid var(--ln); box-shadow: var(--shf); transform: translateX(-105%); transition: transform 180ms cubic-bezier(0.23, 1, 0.32, 1); }
  .triage-rail[data-open="true"] { transform: translateX(0); }
  .r-bk { position: fixed; inset: 0; z-index: 55; background: oklch(0.14 0.01 260 / 0.44); }
  .stage { padding: 12px 16px 96px; }
}
@media (max-width: 820px) {
  .cmd { flex-wrap: wrap; padding: 6px 10px; gap: 4px 8px; min-height: 0; }
  .cmd-l { order: 1; flex: 1 1 50%; gap: 8px; }
  .cmd-r { order: 2; gap: 6px; }
  .cmd-m { order: 3; flex: 1 1 100%; justify-content: space-between; padding-top: 2px; border-top: 1px solid var(--ln); }
  .hp-b, .ex-l, .g-proj { display: none; }
  .btn-p#export-open-btn { padding: 0 11px; }
}
@media (max-width: 680px) {
  .bf-3, .bf-2 { grid-template-columns: minmax(0, 1fr); gap: 14px; }
  .blast-svg { display: none; }
}
@media (max-width: 640px) {
  .stage { padding: 8px 10px 96px; gap: 10px; }
  .cmd-m { padding-right: 0; overflow: visible; gap: 2px; }
  .ml-f { display: none; } .ml-s { display: inline; }
  .m-btn { padding: 0 4px; gap: 4px; }
  .symbol-card { padding: 14px 12px; gap: 12px; }
  .c-rail, .ast-ev { grid-template-columns: minmax(0, 1fr); gap: 6px; }
  .ah { display: none; } .av { display: inline-flex; }
  .coupled-banner { padding: 6px 10px; }
  .coupled-head { flex-wrap: nowrap; }
  .coupled-title { flex-wrap: nowrap; overflow: hidden; }
  .cpl-full { display: none; }
  .cpl-short { display: inline; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cpl-lbl { display: none; }
  .cpl-tog { padding: 0 10px; flex-shrink: 0; }
  .tri-grp { width: 100%; padding: 4px; gap: 4px; }
  .tri-btn { flex: 1 1 auto; padding: 0 9px; gap: 6px; }
  .split-row { grid-template-columns: minmax(0, 1fr); }
  .split-cell { border-right: 0; border-bottom: 1px solid var(--ln); }
  .u-toast { left: 12px; right: 12px; bottom: 12px; }
}
@media (max-width: 360px) {
  .m-btn:has(.ml-xs) .ml-s { display: none; } .ml-xs { display: inline; }
  .m-btn { padding: 0 3px; gap: 3px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; }
}
"""

_JS_V3 = r"""
(() => {
  'use strict';
  const doc = document, win = window;
  const D = JSON.parse(doc.getElementById('autopsy-payload')?.textContent || '{}');
  const CARDS = D.c || [], MC = Number(D.mc || 15), SKEY = `pr-autopsy:v3:triage:${D.fp || 'default'}`;
  for (const c of CARDS) { c.r = c.r || 0; c.q = `${c.s} ${c.f} ${c.v} ${c.fl & 8 ? 'test' : 'production'} ${c.q || 'py'}`.toLowerCase(); }
  const $ = (id) => doc.getElementById(id), Q = (sel, r = doc) => r.querySelectorAll(sel), qs = (sel, r = doc) => r.querySelector(sel);
  const sa = (e, k, v) => e?.setAttribute(k, String(v)), ga = (e, k) => e?.getAttribute(k), ra = (e, k) => e?.removeAttribute(k);
  const ct = (e, k, v) => e?.classList.toggle(k, v), on = (e, ev, f) => e?.addEventListener(ev, f), ce = (t) => doc.createElement(t);
  const ic = (id) => `<svg class="ic"><use href="#${id}"/></svg>`;
  const bt = (cls, at, body) => `<button type="button" class="${cls}" ${at}>${body}</button>`;
  let mode = 'all', query = '', fileFlt = '', activeIdx = null, scope = 'all', exTab = 'md';
  let storeOk = true, undoStack = [], toastT = null, lastTrig = null, preSearchIdx = null, fltRaf = null;
  let st = { t: {}, n: {}, r: {} };

  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const loadSt = () => { try { const p = JSON.parse(localStorage.getItem(SKEY) || 'null'); if (p && typeof p === 'object') st = { t: p.t || {}, n: p.n || {}, r: p.r || {} }; } catch (_e) { storeOk = false; } };
  const saveSt = () => { try { localStorage.setItem(SKEY, JSON.stringify(st)); } catch (_e) { storeOk = false; } if (!storeOk && $('storage-note')) $('storage-note').textContent = 'Session only (browser storage unavailable).'; };

  function setTheme(th, noAnim) {
    const rt = document.documentElement;
    if (noAnim) rt.classList.add('theme-switching');
    th === 'dark' ? sa(rt, 'data-theme', 'dark') : ra(rt, 'data-theme');
    sa($('theme-toggle'), 'aria-label', th === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    if (noAnim) requestAnimationFrame(() => rt.classList.remove('theme-switching'));
    try { localStorage.setItem('pr-autopsy-theme', th); } catch (_e) {}
  }
  try {
    const sv = localStorage.getItem('pr-autopsy-theme');
    if (sv === 'dark' || sv === 'light') setTheme(sv, false);
    else if (matchMedia?.('(prefers-color-scheme: dark)').matches) setTheme('dark', false);
  } catch (_e) {}
  on($('theme-toggle'), 'click', () => setTheme(ga(document.documentElement, 'data-theme') === 'dark' ? 'light' : 'dark', true));

  async function copyTxt(txt, btn, lbl) {
    try {
      if (!navigator.clipboard?.writeText) throw 0;
      await navigator.clipboard.writeText(txt);
      if (btn) {
        const sl = btn.querySelector('.cp-s') || btn, orig = btn.dataset.ol || sl.textContent;
        btn.dataset.ol = orig; sl.textContent = lbl || 'Copied';
        clearTimeout(btn._ct); btn._ct = setTimeout(() => { sl.textContent = orig; }, 1400);
      }
      return true;
    } catch (_e) {
      const dlg = $('manual-copy-dialog'), ar = $('manual-copy-area');
      if (dlg && ar) { ar.value = txt; if (!dlg.open) dlg.showModal(); ar.focus(); ar.select(); }
      return false;
    }
  }

  const toast = $('undo-toast'), tMsg = $('toast-msg'), tUndo = $('toast-undo-btn');
  const armToast = () => { clearTimeout(toastT); toastT = setTimeout(() => { if (toast) toast.hidden = true; }, 6000); };
  function showToast(msg, canUndo) { if (!toast || !tMsg) return; tMsg.textContent = msg; if (tUndo) tUndo.hidden = !canUndo; toast.hidden = false; armToast(); }
  if (toast) { for (const ev of ['mouseenter', 'focusin']) on(toast, ev, () => clearTimeout(toastT)); for (const ev of ['mouseleave', 'focusout']) on(toast, ev, armToast); }

  const pushUndo = (label) => { undoStack.push({ label, snap: JSON.parse(JSON.stringify(st)) }); if (undoStack.length > 50) undoStack.shift(); };
  function doUndo() {
    if (!undoStack.length) { showToast('Nothing to undo', false); return; }
    const pf = document.activeElement, sy = window.scrollY, e = undoStack.pop();
    st = e.snap; saveSt(); syncAll(); showToast(`Undid: ${e.label}`, undoStack.length > 0); window.scrollTo({ top: sy });
    if (pf?.focus && document.contains(pf)) pf.focus({ preventScroll: true });
  }
  on(tUndo, 'click', doUndo);

  function projCalc(exI) {
    let tb = 0, rb = 0, rw = 0, tc = 0, ex = 0;
    for (const c of CARDS) {
      const s = c.i === exI ? 'intentional' : (st.t[c.i] || '');
      if (st.t[c.i]) tc++;
      if (c.v === 'BLOCK') { tb++; s === 'intentional' ? ex++ : rb++; }
      else if (c.v === 'WARN') { if (s === 'blocker') rb++; else if (s !== 'intentional') rw++; }
    }
    return { tb, rb, rw, tc, ex, p: rb > 0 ? 'BLOCK' : (rw > 0 ? 'WARN' : 'PASS') };
  }

  function updateProjUI() {
    const pr = projCalc(-1), el = $('gate-projection');
    if (el) {
      el.hidden = !pr.tc;
      if (pr.tc) {
        const cls = pr.p === 'PASS' ? 'tn-p' : (pr.p === 'WARN' ? 'tn-w' : 'tn-b');
        const bLbl = pr.tb === 1 ? 'blocker' : 'blockers';
        el.innerHTML = `<span class="t-m fw6 num">${esc(pr.tb ? `${pr.ex}/${pr.tb} ${bLbl} exempted` : `${pr.tc} triaged`)}</span><span class="pj-p ${cls}">Projected ${esc(pr.p)}</span>`;
      }
    }
    for (const c of CARDS) {
      const pe = $(`exempt-proj-${c.i}`); if (!pe) continue;
      const cf = projCalc(c.i);
      const wLbl = cf.rw === 1 ? 'warning' : 'warnings';
      const rbLbl = cf.rb === 1 ? '1 blocker remains' : `${cf.rb} blockers remain`;
      pe.textContent = cf.p === 'PASS' ? `If exempted: PR gate shifts ${D.v} to PASS.`
        : (cf.p === 'WARN' && D.v === 'BLOCK' ? `If exempted: PR gate shifts BLOCK to WARN (${cf.rw} ${wLbl} left).` : `If exempted: card risk ${c.r} drops to 0. ${rbLbl}.`);
    }
  }

  function ensureExempt(idx) {
    let slot = $(`exempt-${idx}`); const cardEl = $(`sym-${idx}`), c = CARDS[idx];
    if (!cardEl || !c) return null;
    if (!slot) {
      slot = ce('div'); slot.id = `exempt-${idx}`; slot.hidden = true;
      const ins = c.ln > 1 ? c.ln - 1 : 1;
      slot.innerHTML = `<div class="ex-drw tn-i"><div class="c-tr"><div><strong>Inline Exemption Generator</strong> <span class="mono t-m">Insert at ${esc(c.f)}:L${ins} (above L${c.ln})</span></div><div class="fw6 t-i" id="exempt-proj-${idx}"></div></div><div class="fxw g8">${bt('tpl-c', `data-tpi="${idx}" data-tp="Product spec intentionally changed this contract in ticket #"`, 'Product spec change')}${bt('tpl-c', `data-tpi="${idx}" data-tp="Best-effort fallback required by upstream caller SLA"`, 'Upstream fallback SLA')}</div><div class="fxw g8"><label class="sr-only" for="exempt-reason-${idx}">Reason</label><input type="text" id="exempt-reason-${idx}" class="ex-in" data-exi="${idx}" placeholder="Explain why intentional (min ${MC} chars)..." autocomplete="off">${bt('btn-s', `id="exempt-copy-${idx}" data-exc="${idx}" disabled`, `${ic('icp')}<span class="cp-s">Copy allow line</span>`)}</div><span class="ex-cnt num" id="exempt-count-${idx}"></span><pre class="al-prev mono" id="exempt-preview-${idx}"></pre></div>`;
      qs('.tri-bar', cardEl)?.insertAdjacentElement('afterend', slot);
      if ($(`exempt-reason-${idx}`)) $(`exempt-reason-${idx}`).value = st.r[idx] || '';
    }
    return slot;
  }

  function updateExempt(idx) {
    const c = CARDS[idx], inp = $(`exempt-reason-${idx}`), cnt = $(`exempt-count-${idx}`), btn = $(`exempt-copy-${idx}`), pre = $(`exempt-preview-${idx}`);
    if (!c || !inp || !cnt || !btn || !pre) return;
    const val = (inp.value || '').trim(), ok = val.length >= MC;
    btn.disabled = !ok; ct(cnt, 'is-ok', ok);
    cnt.textContent = ok ? `${val.length} / ${MC} chars minimum (valid)` : `${val.length} / ${MC} chars minimum (${MC - val.length} more needed)`;
    const line = `${c.ap || '#'} pr-autopsy: allow ${(c.rl || ['PA-DYN']).join(', ')} reason="${(val || '...').replace(/"/g, "'")}"`;
    pre.textContent = line; btn.dataset.al = line;
  }

  function ensureNote(idx) {
    let slot = $(`note-box-${idx}`); const cardEl = $(`sym-${idx}`);
    if (!cardEl) return null;
    if (!slot) {
      slot = ce('div'); slot.id = `note-box-${idx}`; slot.hidden = true;
      slot.innerHTML = `<label class="sr-only" for="note-input-${idx}">Reviewer note</label><input type="text" id="note-input-${idx}" class="nt-in" data-nti="${idx}" placeholder="Reviewer note for GitHub PR Review export..." autocomplete="off">`;
      qs('.c-ft', cardEl)?.appendChild(slot);
      if ($(`note-input-${idx}`)) $(`note-input-${idx}`).value = st.n[idx] || '';
    }
    return slot;
  }

  function syncCard(idx) {
    const el = $(`sym-${idx}`), rl = qs(`.r-it[data-ri="${idx}"]`), cur = st.t[idx] || '';
    if (el) {
      cur ? sa(el, 'data-triage', cur) : ra(el, 'data-triage');
      Q('.tri-btn', el).forEach((b) => sa(b, 'aria-pressed', b.dataset.st === cur));
      if (cur === 'intentional') {
        const ex = ensureExempt(idx);
        if (ex) ex.hidden = false;
      } else {
        const ex = $(`exempt-${idx}`);
        if (ex) ex.hidden = true;
      }
      const ri = $(`exempt-reason-${idx}`); if (ri) { if (ri.value !== (st.r[idx] || '')) ri.value = st.r[idx] || ''; updateExempt(idx); }
      if (st.n[idx]) { const nb = ensureNote(idx); if (nb) nb.hidden = false; }
      const ni = $(`note-input-${idx}`); if (ni && ni.value !== (st.n[idx] || '')) ni.value = st.n[idx] || '';
    }
    if (rl) cur ? sa(rl, 'data-triage', cur) : ra(rl, 'data-triage');
  }

  function syncAll() { for (const c of CARDS) syncCard(c.i); updateProjUI(); if ($('export-dialog')?.open) refreshExport(); }

  function setTriage(idx, next) {
    const c = CARDS[idx]; if (!c || (c.fl & 48)) return;
    const res = (st.t[idx] || '') === next ? '' : next, nm = { blocker: 'Blocker', intentional: 'Intentional', need_info: 'Need Explanation', '': 'Unreviewed' };
    pushUndo(`Marked ${c.s} as ${nm[res]}`); res ? (st.t[idx] = res) : delete st.t[idx];
    saveSt(); syncCard(idx); updateProjUI(); showToast(`Marked ${c.s} as ${nm[res]}`, true);
  }

  function renderUni(txt) {
    if (!txt?.trim()) return '<div class="diff-empty">No textual diff recorded.</div>';
    return '<div class="diff-view mono">' + txt.split(/\r?\n/).map((r) => `<div class="diff-line ${/^(?:\+\+\+|---|@@)/.test(r) ? 'diff-meta' : (r[0] === '+' ? 'diff-add' : (r[0] === '-' ? 'diff-del' : ''))}">${esc(r) || '&nbsp;'}</div>`).join('') + '</div>';
  }

  function renderSplit(txt) {
    if (!txt?.trim()) return '<div class="diff-empty">No textual diff recorded.</div>';
    const ls = txt.split(/\r?\n/); let rows = '', i = 0;
    const cell = (c, v) => `<div class="split-cell mono ${c}">${esc(v) || '&nbsp;'}</div>`;
    while (i < ls.length) {
      const r = ls[i];
      if (r.startsWith('+++') || r.startsWith('---')) { i++; continue; }
      if (r.startsWith('@@')) { rows += `<div class="split-row split-meta">${cell('', r)}${cell('', r)}</div>`; i++; continue; }
      if (r[0] === '-') {
        const ds = [], as = [];
        while (i < ls.length && ls[i][0] === '-' && !ls[i].startsWith('---')) ds.push(ls[i++].slice(1));
        while (i < ls.length && ls[i][0] === '+' && !ls[i].startsWith('+++')) as.push(ls[i++].slice(1));
        for (let k = 0; k < Math.max(ds.length, as.length); k++) rows += `<div class="split-row">${cell(k < ds.length ? 'diff-del' : 'split-pad', ds[k] || '')}${cell(k < as.length ? 'diff-add' : 'split-pad', as[k] || '')}</div>`;
        continue;
      }
      if (r[0] === '+') { rows += `<div class="split-row">${cell('split-pad', '')}${cell('diff-add', r.slice(1))}</div>`; i++; continue; }
      const ctx = r[0] === ' ' ? r.slice(1) : r;
      rows += `<div class="split-row">${cell('', ctx)}${cell('', ctx)}</div>`; i++;
    }
    return rows ? `<div class="diff-split"><div class="split-row split-head"><div class="split-cell">Before (Baseline)</div><div class="split-cell">After (PR)</div></div>${rows}</div>` : '<div class="diff-empty">No textual diff recorded.</div>';
  }

  function setDiffMode(idx, m) {
    const p = $(`diff-${idx}`); if (!p || p.dataset.h !== '1') return;
    Q('.diff-mode-btn', p).forEach((b) => ct(b, 'active', b.dataset.dm === m));
    if ($(`diff-split-${idx}`)) $(`diff-split-${idx}`).hidden = m !== 'split';
    if ($(`diff-uni-${idx}`)) $(`diff-uni-${idx}`).hidden = m !== 'unified';
  }

  function toggleDiff(idx) {
    const p = $(`diff-${idx}`), c = CARDS[idx], btn = qs(`.diff-toggle[data-idx="${idx}"]`);
    if (!p || !c) return;
    const open = p.hidden;
    if (open) {
      if (D.cp && (c.fl & 16)) { p.innerHTML = '<div class="diff-empty">Diff omitted on clean PASS symbol in large PR to keep HTML compact.</div>'; p.dataset.h = '1'; }
      else {
        if (p.dataset.h !== '1') {
          p.innerHTML = `<div class="diff-mode-bar"><div class="fxw g8">${bt('diff-mode-btn', `data-dc="${idx}" data-dm="split"`, 'Side-by-Side')}${bt('diff-mode-btn', `data-dc="${idx}" data-dm="unified"`, 'Unified')}</div>${bt('btn-s diff-close', `data-dcl="${idx}" aria-label="Close code diff"`, `${ic('ix')}<span>Close</span>`)}</div><div class="diff-scroll" id="diff-split-${idx}">${renderSplit(c.df || '')}</div><div class="diff-scroll" id="diff-uni-${idx}">${renderUni(c.df || '')}</div>`;
          p.dataset.h = '1';
        }
        setDiffMode(idx, win.innerWidth <= 760 ? 'unified' : 'split');
      }
    }
    p.hidden = !open; sa(btn, 'aria-expanded', open);
    const t = qs('.dt-t', btn || document); if (t && btn) t.textContent = open ? 'Hide Diff' : 'Code Diff';
  }

  function drawBlast(fl) {
    const svg = fl.querySelector('.blast-svg'); if (!svg || window.innerWidth <= 680) return;
    const br = fl.getBoundingClientRect(); if (!br.width || !br.height) return;
    sa(svg, 'viewBox', `0 0 ${br.width} ${br.height}`);
    const src = fl.querySelector('[data-bc="src"]'), mids = Array.from(Q('[data-bc="mid"]', fl)).filter((n) => !n.hidden), rts = Array.from(Q('[data-bc="right"]', fl)).filter((n) => !n.hidden);
    if (!src) return;
    const pt = (el, s) => { const r = el.getBoundingClientRect(); return { x: (s ? r.right : r.left) - br.left, y: r.top - br.top + r.height / 2 }; };
    const crv = (a, b, f, t, tn) => { const dx = Math.max(22, (b.x - a.x) * 0.48); return `<path class="blast-path ${tn}" data-f="${f}" data-t="${t}" d="M ${a.x.toFixed(1)} ${a.y.toFixed(1)} C ${(a.x + dx).toFixed(1)} ${a.y.toFixed(1)}, ${(b.x - dx).toFixed(1)} ${b.y.toFixed(1)}, ${b.x.toFixed(1)} ${b.y.toFixed(1)}"/>`; };
    let out = ''; const sp = pt(src, 1);
    if (mids.length) {
      for (const m of mids) {
        out += crv(sp, pt(m, 0), 'src', m.dataset.blastNode, m.classList.contains('bn-d') ? 'is-d' : '');
      }
      for (const rn of rts) {
        const via = rn.dataset.via ? rn.dataset.via.split(',') : null;
        const parents = via ? mids.filter((m) => via.includes(m.dataset.blastNode)) : mids;
        const tn = rn.classList.contains('bn-w') ? 'is-w' : (rn.classList.contains('bn-2h') ? 'is-2h' : '');
        for (const m of (parents.length ? parents : mids)) {
          out += crv(pt(m, 1), pt(rn, 0), m.dataset.blastNode, rn.dataset.blastNode, tn);
        }
      }
    } else {
      for (const rn of rts) {
        const tn = rn.classList.contains('bn-w') ? 'is-w' : (rn.classList.contains('bn-2h') ? 'is-2h' : '');
        out += crv(sp, pt(rn, 0), 'src', rn.dataset.blastNode, tn);
      }
    }
    svg.innerHTML = out;
  }

  function litBlast(fl, nid) {
    const ns = Q('.blast-node', fl), ps = Q('.blast-path', fl);
    if (!nid) { ns.forEach((n) => n.classList.remove('is-dim', 'is-lit')); ps.forEach((p) => p.classList.remove('is-dim', 'is-lit')); return; }
    const rel = new Set([nid, 'src']);
    const litPs = new Set();
    ps.forEach((p) => { if (p.dataset.f === nid || p.dataset.t === nid || nid === 'src') { litPs.add(p); rel.add(p.dataset.f); rel.add(p.dataset.t); } });
    // Also light upstream src -> mid edge when hovering a 2-hop / right-column node
    ps.forEach((p) => { if (p.dataset.f === 'src' && rel.has(p.dataset.t)) litPs.add(p); });
    ps.forEach((p) => { const h = litPs.has(p); ct(p, 'is-lit', h); ct(p, 'is-dim', !h); });
    ns.forEach((n) => { const id = n.dataset.blastNode; ct(n, 'is-lit', id === nid); ct(n, 'is-dim', !rel.has(id)); });
  }
  const drawAllBlasts = () => Q('.blast-flow').forEach(drawBlast);
  requestAnimationFrame(drawAllBlasts);
  let rszT = null; on(window, 'resize', () => { clearTimeout(rszT); rszT = setTimeout(drawAllBlasts, 120); });

  const rail = $('triage-rail'), rTog = $('rail-toggle'), rBk = $('rail-backdrop');
  const closeRail = (restoreFocus) => { ra(rail, 'data-open'); sa(rTog, 'aria-expanded', false); if (rBk) rBk.hidden = true; if (restoreFocus) rTog?.focus(); };
  on(rTog, 'click', () => { if (ga(rail, 'data-open') !== 'true') { sa(rail, 'data-open', 'true'); sa(rTog, 'aria-expanded', true); if (rBk) rBk.hidden = false; $('rail-close')?.focus(); } else closeRail(false); });
  on($('rail-close'), 'click', () => closeRail(true));
  on(rBk, 'click', () => closeRail(false));

  function setActive(idx, scroll) {
    activeIdx = idx;
    Q('.symbol-card.is-active,.r-it.is-active').forEach((x) => x.classList.remove('is-active'));
    const ceEl = $(`sym-${idx}`), re = qs(`.r-it[data-ri="${idx}"]`);
    if (ceEl) {
      if (ceEl.closest('#pass-containment') && $('pass-containment')) $('pass-containment').open = true;
      if (ceEl.closest('#unreached-containment') && $('unreached-containment')) $('unreached-containment').open = true;
      ceEl.classList.add('is-active');
      if (scroll) { ceEl.scrollIntoView({ behavior: 'auto', block: 'start' }); ceEl.focus({ preventScroll: true }); }
    }
    if (re) { re.classList.add('is-active'); re.scrollIntoView({ block: 'nearest' }); }
  }

  function jumpTo(tIdx, rIdx, rLbl) {
    closeRail(false); setActive(tIdx, true);
    const cardEl = $(`sym-${tIdx}`);
    if (rIdx !== null && rLbl && cardEl) {
      let cr = qs('.return-crumb', cardEl);
      if (!cr) { cr = ce('div'); cr.className = 'return-crumb'; cardEl.prepend(cr); }
      cr.hidden = false;
      cr.innerHTML = `<span>Jumped from <strong class="mono">${esc(rLbl)}</strong></span><button type="button" class="btn-lk" data-ji="${rIdx}">Return to ${esc(rLbl)}</button>`;
    }
  }

  const cardEls = CARDS.map((c) => $(`sym-${c.i}`)), railEls = CARDS.map((c) => qs(`.r-it[data-ri="${c.i}"]`));
  function applyFilters() {
    fltRaf = null;
    Q('.r-tab[data-flt]').forEach((b) => { const s = b.dataset.flt === mode; ct(b, 'active', s); sa(b, 'aria-pressed', s); });
    let m = 0, pm = 0, um = 0;
    for (let i = 0; i < CARDS.length; i++) {
      const c = CARDS[i], el = cardEls[i]; if (!el) continue;
      const mOk = mode === 'all' || (mode === 'diverged' && (c.fl & 1)) || (mode === 'ast' && (c.fl & 2)) || (mode === 'swallow' && (c.fl & 4)) || (mode === 'test' && (c.fl & 8));
      const vis = Boolean(mOk && (!query || c.q.includes(query)) && (!fileFlt || c.f === fileFlt));
      el.hidden = !vis; if (railEls[i]) railEls[i].hidden = !vis;
      if (vis) { m++; if (c.fl & 16) pm++; if (c.fl & 32) um++; }
    }
    Q('.r-grp').forEach((g) => {
      const visN = Array.from(Q('.r-it', g)).filter((x) => !x.hidden).length;
      g.hidden = visN === 0;
      const gc = g.querySelector('.r-gc');
      if (gc) gc.textContent = String(visN);
    });
    if ($('unreached-containment')) { $('unreached-containment').hidden = um === 0; if (query && um > 0) $('unreached-containment').open = true; }
    if ($('pass-containment')) { $('pass-containment').hidden = pm === 0; if (query && pm > 0) $('pass-containment').open = true; }
    if ($('filter-status')) $('filter-status').hidden = !query && !fileFlt && mode === 'all';
    if ($('match-count')) $('match-count').textContent = m ? `${m} of ${CARDS.length} symbols` : 'No matching symbols';
    if ($('empty-filter-state')) $('empty-filter-state').hidden = m > 0;
    drawAllBlasts();
  }
  const schedFilter = () => { if (fltRaf) cancelAnimationFrame(fltRaf); fltRaf = requestAnimationFrame(applyFilters); };
  const visIds = () => CARDS.filter((_, i) => cardEls[i] && !cardEls[i].hidden).map((c) => c.i);

  const fTrg = $('file-filter'), fPop = $('file-popover');
  function setFile(v) {
    fileFlt = v || ''; if (!fTrg || !fPop) return;
    fTrg.dataset.value = fileFlt; let lbl = 'All Files';
    Q('.f-opt', fPop).forEach((o) => { const on = (o.dataset.fv || '') === fileFlt; ct(o, 'active', on); sa(o, 'aria-selected', on); if (on) lbl = o.querySelector('.f-on')?.textContent || lbl; });
    if (fTrg.querySelector('.f-tl')) fTrg.querySelector('.f-tl').textContent = lbl;
  }
  const closeFPop = () => { if (fPop) fPop.hidden = true; sa(fTrg, 'aria-expanded', false); };
  if (fTrg && fPop) {
    on(fTrg, 'click', () => { const op = fPop.hidden; fPop.hidden = !op; sa(fTrg, 'aria-expanded', op); if (op) (qs('.f-opt.active', fPop) || qs('.f-opt', fPop))?.focus(); });
    on(fPop, 'click', (e) => { const o = e.target.closest('.f-opt'); if (!o) return; setFile(o.dataset.fv || ''); closeFPop(); applyFilters(); fTrg.focus(); });
    on(fPop, 'keydown', (e) => {
      const os = Array.from(Q('.f-opt', fPop)), ci = os.indexOf(document.activeElement);
      if (e.key === 'ArrowDown') { e.preventDefault(); os[(ci + 1) % os.length]?.focus(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); os[(ci - 1 + os.length) % os.length]?.focus(); }
      else if (e.key === 'Escape') { e.preventDefault(); closeFPop(); fTrg.focus(); }
    });
  }

  const sBtn = $('score-metric-btn'), sPop = $('score-popover');
  on(sBtn, 'click', (e) => { e.stopPropagation(); const op = sPop.hidden; sPop.hidden = !op; sa(sBtn, 'aria-expanded', op); });
  on(document, 'click', (e) => {
    if (fPop && !fPop.hidden && !e.target.closest('.ff-w')) closeFPop();
    if (sPop && !sPop.hidden && !e.target.closest('.m-wrap')) { sPop.hidden = true; sa(sBtn, 'aria-expanded', false); }
  });

  function scopedCards(sc) {
    if (sc === 'filtered') return visIds().map((i) => CARDS[i]).filter((c) => !(c.fl & 48));
    if (sc === 'blockers') { const mk = CARDS.filter((c) => st.t[c.i] === 'blocker'); return mk.length ? mk : CARDS.filter((c) => c.v === 'BLOCK'); }
    return CARDS.filter((c) => !(c.fl & 48));
  }

  function cardMd(c) {
    const dm = { blocker: 'Confirm Blocker', intentional: 'Mark Intentional', need_info: 'Need Explanation', '': 'Unreviewed' };
    const ls = [`### [PR-Autopsy] ${c.v}: \`${c.s}\` (\`${c.f}:${c.ln}\`)`, `**Reviewer Decision:** ${dm[st.t[c.i] || '']}`];
    if (c.sg?.length) ls.push(`**Static Signals:** ${c.sg.map((s) => `\`${s.r}\` (${s.sm})`).join(', ')}`);
    if (c.ca?.length || c.ct?.length) ls.push(`**Blast Radius:** ${[c.ca?.length ? `Callers: ${c.ca.join(', ')}` : '', c.ct?.length ? `Weakened tests: ${c.ct.join(', ')}` : ''].filter(Boolean).join('; ')}`);
    if (c.dl?.length) { ls.push('', '| Divergence | Counterexample Input | Before (Baseline) | After (PR) |', '| :--- | :--- | :--- | :--- |'); c.dl.forEach((d) => ls.push(`| ${d.k} | \`${d.in}\` | \`${d.bf}\` | \`${d.af}\` |`)); }
    const nt = (st.n[c.i] || '').trim(), rs = (st.r[c.i] || '').trim();
    if (nt) ls.push('', `> Reviewer note: ${nt}`);
    if (st.t[c.i] === 'intentional' && rs.length >= MC) ls.push('', '```', `${c.ap || '#'} pr-autopsy: allow ${(c.rl || ['PA-DYN']).join(', ')} reason="${rs.replace(/"/g, "'")}"`, '```');
    return ls.join('\n');
  }

  function fullMd(sc) {
    const list = scopedCards(sc), pr = projCalc(-1);
    const out = [`## PR-Autopsy Review: \`${D.t}\``, `**Automated Verdict:** ${D.v} (Score ${D.sc}/100) | **Projected Gate:** ${pr.p}`, ''];
    const grp = [['### Blockers Requiring Fix', list.filter((c) => st.t[c.i] === 'blocker' || (!st.t[c.i] && c.v === 'BLOCK'))], ['### Need Explanation from Author', list.filter((c) => st.t[c.i] === 'need_info')], ['### Marked Intentional (Inline Exemptions)', list.filter((c) => st.t[c.i] === 'intentional')]];
    const used = new Set(grp.flatMap((g) => g[1])); grp.push(['### Additional Warnings', list.filter((c) => !used.has(c))]);
    for (const [h, arr] of grp) if (arr.length) { out.push(h, ''); arr.forEach((c) => out.push(cardMd(c), '')); }
    return out.join('\n').trim();
  }

  function cardPrompt(c) {
    const ls = [`Fix the behavioral regression(s) detected by PR-Autopsy in \`${c.f}\` :: \`${c.s}\` (line ${c.ln}).`, ''];
    if (c.dl?.length) {
      ls.push('Verified Failing Counterexamples (must restore baseline contract):');
      c.dl.forEach((d, i) => {
        ls.push(`${i + 1}. Call: \`${d.in}\``, `   - Expected (Before): ${d.bf}`, `   - Actual (PR): ${d.af} [${d.k}]`);
        if (d.cp?.length) ls.push(`   - Causal parameters: ${d.cp.join(', ')}`);
        if (d.ef?.length) d.ef.forEach((x) => ls.push(`   - Side-effect delta: ${x}`));
      });
      ls.push('');
    }
    if (c.sg?.length) { ls.push('Static Signals to Resolve:'); c.sg.forEach((s) => ls.push(`- ${s.r} (L${s.l}): ${s.sm}`)); ls.push(''); }
    if (c.ca?.length || c.ct?.length) { ls.push('Downstream Blast Radius (preserve contract):'); (c.ca || []).forEach((x) => ls.push(`- Caller: ${x}`)); if (c.ct?.length) ls.push(`- Co-modified tests weakened in this PR (restore assertions): ${c.ct.join(', ')}`); ls.push(''); }
    if (c.dl?.length) ls.push('Verification Test (must FAIL before your fix and PASS after):', c.dl[0].ts ? '```typescript' : '```python', c.dl[0].rp, '```', '');
    ls.push('Hard Constraints:', '- Do NOT weaken, skip, delete, or over-mock unit tests to make CI green.', '- Do NOT swallow exceptions into default values or add hardcoded magic-literal branches.', '- Do NOT add `# pr-autopsy: allow` or `// pr-autopsy: allow` exemptions unless explicitly instructed.');
    return ls.join('\n');
  }

  const fullPrompt = (sc) => { const list = scopedCards(sc).filter((c) => st.t[c.i] !== 'intentional'); return list.length ? list.map(cardPrompt).join('\n\n---\n\n') : 'No unresolved regressions in selected scope.'; };
  const exemptionsTxt = () => {
    const ints = CARDS.filter((c) => st.t[c.i] === 'intentional');
    return ints.length ? ints.map((c) => { const rs = (st.r[c.i] || '').trim(), ln = c.ln > 1 ? c.ln - 1 : 1; return rs.length >= MC ? `# ${c.f}:L${ln} (${c.s})\n${c.ap || '#'} pr-autopsy: allow ${(c.rl || ['PA-DYN']).join(', ')} reason="${rs.replace(/"/g, "'")}"` : `# [INCOMPLETE - need ${MC - rs.length} more chars] ${c.f}:L${ln} (${c.s})`; }).join('\n\n') : 'No cards currently marked Intentional.';
  };

  function buildPyTests(sc) {
    const TQ = '"' + '"' + '"', items = scopedCards(sc).flatMap((c) => (c.dl || []).map((d) => d.py).filter(Boolean));
    if (!items.length) return `${TQ}Auto-generated by PR-Autopsy.${TQ}\n\nimport unittest\n\n\nclass PRAutopsyRegressionTests(unittest.TestCase):\n    def test_no_divergences_detected(self) -> None:\n        self.assertTrue(True)\n\n\nif __name__ == "__main__":\n    unittest.main()\n`;
    const stds = new Set(), byMod = new Map();
    for (const it of items) {
      (it.st || []).forEach((x) => stds.add(x));
      const im = it.im || (it.m ? { [it.m]: it.s || [] } : {});
      for (const [m, syms] of Object.entries(im)) {
        if (!byMod.has(m)) byMod.set(m, new Set());
        (syms || []).forEach((x) => byMod.get(m).add(x));
      }
    }
    if (stds.has('from unittest.mock import MagicMock, patch')) stds.delete('from unittest.mock import MagicMock');
    const ls = [`${TQ}Auto-generated regression tests from PR-Autopsy for \`${D.t}\` (${sc}).${TQ}`, '', 'from __future__ import annotations', '', 'import unittest', ...Array.from(stds).filter((x) => x.startsWith('import ')).sort(), ...Array.from(stds).filter((x) => x.startsWith('from ')).sort(), ''];
    for (const m of Array.from(byMod.keys()).sort()) ls.push(`from ${m} import ${Array.from(byMod.get(m)).sort().join(', ')}`);
    ls.push('', '', 'class PRAutopsyRegressionTests(unittest.TestCase):');
    items.forEach((it, i) => ls.push(`    def test_${String(i + 1).padStart(2, '0')}_${it.sl}(self) -> None:`, ...it.b, ''));
    ls.push('if __name__ == "__main__":', '    unittest.main()', '');
    return ls.join('\n');
  }

  function buildTsTests(sc) {
    const items = scopedCards(sc).flatMap((c) => (c.dl || []).map((d) => d.ts).filter(Boolean));
    if (!items.length) return 'import test from "node:test";\nimport assert from "node:assert/strict";\ntest("no TS/JS divergences", () => { assert.ok(true); });\n';
    const byMod = new Map();
    for (const it of items) { if (!byMod.has(it.mp)) byMod.set(it.mp, new Set()); byMod.get(it.mp).add(it.s); }
    const ls = [`// PR-Autopsy regressions for \`${D.t}\` (${sc})`, 'import test from "node:test";', 'import assert from "node:assert/strict";', 'import fs from "node:fs";', 'import path from "node:path";', 'import { fileURLToPath, pathToFileURL } from "node:url";', 'const __d = path.dirname(fileURLToPath(import.meta.url));', 'async function _ld(r){for(const b of [process.env.PR_AUTOPSY_TARGET_DIR,process.cwd(),__d].filter(Boolean)){const p=path.resolve(b,r);if(fs.existsSync(p))return import(pathToFileURL(p).href)}return import(new URL(r,import.meta.url).href)}'];
    for (const mp of Array.from(byMod.keys()).sort()) ls.push(`const { ${Array.from(byMod.get(mp)).sort().join(', ')} } = await _ld(${JSON.stringify('./' + mp)});`);
    items.forEach((it, i) => ls.push(`test("${String(i + 1).padStart(2, '0')}: ${it.l}", async () => {`, ...it.b, '});'));
    return ls.join('\n') + '\n';
  }

  function dlFile(txt, name, mime) {
    const url = URL.createObjectURL(new Blob([txt], { type: mime })), a = ce('a');
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function refreshExport() {
    const cnt = { b: 0, i: 0, n: 0, u: 0 };
    for (const c of CARDS) { if (c.fl & 48) continue; const s = st.t[c.i] || ''; s === 'blocker' ? cnt.b++ : (s === 'intentional' ? cnt.i++ : (s === 'need_info' ? cnt.n++ : cnt.u++)); }
    if ($('export-triage-summary')) $('export-triage-summary').innerHTML = `<span class="num t-b">${cnt.b} ${cnt.b === 1 ? 'Blocker' : 'Blockers'}</span><span class="num">${cnt.i} Intentional</span><span class="num">${cnt.n} Need Info</span><span class="num">${cnt.u} Unreviewed</span>`;
    const sc = scopedCards(scope);
    const pyN = sc.reduce((a, c) => a + (c.dl || []).filter((d) => d.py).length, 0);
    const tsN = sc.reduce((a, c) => a + (c.dl || []).filter((d) => d.ts).length, 0);
    if ($('dl-py-l')) $('dl-py-l').textContent = `Download ${pyN} ${pyN === 1 ? 'test' : 'tests'} (.py)`;
    if ($('dl-ts-l')) $('dl-ts-l').textContent = `Download ${tsN} TS ${tsN === 1 ? 'test' : 'tests'} (.mjs)`;
    if ($('export-preview')) $('export-preview').textContent = exTab === 'md' ? fullMd(scope) : (exTab === 'prompt' ? fullPrompt(scope) : exemptionsTxt());
  }

  function openDlg(id, trig) {
    const d = $(id); if (!d) return;
    lastTrig = trig || document.activeElement;
    if (id === 'export-dialog') refreshExport();
    if (id === 'help-dialog' && $('help-body') && !$('help-body').childElementCount) {
      const rows = [['J K', 'Next or previous visible card'], ['1 2 3', 'Blocker, Intentional, or Need Info'], ['D', 'Toggle Code Diff'], ['S U', 'Side-by-Side or Unified diff'], ['C P', 'Copy Review or Agent Fix Prompt'], ['/', 'Search (Esc restores focus)'], ['Ctrl+Z', 'Undo (50 steps)'], ['?', 'Toggle shortcuts dialog']];
      $('help-body').innerHTML = '<div class="fxc g10">' + rows.map(([ks, desc]) => `<div class="k-r"><span class="k-ks">${ks.split(' ').map((k) => `<kbd>${k}</kbd>`).join('')}</span><span>${desc}</span></div>`).join('') + '</div>';
    }
    if (!d.open) d.showModal();
  }
  const closeDlg = (id) => { const d = $(id); if (d?.open) d.close(); };
  Q('dialog.mdl').forEach((d) => {
    on(d, 'close', () => { if (lastTrig?.focus && document.contains(lastTrig)) lastTrig.focus(); });
    on(d, 'click', (e) => { if (e.target === d) d.close(); });
  });

  on(document, 'click', (e) => {
    const t = e.target;
    const cdlg = t.closest('[data-cdlg]'); if (cdlg) { closeDlg(cdlg.dataset.cdlg); return; }
    const jmp = t.closest('[data-ji]'); if (jmp) { jumpTo(Number(jmp.dataset.ji), jmp.dataset.ri !== undefined ? Number(jmp.dataset.ri) : null, jmp.dataset.rl || ''); return; }
    const rl = t.closest('.r-it[data-ri]'); if (rl) { e.preventDefault(); closeRail(false); setActive(Number(rl.dataset.ri), true); return; }
    const tb = t.closest('.tri-btn[data-ti]'); if (tb) { const i = Number(tb.dataset.ti); setActive(i, false); setTriage(i, tb.dataset.st); return; }
    const dt = t.closest('.diff-toggle[data-idx]'); if (dt) { const i = Number(dt.dataset.idx); setActive(i, false); toggleDiff(i); return; }
    const dcl = t.closest('.diff-close[data-dcl]'); if (dcl) { const i = Number(dcl.dataset.dcl); toggleDiff(i); qs(`.diff-toggle[data-idx="${i}"]`)?.focus(); return; }
    const dm = t.closest('.diff-mode-btn[data-dc]'); if (dm) { setDiffMode(Number(dm.dataset.dc), dm.dataset.dm); return; }
    const cd = t.closest('[data-cd]'); if (cd) { const [ci, di] = cd.dataset.cd.split(':').map(Number); copyTxt(CARDS[ci]?.dl?.[di]?.rp || '', cd, 'Copied'); return; }
    const cp = t.closest('[data-cp]'); if (cp) { copyTxt(cp.dataset.cp || '', cp, 'Copied').then((ok) => { if (ok && cp.dataset.ct) showToast(cp.dataset.ct, false); }); return; }
    const tp = t.closest('.tpl-c[data-tpi]'); if (tp) { const i = Number(tp.dataset.tpi), inp = $(`exempt-reason-${i}`); if (inp) { inp.value = tp.dataset.tp || ''; st.r[i] = inp.value; saveSt(); updateExempt(i); inp.focus(); } return; }
    const ec = t.closest('[data-exc]'); if (ec && !ec.disabled) { copyTxt(ec.dataset.al || '', ec, 'Copied'); return; }
    const ac = t.closest('[data-act][data-idx]');
    if (ac) {
      const i = Number(ac.dataset.idx), c = CARDS[i]; if (!c) return;
      setActive(i, false);
      if (ac.dataset.act === 'rev') copyTxt(cardMd(c), ac, 'Copied');
      else if (ac.dataset.act === 'prm') copyTxt(cardPrompt(c), ac, 'Copied');
      else if (ac.dataset.act === 'exm') { const sl = ensureExempt(i); if (sl) { sl.hidden = !sl.hidden; if (!sl.hidden) { updateExempt(i); updateProjUI(); $(`exempt-reason-${i}`)?.focus(); } } }
      else if (ac.dataset.act === 'not') { const nb = ensureNote(i); if (nb) { nb.hidden = !nb.hidden; if (!nb.hidden) $(`note-input-${i}`)?.focus(); } }
      return;
    }
    const be = t.closest('[data-bexp]');
    if (be) { const sec = be.closest('.blast-sec'); Q('.b-ovf', sec).forEach((n) => { n.hidden = false; }); be.hidden = true; const fl = qs('.blast-flow', sec || document); if (fl && sec) requestAnimationFrame(() => drawBlast(fl)); return; }
    const ft = t.closest('[data-ft]'); if (ft) { mode = mode === ft.dataset.ft ? 'all' : ft.dataset.ft; applyFilters(); return; }
    const fb = t.closest('.r-tab[data-flt]'); if (fb) { mode = fb.dataset.flt || 'all'; applyFilters(); return; }
    const sb = t.closest('.sc-b[data-export-scope]'); if (sb) { scope = sb.dataset.exportScope || 'all'; Q('.sc-b').forEach((b) => { const onS = b.dataset.exportScope === scope; ct(b, 'active', onS); sa(b, 'aria-pressed', onS); }); refreshExport(); return; }
    const pt = t.closest('[data-preview-tab]'); if (pt) { exTab = pt.dataset.previewTab || 'md'; Q('[data-preview-tab]').forEach((b) => { const onP = b.dataset.previewTab === exTab; ct(b, 'active', onP); sa(b, 'aria-selected', onP); }); refreshExport(); return; }
    const cc = t.closest('.symbol-card'); if (cc && cc.dataset.idx !== undefined) setActive(Number(cc.dataset.idx), false);
  });

  for (const ev of ['mouseover', 'focusin']) on(document, ev, (e) => { const n = e.target.closest('.blast-node'); if (n) litBlast(n.closest('.blast-flow'), n.dataset.blastNode); });
  for (const ev of ['mouseout', 'focusout']) on(document, ev, (e) => { const n = e.target.closest('.blast-node'), fl = n?.closest('.blast-flow'); if (fl && !fl.contains(e.relatedTarget)) litBlast(fl, null); });
  on($('coupled-toggle'), 'click', (e) => { const lk = $('coupled-links'); if (!lk) return; const op = lk.hidden; lk.hidden = !op; sa(e.currentTarget, 'aria-expanded', op); });

  const sIn = $('symbol-search');
  if (sIn) {
    on(sIn, 'input', () => { query = sIn.value.trim().toLowerCase(); schedFilter(); });
    on(sIn, 'keydown', (e) => {
      if (e.isComposing || e.keyCode === 229 || e.key !== 'Escape') return;
      e.preventDefault();
      if (sIn.value) { sIn.value = ''; query = ''; applyFilters(); }
      else { sIn.blur(); closeRail(false); if (preSearchIdx !== null) { setActive(preSearchIdx, false); $(`sym-${preSearchIdx}`)?.focus({ preventScroll: true }); } }
    });
  }
  on(document, 'input', (e) => {
    const ei = e.target.closest('[data-exi]'); if (ei) { const i = Number(ei.dataset.exi); st.r[i] = ei.value; saveSt(); updateExempt(i); return; }
    const ni = e.target.closest('[data-nti]'); if (ni) { st.n[Number(ni.dataset.nti)] = ni.value; saveSt(); }
  });

  const resetFlt = () => { mode = 'all'; query = ''; fileFlt = ''; if (sIn) sIn.value = ''; setFile(''); applyFilters(); sIn?.focus(); };
  on($('reset-filters'), 'click', resetFlt);
  on($('empty-reset-btn'), 'click', resetFlt);
  on($('export-open-btn'), 'click', (e) => openDlg('export-dialog', e.currentTarget));
  on($('help-toggle'), 'click', (e) => openDlg('help-dialog', e.currentTarget));
  on($('rail-help-trigger'), 'click', (e) => { closeRail(false); openDlg('help-dialog', e.currentTarget); });
  on($('export-copy-md'), 'click', (e) => copyTxt(fullMd(scope), e.currentTarget, 'Copied'));
  on($('export-copy-prompt'), 'click', (e) => copyTxt(fullPrompt(scope), e.currentTarget, 'Copied'));
  on($('download-tests-btn'), 'click', () => dlFile(buildPyTests(scope), 'test_pr_autopsy_regressions.py', 'text/x-python;charset=utf-8'));
  on($('download-ts-tests-btn'), 'click', () => dlFile(buildTsTests(scope), 'pr_autopsy_regressions.test.mjs', 'text/javascript;charset=utf-8'));
  on($('reset-triage-btn'), 'click', () => { if (!Object.keys(st.t).length && !Object.keys(st.n).length) return; pushUndo('Reset all review marks'); st = { t: {}, n: {}, r: {} }; saveSt(); syncAll(); showToast('Cleared all review marks', true); });

  const isEdit = (el) => el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable);
  on(document, 'keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'z') { if (isEdit(document.activeElement)) return; e.preventDefault(); doUndo(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey || isEdit(document.activeElement)) return;
    if (qs('dialog.mdl[open]')) { if (e.key === '?' && $('help-dialog')?.open) { e.preventDefault(); closeDlg('help-dialog'); } return; }
    if (e.key === '?') { e.preventDefault(); openDlg('help-dialog', $('help-toggle')); return; }
    if (e.key === '/') { e.preventDefault(); preSearchIdx = activeIdx; if (window.innerWidth < 1180 && rail) { sa(rail, 'data-open', 'true'); if (rBk) rBk.hidden = false; } sIn?.focus(); return; }
    if (e.key === 'Escape') { closeRail(true); closeFPop(); return; }
    const k = e.key.toLowerCase(), vis = visIds(); if (!vis.length) return;
    if (k === 'j' || k === 'k') { e.preventDefault(); const pos = vis.indexOf(activeIdx); setActive(vis[pos === -1 ? (k === 'j' ? 0 : vis.length - 1) : (k === 'j' ? Math.min(vis.length - 1, pos + 1) : Math.max(0, pos - 1))], true); return; }
    const idx = activeIdx !== null && vis.includes(activeIdx) ? activeIdx : vis[0];
    if (k === '1') { e.preventDefault(); setActive(idx, false); setTriage(idx, 'blocker'); }
    else if (k === '2') { e.preventDefault(); setActive(idx, false); setTriage(idx, 'intentional'); }
    else if (k === '3') { e.preventDefault(); setActive(idx, false); setTriage(idx, 'need_info'); }
    else if (k === 'd') { e.preventDefault(); setActive(idx, false); toggleDiff(idx); }
    else if (k === 's' || k === 'u') { const p = $(`diff-${idx}`); if (p && !p.hidden) { e.preventDefault(); setDiffMode(idx, k === 's' ? 'split' : 'unified'); } }
    else if (k === 'c') { e.preventDefault(); const c = CARDS[idx]; if (c) copyTxt(cardMd(c), null).then((ok) => { if (ok) showToast(`Copied GitHub Review for ${c.s}`, false); }); }
    else if (k === 'p') { e.preventDefault(); const c = CARDS[idx]; if (c) copyTxt(cardPrompt(c), null).then((ok) => { if (ok) showToast(`Copied Agent Fix Prompt for ${c.s}`, false); }); }
  });

  for (const c of CARDS) {
    if (c.fl & 48) continue;
    const el = $(`sym-${c.i}`); if (!el) continue;
    const i = c.i;
    const tb = ce('div');
    tb.className = 'tri-bar';
    const dBtn = c.df ? bt('btn-s diff-toggle', `data-idx="${i}" aria-expanded="false"`, `${ic('idf')}<span class="dt-t">Code Diff</span>`) : '';
    tb.innerHTML = `<div class="tri-grp" role="group" aria-label="Review decision for ${esc(c.s)}">${bt('tri-btn', `data-ti="${i}" data-st="blocker" aria-pressed="false"`, `${ic('ib')}Confirm Blocker`)}${bt('tri-btn', `data-ti="${i}" data-st="intentional" aria-pressed="false"`, `${ic('ial')}Mark Intentional`)}${bt('tri-btn', `data-ti="${i}" data-st="need_info" aria-pressed="false"`, `${ic('ihp')}Need Explanation`)}</div>${dBtn}`;
    const dp = $(`diff-${i}`);
    if (dp) dp.insertAdjacentElement('beforebegin', tb);
    else {
      const hd = qs('header', el);
      const anchor = hd?.nextElementSibling?.tagName === 'P' ? hd.nextElementSibling : hd;
      anchor?.insertAdjacentElement('afterend', tb);
    }
    const ft = ce('footer');
    ft.className = 'c-ft';
    ft.innerHTML = `<div class="fxw g8">${bt('btn-s', `data-act="rev" data-idx="${i}"`, `${ic('icp')}<span class="cp-s">Copy Review</span>`)}${bt('btn-s', `data-act="prm" data-idx="${i}"`, `${ic('ipr')}<span class="cp-s">Agent Fix</span>`)}${bt('btn-s', `data-act="exm" data-idx="${i}"`, `${ic('ial')}Allow Line`)}${bt('btn-s', `data-act="not" data-idx="${i}"`, `${ic('int')}Add Note`)}</div>`;
    el.appendChild(ft);
  }
  loadSt(); syncAll(); applyFilters();
  const iv = visIds(); if (iv.length) setActive(iv[0], false);
})();
"""

_COMPACT_CSS = _compact_css(_CSS_V3)
_COMPACT_JS = _compact_js(_JS_V3)
