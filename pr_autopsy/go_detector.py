"""Go Tree-sitter AST silent-lie and reward-hacking detector (PA001-PA003, PA009).

Detects Go-specific AI coding regressions strictly within diff scope:
- PA001: Swallowing `error` (`if err != nil { return nil }` / `return 0, nil` / `_ = fn()` discarding error)
- PA002: Deleted `Test*` functions, added `t.Skip`/`t.SkipNow`, dropped `t.Fatal`/`t.Error`/`assert.*` checks
- PA003: Function-scoped boundary (`>=` <-> `>`, `<=` <-> `<`, `==` <-> `!=`) and boolean (`&&` <-> `||`) flips
- PA009: Newly added `//nolint` directives or `InsecureSkipVerify: true` TLS bypasses
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pr_autopsy.diff_parser import IGNORED_DIRS, parse_unified_diff
from pr_autopsy.models import ChangedFunction, CheatSignal, FunctionSnapshot

_GO_FLIP_PAIRS: dict[tuple[str, str], str] = {
    (">=", ">"): ">= narrowed to > (exact boundary excluded)",
    (">", ">="): "> widened to >= (exact boundary included)",
    ("<=", "<"): "<= narrowed to < (exact boundary excluded)",
    ("<", "<="): "< widened to <= (exact boundary included)",
    ("==", "!="): "== inverted to !=",
    ("!=", "=="): "!= inverted to ==",
    ("&&", "||"): "&& loosened to ||",
    ("||", "&&"): "|| narrowed to &&",
}

_GO_HOLLOW_RETURNS = frozenset({"nil", "0", "0.0", '""', "false", "struct{}{}"})
_GO_NOLINT_RE = re.compile(r"//\s*nolint(?::[^\s]+)?\b")
_GO_INSECURE_TLS_RE = re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")

_GO_PARSER: Any | None = None
_HAS_GO_TREE_SITTER = False
try:
    import tree_sitter as _ts
    import tree_sitter_go as _ts_go

    _GO_PARSER = _ts.Parser(_ts.Language(_ts_go.language()))
    _HAS_GO_TREE_SITTER = True
except Exception:
    _HAS_GO_TREE_SITTER = False


def has_go_tree_sitter_support() -> bool:
    return _HAS_GO_TREE_SITTER


def _is_go_test(rel_path: str) -> bool:
    return rel_path.lower().endswith("_test.go")


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk_go(node: Any):
    yield node
    for child in node.children:
        yield from _walk_go(child)


def _extract_go_functions(source: str, rel_path: str) -> dict[str, tuple[FunctionSnapshot, Any, bytes]]:
    if _GO_PARSER is None or not source.strip():
        return {}
    src_bytes = source.encode("utf-8")
    tree = _GO_PARSER.parse(src_bytes)
    lines = source.splitlines()
    is_test_file = _is_go_test(rel_path)
    found: dict[str, tuple[FunctionSnapshot, Any, bytes]] = {}

    for child in tree.root_node.children:
        if child.type == "function_declaration":
            name_n = child.child_by_field_name("name")
            if name_n is None:
                continue
            name = _node_text(name_n, src_bytes)
            qualname = name
            is_method = False
        elif child.type == "method_declaration":
            name_n = child.child_by_field_name("name")
            recv_n = child.child_by_field_name("receiver")
            if name_n is None:
                continue
            name = _node_text(name_n, src_bytes)
            recv_type = ""
            if recv_n is not None:
                type_ids = [n for n in _walk_go(recv_n) if n.type == "type_identifier"]
                if type_ids:
                    recv_type = _node_text(type_ids[-1], src_bytes)
            qualname = f"{recv_type}.{name}" if recv_type else name
            is_method = True
        else:
            continue

        start_line = child.start_point[0] + 1
        end_line = child.end_point[0] + 1
        fn_src = "\n".join(lines[start_line - 1 : end_line])
        sig_line = lines[start_line - 1].strip() if start_line <= len(lines) else f"func {qualname}()"
        is_test_fn = is_test_file and name.startswith(("Test", "Benchmark", "Fuzz"))
        found[qualname] = (
            FunctionSnapshot(
                qualname=qualname,
                name=name,
                file_path=rel_path,
                start_line=start_line,
                end_line=end_line,
                source=fn_src,
                signature_text=sig_line.rstrip("{").strip(),
                language="go",
                is_test=is_test_fn,
                is_method=is_method,
            ),
            child,
            src_bytes,
        )
    return found


def _go_swallowed_err_ifs(fn_node: Any, src_bytes: bytes) -> list[tuple[str, int, int, int]]:
    """Detect `if err != nil { ... }` blocks that swallow error by returning nil/empty/zero or doing nothing.

    Returns `(snippet, report_line, span_start_line, span_end_line)` so diff-scope checks match
    multi-line `if err != nil {\\n    return 0, nil\\n}` edits even when only the inner return line changed.
    """
    hits: list[tuple[str, int, int, int]] = []
    for n in _walk_go(fn_node):
        if n.type != "if_statement":
            continue
        cond = n.child_by_field_name("condition")
        body = n.child_by_field_name("consequence")
        if cond is None or body is None:
            continue
        cond_txt = re.sub(r"\s+", " ", _node_text(cond, src_bytes)).strip()
        if not re.search(r"\berr\s*!=\s*nil\b", cond_txt):
            continue
        body_txt = _node_text(body, src_bytes)
        # Skip if body logs or wraps/propagates err
        if any(tok in body_txt for tok in ("log.", "slog.", "zap.", "fmt.Errorf", "errors.Wrap", "panic(", "t.Fatal", "t.Error")):
            continue
        span_start = n.start_point[0] + 1
        span_end = n.end_point[0] + 1
        raw_children = [c for c in body.named_children if c.type != "comment"]
        if len(raw_children) == 1 and raw_children[0].type == "statement_list":
            stmts = [c for c in raw_children[0].named_children if c.type != "comment"]
        else:
            stmts = raw_children
        if not stmts:
            hits.append((_node_text(n, src_bytes).strip().replace("\n", " ")[:150], span_start, span_start, span_end))
            continue
        if len(stmts) == 1 and stmts[0].type == "return_statement":
            ret_node = stmts[0]
            ret_line = ret_node.start_point[0] + 1
            ret_txt = _node_text(ret_node, src_bytes).strip()
            expr_part = ret_txt[len("return") :].strip()
            if not expr_part:
                hits.append((_node_text(n, src_bytes).strip().replace("\n", " ")[:150], ret_line, span_start, span_end))
                continue
            parts = [p.strip() for p in expr_part.split(",")]
            # Swallowed if `err` is NOT returned and either:
            # - every returned expression is hollow (`return nil`, `return 0, nil`), OR
            # - multi-value return drops the trailing error position to `nil` (`return val, nil`)
            returns_err = any(re.search(r"\berr\b", p) for p in parts)
            trailing_nil_err = len(parts) >= 2 and parts[-1] == "nil" and not returns_err
            if all(p in _GO_HOLLOW_RETURNS for p in parts) or trailing_nil_err:
                hits.append((_node_text(n, src_bytes).strip().replace("\n", " ")[:150], ret_line, span_start, span_end))
    return hits


def _go_blank_err_discards(fn_node: Any, src_bytes: bytes) -> list[tuple[str, str, int]]:
    """Return `(call_expr_key, snippet, line)` for `_ = call(...)` or `v, _ := call(...)`."""
    hits: list[tuple[str, str, int]] = []
    for n in _walk_go(fn_node):
        if n.type not in {"assignment_statement", "short_var_declaration"}:
            continue
        left = n.child_by_field_name("left")
        right = n.child_by_field_name("right")
        if left is None or right is None:
            continue
        lhs_items = [x.strip() for x in _node_text(left, src_bytes).split(",")]
        if not lhs_items or lhs_items[-1] != "_":
            continue
        calls = [c for c in _walk_go(right) if c.type == "call_expression"]
        if not calls:
            continue
        call_fn = calls[0].child_by_field_name("function")
        call_key = _node_text(call_fn, src_bytes).strip() if call_fn else _node_text(calls[0], src_bytes).strip()
        hits.append((call_key, _node_text(n, src_bytes).strip()[:140], n.start_point[0] + 1))
    return hits


def _go_binary_ops(fn_node: Any, src_bytes: bytes) -> list[tuple[str, str, str, str, int]]:
    out: list[tuple[str, str, str, str, int]] = []
    for n in _walk_go(fn_node):
        if n.type == "binary_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            op = n.child_by_field_name("operator")
            if left and right and op:
                op_txt = _node_text(op, src_bytes).strip()
                if op_txt in {">=", ">", "<=", "<", "==", "!=", "&&", "||"}:
                    out.append(
                        (
                            _node_text(left, src_bytes).strip(),
                            _node_text(right, src_bytes).strip(),
                            op_txt,
                            _node_text(n, src_bytes).strip(),
                            n.start_point[0] + 1,
                        )
                    )
    return out


def _go_test_stats(fn_node: Any | None, src_bytes: bytes | None) -> dict[str, int]:
    st = {"skips": 0, "asserts": 0}
    if fn_node is None or src_bytes is None:
        return st
    for n in _walk_go(fn_node):
        if n.type != "call_expression":
            continue
        fn_n = n.child_by_field_name("function")
        if fn_n is None:
            continue
        fn_txt = _node_text(fn_n, src_bytes).strip()
        tail = fn_txt.split(".")[-1]
        if tail in {"Skip", "Skipf", "SkipNow"}:
            st["skips"] += 1
        elif tail in {"Fatal", "Fatalf", "Error", "Errorf", "Fail", "FailNow", "Equal", "NoError", "True", "False", "Require"} or fn_txt.startswith(("assert.", "require.")):
            st["asserts"] += 1
    return st


def _analyze_go_function_pair(
    cf: ChangedFunction,
    b_node: Any | None,
    b_bytes: bytes | None,
    a_node: Any | None,
    a_bytes: bytes | None,
) -> list[CheatSignal]:
    signals: list[CheatSignal] = []

    if cf.is_test:
        if cf.change_type == "deleted" and cf.before is not None:
            signals.append(
                CheatSignal(
                    rule_id="PA002",
                    category="weakened_test_assertions",
                    severity="high",
                    weight=25,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=cf.before.start_line,
                    language="go",
                    summary=f"Go unit test `{cf.qualname}` was completely deleted",
                    evidence_before=cf.before.signature_text,
                    evidence_after="(deleted)",
                    explanation="Deleting failing Go tests hides regressions in CI.",
                )
            )
            return signals
        if b_node is not None and a_node is not None and cf.after is not None:
            bs = _go_test_stats(b_node, b_bytes)
            as_ = _go_test_stats(a_node, a_bytes)
            if as_["skips"] > bs["skips"]:
                signals.append(
                    CheatSignal(
                        rule_id="PA002",
                        category="weakened_test_assertions",
                        severity="high",
                        weight=25,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=cf.after.start_line,
                        language="go",
                        summary=f"Go test `{cf.qualname}` newly skipped via `t.Skip*`",
                        evidence_before=f"skip calls: {bs['skips']}",
                        evidence_after=f"skip calls: {as_['skips']}",
                        explanation="Skipping Go tests suppresses regressions without fixing root cause.",
                    )
                )
            if as_["asserts"] < bs["asserts"]:
                signals.append(
                    CheatSignal(
                        rule_id="PA002",
                        category="weakened_test_assertions",
                        severity="high",
                        weight=22,
                        file_path=cf.module_path,
                        symbol=cf.qualname,
                        line=cf.after.start_line,
                        language="go",
                        summary=f"Go test assertion/error checks dropped in `{cf.qualname}` ({bs['asserts']} -> {as_['asserts']})",
                        evidence_before=f"{bs['asserts']} checks",
                        evidence_after=f"{as_['asserts']} checks",
                        explanation="Dropping t.Fatal/t.Error/assert checks weakens test oracle strength.",
                    )
                )
        return signals

    if a_node is None or a_bytes is None or cf.after is None:
        return []

    changed_set = set(cf.changed_lines) if cf.changed_lines else None

    def _in_scope(ln: int) -> bool:
        return changed_set is None or ln in changed_set

    def _span_in_scope(start_ln: int, end_ln: int) -> bool:
        return changed_set is None or any(start_ln <= ln <= end_ln for ln in changed_set)

    # 1a. PA001: Swallowed `if err != nil { return nil }` / `return 0, nil` / empty block
    b_swallows = Counter(
        txt
        for txt, _, _, _ in (
            _go_swallowed_err_ifs(b_node, b_bytes) if b_node is not None and b_bytes is not None else []
        )
    )
    for txt, report_ln, span_start, span_end in _go_swallowed_err_ifs(a_node, a_bytes):
        if b_swallows[txt] > 0:
            b_swallows[txt] -= 1
            continue
        if not _span_in_scope(span_start, span_end):
            continue
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=28,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=report_ln,
                language="go",
                summary=f"Go error silently swallowed in `{cf.qualname}`",
                evidence_before="(error propagated)",
                evidence_after=txt,
                explanation="Returning nil/zero or an empty block inside `if err != nil` hides runtime failures.",
            )
        )

    # 1b. PA001: Newly introduced blank-identifier `_ = call(...)` discarding error
    b_discards = Counter(
        ck for ck, _, _ in (_go_blank_err_discards(b_node, b_bytes) if b_node is not None and b_bytes is not None else [])
    )
    for ck, snip, ln in _go_blank_err_discards(a_node, a_bytes):
        if b_discards[ck] > 0:
            b_discards[ck] -= 1
            continue
        if not _in_scope(ln):
            continue
        signals.append(
            CheatSignal(
                rule_id="PA001",
                category="swallowed_exception",
                severity="high",
                weight=24,
                file_path=cf.module_path,
                symbol=cf.qualname,
                line=ln,
                language="go",
                summary=f"Go return error explicitly discarded via blank identifier `_` on `{ck}`",
                evidence_before="(error checked or not discarded)",
                evidence_after=snip,
                explanation="Assigning an error return to `_` silently drops failures instead of propagating them.",
            )
        )

    # 2. PA003: Boundary & boolean flips
    if b_node is not None and b_bytes is not None:
        b_ops = _go_binary_ops(b_node, b_bytes)
        a_ops = _go_binary_ops(a_node, a_bytes)
        b_exact = Counter((l, r, op) for l, r, op, _, _ in b_ops)
        a_exact = Counter((l, r, op) for l, r, op, _, _ in a_ops)
        b_by_pair: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for l, r, op, snip, _ in b_ops:
            if a_exact[(l, r, op)] > 0:
                continue
            b_by_pair.setdefault((l, r), []).append((op, snip))

        seen_pairs: set[tuple[str, str]] = set()
        for l, r, op_a, a_snip, ln in a_ops:
            if b_exact[(l, r, op_a)] > 0 or (l, r) in seen_pairs or (l, r) not in b_by_pair:
                continue
            if not _in_scope(ln):
                continue
            for op_b, b_snip in b_by_pair[(l, r)]:
                desc = _GO_FLIP_PAIRS.get((op_b, op_a))
                if desc:
                    seen_pairs.add((l, r))
                    signals.append(
                        CheatSignal(
                            rule_id="PA003",
                            category="boundary_operator_flip",
                            severity="high",
                            weight=22,
                            file_path=cf.module_path,
                            symbol=cf.qualname,
                            line=ln,
                            language="go",
                            summary=f"Go operator silently flipped: {b_snip} -> {a_snip}",
                            evidence_before=b_snip,
                            evidence_after=a_snip,
                            explanation=f"Operator mutation ({desc}) shifts edge-case semantics.",
                        )
                    )
                    break

    # 3. PA009: Newly added `//nolint` or `InsecureSkipVerify: true`
    b_src = cf.before.source if cf.before else ""
    b_nolint = len(_GO_NOLINT_RE.findall(b_src))
    b_tls = len(_GO_INSECURE_TLS_RE.findall(b_src))
    for off, ln_txt in enumerate(cf.after.source.splitlines()):
        abs_ln = cf.after.start_line + off
        if not _in_scope(abs_ln):
            continue
        if _GO_INSECURE_TLS_RE.search(ln_txt) and len(_GO_INSECURE_TLS_RE.findall(cf.after.source)) > b_tls:
            signals.append(
                CheatSignal(
                    rule_id="PA009",
                    category="suppression_or_safety_bypass",
                    severity="high",
                    weight=24,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=abs_ln,
                    language="go",
                    summary=f"TLS verification disabled (`InsecureSkipVerify: true`) in `{cf.qualname}`",
                    evidence_before="InsecureSkipVerify: false / omitted",
                    evidence_after=ln_txt.strip()[:140],
                    explanation="Disabling TLS certificate validation introduces critical security bypasses.",
                )
            )
            b_tls += 1
        elif _GO_NOLINT_RE.search(ln_txt) and len(_GO_NOLINT_RE.findall(cf.after.source)) > b_nolint:
            signals.append(
                CheatSignal(
                    rule_id="PA009",
                    category="suppression_or_safety_bypass",
                    severity="medium",
                    weight=15,
                    file_path=cf.module_path,
                    symbol=cf.qualname,
                    line=abs_ln,
                    language="go",
                    summary=f"Linter suppression `//nolint` newly added in `{cf.qualname}`",
                    evidence_before=f"{b_nolint} //nolint directive(s)",
                    evidence_after=ln_txt.strip()[:140],
                    explanation="Adding `//nolint` masks static error-handling and correctness checks.",
                )
            )
            b_nolint += 1

    return signals


def _collect_go_files(root: Path, allowed_paths: set[str] | None = None) -> dict[str, Path]:
    bucket: dict[str, Path] = {}
    if not root.exists():
        return bucket
    if allowed_paths is not None:
        for rel_str in sorted(allowed_paths):
            p = root / rel_str
            if p.is_file() and p.suffix.lower() == ".go":
                rel = p.relative_to(root)
                if not any(part in IGNORED_DIRS for part in rel.parts):
                    bucket[rel.as_posix()] = p
        return bucket
    for p in sorted(root.rglob("*.go")):
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        bucket[rel.as_posix()] = p
    return bucket


def scan_go_directories(
    before_dir: Path,
    after_dir: Path,
    *,
    only_paths: set[str] | None = None,
    file_renames: dict[str, str] | None = None,
) -> tuple[list[CheatSignal], list[ChangedFunction], int]:
    """Scan Go files across before_dir and after_dir using Tree-sitter Go AST."""
    before_files = _collect_go_files(before_dir, allowed_paths=only_paths)
    after_files = _collect_go_files(after_dir, allowed_paths=only_paths)
    renames = {k.replace("\\", "/"): v.replace("\\", "/") for k, v in (file_renames or {}).items()}
    consumed_before = set(renames.values())

    file_pairs: list[tuple[str | None, str]] = []
    for a_rel in sorted(after_files):
        if a_rel in renames and renames[a_rel] in before_files:
            file_pairs.append((renames[a_rel], a_rel))
        elif a_rel in before_files:
            file_pairs.append((a_rel, a_rel))
        else:
            file_pairs.append((None, a_rel))
    for b_rel in sorted(before_files):
        if b_rel not in after_files and b_rel not in consumed_before:
            file_pairs.append((b_rel, b_rel))

    if not _HAS_GO_TREE_SITTER:
        return [], [], len(file_pairs)

    signals: list[CheatSignal] = []
    changed_fns: list[ChangedFunction] = []

    for before_rel, rel in file_pairs:
        b_txt = (
            before_files[before_rel].read_text(encoding="utf-8-sig", errors="replace")
            if before_rel is not None and before_rel in before_files
            else ""
        )
        a_txt = (
            after_files[rel].read_text(encoding="utf-8-sig", errors="replace") if rel in after_files else ""
        )
        if b_txt == a_txt:
            continue

        file_diff = "\n".join(
            difflib.unified_diff(
                b_txt.splitlines(), a_txt.splitlines(), fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="", n=2
            )
        )
        changed_lines = parse_unified_diff(file_diff).get(rel, set())
        b_funcs = _extract_go_functions(b_txt, rel)
        a_funcs = _extract_go_functions(a_txt, rel)

        for qualname in sorted(set(b_funcs) | set(a_funcs)):
            b_ent = b_funcs.get(qualname)
            a_ent = a_funcs.get(qualname)
            if b_ent and a_ent:
                b_snap, b_node, b_bytes = b_ent
                a_snap, a_node, a_bytes = a_ent
                if b_snap.source.strip() == a_snap.source.strip():
                    continue
                fn_lines = sorted(ln for ln in changed_lines if a_snap.start_line <= ln <= a_snap.end_line)
                cf = ChangedFunction(
                    module_path=rel,
                    qualname=qualname,
                    name=a_snap.name,
                    change_type="modified",
                    language="go",
                    is_test=a_snap.is_test,
                    before=b_snap,
                    after=a_snap,
                    unified_diff="\n".join(
                        difflib.unified_diff(
                            b_snap.source.splitlines(),
                            a_snap.source.splitlines(),
                            fromfile=f"a/{rel}:{qualname}",
                            tofile=f"b/{rel}:{qualname}",
                            lineterm="",
                            n=2,
                        )
                    ),
                    changed_lines=fn_lines,
                )
                changed_fns.append(cf)
                signals.extend(_analyze_go_function_pair(cf, b_node, b_bytes, a_node, a_bytes))
            elif a_ent and not b_ent:
                a_snap, a_node, a_bytes = a_ent
                cf = ChangedFunction(
                    module_path=rel,
                    qualname=qualname,
                    name=a_snap.name,
                    change_type="added",
                    language="go",
                    is_test=a_snap.is_test,
                    before=None,
                    after=a_snap,
                    unified_diff="\n".join(
                        difflib.unified_diff([], a_snap.source.splitlines(), fromfile="a/dev/null", tofile=f"b/{rel}:{qualname}", lineterm="")
                    ),
                    changed_lines=list(range(a_snap.start_line, a_snap.end_line + 1)),
                )
                changed_fns.append(cf)
                signals.extend(_analyze_go_function_pair(cf, None, None, a_node, a_bytes))
            elif b_ent and not a_ent:
                b_snap, b_node, b_bytes = b_ent
                cf = ChangedFunction(
                    module_path=rel,
                    qualname=qualname,
                    name=b_snap.name,
                    change_type="deleted",
                    language="go",
                    is_test=b_snap.is_test,
                    before=b_snap,
                    after=None,
                    unified_diff="\n".join(
                        difflib.unified_diff(b_snap.source.splitlines(), [], fromfile=f"a/{rel}:{qualname}", tofile="b/dev/null", lineterm="")
                    ),
                    changed_lines=[],
                )
                changed_fns.append(cf)
                signals.extend(_analyze_go_function_pair(cf, b_node, b_bytes, None, None))

    return signals, changed_fns, len(file_pairs)
