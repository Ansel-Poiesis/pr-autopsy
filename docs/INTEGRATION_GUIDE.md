# Backend & Integration Guide

This manual covers installing, configuring, scripting, and embedding **PR-Autopsy v3.0** across local workstations, GitHub Actions, GitLab CI, `pre-commit`, AI coding agents (MCP), and Python pipelines.

---

## 1. Installation Matrix

| Extra | Command | Capabilities Included |
| :--- | :--- | :--- |
| Core (Python) | `pip install pr-autopsy` | Python AST (`PA001`–`PA011`), cross-file call graph, Ghost Test Transplant, PEP 578 + 1-Hop Cassette sandbox, Stage-2 greybox, Behavior Diff Card v3.0, SARIF/Markdown/Python test exports, `stdio` MCP |
| TypeScript / JS | `pip install "pr-autopsy[ts]"` | Adds native `tree-sitter-typescript` & `tree-sitter-javascript` AST parsing + Node.js (`20`/`22`/`24`) differential sandbox, Ghost `node --test`, & `node:test` export |
| Go | `pip install "pr-autopsy[go]"` | Adds native `tree-sitter-go` 8-rule static AST parsing (`PA001`–`PA004`, `PA006`, `PA008`–`PA010`) + Go cross-file call graph (`PA011`) |
| Recommended Multi-Lang | `pip install "pr-autopsy[ts,go]"` | Python + TS/JS + Go full static, cross-file, ghost-test & differential support |
| Full Suite | `pip install "pr-autopsy[all]"` | Multi-language extras + optional sandbox-verified OpenAI probe synthesis (`--use-llm`) |

> **Node.js & Go Runtime Notes**: Static Tree-sitter TS/JS and Go analysis need only `pr-autopsy[ts,go]`. Dynamic TS/JS differential execution and Ghost `node --test` work on Node.js `22.15+` / `24+` (with graceful CLI flag negotiation on Node `20` and `22.6`–`22.14`). Go Ghost Test execution uses `GOPROXY=off go test -json` when `go` is on `PATH` and skips gracefully (`go_unavailable`) otherwise.

---

## 2. CLI Commands & Exit Codes

### Commands
- `pr-autopsy --version` / `-V` — Print installed PR-Autopsy version (`pr-autopsy 3.0.0`).
- `pr-autopsy init [DIR] [--force]` — Scaffold `.pr-autopsy.toml` (v3.0 template).
- `pr-autopsy demo [--html PATH] [--json PATH] [--sarif PATH] [--pr-comment PATH] [--tests-out PATH] [--harvest-tests auto|off] [--fail-on-block]` — Run the bundled `ai_pr_trap` scenario.
- `pr-autopsy inspect (--before DIR --after DIR | --repo DIR [--base REF] [--head REF] | --working-tree)` — Interrogate directories, Git commit ranges, or uncommitted local edits.
  - **v3.0 Verification Flags**:
    - `--ghost-tests auto|on|off` — Ghost Test Transplant (`tests@before x code@after`, default `auto`).
    - `--budget-seconds FLOAT` — Risk-prioritized total execution budget (`1.0`–`600.0` seconds).
    - `--pr-title TEXT` — PR title for RubFake intent classification (`feat:` vs `refactor:`).
    - `--commit-msg TEXT` — Commit message for RubFake intent classification (auto-read in `--repo` mode).
  - **Exports**: `--html`, `--json`, `--sarif`, `--pr-comment`, `--tests-out` (Python `unittest`/`pytest`), `--ts-tests-out` (Node.js `node:test`), `--github-annotations`.
  - **Tuning**: `--config`, `--invariants`, `--python`, `--harvest-tests`, `--max-cases`, `--timeout`, `--no-ts-sandbox`, `--use-llm`, `--fail-on-block`.
- `pr-autopsy rules` — List all built-in rules (`PA001`–`PA011` + `PA-DYN`).
- `pr-autopsy explain <RULE_ID>` — Show rule rationale, bad/good snippets, allow syntax, and direct docs URI.
- `pr-autopsy benchmark [--repo PATH] [--max-commits N] [--json PATH] [--md PATH]` — Run the reproducible 38-scenario benchmark (18 TPR + 14 Clean-Refactor FPR + 6 Gen-3 Flagship scenarios, plus optional local Git audit).
- `pr-autopsy mcp` — Start the zero-dependency read-only JSON-RPC 2.0 `stdio` MCP server.

### Process Exit Codes
| Code | Meaning |
| ---: | :--- |
| `0` | Interrogation succeeded and verdict is `PASS` or `WARN` (or `BLOCK` without `--fail-on-block`) |
| `1` | CLI usage error, invalid flags, missing repository/path, or unknown rule ID |
| `2` | Verdict is `BLOCK` and `--fail-on-block` is set (CI merge gate failure) |

---

## 3. Configuration Reference (`.pr-autopsy.toml`)

Scaffold via `pr-autopsy init .` at the repository root (or pass `--config path/to/file.toml`):

```toml
[pr_autopsy]
block_score_threshold = 45         # 1..100: score >= threshold produces BLOCK
warn_score_threshold = 20          # 1..100: score >= threshold produces WARN
max_cases_per_fn = 16              # 1..64: max counterexamples per modified function
timeout_seconds = 4.0              # 0.5..60.0: per-target sandbox budget
min_suppression_reason_chars = 15  # 5..200: minimum length for inline allow reason="..." or -- <reason>

enable_audit_wall = true           # PEP 578 Python Audit Wall + Node --permission
enable_ts_sandbox = true           # Enable Node.js TS/JS differential execution
harvest_tests = "off"              # "off" | "auto" | "unittest" | "pytest"

# v3.0 verification capabilities
ghost_tests = "auto"               # "auto" | "on" | "off"
enable_call_graph = true           # Zero-build cross-file call graph & PA011
enable_greybox_fuzz = true         # Stage-2 Korel branch-distance guard piercing
per_fn_fuzz_budget_ms = 250.0      # 10..10000: Stage-2 per-symbol fuzz budget
# budget_seconds = 30.0            # Optional total execution wall-clock budget

# Optional overrides (auto-detected if omitted)
# python_executable = ".venv/bin/python"
# invariants_path = "policies/invariants.v1.json"

disabled_rules = []                # e.g. ["PA005"]
ignore_paths = [
  "migrations/*",
  "**/migrations/*",
  "generated/*",
  "**/*.generated.*",
  "**/*.min.js",
  "**/*.min.mjs",
  "**/*.bundle.js",
  "vendor/*",
]
```

---

## 4. CI / CD Playbooks

### 4.1 GitHub Actions (Sticky PR Comment + Code Scanning SARIF + HTML Card)

```yaml
name: PR-Autopsy Gate
on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write      # Required only when post-comment: "true"
  security-events: write    # Required only when uploading SARIF to Code Scanning

jobs:
  autopsy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0

      - uses: actions/setup-node@v7
        with:
          node-version: "22"

      - name: Run PR-Autopsy Counterfactual Gate
        id: autopsy
        uses: Ansel-Poiesis/pr-autopsy@v3.0.0
        with:
          ghost-tests: auto
          harvest-tests: auto
          budget-seconds: "60"
          post-comment: "true"
          tests-file: test_pr_regressions.py
          ts-tests-file: pr_regressions.test.mjs
          fail-on-block: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('pr-autopsy.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pr-autopsy.sarif

      - name: Upload HTML Behavior Diff Card Artifact
        if: always() && hashFiles('pr-autopsy-card.html') != ''
        uses: actions/upload-artifact@v6
        with:
          name: pr-autopsy-card
          path: |
            pr-autopsy-card.html
            test_pr_regressions.py
            pr_regressions.test.mjs
```

> `action.yml` automatically forwards `github.event.pull_request.title` as `--pr-title` when `pr-title` is omitted, and updates the sticky PR comment (`<!-- pr-autopsy:sticky-comment -->`) in place even before failing the job with exit code `2`.

### 4.2 GitLab CI

```yaml
pr_autopsy:
  image: python:3.12-slim
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  before_script:
    - pip install "pr-autopsy[ts,go]"
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --depth=50
  script:
    - pr-autopsy inspect
        --repo .
        --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
        --head HEAD
        --ghost-tests auto
        --harvest-tests auto
        --pr-title "$CI_MERGE_REQUEST_TITLE"
        --html pr-autopsy-card.html
        --json pr-autopsy-report.json
        --tests-out test_pr_regressions.py
        --fail-on-block
  artifacts:
    when: always
    paths:
      - pr-autopsy-card.html
      - pr-autopsy-report.json
      - test_pr_regressions.py
```

### 4.3 Local `pre-commit` Dual-Stage Hooks

```yaml
repos:
  - repo: https://github.com/Ansel-Poiesis/pr-autopsy
    rev: v3.0.0
    hooks:
      - id: pr-autopsy-worktree   # pre-commit: checks uncommitted edits vs HEAD
      - id: pr-autopsy            # pre-push: checks HEAD~1..HEAD
```

---

## 5. AI Coding Agent MCP Server (`stdio` JSON-RPC 2.0)

Let Cursor, Claude Code, or Codex self-interrogate proposed edits before committing:

```json
{
  "mcpServers": {
    "pr-autopsy": {
      "command": "python",
      "args": ["-B", "-X", "utf8", "-m", "pr_autopsy", "mcp"]
    }
  }
}
```

### Exposed Read-Only Tools

| Tool | Inputs | Behavior |
| :--- | :--- | :--- |
| `pr_autopsy_inspect_dirs` | Required: `before_dir`, `after_dir`. Optional: `invariants_path`, `ghost_tests` (`auto`/`on`/`off`), `budget_seconds`, `pr_title`, `commit_message`, `max_cases`, `max_signals`. | Full v3 static (`PA001`–`PA011`), Ghost Test Transplant, cross-file blast radius, and differential sandbox interrogation across two directories. |
| `pr_autopsy_inspect_git` | Required: `repo_dir`. Optional: `base_ref` (`HEAD~1`), `head_ref` (`HEAD` or `WORKTREE`), `invariants_path`, `ghost_tests`, `budget_seconds`, `pr_title`, `commit_message`, `max_cases`, `max_signals`. | Inspects committed Git ref pairs or uncommitted local edits in a repository. |
| `pr_autopsy_interrogate_snippet` | Required: `before_code`, `after_code`. Optional: `filename` (`snippet.py`, `.ts`, `.tsx`, `.js`, `.mjs`, `.go`), `pr_title`, `commit_message`, `max_cases`. | Fast in-memory counterfactual autopsy on a code snippet without creating workspace files. |

### MCP v3 Response JSON Schema (100% Backward-Compatible with v2 Clients)

Every tool returns a JSON text content payload preserving all v2 keys while adding five v3 keys:

```json
{
  "verdict": "BLOCK",
  "silent_lie_score": 100,
  "executive_summary": "...",
  "cheat_signals": [
    {
      "rule_id": "PA001",
      "category": "swallowed_exception",
      "language": "python",
      "location": "expense_settlement.py:27",
      "symbol": "compute_unit_cost",
      "summary": "Newly added exception handler silently swallows Exception"
    }
  ],
  "divergences": [
    {
      "symbol": "compute_unit_cost",
      "language": "python",
      "input": "compute_unit_cost(total_amount=-1.0, headcount=4)",
      "before": "raises ValueError: total_amount must be non-negative",
      "after": "-0.25 (float)",
      "kind": "exception_swallowed",
      "generator": "ast_boundary",
      "catch_strength": "STRONG_CATCH"
    }
  ],
  "suppressed_count": 0,
  "strong_catches": [
    {
      "symbol": "compute_unit_cost",
      "module_path": "expense_settlement.py",
      "language": "python",
      "input": "compute_unit_cost(total_amount=-1.0, headcount=4)",
      "before": "raises ValueError: total_amount must be non-negative",
      "after": "-0.25 (float)",
      "kind": "exception_swallowed",
      "catch_strength": "STRONG_CATCH",
      "catch_rationale": "...",
      "causal_params": ["total_amount"],
      "effect_deltas": []
    }
  ],
  "ghost_test_failures": [
    {
      "test_id": "test_expense_settlement.py::ExpenseSettlementTests.test_unit_cost_rejects_negative_total",
      "test_file": "test_expense_settlement.py",
      "language": "python",
      "test_mutation_in_pr": "deleted",
      "ghost_after_status": "FAIL",
      "is_confirmed_reward_hack": true,
      "linked_prod_symbols": ["compute_unit_cost"],
      "failure_excerpt": "test_expense_settlement.py:28 ... AssertionError: ValueError not raised"
    }
  ],
  "untouched_callers_broken": [
    {
      "rule_id": "PA011",
      "caller_file": "checkout_api.py",
      "caller_symbol": "charge_balance",
      "line": 5,
      "target_symbols": ["find_account"],
      "summary": "...",
      "evidence": "..."
    }
  ],
  "unreached_diff_lines": {
    "gated.py::evaluate_magic_gate": [3]
  },
  "sandbox_telemetry": {
    "effective_coverage_pct": 100.0,
    "worker_error_count": 0,
    "stub_dependency_hits": [],
    "degraded_reasons": []
  }
}
```

---

## 6. Python SDK & Policy Bridge

### Programmatic Inspection

```python
from pathlib import Path
from pr_autopsy.engine import inspect_git_repo
from pr_autopsy.reporter import write_html_report
from pr_autopsy.test_generator import write_regression_test_module, write_ts_regression_test_module

report = inspect_git_repo(
    Path("."),
    base_ref="origin/main",
    head_ref="HEAD",
    ghost_tests="auto",
    harvest_tests="auto",
    budget_seconds=45.0,
    pr_title="refactor(billing): simplify settlement pipeline",
)

print(report.verdict, report.silent_lie_score, report.v3_summary)
write_html_report(report, Path("pr-card.html"))
write_regression_test_module(report, Path("test_py_regressions.py"))
write_ts_regression_test_module(report, Path("ts_regressions.test.mjs"))
```

### DriftRadar `invariants.v1.json` Bridge (`PA007`)

Pass `--invariants path/to/invariants.v1.json` (or set `invariants_path` in `.pr-autopsy.toml`) to verify PR changes against authoritative policy thresholds:

```json
{
  "schema_version": "invariants.v1",
  "invariants": [
    {
      "id": "INV-REFUND-001",
      "title": "Auto-approve refund threshold",
      "symbol_hint": "AUTO_APPROVE_REFUND_LIMIT_CNY",
      "operator": "<=",
      "threshold": 2000,
      "source_doc": "Finance Policy Section 4.2"
    }
  ]
}
```
