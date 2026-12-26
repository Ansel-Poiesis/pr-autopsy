# Backend & Integration Guide

This manual covers installing, configuring, scripting, and embedding **PR-Autopsy v2.4** across local workstations, GitHub Actions, GitLab CI, `pre-commit`, AI coding agents (MCP), and Python pipelines.

---

## 1. Installation Matrix

| Extra | Command | Capabilities Included |
| :--- | :--- | :--- |
| Core (Python) | `pip install pr-autopsy` | Python AST (`PA001`–`PA010`), Snapshot-Batch PEP 578 sandbox, runtime seed harvester, HTML/SARIF/Markdown/Python test exports, `stdio` MCP |
| TypeScript / JS | `pip install "pr-autopsy[ts]"` | Adds native `tree-sitter-typescript` & `tree-sitter-javascript` AST parsing + Node.js (`>=22.6`) differential sandbox & `node:test` export |
| Go | `pip install "pr-autopsy[go]"` | Adds native `tree-sitter-go` static AST parsing for `.go` & `*_test.go` |
| Recommended Multi-Lang | `pip install "pr-autopsy[ts,go]"` | Python + TS/JS + Go full static & differential support |
| Full Suite | `pip install "pr-autopsy[all]"` | Multi-language extras + optional sandbox-verified OpenAI probe synthesis (`--use-llm`) |

> **Node.js Requirement for TS/JS Sandbox**: Static Tree-sitter TS/JS analysis needs only `pr-autopsy[ts]`. Dynamic TS/JS differential execution and `node --test` execution use Node.js `>= 22.6` (or Node 24+) native TypeScript type-stripping; if `node` is absent, PR-Autopsy degrades cleanly to static analysis.

---

## 2. CLI Commands & Exit Codes

### Commands
- `pr-autopsy init [DIR] [--force]` — Scaffold `.pr-autopsy.toml`.
- `pr-autopsy demo [--html PATH] [--json PATH] [--sarif PATH] [--pr-comment PATH] [--tests-out PATH] [--harvest-tests auto|off] [--fail-on-block]` — Run the bundled `ai_pr_trap` scenario.
- `pr-autopsy inspect (--before DIR --after DIR | --repo DIR [--base REF] [--head REF] | --working-tree)` — Interrogate directories, Git commit ranges, or uncommitted local edits.
  - Exports: `--html`, `--json`, `--sarif`, `--pr-comment`, `--tests-out` (Python `unittest`/`pytest`), `--ts-tests-out` (Node.js `node:test`), `--github-annotations`.
  - Tuning: `--config`, `--invariants`, `--python`, `--harvest-tests`, `--max-cases`, `--timeout`, `--no-ts-sandbox`, `--use-llm`, `--fail-on-block`.
- `pr-autopsy rules` — List all built-in rules (`PA001`–`PA010` + `PA-DYN`).
- `pr-autopsy explain <RULE_ID>` — Show rule rationale, bad/good snippets, allow syntax, and direct docs URI.
- `pr-autopsy benchmark [--repo PATH] [--max-commits N] [--json PATH] [--md PATH]` — Run the reproducible 32-scenario TPR/FPR benchmark (plus optional local Git audit).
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
min_suppression_reason_chars = 15  # 5..200: minimum length for inline allow reason="..."

enable_audit_wall = true           # PEP 578 Python Audit Wall + Node --permission
enable_ts_sandbox = true           # Enable Node.js TS/JS differential execution
harvest_tests = "off"              # "off" | "auto" | "unittest" | "pytest"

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
        uses: Ansel-Poiesis/pr-autopsy@v2.4.0
        with:
          harvest-tests: auto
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

> When `post-comment: "true"`, the composite Action searches for `<!-- pr-autopsy:sticky-comment -->` and updates the existing PR comment in place on subsequent pushes—even when `fail-on-block: "true"` subsequently fails the job with exit code `2`.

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
        --harvest-tests auto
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
    rev: v2.4.0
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

| Tool | Required Inputs | Behavior |
| :--- | :--- | :--- |
| `pr_autopsy_inspect_dirs` | `before_dir`, `after_dir` | Full static + Snapshot-Batch differential inspection across two directories; returns compact JSON summary (`verdict`, `silent_lie_score`, `executive_summary`, `cheat_signals`, `divergences`, `suppressed_count`). |
| `pr_autopsy_inspect_git` | `repo_dir` (`base_ref="HEAD~1"`, `head_ref="HEAD"` or `"WORKTREE"`) | Inspects committed Git ref pairs or uncommitted local edits in a repository. |
| `pr_autopsy_interrogate_snippet` | `before_code`, `after_code` (`filename="snippet.py"`) | Runs static + differential sandbox interrogation directly on two in-memory code strings (`.py`, `.ts`, `.js`, `.go`) without creating files in the workspace. |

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
    harvest_tests="auto",
)

print(report.verdict, report.silent_lie_score)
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
