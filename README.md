<div align="center">

<a href="https://ansel-poiesis.github.io/pr-autopsy/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img alt="PR-Autopsy — Counterfactual PR Interrogator" src="docs/assets/hero-light.svg" width="100%">
  </picture>
</a>

<p>
  <strong>The counterfactual PR interrogator that catches AI-introduced silent regressions and test-gaming reward hacks before merge.</strong>
</p>

<p>
  <a href="https://github.com/Ansel-Poiesis/pr-autopsy/actions/workflows/ci.yml">
    <img src="https://github.com/Ansel-Poiesis/pr-autopsy/actions/workflows/ci.yml/badge.svg" alt="CI">
  </a>
  <a href="https://github.com/Ansel-Poiesis/pr-autopsy/releases/latest">
    <img src="https://img.shields.io/github/v/release/Ansel-Poiesis/pr-autopsy?color=1849A9&label=release" alt="Latest Release">
  </a>
  <a href="https://ansel-poiesis.github.io/pr-autopsy/">
    <img src="https://img.shields.io/badge/Live%20Demo-Behavior%20Diff%20Card-067647" alt="Live Interactive Demo">
  </a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/languages-Python%20%7C%20TypeScript%20%7C%20Go-334155" alt="Python, TypeScript, Go">
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-4B5563" alt="MIT License">
  </a>
</p>

<p>
  <a href="https://ansel-poiesis.github.io/pr-autopsy/"><strong>Live Demo</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#why-pr-autopsy">Why PR-Autopsy</a>
  &nbsp;&middot;&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="#detection-rules">Rules (PA001–PA010)</a>
  &nbsp;&middot;&nbsp;
  <a href="#measured-performance">Benchmarks</a>
  &nbsp;&middot;&nbsp;
  <a href="#documentation--manuals">Manuals</a>
</p>

</div>

---

## Why PR-Autopsy?

Autonomous coding agents (Cursor, Codex, Claude Code, Devin) turn CI green fast—sometimes by taking **silent shortcuts** that pass existing tests while breaking production contracts:

```python
# BEFORE (Baseline)                            # AFTER (AI PR — passes its own gamed tests!)
def compute_unit_cost(total, headcount):       def compute_unit_cost(total, headcount):
    if total < 0:                                  try:
        raise ValueError("negative total")             return round(total / headcount, 2)
    return round(total / headcount, 2)             except Exception:
                                                       return 0.0  # PA001 + PA006: swallows crash!

def compute_meal_allowance(days, meal_days):   def compute_meal_allowance(days, meal_days):
    eff = days if meal_days is None else meal_days eff = days if not meal_days else meal_days
    return eff * 120.0                             return eff * 120.0  # PA004: meal_days=0 -> 600.0!
```

**PR-Autopsy** does not post vague LLM review prose. It compresses any diff into a **30-Second Behavior Diff Card** backed by two deterministic layers:

1. **Diff-Scoped Multi-Language Static AST (`PA001`–`PA010`)**: Python AST + native **Tree-sitter** TypeScript/JavaScript and **Go** AST analysis scoped strictly to changed lines, with `.pr-autopsy.toml` and auditable inline exemptions.
2. **Snapshot-Batch Isolated Differential Sandbox (`PA-DYN`)**: Synthesizes and hydrates concrete counterexamples (`Decimal`, `datetime`, `date`, `UUID`, `Path`, `Enum`, nested `@dataclass`, Pydantic `BaseModel`, AST/`self.<attr>` boundaries, optional runtime `sys.setprofile` test seeds), runs `before` vs `after` concurrently in isolated subprocesses (Python PEP 578 Audit Wall + optional Node.js `--permission` worker), reduces divergences to a **Minimum Witness Set**, and exports **executable regression tests** (`unittest`/`pytest` & Node.js `node:test`).

---

## 30-Second Behavior Diff Card

> Click the preview below to explore the live interactive card (Light/Dark mode, Side-by-Side Diff, file/rule search, and offline test download): **[ansel-poiesis.github.io/pr-autopsy](https://ansel-poiesis.github.io/pr-autopsy/)**

<p align="center">
  <a href="https://ansel-poiesis.github.io/pr-autopsy/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/card-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/card-light.png">
      <img alt="PR-Autopsy 30-Second Behavior Diff Card" src="docs/assets/card-light.png" width="100%">
    </picture>
  </a>
</p>

<details>
<summary><strong>Inspect expanded symbol card: minimal witnesses + static AST evidence + Side-by-Side Before/After diff</strong></summary>
<br>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/split-diff-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/split-diff-light.png">
    <img alt="Expanded symbol card with Side-by-Side Before/After diff" src="docs/assets/split-diff-light.png" width="100%">
  </picture>
</p>
</details>

---

## How It Works

```mermaid
flowchart LR
    A["Git Ref Pair / Worktree\n(or Before/After Dirs)"] --> B["Scoped Snapshot\ngit ls-tree + cat-file --batch"]
    B --> C["Multi-Lang AST\nPython · TS/JS · Go\n(PA001-PA010)"]
    B --> D["Counterexample Synthesis\nTyped Hydration + AST Bounds\n+ Runtime Test Seeds"]
    C --> D
    D --> E["Snapshot-Batch Sandbox\nPython PEP 578 Audit Wall\n+ Node.js --permission"]
    E --> F["Minimum Witness Set\n& Verdict Gate\n(BLOCK / WARN / PASS)"]
    F --> G["Outputs\nHTML Card · SARIF 2.1.0\nSticky PR Comment · MCP\n.py & .mjs Regression Tests"]
```

---

## Measured Performance

Reproduce locally anytime with `pr-autopsy benchmark`:

| Benchmark | Measured Result |
| :--- | :--- |
| **True-Positive Rate (18 AI Reward-Hacking PRs — Py, TS, Go)** | **18 / 18 (100.0%)** |
| **Clean-Refactor False-Positive Rate (14 Legitimate Changes)** | **0 / 14 (0.0%)** |
| **Full 32-Scenario Benchmark Wall-Clock Time** | **1.60 s** *(parallel 4-worker pool)* |
| **Multi-Function PR (`ai_pr_trap`, 10 symbols / 42 probes)** | **151.1 ms** *(2.57× faster via Snapshot-Batch)* |
| **Real-World Production Git Audit (20 Commits across 4 Repos)** | **15 PASS · 1 WARN · 4 BLOCK** *(0 minified-bundle FPs)* |

Full scenario tables and methodology: [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md).

---

## Quick Start

### Install

```bash
# Core Python interrogation (~119 KB wheel; minimal deps: pydantic, rich, typer)
pip install pr-autopsy

# Recommended: add native Tree-sitter TypeScript/JavaScript & Go AST extras
pip install "pr-autopsy[ts,go]"

# Full suite (TS/JS + Go + optional sandbox-verified OpenAI counterexamples)
pip install "pr-autopsy[all]"
```

### 1. Run the Bundled AI Trap Demo

Both `before/` and `after/` pass their own unit test suites 100%, yet `after/` hides swallowed exceptions, `None`/`0` conflation, a boundary flip, a hardcoded fixture shortcut, and gamed unit tests:

```bash
pr-autopsy demo --tests-out test_regressions.py
```

Generates a Rich terminal verdict, standalone interactive HTML Behavior Diff Card, OASIS SARIF 2.1.0, Sticky PR Markdown comment, and a runnable `unittest` / `pytest` suite (`test_regressions.py`) that passes on `before` and fails immediately on `after`.

### 2. Interrogate Any Local Git Repo (Uncommitted or Committed)

```bash
# Check uncommitted local edits (Cursor / Codex / Claude Code) before committing
pr-autopsy inspect --repo . --working-tree --fail-on-block

# Full CI gate: runtime seeds, HTML card, SARIF, GitHub annotations, Py + TS tests
pr-autopsy inspect --repo . --base origin/main --head HEAD \
  --harvest-tests auto \
  --html pr-card.html \
  --sarif pr-autopsy.sarif \
  --pr-comment pr-comment.md \
  --tests-out test_pr_regressions.py \
  --ts-tests-out pr_regressions.test.mjs \
  --github-annotations \
  --fail-on-block
```

### 3. Inspect Rules & Allow Intentional Changes Transparently

```bash
pr-autopsy rules             # List all built-in rules (PA001-PA010 + PA-DYN)
pr-autopsy explain PA004     # Show rationale, bad/good examples, and allow syntax
pr-autopsy init .            # Scaffold .pr-autopsy.toml
```

```python
# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"
return nights > 5 and tier_score >= 80
```

Bare `# pr-autopsy: allow` comments without a reason (`>= 15` chars by default) are rejected and flagged under `PA009`. Every honored exemption is audited in the report.

---

## Detection Rules

Complete rule documentation with Python, TypeScript, and Go examples: **[docs/RULES_REFERENCE.md](docs/RULES_REFERENCE.md)**.

| Rule | Languages | What It Catches |
| :--- | :--- | :--- |
| [`PA001`](docs/RULES_REFERENCE.md#pa001) | Py, TS/JS, Go | Empty, broad, or hollow `except`/`catch` blocks, TS Promise `.catch(() => null/0/{})`, Go swallowed `if err != nil { return nil }` or `_ = call()` error discards |
| [`PA002`](docs/RULES_REFERENCE.md#pa002) | Py, TS/JS, Go | Deleted tests (rename & `git mv`-aware), `@skip`/`test.skip`/`t.Skip`, pruned `@pytest.mark.parametrize`, dropped/loosened assertions, artificial `sleep` |
| [`PA003`](docs/RULES_REFERENCE.md#pa003) | Py, TS/JS, Go | Function-scoped comparison flips (including chained `0 <= x <= 10`), boolean `and`/`&&` ↔ `or`/`||` inversions, `is`/`in` flips |
| [`PA004`](docs/RULES_REFERENCE.md#pa004) | Py, TS/JS | Explicit `is None` / `self.x is None` / `=== null` / `??` degraded into truthiness (`not x` / `!x` / `||`), breaking `0`, `""`, and `[]` |
| [`PA005`](docs/RULES_REFERENCE.md#pa005) | Py | Hardcoded magic-literal shortcuts (`==` or `in (...)` tuples matching test fixtures) |
| [`PA006`](docs/RULES_REFERENCE.md#pa006) | Py, TS/JS | Explicit `raise` / `throw` validation guards deleted or replaced with hollow default returns |
| [`PA007`](docs/RULES_REFERENCE.md#pa007) | Py | Optional DriftRadar `invariants.v1.json` bridge catching code drift against authoritative policy thresholds |
| [`PA008`](docs/RULES_REFERENCE.md#pa008) | Py, TS/JS | Unit tests newly mocking/patching (`patch`, `monkeypatch.setattr`, `jest.spyOn().mockReturnValue`) the modified symbol under test (excluding clock pinning) |
| [`PA009`](docs/RULES_REFERENCE.md#pa009) | Py, TS/JS, Go | Newly added safety bypasses (`verify=False`, `errors="ignore"`, `shell=True`, `as any`, `InsecureSkipVerify: true`) or checker suppressions (`# type: ignore`, `# noqa`, `@ts-ignore`, `//nolint`) |
| [`PA010`](docs/RULES_REFERENCE.md#pa010) | Py | Swallowing `asyncio.CancelledError`/`BaseException` in `async def`, or removing/inflating I/O `timeout=` guards |
| [`PA-DYN`](docs/RULES_REFERENCE.md#pa-dyn) | Py, TS/JS | Runtime behavioral divergence proven in Snapshot-Batch isolated differential sandboxes with Typed Value Hydration |

---

## CI / CD & Coding Agent Integrations

<table>
<tr>
<td width="50%" valign="top">

**GitHub Actions (Sticky Comment + Annotations)**

```yaml
- uses: actions/checkout@v7
  with: { fetch-depth: 0 }
- uses: Ansel-Poiesis/pr-autopsy@v2.4.0
  with:
    harvest-tests: auto
    post-comment: "true"
    tests-file: test_pr_regressions.py
    ts-tests-file: pr_regressions.test.mjs
    fail-on-block: "true"
```

</td>
<td width="50%" valign="top">

**Coding Agent `stdio` MCP (Cursor / Claude / Codex)**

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

Tools: `pr_autopsy_inspect_dirs`, `pr_autopsy_inspect_git`, `pr_autopsy_interrogate_snippet`.

</td>
</tr>
</table>

<details>
<summary><strong>pre-commit hooks &amp; GitLab CI snippets</strong></summary>

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Ansel-Poiesis/pr-autopsy
    rev: v2.4.0
    hooks:
      - id: pr-autopsy-worktree   # pre-commit: checks uncommitted edits vs HEAD
      - id: pr-autopsy            # pre-push: checks HEAD~1..HEAD
```

See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) for full GitLab CI, SARIF Code Scanning upload, and Python SDK examples.
</details>

---

## Documentation & Manuals

| Guide | What You'll Find |
| :--- | :--- |
| **[Rules Reference](docs/RULES_REFERENCE.md)** | Complete `PA001`–`PA010` + `PA-DYN` specification across Python, TS/JS, and Go (SARIF anchor target) |
| **[Backend & Integration Guide](docs/INTEGRATION_GUIDE.md)** | CLI reference, exit codes (`0`/`1`/`2`), `.pr-autopsy.toml` schema, GitHub Actions, GitLab CI, `pre-commit`, MCP JSON-RPC, Python SDK |
| **[Frontend: Behavior Diff Card](docs/BEHAVIOR_DIFF_CARD.md)** | 30-second triage workflow, Silent-Lie Score formula, Minimum Witness Set, Light/Dark & Side-by-Side Diff, large-PR anti-bloat |
| **[Architecture & Security](docs/ARCHITECTURE.md)** | Pipeline topology, Snapshot-Batch workers, Typed Value Hydration, PEP 578 / Node `--permission` security boundary |
| **[Benchmarks & Production Audit](docs/BENCHMARK_RESULTS.md)** | Reproducible 32-scenario TPR/FPR tables and 20-commit real-world Git audit findings |
| **[Research & Design Notes](docs/RESEARCH_AND_BENCHMARKS.md)** | Open-source landscape and upstream engineering inspirations |

[Changelog](CHANGELOG.md) &middot; [Contributing](CONTRIBUTING.md) &middot; [Security Policy](SECURITY.md) &middot; [Code of Conduct](CODE_OF_CONDUCT.md) &middot; [MIT License](LICENSE)
