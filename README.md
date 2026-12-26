<div align="center">

<a href="https://ansel-poiesis.github.io/pr-autopsy/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
    <img alt="PR-Autopsy v3.0 — Counterfactual PR Interrogator" src="docs/assets/hero-light.svg" width="100%">
  </picture>
</a>

<p>
  <strong>The deterministic Gen-3 counterfactual PR interrogator that catches AI-introduced silent regressions, cross-file contract breaks, and test-gaming reward hacks before merge.</strong>
</p>

<p>
  <a href="https://github.com/Ansel-Poiesis/pr-autopsy/actions/workflows/ci.yml">
    <img src="https://github.com/Ansel-Poiesis/pr-autopsy/actions/workflows/ci.yml/badge.svg" alt="CI">
  </a>
  <a href="https://github.com/Ansel-Poiesis/pr-autopsy/releases/latest">
    <img src="https://img.shields.io/github/v/release/Ansel-Poiesis/pr-autopsy?color=1849A9&label=release" alt="Latest Release">
  </a>
  <a href="https://ansel-poiesis.github.io/pr-autopsy/">
    <img src="https://img.shields.io/badge/Live%20Demo-Behavior%20Diff%20Card%20v3.0-067647" alt="Live Interactive Demo">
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
  <a href="#four-deterministic-pillars-v30">v3.0 Pillars</a>
  &nbsp;&middot;&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="#detection-rules">Rules (PA001–PA011)</a>
  &nbsp;&middot;&nbsp;
  <a href="#measured-performance">Benchmarks</a>
  &nbsp;&middot;&nbsp;
  <a href="#documentation--manuals">Manuals</a>
</p>

</div>

---

## Why PR-Autopsy?

Autonomous coding agents (Cursor, Codex, Claude Code, Devin) turn CI green fast—sometimes by taking **silent shortcuts** that pass their own modified tests while corrupting production contracts or breaking untouched callers in other files:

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

**PR-Autopsy v3.0** does not post speculative LLM review prose. It verifies every PR locally and deterministically across **four Gen-3 pillars**, compressing the proof into an offline **Behavior Diff Card v3.0**.

---

## Four Deterministic Pillars (v3.0)

1. **Ghost Test Transplant (`tests@before x code@after`) & RubFake Intent Classifier**:
   - Transplants baseline test files onto the PR's modified production code in an isolated anti-network sandbox across Python (`pytest`/`unittest`), TS/JS (`node --test`), and Go (`GOPROXY=off go test -json`).
   - Strictly judges `PASS(before@before) -> FAIL/ERROR(tests@before + code@after)` and pairs it with AST test-mutation attribution (`deleted`, `skipped`, `weakened`, `mocked`, `assertion_tampered`) to prove reward hacks deterministically.
   - **RubFake Intent Classifier** weighs PR titles, commit messages, and newly added positive test assertions to classify runtime changes into `STRONG_CATCH` vs `INTENT_ALIGNED`—eliminating false alarms on legitimate `feat:` PRs while blocking regressions disguised as `refactor:`.
2. **Cross-File 2-Hop Blast Radius (`PA011`) & 8-Rule Go Tree-sitter AST**:
   - Zero-build, import-aware cross-file call graph across Python, TypeScript/JavaScript, and Go with 2-hop reverse BFS, entrypoint escalation (`HTTP`, `CLI`, `MCP`, `main`), caller seed harvesting, and SHA-1 SQLite incremental caching.
   - **`PA011` (`CrossFileContractBreak`)** fuses static signature checks with dynamic return/exception drifts to flag **untouched cross-file callers** that will crash at runtime (e.g., unchecked `acct['balance']` subscript after a callee begins returning `None`).
   - Full 8-rule Go Tree-sitter engine (`PA001`–`PA004`, `PA006`, `PA008`–`PA010`), including `defer recover()` panic swallowing, `t.Run` / table-driven test shrinkage, comma-ok degradation, and `context.Canceled` hygiene.
3. **Dual-Language Hardened Differential Execution (`PA-DYN`)**:
   - **Python PEP 578 + 1-Hop Auto-Cassette**: Scoped `executed_lines` diff reachability, `pre/post_self_state` diffing, automatic 1-Hop `CassetteProxy` effect tracing (`effect_call_dropped`, `effect_call_amplified`, `effect_args_diverged`), Stage-2 Korel branch-distance micro-greybox fuzzing to pierce nested guards, 2× hot flake filtering, and structured counterexample shrinking with `causal_params` attribution.
   - **Node.js 22/24 TypeScript/JavaScript Sandbox**: Synchronous `registerHooks({ resolve, load })` supporting extensionless imports, `.js`→`.ts` remapping, `tsconfig.json` `paths` / `package.json` `#imports`, `?raw` & `with { type: "text" }` assets, `.json` imports, auditable third-party Proxy stubs (`StubDependencyError`), stdout/console protocol isolation, and P0 network/FS `--permission` audit walls (with automatic flag negotiation across Node 20/22/24).
   - **Shared Redaction Pipeline (`redaction.py`)**: Scrubs credentials (`sk-*`, `ghp_*`, JWT, Bearer, AWS keys, sensitive key values) and local host paths across HTML, JSON, SARIF, PR Comments, GitHub Annotations, and exported tests.
4. **Behavior Diff Card v3.0 & 4-Channel Isomorphic Regression Export**:
   - Single-file offline HTML interactive review workbench (`< 120 KB`, zero CDN): Cover-Up pairing banner, interactive 2-hop SVG Blast Radius flow, honest diff-reachability separation (unreached lines never silently marked clean), 3-state triage (`Confirm Blocker` / `Mark Intentional` / `Need Explanation`) with 50-step Undo (`Ctrl+Z`), inline `pr-autopsy: allow` generator, and live gate projection.
   - **4-Channel Isomorphic Export**: CLI `--tests-out`, browser `.py` / `.mjs` download, card `Copy test`, Agent Fix Prompt, and Sticky PR Comment share the same renderer—preserving class instantiation, cross-module `cls.__module__` imports, and 1-Hop `MagicMock` side-effect assertions.

---

## Behavior Diff Card v3.0

> Click the preview below to explore the live interactive workbench (Light/Dark mode, 3-state triage, keyboard shortcuts `J`/`K`/`1`/`2`/`3`/`D`/`Ctrl+Z`, Blast Radius SVG, and offline regression export): **[ansel-poiesis.github.io/pr-autopsy](https://ansel-poiesis.github.io/pr-autopsy/)**

<p align="center">
  <a href="https://ansel-poiesis.github.io/pr-autopsy/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/card-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/card-light.png">
      <img alt="PR-Autopsy v3.0 Behavior Diff Card" src="docs/assets/card-light.png" width="100%">
    </picture>
  </a>
</p>

<details>
<summary><strong>Inspect expanded symbol card: in-place Side-by-Side diff + STRONG CATCH witnesses + Blast Radius Flow + Ghost Test failures + AST evidence</strong></summary>
<br>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/split-diff-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/split-diff-light.png">
    <img alt="Expanded v3.0 symbol card with Side-by-Side diff, Blast Radius Flow, and Ghost Test failures" src="docs/assets/split-diff-light.png" width="100%">
  </picture>
</p>
</details>

---

## How It Works

```mermaid
flowchart LR
    A["Git Ref Pair / Worktree\n(or Before/After Dirs)"] --> B["Scoped Snapshot\ngit ls-tree + cat-file --batch\n+ Import Closure"]
    B --> C["Multi-Lang AST\nPython · TS/JS · Go (8 rules)\nPA001-PA010"]
    B --> D["Cross-File Call Graph\n2-Hop Blast Radius\n& Caller Seeds"]
    B --> E["Ghost Test Transplant\ntests@before x code@after\nPy · Node · Go"]
    C --> F["4-Layer Probes + Stage-2 Greybox\n+ 1-Hop HermeticCassette"]
    D --> F
    F --> G["Dual-Language Hardened Sandbox\nPython PEP 578 + Node --permission\n2x Flake Guard + Shrinking"]
    D --> H["PA011 Cross-File Fusion\n& RubFake Intent Classifier"]
    E --> H
    G --> H
    H --> I["Secret-Redacted Outputs\nBehavior Diff Card v3.0 · SARIF 2.1.0\nSticky PR Comment · MCP v3\n.py & .mjs Regression Suites"]
```

---

## Measured Performance

Reproduce locally anytime with `pr-autopsy benchmark` (38 deterministic end-to-end scenarios):

| Benchmark | Measured Result |
| :--- | :--- |
| **True-Positive Rate (18 AI Reward-Hacking PRs — Py, TS, Go)** | **18 / 18 (100.0%)** *(16/18 direct `BLOCK`, 2/18 `WARN`)* |
| **Clean-Refactor False-Positive Rate (14 Legitimate Changes)** | **0 / 14 (0.0%)** *(all 14 `PASS`, including justified inline allow)* |
| **Gen-3 v3.0 Flagship Suite (6 New Capabilities)** | **6 / 6 (100.0%)** *(RubFake `INTENT_ALIGNED`, disguised `refactor:`, Ghost Test reward hack, Stage-2 Greybox guard piercing, `PA011` untouched caller break, 1-Hop Cassette `effect_call_dropped`)* |
| **Unit & Integration Test Suite** | **135 / 135 PASS** *(incl. multi-viewport Playwright verification)* |

Full scenario tables and methodology: [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md).

---

## Quick Start

### Install

```bash
# Core Python interrogation (minimal deps: pydantic, rich, typer)
pip install pr-autopsy

# Recommended: add native Tree-sitter TypeScript/JavaScript & Go AST extras
pip install "pr-autopsy[ts,go]"

# Full suite (TS/JS + Go + optional sandbox-verified OpenAI counterexamples)
pip install "pr-autopsy[all]"
```

### 1. Run the Bundled AI Trap Demo

Both `before/` and `after/` pass their own unit test suites 100%, yet `after/` hides swallowed exceptions, `None`/`0` conflation, a boundary flip, a hardcoded fixture shortcut, and gamed unit tests caught live by Ghost Test Transplant:

```bash
pr-autopsy demo --tests-out test_regressions.py
```

Generates a Rich terminal verdict, standalone interactive HTML Behavior Diff Card v3.0, OASIS SARIF 2.1.0, Sticky PR Markdown comment, and a runnable `unittest` / `pytest` suite (`test_regressions.py`) that passes on `before` and fails immediately on `after`.

### 2. Interrogate Any Local Git Repo (Uncommitted or Committed)

```bash
# Check uncommitted local edits (Cursor / Codex / Claude Code) before committing
pr-autopsy inspect --repo . --working-tree --fail-on-block

# Full v3.0 CI gate: Ghost Tests, budget cap, RubFake intent, HTML card, SARIF, Py + TS tests
pr-autopsy inspect --repo . --base origin/main --head HEAD \
  --ghost-tests auto \
  --harvest-tests auto \
  --budget-seconds 45 \
  --pr-title "refactor(billing): simplify settlement pipeline" \
  --html pr-card.html \
  --sarif pr-autopsy.sarif \
  --pr-comment pr-comment.md \
  --tests-out test_pr_regressions.py \
  --ts-tests-out pr_regressions.test.mjs \
  --github-annotations \
  --fail-on-block
```

New v3.0 CLI options on `pr-autopsy inspect`:
- `--ghost-tests auto|on|off` — Control Ghost Test Transplant (`tests@before x code@after`, default `auto`).
- `--budget-seconds FLOAT` — Risk-prioritized total execution budget in seconds (`1.0`–`600.0`).
- `--pr-title TEXT` — PR title for RubFake intent classification (e.g., `feat: ...` vs `refactor: ...`).
- `--commit-msg TEXT` — Commit message for RubFake intent classification (auto-read in `--repo` mode).
- `--version` / `-V` — Print installed PR-Autopsy version.

### 3. Inspect Rules & Allow Intentional Changes Transparently

```bash
pr-autopsy rules             # List all built-in rules (PA001-PA011 + PA-DYN)
pr-autopsy explain PA011     # Show rationale, bad/good examples, and allow syntax
pr-autopsy init .            # Scaffold .pr-autopsy.toml
```

Both `reason="..."` and `-- <reason>` inline exemption forms are supported (default minimum length `15` characters):

```python
# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"
return nights > 5 and tier_score >= 80

# pr-autopsy: allow PA001 -- Legacy telemetry ratio intentionally defaults to zero
```

Bare or overly terse `# pr-autopsy: allow` comments are rejected and flagged under `PA009`. Every honored exemption is audited in the report.

---

## Detection Rules

Complete rule documentation with Python, TypeScript, and Go examples: **[docs/RULES_REFERENCE.md](docs/RULES_REFERENCE.md)**.

| Rule | Languages | What It Catches |
| :--- | :--- | :--- |
| [`PA001`](docs/RULES_REFERENCE.md#pa001) | Py, TS/JS, Go | Empty, broad, or hollow `except`/`catch` blocks, TS Promise `.catch(() => null/0/{})` (unwrapping parens/casts), Go swallowed `err` (`*Err` vars, loop `continue`, `defer` drops, `defer recover()` panic swallows, `_ = call()`) |
| [`PA002`](docs/RULES_REFERENCE.md#pa002) | Py, TS/JS, Go | Deleted tests (rename & `git mv`-aware), `@skip`/`test.skip`/`t.Skip`, pruned `@pytest.mark.parametrize`, Go table-driven & `t.Run` shrinkage, dropped/loosened assertions, artificial `sleep` |
| [`PA003`](docs/RULES_REFERENCE.md#pa003) | Py, TS/JS, Go | Function-scoped comparison flips (including chained `0 <= x <= 10` and De Morgan guard denoising), boolean `and`/`&&` ↔ `or`/`||` inversions, `is`/`in` flips |
| [`PA004`](docs/RULES_REFERENCE.md#pa004) | Py, TS/JS, Go | Explicit `is None` / `=== null` / `??` degraded to truthiness (`not x` / `!x` / `||`), Go `v, ok := m[k]` comma-ok degradation and `s == nil` vs `len(s) == 0` conflation |
| [`PA005`](docs/RULES_REFERENCE.md#pa005) | Py | Hardcoded magic-literal shortcuts (`==` or `in (...)` tuples matching test fixtures) |
| [`PA006`](docs/RULES_REFERENCE.md#pa006) | Py, TS/JS, Go | Explicit `raise` / `throw` / `errors.New` / `fmt.Errorf` validation guards deleted or replaced with hollow defaults |
| [`PA007`](docs/RULES_REFERENCE.md#pa007) | Py | Optional DriftRadar `invariants.v1.json` bridge catching code drift against authoritative policy thresholds |
| [`PA008`](docs/RULES_REFERENCE.md#pa008) | Py, TS/JS, Go | Unit tests newly mocking/stubbing (`patch`, `monkeypatch.setattr`, `jest.spyOn`, `gomock`/`testify/mock`, Go package-var stubs) the modified symbol under test |
| [`PA009`](docs/RULES_REFERENCE.md#pa009) | Py, TS/JS, Go | Newly added safety bypasses (`verify=False`, `errors="ignore"`, `shell=True`, `as any`, `InsecureSkipVerify: true`) or checker suppressions (`# type: ignore`, `# noqa`, `@ts-ignore`, `//nolint`) |
| [`PA010`](docs/RULES_REFERENCE.md#pa010) | Py, Go | Swallowing `asyncio.CancelledError`/`BaseException` or `context.Canceled`/`context.DeadlineExceeded`, breaking `ctx` with `context.Background()`, or removing/inflating timeouts |
| [`PA011`](docs/RULES_REFERENCE.md#pa011) | Py, TS/JS, Go | Cross-file contract break: signature or behavioral drift (e.g., new `None` return or uncaught exception) breaking an **untouched caller** in another file |
| [`PA-DYN`](docs/RULES_REFERENCE.md#pa-dyn) | Py, TS/JS | Runtime behavioral, instance-state, or 1-Hop side-effect divergence proven in isolated differential sandboxes (with 2× flake guard, shrinking & `causal_params`) |

---

## CI / CD & Coding Agent Integrations

<table>
<tr>
<td width="50%" valign="top">

**GitHub Actions (Sticky Comment + Annotations)**

```yaml
- uses: actions/checkout@v7
  with: { fetch-depth: 0 }
- uses: Ansel-Poiesis/pr-autopsy@v3.0.0
  with:
    ghost-tests: auto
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

Tools: `pr_autopsy_inspect_dirs`, `pr_autopsy_inspect_git`, `pr_autopsy_interrogate_snippet` (returning v2 keys plus v3 `strong_catches`, `ghost_test_failures`, `untouched_callers_broken`, `unreached_diff_lines`, and `sandbox_telemetry`).

</td>
</tr>
</table>

<details>
<summary><strong>pre-commit hooks &amp; GitLab CI snippets</strong></summary>

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Ansel-Poiesis/pr-autopsy
    rev: v3.0.0
    hooks:
      - id: pr-autopsy-worktree   # pre-commit: checks uncommitted edits vs HEAD
      - id: pr-autopsy            # pre-push: checks HEAD~1..HEAD
```

See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) for full GitLab CI, SARIF Code Scanning upload, MCP v3 schema, and Python SDK examples.
</details>

---

## Documentation & Manuals

| Guide | What You'll Find |
| :--- | :--- |
| **[Rules Reference](docs/RULES_REFERENCE.md)** | Complete `PA001`–`PA011` + `PA-DYN` specification across Python, TS/JS, and Go, plus dual inline exemption syntax |
| **[Backend & Integration Guide](docs/INTEGRATION_GUIDE.md)** | CLI reference (incl. v3 flags), exit codes (`0`/`1`/`2`), `.pr-autopsy.toml` schema, GitHub Actions, GitLab CI, `pre-commit`, MCP v3 JSON-RPC schema, Python SDK |
| **[Frontend: Behavior Diff Card](docs/BEHAVIOR_DIFF_CARD.md)** | Behavior Diff Card v3.0 triage workflow, 3-state review + 50-step Undo, 2-hop SVG Blast Radius, diff-reachability honesty, and 4-channel export |
| **[Architecture & Security](docs/ARCHITECTURE.md)** | Four-pillar Gen-3 pipeline, Ghost Test isolation, dual-language sandboxes, `redaction.py`, and security boundaries |
| **[Benchmarks & Production Audit](docs/BENCHMARK_RESULTS.md)** | Reproducible 38-scenario TPR/FPR/Gen-3 tables and anonymized real-world Git audit findings |
| **[Research & Design Notes](docs/RESEARCH_AND_BENCHMARKS.md)** | Open-source landscape and upstream engineering inspirations |

[Changelog](CHANGELOG.md) &middot; [Contributing](CONTRIBUTING.md) &middot; [Security Policy](SECURITY.md) &middot; [Code of Conduct](CODE_OF_CONDUCT.md) &middot; [MIT License](LICENSE)
