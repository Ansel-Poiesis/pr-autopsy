# PR-Autopsy v2.4

**The counterfactual PR interrogator that catches AI-introduced silent regressions and test-gaming reward hacks.**

> **Live Interactive Behavior Diff Card Demo**: https://ansel-poiesis.github.io/pr-autopsy/

Autonomous coding agents (Cursor, Codex, Claude Code, Devin) turn CI green fast—sometimes by **swallowing exceptions into `return 0.0`**, **rewriting `if x is None` into `if not x` (breaking `0`)**, **flipping `>=` to `>`**, **hardcoding fixture shortcuts**, **silently discarding Go `err` values**, or **quietly deleting, skipping, or over-mocking unit tests**.

**PR-Autopsy** does not leave vague LLM prose comments. It compresses a PR diff into a **30-Second Behavior Diff Card** (with Light/Dark mode, Side-by-Side diffs, live search, and one-click executable **Python `unittest`/`pytest`** and **Node.js `node:test`** regression test exports) backed by two deterministic layers:

1. **Diff-Scoped Multi-Language Static Detection (`PA001`–`PA010`)**: Python AST + native **Tree-sitter** TypeScript/JavaScript and **Go** AST scanning strictly scoped to changed lines, with `.pr-autopsy.toml` configuration and mandatory-justification inline exemptions.
2. **Snapshot-Batch Isolated Differential Sandbox (`PA-DYN`)**: Synthesizes and hydrates adversarial counterexamples—covering `Decimal`, `datetime`, `date`, `UUID`, `Path`, `Enum`, nested `@dataclass`, Pydantic `BaseModel`, optional runtime `sys.setprofile` test seeds, and AST/`self.<attr>` boundaries—executing all modified functions for `before` and `after` in concurrent **Snapshot-Batch** isolated subprocesses (Python PEP 578 `sys.addaudithook` Audit Wall + optional Node.js `--permission` TS/JS worker, with automatic per-target timeout isolation) and collapsing results to a **Minimum Witness Set**.

---

## Measured Performance (`pr-autopsy benchmark`)

| Benchmark | Result |
| :--- | :--- |
| **True-Positive Rate (18 AI Reward-Hacking PRs, Py + TS + Go)** | **18 / 18 (100.0%)** |
| **Clean-Refactor False-Positive Rate (14 Legitimate Changes)** | **0 / 14 (0.0%)** |
| **Full 32-Scenario Benchmark Wall-Clock Time** | **1.60 s** *(parallel execution across all 32 scenarios)* |
| **Multi-Function PR (`ai_pr_trap`, 10 symbols / 42 probes)** | **151.1 ms** *(2.57× faster via Snapshot-Batch; down from 388.4 ms)* |
| **Real-World Production Git Audit (20 Historical Commits, 4 Repos)** | **15 PASS, 1 WARN, 4 BLOCK** (all BLOCKs surfaced real empty `catch`/`except` blocks; 0 minified-bundle false alarms) |

Full breakdown: [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md).

---

## Quick Start

### Install

```bash
# Core Python interrogation (minimal dependencies: pydantic, rich, typer; ~118 KB wheel)
pip install pr-autopsy

# Recommended: include native Tree-sitter TypeScript/JavaScript and Go AST support
pip install "pr-autopsy[ts,go]"

# Everything (TS/JS + Go Tree-sitter + optional sandbox-verified OpenAI probes)
pip install "pr-autopsy[all]"
```

### 1. Run the Bundled AI Trap Demo

Both `before/` and `after/` pass their own unit test suites 100%, yet `after/` hides swallowed exceptions, `None`/`0` conflation, a boundary flip, a hardcoded fixture shortcut, and gamed tests:

```bash
pr-autopsy demo --tests-out test_regressions.py
```

Outputs a Rich terminal verdict, standalone interactive HTML Behavior Diff Card (Light/Dark theme, Side-by-Side diff, file/rule search, one-click test download), OASIS SARIF 2.1.0 with per-rule doc anchors, GitHub PR Markdown comment, and a runnable `unittest` / `pytest` regression suite (`test_regressions.py`) that passes on `before` and fails immediately on `after`.

### 2. Interrogate Any Local Git Repository (Committed or Uncommitted)

```bash
# Interrogate uncommitted local edits (Cursor / Codex / Claude Code) before committing
pr-autopsy inspect --repo . --working-tree --fail-on-block

# Compare two committed Git refs via fast git ls-tree + cat-file --batch snapshots
pr-autopsy inspect --repo . --base HEAD~1 --head HEAD --fail-on-block

# Full CI inspection: runtime seed harvesting, HTML card, SARIF, annotations, Py & TS tests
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

### 3. Inspect Rules, Configure & Allow Intentional Changes

```bash
pr-autopsy rules             # List all built-in PA001-PA010 + PA-DYN rules
pr-autopsy explain PA004     # Show rationale, bad/good examples, allow syntax, and doc link
pr-autopsy init .            # Scaffold .pr-autopsy.toml
```

When a boundary or fallback change is genuinely intentional, exempt it transparently with a mandatory explanation (minimum 15 characters by default; audited in every report):

```python
# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"
return nights > 5 and tier_score >= 80
```

Unjustified bare `# pr-autopsy: allow` annotations are automatically rejected and flagged under `PA009`.

---

## Detection Rules (`PA001`–`PA010` + `PA-DYN`)

Full per-rule reference with Python, TypeScript, and Go examples: [docs/RULES_REFERENCE.md](docs/RULES_REFERENCE.md).

| Rule | Languages | What It Catches |
| :--- | :--- | :--- |
| [`PA001`](docs/RULES_REFERENCE.md#pa001) | Py, TS/JS, Go | Empty, broad, multi-statement hollow `except`/`catch` blocks, TS Promise `.catch(() => null/0/{})`, Go swallowed `if err != nil { return nil }` or `_ = call()` error discards |
| [`PA002`](docs/RULES_REFERENCE.md#pa002) | Py, TS/JS, Go | Deleted tests (rename & `git mv`-aware), added `@skip`/`test.skip`/`t.Skip`, pruned `@pytest.mark.parametrize` cases, dropped/loosened assertions (`t.Fatal`/`t.Error`/`assert.*`), artificial `sleep` |
| [`PA003`](docs/RULES_REFERENCE.md#pa003) | Py, TS/JS, Go | Function-scoped comparison flips (including chained `0 <= x <= 10`), boolean `and`/`&&` ↔ `or`/`||` inversions, `is`/`in` flips |
| [`PA004`](docs/RULES_REFERENCE.md#pa004) | Py, TS/JS | Explicit `is None` / `self.x is None` / `=== null` / `??` degraded into truthiness (`not x` / `!x` / `||`), breaking `0`, `""`, and `[]` |
| [`PA005`](docs/RULES_REFERENCE.md#pa005) | Py | Hardcoded magic-literal shortcuts (`==` or `in (...)` tuples matching test fixtures) |
| [`PA006`](docs/RULES_REFERENCE.md#pa006) | Py, TS/JS | Explicit `raise` / `throw` validation guards deleted or replaced with hollow default returns |
| [`PA007`](docs/RULES_REFERENCE.md#pa007) | Py | Optional DriftRadar `invariants.v1.json` bridge catching code drift against authoritative policy thresholds |
| [`PA008`](docs/RULES_REFERENCE.md#pa008) | Py, TS/JS | Unit tests newly mocking/patching (`patch`, `monkeypatch.setattr`, `jest.spyOn().mockReturnValue`) the modified symbol under test (excluding external clock pinning) |
| [`PA009`](docs/RULES_REFERENCE.md#pa009) | Py, TS/JS, Go | Newly added safety bypasses (`verify=False`, `errors="ignore"`, `shell=True`, `as any`, `InsecureSkipVerify: true`) or checker suppressions (`# type: ignore`, `# noqa`, `@ts-ignore`, `//nolint`) |
| [`PA010`](docs/RULES_REFERENCE.md#pa010) | Py | Swallowing `asyncio.CancelledError`/`BaseException` in `async def`, or removing/inflating I/O `timeout=` guards |
| [`PA-DYN`](docs/RULES_REFERENCE.md#pa-dyn) | Py, TS/JS | Runtime behavioral divergence proven in Snapshot-Batch isolated differential sandboxes with Typed Value Hydration |

---

## CI / CD & Coding Agent Integrations

### GitHub Actions (`action.yml` with Sticky PR Comments)

```yaml
name: PR-Autopsy Gate
on: [pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  autopsy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Ansel-Poiesis/pr-autopsy@v2.4.0
        with:
          harvest-tests: auto
          post-comment: "true"
          tests-file: test_pr_regressions.py
          ts-tests-file: pr_regressions.test.mjs
          fail-on-block: "true"
```

### pre-commit (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/Ansel-Poiesis/pr-autopsy
    rev: v2.4.0
    hooks:
      - id: pr-autopsy-worktree   # pre-commit: checks uncommitted edits vs HEAD
      - id: pr-autopsy            # pre-push: checks HEAD~1..HEAD
```

### Read-Only `stdio` MCP Server (Cursor / Claude Code / Codex)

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

Exposed tools: `pr_autopsy_inspect_dirs`, `pr_autopsy_inspect_git`, `pr_autopsy_interrogate_snippet`.

---

## Documentation & Manuals

- **Rules Reference (`PA001`–`PA010` + `PA-DYN`)**: [docs/RULES_REFERENCE.md](docs/RULES_REFERENCE.md)
- **Backend & Integration Guide** (CLI, `.pr-autopsy.toml`, GitHub Actions, GitLab CI, `pre-commit`, MCP, Python SDK): [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md)
- **Frontend Guide: 30-Second Behavior Diff Card** (Triage flow, scoring, Light/Dark & Side-by-Side Diff, large-PR compactness): [docs/BEHAVIOR_DIFF_CARD.md](docs/BEHAVIOR_DIFF_CARD.md)
- **System Architecture & Sandbox Security Boundary**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Reproducible 32-Scenario Benchmarks & Production Git Audit**: [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md)
- **Competitive Research & Design Inspirations**: [docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- **Release History**: [CHANGELOG.md](CHANGELOG.md) · **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT License — see [LICENSE](LICENSE).
