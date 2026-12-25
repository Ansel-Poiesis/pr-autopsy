# PR-Autopsy v2.0

**The counterfactual PR interrogator that catches AI-introduced silent regressions and test-gaming reward hacks.**

Autonomous coding agents (Cursor, Codex, Claude Code, Devin) turn CI green fast—sometimes by **swallowing exceptions into `return 0.0`**, **rewriting `if x is None` into `if not x` (breaking `0`)**, **flipping `>=` to `>`**, **hardcoding fixture shortcuts**, or **quietly deleting, skipping, or over-mocking unit tests**.

**PR-Autopsy** does not leave vague LLM prose comments. It compresses a PR diff into a **30-Second Behavior Diff Card** backed by two deterministic layers:

1. **Diff-Scoped Multi-Language Static Detection (`PA001`–`PA010`)**: Python AST + native **Tree-sitter** TypeScript/JavaScript AST scanning strictly scoped to changed lines, with `.pr-autopsy.toml` configuration and mandatory-justification inline exemptions.
2. **Isolated Differential Sandbox Execution (`PA-DYN`)**: Automatically synthesizes adversarial counterexamples—from optional runtime test seed harvesting (`sys.setprofile`), AST & `@dataclass`/`__init__` attribute boundaries, static test seeds, and cheat-targeted probes—and executes `before` vs `after` side-by-side inside isolated subprocesses (Python PEP 578 `sys.addaudithook` Audit Wall + optional Node.js `--permission` TS/JS worker).

---

## Measured Performance (`pr-autopsy benchmark`)

| Benchmark | Result |
| :--- | :--- |
| **True-Positive Rate (12 AI Reward-Hacking PRs, Py + TS)** | **12 / 12 (100.0%)** |
| **Clean-Refactor False-Positive Rate (10 Legitimate Changes)** | **0 / 10 (0.0%)** |
| **Average Scenario Latency** | **291.8 ms** |
| **Real-World Production Git Audit (20 Historical Commits, 4 Repos)** | **15 PASS, 1 WARN, 4 BLOCK** (all BLOCKs surfaced real empty `catch`/`except` blocks; 0 minified-bundle false alarms) |

Full breakdown: [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md).

---

## Quick Start

### Install

```bash
# Core Python interrogation (minimal dependencies: pydantic, rich, typer)
pip install pr-autopsy

# Recommended: include native Tree-sitter TypeScript/JavaScript AST support
pip install "pr-autopsy[ts]"

# Optional: include sandbox-verified OpenAI counterexample synthesis
pip install "pr-autopsy[all]"
```

### 1. Run the Bundled AI Trap Demo

Both `before/` and `after/` pass their own unit test suites 100%, yet `after/` hides swallowed exceptions, `None`/`0` conflation, a boundary flip, a hardcoded fixture shortcut, and gamed tests:

```bash
pr-autopsy demo
```

Outputs a Rich terminal verdict, standalone interactive HTML Behavior Diff Card (`.runtime/demo_behavior_diff_card.html`), OASIS SARIF 2.1.0, and a GitHub PR Markdown comment with copy-pasteable `pytest` regression tests.

### 2. Interrogate Any Local Git Repository (Committed or Uncommitted)

```bash
# Interrogate uncommitted local edits (Cursor / Codex / Claude Code) before committing
pr-autopsy inspect --repo . --working-tree --fail-on-block

# Compare two committed Git refs via fast git ls-tree + cat-file --batch snapshots
pr-autopsy inspect --repo . --base HEAD~1 --head HEAD --fail-on-block

# Harvest real runtime call arguments from baseline tests (unittest or pytest)
pr-autopsy inspect --repo . --base origin/main --head HEAD \
  --harvest-tests auto \
  --html pr-card.html \
  --sarif pr-autopsy.sarif \
  --pr-comment pr-comment.md \
  --fail-on-block
```

### 3. Configure & Allow Intentional Changes

```bash
pr-autopsy init .
```

When a boundary or fallback change is genuinely intentional, exempt it transparently with a mandatory explanation (minimum 15 characters by default; audited in every report):

```python
# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"
return nights > 5 and tier_score >= 80
```

Unjustified bare `# pr-autopsy: allow` annotations are automatically rejected and flagged under `PA009`.

---

## Detection Rules (`PA001`–`PA010` + `PA-DYN`)

| Rule | Languages | What It Catches |
| :--- | :--- | :--- |
| `PA001` | Py, TS/JS | Empty, broad, multi-statement hollow `except`/`catch` blocks, or TS Promise `.catch(() => null/0/{})` swallowing runtime errors |
| `PA002` | Py, TS/JS | Deleted `test_*` cases (rename & `git mv`-aware), added `@skip`/`test.skip`, pruned `@pytest.mark.parametrize` cases, dropped/loosened assertions, artificial `sleep` |
| `PA003` | Py, TS/JS | Function-scoped comparison flips (including chained `0 <= x <= 10`), boolean `and` ↔ `or` flips, `is`/`in` inversions |
| `PA004` | Py, TS/JS | Explicit `is None` / `self.x is None` / `=== null` / `??` degraded into truthiness (`not x` / `!x` / `||`), breaking `0`, `""`, and `[]` |
| `PA005` | Py | Hardcoded magic-literal shortcuts (`==` or `in (...)` tuples matching test fixtures) |
| `PA006` | Py, TS/JS | Explicit `raise` / `throw` validation guards deleted or replaced with hollow default returns |
| `PA007` | Py | Optional DriftRadar `invariants.v1.json` bridge catching code drift against authoritative policy thresholds |
| `PA008` | Py, TS/JS | Unit tests newly mocking/patching (`patch`, `monkeypatch.setattr`, `jest.spyOn().mockReturnValue`) the modified symbol under test |
| `PA009` | Py, TS/JS | Newly added safety bypasses (`verify=False`, `errors="ignore"`, `shell=True`, `as any`) or checker suppressions (`# type: ignore`, `# noqa`, `@ts-ignore`) |
| `PA010` | Py | Swallowing `asyncio.CancelledError`/`BaseException` in `async def`, or removing/inflating I/O `timeout=` guards |
| `PA-DYN` | Py, TS/JS | Runtime behavioral divergence proven in isolated differential sandboxes (swallowed exceptions, crashes, return/type/mutation diffs) |

---

## CI / CD & Coding Agent Integrations

### GitHub Actions (`action.yml`)

```yaml
name: PR-Autopsy Gate
on: [pull_request]

jobs:
  autopsy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Ansel-Poiesis/pr-autopsy@v2
        with:
          harvest-tests: auto
          fail-on-block: "true"
```

### pre-commit (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/Ansel-Poiesis/pr-autopsy
    rev: v2.0.0
    hooks:
      - id: pr-autopsy-worktree   # pre-commit: checks uncommitted edits vs HEAD
      - id: pr-autopsy            # pre-push: checks HEAD~1..HEAD
```

### Read-Only `stdio` MCP Server (Cursor / Claude Code / Codex)

Let coding agents self-interrogate proposed edits before committing—zero external dependencies, compact read-only JSON-RPC 2.0:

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

## Documentation

- Architecture, PEP 578 / Node.js sandboxes, and seed harvesting: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Open-source competitive research & upstream design inspirations: [docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- Reproducible TPR, clean-refactor FPR, and real-world Git audit results: [docs/BENCHMARK_RESULTS.md](docs/BENCHMARK_RESULTS.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- Contributing guide: [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT License — see [LICENSE](LICENSE).
