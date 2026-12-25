# PR-Autopsy v2.4 Architecture

## 1. Design Philosophy

1. **Verdict in 30 Seconds**: Compress multi-file AI PR diffs into a decision-grade **Behavior Diff Card** answering three concrete questions:
   - Did the author/agent introduce silent-lie or test-gaming patterns (`PA001`–`PA010`)?
   - On which exact minimal witness inputs does `after` diverge from `before` in isolated differential execution?
   - Should CI `BLOCK`, `WARN`, or `PASS`—and what executable regression test locks the baseline contract?
2. **Deterministic First, Zero-Hallucination LLM Layer**: Core AST analysis and differential execution are 100% offline, reproducible, and zero-API-cost. When `--use-llm` is enabled, LLM-proposed counterexamples are executed inside the isolated sandbox and **admitted into the report only if a real before-vs-after divergence is reproduced**; non-divergent guesses are silently discarded.
3. **Defense-in-Depth Subprocess Isolation**: Untrusted PR code is never imported into the host process, and `before` and `after` never share a Python or Node.js runtime. Every snapshot runs in a dedicated child process with side-effect interception and hard wall-clock timeouts.
4. **Graceful Optional Extras**: `tree-sitter` (TS/JS + Go AST), Node.js (`>=22.6` TS/JS runtime diff), `openai` (LLM probes), and `DriftRadar` (`--invariants`) are strictly optional; core Python interrogation runs with minimal dependencies (`pydantic`, `rich`, `typer`).

---

## 2. Pipeline Topology

```mermaid
flowchart LR
    A["Input Source\n(Before/After Dirs, Git Base..Head, or WORKTREE)"] --> B["diff_parser.py\ngit ls-tree + cat-file --batch\nIncremental Diff + AST / Rename Map"]
    B --> C["cheat_detector.py + ts_detector.py + go_detector.py\nPython AST (PA001-PA006, PA008-PA010)\nTree-sitter TS/JS & Go AST"]
    B --> D["policy_bridge.py\nOptional invariants.v1.json (PA007)"]
    C --> E["config.py\n.pr-autopsy.toml + Justified Inline Allow"]
    D --> E
    B --> F["seed_recorder.py\nOptional sys.setprofile Runtime Seeds\n+ Typed Sentinels"]
    E --> G["counterexample.py\nTyped Hydration + AST Boundaries\n+ Self-Attr Defaults + Optional LLM"]
    F --> G
    G --> H["sandbox_runner.py\nParallel ThreadPoolExecutor\nPython PEP 578 Audit Wall\n+ Node.js --permission Worker"]
    H --> I["engine.py\nZero-Hallucination LLM Filter\nMinimum Witness Set Deduplication\nBehaviorDiffCard Aggregation"]
    E --> I
    I --> J["Outputs\nRich CLI / Interactive HTML + Search\nExecutable Regression Suite (.py)\nSARIF 2.1.0 / Annotations / PR Comment / MCP"]
```

---

## 3. Core Subsystems

### 3.1 Fast Multi-Language Git Snapshots (`diff_parser.py`)

- Uses a single `git diff --name-status -M <base> <head>` call (with `-c core.quotepath=false`) to lock onto touched paths and cross-file `git mv` renames, followed by `git ls-tree -r -l -z` + `git cat-file --batch` to materialize filtered Python, TypeScript/JavaScript, Go, and runtime config/data blobs in memory without spawning per-file `git show` processes or reading large binary/lockfile blobs.
- Supports `--working-tree` (`--head WORKTREE`) to interrogate uncommitted local edits from coding agents before committing.
- Recursively extracts top-level functions, methods, `@property` getters, nested classes (`Outer.Inner.method`), positional-only parameters (`/`), `async def` functions, and constructor signatures (`__init__`, `@dataclass`, and Pydantic `BaseModel` fields).
- Pairs intra-file and cross-file renamed test functions by normalized body similarity (`>= 0.62`) and separates real test cases (`test_*`) from private test helpers (`setUp`, `_make_*`), eliminating false-positive `PA002` deleted-test noise.

### 3.2 Diff-Scoped Multi-Language Static Detectors (`cheat_detector.py`, `ts_detector.py`, `go_detector.py`, `policy_bridge.py`)

Every rule operates strictly within `changed_lines` diff scope so historical debt in untouched code does not flood the current PR:

| Rule | Category | Scope | Default Weight |
| :--- | :--- | :--- | ---: |
| `PA001` | `swallowed_exception` | Python, TS/JS, Go: newly added bare/broad/multi-statement hollow `except`/`catch` blocks, TS Promise `.catch(() => null/0/{})`, Go `if err != nil { return nil }` or blank-identifier `_ = call()` error discards | 24–28 |
| `PA002` | `weakened_test_assertions` | Python, TS/JS, Go: deleted tests (rename & `git mv`-aware), newly added `@skip`/`test.skip`/`t.Skip`, pruned `@pytest.mark.parametrize` cases, dropped/loosened assertions (`t.Fatal`/`t.Error`/`assert.*`), artificial `sleep` | 12–25 |
| `PA003` | `boundary_operator_flip` | Python, TS/JS, Go: function-scoped comparison flips (including chained `0 <= x <= 10`), boolean `and`/`&&` ↔ `or`/`||` inversions, `is`/`in` flips | 22 |
| `PA004` | `none_falsy_conflation` | Python, TS/JS: explicit `is None` / `self.x is None` / `=== null` / `??` degraded into truthiness (`not x` / `!x` / `||`), conflating `0`, `""`, and `[]` with missing | 24 |
| `PA005` | `hardcoded_test_shortcut` | Python: newly added `if param == <magic_literal>` or `in (...)` tuple shortcuts matching test fixture constants | 22–26 |
| `PA006` | `silent_fallback_default` | Python, TS/JS: removed `raise`/`throw` validation guards replaced with hollow default returns or silent fallthrough | 22 |
| `PA007` | `policy_invariant_drift` | Optional DriftRadar `invariants.v1.json`: PR constants or guards contradicting authoritative policy thresholds | 26–28 |
| `PA008` | `over_mocked_test` | Python, TS/JS: newly added `patch` / `monkeypatch.setattr` / `jest.spyOn().mockReturnValue` stubbing the modified production symbol under test (excluding external clock/time pinning) | 15–24 |
| `PA009` | `suppression_or_safety_bypass` | Python, TS/JS, Go: newly added safety bypasses (`verify=False`, `errors="ignore"`, `shell=True`, `as any`, `InsecureSkipVerify: true`), checker suppressions (`# type: ignore`, `# noqa`, `@ts-ignore`, `//nolint`), or unjustified bare `pr-autopsy: allow` | 15–22 |
| `PA010` | `async_or_timeout_hygiene` | Python: swallowing `asyncio.CancelledError`/`BaseException` in `async def`, or deleting/inflating I/O `timeout=` guards | 14–24 |

- `ts_detector.py` uses native **Tree-sitter** (`tree-sitter-typescript` and `tree-sitter-javascript`) with automatic minified bundle skipping (`_is_minified_source`) and regex fallback if uninstalled.
- `go_detector.py` uses native **Tree-sitter** (`tree-sitter-go`) for `.go` and `*_test.go` files and degrades cleanly to a no-op if `tree-sitter-go` is absent.

### 3.3 Configuration & Justified Inline Suppressions (`config.py`)

- `.pr-autopsy.toml` (scaffolded via `pr-autopsy init`) configures verdict score thresholds, `disabled_rules`, `ignore_paths`, target Python virtualenv path, runtime seed harvesting mode, and `min_suppression_reason_chars` (default `15`).
- Legitimate intentional changes can be exempted inline with a mandatory explanation:
  - Python: `# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"`
  - TS/JS / Go: `// pr-autopsy: allow PA001 reason="Best-effort telemetry flush must not fail checkout"`
- Honored exemptions are surfaced in a dedicated **Justified Suppressions Audit** section across terminal, PR comments, and HTML reports; unjustified bare allows are flagged under `PA009`.

### 3.4 Typed Value Hydration & Runtime Seed Harvester (`seed_recorder.py`, `counterexample.py`)

Counterexamples are synthesized from five prioritized sources and transported across the JSON subprocess boundary using a **Typed Sentinel Protocol**:

- **Typed Sentinels (`{"__pa_type__": "decimal"|"datetime"|"date"|"uuid"|"path"|"set"|"undefined", "value": ...}`)**: Synthesizes and hydrates real Python `Decimal`, `datetime`, `date`, `UUID`, `Path`, `set`, `Enum`, `@dataclass`, and Pydantic `BaseModel` arguments (including nested dataclass fields) from type annotations, AST literal calls (e.g., `Decimal("1000")`), and runtime `sys.setprofile` test recordings.
- **Prioritized Probe Sources**:
  1. Runtime harvested seeds (`--harvest-tests auto|unittest|pytest`) via isolated `sys.setprofile` subprocess recording.
  2. Cheat-signal targeted probes (`0`/`""`/`[]` for `PA004`, fixture constants for `PA005`, `0`/`-1` for denominators).
  3. AST & `self.<attr>` instance-attribute boundaries (`{c - 1, c, c + 1}`) plus two-variable equal-operand probes (`x >= y`).
  4. Static unit-test call seeds & type-edge probes.
  5. Zero-hallucination LLM probes (`--use-llm`) verified in sandbox before admission.

### 3.5 Snapshot-Batch Isolated Differential Sandboxes (`sandbox_runner.py`, `_sandbox_worker.py`, `_ts_sandbox_worker.mjs`)

- **Snapshot-Batch Execution**: Instead of spawning a fresh interpreter for every changed function, `sandbox_runner.py` dispatches all changed Python targets for `before` in a single isolated child process and all `after` targets in a single concurrent child process (caching module imports once per snapshot), and applies the exact same Snapshot-Batch pattern to Node.js TS/JS workers—all running in parallel via `ThreadPoolExecutor`. If any individual target triggers a batch timeout or worker crash, the runner automatically falls back to per-target isolated execution so one hanging function never hides divergences in fast sibling functions.
- **Lazy CLI Startup**: `cli.py` defers loading `engine`, Tree-sitter grammars, and exporters until needed so lightweight commands (`--help`, `init`, `rules`, `explain`) start cleanly with minimal overhead.
- **Python Worker**:
  - Auto-detects the target repository's `.venv`/`venv` interpreter (`--python` overrides) and natively supports both flat and `src/` package layouts.
  - Pre-allocates an `asyncio` event loop before activating the PEP 578 `sys.addaudithook` Audit Wall so `async def` functions run cleanly while import-time and call-time file writes, deletions, subprocess launches, and network sockets are blocked.
  - Hydrates typed inputs (`Decimal`, `datetime`, `date`, `UUID`, `Path`, `Enum`, `@dataclass`, Pydantic `BaseModel`), returns executable Python call representations (`hydrated_call_repr`, e.g., `evaluate(order=Order(amount=Decimal('10.00'), tier=Tier.GOLD))`), tracks deep-copied post-call mutations, and handles `NaN == NaN`.
- **Node.js TS/JS Worker**:
  - Uses Node.js (`>=22.6` / `24+` native TypeScript type-stripping) with `--permission --allow-fs-read=<snapshot_dir>` and blocked `globalThis.fetch`.

### 3.6 Minimum Witness Set & Executable Regression Test Generator (`engine.py`, `test_generator.py`, `ci_export.py`)

- **Minimum Witness Set Deduplication**: Collapses redundant duplicate probes per card to the shortest representative witness for each distinct `(delta_kind, before_exc, after_exc, before_type, after_type)` signature while preserving full raw deltas in `report.execution_deltas`.
- **Cross-File Test-Gaming Escalation**: Combines high-severity test-gaming signals (`PA002`/`PA008`) on test files with verified runtime divergences in production code into an overall `BLOCK` verdict.
- **Executable Regression Test Export (`--tests-out`, `--ts-tests-out` & HTML one-click download)**: Synthesizes standalone Python (`unittest` + `pytest`, AST-verified type imports) and zero-dependency Node.js (`node:test` + `node:assert/strict`) regression suites that pass on `before` and fail immediately on `after`.
- **Native GitHub Annotations, Sticky PR Comments & Rule Docs**: Emits `::error file=...,line=...,title=...::...` inline PR diff annotations (`--github-annotations`), idempotent sticky PR comments (`<!-- pr-autopsy:sticky-comment -->` via `action.yml`), OASIS SARIF 2.1.0 with exact per-rule `docs/RULES_REFERENCE.md#<rule>` `helpUri` anchors, and built-in `pr-autopsy rules` / `pr-autopsy explain <RULE>` CLI documentation.

### 3.7 Security Boundary

The subprocess PEP 578 Audit Wall and Node `--permission` flags defend against accidental side effects and common reward-hacking hazards in developer and CI workflows. They are **not** a substitute for an OS-level container/VM when inspecting actively adversarial third-party code; in untrusted multi-tenant CI, run `pr-autopsy` inside a network-disabled container.
