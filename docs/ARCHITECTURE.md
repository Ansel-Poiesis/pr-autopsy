# PR-Autopsy v2.0 Architecture

## 1. Design Philosophy

1. **Verdict in 30 Seconds**: Compress multi-file AI PR diffs into a decision-grade **Behavior Diff Card** answering three concrete questions:
   - Did the author/agent introduce silent-lie or test-gaming patterns (`PA001`–`PA010`)?
   - On which exact input does `after` diverge from `before` in isolated differential execution?
   - Should CI `BLOCK`, `WARN`, or `PASS`?
2. **Deterministic First, Zero-Hallucination LLM Layer**: Core AST analysis and differential execution are 100% offline, reproducible, and zero-API-cost. When `--use-llm` is enabled, LLM-proposed counterexamples are executed inside the isolated sandbox and **admitted into the report only if a real before-vs-after divergence is reproduced**; non-divergent guesses are silently discarded.
3. **Defense-in-Depth Subprocess Isolation**: Untrusted PR code is never imported into the host process, and `before` and `after` never share a Python or Node.js runtime. Every snapshot runs in a dedicated child process with side-effect interception and hard wall-clock timeouts.
4. **Graceful Optional Extras**: `tree-sitter` (TS/JS AST), Node.js (`>=22.6` TS/JS runtime diff), `openai` (LLM probes), and `DriftRadar` (`--invariants`) are strictly optional; core Python interrogation runs with minimal dependencies (`pydantic`, `rich`, `typer`).

---

## 2. Pipeline Topology

```mermaid
flowchart LR
    A["Input Source\n(Before/After Dirs or Git Base..Head)"] --> B["diff_parser.py\ngit ls-tree + cat-file --batch\nIncremental Diff + AST / Rename Map"]
    B --> C["cheat_detector.py + ts_detector.py\nPython AST (PA001-PA006, PA008-PA010)\nTree-sitter TS/JS AST"]
    B --> D["policy_bridge.py\nOptional invariants.v1.json (PA007)"]
    C --> E["config.py\n.pr-autopsy.toml + Justified Inline Allow"]
    D --> E
    B --> F["seed_recorder.py\nOptional sys.setprofile Runtime Seeds"]
    E --> G["counterexample.py\nRuntime + Static Seeds + AST Boundaries\n+ Self-Attr Defaults + Optional LLM"]
    F --> G
    G --> H["sandbox_runner.py\nPython PEP 578 Audit Wall\n+ Optional Node.js --permission Worker"]
    H --> I["engine.py\nZero-Hallucination LLM Filter\nBehaviorDiffCard Aggregation"]
    E --> I
    I --> J["Outputs\nRich CLI / HTML Diff Card / JSON\nOASIS SARIF 2.1.0 / PR Comment / MCP"]
```

---

## 3. Core Subsystems

### 3.1 Fast Multi-Language Git Snapshots (`diff_parser.py`)

- Uses a single `git diff --name-status -M <base> <head>` call to lock onto touched paths, followed by `git ls-tree -r -l -z` + `git cat-file --batch` to materialize filtered Python, TypeScript/JavaScript, and runtime config/data blobs in memory without spawning per-file `git show` processes or reading large binary/lockfile blobs.
- Recursively extracts top-level functions, methods, nested classes (`Outer.Inner.method`), nested local helpers, `async def` functions, and constructor signatures (`__init__`, `@dataclass`, and Pydantic `BaseModel` fields).
- Pairs intra-file renamed test functions by normalized body similarity (`>= 0.62`) and separates real test cases (`test_*`) from private test helpers (`setUp`, `_make_*`), eliminating false-positive `PA002` deleted-test noise.

### 3.2 Diff-Scoped Multi-Language Static Detectors (`cheat_detector.py`, `ts_detector.py`, `policy_bridge.py`)

Every rule operates strictly within `changed_lines` diff scope so historical debt in untouched code does not flood the current PR:

| Rule | Category | Scope | Default Weight |
| :--- | :--- | :--- | ---: |
| `PA001` | `swallowed_exception` | Python + TS/JS: newly added bare/broad/hollow `except` or `catch` blocks returning empty defaults without logging or re-raising | 24–28 |
| `PA002` | `weakened_test_assertions` | Python + TS/JS: deleted `test_*`, newly added `@skip`/`test.skip`, dropped assertions/`expect()` count, loosened matchers, artificial `sleep` | 12–25 |
| `PA003` | `boundary_operator_flip` | Python + TS/JS: function-scoped single-character comparison flips (`>=` ↔ `>`, `<=` ↔ `<`, `==` ↔ `!=`, `is` ↔ `is not`, `in` ↔ `not in`) | 22 |
| `PA004` | `none_falsy_conflation` | Python + TS/JS: explicit `is None` / `=== null` / `=== undefined` degraded into truthiness (`not x` / `!x`), conflating `0`, `""`, and `[]` with missing | 24 |
| `PA005` | `hardcoded_test_shortcut` | Python: newly added `if param == <magic_literal>: return <const>` shortcut matching test fixture constants | 22–26 |
| `PA006` | `silent_fallback_default` | Python: removed `raise` validation replaced with hollow default returns on changed lines | 22 |
| `PA007` | `policy_invariant_drift` | Optional DriftRadar `invariants.v1.json`: PR constants or guards contradicting authoritative policy thresholds | 26–28 |
| `PA008` | `over_mocked_test` | Python + TS/JS: newly added `patch` / `monkeypatch.setattr` / `jest.spyOn().mockReturnValue` stubbing the modified production symbol under test | 15–24 |
| `PA009` | `suppression_or_safety_bypass` | Python + TS/JS: newly added `verify=False`, `errors="ignore"`, `shell=True`, `check=False`, `# type: ignore`, `# noqa`, `@ts-ignore`, `as any`, or unjustified bare `pr-autopsy: allow` | 15–22 |
| `PA010` | `async_or_timeout_hygiene` | Python: swallowing `asyncio.CancelledError`/`BaseException` in `async def`, or deleting/inflating I/O `timeout=` guards | 14–24 |

The `ts_detector.py` engine uses native **Tree-sitter** (`tree-sitter-typescript` and `tree-sitter-javascript`) for function-scoped AST analysis (eliminating comment and cross-function variable collisions) and degrades gracefully to a regex fallback if `tree-sitter` is not installed.

### 3.3 Configuration & Justified Inline Suppressions (`config.py`)

- `.pr-autopsy.toml` (scaffolded via `pr-autopsy init`) configures verdict score thresholds, `disabled_rules`, `ignore_paths`, target Python virtualenv path, runtime seed harvesting mode, and `min_suppression_reason_chars` (default `15`).
- Legitimate intentional changes (for instance, a product spec change narrowing `>=` to `>`) can be exempted inline with a mandatory justification:
  - Python: `# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires > 5 nights"`
  - TS/JS: `// pr-autopsy: allow PA001 reason="Best-effort telemetry flush must not fail checkout"`
- All honored exemptions are recorded in `report.suppressed_signals` and surfaced in a dedicated **Justified Suppressions Audit** section across terminal, GitHub PR comments, and HTML cards. Unjustified bare `pr-autopsy: allow` comments are rejected and flagged under `PA009`.

### 3.4 Runtime Test Seed Harvester & Counterexample Synthesizer (`seed_recorder.py`, `counterexample.py`)

Counterexamples are synthesized from five prioritized sources:
1. **Runtime Harvested Seeds (`--harvest-tests auto|unittest|pytest`)**: executes baseline tests inside an isolated subprocess with a lightweight `sys.setprofile` hook targeting only changed modules/functions, recording concrete JSON-serializable arguments (including `@dataclass`, `Enum`, and Pydantic `model_dump()` snapshots) plus instance state (`init_kwargs`).
2. **Cheat-Signal Targeted Probes**: immediately fires `0`/`""`/`[]` on `PA004` variables, magic literals on `PA005` branches, and `0`/`-1` on division denominators.
3. **AST & Instance-Attribute Boundaries**: extracts literal thresholds `c` AND `self.<attr>` defaults from class constructors/`@dataclass` fields, probing `{c - 1, c, c + 1}`.
4. **Static Unit-Test Call Seeds & Type-Edge Probes**: scans baseline test files for literal calls and fills optional/container edge values.
5. **Zero-Hallucination LLM Layer (`--use-llm`)**: LLM probes run through the differential sandbox separately; non-divergent guesses are dropped before report assembly.

### 3.5 Isolated Differential Sandboxes (`sandbox_runner.py`, `_sandbox_worker.py`, `_ts_sandbox_worker.mjs`)

- **Python Worker**:
  - Auto-detects the target repository's `.venv`/`venv` interpreter (`--python` overrides).
  - Pre-allocates an `asyncio` event loop so `async def` functions execute cleanly under the audit wall without tripping internal Windows loop socket creation.
  - Installs a PEP 578 `sys.addaudithook` **before module import**, blocking import-time and call-time file writes, filesystem deletions, subprocess launches, network sockets, and mutating registry calls while permitting read-only module imports.
  - Instantiates stateful classes and dataclasses using synthesized or harvested `init_kwargs`, captures deep-copied post-call argument mutations, distinguishes return types strictly (`0` vs `False`, `int` vs `float`), and handles `NaN == NaN`.
- **Node.js TS/JS Worker**:
  - Uses Node.js (`>=22.6` / `24+` native TypeScript type-stripping) with `--permission --allow-fs-read=<snapshot_dir>` and blocked `globalThis.fetch`, producing the exact same `ExecutionOutcome` contract as Python.

### 3.6 Security Boundary

The subprocess PEP 578 Audit Wall and Node `--permission` flags defend against accidental side effects and common reward-hacking hazards in developer and CI workflows. They are **not** a substitute for an OS-level container/VM when inspecting actively adversarial third-party code; in untrusted multi-tenant CI, run `pr-autopsy` inside a network-disabled container.
