# Changelog

All notable changes to **PR-Autopsy** are documented in this file.

## [2.4.0] - 2026-12-25

### Added
- **Snapshot-Batch Differential Sandbox**: Batches all modified Python targets into one `before` and one `after` isolated subprocess (same for Node.js TS/JS targets), caching module imports once per snapshot and falling back automatically to per-target isolation on timeout/crash. Dramatically reduces multi-function PR latency while maintaining full side-effect isolation.
- **TypeScript / JavaScript Executable Regression Test Generator (`--ts-tests-out`)**: Exports zero-dependency Node.js 22+ `node:test` + `node:assert/strict` regression test files (compatible with Vitest) locking baseline TS/JS return values and thrown errors; also available as an offline **Download TS tests (.mjs)** button inside the HTML Behavior Diff Card.
- **HTML Behavior Diff Card v2.4 Upgrades**:
  - **Light / Dark Mode Toggle** (`#theme-toggle`, warm daylight paper `#F6F6F4` ↔ high-contrast obsidian `#0D1117`, persisted in `localStorage`).
  - **Side-by-Side Before/After Diff View** toggle alongside Unified diff inside every expanded card (stacks cleanly on mobile).
  - **Multi-File Filter Dropdown (`#file-filter`)** and **Large-PR Anti-Bloat** (automatically omits verbose diff excerpts on clean `PASS` cards when a PR exceeds 25 changed symbols and caps diff length per card).
- **Sticky PR Comment Action, Live Demo Pages & Release Workflows**:
  - Added `post-comment: "true"` and `ts-tests-file` inputs to `action.yml`, idempotently updating a single PR comment (`<!-- pr-autopsy:sticky-comment -->`) even before enforcing `fail-on-block` exit code `2`.
  - Added `.github/workflows/pages.yml` (auto-deploying interactive Behavior Diff Card live demo to GitHub Pages) and `.github/workflows/release.yml` (tag-triggered wheel build, isolated smoke test, and optional PyPI OIDC Trusted Publisher).
- **Complete Manuals & Per-Rule SARIF Anchors**:
  - Added [docs/RULES_REFERENCE.md](docs/RULES_REFERENCE.md) (`PA001`–`PA010` + `PA-DYN` across Python, TS/JS, and Go), [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) (CLI, exit codes, `.pr-autopsy.toml`, GitHub Actions, GitLab CI, `pre-commit`, MCP JSON-RPC, Python SDK), and [docs/BEHAVIOR_DIFF_CARD.md](docs/BEHAVIOR_DIFF_CARD.md) (30-second triage, scoring formula, interactive controls).
  - Updated SARIF `helpUri` and `pr-autopsy explain` to link directly to `docs/RULES_REFERENCE.md#<rule-id>`.

### Changed
- **Lazy CLI Loading & Parallel Benchmark**: Deferred heavy engine/detector imports inside `cli.py` subcommands and parallelized the 32-scenario benchmark suite in `benchmark.py`.

## [2.3.0] - 2026-12-25

### Added
- **Go Tree-sitter Static AST Detector (`pr_autopsy/go_detector.py`, `[go]` extra)**:
  - Native `tree-sitter-go` scanning for `.go` and `*_test.go` files covering `PA001` (swallowed `if err != nil { return nil / 0, nil }` and `_ = call()` error discards), `PA002` (deleted `Test*`, `t.Skip*`, dropped `t.Fatal`/`t.Error`/`assert.*`), `PA003` (comparison and `&&`/`||` flips), and `PA009` (`//nolint`, `InsecureSkipVerify: true`).
  - Integrated into diff parsing, `engine.py`, HTML cards (`GO` badge), MCP server, `action.yml` (`[ts,go]`), and `[all]` extras (graceful no-op if `tree-sitter-go` is absent).
- **Typed Value Hydration Protocol**:
  - End-to-end sentinel serialization and sandbox hydration for `Decimal`, `datetime`, `date`, `UUID`, `Path`, `set`, `Enum`, `@dataclass`, and Pydantic `BaseModel` parameters (including nested dataclasses and `Decimal("1000")` AST boundary unwrapping).
  - Produces executable hydrated call expressions (e.g., `Order(amount=Decimal('10.00'), tier=Tier.GOLD)`) across terminal tables, PR comments, HTML cards, and generated tests.
- **Executable Regression Test Generator (`pr_autopsy/test_generator.py`, `--tests-out`)**:
  - Generates standalone `unittest` + `pytest`-compatible Python regression suites locking verified baseline return values and exception contracts (`assertRaises` / `assertEqual`) using AST-verified type imports.
  - Wired into `pr-autopsy inspect --tests-out`, `pr-autopsy demo --tests-out`, `action.yml` (`tests-file`), and an offline one-click **Download tests (.py)** button inside the HTML Behavior Diff Card.
- **Interactive HTML Search & Rule Documentation CLI**:
  - Added live symbol/file/rule/language search filtering (`#symbol-search`) alongside verdict/signal filter buttons in the standalone HTML Behavior Diff Card.
  - Added `pr-autopsy rules`, `pr-autopsy explain <RULE_ID>`, and `--github-annotations` (`::error file=...,line=...,title=...::...`) native GitHub Actions diff annotations.
- **Expanded 32-Scenario Benchmark Suite**:
  - Expanded reproducible benchmark from 22 scenarios to **32 scenarios (18 TPR × 14 Clean-Refactor FPR)** covering Typed Hydration, nested `@dataclass`, chained/`and`→`or` flips, `@pytest.mark.parametrize` pruning, TS `.catch(() => null)` / `??`→`||` / `PA006`, Go `PA001`/`PA002`/`PA003`/`PA009`, clock-pinning mocks, and clean Go/TS error handling.

### Changed
- **Parallel Isolated Differential Sandbox**: Executes `(before, after)` subprocess pairs and multi-function targets concurrently via `ThreadPoolExecutor`, reducing average benchmark scenario latency by ~1.9× (`291.8 ms` -> `~154 ms`).
- **Minimum Witness Set Deduplication**: Collapses redundant duplicate sandbox probes per card to the shortest representative witness per distinct failure signature while preserving raw deltas in `report.execution_deltas`, paired with cross-file high-severity test-gaming (`PA002`/`PA008`) + production divergence `BLOCK` escalation.
- **CI Matrix & Node 24 Readiness**: Upgraded GitHub Actions workflows and `action.yml` to `actions/checkout@v7`, `actions/setup-python@v7`, and `actions/setup-node@v7` across Python `3.11`, `3.12`, and `3.13` on Linux and Windows.

## [2.0.0] - 2026-12-25

### Added
- **Standalone English-First Release**: Complete English CLI, Rich terminal output, OASIS SARIF 2.1.0 rules, GitHub PR Markdown comments, HTML Behavior Diff Card, MCP server schemas, and documentation.
- **Configuration & Justified Suppressions (`.pr-autopsy.toml`)**:
  - New `pr-autopsy init` command to scaffold `.pr-autopsy.toml`.
  - Inline exemptions via `# pr-autopsy: allow PA00X reason="..."` (Python) and `// pr-autopsy: allow PA00X reason="..."` (TS/JS) with configurable minimum justification length (`min_suppression_reason_chars = 15`); unjustified bare allows are rejected and flagged under `PA009`.
  - Transparent Suppressions Audit section in terminal, PR comments, and HTML reports.
- **Expanded Static Rules (`PA008`–`PA010`)**:
  - `PA008`: Detects newly introduced test mocks/patches (`patch`, `monkeypatch.setattr`, `jest.spyOn().mockReturnValue`) that stub out the modified production function under test.
  - `PA009`: Detects newly added safety bypasses (`verify=False`, `errors="ignore"`, `shell=True`, `check=False`, `as any`) and linter/type suppression directives (`# type: ignore`, `# noqa`, `@ts-ignore`).
  - `PA010`: Detects swallowed `asyncio.CancelledError`/`BaseException` in `async def` functions and removed or drastically inflated I/O timeouts.
- **Tree-sitter TypeScript/JavaScript AST Engine & Node.js Differential Sandbox**:
  - Replaced fragile regex scanning with function-scoped Tree-sitter AST parsing for `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, and `.cjs` (with automatic regex fallback when `tree-sitter` is not installed).
  - Added zero-dependency Node.js (`>=22.6` / `24`) isolated differential worker (`_ts_sandbox_worker.mjs`) with `--permission` filesystem read scoping and blocked `fetch()`.
- **Runtime Test Seed Recorder (`--harvest-tests auto|unittest|pytest`)**:
  - Captures real runtime call arguments and instance state from baseline unit tests using an isolated `sys.setprofile` subprocess hook to seed complex non-scalar function signatures.
- **Sandbox & Diff Engine Production Upgrades**:
  - Fast scoped `git ls-tree -r -l -z` + `git cat-file --batch` + `git diff --name-status -M` (`core.quotepath=false`) covering Python, TypeScript/JavaScript, cross-file `git mv` renames, and uncommitted local edits (`--working-tree` / `--head WORKTREE`).
  - Native `src/` package layout support across Python sandbox, runtime seed harvester, and generated `pytest` regression snippets.
  - Import-time PEP 578 `sys.addaudithook` Audit Wall (blocks top-level module file writes, network calls, and subprocess launches during import) paired with pre-allocated `asyncio` loop, positional-only parameters (`/`), `@property`, parameterized class/`@dataclass`/`BaseModel` instantiation (`init_kwargs`), and automatic target `.venv` detection (`--python`).
  - Zero-hallucination LLM verification filter (`--use-llm`): LLM-proposed counterexamples are admitted only when confirmed divergent in the isolated sandbox.
  - Minified JS bundle auto-skip (`_is_minified_source`) and TS `undefined` sentinel support in the Node.js differential sandbox.
- **Red-Team Detector Hardening**:
  - Multi-statement hollow `except`/`catch` tracking, TS Promise `.catch(() => null/0/{})`, chained comparisons (`0 <= x <= 10`), boolean `and` ↔ `or` flips, `self.<attr>`/`cfg["k"]` None-to-falsy conflation, TS nullish coalescing `??` → `||`, `in (...)` tuple shortcuts, deleted `raise`/`throw` guards without hollow returns, `@pytest.mark.parametrize` case pruning, external clock/I/O pinning allowlist for `PA008`.
- **CI/CD Turnkey Integrations & Wheel Packaging**:
  - Bundled demo fixture inside `pr_autopsy/_demo_fixture/` so `pip install pr-autopsy && pr-autopsy demo` works from any working directory without writing into `site-packages`.
  - GitHub Code Scanning compliant SARIF 2.1.0 (`fullDescription`, `helpUri`, deterministic `partialFingerprints`), composite GitHub Action (`action.yml`) exposing `verdict` and `silent-lie-score` outputs, dual-stage `.pre-commit-hooks.yaml`, and cross-OS GitHub Actions CI (`.github/workflows/ci.yml`).

### Fixed
- Diff-scoped static checks using `changed_lines` to prevent noise from untouched legacy code inside modified functions.
- Intra-file test rename pairing and private test helper filtering so refactoring tests no longer triggers false-positive `PA002` deleted-test alerts.
- Strict `float("nan") == float("nan")` handling in `_values_equal`.
- Package-relative dotted import paths in generated regression test snippets (`pkg/billing/rules.py` -> `from pkg.billing.rules import ...`).

## [1.0.0] - 2026-12-25

- Initial release with Python AST rules `PA001`–`PA007`, dual-subprocess PEP 578 differential sandbox, DriftRadar `invariants.v1.json` bridge, SARIF 2.1.0, HTML Behavior Diff Card, and read-only `stdio` MCP server.
