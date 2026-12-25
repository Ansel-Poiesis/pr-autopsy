# Changelog

All notable changes to **PR-Autopsy** are documented in this file.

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
