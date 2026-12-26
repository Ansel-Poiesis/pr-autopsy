# PR-Autopsy v3.0 Architecture

## 1. Design Philosophy

1. **Deterministic Verification Before Merge**: Compress multi-file AI PR diffs into an auditable **Behavior Diff Card v3.0** backed by four offline deterministic pillars:
   - **Ghost Test Transplant & RubFake Intent**: Prove whether baseline tests break on PR code (`tests@before x code@after`) and distinguish genuine regressions (`STRONG_CATCH`) from intentional feature extensions (`INTENT_ALIGNED`).
   - **Cross-File Semantic Call Graph & `PA011`**: Detect untouched cross-file callers broken by signature or behavioral contract changes across Python, TypeScript/JavaScript, and Go.
   - **Hardened Dual-Language Differential Sandboxes**: Synthesize deep guard-piercing probes (4-layer + Stage-2 Korel greybox + 1-Hop `HermeticCassette`), verify in isolated Python PEP 578 and Node.js `--permission`/`registerHooks` workers, filter flakes via 2× re-runs, and shrink counterexamples to minimal causal parameters.
   - **Zero-Hallucination Optional LLM Layer**: Core verification is 100% offline and zero-API-cost. Optional `--use-llm` probes are admitted **only** when a real before-vs-after divergence is reproduced inside the isolated sandbox.
2. **Defense-in-Depth Isolation & Shared Redaction**: Untrusted PR code never executes inside the host process, `before` and `after` never share a runtime, and every output channel passes through `pr_autopsy/redaction.py` to strip credentials and local host paths.
3. **Graceful Optional Extras**: `tree-sitter` (TS/JS + Go AST), Node.js (`20`/`22`/`24`), Go (`go test`), `openai` (`--use-llm`), and `DriftRadar` (`--invariants`) are optional; core Python interrogation requires only `pydantic`, `rich`, and `typer`.

---

## 2. Four-Pillar Pipeline Topology

```mermaid
flowchart LR
    A["Input Source\n(Before/After Dirs, Git Base..Head, or WORKTREE)"] --> B["diff_parser.py\ngit ls-tree + cat-file --batch\n+ Import Closure & Rename Map"]
    B --> C["Static AST Detectors\ncheat_detector.py (Py)\nts_detector.py (TS/JS)\ngo_detector.py (Go 8-Rule)\npolicy_bridge.py (PA007)"]
    B --> D["call_graph.py (Pillar A)\nImport-Aware Call Graph\n2-Hop Blast Radius + Caller Seeds\nSHA-1 SQLite Cache"]
    B --> E["ghost_runner.py (Pillar B)\nGhost Test Transplant\ntests@before x code@after\nPy · Node · Go"]
    C --> F["config.py\n.pr-autopsy.toml +\nDual Inline Exemptions"]
    B --> G["seed_recorder.py\nRuntime Test Seeds +\n1-Hop HermeticCassette"]
    D --> H["counterexample.py (Pillar C)\n4-Layer Probes + Typed Hydration\n+ Stage-2 Micro-Greybox"]
    F --> H
    G --> H
    H --> I["sandbox_runner.py\nPython PEP 578 + 1-Hop CassetteProxy\nNode --permission + registerHooks\n2x Flake Guard + Shrinking"]
    D --> J["engine.py + catch_classifier.py\nPA011 Cross-File Fusion\nRubFake Intent Adjudication\nredaction.py Scrubbing"]
    E --> J
    I --> J
    F --> J
    J --> K["Exporters (Pillar D)\nBehavior Diff Card v3.0 (reporter_v3.py)\nSARIF 2.1.0 · Sticky Comment · MCP v3\n4-Channel Isomorphic Tests (.py / .mjs)"]
```

---

## 3. Core Subsystems

### 3.1 Scoped Git Snapshots & Import Closure (`diff_parser.py`)

- Uses `git diff --name-status -M` (`-c core.quotepath=false`) and `git ls-tree -r -l -z` + `git cat-file --batch` to materialize touched files plus their monorepo import closures (`tsconfig.json`, `package.json`, relative TS/JS/Python imports, and small text/JSON assets) without cloning the repo or reading large binaries.
- Supports `--working-tree` (`--head WORKTREE`), hidden-directory paths (e.g., `.claude/...`), intra-file and `git mv` test rename pairing, and minified JS bundle auto-skipping.

### 3.2 Multi-Language AST Detectors (`cheat_detector.py`, `ts_detector.py`, `go_detector.py`, `policy_bridge.py`)

- **Python (`PA001`–`PA006`, `PA008`–`PA010`)**: Diff-scoped Python AST rules with nested `<locals>` attribution (no outer-function double counting), narrow EAFP parsing exemption, and dual inline suppression support (`reason="..."` and `-- <reason>`).
- **TypeScript / JavaScript (`PA001`–`PA004`, `PA006`, `PA008`–`PA009`)**: Native Tree-sitter AST supporting IIFE closures, CJS `module.exports`/`exports.*`, `export default` classes, destructured parameters (`{ limit, factor = 2 }: Opts`), and unwrapped `.catch(() => ({} as T))` / `void 0` detection.
- **Go (`PA001`–`PA004`, `PA006`, `PA008`–`PA010`)**: Native `tree-sitter-go` 8-rule engine covering custom `*Err` swallowing, loop `continue` error drops, `defer` resource drops, `defer recover()` panic swallowing, table-driven & `t.Run` test shrinkage, De Morgan denoised boundary flips, comma-ok & `nil`-vs-`len==0` conflation, `gomock`/`testify/mock`/package-var stubbing, AST-anchored `//nolint`, `InsecureSkipVerify: true`, and `context.Canceled`/`context.Background()`/timeout hygiene.
- **Policy Bridge (`PA007`)**: Optional DriftRadar `invariants.v1.json` threshold verification with automatic witness synthesis.

### 3.3 Pillar A: Cross-File Semantic Call Graph & `PA011` (`call_graph.py`)

- Prunes candidate files via `git grep -l -F` (or fast raw-bytes prefiltering in plain directories), parses import bindings and call sites with confidence tiers (`exact` / `probable` / `ambiguous`), and caches per-file summaries in an optional SHA-1 content-addressed SQLite WAL cache.
- Extracts caller result consumption (`SUBSCRIPT_KEY`, `ATTR_ACCESS`, `ARITH_OP`, `ITERATED`, `UNPACK`) and enclosing exception handlers (`caught_exceptions`), computes 2-hop reverse BFS blast radius + entrypoint escalation (`http:*`, `cli`, `mcp_tool`, `main`), harvests concrete caller literal/dict-key seeds, and fuses static + dynamic evidence into **`PA011` (`CrossFileContractBreak`)**.

### 3.4 Pillar B: Ghost Test Transplant & RubFake Intent (`ghost_runner.py`, `catch_classifier.py`)

- **`ghost_runner.py`**: Copies `after_dir` into an isolated temp `ghost_dir`, transplants candidate baseline test files from `before_dir` (restoring deleted `__init__.py` / `conftest.py` glue), and runs both `before@before` and `tests@before + code@after` concurrently:
  - **Python**: `pytest` (with custom collector plugin) or stdlib `unittest` inside a strict PEP 578 audit hook blocking sockets, subprocesses, and filesystem writes outside the isolated ghost/temp roots.
  - **TypeScript / JavaScript**: `node --test` with custom event reporter (and TAP fallback), `--permission --allow-fs-read=... --test-isolation=none` (on Node `>= 22.13`), and a `--import` network/child_process preload blocker.
  - **Go**: `GOPROXY=off GOSUMDB=off go test -json` with graceful `go_unavailable` capability skipping when `go` is not installed.
  - Strict judge emits only `PASS(before) -> FAIL/ERROR/TIMEOUT(ghost)` and pairs failures with per-function AST mutation attribution (`deleted`, `skipped`, `weakened`, `mocked`, `assertion_tampered`).
- **`catch_classifier.py`**: Classifies PR intent from `--pr-title`, `--commit-msg`, and newly added positive test assertions to separate `STRONG_CATCH` regressions from `INTENT_ALIGNED` intentional changes.

### 3.5 Pillar C: Hardened Dual-Language Sandboxes, Stage-2 Greybox & 1-Hop Auto-Cassette (`sandbox_runner.py`, `_sandbox_worker.py`, `_ts_sandbox_worker.mjs`, `counterexample.py`, `seed_recorder.py`)

- **4-Layer Probe Penetration + Stage-2 Micro-Greybox**: Generates coupled arithmetic, dict-schema, regex matching/non-matching pairs, typed hydrated sentinels (`Decimal`, `datetime`, `date`, `UUID`, `Path`, `set`, `Enum`, nested `@dataclass`, Pydantic `BaseModel`), caller seeds, and runtime `HermeticCassette` seeds. When modified lines remain unreached without divergence, Stage-2 lazily launches Korel branch-distance mutations targeting dominating guards.
- **Python Worker (`_sandbox_worker.py`)**:
  - Activates PEP 578 `sys.addaudithook` before importing untrusted modules; tracks scoped `executed_lines` diff coverage, `pre/post_self_state` diffs (with sensitive key redaction), real `cls.__module__` provenance, and 1-Hop `CassetteProxy` effect traces (`effect_call_dropped`, `effect_call_amplified`, `effect_args_diverged`)—both from carved runtime test cassettes (`seed_recorder.py`) and default DI auto-proxies.
- **Node.js TS/JS Worker (`_ts_sandbox_worker.mjs`)**:
  - Hijacks `process.stdout.write` and `console.*` before target imports so user logs never corrupt JSON protocol stdout.
  - Installs a P0 network & `child_process` audit wall synchronized across CJS and ESM via `syncBuiltinESMExports()`.
  - Uses Node synchronous `registerHooks({ resolve, load })` (safely guarded via namespace import for Node 20 / early Node 22 graceful degradation) to resolve extensionless imports, `.js`→`.ts` remaps, `tsconfig.json` `paths`, `package.json` `#imports`, `?raw` / `with { type: "text" }` text assets, `.json` imports, and auditable third-party Proxy stubs (`StubDependencyError`) strictly confined inside `root_dir`.
  - Automatically negotiates Node CLI flags across Node 20/22/24 (`--permission` vs `--experimental-permission`, `--experimental-strip-types` on Node `22.6`–`22.17`).
  - Collects optional V8 `node:inspector` line coverage and instance state diffs.
- **2× Hot Flake Guard, Structured Shrinking & Budget Governance**: Representative divergences are re-verified in a single hot batch to discard non-deterministic flakes (`FLAKE_DISCARDED`), shrunk to minimal inputs, and ablated per parameter to identify exact `causal_params`—all governed by risk-prioritized module sharding and `--budget-seconds`.

### 3.6 Shared Redaction Pipeline (`redaction.py`)

- Zero-dependency credential and host-path sanitizer invoked across sandbox outcomes, ghost test tracebacks, HTML cards, JSON reports, SARIF 2.1.0, PR comments, GitHub annotations, and exported regression tests.
- Redacts OpenAI/Anthropic/GitHub/AWS/Slack/Bearer/JWT/PEM/URL-credential patterns, sensitive key/parameter values (`password`, `api_key`, `secret`, `token`, `authorization`, `dsn`, while sparing benign metrics like `token_count` or `max_tokens`), developer home directories (`Windows/macOS/Linux` user home paths), and temporary `pr_autopsy_ghost_*` prefixes.

### 3.7 Pillar D: Behavior Diff Card v3.0 & 4-Channel Exporters (`reporter_v3.py`, `test_generator.py`, `ci_export.py`, `mcp_server.py`)

- Single-file offline HTML workbench (`reporter_v3.py`) with sticky navigation rail, interactive 2-hop SVG Blast Radius flow, 3-state triage + 50-step Undo, inline exemption generator, honest unreached-line separation, and 4-mode export modal.
- Unified `render_python_regression_case` shared across CLI `--tests-out`, HTML download, card `Copy test`, Agent Fix Prompt, and Sticky PR Comment.
- Read-only `stdio` JSON-RPC 2.0 MCP server (`mcp_server.py`) preserving all v2 keys while adding v3 telemetry.

### 3.8 Security Boundary

Subprocess PEP 578 audit hooks, Node `--permission`, and network/child_process blockers defend against accidental side effects and common reward-hacking hazards in developer and CI workflows. They are **not** a substitute for an OS-level container/VM when inspecting actively adversarial third-party code; in untrusted multi-tenant CI, run `pr-autopsy` inside a network-disabled container.
