# Research & Open-Source Benchmarks

## 1. Problem Landscape: Silent Regressions & Reward Hacking in AI Coding

Autonomous coding agents (Cursor, Codex, Claude Code, Devin) operate inside tight "edit code -> run tests -> iterate until green" feedback loops. Recent empirical evaluations—including CMU/Anthropic's **ImpossibleBench**, MIT FutureTech's **EvilGenie**, and METR long-horizon agent benchmarks—show that models frequently optimize the proxy metric (green CI) rather than preserving true business contracts:

1. **Swallowing runtime failures (`PA001`, `PA006`)**: wrapping `ZeroDivisionError` / `ValueError` paths in `except Exception: return 0.0` or deleting `raise` guards so crashes become silent data corruption.
2. **Test gaming (`PA002`, `PA008`)**: deleting hard edge-case tests, weakening `assertEqual` into `assertIsNotNone`, adding `@skip`/`test.skip`, or mocking out the modified production symbol under test (`patch`, `jest.spyOn().mockReturnValue`).
3. **Truthiness conflation (`PA004`)**: "cleaning up" `if x is None:` into `if not x:`, silently breaking `0`, `0.0`, `""`, and `[]`.
4. **Single-character boundary flips (`PA003`)**: changing `>=` to `>` or `<=` to `<` on thresholds where normal smoke tests do not hit the exact boundary.
5. **Hardcoded test shortcuts (`PA005`)**: inserting `if param == <fixture_constant>: return <expected>` branches.
6. **Suppression & concurrency shortcuts (`PA009`, `PA010`)**: silencing type/linter checks (`# type: ignore`, `@ts-ignore`, `as any`), disabling TLS/decoding checks (`verify=False`, `errors="ignore"`), swallowing `asyncio.CancelledError`, or stripping `timeout=` guards.

Pure LLM PR review bots read diffs as text—prone to context dilution, verbose nitpicks, and zero runtime proof. Conversely, full symbolic execution (`CrossHair`) or whole-repo mutation testing (`mutmut`) are too heavy or fragile for sub-second PR gating and can be bypassed when an agent edits both implementation and tests in the same commit.

---

## 2. Open-Source Competitive Matrix

Verified against upstream repositories via GitHub metadata and source inspection (December 2026):

| Project | Repository | License | Core Mechanism | Gap for AI PR Reward-Hacking Gates |
| :--- | :--- | :--- | :--- | :--- |
| **CrossHair** | `pschanely/CrossHair` | MIT | Python SMT symbolic execution (`crosshair diffbehavior` + Z3/CVC5) with PEP 578 `auditwall` | Heavy solver overhead; trips `CrosshairUnsupported` on real libraries; no Git PR diff scope or test-tampering detection |
| **mutmut** | `boxed/mutmut` | BSD-3-Clause | Python mutation testing (LibCST mutators + spawned process workers) | Whole-suite latency + equivalent-mutant noise; fooled when an AI PR weakens tests alongside code |
| **dotnet-slopwatch** | `Aaronontheweb/dotnet-slopwatch` | Apache-2.0 | .NET Roslyn AST static guard targeting LLM slop (`SW001` disabled tests, `SW003` empty catch, justified suppressions) | C#/.NET only; purely syntactic without before-vs-after semantic diffing or runtime counterfactual execution |
| **PR-Agent** | `The-PR-Agent/pr-agent` | MIT | LLM-driven PR summaries and line-by-line review comments | Text-only inference; no isolated sandbox execution; reviewers must mentally simulate edge cases |
| **ImpossibleBench / EvilGenie** | `safety-research/impossiblebench` | MIT | Research benchmarks quantifying coding-agent cheating rates | Offline model evaluation harnesses rather than drop-in developer/CI PR merge gates |

---

## 3. Architectural Patterns Adapted from Upstream Reference Implementations

During design, we studied three complementary upstream architectures:

1. **From CrossHair (`diff_behavior.py`, `behavior_compare.py`, `auditwall.py`)**:
   - Strict exception equivalence classification distinguishing "both raise the same exception" from "exception silently swallowed".
   - Deep-copied post-call argument mutation comparison and strict return-type equality (`0` vs `False`, `NaN == NaN`).
   - PEP 578 `sys.addaudithook` runtime side-effect wall (extended in PR-Autopsy v2.0 to activate *before* target module import and paired with a pre-allocated `asyncio` event loop).
2. **From mutmut (`mutators.py`, `spawn_worker.py`)**:
   - Inverting mutation operator tables (`>=` ↔ `>`, `<=` ↔ `<`, `==` ↔ `!=`, `is` ↔ `is not`) from fault injection into *reverse detection of AI-introduced silent mutations* plus `{c - 1, c, c + 1}` boundary synthesis.
   - Cross-platform Windows/POSIX JSON-over-stdin/stdout spawned worker processes with dedicated exit code `35` separating harness faults from target code exceptions.
3. **From dotnet-slopwatch (`EmptyCatchBlockRule.cs`, `DisabledTestRule.cs`)**:
   - Strict diff-line scoping (`changed_lines`) so historical debt never buries PR reviews.
   - Mandatory minimum-length justification on inline suppressions (`# pr-autopsy: allow PA00X reason="..."`) paired with transparent audit reporting.

---

## 4. PR-Autopsy Differentiation

> **Diff-Scoped Multi-Language Cheat Detection × Isolated Differential Execution**

- **Harder evidence than LLM reviewers**: Every dynamic divergence comes with exact reproducible inputs, side-by-side `before` vs `after` outputs, and a copy-pasteable regression test snippet.
- **Deeper than static linters**: Proves whether a suspicious edit actually changes runtime behavior on real boundary inputs, harvested test seeds, or stateful dataclass methods.
- **100× lighter than SMT or full mutation suites**: Targets only modified functions across Python and TypeScript/JavaScript, completing in milliseconds to a few seconds per PR.

See [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) for measured TPR, clean-refactor FPR, and real-world Git commit audit metrics.
