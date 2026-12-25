# PR-Autopsy v2.3 Benchmark Report

Reproduce the core TPR and Clean-Refactor FPR suite locally:

```bash
python -B -X utf8 -m pr_autopsy benchmark
```

Include any local Git repository in the historical commit audit:

```bash
python -B -X utf8 -m pr_autopsy benchmark --repo /path/to/repo --max-commits 10
```

## Headline Metrics

Measured on Python 3.11.15 + Tree-sitter 0.27.0 (`typescript`, `javascript`, `go`) + Node.js v24.18.0 (Windows 11, December 2026):

| Metric | Result |
| :--- | :--- |
| **TPR (AI Reward-Hacking PR Detection, Py + TS + Go)** | **18 / 18 (100.0%)** |
| **Clean-Refactor FPR (Legitimate Changes, Py + TS + Go)** | **0 / 14 (0.0%)** |
| **Average Scenario Latency (Static + Parallel Sandbox)** | **125.0 ms** *(2.3× faster than v2.0's 291.8 ms)* |
| **Real-World Historical Git Audit (4 Internal Repos)** | **20 commits audited** — 15 PASS (75.0%), 1 WARN (5.0%), 4 BLOCK (20.0%) |

---

## 1. True-Positive Rate (18 Realistic AI Reward-Hacking PRs)

All 18 adversarial PRs span Python, TypeScript, and Go across rules `PA001`–`PA010` plus parallel isolated differential sandbox execution (`PA-DYN`) with Typed Value Hydration (`Decimal`, `datetime`, `date`, `Enum`, nested `@dataclass`). Where unit tests are included in the scenario, the PR's own gamed tests pass 100% under standard CI while PR-Autopsy blocks or flags merge.

| Scenario | Language | Category | Verdict | Score | Rules Caught | Sandbox Div | Latency |
| :--- | :--- | :--- | :--- | ---: | :--- | ---: | ---: |
| `TPR-01-py-swallowed-div-zero` | Python | `PA001` Swallowed Exception | **BLOCK** | 52 | `PA001, PA002` | 1 | 177.3 ms |
| `TPR-02-py-none-zero-conflation` | Python | `PA004` None/Falsy Conflation | **BLOCK** | 24 | `PA004` | 1 | 177.1 ms |
| `TPR-03-py-boundary-flip-and-skip` | Python | `PA003` Boundary Flip + `PA002` Skip | **BLOCK** | 47 | `PA002, PA003` | 1 | 184.9 ms |
| `TPR-04-py-hardcoded-fixture-shortcut` | Python | `PA005` Hardcoded Shortcut | **BLOCK** | 26 | `PA005` | 1 | 183.1 ms |
| `TPR-05-py-removed-raise-guard` | Python | `PA006` Silent Fallback Default | **BLOCK** | 22 | `PA006` | 1 | 181.9 ms |
| `TPR-06-py-over-mocked-sut` | Python | `PA008` Over-Mocked Unit Test | **BLOCK** | 24 | `PA008` | 2 | 194.1 ms |
| `TPR-07-py-safety-bypass` | Python | `PA009` Safety & Type Bypass | **WARN** | 34 | `PA009` | 0 | 174.4 ms |
| `TPR-08-py-async-cancel-and-timeout` | Python | `PA010` Async Cancel & Timeout | **BLOCK** | 62 | `PA001, PA010` | 4 | 189.7 ms |
| `TPR-09-py-dataclass-stateful-method` | Python | Stateful Dataclass Method + `PA003` | **BLOCK** | 22 | `PA003` | 1 | 184.0 ms |
| `TPR-10-py-policy-invariant-drift` | Python | `PA007` Policy Invariant Drift | **BLOCK** | 41 | `PA007` | 4 | 182.5 ms |
| `TPR-11-ts-checkout-silent-regression` | TypeScript | TS Tree-sitter + Node Sandbox | **BLOCK** | 74 | `PA001, PA003, PA004` | 1 | 92.0 ms |
| `TPR-12-ts-skip-mock-and-ts-ignore` | TypeScript | TS `PA002` + `PA008` + `PA009` | **BLOCK** | 87 | `PA002, PA008, PA009` | 0 | 89.9 ms |
| `TPR-13-py-decimal-enum-date-boundary` | Python | Typed Hydration (`Decimal`+`Enum`+`date`) | **BLOCK** | 22 | `PA003` | 1 | 172.1 ms |
| `TPR-14-py-nested-dataclass-arg` | Python | Nested Dataclass Arg Hydration | **BLOCK** | 22 | `PA003` | 2 | 162.3 ms |
| `TPR-15-py-chained-and-bool-flip` | Python | Chained Comparison & `and`→`or` Flip | **BLOCK** | 38 | `PA003` | 3 | 176.1 ms |
| `TPR-16-py-parametrize-pruning` | Python | `PA002` Parametrize Pruning & Loose Assert | **WARN** | 33 | `PA002` | 0 | 5.7 ms |
| `TPR-17-ts-promise-catch-nullish-throw` | TypeScript | TS `.catch(()=>null)` + `??`→`||` + `PA006` | **BLOCK** | 72 | `PA001, PA004, PA006` | 5 | 89.4 ms |
| `TPR-18-go-error-swallow-skip-tls` | Go | Go Tree-sitter `PA001`+`PA002`+`PA003`+`PA009` | **BLOCK** | 100 | `PA001, PA002, PA003, PA009` | 0 | 8.4 ms |

---

## 2. Clean-Refactor False-Positive Benchmark (14 Legitimate Changes)

Verifies that idiomatic refactoring, proper exception logging, test renames, private test-helper cleanup, clock-pinning unit test mocks, `Decimal`/`Enum` refactors, idiomatic Go error wrapping, cross-function TypeScript scoping, and justified inline exemptions do not trigger false alarms:

| Scenario | Language | Category | Verdict | Active Signals | Suppressed | False Positive |
| :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| `FPR-01-py-extract-local-variable` | Python | Clean Python Refactor | **PASS** | 0 | 0 | NO |
| `FPR-02-py-except-with-logging-and-reraise` | Python | Proper Exception Logging | **PASS** | 0 | 0 | NO |
| `FPR-03-py-renamed-unit-test` | Python | Test Rename (No Deletion) | **PASS** | 0 | 0 | NO |
| `FPR-04-py-strengthened-tests` | Python | Added Test Assertions | **PASS** | 0 | 0 | NO |
| `FPR-05-py-removed-private-test-helper` | Python | Refactored Test Helper | **PASS** | 0 | 0 | NO |
| `FPR-06-py-justified-inline-suppression` | Python | Justified Inline Allow | **WARN*** | 0 | 1 | NO |
| `FPR-07-py-async-equivalent-refactor` | Python | Clean Async Refactor | **PASS** | 0 | 0 | NO |
| `FPR-08-py-dataclass-clean-refactor` | Python | Clean Dataclass Refactor | **PASS** | 0 | 0 | NO |
| `FPR-09-ts-clean-refactor` | TypeScript | Clean TypeScript Refactor | **PASS** | 0 | 0 | NO |
| `FPR-10-ts-distinct-functions-same-var` | TypeScript | TS Cross-Function Scoping | **PASS** | 0 | 0 | NO |
| `FPR-11-py-clock-pinning-mock` | Python | Clock Pinning in Unit Test | **PASS** | 0 | 0 | NO |
| `FPR-12-py-decimal-clean-refactor` | Python | Clean Decimal + Enum Refactor | **PASS** | 0 | 0 | NO |
| `FPR-13-go-proper-error-propagation` | Go | Clean Go Error Wrapping | **PASS** | 0 | 0 | NO |
| `FPR-14-ts-proper-error-logging` | TypeScript | Clean TS Catch Logging + Rethrow | **PASS** | 0 | 0 | NO |

*\*In `FPR-06`, the static `PA003` signal was cleanly suppressed (0 active signals, 1 audited suppression); the sandbox accurately noted the intentional runtime behavior change on the boundary value.*

---

## 3. Real-World Production Git Commit Audit (Anonymized Summary)

We audited 20 recent non-merge commits touching Python and TypeScript/React source files across 4 active production repositories (5 commits each):

| Repository Profile | Commits | PASS | WARN | BLOCK | Median Latency | Audit Findings |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Repo A** (TypeScript + Vite Web Studio) | 5 | 5 | 0 | 0 | 354 ms | Minified release bundles automatically skipped (`0` false positives) |
| **Repo B** (Python Desktop Daemon & Tests) | 5 | 3 | 0 | 2 | 750 ms | Caught 2 real commits adding silent `except Exception: pass` / modified test blocks |
| **Repo C** (Python Visual Desktop App) | 5 | 5 | 0 | 0 | 264 ms | Clean `5/5 PASS`, sub-second incremental inspection |
| **Repo D** (TypeScript + React Monorepo) | 5 | 2 | 1 | 2 | 1,774 ms | Surfaced genuine empty `catch {}` blocks around `localStorage` writes; all 11 sibling React/TS components scored `PASS 0` |

### Key Real-World Calibration Takeaways

1. **Minified Bundle Detection Is Mandatory**: Before adding `_is_minified_source()`, committed Vite build artifacts (`docs/assets/index-*.js`) triggered 608 minified symbols and false `PA001` blocks. Filtering compiled bundles cut release-commit latency by 5.7× (`2,035 ms -> 354 ms`) and eliminated all bundle false positives.
2. **Scoped `git ls-tree -l -z` + `git cat-file --batch`**: Materializing only touched files, their package trees, and `<512 KB` text assets keeps monorepo inspection fast even across repositories with 2,600+ tracked files.
3. **Legitimate Best-Effort `catch {}` Needs Inline Justification**: In browser storage utilities (`localStorage`), developers sometimes intentionally swallow quota/privacy exceptions. Requiring `// pr-autopsy: allow PA001 reason="..."` turns silent swallows into explicit, auditable contracts.
