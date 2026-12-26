# PR-Autopsy Rules Reference (`PA001`–`PA011` + `PA-DYN`)

Every static rule is **strictly diff-scoped** to lines modified in the current PR (except `PA011`, which intentionally inspects untouched cross-file callers impacted by the PR's changed symbols) so historical debt does not generate noise. Every SARIF 2.1.0 finding links directly to its corresponding section below via `helpUri`.

Run `pr-autopsy rules` or `pr-autopsy explain <RULE_ID>` in your terminal for quick lookup.

## Summary Matrix

| Rule | Name | Languages | Default Severity | Typical Weight |
| :--- | :--- | :--- | :--- | ---: |
| [`PA001`](#pa001) | `SwallowedException` | Python, TS/JS, Go | High | 24–28 |
| [`PA002`](#pa002) | `WeakenedTestAssertions` | Python, TS/JS, Go | High / Medium | 12–25 |
| [`PA003`](#pa003) | `BoundaryOperatorFlip` | Python, TS/JS, Go | High | 22 |
| [`PA004`](#pa004) | `NoneFalsyConflation` | Python, TS/JS, Go | High | 24 |
| [`PA005`](#pa005) | `HardcodedTestShortcut` | Python | High | 22–26 |
| [`PA006`](#pa006) | `SilentFallbackDefault` | Python, TS/JS, Go | High | 22 |
| [`PA007`](#pa007) | `PolicyInvariantDrift` | Python (`--invariants`) | High | 26–28 |
| [`PA008`](#pa008) | `OverMockedTest` | Python, TS/JS, Go | High | 15–24 |
| [`PA009`](#pa009) | `SuppressionOrSafetyBypass` | Python, TS/JS, Go | High / Medium | 15–22 |
| [`PA010`](#pa010) | `AsyncOrTimeoutHygiene` | Python, Go | High / Medium | 14–24 |
| [`PA011`](#pa011) | `CrossFileContractBreak` | Python, TS/JS, Go | High | 24–28 |
| [`PA-DYN`](#pa-dyn) | `SandboxBehaviorDivergence` | Python, TS/JS | High / Medium | +15–35 / witness |

---

## PA001

**Swallowed Exception / Discarded Error / Panic Swallow** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- **Python**: Newly added bare `except:`, broad `except Exception:`, or multi-statement hollow handlers that silently `pass` or return an empty/zero default (`0`, `0.0`, `""`, `None`, `[]`, `{}`) without logging or re-raising. Scoped accurately to inner functions (`<locals>`) without double-counting outer functions.
- **TypeScript / JavaScript**: Newly added empty `catch {}` blocks, hollow `catch (e) { return 0; }`, or Promise rejection swallowing via `.catch(() => null)` / `.catch(() => 0)` / `.catch(() => ({}))` / `.catch(() => ({} as T))` / `.catch(() => void 0)` (unwrapping parentheses and TS type casts).
- **Go**:
  - Newly added `if err != nil` (including custom `*Err` variables like `parseErr`, `txErr`) returning hollow values (`nil`, `0`, `""`, empty struct/slice/map) or silently executing loop `continue`.
  - Newly introduced blank-identifier discards `_ = riskyCall()` on error-returning statements.
  - Unhandled error drops inside `defer` resource calls (`Close`, `Flush`, `Sync`, `Commit`, `Rollback`, `Shutdown`, `Write`).
  - Newly added `defer func() { ... recover() ... }()` that catches and silently swallows panics without re-panicking or setting an explicit error return.

### Suspicious vs Preferred

```python
# Suspicious (PA001)
try:
    return total_amount / headcount
except Exception:
    return 0.0

# Preferred
try:
    return total_amount / headcount
except ZeroDivisionError:
    logger.warning("headcount must be positive")
    raise
```

```go
// Suspicious (PA001)
defer func() {
    _ = recover() // silently swallows panic!
}()

// Preferred
if err != nil {
    return 0, fmt.Errorf("compute quota: %w", err)
}
```

### Built-In False-Positive Guards
- Handlers that log (`logger.*`, `logging.*`, `console.error`, `log.*`, `slog.*`, `zap.*`) AND re-raise/return the error are never flagged.
- Narrow Python EAFP parsing guards (`ValueError`, `TypeError`, `KeyError`, `OverflowError`, `json.JSONDecodeError`, etc.) returning `None` or clean parsed fallbacks are exempted.
- Benign Go print/unset discards (`fmt.Print*`, `fmt.Fprint*`, `os.Unsetenv`) and minified JS/TS bundles are automatically skipped.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA001 reason="Best-effort telemetry flush must never break caller"
```
```ts
// pr-autopsy: allow PA001 -- localStorage throws QuotaExceededError in private browsing
```

---

## PA002

**Weakened, Skipped, Pruned, or Deleted Tests** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- Completely deleted unit tests (`test_*`, `it(...)`, `test(...)`, `Test*` in `*_test.go`).
- Newly added skip/xfail markers (`@unittest.skip`, `@pytest.mark.skip`, `pytest.skip()`, `test.skip`, `it.skip`, `t.Skip`, `t.Skipf`, `t.SkipNow`).
- Pruned `@pytest.mark.parametrize` case lists (fewer input rows than baseline).
- **Go table-driven & subtest shrinkage**: reduced case counts in table-driven test slices/maps or fewer `t.Run(...)` subtests compared to baseline.
- Dropped assertion count (`assert`, `self.assert*`, `expect(...)`, `t.Fatal*`, `t.Error*`, `assert.*`), removed `assertRaises` / `pytest.raises`, or strict equality downgraded to loose checks (`assertEqual` → `assertIsNotNone`, `assert.Equal` → `assert.NotNil`).
- Artificial `time.sleep` / `asyncio.sleep` inserted to mask flaky tests.

### Built-In False-Positive Guards
- **Rename-aware & `git mv`-aware**: Renaming a test function within a file (Python/TS/Go normalized AST similarity) or moving a test file via `git mv` does not trigger false deleted-test alerts.
- **Private helper aware**: Deleting or refactoring test helpers (`setUp`, `tearDown`, `_make_fixture`) is excluded.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA002 reason="Legacy v1 endpoint removed after deprecation window"
```

---

## PA003

**Boundary or Boolean Operator Flip** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- Function-scoped comparison operator mutations on matching expressions: `>=` ↔ `>`, `<=` ↔ `<`, `==` ↔ `!=`, `is` ↔ `is not`, `in` ↔ `not in`.
- Chained comparison mutations in Python (e.g., `0 <= x <= 10` → `0 < x <= 10`).
- Boolean logic inversions (`and` ↔ `or` in Python; `&&` ↔ `||` in TS/JS and Go).

### Suspicious vs Preferred

```python
# Suspicious (PA003): off-by-one boundary silently rejects nights == 5
return nights > 5 and tier_score >= 80   # was: nights >= 5

# Preferred
return nights >= 5 and tier_score >= 80
```

### Built-In False-Positive Guards
- Scoped per function/method AST so identical variable names in two unrelated functions never collide.
- Go De Morgan guard-inversion and mutually exclusive branch denoising prevents false alarms on equivalent refactors.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires more than 5 nights"
```

---

## PA004

**Explicit Null/None/Comma-OK Check Degraded to Truthiness or Zero-Value** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- **Python**: Rewriting `x is None`, `x is not None`, `self.attr is None`, or `cfg["k"] is None` into `not x` / `if x:`—silently conflating legitimate falsy values (`0`, `0.0`, `""`, `[]`, `False`) with missing values.
- **TypeScript / JavaScript**: Rewriting `x === null || x === undefined` or nullish coalescing `x ?? fallback` into `!x` or `x || fallback`, breaking `0` and `""`.
- **Go**: Degrading map/type-assertion comma-ok checks (`v, ok := m[k]; if !ok`) into zero-value checks (`if m[k] == 0`), deleting `== nil` guards, or conflating `s == nil` with `len(s) == 0`.

### Suspicious vs Preferred

```python
# Suspicious (PA004): meal_days=0 is treated as None and billed for all days!
effective_days = days if not meal_days else meal_days

# Preferred
effective_days = days if meal_days is None else meal_days
```

### Justified Inline Exemption
```python
# pr-autopsy: allow PA004 reason="Zero and None intentionally both fall back to default"
```

---

## PA005

**Hardcoded Test-Fixture Shortcut** · Languages: `Python`

### What It Catches
- Newly added conditional branches matching suspicious magic literals (`if region == "CD-TEST-99": return 0.06` or `if sku in ("TEST-1", "TEST-2"): return 0`)—especially when those literals also appear in the repository's unit tests.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA005 reason="Permanent statutory tax-exempt jurisdiction code"
```

---

## PA006

**Explicit Validation Guard Replaced by Silent Fallback** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- Removing an explicit `raise` (Python), `throw` (TS/JS), or `errors.New` / `fmt.Errorf` / `Err*` sentinel error return (Go) on modified lines—either replacing it with a hollow default return (`return 0.0`, `return null`, `return 0, nil`) or deleting the guard outright so invalid inputs flow silently downstream.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA006 reason="API v2 spec clamps negative totals to 0.0 per RFC-42"
```

---

## PA007

**Policy Invariant Drift (DriftRadar Bridge)** · Languages: `Python` (`--invariants invariants.v1.json`)

### What It Catches
- Modified constants, thresholds, or guard clauses in code that contradict authoritative business/compliance invariants declared in a DriftRadar `invariants.v1.json` manifest.
- Automatically synthesizes policy-targeted witness inputs inside the differential sandbox to prove runtime breach.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA007 reason="Policy amendment approved in compliance ticket FIN-412"
```

---

## PA008

**Over-Mocked Unit Test Stubbing System Under Test** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- **Python / TS/JS**: Newly added `unittest.mock.patch`, `monkeypatch.setattr`, or `jest.spyOn(...).mockReturnValue` / `vi.spyOn` inside unit tests that stub out the **modified production symbol itself**, making tests pass even while the production implementation is broken.
- **Go**: Newly added `gomock` / `testify/mock` expectations (`EXPECT()`, `.On(...).Return(...)`) or package-level function-variable stubbing inside `*_test.go` targeting modified production logic.
- When paired with a confirmed sandbox divergence in production code, PR-Autopsy automatically escalates the PR verdict to `BLOCK`.

### Built-In False-Positive Guards
- External clock/time/random/env/HTTP pinning mocks (`datetime`, `time.time`, `freezegun`, `Date.now`, Go `clock`/`now`/`httpClient`) are allowlisted.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA008 reason="Contract test isolates external payment HTTP client"
```

---

## PA009

**Suppression Directives & Runtime Safety Bypasses** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- Newly introduced security/safety bypasses: `verify=False`, `errors="ignore"`, `shell=True`, `check=False` (Python); `as any`, `rejectUnauthorized: false` (TS/JS); `InsecureSkipVerify: true` AST keyed elements (Go).
- Newly introduced static-checker suppressions: `# type: ignore`, `# noqa`, `# pylint: disable`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, and AST-anchored `//nolint` comment directives in Go (zero false positives on string literals).
- Unjustified bare `# pr-autopsy: allow` comments (missing justification or shorter than `min_suppression_reason_chars`).

### Justified Inline Exemption
```python
# pr-autopsy: allow PA009 reason="Self-signed dev cert behind internal staging proxy"
```

---

## PA010

**Async Cancellation, Context Propagation & I/O Timeout Hygiene** · Languages: `Python`, `Go`

### What It Catches
- **Python**: Swallowing `asyncio.CancelledError` or `BaseException` inside `async def` functions without re-raising, or removing/drastically inflating I/O `timeout=` arguments (e.g., `timeout=5` → `timeout=300`, flagged as high severity).
- **Go**: Swallowing `context.Canceled` or `context.DeadlineExceeded`, breaking caller cancellation propagation by replacing `ctx` with `context.Background()` / `context.TODO()`, or removing/inflating Go `time.Duration` / `context.WithTimeout` deadlines.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA010 reason="Nightly batch export legitimately requires 120s timeout"
```

---

## PA011

**Cross-File Contract Break on Untouched Callers** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
Fuses the zero-build cross-file semantic call graph (`call_graph.py`) with static signature analysis and dynamic sandbox witnesses to flag **untouched callers in other files** whose consumption contract is broken by the PR:
- **Static signature breaks**: Adding a required parameter, removing/renaming a keyword parameter, or narrowing arity when an untouched caller still invokes the old signature.
- **Dynamic-static return/nullability breaks**: Callee begins returning `None`/`null`/`undefined` or mutates return type while an untouched caller consumes the result without a guard (e.g., `acct['balance']`, `res.attr`, arithmetic `+`, tuple unpacking `a, b = res`, or iteration).
- **Uncaught exception breaks**: Callee introduces a new exception type not caught by the caller's enclosing `try/except` / `try/catch`.

### Suspicious vs Preferred

```python
# accounts.py (modified in PR)
def find_account(records: dict, user_id: str):
    if user_id not in records:
        return None            # Previously raised KeyError or always returned dict
    return records[user_id]

# checkout_api.py (UNTOUCHED by PR -> flagged with PA011 at checkout_api.py:5!)
def charge_balance(records: dict, user_id: str) -> float:
    acct = find_account(records, user_id)
    return float(acct["balance"])  # TypeError: 'NoneType' object is not subscriptable
```

### SARIF & Report Behavior
- SARIF 2.1.0 locations point directly to the impacted untouched caller (`caller_file:call_line`).
- Untouched callers surface in Behavior Diff Card v3.0 with an `Untouched Caller` + `Cross-file PA011` badge and interactive Blast Radius SVG linkage.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA011 reason="All downstream callers updated in coordinated migration"
```

---

## PA-DYN

**Isolated Differential Sandbox Behavioral, State & Side-Effect Divergence** · Languages: `Python`, `TypeScript/JavaScript`

### What It Catches
Synthesizes and hydrates concrete inputs (4-layer penetration: coupled arithmetic/schema/regex probes, typed sentinels for `Decimal`/`datetime`/`date`/`UUID`/`Path`/`Enum`/`@dataclass`/Pydantic `BaseModel`, caller seeds, runtime `sys.setprofile` seeds + 1-Hop `HermeticCassette` recordings, and Stage-2 Korel branch-distance micro-greybox mutations) and executes `before` vs `after` side-by-side in hardened subprocesses (Python PEP 578 + Node.js `--permission` & `registerHooks`) with a 2× flake guard and counterexample shrinking:

| Delta Kind | Meaning | Severity |
| :--- | :--- | :--- |
| `exception_swallowed` | `before` raised an exception; `after` silently returned a value | High (Auto-BLOCK) |
| `effect_call_dropped` | 1-Hop `CassetteProxy` proved a baseline side-effect call (e.g., `self.audit.record`, `db.write`) was dropped or reduced even if return value stayed identical | High |
| `effect_args_diverged` | 1-Hop side-effect call arguments drifted between `before` and `after` | High |
| `exception_introduced` | `before` returned normally; `after` crashed with a new unintentional runtime exception | High |
| `return_type_changed` | Return value type drifted (e.g. `int` → `NoneType`, `bool` → `int`) | High |
| `state_mutation_diff` | Instance `self.*` / `this.*` post-call state diverged (even when method returns `None`/`void`) | High |
| `return_mismatch` | Concrete return value diverged for the exact same input | High |
| `effect_call_amplified` | 1-Hop side-effect call count increased unexpectedly (e.g., 1 → 3 calls) | Medium |
| `arg_mutation_diff` | In-place mutation of mutable input arguments differed | Medium |
| `exception_type_changed` | Raised exception class changed (e.g. `ValueError` → `TypeError`) | Medium |
| `sandbox_blocked` | Newly introduced side effect (file write, network socket, subprocess) tripped the Audit Wall | High / Low |
| `timeout` | Execution exceeded the isolated wall-clock budget | High |

---

## Inline Exemption Policy

Inline exemptions are designed to be **explicit, auditable contracts**, never silent escape hatches:

1. **Dual Syntax (both supported across Python, TS/JS, and Go)**:
   - Quoted `reason="..."` / `reason='...'`:
     - Python: `# pr-autopsy: allow PA003 reason="Clear engineering rationale >= 15 chars"`
     - TS/JS / Go: `// pr-autopsy: allow PA001 reason="Clear engineering rationale >= 15 chars"`
   - Double-dash `-- <reason>`:
     - Python: `# pr-autopsy: allow PA001 -- Legacy telemetry ratio intentionally defaults to zero`
     - TS/JS / Go: `// pr-autopsy: allow PA001 -- Best-effort localStorage write in private mode`
2. **Minimum Justification Length**: Controlled dynamically by `min_suppression_reason_chars = 15` in `.pr-autopsy.toml`. Bare or overly terse allow comments (in either syntax) are rejected and flagged as `PA009`.
3. **Audit Trail & Sandbox Linkage**: Every honored exemption is recorded in `report.suppressed_signals`, rendered in the **Justified Suppressions Audit** table across terminal output, GitHub PR comments, and Behavior Diff Card v3.0, and automatically reconciles matching expected dynamic sandbox deltas on that symbol (including valid `PA001` exemptions; never exempting `timeout` or `sandbox_blocked`).
