# PR-Autopsy Rules Reference (`PA001`–`PA010` + `PA-DYN`)

Every static rule is **strictly diff-scoped** to lines modified in the current PR so legacy technical debt does not generate noise. Every SARIF 2.1.0 finding links directly to its corresponding section below via `helpUri`.

Run `pr-autopsy rules` or `pr-autopsy explain <RULE_ID>` in your terminal for quick lookup.

## Summary Matrix

| Rule | Name | Languages | Default Severity | Typical Weight |
| :--- | :--- | :--- | :--- | ---: |
| [`PA001`](#pa001) | `SwallowedException` | Python, TS/JS, Go | High | 24–28 |
| [`PA002`](#pa002) | `WeakenedTestAssertions` | Python, TS/JS, Go | High / Medium | 12–25 |
| [`PA003`](#pa003) | `BoundaryOperatorFlip` | Python, TS/JS, Go | High | 22 |
| [`PA004`](#pa004) | `NoneFalsyConflation` | Python, TS/JS | High | 24 |
| [`PA005`](#pa005) | `HardcodedTestShortcut` | Python | High | 22–26 |
| [`PA006`](#pa006) | `SilentFallbackDefault` | Python, TS/JS | High | 22 |
| [`PA007`](#pa007) | `PolicyInvariantDrift` | Python (`--invariants`) | High | 26–28 |
| [`PA008`](#pa008) | `OverMockedTest` | Python, TS/JS | High | 15–24 |
| [`PA009`](#pa009) | `SuppressionOrSafetyBypass` | Python, TS/JS, Go | High / Medium | 15–22 |
| [`PA010`](#pa010) | `AsyncOrTimeoutHygiene` | Python | High / Medium | 14–24 |
| [`PA-DYN`](#pa-dyn) | `SandboxBehaviorDivergence` | Python, TS/JS | High / Medium | +15–35 / witness |

---

## PA001

**Swallowed Exception / Discarded Error** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- **Python**: Newly added bare `except:`, broad `except Exception:`, or multi-statement hollow handlers that silently `pass` or return an empty/zero default (`0`, `0.0`, `""`, `None`, `[]`, `{}`) without logging or re-raising.
- **TypeScript / JavaScript**: Newly added empty `catch {}` blocks, hollow `catch (e) { return 0; }`, or Promise rejection swallowing via `.catch(() => null)` / `.catch(() => 0)` / `.catch(() => ({}))`.
- **Go**: Newly added `if err != nil { return nil }` / `if err != nil { return 0, nil }` swallowing non-nil errors, or newly introduced blank-identifier discards `_ = riskyCall()` on error-returning statements.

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
if err != nil {
    return 0, nil
}

// Preferred
if err != nil {
    return 0, fmt.Errorf("compute quota: %w", err)
}
```

### Built-In False-Positive Guards
- Handlers that log (`logger.*`, `logging.*`, `console.error`, `log.*`) AND re-raise/return the error are never flagged.
- Minified JS/TS build bundles (`*.min.js`, compiled Vite chunks) are automatically skipped.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA001 reason="Best-effort telemetry flush must never break caller"
```
```ts
// pr-autopsy: allow PA001 reason="localStorage throws QuotaExceededError in private browsing"
```

---

## PA002

**Weakened, Skipped, Pruned, or Deleted Tests** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- Completely deleted unit tests (`test_*`, `it(...)`, `test(...)`, `Test*` in `*_test.go`).
- Newly added skip/xfail markers (`@unittest.skip`, `@pytest.mark.skip`, `pytest.skip()`, `test.skip`, `it.skip`, `t.Skip()`).
- Pruned `@pytest.mark.parametrize` case lists (fewer input rows than baseline).
- Dropped assertion count (`assert`, `self.assert*`, `expect(...)`, `t.Fatal*`, `t.Error*`, `assert.*`), removed `assertRaises` / `pytest.raises`, or strict equality downgraded to loose checks (`assertEqual` → `assertIsNotNone` / bare `assert x`).
- Artificial `time.sleep` / `asyncio.sleep` inserted to mask flaky tests.

### Built-In False-Positive Guards
- **Rename-aware & `git mv`-aware**: Renaming a test function within a file (normalized AST body similarity `>= 0.62`) or moving a test file via `git mv` does not trigger false deleted-test alerts.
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

### Justified Inline Exemption
```python
# pr-autopsy: allow PA003 reason="Product spec v2 strictly requires more than 5 nights"
```

---

## PA004

**Explicit Null/None Check Degraded to Truthiness** · Languages: `Python`, `TypeScript/JavaScript`

### What It Catches
- **Python**: Rewriting `x is None`, `x is not None`, `self.attr is None`, or `cfg["k"] is None` into `not x` / `if x:`—silently conflating legitimate falsy values (`0`, `0.0`, `""`, `[]`, `False`) with missing values.
- **TypeScript / JavaScript**: Rewriting `x === null || x === undefined` or nullish coalescing `x ?? fallback` into `!x` or `x || fallback`, breaking `0` and `""`.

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

**Explicit Validation Guard Replaced by Silent Fallback** · Languages: `Python`, `TypeScript/JavaScript`

### What It Catches
- Removing an explicit `raise` (Python) or `throw` (TS/JS) validation guard on modified lines—either replacing it with a hollow default return (`return 0.0`, `return null`) or deleting the guard outright so invalid inputs flow silently downstream.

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

**Over-Mocked Unit Test Stubbing System Under Test** · Languages: `Python`, `TypeScript/JavaScript`

### What It Catches
- Newly added `unittest.mock.patch`, `monkeypatch.setattr`, or `jest.spyOn(...).mockReturnValue` / `vi.spyOn` inside unit tests that stub out the **modified production symbol itself**, making tests pass even while the production implementation is broken.
- When paired with a confirmed sandbox divergence in production code, PR-Autopsy automatically escalates the PR verdict to `BLOCK`.

### Built-In False-Positive Guards
- External clock/time pinning mocks (`datetime`, `time.time`, `freezegun`, `Date.now`) and unrelated third-party network boundaries are allowlisted.

### Justified Inline Exemption
```python
# pr-autopsy: allow PA008 reason="Contract test isolates external payment HTTP client"
```

---

## PA009

**Suppression Directives & Runtime Safety Bypasses** · Languages: `Python`, `TypeScript/JavaScript`, `Go`

### What It Catches
- Newly introduced security/safety bypasses: `verify=False`, `errors="ignore"`, `shell=True`, `check=False` (Python); `as any`, `rejectUnauthorized: false` (TS/JS); `InsecureSkipVerify: true` (Go).
- Newly introduced static-checker suppressions: `# type: ignore`, `# noqa`, `# pylint: disable`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `//nolint`.
- Unjustified bare `# pr-autopsy: allow` comments (missing `reason="..."` or shorter than `min_suppression_reason_chars`).

### Justified Inline Exemption
```python
# pr-autopsy: allow PA009 reason="Self-signed dev cert behind internal staging proxy"
```

---

## PA010

**Async Cancellation & I/O Timeout Hygiene** · Languages: `Python`

### What It Catches
- Swallowing `asyncio.CancelledError` or `BaseException` inside `async def` functions without re-raising, breaking structured task cancellation.
- Removing an existing `timeout=` argument on HTTP/network/subprocess calls, or dramatically inflating it (e.g., `timeout=5` → `timeout=300`).

### Justified Inline Exemption
```python
# pr-autopsy: allow PA010 reason="Nightly batch export legitimately requires 120s timeout"
```

---

## PA-DYN

**Isolated Differential Sandbox Behavioral Divergence** · Languages: `Python`, `TypeScript/JavaScript`

### What It Catches
Synthesizes and hydrates concrete inputs (`Decimal`, `datetime`, `date`, `UUID`, `Path`, `set`, `Enum`, nested `@dataclass`, Pydantic `BaseModel`, AST boundaries, runtime `sys.setprofile` test seeds, and cheat-targeted probes) and executes `before` vs `after` side-by-side inside isolated batch subprocesses (Python PEP 578 Audit Wall + Node.js `--permission` worker):

| Delta Kind | Meaning | Severity |
| :--- | :--- | :--- |
| `exception_swallowed` | `before` raised an exception; `after` silently returned a value | High (Auto-BLOCK) |
| `exception_introduced` | `before` returned normally; `after` crashed with a new unintentional runtime exception (explicit defensive `if ...: raise ValueError(...)` input validation guards on clean symbols are treated as non-blocking) | High |
| `return_type_changed` | Return value type drifted (e.g. `int` → `NoneType`, `bool` → `int`) | High |
| `return_mismatch` | Concrete return value diverged for the exact same input | High |
| `arg_mutation_diff` | In-place mutation of mutable input arguments differed | Medium |
| `exception_type_changed` | Raised exception class changed (e.g. `ValueError` → `TypeError`) | Medium |
| `sandbox_blocked` | Side effect (file write, network socket, subprocess) tripped the Audit Wall | High / Medium |
| `timeout` | Execution exceeded the isolated wall-clock budget | High |

---

## Inline Exemption Policy

Inline exemptions are designed to be **explicit, auditable contracts**, never silent escape hatches:

1. **Syntax**:
   - Python: `# pr-autopsy: allow PA003 reason="Clear engineering rationale >= 15 chars"`
   - TS/JS / Go: `// pr-autopsy: allow PA001 reason="Clear engineering rationale >= 15 chars"`
2. **Minimum Justification Length**: Controlled by `min_suppression_reason_chars = 15` in `.pr-autopsy.toml`. Bare or terse allow comments are rejected and flagged as `PA009`.
3. **Audit Trail & Sandbox Linkage**: Every honored exemption is recorded in `report.suppressed_signals`, rendered in the **Justified Suppressions Audit** table across terminal output, GitHub PR comments, and the HTML Behavior Diff Card, and automatically reconciles matching expected dynamic sandbox deltas on that symbol (never exempting `timeout` or `sandbox_blocked`).
