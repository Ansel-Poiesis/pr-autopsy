"""Domain data contracts for PR-Autopsy v3.0 (100% backward-compatible with v2.x)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["high", "medium", "low"]
Verdict = Literal["BLOCK", "WARN", "PASS"]
ChangeType = Literal["modified", "added", "deleted", "untouched_caller"]
Language = Literal["python", "typescript", "javascript", "go"]
GeneratorKind = Literal[
    "ast_boundary",
    "type_edge",
    "cheat_targeted",
    "test_seed",
    "runtime_seed",
    "policy_invariant",
    "greybox_mutation",
    "caller_seed",
    "llm",
]
OutcomeStatus = Literal["ok", "exception", "timeout", "sandbox_blocked", "worker_error"]
DeltaKind = Literal[
    "return_mismatch",
    "exception_swallowed",
    "exception_introduced",
    "exception_type_changed",
    "return_type_changed",
    "arg_mutation_diff",
    "state_mutation_diff",
    "effect_call_dropped",
    "effect_args_diverged",
    "effect_call_amplified",
    "return_schema_extended",
    "timeout",
    "sandbox_blocked",
    "worker_error",
    "identical",
]
VerificationStatus = Literal[
    "VERIFIED",
    "PARTIAL_COVERAGE",
    "UNVERIFIED_UNREACHED",
    "NOT_APPLICABLE",
]


class ParameterSpec(BaseModel):
    """Structured signature metadata for one callable parameter."""

    name: str
    annotation: str | None = None
    has_default: bool = False
    default_value: Any = None
    default_repr: str | None = None
    kind: Literal["posonly", "positional", "kwonly", "vararg", "varkw"] = "positional"


class FunctionSnapshot(BaseModel):
    """AST-derived snapshot of a function or method in one revision."""

    qualname: str
    name: str
    file_path: str
    start_line: int
    end_line: int
    source: str
    signature_text: str
    language: Language = "python"
    is_test: bool = False
    is_async: bool = False
    is_method: bool = False
    is_staticmethod: bool = False
    is_classmethod: bool = False
    is_property: bool = False
    is_nested: bool = False
    is_dataclass_method: bool = False
    decorators: list[str] = Field(default_factory=list)
    parameters: list[ParameterSpec] = Field(default_factory=list)
    class_init_params: list[ParameterSpec] = Field(default_factory=list)
    return_annotation: str | None = None


class ChangedFunction(BaseModel):
    """Paired before/after representation of a changed function, method, or test."""

    module_path: str
    qualname: str
    name: str
    change_type: ChangeType
    language: Language = "python"
    is_test: bool = False
    before: FunctionSnapshot | None = None
    after: FunctionSnapshot | None = None
    renamed_from: str | None = None
    unified_diff: str = ""
    changed_lines: list[int] = Field(default_factory=list)


class CheatSignal(BaseModel):
    """One deterministic static AST silent-lie or reward-hacking finding."""

    rule_id: str
    category: str
    severity: Severity
    weight: int
    file_path: str
    symbol: str
    line: int
    summary: str
    language: Language = "python"
    evidence_before: str = ""
    evidence_after: str = ""
    explanation: str = ""
    target_vars: list[str] = Field(default_factory=list)
    trigger_kwargs: dict[str, Any] = Field(default_factory=dict)


class SuppressedSignal(BaseModel):
    """Audit record for a CheatSignal suppressed by a justified inline comment or config."""

    rule_id: str
    file_path: str
    symbol: str
    line: int
    reason: str
    source: Literal["inline_comment", "config_disabled", "config_ignore_path"] = "inline_comment"


def format_value_expr(value: Any) -> str:
    """Format a Python/TS counterexample value (including typed sentinels) as clean code."""
    if isinstance(value, dict):
        if "__py__" in value:
            kind = value["__py__"]
            v = value.get("v")
            if kind == "decimal":
                return f"Decimal({v!r})"
            if kind == "datetime":
                return f"datetime.fromisoformat({v!r})"
            if kind == "date":
                return f"date.fromisoformat({v!r})"
            if kind == "uuid":
                return f"UUID({v!r})"
            if kind == "path":
                return f"Path({str(v).replace(chr(92), '/')!r})"
            if kind == "set":
                items = ", ".join(format_value_expr(x) for x in (v or []))
                return f"{{{items}}}" if items else "set()"
        if value.get("__js__") == "undefined":
            return "undefined"
        pairs = ", ".join(f"{k!r}: {format_value_expr(v)}" for k, v in value.items())
        return f"{{{pairs}}}"
    if isinstance(value, list):
        return "[" + ", ".join(format_value_expr(x) for x in value) + "]"
    return repr(value)


class CounterExample(BaseModel):
    """A concrete input synthesized to interrogate before-vs-after behavior."""

    case_id: str
    target_symbol: str
    before_symbol: str | None = None
    module_path: str
    language: Language = "python"
    args: list[Any] = Field(default_factory=list)
    kwargs: dict[str, Any] = Field(default_factory=dict)
    init_kwargs: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    generator: GeneratorKind = "ast_boundary"
    cassette: dict[str, Any] | None = None

    def format_call(self) -> str:
        parts = [format_value_expr(a) for a in self.args]
        parts.extend(f"{k}={format_value_expr(v)}" for k, v in self.kwargs.items())
        if self.init_kwargs and "." in self.target_symbol:
            cls_name, method_name = self.target_symbol.split(".", 1)
            init_parts = [f"{k}={format_value_expr(v)}" for k, v in self.init_kwargs.items()]
            return f"{cls_name}({', '.join(init_parts)}).{method_name}({', '.join(parts)})"
        return f"{self.target_symbol}({', '.join(parts)})"


class DiffCoverageTelemetry(BaseModel):
    """Per-symbol changed-line execution coverage measured in the isolated sandbox."""

    changed_lines_total: int = 0
    changed_lines_reached: int = 0
    unreached_changed_lines: list[int] = Field(default_factory=list)
    diff_reachability_pct: float = 0.0
    verification_status: VerificationStatus = "NOT_APPLICABLE"

    @property
    def pct(self) -> float:
        return self.diff_reachability_pct

    @property
    def covered_lines(self) -> int:
        return self.changed_lines_reached

    @property
    def total_changed_lines(self) -> int:
        return self.changed_lines_total

    @property
    def status(self) -> str:
        if self.verification_status == "VERIFIED":
            return "verified"
        if self.verification_status == "PARTIAL_COVERAGE":
            return "partial"
        if self.verification_status == "NOT_APPLICABLE":
            return "not_applicable"
        return "unverified"


class SandboxTelemetry(BaseModel):
    """Aggregate execution health, coverage, and degradation metrics across all sandbox runs."""

    effective_coverage_pct: float = 0.0
    worker_error_count: int = 0
    stub_dependency_hits: list[str] = Field(default_factory=list)
    degraded_reasons: list[str] = Field(default_factory=list)

    @property
    def pct(self) -> float:
        return self.effective_coverage_pct

    @property
    def worker_errors(self) -> int:
        return self.worker_error_count

    @property
    def status(self) -> str:
        if self.worker_error_count > 0 and self.effective_coverage_pct < 50.0:
            return "unverified"
        if self.effective_coverage_pct >= 70.0:
            return "verified"
        if self.effective_coverage_pct > 0.0:
            return "partial"
        return "unverified"


class ExecutionOutcome(BaseModel):
    """Result of executing one counterexample in an isolated subprocess."""

    status: OutcomeStatus
    return_repr: str | None = None
    return_type: str | None = None
    return_module: str | None = None
    target_class_module: str | None = None
    type_modules: dict[str, str] = Field(default_factory=dict)
    return_json: Any = None
    exception_type: str | None = None
    exception_message: str | None = None
    pre_args_repr: dict[str, str] = Field(default_factory=dict)
    post_args_repr: dict[str, str] = Field(default_factory=dict)
    pre_self_state: dict[str, Any] | None = None
    post_self_state: dict[str, Any] | None = None
    self_state_changed: bool = False
    state_mutation_diff: dict[str, dict[str, Any]] = Field(default_factory=dict)
    executed_lines: list[int] = Field(default_factory=list)
    effect_trace: list[dict[str, Any]] = Field(default_factory=list)
    stub_dependency_hit: bool = False
    stub_dependency_path: str | None = None
    error_kind: str | None = None
    hydrated_call_repr: str | None = None
    duration_ms: float = 0.0

    def display_short(self) -> str:
        if self.status == "ok":
            if self.return_type:
                return f"{self.return_repr} ({self.return_type})"
            return str(self.return_repr)
        if self.status == "exception":
            msg = f": {self.exception_message}" if self.exception_message else ""
            return f"raises {self.exception_type}{msg}"
        if self.status == "timeout":
            return f"TIMEOUT ({self.duration_ms:.0f} ms)"
        if self.status == "sandbox_blocked":
            return f"BLOCKED ({self.exception_message or 'side-effect'})"
        return f"WORKER_ERROR ({self.exception_message or 'execution error'})"


class ExecutionDelta(BaseModel):
    """Differential comparison of before-vs-after execution on one counterexample."""

    case_id: str
    target_symbol: str
    module_path: str
    language: Language = "python"
    inputs_repr: str
    args: list[Any] = Field(default_factory=list)
    kwargs: dict[str, Any] = Field(default_factory=dict)
    init_kwargs: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    generator: GeneratorKind
    before: ExecutionOutcome
    after: ExecutionOutcome
    diverged: bool
    delta_kind: DeltaKind
    severity: Severity
    headline: str
    # v3.0 optional fields (backward-compatible safe defaults)
    catch_strength: str | None = None
    catch_rationale: str = ""
    flaky: bool = False
    causal_params: list[str] = Field(default_factory=list)
    shrunk_inputs_repr: str | None = None
    effect_deltas: list[dict[str, Any]] = Field(default_factory=list)
    pre_self_state: dict[str, Any] | None = None
    post_self_state: dict[str, Any] | None = None
    return_module: str | None = None
    type_modules: dict[str, str] = Field(default_factory=dict)


class BehaviorDiffCard(BaseModel):
    """30-second condensed behavioral autopsy card for a single symbol."""

    symbol: str
    module_path: str
    language: Language = "python"
    is_test: bool = False
    change_type: ChangeType = "modified"
    risk_score: int = 0
    silent_lie_signals: list[CheatSignal] = Field(default_factory=list)
    divergent_deltas: list[ExecutionDelta] = Field(default_factory=list)
    total_cases_run: int = 0
    verdict: Verdict = "PASS"
    one_line_verdict: str = ""
    diff_excerpt: str = ""
    # v3.0 optional fields (backward-compatible safe defaults)
    blast_radius: Any = None
    diff_coverage: DiffCoverageTelemetry | None = None
    ghost_failures: list[Any] = Field(default_factory=list)
    paired_test_symbols: list[str] = Field(default_factory=list)


class AutopsyReport(BaseModel):
    """Complete PR-Autopsy report across all changed source files and symbols."""

    schema_version: str = "pr-autopsy.v2"
    target_name: str
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    before_ref: str
    after_ref: str
    total_files_scanned: int = 0
    languages_scanned: list[str] = Field(default_factory=list)
    changed_functions_count: int = 0
    silent_lie_score: int = 0
    verdict: Verdict = "PASS"
    executive_summary: str = ""
    cheat_signals: list[CheatSignal] = Field(default_factory=list)
    suppressed_signals: list[SuppressedSignal] = Field(default_factory=list)
    execution_deltas: list[ExecutionDelta] = Field(default_factory=list)
    cards: list[BehaviorDiffCard] = Field(default_factory=list)
    changed_functions: list[ChangedFunction] = Field(default_factory=list)
    runtime_seeds_harvested: int = 0
    llm_candidates_tested: int = 0
    llm_candidates_verified: int = 0
    # v3.0 optional fields (backward-compatible safe defaults)
    ghost_failures: list[Any] = Field(default_factory=list)
    sandbox_telemetry: SandboxTelemetry | None = None
    suppression_min_chars: int = 15
    pr_intent: str = "unknown"
    v3_summary: dict[str, Any] = Field(default_factory=dict)
    score_breakdown: str = ""
    synergy_flags: list[str] = Field(default_factory=list)
