"""PR-Autopsy v3.0 — Counterfactual PR interrogator catching AI silent regressions, cross-file contract breaks & reward hacks."""

from pr_autopsy.config import AutopsyConfig, load_config
from pr_autopsy.engine import inspect_directories, inspect_git_repo
from pr_autopsy.models import (
    AutopsyReport,
    BehaviorDiffCard,
    ChangedFunction,
    CheatSignal,
    CounterExample,
    DiffCoverageTelemetry,
    ExecutionDelta,
    ExecutionOutcome,
    SandboxTelemetry,
    SuppressedSignal,
)

__version__ = "3.0.0"

__all__ = [
    "__version__",
    "AutopsyConfig",
    "AutopsyReport",
    "BehaviorDiffCard",
    "ChangedFunction",
    "CheatSignal",
    "CounterExample",
    "DiffCoverageTelemetry",
    "ExecutionDelta",
    "ExecutionOutcome",
    "SandboxTelemetry",
    "SuppressedSignal",
    "inspect_directories",
    "inspect_git_repo",
    "load_config",
]
