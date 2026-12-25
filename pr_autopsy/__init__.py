"""PR-Autopsy v2.3 — Counterfactual PR interrogator catching AI silent regressions & reward hacks."""

from pr_autopsy.config import AutopsyConfig, load_config
from pr_autopsy.engine import inspect_directories, inspect_git_repo
from pr_autopsy.models import (
    AutopsyReport,
    BehaviorDiffCard,
    ChangedFunction,
    CheatSignal,
    CounterExample,
    ExecutionDelta,
    ExecutionOutcome,
    SuppressedSignal,
)

__version__ = "2.3.0"

__all__ = [
    "__version__",
    "AutopsyConfig",
    "AutopsyReport",
    "BehaviorDiffCard",
    "ChangedFunction",
    "CheatSignal",
    "CounterExample",
    "ExecutionDelta",
    "ExecutionOutcome",
    "SuppressedSignal",
    "inspect_directories",
    "inspect_git_repo",
    "load_config",
]
