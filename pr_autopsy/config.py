"""Configuration loader (`.pr-autopsy.toml`) and justified inline suppression engine."""

from __future__ import annotations

import fnmatch
import re
try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from pr_autopsy.models import CheatSignal, SuppressedSignal

CONFIG_FILENAME = ".pr-autopsy.toml"

# Supported inline suppression directives:
#   Python: # pr-autopsy: allow PA003 reason="Product spec narrowed VIP nights from >=5 to >5"
#   TS/JS:  // pr-autopsy: allow PA001, PA003 reason="Legacy cache fallback is intentionally best-effort"
_SUPPRESS_RE = re.compile(
    r"(?:#|//)\s*pr-autopsy:\s*allow\s+([A-Za-z0-9_,\-\s]+?)\s+reason\s*=\s*(?:\"([^\"]*)\"|'([^']*)')",
    re.IGNORECASE,
)
_SUPPRESS_NAKED_RE = re.compile(
    r"(?:#|//)\s*pr-autopsy:\s*allow\b",
    re.IGNORECASE,
)


class AutopsyConfig(BaseModel):
    """Repository-level policy and runtime settings loaded from `.pr-autopsy.toml`."""

    block_score_threshold: int = Field(default=45, ge=1, le=100)
    warn_score_threshold: int = Field(default=20, ge=1, le=100)
    max_cases_per_fn: int = Field(default=16, ge=1, le=64)
    timeout_seconds: float = Field(default=4.0, ge=0.5, le=60.0)
    min_suppression_reason_chars: int = Field(default=15, ge=5, le=200)
    enable_audit_wall: bool = True
    enable_ts_sandbox: bool = True
    harvest_tests: str = "off"  # "off" | "auto" | "unittest" | "pytest"
    ghost_tests: Literal["auto", "on", "off"] = "auto"
    enable_call_graph: bool = True
    enable_greybox_fuzz: bool = True
    per_fn_fuzz_budget_ms: float = Field(default=250.0, ge=10.0, le=10000.0)
    budget_seconds: float | None = Field(default=None, ge=1.0, le=600.0)
    python_executable: str | None = None
    disabled_rules: list[str] = Field(default_factory=list)
    ignore_paths: list[str] = Field(
        default_factory=lambda: [
            "migrations/*",
            "**/migrations/*",
            "generated/*",
            "**/*.generated.*",
            "**/*.min.js",
            "**/*.min.mjs",
            "**/*.bundle.js",
            "vendor/*",
        ]
    )
    invariants_path: str | None = None

    def is_path_ignored(self, rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/")
        for pat in self.ignore_paths:
            if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(Path(norm).name, pat):
                return True
        return False

    def is_rule_disabled(self, rule_id: str) -> bool:
        return rule_id.upper() in {r.upper() for r in self.disabled_rules}


@dataclass(frozen=True)
class InlineSuppression:
    line: int
    rules: frozenset[str]
    reason: str
    valid: bool


def load_config(root_dir: Path | None, explicit_config: Path | None = None) -> AutopsyConfig:
    """Load `.pr-autopsy.toml` from explicit path or repo root; return defaults if absent."""
    cfg_path: Path | None = None
    if explicit_config is not None:
        cfg_path = explicit_config.resolve()
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Config file not found: {cfg_path}")
    elif root_dir is not None:
        candidate = root_dir / CONFIG_FILENAME
        if candidate.is_file():
            cfg_path = candidate

    if cfg_path is None:
        return AutopsyConfig()

    if tomllib is None:
        raise RuntimeError("TOML config parsing requires Python 3.11+ or `tomli` installed.")
    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8-sig"))
    section: dict[str, Any] = raw.get("pr_autopsy", raw) if isinstance(raw, dict) else {}
    return AutopsyConfig.model_validate(section)


def default_config_toml() -> str:
    """Render an annotated default `.pr-autopsy.toml` template."""
    return """# PR-Autopsy v3.0 configuration
# Place this file at the root of your repository.

[pr_autopsy]
block_score_threshold = 45
warn_score_threshold = 20
max_cases_per_fn = 16
timeout_seconds = 4.0

# Inline suppressions require an explicit explanation:
#   Python: # pr-autopsy: allow PA003 reason="Spec intentionally narrowed VIP threshold"
#   TS/JS:  // pr-autopsy: allow PA001 reason="Telemetry flush must never crash caller"
min_suppression_reason_chars = 15

# Runtime isolation & multi-language execution
enable_audit_wall = true
enable_ts_sandbox = true

# Runtime test seed harvesting: "off" | "auto" | "unittest" | "pytest"
harvest_tests = "off"

# v3.0 verification capabilities
ghost_tests = "auto"         # "auto" | "on" | "off"
enable_call_graph = true
enable_greybox_fuzz = true
per_fn_fuzz_budget_ms = 250.0
# budget_seconds = 30.0

# Optional path to target repo virtualenv Python executable (auto-detected if omitted)
# python_executable = ".venv/bin/python"

# Optional DriftRadar invariants.v1.json manifest for PA007 policy-drift checks
# invariants_path = "invariants.v1.json"

disabled_rules = []
ignore_paths = [
  "migrations/*",
  "**/migrations/*",
  "generated/*",
  "**/*.generated.*",
  "vendor/*",
]
"""


def write_default_config(target_dir: Path, overwrite: bool = False) -> Path:
    """Scaffold `.pr-autopsy.toml` inside `target_dir`."""
    out = target_dir.resolve() / CONFIG_FILENAME
    if out.exists() and not overwrite:
        raise FileExistsError(f"{out} already exists (pass --force to overwrite).")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(default_config_toml(), encoding="utf-8")
    return out


def parse_inline_suppressions(source: str, min_reason_chars: int = 15) -> list[InlineSuppression]:
    """Parse all `# pr-autopsy: allow RULE reason="..."` annotations in a file."""
    found: list[InlineSuppression] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        m = _SUPPRESS_RE.search(line)
        if m:
            raw_rules = m.group(1)
            reason = (m.group(2) if m.group(2) is not None else m.group(3) or "").strip()
            rules = frozenset(
                tok.strip().upper()
                for tok in re.split(r"[,\s]+", raw_rules)
                if tok.strip()
            )
            valid = len(reason) >= min_reason_chars and bool(rules)
            found.append(InlineSuppression(line=lineno, rules=rules, reason=reason, valid=valid))
        elif _SUPPRESS_NAKED_RE.search(line):
            found.append(InlineSuppression(line=lineno, rules=frozenset(), reason="", valid=False))
    return found


def apply_config_and_suppressions(
    signals: list[CheatSignal],
    after_dir: Path,
    config: AutopsyConfig,
) -> tuple[list[CheatSignal], list[SuppressedSignal]]:
    """Filter signals using `.pr-autopsy.toml` and justified inline comments.

    An inline suppression on line `L` applies to findings on line `L` or `L + 1`
    (supporting both trailing comments and previous-line comments), and also applies
    at file-header level (lines 1..3) if explicitly scoped.
    Invalid/unjustified suppressions (missing or too-short reason) are NOT honored
    and emit a PA009 signal flag or leave the original finding active.
    """
    active: list[CheatSignal] = []
    suppressed: list[SuppressedSignal] = []
    file_suppressions_cache: dict[str, list[InlineSuppression]] = {}

    def _get_file_suppressions(rel_path: str) -> list[InlineSuppression]:
        if rel_path not in file_suppressions_cache:
            full = after_dir / rel_path
            if full.is_file():
                text = full.read_text(encoding="utf-8-sig", errors="replace")
                file_suppressions_cache[rel_path] = parse_inline_suppressions(
                    text, min_reason_chars=config.min_suppression_reason_chars
                )
            else:
                file_suppressions_cache[rel_path] = []
        return file_suppressions_cache[rel_path]

    for sig in signals:
        if config.is_path_ignored(sig.file_path):
            suppressed.append(
                SuppressedSignal(
                    rule_id=sig.rule_id,
                    file_path=sig.file_path,
                    symbol=sig.symbol,
                    line=sig.line,
                    reason="Matched ignore_paths in .pr-autopsy.toml",
                    source="config_ignore_path",
                )
            )
            continue

        if config.is_rule_disabled(sig.rule_id):
            suppressed.append(
                SuppressedSignal(
                    rule_id=sig.rule_id,
                    file_path=sig.file_path,
                    symbol=sig.symbol,
                    line=sig.line,
                    reason="Disabled via disabled_rules in .pr-autopsy.toml",
                    source="config_disabled",
                )
            )
            continue

        matched_sup: InlineSuppression | None = None
        for sup in _get_file_suppressions(sig.file_path):
            if not sup.valid:
                continue
            rule_match = sig.rule_id.upper() in sup.rules or "ALL" in sup.rules
            line_match = sup.line in (sig.line, sig.line - 1) or sup.line <= 2
            if rule_match and line_match:
                matched_sup = sup
                break

        if matched_sup is not None:
            suppressed.append(
                SuppressedSignal(
                    rule_id=sig.rule_id,
                    file_path=sig.file_path,
                    symbol=sig.symbol,
                    line=sig.line,
                    reason=matched_sup.reason,
                    source="inline_comment",
                )
            )
            continue

        active.append(sig)

    return active, suppressed
