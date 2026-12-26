"""Shared secret redaction and host-path sanitization for PR-Autopsy v3.0.

Zero external dependencies. Used across sandbox workers, ghost test runner,
engine serialization, HTML/SARIF/PR-Comment exporters, and regression test
generators so credentials and local machine paths never leak into artifacts.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"

# Key names that hold secret values (carefully avoiding benign metrics like
# token_count, max_tokens, password_min_len, has_auth).
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|_|-)(?:"
    r"password|passwd|pwd|passphrase|"
    r"secret|api_?key|access_?key|private_?key|signing_?key|encryption_?key|"
    r"access_?token|refresh_?token|auth_?token|bearer_?token|id_?token|session_?token|csrf_?token|token|"
    r"credential|credentials|auth_?header|authorization|bearer|"
    r"cookie|session_?id|dsn|connection_?string|conn_?str"
    r")(?:$|_|-)"
)
_NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?i)(?:_count|_len|_length|_size|_limit|_max|_min|_budget|_used|_expired|_valid|_present|_enabled|_required|_type|_format|_scheme|_name|_id|_header_name)$"
)
_NON_SECRET_KEY_PREFIX_RE = re.compile(r"(?i)^(?:has_|is_|max_|min_|num_|count_)")

# High-confidence secret value patterns (independent of key name).
_OPENAI_LIKE_RE = re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")
_ANTHROPIC_RE = re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")
_BEARER_TOKEN_RE = re.compile(
    r"(?i)\b(Bearer\s+)([A-Za-z0-9\-_=]{12,}(?:\.[A-Za-z0-9\-_=]+){0,2})\b"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{6,}\b"
)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_URL_CREDS_RE = re.compile(r"(://[^/\s:@]{1,64}:)([^/\s@]{3,})(@)")

# Key=value / JSON / Python repr assignments carrying sensitive strings.
_KV_QUOTED_RE = re.compile(
    r"(?i)(['\"]?\b(?:password|passwd|pwd|passphrase|secret|secret_key|client_secret|"
    r"api_?key|access_?key|private_?key|access_?token|refresh_?token|auth_?token|"
    r"auth_?header|authorization|credential)\b['\"]?\s*[:=]\s*)"
    r"(['\"])((?:\\.|(?!\2).){3,})\2"
)
_KV_UNQUOTED_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|api_?key|secret_key|access_?token|auth_?token)\s*=\s*)"
    r"([^\s,'\")\]\}]{4,})"
)

_BENIGN_LITERAL_VALUES = frozenset({
    "true",
    "false",
    "none",
    "null",
    "undefined",
    "redacted",
    "[redacted]",
    "[redacted_secret]",
    "[redacted_token]",
    "***",
    "placeholder",
    "example",
})

# Host path patterns (Windows & POSIX) and ghost temporary directories.
_GHOST_DIR_WIN_RE = re.compile(
    r"(?i)[A-Za-z]:[\\/][^\s\"'<>|]*?pr_autopsy_ghost_[^\\/\s\"'<>|]+(?:[\\/]ghost_snapshot)?[\\/]"
)
_GHOST_DIR_POSIX_RE = re.compile(
    r"/[^\s\"'<>|]*?pr_autopsy_ghost_[^/\s\"'<>|]+(?:/ghost_snapshot)?/"
)
_WIN_USER_HOME_RE = re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\/\s\"'<>|]+\\")
_WIN_USER_HOME_SLASH_RE = re.compile(r"(?i)[A-Za-z]:/Users/[^/\s\"'<>|]+/")
_POSIX_USER_HOME_RE = re.compile(r"/(?:Users|home)/[^/\s\"'<>|]+/")
_PY_STDLIB_PREFIX_RE = re.compile(
    r"(?i)(?:<HOME>[\\/]|[A-Za-z]:[\\/][^\s\"'<>|]*?)(?:AppData[\\/]Roaming[\\/]uv[\\/]python[\\/][^\\/\s\"'<>|]+[\\/]|[^\s\"'<>|]*?venv[\\/])Lib[\\/]"
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a dict key, parameter name, or attribute likely stores a secret."""
    if not key or not isinstance(key, str):
        return False
    clean = key.strip()
    if _NON_SECRET_KEY_SUFFIX_RE.search(clean) or _NON_SECRET_KEY_PREFIX_RE.search(clean):
        return False
    return bool(_SENSITIVE_KEY_RE.search(clean))


def collect_secret_strings(
    obj: Any,
    key_hint: str = "",
    *,
    min_len: int = 6,
    _depth: int = 0,
    _out: Optional[set[str]] = None,
) -> set[str]:
    """Collect concrete secret string literals from sensitive keys/attrs for downstream scrubbing."""
    out = _out if _out is not None else set()
    if _depth > 5:
        return out
    if isinstance(obj, str):
        stripped = obj.strip()
        if (
            is_sensitive_key(key_hint)
            and len(stripped) >= min_len
            and stripped.lower() not in _BENIGN_LITERAL_VALUES
        ):
            out.add(obj)
            if stripped != obj:
                out.add(stripped)
            # Also collect bearer payload token if prefixed with "Bearer "
            if stripped.lower().startswith("bearer ") and len(stripped) > 14:
                out.add(stripped[7:].strip())
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            collect_secret_strings(v, str(k), min_len=min_len, _depth=_depth + 1, _out=out)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            collect_secret_strings(item, key_hint, min_len=min_len, _depth=_depth + 1, _out=out)
    return out


def _replace_kv_quoted(match: re.Match[str]) -> str:
    prefix, quote, val = match.group(1), match.group(2), match.group(3)
    if val.strip().lower() in _BENIGN_LITERAL_VALUES:
        return match.group(0)
    return f"{prefix}{quote}{REDACTED_SECRET}{quote}"


def _replace_kv_unquoted(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    if val.strip().lower() in _BENIGN_LITERAL_VALUES:
        return match.group(0)
    return f"{prefix}{REDACTED_SECRET}"


def redact_secrets(
    text: str,
    *,
    extra_secrets: Optional[Iterable[str]] = None,
) -> str:
    """Scrub known credential formats and caller-supplied secret literals from text."""
    if not text or not isinstance(text, str):
        return text
    s = text
    if extra_secrets:
        # Longest-first prevents partial substring mismatches.
        for secret in sorted(
            {str(x) for x in extra_secrets if isinstance(x, str) and len(x) >= 6},
            key=len,
            reverse=True,
        ):
            if secret.lower() in _BENIGN_LITERAL_VALUES:
                continue
            if secret in s:
                s = s.replace(secret, REDACTED_SECRET)
    s = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", s)
    s = _ANTHROPIC_RE.sub(REDACTED_SECRET, s)
    s = _OPENAI_LIKE_RE.sub(REDACTED_SECRET, s)
    s = _GITHUB_TOKEN_RE.sub(REDACTED_SECRET, s)
    s = _AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", s)
    s = _SLACK_TOKEN_RE.sub(REDACTED_SECRET, s)
    s = _BEARER_TOKEN_RE.sub(rf"\1{REDACTED_TOKEN}", s)
    s = _JWT_RE.sub("[REDACTED_JWT]", s)
    s = _URL_CREDS_RE.sub(rf"\1{REDACTED_SECRET}\3", s)
    s = _KV_QUOTED_RE.sub(_replace_kv_quoted, s)
    s = _KV_UNQUOTED_RE.sub(_replace_kv_unquoted, s)
    return s


def sanitize_host_paths(text: str, repo_root: str = "") -> str:
    """Strip developer usernames, temporary ghost dirs, and absolute host paths."""
    if not text or not isinstance(text, str):
        return text
    s = text
    if repo_root:
        norm_bs = repo_root.replace("/", "\\").rstrip("\\") + "\\"
        norm_fs = repo_root.replace("\\", "/").rstrip("/") + "/"
        if len(norm_bs) > 3:
            s = re.sub(re.escape(norm_bs), "", s, flags=re.IGNORECASE)
        if len(norm_fs) > 3:
            s = re.sub(re.escape(norm_fs), "", s, flags=re.IGNORECASE)
    s = _GHOST_DIR_WIN_RE.sub("", s)
    s = _GHOST_DIR_POSIX_RE.sub("", s)
    s = _PY_STDLIB_PREFIX_RE.sub("<stdlib>/", s)
    s = _WIN_USER_HOME_RE.sub(lambda _m: "<HOME>\\", s)
    s = _WIN_USER_HOME_SLASH_RE.sub("<HOME>/", s)
    s = _POSIX_USER_HOME_RE.sub("<HOME>/", s)
    return s


def sanitize_text(
    text: str,
    *,
    repo_root: str = "",
    extra_secrets: Optional[Iterable[str]] = None,
) -> str:
    """Apply both secret redaction and host-path sanitization."""
    if not text or not isinstance(text, str):
        return text
    return sanitize_host_paths(
        redact_secrets(text, extra_secrets=extra_secrets),
        repo_root=repo_root,
    )


def redact_value(
    obj: Any,
    key_hint: str = "",
    *,
    extra_secrets: Optional[Iterable[str]] = None,
    repo_root: str = "",
    _depth: int = 0,
) -> Any:
    """Recursively redact secrets and host paths inside structured JSON-like data."""
    if _depth > 6:
        return obj
    if isinstance(obj, str):
        if is_sensitive_key(key_hint) and obj.strip() and obj.strip().lower() not in _BENIGN_LITERAL_VALUES:
            return REDACTED_SECRET
        return sanitize_text(obj, repo_root=repo_root, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if is_sensitive_key(ks) and isinstance(v, str) and v.strip():
                out[k] = REDACTED_SECRET
            else:
                out[k] = redact_value(
                    v,
                    ks,
                    extra_secrets=extra_secrets,
                    repo_root=repo_root,
                    _depth=_depth + 1,
                )
        return out
    if isinstance(obj, list):
        return [
            redact_value(item, key_hint, extra_secrets=extra_secrets, repo_root=repo_root, _depth=_depth + 1)
            for item in obj
        ]
    if isinstance(obj, tuple):
        return tuple(
            redact_value(item, key_hint, extra_secrets=extra_secrets, repo_root=repo_root, _depth=_depth + 1)
            for item in obj
        )
    return obj


_STDLIB_FRAME_RE = re.compile(
    r"(?i)(?:<stdlib>[\\/]|Lib[\\/]unittest[\\/]|site-packages[\\/](?:_pytest|pytest|pluggy)[\\/]|"
    r"in _callTestMethod|in testPartExecutor|in run\b|in _run_test)"
)
_ASSERTION_LINE_RE = re.compile(
    r"^(?:AssertionError|ValueError|TypeError|KeyError|RuntimeError|AttributeError|"
    r"ZeroDivisionError|IndexError|PermissionError|AssertionError \[ERR_ASSERTION\]|"
    r"Error:|E\s+assert\b|not ok\b|FAIL\b|Expected:|Actual:)"
)


def clean_traceback_excerpt(
    raw: str,
    *,
    repo_root: str = "",
    extra_secrets: Optional[Iterable[str]] = None,
    max_chars: int = 420,
) -> str:
    """Distill a verbose unittest/pytest/node traceback into clean relative-path assertion evidence."""
    if not raw:
        return ""
    cleaned = sanitize_text(raw, repo_root=repo_root, extra_secrets=extra_secrets)
    lines = [ln.rstrip() for ln in cleaned.replace("\r\n", "\n").splitlines() if ln.strip()]
    if not lines:
        return ""

    kept: list[str] = []
    skip_next_code_line = False
    for ln in lines:
        stripped = ln.strip()
        if stripped.startswith("Traceback (most recent call last)"):
            continue
        if stripped.startswith('File "') or stripped.startswith("at "):
            if _STDLIB_FRAME_RE.search(stripped):
                skip_next_code_line = True
                continue
            skip_next_code_line = False
            # Compact File "path", line N, in fn -> path:N (fn)
            m = re.match(r'^File "([^"]+)", line (\d+)(?:, in (.+))?$', stripped)
            if m:
                fpath = m.group(1).replace("\\", "/")
                lno = m.group(2)
                fn = m.group(3)
                kept.append(f"{fpath}:{lno}" + (f" in {fn}" if fn else ""))
            else:
                kept.append(stripped)
            continue
        if skip_next_code_line:
            skip_next_code_line = False
            if not _ASSERTION_LINE_RE.search(stripped):
                continue
        if stripped.startswith("====") or stripped.startswith("----") or stripped.startswith("Ran "):
            continue
        if stripped.startswith("FAILED ("):
            continue
        kept.append(stripped)

    if not kept:
        kept = lines[-3:]

    # Always prioritize the final assertion/error line(s) + nearest user frame.
    assertion_idx = -1
    for i in range(len(kept) - 1, -1, -1):
        if _ASSERTION_LINE_RE.search(kept[i]):
            assertion_idx = i
            break
    if assertion_idx >= 0:
        start = max(0, assertion_idx - 2)
        focused = kept[start : assertion_idx + 2]
    else:
        focused = kept[-4:]

    result = "\n".join(focused).strip()
    if len(result) > max_chars:
        # Preserve the tail (where the actual AssertionError lives) instead of truncating it off.
        result = "..." + result[-(max_chars - 3) :].lstrip()
    return result
