"""Deterministic secret redaction for RouterOS CLI output."""

from __future__ import annotations

import re

_SECRET_KEYS = (
    "password",
    "passphrase",
    "preshared-key",
    "private-key",
    "wpa-pre-shared-key",
    "wpa2-pre-shared-key",
    "authentication-password",
    "encryption-password",
    "secret",
    "community",
    "radius-secret",
    "supplicant-identity",
    "auth-password",
)

# Matches key="quoted value" (with escaped quotes) or key=unquoted_value.
_KV_RE = re.compile(
    rf'(?i)(?<![A-Za-z0-9_-])({"|".join(re.escape(k) for k in _SECRET_KEYS)})='
    rf'("(?:\\.|[^"\\])*"|\S+)'
)

# Matches colon-separated print style: "  password: secret" or "  private-key: ..."
_COLON_RE = re.compile(
    rf'(?im)^([ \t]*(?:{"|".join(re.escape(k) for k in _SECRET_KEYS)}):[ \t]+)(\S.*)$'
)

# Matches secret-bearing URL query parameters such as ?key=abc or &token=xyz
_QUERY_RE = re.compile(
    r'(?i)([?&](?:key|token|api_key|apikey|secret|password)=)([^&\s"\']+)'
)


def redact_secrets(text: str) -> str:
    """Redact common RouterOS credential/secret fields from CLI output."""
    if not text:
        return text

    def _replace_kv(match: re.Match[str]) -> str:
        key, raw_val = match.group(1), match.group(2)
        if raw_val in ('""', "[REDACTED]", '"[REDACTED]"'):
            return match.group(0)
        return f'{key}="[REDACTED]"' if raw_val.startswith('"') else f"{key}=[REDACTED]"

    def _replace_colon(match: re.Match[str]) -> str:
        prefix, raw_val = match.group(1), match.group(2).strip()
        if raw_val in ('""', "[REDACTED]", '"[REDACTED]"'):
            return match.group(0)
        return f"{prefix}[REDACTED]"

    out = _KV_RE.sub(_replace_kv, text)
    out = _COLON_RE.sub(_replace_colon, out)
    out = _QUERY_RE.sub(r"\1[REDACTED]", out)
    return out
