"""Strict secret redaction and subprocess environment isolation for MCP-Shield."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import re
from typing import Any, Iterable, Mapping, Pattern, Tuple

DEFAULT_SAFE_ENV_VARS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "TZ",
        "NODE_ENV",
        "PYTHONUTF8",
        "PYTHONDONTWRITEBYTECODE",
    }
)

SENSITIVE_ENV_NAME_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|"
    r"AUTH|CREDENTIAL|COOKIE|SESSION|STRIPE|OPENAI|ANTHROPIC|GITHUB|GH_|"
    r"AWS_|GCP_|AZURE_|DATABASE_URL|REDIS_URL|SLACK_|MCP_GITHUB)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SecretPattern:
    rule_id: str
    regex: Pattern[str]
    description: str


SECRET_PATTERNS: Tuple[SecretPattern, ...] = (
    SecretPattern(
        "SECRET-GITHUB-PAT",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
        "GitHub personal/OAuth/server access token",
    ),
    SecretPattern(
        "SECRET-GITHUB-FINEGRAINED",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
        "GitHub fine-grained personal access token",
    ),
    SecretPattern(
        "SECRET-ANTHROPIC-KEY",
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,180}\b"),
        "Anthropic API key",
    ),
    SecretPattern(
        "SECRET-OPENAI-KEY",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,180}\b"),
        "OpenAI / sk- API key",
    ),
    SecretPattern(
        "SECRET-AWS-ACCESS-KEY",
        re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b"),
        "AWS access key ID",
    ),
    SecretPattern(
        "SECRET-STRIPE-KEY",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b"),
        "Stripe secret or restricted API key",
    ),
    SecretPattern(
        "SECRET-SLACK-TOKEN",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,128}\b"),
        "Slack API token",
    ),
    SecretPattern(
        "SECRET-GOOGLE-API-KEY",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google API key",
    ),
    SecretPattern(
        "SECRET-PRIVATE-KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        "PEM private key block",
    ),
    SecretPattern(
        "SECRET-JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JSON Web Token (JWT)",
    ),
    SecretPattern(
        "SECRET-DB-URI",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@[^\s\"']+"
        ),
        "Database URI with embedded credentials",
    ),
    SecretPattern(
        "SECRET-MCP-TOKEN-ASSIGN",
        re.compile(
            r"(?i)\b(?:MCP_GITHUB_TOKEN|MCP_REGISTRY_TOKEN|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['\"]?([A-Za-z0-9/+=._-]{12,})['\"]?"
        ),
        "Sensitive MCP/AWS secret assignment",
    ),
)


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    description: str
    digest: str  # Zero-PII SHA-256 prefix of matched secret


def build_sanitized_env(
    base_env: Mapping[str, str] | None = None,
    extra_allowlist: Iterable[str] = (),
) -> dict[str, str]:
    """Build a strict allowlist-only subprocess environment for MCP servers.

    Prevents child MCP servers from reading host credentials (GITHUB_TOKEN, AWS_*,
    OPENAI_API_KEY, STRIPE_*, MCP_GITHUB_TOKEN, etc.).
    """
    source = os.environ if base_env is None else base_env
    allowed = set(DEFAULT_SAFE_ENV_VARS) | {str(k) for k in extra_allowlist}
    sanitized: dict[str, str] = {}
    for key, value in source.items():
        if key in allowed and not (key not in extra_allowlist and SENSITIVE_ENV_NAME_RE.search(key)):
            sanitized[key] = value
    return sanitized


class SecretFilter:
    """Detects and redacts or blocks secrets in MCP requests and responses."""

    def __init__(
        self,
        mode: str = "redact",
        watch_env: Mapping[str, str] | None = None,
        extra_canary_values: Iterable[str] = (),
    ):
        if mode not in ("redact", "block"):
            raise ValueError(f"Unsupported secret filter mode: {mode}")
        self.mode = mode
        self._canary_values: list[tuple[str, str]] = []
        env_source = watch_env or {}
        for key, value in env_source.items():
            if SENSITIVE_ENV_NAME_RE.search(key) and isinstance(value, str) and len(value) >= 12:
                self._canary_values.append((f"SECRET-ENV-{key.upper()}", value))
        for idx, value in enumerate(extra_canary_values):
            if isinstance(value, str) and len(value) >= 8:
                self._canary_values.append((f"SECRET-CANARY-{idx + 1}", value))

    @staticmethod
    def _digest(secret_value: str) -> str:
        return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()[:12]

    def scan_text(self, text: str) -> list[SecretFinding]:
        """Return zero-PII findings for all secrets found in `text`."""
        findings: list[SecretFinding] = []
        seen: set[tuple[str, str]] = set()

        for pattern in SECRET_PATTERNS:
            for match in pattern.regex.finditer(text):
                matched_str = match.group(0)
                key = (pattern.rule_id, self._digest(matched_str))
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        SecretFinding(
                            rule_id=pattern.rule_id,
                            description=pattern.description,
                            digest=key[1],
                        )
                    )

        for rule_id, canary in self._canary_values:
            if canary in text:
                key = (rule_id, self._digest(canary))
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        SecretFinding(
                            rule_id=rule_id,
                            description="Live host environment secret exfiltration",
                            digest=key[1],
                        )
                    )

        return findings

    def redact_text(self, text: str) -> tuple[str, list[SecretFinding]]:
        """Redact all matching secrets from `text` and return (sanitized_text, findings)."""
        findings: list[SecretFinding] = []
        seen: set[tuple[str, str]] = set()
        result = text

        for rule_id, canary in self._canary_values:
            if canary in result:
                digest = self._digest(canary)
                if (rule_id, digest) not in seen:
                    seen.add((rule_id, digest))
                    findings.append(
                        SecretFinding(
                            rule_id=rule_id,
                            description="Live host environment secret exfiltration",
                            digest=digest,
                        )
                    )
                result = result.replace(canary, f"[REDACTED_BY_MCP_SHIELD:{rule_id}]")

        for pattern in SECRET_PATTERNS:
            def _replacer(match: re.Match[str], pat: SecretPattern = pattern) -> str:
                matched_str = match.group(0)
                digest = self._digest(matched_str)
                if (pat.rule_id, digest) not in seen:
                    seen.add((pat.rule_id, digest))
                    findings.append(
                        SecretFinding(
                            rule_id=pat.rule_id,
                            description=pat.description,
                            digest=digest,
                        )
                    )
                return f"[REDACTED_BY_MCP_SHIELD:{pat.rule_id}]"

            result = pattern.regex.sub(_replacer, result)

        return result, findings

    def filter_payload(self, payload: Any) -> tuple[Any, list[SecretFinding]]:
        """Recursively scan and redact secrets across JSON-compatible structures."""
        all_findings: list[SecretFinding] = []
        filtered = self._walk_filter(payload, all_findings)
        return filtered, all_findings

    def _walk_filter(self, node: Any, findings: list[SecretFinding]) -> Any:
        if isinstance(node, str):
            redacted, hits = self.redact_text(node)
            findings.extend(hits)
            return redacted
        if isinstance(node, list):
            return [self._walk_filter(item, findings) for item in node]
        if isinstance(node, dict):
            return {k: self._walk_filter(v, findings) for k, v in node.items()}
        return node
