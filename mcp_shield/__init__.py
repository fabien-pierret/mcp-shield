"""MCP-Shield: Runtime Firewall Proxy & Continuous Supply-Chain Auditor for MCP."""

__version__ = "0.1.0"

from mcp_shield.advisories import ADVISORIES, Advisory, is_version_vulnerable
from mcp_shield.auditor import AuditFinding, AuditReport, IDEClientStatus, MCPAuditor
from mcp_shield.idempotency import IdempotencyConflictError, IdempotencyGuard, IdempotencyInFlightError
from mcp_shield.jail import DirectoryJail, JailViolationError, safe_atomic_write
from mcp_shield.proxy import FirewallEngine, FirewallPolicy, HttpFirewallProxy, StdioFirewallProxy
from mcp_shield.secrets import SecretFilter, SecretFinding, build_sanitized_env

__all__ = [
    "__version__",
    "ADVISORIES",
    "Advisory",
    "is_version_vulnerable",
    "AuditFinding",
    "AuditReport",
    "IDEClientStatus",
    "MCPAuditor",
    "DirectoryJail",
    "JailViolationError",
    "safe_atomic_write",
    "SecretFilter",
    "SecretFinding",
    "build_sanitized_env",
    "IdempotencyGuard",
    "IdempotencyConflictError",
    "IdempotencyInFlightError",
    "FirewallEngine",
    "FirewallPolicy",
    "StdioFirewallProxy",
    "HttpFirewallProxy",
]
