"""Verified primary-source advisory catalog for MCP servers, registries, and IDE clients."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Tuple


@dataclass(frozen=True)
class Advisory:
    """Verified security advisory entry."""

    advisory_id: str
    cve_id: str | None
    ecosystem: str
    package: str
    severity: str  # critical | high | medium | low
    cvss: float | None
    published_at: str
    vulnerable_below: str
    vulnerable_min: str | None
    patched_version: str
    title: str
    summary: str
    remediation: str
    url: str


# Primary sources verified against GitHub Security Advisories API on 2026-12-01.
ADVISORIES: Tuple[Advisory, ...] = (
    Advisory(
        advisory_id="GHSA-6whf-f7gm-x9cg",
        cve_id=None,
        ecosystem="go",
        package="github.com/modelcontextprotocol/registry",
        severity="high",
        cvss=None,
        published_at="2026-11-27",
        vulnerable_below="1.8.1",
        vulnerable_min="0.0.1",
        patched_version="1.8.1",
        title="GitHub Pages site control grants org MCP registry namespace publishing rights",
        summary=(
            "MCP Registry versions >= 0.0.1, < 1.8.1 accepted GitHub Pages (*.github.io) "
            "site control as DNS/HTTP domain proof and mapped it to the organization's "
            "registry namespace, letting a Pages collaborator publish unauthorized servers."
        ),
        remediation=(
            "Upgrade github.com/modelcontextprotocol/registry to >= 1.8.1 (Fix #1506) "
            "and use GitHub OAuth/OIDC ownership auth instead of *.github.io domain proof."
        ),
        url="https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg",
    ),
    Advisory(
        advisory_id="GHSA-wqm4-g6j3-7272",
        cve_id=None,
        ecosystem="cli",
        package="mcp-publisher",
        severity="high",
        cvss=None,
        published_at="2026-11-27",
        vulnerable_below="1.6.0",
        vulnerable_min="0.0.1",
        patched_version="1.6.0",
        title="mcp-publisher login leaves credentials in the project working directory",
        summary=(
            "mcp-publisher < 1.6.0 wrote intermediate GitHub/registry credentials to "
            ".mcpregistry_github_token, .mcpregistry_registry_token, and .mcp_publisher_token "
            "in the working directory, exposing live tokens in git repos and published packages."
        ),
        remediation=(
            "Upgrade mcp-publisher to >= 1.6.0 (Fix #1166), delete legacy token files from "
            "working trees/history, rotate tokens, and add .mcpregistry_* to .gitignore."
        ),
        url="https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272",
    ),
    Advisory(
        advisory_id="GHSA-48j5-hj63-c82c",
        cve_id=None,
        ecosystem="npm",
        package="@modelcontextprotocol/server-memory",
        severity="high",
        cvss=7.8,
        published_at="2026-11-27",
        vulnerable_below="2.2.2",
        vulnerable_min="1.0.0",
        patched_version="2.2.2",
        title="Memory saveGraph temp-path symlink race exposes protected files via chmod",
        summary=(
            "@modelcontextprotocol/server-memory >= 1.0.0, < 2.2.2 performs path-based "
            "fs.chmod and fs.rename on a sibling .tmp file during saveGraph. A local symlink "
            "swap redirects chmod/rename to protected 0600 files outside the graph path "
            "(CVSS 4.2 base / 7.8 environmental)."
        ),
        remediation=(
            "Upgrade @modelcontextprotocol/server-memory to >= 2.2.2 and wrap MCP servers "
            "behind MCP-Shield's anti-symlink directory jail."
        ),
        url="https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-48j5-hj63-c82c",
    ),
    Advisory(
        advisory_id="GHSA-5pwg-5xfw-x322",
        cve_id=None,
        ecosystem="pip",
        package="mcp-server-git",
        severity="high",
        cvss=None,
        published_at="2026-11-27",
        vulnerable_below="2026.11.27",
        vulnerable_min="0.0.1",
        patched_version="2026.11.27",
        title="mcp-server-git git_show reads outside --repository via concurrent alternates rewrite",
        summary=(
            "mcp-server-git < 2026.11.27 validates .git/objects/info/alternates before "
            "invoking git_show rev_parse. Co-located with a filesystem server write_file tool, "
            "a post-validation race rewrites alternates and exfiltrates blobs from sibling repos."
        ),
        remediation=(
            "Upgrade mcp-server-git to >= 2026.11.27 (PR #5677), isolate git and filesystem "
            "roots, and block .git/objects/info/alternates writes in MCP-Shield runtime firewall."
        ),
        url="https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322",
    ),
    Advisory(
        advisory_id="GHSA-66hq-jw93-462h",
        cve_id="CVE-2026-120779",
        ecosystem="ide",
        package="vscode",
        severity="critical",
        cvss=9.6,
        published_at="2026-11-10",
        vulnerable_below="1.145.3",
        vulnerable_min="0.0.1",
        patched_version="1.145.3",
        title="VS Code MCP elicitation notification text executes arbitrary command links (CVSS 9.6)",
        summary=(
            "VS Code <= 1.145.2 (and un-rebased forks such as Cursor, Windsurf, VSCodium) "
            "allowed MCP elicitation notification text to render executable command: links, "
            "enabling RCE alongside CVE-2026-114171 (install links), CVE-2026-119983 (legacy SSE), "
            "and CVE-2026-119985 (network workspace trust bypass)."
        ),
        remediation=(
            "Upgrade VS Code to >= 1.145.3, verify fork upstream rebase parity (Cursor, Windsurf, "
            "VSCodium), disable legacy SSE MCP servers, and enable MCP-Shield elicitation filtering."
        ),
        url="https://github.com/briiirussell/cybersecurity-skills/issues/265",
    ),
    Advisory(
        advisory_id="GHSA-4x35-6qr8-ww48",
        cve_id="CVE-2026-119983",
        ecosystem="ide",
        package="vscode-mcp-sse",
        severity="high",
        cvss=8.8,
        published_at="2026-11-10",
        vulnerable_below="1.145.3",
        vulnerable_min="0.0.1",
        patched_version="1.145.3",
        title="RCE via unvalidated legacy MCP SSE transport endpoints (CVSS 8.8)",
        summary=(
            "Legacy MCP SSE transport entries ('type': 'sse' or /sse URLs) expose unpatched "
            "VS Code (< 1.145.3) and fork clients to remote code execution."
        ),
        remediation=(
            "Migrate MCP servers from legacy SSE ('type': 'sse') to Streamable HTTP "
            "and upgrade IDE clients to VS Code >= 1.145.3 base."
        ),
        url="https://github.com/briiirussell/cybersecurity-skills/issues/265",
    ),
    Advisory(
        advisory_id="GHSA-crhv-2887-p3xr",
        cve_id="CVE-2026-114171",
        ecosystem="ide",
        package="vscode-mcp-install-link",
        severity="high",
        cvss=8.8,
        published_at="2026-11-10",
        vulnerable_below="1.145.3",
        vulnerable_min="0.0.1",
        patched_version="1.145.3",
        title="RCE via malicious MCP one-click installation links (CVSS 8.8)",
        summary=(
            "Approving uninspected MCP install links or network workspace definitions "
            "(CVE-2026-114171 / CVE-2026-119985) triggers arbitrary local command execution."
        ),
        remediation=(
            "Upgrade VS Code to >= 1.145.3, reject untrusted HTTP(S) .code-workspace files, "
            "and audit all MCP command/args before approving."
        ),
        url="https://github.com/briiirussell/cybersecurity-skills/issues/265",
    ),
)

ADVISORY_BY_ID = {adv.advisory_id: adv for adv in ADVISORIES}

VSCODE_MIN_SAFE_VERSION = "1.145.3"

LEGACY_MCP_CREDENTIAL_FILES = (
    ".mcpregistry_github_token",
    ".mcpregistry_registry_token",
    ".mcp_publisher_token",
)

_VERSION_TOKEN_RE = re.compile(r"v?(\d+(?:\.\d+){1,3})")


def parse_version_tuple(raw: str) -> Tuple[int, ...] | None:
    """Extract numeric version tuple from semver or calver strings (e.g. '^2.2.1', 'v1.8.0', '2026.11.27')."""
    if not raw:
        return None
    match = _VERSION_TOKEN_RE.search(raw.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def compare_versions(v1: str, v2: str) -> int | None:
    """Return -1 if v1 < v2, 0 if equal, 1 if v1 > v2, or None if unparseable."""
    t1 = parse_version_tuple(v1)
    t2 = parse_version_tuple(v2)
    if t1 is None or t2 is None:
        return None
    max_len = max(len(t1), len(t2))
    p1 = t1 + (0,) * (max_len - len(t1))
    p2 = t2 + (0,) * (max_len - len(t2))
    if p1 < p2:
        return -1
    if p1 > p2:
        return 1
    return 0


def is_version_vulnerable(version: str, vulnerable_below: str, vulnerable_min: str | None = None) -> bool | None:
    """Check whether `version` falls in [vulnerable_min, vulnerable_below). Returns None if unparseable."""
    cmp_upper = compare_versions(version, vulnerable_below)
    if cmp_upper is None:
        return None
    if cmp_upper >= 0:
        return False
    if vulnerable_min:
        cmp_lower = compare_versions(version, vulnerable_min)
        if cmp_lower is None:
            return None
        if cmp_lower < 0:
            return False
    return True
