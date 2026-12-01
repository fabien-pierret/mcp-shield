"""Instant Supply-Chain & IDE Patch-Parity Auditor for MCP ecosystems.

Audits:
1. Vulnerable MCP servers/registries (GHSA-6whf-f7gm-x9cg, GHSA-wqm4-g6j3-7272,
   GHSA-48j5-hj63-c82c, GHSA-5pwg-5xfw-x322)
2. Exposed credential files (.mcpregistry_github_token, .mcpregistry_registry_token,
   .mcp_publisher_token, hardcoded MCP env secrets, world-readable sensitive files)
3. Dangerous runtime topologies (git + filesystem server co-location, active
   .git/objects/info/alternates entries, legacy SSE transport MC2, *.github.io namespaces)
4. IDE / MCP client patch parity for VS Code, Cursor, Windsurf, VSCodium
   against CVE-2026-120779 (CVSS 9.6) & VS Code 1.145.3 baseline (issues/265).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
from typing import Any, Sequence

from mcp_shield.advisories import (
    ADVISORY_BY_ID,
    LEGACY_MCP_CREDENTIAL_FILES,
    VSCODE_MIN_SAFE_VERSION,
    compare_versions,
    is_version_vulnerable,
)
from mcp_shield.secrets import SecretFilter

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_WEIGHTS = {"critical": 35, "high": 22, "medium": 12, "low": 5, "info": 0}

MCP_CONFIG_FILENAMES = (
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
    "server.json",
    "mcp-servers.json",
)

MCP_CONFIG_RELATIVE_PATHS = (
    ".vscode/mcp.json",
    ".cursor/mcp.json",
    ".windsurf/mcp.json",
    ".claude/mcp.json",
    "mcp.json",
    ".mcp.json",
    "server.json",
    "claude_desktop_config.json",
)

SKIP_DIRS = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        "dist",
        "build",
        ".next",
        ".wrangler",
    }
)


@dataclass
class AuditFinding:
    rule_id: str
    severity: str  # critical | high | medium | low | info
    category: str  # advisory | credentials | config | ide_parity | runtime_surface
    title: str
    detail: str
    remediation: str
    advisory_id: str | None = None
    cve_id: str | None = None
    file_path: str | None = None
    reference_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IDEClientStatus:
    client: str
    installed: bool
    version: str | None = None
    upstream_vscode_base: str | None = None
    status: str = "not_installed"  # patched | vulnerable | needs_validation | not_installed
    source: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    target: str
    findings: list[AuditFinding] = field(default_factory=list)
    ide_clients: list[IDEClientStatus] = field(default_factory=list)
    files_scanned: int = 0
    fail_on: str = "high"

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return min(100, total)

    @property
    def grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "A+"
        if score <= 15:
            return "A"
        if score <= 30:
            return "B"
        if score <= 55:
            return "C"
        if score <= 75:
            return "D"
        return "F"

    @property
    def passed(self) -> bool:
        if self.fail_on == "none":
            return True
        threshold = SEVERITY_ORDER.get(self.fail_on, 3)
        return not any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in self.findings)

    def summary_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "passed": self.passed,
            "fail_on": self.fail_on,
            "files_scanned": self.files_scanned,
            "counts": self.summary_counts(),
            "ide_clients": [c.to_dict() for c in self.ide_clients],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        """Serialize findings into SARIF 2.1.0 for native GitHub Code Scanning uploads."""
        level_map = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }
        rules_map: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_map:
                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.rule_id.replace("-", "_"),
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.detail},
                    "help": {
                        "text": finding.remediation,
                        "markdown": f"**Remediation:** {finding.remediation}",
                    },
                    "helpUri": finding.reference_url or "https://mcpshield.wallstreetdebug.com",
                    "properties": {
                        "tags": [
                            "security",
                            "mcp",
                            finding.category,
                            *(x for x in (finding.advisory_id, finding.cve_id) if x),
                        ],
                        "security-severity": (
                            "9.6"
                            if finding.severity == "critical"
                            else "7.8"
                            if finding.severity == "high"
                            else "5.5"
                            if finding.severity == "medium"
                            else "3.0"
                        ),
                    },
                }

            artifact_uri = finding.file_path or "mcp-workspace"
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": level_map.get(finding.severity, "warning"),
                    "message": {"text": f"{finding.title} — {finding.detail}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "MCP-Shield",
                            "version": "0.1.0",
                            "informationUri": "https://mcpshield.wallstreetdebug.com",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def format_text(self) -> str:
        counts = self.summary_counts()
        lines = [
            "========================================================================",
            f"MCP-SHIELD AUDIT REPORT :: {self.target}",
            f"Risk Score: {self.risk_score}/100 (Grade {self.grade}) | Status: {'PASS' if self.passed else 'BLOCKED'} (fail-on={self.fail_on})",
            f"Files scanned: {self.files_scanned} | Critical: {counts['critical']}  High: {counts['high']}  Medium: {counts['medium']}  Low: {counts['low']}",
            "========================================================================",
        ]
        if self.ide_clients:
            lines.append("\n[IDE / MCP Client Patch Parity — VS Code >= 1.145.3 / CVE-2026-120779]")
            for client in self.ide_clients:
                if client.installed:
                    base_info = f" (upstream VS Code base: {client.upstream_vscode_base or 'unknown'})" if client.client != "VS Code" else ""
                    lines.append(
                        f"  - {client.client}: v{client.version or 'unknown'}{base_info} -> {client.status.upper()} | {client.detail}"
                    )
        if not self.findings:
            lines.append("\nNo MCP security findings detected.")
        else:
            lines.append("\n[Findings]")
            for idx, f in enumerate(self.findings, start=1):
                tag = "/".join(x for x in (f.advisory_id, f.cve_id) if x)
                tag_str = f" [{tag}]" if tag else ""
                loc_str = f" ({f.file_path})" if f.file_path else ""
                lines.append(f"  {idx}. [{f.severity.upper()}] {f.rule_id}{tag_str}{loc_str}: {f.title}")
                lines.append(f"     Detail: {f.detail}")
                lines.append(f"     Fix:    {f.remediation}")
        return "\n".join(lines)


class MCPAuditor:
    """Performs static, filesystem, config, and IDE parity audits for MCP deployments."""

    def __init__(self, secret_filter: SecretFilter | None = None):
        self.secret_filter = secret_filter or SecretFilter(mode="redact")

    def audit_workspace(
        self,
        root_path: str | os.PathLike[str],
        *,
        fail_on: str = "high",
        check_ides: bool = True,
        ide_inventory: Sequence[dict[str, Any]] | None = None,
    ) -> AuditReport:
        root = Path(root_path).resolve()
        report = AuditReport(target=str(root), fail_on=fail_on)
        if not root.exists():
            report.findings.append(
                AuditFinding(
                    rule_id="AUDIT-PATH-MISSING",
                    severity="high",
                    category="config",
                    title="Audit target path does not exist",
                    detail=f"Target '{root}' was not found.",
                    remediation="Pass an existing workspace directory or MCP config file.",
                )
            )
            return report

        if root.is_file():
            report.files_scanned = 1
            self._audit_single_file(root, root.parent, report)
        else:
            self._walk_workspace(root, report)
            self._audit_git_alternates(root, report)
            self._audit_gitignore_coverage(root, report)

        if check_ides or ide_inventory is not None:
            self._audit_ide_parity(report, ide_inventory=ide_inventory)

        return report

    def audit_config_text(
        self,
        raw_text: str,
        filename: str = "mcp.json",
        *,
        fail_on: str = "high",
        ide_inventory: Sequence[dict[str, Any]] | None = None,
    ) -> AuditReport:
        """Stateless audit of pasted JSON/text config (used by CLI stdin and SaaS diagnostic parity)."""
        report = AuditReport(target=filename, fail_on=fail_on, files_scanned=1)
        lower_name = filename.lower()
        if lower_name.endswith("go.mod") or "github.com/modelcontextprotocol/registry" in raw_text:
            self._scan_go_mod_text(raw_text, filename, report)
        if lower_name.endswith(("requirements.txt", "pyproject.toml", "uv.lock")) or "mcp-server-git" in raw_text:
            self._scan_python_deps_text(raw_text, filename, report)
        if "mcp-publisher" in raw_text:
            self._scan_mcp_publisher_refs(raw_text, filename, report)
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed = None

        if isinstance(parsed, dict):
            if "dependencies" in parsed or "devDependencies" in parsed or "packages" in parsed:
                self._scan_package_json_dict(parsed, filename, report)
            if any(k in parsed for k in ("mcpServers", "servers", "mcp", "packages", "remotes", "name")):
                self._audit_mcp_config_dict(parsed, filename, report)

        if ide_inventory is not None:
            self._audit_ide_parity(report, ide_inventory=ide_inventory)
        return report

    def _walk_workspace(self, root: Path, report: AuditReport) -> None:
        for dirpath, dirnames, filenames in os.walk(root):
            # Prune heavy vendor directories, keep .vscode/.cursor/.windsurf/.github
            dirnames[:] = [
                d for d in dirnames if d not in SKIP_DIRS and d != ".git"
            ]
            current = Path(dirpath)
            for fname in filenames:
                fpath = current / fname
                rel = str(fpath.relative_to(root))
                report.files_scanned += 1

                # 1. Legacy mcp-publisher credential files (GHSA-wqm4-g6j3-7272)
                if fname in LEGACY_MCP_CREDENTIAL_FILES:
                    adv = ADVISORY_BY_ID["GHSA-wqm4-g6j3-7272"]
                    report.findings.append(
                        AuditFinding(
                            rule_id="MCP-CRED-LEAK-FILE",
                            severity="critical",
                            category="credentials",
                            title=f"Exposed legacy mcp-publisher credential file '{fname}'",
                            detail=(
                                f"Found '{rel}' in project tree. mcp-publisher < 1.6.0 wrote "
                                "GitHub/registry tokens into the working directory."
                            ),
                            remediation=adv.remediation,
                            advisory_id=adv.advisory_id,
                            file_path=rel,
                            reference_url=adv.url,
                        )
                    )
                    continue

                # 2. Check for world-readable sensitive files (canary pattern for GHSA-48j5-hj63-c82c)
                if fname.endswith((".key", ".pem", ".token", ".secret")) or fname in (".env", "memory.json"):
                    self._check_file_permissions(fpath, rel, report)

                self._audit_single_file(fpath, root, report)

    def _audit_single_file(self, fpath: Path, root: Path, report: AuditReport) -> None:
        fname = fpath.name
        try:
            rel = str(fpath.relative_to(root))
        except ValueError:
            rel = str(fpath)

        if fname in ("package.json", "package-lock.json"):
            text = self._safe_read(fpath)
            if text:
                try:
                    data = json.loads(text)
                    if isinstance(data, dict):
                        self._scan_package_json_dict(data, rel, report)
                except json.JSONDecodeError:
                    pass
            return

        if fname in ("go.mod", "go.sum"):
            text = self._safe_read(fpath)
            if text:
                self._scan_go_mod_text(text, rel, report)
            return

        if fname in ("pyproject.toml", "uv.lock", "poetry.lock") or (
            fname.startswith("requirements") and fname.endswith(".txt")
        ):
            text = self._safe_read(fpath)
            if text:
                self._scan_python_deps_text(text, rel, report)
            return

        if fname in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml") or rel.startswith(".github/workflows/"):
            text = self._safe_read(fpath)
            if text:
                self._scan_mcp_publisher_refs(text, rel, report)
                self._scan_python_deps_text(text, rel, report)
                self._scan_npm_inline_refs(text, rel, report)
            return

        is_mcp_json = (
            fname in MCP_CONFIG_FILENAMES
            or rel.replace("\\", "/") in MCP_CONFIG_RELATIVE_PATHS
            or fname.endswith(".code-workspace")
        )
        if is_mcp_json:
            text = self._safe_read(fpath)
            if text:
                try:
                    data = json.loads(text)
                    if isinstance(data, dict):
                        self._audit_mcp_config_dict(data, rel, report)
                except json.JSONDecodeError:
                    # Fallback regex check for legacy SSE or secrets even in JSONC with comments
                    self._scan_raw_mcp_text_fallback(text, rel, report)

    @staticmethod
    def _safe_read(fpath: Path, max_bytes: int = 2_000_000) -> str | None:
        try:
            if fpath.is_symlink():
                return None
            if fpath.stat().st_size > max_bytes:
                return None
            return fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None

    def _check_file_permissions(self, fpath: Path, rel: str, report: AuditReport) -> None:
        try:
            st = os.lstat(fpath)
        except OSError:
            return
        if stat.S_ISLNK(st.st_mode):
            adv = ADVISORY_BY_ID["GHSA-48j5-hj63-c82c"]
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-SYMLINK-SENSITIVE-FILE",
                    severity="high",
                    category="runtime_surface",
                    title=f"Sensitive file '{rel}' is a symlink",
                    detail=(
                        "Symlinked sensitive/memory files enable symlink chmod/rename escalation "
                        "(GHSA-48j5-hj63-c82c pattern)."
                    ),
                    remediation=adv.remediation,
                    advisory_id=adv.advisory_id,
                    file_path=rel,
                    reference_url=adv.url,
                )
            )
            return
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o044) and fpath.name != "memory.json":
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-CRED-WORLD-READABLE",
                    severity="medium",
                    category="credentials",
                    title=f"Sensitive credential file '{rel}' is group/world-readable (0{mode:o})",
                    detail="Credential files should be restricted to mode 0600 to prevent local/symlink disclosure.",
                    remediation=f"Run `chmod 600 {rel}` and move secrets out of the workspace directory.",
                    advisory_id="GHSA-48j5-hj63-c82c",
                    file_path=rel,
                    reference_url=ADVISORY_BY_ID["GHSA-48j5-hj63-c82c"].url,
                )
            )

    def _scan_package_json_dict(self, data: dict[str, Any], rel: str, report: AuditReport) -> None:
        adv = ADVISORY_BY_ID["GHSA-48j5-hj63-c82c"]
        seen_versions: set[str] = set()

        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if isinstance(deps, dict):
                ver = deps.get("@modelcontextprotocol/server-memory")
                if isinstance(ver, str):
                    seen_versions.add(ver)

        # package-lock.json v2/v3
        packages = data.get("packages")
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if pkg_path.endswith("@modelcontextprotocol/server-memory") and isinstance(meta, dict):
                    ver = meta.get("version")
                    if isinstance(ver, str):
                        seen_versions.add(ver)

        for ver in seen_versions:
            if ver in ("*", "latest") or is_version_vulnerable(ver, adv.vulnerable_below, adv.vulnerable_min):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-ADV-SERVER-MEMORY",
                        severity="high",
                        category="advisory",
                        title=f"Vulnerable @modelcontextprotocol/server-memory ({ver})",
                        detail=adv.summary,
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )

    def _scan_npm_inline_refs(self, text: str, rel: str, report: AuditReport) -> None:
        adv = ADVISORY_BY_ID["GHSA-48j5-hj63-c82c"]
        for match in re.finditer(r"@modelcontextprotocol/server-memory(?:@([^\s\"'`,;]+))?", text):
            ver = match.group(1) or "unpinned"
            if ver == "unpinned" or ver == "latest" or is_version_vulnerable(ver, adv.vulnerable_below, adv.vulnerable_min):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-ADV-SERVER-MEMORY",
                        severity="high",
                        category="advisory",
                        title=f"Vulnerable or unpinned @modelcontextprotocol/server-memory ({ver})",
                        detail=adv.summary,
                        remediation=f"Pin @modelcontextprotocol/server-memory@{adv.patched_version} or later.",
                        advisory_id=adv.advisory_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )
                break

    def _scan_go_mod_text(self, text: str, rel: str, report: AuditReport) -> None:
        adv = ADVISORY_BY_ID["GHSA-6whf-f7gm-x9cg"]
        pattern = re.compile(r"github\.com/modelcontextprotocol/registry\s+v?([0-9]+\.[0-9]+\.[0-9]+)")
        for match in pattern.finditer(text):
            ver = match.group(1)
            if is_version_vulnerable(ver, adv.vulnerable_below, adv.vulnerable_min):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-ADV-REGISTRY-GHPAGES",
                        severity="high",
                        category="advisory",
                        title=f"Vulnerable MCP Registry module v{ver} (GitHub Pages namespace takeover)",
                        detail=adv.summary,
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )
                break

    def _scan_python_deps_text(self, text: str, rel: str, report: AuditReport) -> None:
        adv = ADVISORY_BY_ID["GHSA-5pwg-5xfw-x322"]
        # Matches: mcp-server-git==2026.1.14, mcp-server-git>=0.6.2, name = "mcp-server-git"\nversion = "2026.1.14"
        inline_re = re.compile(
            r"mcp-server-git\s*(?:(?:==|~=|<=|>=|<|>|@)\s*['\"]?([0-9]+(?:\.[0-9]+)+))?"
        )
        lock_re = re.compile(
            r'name\s*=\s*"mcp-server-git"[\s\S]{0,120}?version\s*=\s*"([0-9]+(?:\.[0-9]+)+)"'
        )
        versions: list[str] = []
        for m in lock_re.finditer(text):
            versions.append(m.group(1))
        if not versions:
            for m in inline_re.finditer(text):
                versions.append(m.group(1) or "unpinned")

        for ver in versions:
            if ver == "unpinned" or is_version_vulnerable(ver, adv.vulnerable_below, adv.vulnerable_min):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-ADV-SERVER-GIT",
                        severity="high",
                        category="advisory",
                        title=f"Vulnerable or unpinned mcp-server-git ({ver})",
                        detail=adv.summary,
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )
                break

    def _scan_mcp_publisher_refs(self, text: str, rel: str, report: AuditReport) -> None:
        adv = ADVISORY_BY_ID["GHSA-wqm4-g6j3-7272"]
        pattern = re.compile(r"mcp-publisher[^\n]{0,40}?v?([0-9]+\.[0-9]+\.[0-9]+)")
        for m in pattern.finditer(text):
            ver = m.group(1)
            if is_version_vulnerable(ver, adv.vulnerable_below, adv.vulnerable_min):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-ADV-PUBLISHER-CRED",
                        severity="high",
                        category="advisory",
                        title=f"Vulnerable mcp-publisher v{ver} (working-dir credential leak)",
                        detail=adv.summary,
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )
                break

    def _audit_mcp_config_dict(self, data: dict[str, Any], rel: str, report: AuditReport) -> None:
        # 1. server.json / MCP Registry namespace checks (GHSA-6whf-f7gm-x9cg)
        raw_dump = json.dumps(data)
        if re.search(r"\.github\.io\b", raw_dump, re.IGNORECASE):
            adv = ADVISORY_BY_ID["GHSA-6whf-f7gm-x9cg"]
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-REGISTRY-GHPAGES-DOMAIN",
                    severity="high",
                    category="advisory",
                    title="GitHub Pages (*.github.io) domain referenced in MCP manifest/config",
                    detail=(
                        "MCP Registry < 1.8.1 allowed GitHub Pages site control to claim an "
                        "organization's registry namespace (GHSA-6whf-f7gm-x9cg)."
                    ),
                    remediation=adv.remediation,
                    advisory_id=adv.advisory_id,
                    file_path=rel,
                    reference_url=adv.url,
                )
            )

        # 2. Extract servers map across VS Code (.vscode/mcp.json -> servers), Cursor/Claude (mcpServers),
        #    and .code-workspace (settings.mcp.servers)
        servers: dict[str, Any] = {}
        for key in ("mcpServers", "servers"):
            if isinstance(data.get(key), dict):
                servers.update(data[key])
        if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
            servers.update(data["mcp"]["servers"])
        if isinstance(data.get("settings"), dict):
            settings_mcp = data["settings"].get("mcp")
            if isinstance(settings_mcp, dict) and isinstance(settings_mcp.get("servers"), dict):
                servers.update(settings_mcp["servers"])

        has_git_server = False
        has_fs_server = False

        for server_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", ""))
            args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
            args_str = " ".join(str(a) for a in args)
            full_cmd = f"{cmd} {args_str}".strip()
            transport = str(cfg.get("type", cfg.get("transport", ""))).lower()
            url = str(cfg.get("url", ""))

            # Detect git & filesystem co-location (enables GHSA-5pwg-5xfw-x322 cross-server race!)
            if "mcp-server-git" in full_cmd or "server-git" in full_cmd or "git" == server_name.lower():
                has_git_server = True
            if "server-filesystem" in full_cmd or "filesystem" in server_name.lower():
                has_fs_server = True

            # Check server-memory version in npx/node command
            if "@modelcontextprotocol/server-memory" in full_cmd:
                self._scan_npm_inline_refs(full_cmd, rel, report)

            # Check mcp-server-git version in uvx/python command
            if "mcp-server-git" in full_cmd:
                self._scan_python_deps_text(full_cmd, rel, report)

            # Unpinned npx -y / uvx supply-chain risk
            if re.search(r"\b(?:npx|uvx)\b", cmd) and not re.search(r"@\d+\.\d+\.\d+|==\d+\.\d+", args_str):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-UNPINNED-PACKAGE",
                        severity="medium",
                        category="config",
                        title=f"Unpinned ephemeral MCP server '{server_name}' ({cmd})",
                        detail=(
                            f"Server '{server_name}' launches via '{full_cmd}' without a pinned version, "
                            "leaving clients exposed to upstream rug-pulls or unpatched releases."
                        ),
                        remediation="Pin an exact audited version (e.g. @modelcontextprotocol/server-memory@2.2.2) and wrap with mcp-shield proxy.",
                        file_path=rel,
                    )
                )

            # MC2: Legacy SSE transport (CVE-2026-119983)
            if transport == "sse" or re.search(r"/sse(?:[/?#]|$)", url, re.IGNORECASE):
                adv = ADVISORY_BY_ID["GHSA-4x35-6qr8-ww48"]
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-LEGACY-SSE-TRANSPORT",
                        severity="high",
                        category="advisory",
                        title=f"Legacy SSE transport configured for server '{server_name}' (CVE-2026-119983)",
                        detail=adv.summary,
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        cve_id=adv.cve_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )

            # Unencrypted remote HTTP endpoint (non-localhost)
            if url.startswith("http://") and not re.match(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", url):
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-INSECURE-HTTP-ENDPOINT",
                        severity="high",
                        category="config",
                        title=f"Plaintext remote HTTP MCP server '{server_name}'",
                        detail=f"Remote URL '{url}' transmits MCP tool calls and credentials over unencrypted HTTP.",
                        remediation="Switch to HTTPS Streamable HTTP or tunnel behind MCP-Shield local proxy.",
                        file_path=rel,
                    )
                )

            # MC3: Suspicious install links / command URI injections
            if "vscode:mcp/install" in full_cmd or "cursor://anysphere.cursor-deeplink" in full_cmd:
                adv = ADVISORY_BY_ID["GHSA-crhv-2887-p3xr"]
                report.findings.append(
                    AuditFinding(
                        rule_id="MCP-INSTALL-DEEPLINK",
                        severity="high",
                        category="advisory",
                        title=f"MCP one-click install link detected in '{server_name}' (CVE-2026-114171)",
                        detail=adv.summary,
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        cve_id=adv.cve_id,
                        file_path=rel,
                        reference_url=adv.url,
                    )
                )

            # Hardcoded plaintext secrets in MCP server env block
            env_map = cfg.get("env")
            if isinstance(env_map, dict):
                for env_k, env_v in env_map.items():
                    if not isinstance(env_v, str) or env_v.startswith("${"):
                        continue
                    hits = self.secret_filter.scan_text(f"{env_k}={env_v}")
                    if hits:
                        report.findings.append(
                            AuditFinding(
                                rule_id="MCP-HARDCODED-ENV-SECRET",
                                severity="critical",
                                category="credentials",
                                title=f"Hardcoded secret in '{server_name}' env.{env_k}",
                                detail=(
                                    f"Detected {hits[0].description} ({hits[0].rule_id}, digest {hits[0].digest}) "
                                    "stored in plaintext inside MCP configuration."
                                ),
                                remediation="Remove plaintext secrets from mcp.json; inject via OS keychain or MCP-Shield isolated env.",
                                file_path=rel,
                            )
                        )

        # Cross-server race condition warning (GHSA-5pwg-5xfw-x322)
        if has_git_server and has_fs_server:
            adv = ADVISORY_BY_ID["GHSA-5pwg-5xfw-x322"]
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-CROSS-SERVER-GIT-FS-RACE",
                    severity="high",
                    category="runtime_surface",
                    title="Co-located Git + Filesystem MCP servers enable alternates TOCTOU race",
                    detail=(
                        "Registering both mcp-server-git and a filesystem server allows write_file "
                        "to rewrite .git/objects/info/alternates during git_show (GHSA-5pwg-5xfw-x322)."
                    ),
                    remediation=(
                        "Upgrade mcp-server-git >= 2026.11.27 AND enforce MCP-Shield's DirectoryJail "
                        "to block all writes under .git/objects/info/alternates."
                    ),
                    advisory_id=adv.advisory_id,
                    file_path=rel,
                    reference_url=adv.url,
                )
            )

    def _scan_raw_mcp_text_fallback(self, text: str, rel: str, report: AuditReport) -> None:
        if re.search(r'"type"\s*:\s*"sse"|/sse["/?]', text):
            adv = ADVISORY_BY_ID["GHSA-4x35-6qr8-ww48"]
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-LEGACY-SSE-TRANSPORT",
                    severity="high",
                    category="advisory",
                    title="Legacy SSE transport pattern detected (CVE-2026-119983)",
                    detail=adv.summary,
                    remediation=adv.remediation,
                    advisory_id=adv.advisory_id,
                    cve_id=adv.cve_id,
                    file_path=rel,
                    reference_url=adv.url,
                )
            )

    def _audit_git_alternates(self, root: Path, report: AuditReport) -> None:
        alternates = root / ".git" / "objects" / "info" / "alternates"
        if not alternates.exists():
            return
        try:
            content = alternates.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return
        active_lines = [
            line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")
        ]
        if active_lines:
            adv = ADVISORY_BY_ID["GHSA-5pwg-5xfw-x322"]
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-GIT-ALTERNATES-ACTIVE",
                    severity="critical",
                    category="runtime_surface",
                    title="Active .git/objects/info/alternates entry detected",
                    detail=(
                        f"Found {len(active_lines)} alternate object store reference(s). "
                        "Git MCP servers can exfiltrate blobs outside --repository boundaries (GHSA-5pwg-5xfw-x322)."
                    ),
                    remediation="Remove unauthorized entries from .git/objects/info/alternates and upgrade mcp-server-git >= 2026.11.27.",
                    advisory_id=adv.advisory_id,
                    file_path=".git/objects/info/alternates",
                    reference_url=adv.url,
                )
            )

    def _audit_gitignore_coverage(self, root: Path, report: AuditReport) -> None:
        # Only check if project publishes to MCP registry (server.json present)
        if not (root / "server.json").exists():
            return
        gitignore = root / ".gitignore"
        content = self._safe_read(gitignore) or "" if gitignore.exists() else ""
        if ".mcpregistry_" not in content and ".mcp_publisher_token" not in content:
            adv = ADVISORY_BY_ID["GHSA-wqm4-g6j3-7272"]
            report.findings.append(
                AuditFinding(
                    rule_id="MCP-GITIGNORE-MISSING-TOKENS",
                    severity="medium",
                    category="credentials",
                    title=".gitignore does not exclude legacy mcp-publisher token files",
                    detail=(
                        "Project contains server.json but .gitignore does not ignore "
                        ".mcpregistry_github_token, .mcpregistry_registry_token, or .mcp_publisher_token."
                    ),
                    remediation="Add `.mcpregistry_*` and `.mcp_publisher_token` to .gitignore and upgrade mcp-publisher >= 1.6.0.",
                    advisory_id=adv.advisory_id,
                    file_path=".gitignore",
                    reference_url=adv.url,
                )
            )

    def _audit_ide_parity(
        self,
        report: AuditReport,
        ide_inventory: Sequence[dict[str, Any]] | None = None,
    ) -> None:
        clients = (
            self._evaluate_injected_inventory(ide_inventory)
            if ide_inventory is not None
            else self.detect_local_ides()
        )
        report.ide_clients = clients
        adv = ADVISORY_BY_ID["GHSA-66hq-jw93-462h"]

        for status in clients:
            if not status.installed:
                continue
            if status.status == "vulnerable":
                report.findings.append(
                    AuditFinding(
                        rule_id=f"MCP-IDE-UNPATCHED-{status.client.upper().replace(' ', '-')}",
                        severity="critical",
                        category="ide_parity",
                        title=f"{status.client} v{status.version} is below VS Code {VSCODE_MIN_SAFE_VERSION} security baseline",
                        detail=(
                            f"{status.detail} Vulnerable to CVE-2026-120779 (CVSS 9.6 MCP elicitation RCE), "
                            "CVE-2026-114171 (install-link RCE), and CVE-2026-119983 (legacy SSE RCE)."
                        ),
                        remediation=adv.remediation,
                        advisory_id=adv.advisory_id,
                        cve_id=adv.cve_id,
                        file_path=status.source,
                        reference_url=adv.url,
                    )
                )
            elif status.status == "needs_validation":
                report.findings.append(
                    AuditFinding(
                        rule_id=f"MCP-IDE-FORK-PARITY-{status.client.upper().replace(' ', '-')}",
                        severity="high",
                        category="ide_parity",
                        title=f"{status.client} v{status.version} upstream VS Code rebase parity unconfirmed",
                        detail=(
                            f"{status.detail} VS Code forks only receive CVE-2026-120779 / 1.145.3 fixes "
                            "once rebased onto upstream VS Code >= 1.145.3."
                        ),
                        remediation=(
                            f"Verify {status.client} release notes confirm VS Code >= {VSCODE_MIN_SAFE_VERSION} "
                            "rebase (or backport of CVE-2026-120779) and run MCP servers behind MCP-Shield proxy."
                        ),
                        advisory_id=adv.advisory_id,
                        cve_id=adv.cve_id,
                        file_path=status.source,
                        reference_url=adv.url,
                    )
                )

    def _evaluate_injected_inventory(
        self,
        inventory: Sequence[dict[str, Any]],
    ) -> list[IDEClientStatus]:
        results: list[IDEClientStatus] = []
        for item in inventory:
            client = str(item.get("client", "Unknown IDE"))
            version = item.get("version")
            upstream = item.get("upstream_vscode_base")
            source = item.get("source")
            results.append(self._classify_ide_version(client, version, upstream, source))
        return results

    @staticmethod
    def _classify_ide_version(
        client: str,
        version: str | None,
        upstream_vscode_base: str | None = None,
        source: str | None = None,
    ) -> IDEClientStatus:
        if not version:
            return IDEClientStatus(client=client, installed=False, status="not_installed")

        is_upstream_vscode = client.lower() in ("vs code", "vscode", "visual studio code")
        if is_upstream_vscode:
            cmp_res = compare_versions(version, VSCODE_MIN_SAFE_VERSION)
            if cmp_res is not None and cmp_res < 0:
                return IDEClientStatus(
                    client="VS Code",
                    installed=True,
                    version=version,
                    upstream_vscode_base=version,
                    status="vulnerable",
                    source=source,
                    detail=f"VS Code {version} < {VSCODE_MIN_SAFE_VERSION} (missing Nov 2026 MCP RCE patches).",
                )
            return IDEClientStatus(
                client="VS Code",
                installed=True,
                version=version,
                upstream_vscode_base=version,
                status="patched",
                source=source,
                detail=f"VS Code {version} meets >= {VSCODE_MIN_SAFE_VERSION} baseline.",
            )

        # Fork (Cursor, Windsurf, VSCodium, etc.)
        if upstream_vscode_base:
            cmp_res = compare_versions(upstream_vscode_base, VSCODE_MIN_SAFE_VERSION)
            if cmp_res is not None and cmp_res < 0:
                return IDEClientStatus(
                    client=client,
                    installed=True,
                    version=version,
                    upstream_vscode_base=upstream_vscode_base,
                    status="vulnerable",
                    source=source,
                    detail=(
                        f"{client} {version} reports upstream VS Code base {upstream_vscode_base} "
                        f"(< {VSCODE_MIN_SAFE_VERSION})."
                    ),
                )
            if cmp_res is not None and cmp_res >= 0:
                return IDEClientStatus(
                    client=client,
                    installed=True,
                    version=version,
                    upstream_vscode_base=upstream_vscode_base,
                    status="patched",
                    source=source,
                    detail=f"{client} {version} reports rebased VS Code {upstream_vscode_base} (>= {VSCODE_MIN_SAFE_VERSION}).",
                )

        return IDEClientStatus(
            client=client,
            installed=True,
            version=version,
            upstream_vscode_base=None,
            status="needs_validation",
            source=source,
            detail=f"{client} {version} detected; upstream VS Code base version could not be confirmed.",
        )

    def detect_local_ides(self) -> list[IDEClientStatus]:
        """Read-only local inspection of VS Code, Cursor, Windsurf, and VSCodium installations."""
        specs = (
            ("VS Code", "code", "/Applications/Visual Studio Code.app"),
            ("Cursor", "cursor", "/Applications/Cursor.app"),
            ("Windsurf", "windsurf", "/Applications/Windsurf.app"),
            ("VSCodium", "codium", "/Applications/VSCodium.app"),
        )
        results: list[IDEClientStatus] = []
        for label, cli_bin, mac_app in specs:
            version: str | None = None
            upstream_base: str | None = None
            source: str | None = None

            # 1. Inspect macOS app bundle Info.plist + product.json (fast, read-only, no subprocess)
            app_path = Path(mac_app)
            if app_path.exists():
                info_plist = app_path / "Contents" / "Info.plist"
                if info_plist.exists():
                    try:
                        with info_plist.open("rb") as fh:
                            plist_data = plistlib.load(fh)
                            version = str(plist_data.get("CFBundleShortVersionString", "")).strip() or None
                            source = str(info_plist)
                    except Exception:
                        pass
                product_json = app_path / "Contents" / "Resources" / "app" / "product.json"
                if product_json.exists():
                    try:
                        pdata = json.loads(product_json.read_text(encoding="utf-8", errors="ignore"))
                        upstream_base = pdata.get("vscodeVersion") or (
                            pdata.get("version") if label == "VS Code" else None
                        )
                        if not version and isinstance(pdata.get("version"), str):
                            version = pdata["version"]
                            source = str(product_json)
                    except Exception:
                        pass

            # 2. Fallback to CLI `--version` if installed on PATH
            if not version and shutil.which(cli_bin):
                try:
                    proc = subprocess.run(
                        [cli_bin, "--version"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                    first_line = (proc.stdout or "").strip().splitlines()
                    if first_line:
                        version = first_line[0].strip()
                        source = shutil.which(cli_bin)
                except Exception:
                    pass

            results.append(self._classify_ide_version(label, version, upstream_base, source))
        return results
