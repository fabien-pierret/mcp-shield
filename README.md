# MCP-Shield — Runtime Firewall Proxy & Continuous Supply-Chain Auditor for MCP

**Open-Source MIT · Pure Python 3 Stdlib (Zero Dependencies) · Stdio & Streamable HTTP Proxy · Blocking SARIF 2.1.0 CI Gate**

- **Live 5-Second Stateless Diagnostic:** [https://mcpshield.wallstreetdebug.com](https://mcpshield.wallstreetdebug.com)
- **Open-Source Repository (MIT):** [https://github.com/SiliconDeskHQ/mcp-shield](https://github.com/SiliconDeskHQ/mcp-shield)
- **Project Hub:** [https://wallstreetdebug.com](https://wallstreetdebug.com)
- **Updates:** [@SiliconDeskHQ](https://x.com/SiliconDeskHQ)

---

## Why MCP-Shield?

Existing MCP scanners only inspect static server manifests and miss live runtime exploits, cross-server races, leaked registry credentials, and IDE fork patch drift.

**Verified Empirical Context (2026-12-01):**
- **208,719** public MCP repositories on GitHub (GitHub Search API)
- **14 + 20 official GHSAs** published on `modelcontextprotocol/registry` & `modelcontextprotocol/servers`
- **308 active US federal cybersecurity grants** (Grants.gov API v1)

### Primary-Source Advisories Covered & Reproduced in Sandbox

| Advisory / CVE | Affected Component | Attack Vector | MCP-Shield Control |
|---|---|---|---|
| [GHSA-6whf-f7gm-x9cg](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg) | `modelcontextprotocol/registry < 1.8.1` | GitHub Pages (`*.github.io`) control grants org registry namespace publishing rights | CLI/CI Audit + Namespace Rule |
| [GHSA-wqm4-g6j3-7272](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272) | `mcp-publisher < 1.6.0` | Login leaves `.mcpregistry_github_token`, `.mcpregistry_registry_token`, `.mcp_publisher_token` in working dir | Credential Scanner + Runtime Write Block |
| [GHSA-48j5-hj63-c82c](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-48j5-hj63-c82c) | `@modelcontextprotocol/server-memory < 2.2.2` | `saveGraph` `.tmp` symlink race applies `chmod`/`rename` to external `0600` files (CVSS 4.2 / 7.8 env) | Anti-Symlink `DirectoryJail` + `O_NOFOLLOW` Atomic Write |
| [GHSA-5pwg-5xfw-x322](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322) | `mcp-server-git < 2026.11.27` | Co-located `write_file` rewrites `.git/objects/info/alternates` mid-`git_show` to read sibling repos | `.git/objects/info/alternates` Write Lock + Co-Location Audit |
| [CVE-2026-120779 / #265](https://github.com/briiirussell/cybersecurity-skills/issues/265) | `VS Code < 1.145.3` & Forks (Cursor, Windsurf, VSCodium) | MCP elicitation `command:` link RCE (CVSS 9.6), install-link RCE (8.8), legacy SSE RCE (8.8) | Local IDE Parity Check (`product.json`) + Elicitation Link Sanitizer |

---

## Quick Start

### 1. Instant Supply-Chain & IDE Patch-Parity Audit

```bash
# Audit current workspace + local VS Code / Cursor / Windsurf / VSCodium patch parity
python3 -m mcp_shield audit . --fail-on high

# Generate SARIF 2.1.0 for GitHub Code Scanning
python3 -m mcp_shield audit . --format sarif --fail-on high --output mcp-shield.sarif

# Inspect verified advisory catalog
python3 -m mcp_shield advisories
```

### 2. Drop-In Runtime Firewall Proxy (Stdio & Streamable HTTP)

**Stdio mode** (sanitizes child environment, enforces anti-symlink jail, blocks `.git/objects/info/alternates`, redacts secrets, deduplicates mutating writes):

```bash
python3 -m mcp_shield proxy --mode stdio \
  --root ./workspace \
  --secret-mode redact \
  --idempotency-ttl 300 \
  --audit-log .mcp-shield/audit.jsonl \
  -- npx -y @modelcontextprotocol/server-memory@2.2.2
```

**Streamable HTTP mode** (blocks legacy SSE downgrades, supports `Idempotency-Key` HTTP header, exposes `/healthz` and `/metrics`):

```bash
python3 -m mcp_shield proxy --mode http \
  --listen 127.0.0.1:8787 \
  --upstream http://127.0.0.1:3001/mcp \
  --root ./workspace \
  --secret-mode block
```

### 3. Blocking GitHub Action CI

Add to `.github/workflows/mcp-shield.yml`:

```yaml
- name: MCP-Shield Security Gate
  uses: SiliconDeskHQ/mcp-shield@main
  with:
    path: "."
    fail-on: "high"
    sarif-output: "mcp-shield.sarif"
```

### 4. Run Sandbox Exploit Reproduction & Contract Suite

```bash
pytest -v
```

---

## Licensing & Hosted Tiers

| Tier | Price | Included |
|---|---|---|
| **Open-Source (MIT)** | **$0 / forever** | Local CLI auditor, stdio/HTTP runtime firewall proxy, blocking GitHub Action (SARIF), sandbox exploit tests |
| **Club Pro** | **$29 / mo** | Continuous GHSA & IDE CVE advisory feed sync, signed policy packs, priority SARIF rules |
| **Team Desk (5 Seats)** | **$199 / mo** | 5 DevSecOps seats, org-wide GitHub Pages / registry namespace watch, fleet IDE parity enforcement |

License: [MIT](LICENSE)
