// Stateless 5-second MCP Supply-Chain & IDE Patch-Parity Diagnostic Engine
// Mirrors mcp_shield/auditor.py rules with zero persistence & zero PII logging.

const VSCODE_MIN_SAFE = [1, 145, 3];

const SECRET_RULES = [
  { id: "SECRET-GITHUB-PAT", label: "GitHub Access Token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g },
  { id: "SECRET-GITHUB-FINEGRAINED", label: "GitHub Fine-Grained PAT", re: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  { id: "SECRET-ANTHROPIC-KEY", label: "Anthropic API Key", re: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,180}\b/g },
  { id: "SECRET-OPENAI-KEY", label: "OpenAI / sk- API Key", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,180}\b/g },
  { id: "SECRET-AWS-ACCESS-KEY", label: "AWS Access Key ID", re: /\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b/g },
  { id: "SECRET-STRIPE-KEY", label: "Stripe Secret Key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b/g },
  { id: "SECRET-SLACK-TOKEN", label: "Slack API Token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,128}\b/g },
  { id: "SECRET-PRIVATE-KEY", label: "PEM Private Key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { id: "SECRET-DB-URI", label: "Database URI with Password", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^/\s:@]+:[^/\s@]+@[^\s"']+/g },
];

const SEVERITY_WEIGHTS = { critical: 35, high: 22, medium: 12, low: 5, info: 0 };

function parseVersion(raw) {
  if (!raw || typeof raw !== "string") return null;
  const m = raw.trim().match(/v?(\d+(?:\.\d+){1,3})/);
  if (!m) return null;
  return m[1].split(".").map((n) => Number.parseInt(n, 10));
}

function compareVersions(a, b) {
  if (!a || !b) return null;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const va = a[i] || 0;
    const vb = b[i] || 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

function isBelow(raw, minSafeTuple) {
  const parsed = parseVersion(raw);
  if (!parsed) return null;
  return compareVersions(parsed, minSafeTuple) < 0;
}

export function analyzeMcpInput({ configText = "", ideClient = "", ideVersion = "", upstreamBase = "" }) {
  const findings = [];
  const seen = new Set();
  const text = typeof configText === "string" ? configText : "";

  function pushFinding(f) {
    const key = `${f.rule_id}::${f.title}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  }

  // 1. GHSA-6whf-f7gm-x9cg: MCP Registry < 1.8.1 or *.github.io domain proof
  const regMatch = text.match(/github\.com\/modelcontextprotocol\/registry\s+v?([0-9]+\.[0-9]+\.[0-9]+)/);
  if (regMatch && isBelow(regMatch[1], [1, 8, 1])) {
    pushFinding({
      rule_id: "MCP-ADV-REGISTRY-GHPAGES",
      severity: "high",
      advisory_id: "GHSA-6whf-f7gm-x9cg",
      title: `Vulnerable MCP Registry v${regMatch[1]} (GitHub Pages namespace takeover)`,
      detail: "Registry < 1.8.1 accepted GitHub Pages (*.github.io) site control as domain proof for org namespaces.",
      remediation: "Upgrade github.com/modelcontextprotocol/registry to >= 1.8.1 (Fix #1506) and use GitHub OAuth/OIDC.",
      url: "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg",
    });
  }
  if (/\.github\.io\b/i.test(text)) {
    pushFinding({
      rule_id: "MCP-REGISTRY-GHPAGES-DOMAIN",
      severity: "high",
      advisory_id: "GHSA-6whf-f7gm-x9cg",
      title: "GitHub Pages (*.github.io) domain referenced in MCP manifest/config",
      detail: "Collaborators with Pages deploy access could publish unauthorized servers under your org namespace on Registry < 1.8.1.",
      remediation: "Remove *.github.io domain auth references and upgrade Registry to >= 1.8.1.",
      url: "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg",
    });
  }

  // 2. GHSA-wqm4-g6j3-7272: mcp-publisher < 1.6.0 or legacy credential files
  const pubMatch = text.match(/mcp-publisher[^\n]{0,40}?v?([0-9]+\.[0-9]+\.[0-9]+)/);
  if (pubMatch && isBelow(pubMatch[1], [1, 6, 0])) {
    pushFinding({
      rule_id: "MCP-ADV-PUBLISHER-CRED",
      severity: "high",
      advisory_id: "GHSA-wqm4-g6j3-7272",
      title: `Vulnerable mcp-publisher v${pubMatch[1]} (working-dir credential leak)`,
      detail: "mcp-publisher < 1.6.0 wrote intermediate GitHub and registry tokens into the current working directory.",
      remediation: "Upgrade mcp-publisher to >= 1.6.0 (Fix #1166), rotate leaked tokens, and add .mcpregistry_* to .gitignore.",
      url: "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272",
    });
  }
  if (/\.(?:mcpregistry_github_token|mcpregistry_registry_token|mcp_publisher_token)\b/.test(text)) {
    pushFinding({
      rule_id: "MCP-CRED-LEAK-FILE",
      severity: "critical",
      advisory_id: "GHSA-wqm4-g6j3-7272",
      title: "Legacy mcp-publisher token filename referenced in config/repo",
      detail: "Detected reference to .mcpregistry_github_token, .mcpregistry_registry_token, or .mcp_publisher_token.",
      remediation: "Purge legacy token files from working tree & git history, rotate credentials, and upgrade mcp-publisher >= 1.6.0.",
      url: "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272",
    });
  }

  // 3. GHSA-48j5-hj63-c82c: @modelcontextprotocol/server-memory < 2.2.2
  const memRegex = /@modelcontextprotocol\/server-memory(?:@([^\s"',;`]+)|"\s*:\s*"([^"]+)")?/g;
  let memMatch;
  while ((memMatch = memRegex.exec(text)) !== null) {
    const ver = memMatch[1] || memMatch[2] || "unpinned";
    if (ver === "unpinned" || ver === "latest" || ver === "*" || isBelow(ver, [2, 2, 2])) {
      pushFinding({
        rule_id: "MCP-ADV-SERVER-MEMORY",
        severity: "high",
        advisory_id: "GHSA-48j5-hj63-c82c",
        title: `Vulnerable or unpinned @modelcontextprotocol/server-memory (${ver})`,
        detail: "saveGraph temp-path symlink race exposes protected 0600 files via symlinked chmod/rename (CVSS 4.2 base / 7.8 env).",
        remediation: "Pin @modelcontextprotocol/server-memory@2.2.2+ and wrap behind MCP-Shield's anti-symlink DirectoryJail.",
        url: "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-48j5-hj63-c82c",
      });
      break;
    }
  }

  // 4. GHSA-5pwg-5xfw-x322: mcp-server-git < 2026.11.27 + co-location race + alternates
  const gitRegex = /mcp-server-git(?:\s*(?:==|~=|>=|<=|@)\s*['"]?([0-9]+(?:\.[0-9]+)+))?/g;
  let gitMatch;
  while ((gitMatch = gitRegex.exec(text)) !== null) {
    const ver = gitMatch[1] || "unpinned";
    if (ver === "unpinned" || isBelow(ver, [2026, 11, 27])) {
      pushFinding({
        rule_id: "MCP-ADV-SERVER-GIT",
        severity: "high",
        advisory_id: "GHSA-5pwg-5xfw-x322",
        title: `Vulnerable or unpinned mcp-server-git (${ver})`,
        detail: "git_show can read objects outside --repository via concurrent .git/objects/info/alternates rewrite.",
        remediation: "Upgrade mcp-server-git >= 2026.11.27 (PR #5677) and block .git/objects/info/alternates writes in MCP-Shield.",
        url: "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322",
      });
      break;
    }
  }
  if (/\.git\/objects\/info\/alternates/i.test(text)) {
    pushFinding({
      rule_id: "MCP-GIT-ALTERNATES-ACTIVE",
      severity: "critical",
      advisory_id: "GHSA-5pwg-5xfw-x322",
      title: "Direct reference to .git/objects/info/alternates detected",
      detail: "External Git alternate object stores break --repository confinement in mcp-server-git.",
      remediation: "Remove unauthorized alternates entries and enforce MCP-Shield DirectoryJail Git internals lock.",
      url: "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322",
    });
  }

  // 5. Parse JSON MCP config if valid for structural & cross-server checks
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }

  let hasGitServer = /mcp-server-git|server-git/i.test(text);
  let hasFsServer = /server-filesystem/i.test(text);

  if (parsed && typeof parsed === "object") {
    const servers = {
      ...(parsed.mcpServers && typeof parsed.mcpServers === "object" ? parsed.mcpServers : {}),
      ...(parsed.servers && typeof parsed.servers === "object" ? parsed.servers : {}),
      ...(parsed.mcp && parsed.mcp.servers && typeof parsed.mcp.servers === "object" ? parsed.mcp.servers : {}),
      ...(parsed.settings && parsed.settings.mcp && parsed.settings.mcp.servers ? parsed.settings.mcp.servers : {}),
    };

    for (const [name, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object") continue;
      const cmd = String(cfg.command || "");
      const args = Array.isArray(cfg.args) ? cfg.args.map(String).join(" ") : "";
      const fullCmd = `${cmd} ${args}`;
      const transport = String(cfg.type || cfg.transport || "").toLowerCase();
      const url = String(cfg.url || "");

      if (/mcp-server-git|server-git/i.test(fullCmd) || name.toLowerCase() === "git") hasGitServer = true;
      if (/server-filesystem/i.test(fullCmd) || name.toLowerCase() === "filesystem") hasFsServer = true;

      if (transport === "sse" || /\/sse(?:[/?#]|$)/i.test(url)) {
        pushFinding({
          rule_id: "MCP-LEGACY-SSE-TRANSPORT",
          severity: "high",
          advisory_id: "GHSA-4x35-6qr8-ww48",
          cve_id: "CVE-2026-119983",
          title: `Legacy SSE transport enabled on '${name}' (CVE-2026-119983, CVSS 8.8)`,
          detail: "Legacy SSE endpoints expose unpatched VS Code (< 1.145.3) and fork clients to RCE.",
          remediation: "Migrate to Streamable HTTP POST or wrap behind MCP-Shield HTTP firewall.",
          url: "https://github.com/briiirussell/cybersecurity-skills/issues/265",
        });
      }

      if (/^http:\/\//i.test(url) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(url)) {
        pushFinding({
          rule_id: "MCP-INSECURE-HTTP-ENDPOINT",
          severity: "high",
          title: `Unencrypted remote HTTP MCP endpoint on '${name}'`,
          detail: "Remote MCP traffic over plaintext HTTP leaks tool arguments and tokens in transit.",
          remediation: "Switch to HTTPS Streamable HTTP with TLS verification.",
        });
      }

      if (/\b(?:npx|uvx)\b/.test(cmd) && !/@\d+\.\d+\.\d+|==\d+\.\d+/.test(args)) {
        pushFinding({
          rule_id: "MCP-UNPINNED-PACKAGE",
          severity: "medium",
          title: `Unpinned ephemeral MCP server '${name}' (${cmd})`,
          detail: "Running npx/uvx without a pinned version allows silent upstream rug-pulls.",
          remediation: "Pin exact audited package versions and lock via mcp-shield audit in CI.",
        });
      }
    }
  } else {
    // Fallback SSE regex on partial/JSONC pastes
    if (/"type"\s*:\s*"sse"|\/sse["/?]/i.test(text)) {
      pushFinding({
        rule_id: "MCP-LEGACY-SSE-TRANSPORT",
        severity: "high",
        advisory_id: "GHSA-4x35-6qr8-ww48",
        cve_id: "CVE-2026-119983",
        title: "Legacy SSE transport detected (CVE-2026-119983, CVSS 8.8)",
        detail: "Legacy SSE endpoints expose unpatched VS Code (< 1.145.3) and fork clients to RCE.",
        remediation: "Migrate to Streamable HTTP and verify IDE patch parity >= 1.145.3.",
        url: "https://github.com/briiirussell/cybersecurity-skills/issues/265",
      });
    }
  }

  if (hasGitServer && hasFsServer) {
    pushFinding({
      rule_id: "MCP-CROSS-SERVER-GIT-FS-RACE",
      severity: "high",
      advisory_id: "GHSA-5pwg-5xfw-x322",
      title: "Co-located Git + Filesystem MCP servers enable alternates TOCTOU race",
      detail: "Combining mcp-server-git with server-filesystem lets write_file rewrite .git/objects/info/alternates mid-git_show.",
      remediation: "Upgrade mcp-server-git >= 2026.11.27 and enable MCP-Shield DirectoryJail Git internals write lock.",
      url: "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322",
    });
  }

  // 6. Hardcoded secret scan (returns rule ID only — NEVER echoes secret value!)
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    if (rule.re.test(text)) {
      pushFinding({
        rule_id: rule.id,
        severity: "critical",
        title: `Plaintext ${rule.label} exposed in MCP config`,
        detail: "Hardcoded credentials inside mcp.json or env blocks can be exfiltrated by prompt-injected tools or committed to Git.",
        remediation: "Rotate this credential immediately and run servers behind MCP-Shield's sanitized env & secret redactor.",
      });
    }
  }

  // 7. IDE Client Patch Parity Check (MC1 / CVE-2026-120779 CVSS 9.6)
  let ideResult = null;
  const cleanClient = String(ideClient || "").trim();
  const cleanVer = String(ideVersion || "").trim();
  const cleanUpstream = String(upstreamBase || "").trim();

  if (cleanClient && cleanVer) {
    const isVsCode = /^(?:vs\s*code|vscode|visual studio code)$/i.test(cleanClient);
    if (isVsCode) {
      if (isBelow(cleanVer, VSCODE_MIN_SAFE)) {
        ideResult = { client: "VS Code", version: cleanVer, status: "vulnerable" };
        pushFinding({
          rule_id: "MCP-IDE-UNPATCHED-VS-CODE",
          severity: "critical",
          advisory_id: "GHSA-66hq-jw93-462h",
          cve_id: "CVE-2026-120779",
          title: `VS Code ${cleanVer} is vulnerable to CVE-2026-120779 (CVSS 9.6)`,
          detail: "VS Code <= 1.145.2 allows MCP elicitation notification text to execute arbitrary command: links (plus install-link & SSE RCEs).",
          remediation: "Upgrade VS Code to >= 1.145.3 immediately and run MCP-Shield runtime elicitation filtering.",
          url: "https://github.com/briiirussell/cybersecurity-skills/issues/265",
        });
      } else {
        ideResult = { client: "VS Code", version: cleanVer, status: "patched" };
      }
    } else {
      // Fork (Cursor, Windsurf, VSCodium)
      if (cleanUpstream && isBelow(cleanUpstream, VSCODE_MIN_SAFE)) {
        ideResult = { client: cleanClient, version: cleanVer, upstream_vscode_base: cleanUpstream, status: "vulnerable" };
        pushFinding({
          rule_id: `MCP-IDE-UNPATCHED-${cleanClient.toUpperCase().replace(/[^A-Z0-9]+/g, "-")}`,
          severity: "critical",
          advisory_id: "GHSA-66hq-jw93-462h",
          cve_id: "CVE-2026-120779",
          title: `${cleanClient} ${cleanVer} runs unpatched VS Code base ${cleanUpstream} (< 1.145.3)`,
          detail: "Upstream VS Code base is below 1.145.3, exposing the IDE MCP client to CVE-2026-120779 (CVSS 9.6).",
          remediation: `Update ${cleanClient} to a build rebased on VS Code >= 1.145.3 and enforce MCP-Shield elicitation link sanitization.`,
          url: "https://github.com/briiirussell/cybersecurity-skills/issues/265",
        });
      } else if (cleanUpstream && !isBelow(cleanUpstream, VSCODE_MIN_SAFE)) {
        ideResult = { client: cleanClient, version: cleanVer, upstream_vscode_base: cleanUpstream, status: "patched" };
      } else {
        ideResult = { client: cleanClient, version: cleanVer, upstream_vscode_base: null, status: "needs_validation" };
        pushFinding({
          rule_id: `MCP-IDE-FORK-PARITY-${cleanClient.toUpperCase().replace(/[^A-Z0-9]+/g, "-")}`,
          severity: "high",
          advisory_id: "GHSA-66hq-jw93-462h",
          cve_id: "CVE-2026-120779",
          title: `${cleanClient} ${cleanVer} upstream VS Code 1.145.3 rebase parity unconfirmed`,
          detail: "VS Code forks only receive CVE-2026-120779 / 1.145.3 fixes once rebased. Confirm product.json vscodeVersion >= 1.145.3.",
          remediation: "Run `mcp-shield audit . --check-ides` locally to inspect product.json and wrap MCP servers behind MCP-Shield proxy.",
          url: "https://github.com/briiirussell/cybersecurity-skills/issues/265",
        });
      }
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + (SEVERITY_WEIGHTS[f.severity] || 0), 0)
  );
  const grade =
    riskScore === 0 ? "A+" : riskScore <= 15 ? "A" : riskScore <= 30 ? "B" : riskScore <= 55 ? "C" : riskScore <= 75 ? "D" : "F";

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }

  return {
    stateless: true,
    risk_score: riskScore,
    grade,
    passed: counts.critical === 0 && counts.high === 0,
    counts,
    ide_parity: ideResult,
    findings,
    recommended_cli: "mcp-shield proxy --mode stdio --root ./workspace --secret-mode redact -- npx -y @modelcontextprotocol/server-memory@2.2.2",
  };
}
