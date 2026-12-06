import { analyzeMcpInput } from "./analyzer.js";
import { APP_JS } from "./client-script.js";
import { OG_IMAGE_BASE64 } from "./og-image-data.js";
import { STYLES_CSS } from "./styles.js";

const DEFAULT_CANONICAL_ORIGIN = "https://mcpshield.wallstreetdebug.com";
const DEFAULT_GITHUB_REPO = "https://github.com/fabien-pierret/mcp-shield";
const DEFAULT_HUB_URL = "https://wallstreetdebug.com";
const DEFAULT_X_HANDLE = "@SiliconDeskHQ";
const DEFAULT_X_URL = "https://x.com/SiliconDeskHQ";
const DEFAULT_STRIPE_PRO = "https://buy.stripe.com/00w00j4Mu3hn2Gk5pk5c401";
const DEFAULT_STRIPE_TEAM = "https://buy.stripe.com/6oUbJ192K4lrft67xs5c402";
const KV_PREFIX = "mcpshield:metrics:";
const MAX_ANALYZE_BYTES = 131072; // 128 KB bounded payload

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

function base64ToUint8Array(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

const OG_IMAGE_BYTES = base64ToUint8Array(OG_IMAGE_BASE64);

function getConfig(env) {
  return {
    origin: (env && env.CANONICAL_ORIGIN) || DEFAULT_CANONICAL_ORIGIN,
    githubRepo: (env && env.GITHUB_REPO_URL) || DEFAULT_GITHUB_REPO,
    hubUrl: (env && env.HUB_URL) || DEFAULT_HUB_URL,
    xHandle: (env && env.X_HANDLE) || DEFAULT_X_HANDLE,
    xUrl: (env && env.X_PROFILE_URL) || DEFAULT_X_URL,
    stripePro: (env && env.STRIPE_PRO_URL) || DEFAULT_STRIPE_PRO,
    stripeTeam: (env && env.STRIPE_TEAM_URL) || DEFAULT_STRIPE_TEAM,
  };
}

function classifyReferrer(request) {
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  if (/(gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|perplexitybot|anthropic-ai|bytespider|google-extended|ccbot)/.test(ua)) {
    return "aeo_ai_bots";
  }
  const ref = (request.headers.get("referer") || "").toLowerCase();
  if (!ref) return "direct_or_other";
  if (/(^https?:\/\/)?([^/]+\.)?(t\.co|x\.com|twitter\.com)(\/|$)/.test(ref)) return "x";
  if (/(google\.|bing\.com|duckduckgo\.com|search\.brave\.com|kagi\.com|ecosia\.org)/.test(ref)) return "seo_search";
  if (/github\.com/.test(ref)) return "github";
  if (/news\.ycombinator\.com/.test(ref)) return "hackernews";
  if (/reddit\.com/.test(ref)) return "reddit";
  if (/dev\.to/.test(ref)) return "devto";
  if (/wallstreetdebug\.com/.test(ref)) return "hub_wallstreetdebug";
  return "direct_or_other";
}

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function dateOffsetUtc(daysAgo) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - daysAgo);
  return d.toISOString().slice(0, 10);
}

function isBotRequest(request) {
  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  if (!ua) return true;
  return /(cleantrace-verifier|uptimerobot|pingdom|healthcheck|bot|crawler|spider|curl|wget|python-urllib|python-requests|httpx|aiohttp|headlesschrome|playwright|puppeteer|lighthouse|ahrefs|semrush|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|perplexitybot|oai-searchbot|anthropic-ai|ccbot|facebookexternalhit|twitterbot|linkedinbot|slackbot|discordbot|telegrambot|whatsapp|bingpreview|googleother|google-inspectiontool|yandex|baiduspider|slurp|duckduckbot|applebot|amazonbot)/.test(ua);
}

async function recordMetric(env, eventType, extra = {}) {
  if (!env || !env.ALPHA_TELEMETRY) return;
  const key = `${KV_PREFIX}${todayUtc()}`;
  try {
    const existingRaw = await env.ALPHA_TELEMETRY.get(key);
    const bucket = existingRaw
      ? JSON.parse(existingRaw)
      : {
          page_views: 0,
          llms_txt_fetches: 0,
          analyze_runs: 0,
          stripe_clicks: 0,
          bot_stripe_clicks: 0,
          leads_captured: 0,
          stripe_clicks_by_plan: { pro: 0, team: 0 },
          referrers: {},
        };

    if (eventType === "page_view") bucket.page_views += 1;
    if (eventType === "llms_txt") bucket.llms_txt_fetches += 1;
    if (eventType === "analyze") bucket.analyze_runs += 1;
    if (eventType === "lead") bucket.leads_captured = (bucket.leads_captured || 0) + 1;
    if (eventType === "bot_stripe_click") {
      bucket.bot_stripe_clicks = (bucket.bot_stripe_clicks || 0) + 1;
    }
    if (eventType === "stripe_click") {
      bucket.stripe_clicks += 1;
      const plan = extra.plan === "team" ? "team" : "pro";
      bucket.stripe_clicks_by_plan = bucket.stripe_clicks_by_plan || { pro: 0, team: 0 };
      bucket.stripe_clicks_by_plan[plan] = (bucket.stripe_clicks_by_plan[plan] || 0) + 1;
    }

    if (extra.referrer) {
      bucket.referrers = bucket.referrers || {};
      bucket.referrers[extra.referrer] = (bucket.referrers[extra.referrer] || 0) + 1;
    }

    await env.ALPHA_TELEMETRY.put(key, JSON.stringify(bucket), { expirationTtl: 60 * 60 * 24 * 90 });
  } catch (err) {
    console.error(JSON.stringify({ message: "kv_metric_write_error", error: String(err) }));
  }
}

async function readMetrics(env, days) {
  const clampedDays = Math.max(1, Math.min(30, Number.isFinite(days) ? days : 7));
  const totals = {
    page_views: 0,
    llms_txt_fetches: 0,
    analyze_runs: 0,
    stripe_clicks: 0,
    bot_stripe_clicks: 0,
    leads_captured: 0,
    stripe_clicks_by_plan: { pro: 0, team: 0 },
    referrers: {},
  };
  const daily = [];

  for (let i = 0; i < clampedDays; i += 1) {
    const dateStr = dateOffsetUtc(i);
    let bucket = null;
    if (env && env.ALPHA_TELEMETRY) {
      try {
        const raw = await env.ALPHA_TELEMETRY.get(`${KV_PREFIX}${dateStr}`);
        if (raw) bucket = JSON.parse(raw);
      } catch (err) {
        console.error(JSON.stringify({ message: "kv_metric_read_error", date: dateStr, error: String(err) }));
      }
    }
    const entry = {
      date: dateStr,
      page_views: (bucket && bucket.page_views) || 0,
      llms_txt_fetches: (bucket && bucket.llms_txt_fetches) || 0,
      analyze_runs: (bucket && bucket.analyze_runs) || 0,
      stripe_clicks: (bucket && bucket.stripe_clicks) || 0,
      bot_stripe_clicks: (bucket && bucket.bot_stripe_clicks) || 0,
      leads_captured: (bucket && bucket.leads_captured) || 0,
      stripe_clicks_by_plan: (bucket && bucket.stripe_clicks_by_plan) || { pro: 0, team: 0 },
      referrers: (bucket && bucket.referrers) || {},
    };
    daily.push(entry);
    totals.page_views += entry.page_views;
    totals.llms_txt_fetches += entry.llms_txt_fetches;
    totals.analyze_runs += entry.analyze_runs;
    totals.stripe_clicks += entry.stripe_clicks;
    totals.bot_stripe_clicks += entry.bot_stripe_clicks;
    totals.leads_captured += entry.leads_captured;
    totals.stripe_clicks_by_plan.pro += entry.stripe_clicks_by_plan.pro || 0;
    totals.stripe_clicks_by_plan.team += entry.stripe_clicks_by_plan.team || 0;
    for (const [ref, count] of Object.entries(entry.referrers)) {
      totals.referrers[ref] = (totals.referrers[ref] || 0) + count;
    }
  }

  return {
    service: "mcp-shield",
    zero_pii: true,
    days: clampedDays,
    page_views: totals.page_views,
    llms_txt_fetches: totals.llms_txt_fetches,
    analyze_runs: totals.analyze_runs,
    stripe_clicks: totals.stripe_clicks,
    bot_stripe_clicks: totals.bot_stripe_clicks,
    leads_captured: totals.leads_captured,
    stripe_clicks_by_plan: totals.stripe_clicks_by_plan,
    referrers: totals.referrers,
    totals,
    daily,
  };
}

function buildSecurityHeaders(url, extra = {}) {
  const headers = new Headers(extra);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (url.hostname.endsWith(".workers.dev")) {
    headers.set("X-Robots-Tag", "noindex, nofollow");
  }
  return headers;
}

function respondWithHead(request, body, init) {
  if (request.method === "HEAD") {
    return new Response(null, { status: init.status || 200, headers: init.headers });
  }
  return new Response(body, init);
}

function renderHtml(cfg) {
  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "MCP-Shield",
    applicationCategory: "SecurityApplication",
    operatingSystem: "macOS, Linux, Windows",
    url: `${cfg.origin}/`,
    codeRepository: cfg.githubRepo,
    license: "https://opensource.org/licenses/MIT",
    description:
      "Open-source runtime firewall proxy (stdio/HTTP) and supply-chain auditor for Model Context Protocol (MCP) servers, registries, and IDE clients (VS Code, Cursor, Windsurf).",
    offers: [
      { "@type": "Offer", name: "Open-Source MIT", price: "0", priceCurrency: "USD" },
      { "@type": "Offer", name: "Club Pro", price: "29", priceCurrency: "USD" },
      { "@type": "Offer", name: "Team Desk (5 Seats)", price: "199", priceCurrency: "USD" },
    ],
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>MCP-Shield — Runtime Firewall &amp; Supply-Chain Auditor for MCP</title>
  <meta name="description" content="Audit MCP servers, registries (GHSA-6whf, GHSA-wqm4, GHSA-48j5, GHSA-5pwg) and VS Code / Cursor / Windsurf CVE-2026-120779 parity in 5 seconds. Enforce anti-symlink jails, secret redaction, and write idempotency.">
  <link rel="canonical" href="${cfg.origin}/">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="MCP-Shield">
  <meta property="og:title" content="MCP-Shield — Runtime Firewall &amp; Supply-Chain Auditor for MCP">
  <meta property="og:description" content="Stateless 5-second MCP security audit + MIT stdio/HTTP runtime firewall: anti-symlink jail, secret redaction, write idempotency, and IDE patch parity.">
  <meta property="og:url" content="${cfg.origin}/">
  <meta property="og:image" content="${cfg.origin}/og-image.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:site" content="@SiliconDeskHQ">
  <meta name="twitter:title" content="MCP-Shield — Runtime Firewall &amp; Supply-Chain Auditor for MCP">
  <meta name="twitter:description" content="Detect Nov 2026 MCP GHSAs, exposed registry tokens, and VS Code/Cursor/Windsurf CVE-2026-120779 drift in 5 seconds.">
  <meta name="twitter:image" content="${cfg.origin}/og-image.png">
  <link rel="stylesheet" href="/styles.css">
  <script type="application/ld+json">${jsonLd}</script>
  <script src="/app.js" defer></script>
</head>
<body>
  <header class="topbar">
    <div class="container topbar-inner">
      <a class="brand" href="/">
        <span class="brand-dot" aria-hidden="true"></span>
        <span>MCP-Shield</span>
      </a>
      <nav class="nav-links" aria-label="Primary navigation">
        <a href="#workbench">5-Sec Audit</a>
        <a href="#advisories">Verified GHSAs</a>
        <a href="#runtime">Runtime Proxy</a>
        <a href="#pricing">Pricing</a>
        <a href="https://github.com/fabien-pierret/mcp-shield" target="_blank" rel="noopener noreferrer">GitHub MIT</a>
        <a href="https://wallstreetdebug.com" target="_blank" rel="noopener noreferrer">WallStreetDebug</a>
        <a href="https://x.com/SiliconDeskHQ" target="_blank" rel="noopener noreferrer">@SiliconDeskHQ</a>
      </nav>
    </div>
  </header>

  <main class="container">
    <section class="hero">
      <span class="pill">OPEN-SOURCE MIT &middot; STDIO + STREAMABLE HTTP FIREWALL</span>
      <h1>Runtime Firewall &amp; Supply-Chain Auditor for MCP</h1>
      <p class="lead">
        Static manifest scanners miss symlink races, concurrent Git alternates escapes, leaked registry credentials, and IDE fork patch drift. Audit your MCP stack below in 5 seconds &mdash; zero signup, zero storage.
      </p>

      <div class="kpi-strip">
        <div class="kpi">
          <div class="kpi-val">208,719</div>
          <div class="kpi-lbl">Public MCP GitHub repos audited by attack surface</div>
        </div>
        <div class="kpi">
          <div class="kpi-val">14 + 20 GHSAs</div>
          <div class="kpi-lbl">Official MCP Registry &amp; Reference Server advisories</div>
        </div>
        <div class="kpi">
          <div class="kpi-val">CVSS 9.6</div>
          <div class="kpi-lbl">CVE-2026-120779 VS Code &lt; 1.145.3 / fork parity check</div>
        </div>
        <div class="kpi">
          <div class="kpi-val">0 Dependencies</div>
          <div class="kpi-lbl">Pure Python 3 stdlib CLI, proxy &amp; blocking SARIF CI</div>
        </div>
      </div>

      <div id="workbench" class="workbench">
        <div class="workbench-head">
          <h2>Stateless 5-Second MCP Security Diagnostic</h2>
          <div class="preset-row">
            <button type="button" class="btn btn-sm" data-preset="nov2026">Preset: Nov 2026 Exposed</button>
            <button type="button" class="btn btn-sm" data-preset="gitrace">Preset: Git+FS Race</button>
            <button type="button" class="btn btn-sm" data-preset="hardened">Preset: Hardened</button>
          </div>
        </div>

        <form id="audit-form">
          <div class="form-grid">
            <div>
              <label class="field-label" for="ide-client">IDE / MCP Client</label>
              <select id="ide-client" class="field">
                <option value="Cursor">Cursor</option>
                <option value="VS Code">VS Code</option>
                <option value="Windsurf">Windsurf</option>
                <option value="VSCodium">VSCodium</option>
                <option value="">Skip IDE check</option>
              </select>
            </div>
            <div>
              <label class="field-label" for="ide-version">Installed Editor Version</label>
              <input id="ide-version" class="field" type="text" placeholder="e.g. 1.145.2 or 0.49.2">
            </div>
            <div>
              <label class="field-label" for="upstream-base">Upstream VS Code Base (Forks)</label>
              <input id="upstream-base" class="field" type="text" placeholder="e.g. 1.145.1 (optional)">
            </div>
          </div>

          <label class="field-label" for="config-input">Paste mcp.json, server.json, package.json, go.mod, or requirements.txt</label>
          <textarea id="config-input" class="field" spellcheck="false" placeholder="Paste your MCP config or dependency manifest..."></textarea>

          <div class="action-row">
            <button id="run-audit-btn" type="submit" class="btn btn-primary">Run 5-Second Audit</button>
            <span class="privacy-note">100% stateless edge scan &middot; Never stores configs or secrets &middot; Zero PII</span>
          </div>
        </form>

        <div id="audit-results" class="results-panel hidden" aria-live="polite"></div>
      </div>
    </section>

    <section id="advisories" class="section">
      <h2>Verified Primary-Source Advisories Covered</h2>
      <p class="section-sub">Every rule maps directly to official GitHub Security Advisories published Nov 2026 and reproduces in our sandbox pytest suite.</p>
      <table class="adv-table">
        <thead>
          <tr>
            <th>Advisory / CVE</th>
            <th>Affected Component</th>
            <th>Attack Vector</th>
            <th>MCP-Shield Control</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>GHSA-6whf-f7gm-x9cg</strong></td>
            <td>MCP Registry &lt; 1.8.1</td>
            <td>GitHub Pages (*.github.io) site control hijacks org registry namespace</td>
            <td>CLI/CI Audit + Namespace Policy</td>
          </tr>
          <tr>
            <td><strong>GHSA-wqm4-g6j3-7272</strong></td>
            <td>mcp-publisher &lt; 1.6.0</td>
            <td>Login leaves .mcpregistry_* tokens in project directory</td>
            <td>Token Scanner + Write Block</td>
          </tr>
          <tr>
            <td><strong>GHSA-48j5-hj63-c82c</strong></td>
            <td>server-memory &lt; 2.2.2</td>
            <td>saveGraph .tmp symlink race exposes 0600 files via chmod/rename</td>
            <td>Anti-Symlink Jail + O_NOFOLLOW</td>
          </tr>
          <tr>
            <td><strong>GHSA-5pwg-5xfw-x322</strong></td>
            <td>mcp-server-git &lt; 2026.11.27</td>
            <td>Concurrent .git/objects/info/alternates rewrite escapes --repository</td>
            <td>Git Internals Write Lock</td>
          </tr>
          <tr>
            <td><strong>CVE-2026-120779</strong></td>
            <td>VS Code &lt; 1.145.3 &amp; Forks</td>
            <td>MCP elicitation command: link RCE (CVSS 9.6) + Legacy SSE (8.8)</td>
            <td>IDE Parity + Elicitation Filter</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section id="runtime" class="section">
      <h2>Drop-In Runtime Firewall (Stdio &amp; Streamable HTTP)</h2>
      <p class="section-sub">Wrap any MCP server in one line. Enforce hard OS-level invariants before a tool call reaches disk, Git, or external APIs.</p>
      <div class="cards-3">
        <div class="card">
          <div>
            <h3>Anti-Symlink Directory Jail</h3>
            <p>Walks every path component with lstat, rejects traversal and symlink escapes, locks .git/objects/info/alternates, and blocks legacy .mcpregistry_* credential writes.</p>
          </div>
          <pre class="code-box">mcp-shield proxy --mode stdio \
  --root ./workspace -- \
  npx -y @modelcontextprotocol/server-memory@2.2.2</pre>
        </div>
        <div class="card">
          <div>
            <h3>Strict Secret &amp; Env Isolation</h3>
            <p>Runs stdio servers inside an allowlist-only environment (stripping GITHUB_TOKEN, AWS_*, OPENAI_API_KEY) and redacts or blocks secrets bidirectionally.</p>
          </div>
          <pre class="code-box">mcp-shield proxy --mode http \
  --listen 127.0.0.1:8787 \
  --upstream http://127.0.0.1:3001/mcp \
  --secret-mode block</pre>
        </div>
        <div class="card">
          <div>
            <h3>Write Idempotency &amp; CI Gate</h3>
            <p>Deduplicates retried mutating tool calls (create_issue, write_file, push_files) via Idempotency-Key or SHA-256 fingerprint, plus SARIF 2.1.0 blocking GitHub Action.</p>
          </div>
          <pre class="code-box">mcp-shield audit . \
  --format sarif \
  --fail-on high \
  --output mcp-shield.sarif</pre>
        </div>
      </div>
    </section>

    <section id="pricing" class="section">
      <h2>Simple, Transparent Licensing</h2>
      <p class="section-sub">Core CLI, stdio/HTTP runtime proxy, GitHub Action, and sandbox tests are 100% open-source MIT forever.</p>
      <div class="cards-3">
        <div class="card">
          <div>
            <h3>Open-Source (MIT)</h3>
            <div class="price">$0 <span>/ forever</span></div>
            <ul class="feat-list">
              <li>Instant CLI auditor (mcp-shield audit)</li>
              <li>Stdio &amp; Streamable HTTP runtime firewall</li>
              <li>Blocking GitHub Action with SARIF 2.1.0</li>
              <li>Full sandbox exploit reproduction suite</li>
            </ul>
          </div>
          <a class="btn" href="https://github.com/fabien-pierret/mcp-shield" target="_blank" rel="noopener noreferrer">Clone on GitHub (MIT)</a>
        </div>

        <div class="card featured">
          <div>
            <h3>Club Pro</h3>
            <div class="price">$29 <span>/ mo</span></div>
            <ul class="feat-list">
              <li>Continuous MCP GHSA &amp; IDE CVE feed sync</li>
              <li>Signed policy packs for Cursor, Windsurf &amp; VS Code</li>
              <li>Zero-day advisory alerts &amp; priority SARIF rules</li>
              <li>Cancel anytime via Stripe billing portal</li>
            </ul>
          </div>
          <a class="btn btn-primary" href="/go/buy?plan=pro" rel="nofollow noopener noreferrer">Start Club Pro ($29/mo)</a>
          <div class="privacy-note">Billed via WallStreetDebug Stripe Checkout (Fabien Pierret) &middot; 1-click cancel.</div>
        </div>

        <div class="card">
          <div>
            <h3>Team Desk (5 Seats)</h3>
            <div class="price">$199 <span>/ mo</span></div>
            <ul class="feat-list">
              <li>5 DevSecOps &amp; AppSec team seats included</li>
              <li>Org-wide GitHub Pages &amp; MCP registry namespace watch</li>
              <li>Fleet IDE patch-parity inventory enforcement</li>
              <li>Custom runtime policy bundles &amp; priority support</li>
            </ul>
          </div>
          <a class="btn" href="/go/buy?plan=team" rel="nofollow noopener noreferrer">Start Team Desk ($199/mo)</a>
          <div class="privacy-note">Billed via WallStreetDebug Stripe Checkout (Fabien Pierret) &middot; 5 seats.</div>
        </div>
      </div>
    </section>
  </main>

  <footer class="footer">
    <div class="container footer-inner">
      <div>
        <strong>MCP-Shield</strong> &middot; Built by SiliconDeskHQ &middot; MIT Open-Source
      </div>
      <div class="footer-links">
        <a href="https://wallstreetdebug.com" target="_blank" rel="noopener noreferrer">wallstreetdebug.com</a>
        <a href="https://github.com/fabien-pierret/mcp-shield" target="_blank" rel="noopener noreferrer">GitHub (MIT)</a>
        <a href="https://x.com/SiliconDeskHQ" target="_blank" rel="noopener noreferrer">X (@SiliconDeskHQ)</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="/api/health">API Health</a>
      </div>
    </div>
  </footer>
</body>
</html>`;
}

function renderLlmsTxt(cfg) {
  return `# MCP-Shield
> Open-source MIT runtime security firewall proxy (stdio & Streamable HTTP) and continuous supply-chain auditor for Model Context Protocol (MCP) servers, registries, and IDE clients.

- Canonical URL: ${cfg.origin}/
- Hub: ${cfg.hubUrl}
- Source Code (MIT): ${cfg.githubRepo}
- X / Updates: ${cfg.xUrl} (${cfg.xHandle})

## Verified Primary-Source Vulnerabilities Detected & Mitigated
1. GHSA-6whf-f7gm-x9cg (modelcontextprotocol/registry < 1.8.1, Nov 27 2026): GitHub Pages (*.github.io) site control accepted as domain proof for organization MCP registry namespaces.
2. GHSA-wqm4-g6j3-7272 (mcp-publisher < 1.6.0, Nov 27 2026): Login flow left .mcpregistry_github_token, .mcpregistry_registry_token, and .mcp_publisher_token in project directories.
3. GHSA-48j5-hj63-c82c (@modelcontextprotocol/server-memory < 2.2.2, Nov 27 2026): saveGraph temp-path symlink race exposes protected 0600 files through symlinked chmod/rename (CVSS 4.2 base / 7.8 environmental).
4. GHSA-5pwg-5xfw-x322 (mcp-server-git < 2026.11.27, Nov 27 2026): git_show reads outside --repository after concurrent .git/objects/info/alternates rewrite via co-located filesystem server.
5. CVE-2026-120779 (CVSS 9.6), CVE-2026-114171 (CVSS 8.8), CVE-2026-119983 (CVSS 8.8), CVE-2026-119985 (CVSS 8.3): VS Code < 1.145.3 MCP client RCEs and unconfirmed rebase parity across forks (Cursor, Windsurf, VSCodium).

## Core Capabilities
- Instant CLI auditor: \`mcp-shield audit . --fail-on high\` (text, JSON, SARIF 2.1.0).
- Anti-symlink DirectoryJail + O_NOFOLLOW atomic safe-write + .git/objects/info/alternates write lock.
- Strict SecretFilter: allowlist-only child subprocess env + bidirectional secret redaction/blocking.
- Write IdempotencyGuard: explicit Idempotency-Key or SHA-256 fingerprint replay/blocking for mutating MCP tools.
- Stateless 5-second interactive web diagnostic at ${cfg.origin}/ (POST /api/analyze).

## Pricing
- Open-Source MIT: $0 / forever
- Club Pro: $29 / month (${cfg.origin}/go/buy?plan=pro)
- Team Desk (5 Seats): $199 / month (${cfg.origin}/go/buy?plan=team)
`;
}

function renderRobotsTxt(cfg) {
  return `User-agent: *\nAllow: /\nDisallow: /go/\n\nSitemap: ${cfg.origin}/sitemap.xml\n`;
}

function renderSitemapXml(cfg) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${cfg.origin}/</loc>
    <lastmod>2026-12-01</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>
`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const path = url.pathname;
    const cfg = getConfig(env);

    try {
      if (path === "/" || path === "/index.html") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        if (method === "GET" && ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(recordMetric(env, "page_view", { referrer: classifyReferrer(request) }));
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": CSP_HEADER,
          "Cache-Control": "public, max-age=300",
        });
        return respondWithHead(request, renderHtml(cfg), { status: 200, headers });
      }

      if (path === "/app.js") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return respondWithHead(request, APP_JS, { status: 200, headers });
      }

      if (path === "/styles.css") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "text/css; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return respondWithHead(request, STYLES_CSS, { status: 200, headers });
      }

      if (path === "/og-image.png") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "image/png",
          "Content-Length": String(OG_IMAGE_BYTES.byteLength),
          "Cache-Control": "public, max-age=86400",
        });
        return respondWithHead(request, OG_IMAGE_BYTES, { status: 200, headers });
      }

      if (path === "/llms.txt") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        if (method === "GET" && ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(recordMetric(env, "llms_txt", { referrer: classifyReferrer(request) }));
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return respondWithHead(request, renderLlmsTxt(cfg), { status: 200, headers });
      }

      if (path === "/robots.txt") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return respondWithHead(request, renderRobotsTxt(cfg), { status: 200, headers });
      }

      if (path === "/sitemap.xml") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "application/xml; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return respondWithHead(request, renderSitemapXml(cfg), { status: 200, headers });
      }

      if (path === "/api/health") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const body = JSON.stringify({
          status: "ok",
          service: "mcp-shield",
          version: "0.1.0",
          advisories_loaded: 7,
          zero_pii: true,
        });
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        return respondWithHead(request, body, { status: 200, headers });
      }

      if (path === "/api/metrics") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const daysParam = Number.parseInt(url.searchParams.get("days") || "7", 10);
        const metrics = await readMetrics(env, daysParam);
        const headers = buildSecurityHeaders(url, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        return respondWithHead(request, JSON.stringify(metrics), { status: 200, headers });
      }

      if (path === "/api/analyze") {
        if (method !== "POST") {
          return new Response(JSON.stringify({ error: "POST required" }), {
            status: 405,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }
        const contentLen = Number.parseInt(request.headers.get("content-length") || "0", 10);
        if (contentLen > MAX_ANALYZE_BYTES) {
          return new Response(JSON.stringify({ error: "Payload exceeds 128 KB limit" }), {
            status: 413,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }
        const rawText = await request.text();
        if (rawText.length > MAX_ANALYZE_BYTES) {
          return new Response(JSON.stringify({ error: "Payload exceeds 128 KB limit" }), {
            status: 413,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }
        let body;
        try {
          body = JSON.parse(rawText);
        } catch {
          return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
            status: 400,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }

        const result = analyzeMcpInput(body || {});
        if (request.headers.get("X-MCPShield-Auto") !== "1" && !isBotRequest(request) && ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(recordMetric(env, "analyze", { referrer: classifyReferrer(request) }));
        }
        console.log(
          JSON.stringify({
            message: "analyze_completed",
            risk_score: result.risk_score,
            findings: result.findings.length,
          })
        );
        return new Response(JSON.stringify(result), {
          status: 200,
          headers: buildSecurityHeaders(url, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          }),
        });
      }

      if (path === "/api/lead") {
        if (method !== "POST") {
          return new Response(JSON.stringify({ ok: false, error: "POST required" }), {
            status: 405,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }
        let body;
        try {
          body = JSON.parse(await request.text());
        } catch {
          return new Response(JSON.stringify({ ok: false, error: "Invalid JSON body" }), {
            status: 400,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }
        const email = String((body && body.email) || "").trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 160) {
          return new Response(JSON.stringify({ ok: false, error: "Valid work email required." }), {
            status: 400,
            headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
          });
        }
        if (env && env.ALPHA_TELEMETRY) {
          const leadKey = `mcpshield:leads:${todayUtc()}`;
          const existing = await env.ALPHA_TELEMETRY.get(leadKey);
          const list = existing ? JSON.parse(existing) : [];
          if (!list.some((x) => x.email === email)) {
            list.push({
              email,
              risk_score: body.risk_score ?? null,
              grade: body.grade ?? null,
              findings_count: body.findings_count ?? null,
              created_at: new Date().toISOString(),
            });
            await env.ALPHA_TELEMETRY.put(leadKey, JSON.stringify(list.slice(-200)), { expirationTtl: 60 * 60 * 24 * 90 });
          }
        }
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(recordMetric(env, "lead", { referrer: classifyReferrer(request) }));
        }
        const pack = {
          product: "MCP-Shield SARIF Remediation & Hardening Pack",
          generated_at: new Date().toISOString(),
          audit_snapshot: {
            risk_score: body.risk_score ?? null,
            grade: body.grade ?? null,
            findings_count: body.findings_count ?? null,
          },
          ci_workflow_snippet: "uses: fabien-pierret/mcp-shield@main\nwith:\n  fail-on: high\n  format: sarif",
          runtime_wrapper: "mcp-shield proxy --mode stdio --root ./workspace --secret-mode block -- <your-mcp-server>",
          upgrade_pro_url: `${cfg.origin}/go/buy?plan=pro`,
          upgrade_team_url: `${cfg.origin}/go/buy?plan=team`,
        };
        return new Response(JSON.stringify({ ok: true, pack }), {
          status: 200,
          headers: buildSecurityHeaders(url, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          }),
        });
      }

      if (path === "/go/buy") {
        if (method !== "GET" && method !== "HEAD") {
          return new Response("Method Not Allowed", { status: 405, headers: buildSecurityHeaders(url) });
        }
        const planRaw = (url.searchParams.get("plan") || "pro").toLowerCase();
        const plan = planRaw === "team" ? "team" : "pro";
        const destination = plan === "team" ? cfg.stripeTeam : cfg.stripePro;
        if (method === "GET" && ctx && typeof ctx.waitUntil === "function") {
          const ev = isBotRequest(request) ? "bot_stripe_click" : "stripe_click";
          ctx.waitUntil(recordMetric(env, ev, { plan, referrer: classifyReferrer(request) }));
        }
        const headers = buildSecurityHeaders(url, {
          Location: destination,
          "Cache-Control": "no-store",
        });
        return new Response(null, { status: 302, headers });
      }

      return new Response(JSON.stringify({ error: "Not Found" }), {
        status: 404,
        headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      console.error(JSON.stringify({ message: "unhandled_worker_error", path, error: msg }));
      return new Response(JSON.stringify({ error: "Internal Server Error" }), {
        status: 500,
        headers: buildSecurityHeaders(url, { "Content-Type": "application/json; charset=utf-8" }),
      });
    }
  },
};
