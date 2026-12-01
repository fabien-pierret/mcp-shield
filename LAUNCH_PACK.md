# MCP-Shield — 48h Organic Launch Pack ($0 Ad Spend)

> **INTERNAL PLAYBOOK ONLY** — Never link this file or any `/validation-48h` route from the public Cloudflare Worker nav, footer, or `sitemap.xml`.
> **Canonical Product URL:** `https://mcpshield.wallstreetdebug.com`
> **Permanent X Bio Hub:** `https://wallstreetdebug.com` (`@SiliconDeskHQ`)
> **Public MIT GitHub Repo:** `https://github.com/SiliconDeskHQ/mcp-shield`
> **Real Stripe Links (100% Price Match):**
> - Open-Source MIT: `$0 / forever`
> - Club Pro (`$29/mo`): `/go/buy?plan=pro` -> `https://buy.stripe.com/00w00j4Mu3hn2Gk5pk5c401`
> - Team Desk 5 Seats (`$199/mo`): `/go/buy?plan=team` -> `https://buy.stripe.com/6oUbJ192K4lrft67xs5c402`

---

## 1. GitHub Public MIT Repo Setup (10 SEO Topics)

Create public MIT repository `SiliconDeskHQ/mcp-shield` and apply these **exact 10 GitHub SEO topics**:
`mcp`, `model-context-protocol`, `ai-security`, `devsecops`, `appsec`, `runtime-firewall`, `supply-chain-security`, `llm-security`, `sarif`, `mcp-security`

Repository description:
`MIT runtime firewall proxy (stdio/HTTP) & supply-chain auditor for MCP servers, registries (GHSA-6whf/wqm4/48j5/5pwg), and VS Code/Cursor/Windsurf CVE-2026-120779 parity.`

---

## 2. Show HN Launch Copy (Title Strictly <= 75 Chars)

> **HN GUARDRAIL:** Never submit cold from a fresh 1-karma account (triggers 24h `story-toofast` lockouts on any validation bounce). Post 2-3 genuinely helpful technical comments first and wait until the next day before submitting. Never retry rapidly.

**Title (69 characters — strictly <= 75 chars, under HN's 80-char hard limit):**
```text
Show HN: MCP-Shield - Runtime firewall & supply-chain auditor for MCP
```

**URL:**
```text
https://mcpshield.wallstreetdebug.com
```

**First Comment (Post immediately after submission — technical, transparent, zero hype):**
```text
Hi HN,

On Nov 27, 2026, four official Model Context Protocol security advisories dropped across modelcontextprotocol/registry and modelcontextprotocol/servers:

- GHSA-6whf-f7gm-x9cg (registry < 1.8.1): GitHub Pages (*.github.io) site control accepted as domain proof for org registry namespaces.
- GHSA-wqm4-g6j3-7272 (mcp-publisher < 1.6.0): login wrote .mcpregistry_github_token / .mcpregistry_registry_token / .mcp_publisher_token into the working directory.
- GHSA-48j5-hj63-c82c (server-memory < 2.2.2): saveGraph temp-path symlink race allows symlinked chmod/rename against protected 0600 files (CVSS 4.2 base / 7.8 env).
- GHSA-5pwg-5xfw-x322 (mcp-server-git < 2026.11.27): co-locating git + filesystem servers lets write_file rewrite .git/objects/info/alternates mid-git_show to exfiltrate blobs from sibling repos.

On top of that, Microsoft's Nov 2026 Patch Tuesday fixed CVE-2026-120779 (CVSS 9.6 MCP elicitation command-link RCE) and CVE-2026-119983 (legacy SSE RCE) in VS Code 1.145.3 — leaving VS Code forks (Cursor, Windsurf, VSCodium) in an unverified patch-parity blind spot.

We built MCP-Shield (pure Python 3 stdlib, MIT) to cover both static CI auditing and live runtime enforcement:
1. `mcp-shield audit . --fail-on high` — detects the 4 Nov 27 GHSAs, exposed registry token files, active .git/objects/info/alternates, legacy SSE configs, and local IDE fork upstream VS Code bases (it caught our own Cursor build running VS Code base 1.105.1). Outputs text, JSON, or SARIF 2.1.0 for GitHub Code Scanning.
2. `mcp-shield proxy --mode stdio|http --root ./workspace -- <server>` — enforces an lstat anti-symlink directory jail (plus O_NOFOLLOW atomic writes and a write-lock on .git/objects/info/alternates), an allowlist-only child subprocess env + bidirectional secret filter, elicitation `command:` link sanitization, and write idempotency keys (preventing duplicate create_issue/write_file retries).
3. Stateless 5-second browser diagnostic at https://mcpshield.wallstreetdebug.com (zero signup, never stores pasted configs).

Every advisory has a live sandbox reproduction in `tests/test_core.py`. Would love feedback from anyone running MCP in production or fighting IDE fork patch drift.
```

---

## 3. Buffer MCP Threaded X Post Blueprint (`@SiliconDeskHQ`)

> **X / BUFFER PLAYBOOK RULE:**
> - Keep `https://wallstreetdebug.com` as the single permanent hub link in the `@SiliconDeskHQ` bio.
> - Put Tweet #1 + the 1600x900 chart (`assets/mcp-shield-launch-chart.png`) inside `metadata.twitter.thread[0]` with **ZERO links** so X reach is not throttled and the chart renders full-bleed.
> - Put the canonical URL self-reply inside `metadata.twitter.thread[1]`.

**`metadata.twitter.thread[0]` (0 LINKS + attach `assets/mcp-shield-launch-chart.png` 1600x900):**
```text
4 official MCP advisories dropped Nov 27 — and static manifest scanners miss almost all of them:

1. GHSA-6whf-f7gm-x9cg: *.github.io Pages control hijacks org MCP registry namespaces (< 1.8.1)
2. GHSA-wqm4-g6j3-7272: mcp-publisher leaves .mcpregistry_* tokens in project dirs (< 1.6.0)
3. GHSA-48j5-hj63-c82c: server-memory .tmp symlink race chmods external 0600 files (< 2.2.2)
4. GHSA-5pwg-5xfw-x322: git_show + write_file race rewrites .git/objects/info/alternates (< 2026.11.27)
5. CVE-2026-120779 (CVSS 9.6): VS Code < 1.145.3 MCP elicitation RCE — check your Cursor/Windsurf upstream base

We open-sourced MCP-Shield (MIT): 1-command CLI auditor + stdio/HTTP runtime firewall (anti-symlink jail, secret redaction, write idempotency) + SARIF CI gate.
```

**`metadata.twitter.thread[1]` (Self-reply with canonical URL + GitHub repo):**
```text
Test your mcp.json, package.json, or IDE version in 5 seconds (100% stateless, zero signup, zero storage):
https://mcpshield.wallstreetdebug.com

MIT open-source CLI, stdio/HTTP runtime proxy, GitHub Action & sandbox exploit tests:
https://github.com/SiliconDeskHQ/mcp-shield
```

---

## 4. Reddit Distribution Copy (Mature Account >7 Days Only)

> **REDDIT GUARDRAIL:** Use a mature account (>7 days old) with natural comment history. Lead with pure technical value. **NEVER** repost the same title or URL to the same subreddit across accounts if removed (triggers Reddit Evasion Guard).

### A. Niche Technical Subreddit (`r/netsec` or `r/devsecops`)

**Title:**
```text
Reproducing the Nov 27 MCP advisories (symlink chmod race, git alternates escape, registry hijack) + MIT runtime firewall
```

**Body:**
```text
Following the Nov 27, 2026 MCP advisory batch (GHSA-6whf-f7gm-x9cg, GHSA-wqm4-g6j3-7272, GHSA-48j5-hj63-c82c, GHSA-5pwg-5xfw-x322) and the Nov Patch Tuesday VS Code 1.145.3 MCP client RCEs (CVE-2026-120779 CVSS 9.6), we built sandbox reproductions and an open-source (MIT) runtime firewall + CI auditor called MCP-Shield.

Key technical findings while reproducing these in sandbox:
1. **GHSA-48j5-hj63-c82c (server-memory < 2.2.2):** Path-based `fs.chmod` and `fs.rename` on a sibling `.tmp` file let a symlink race alter permissions on external `0600` files. Our `DirectoryJail` walks ancestors with `lstat`, blocks symlinks on writes, and uses `O_CREAT | O_EXCL | O_NOFOLLOW` + `os.fchmod(fd, mode)`.
2. **GHSA-5pwg-5xfw-x322 (mcp-server-git < 2026.11.27):** Co-locating `mcp-server-git` and `server-filesystem` lets an agent rewrite `.git/objects/info/alternates` after `open_repo` validation, letting `git_show` read sibling repositories. Blocking writes to `.git/objects/info/alternates` (and `.git/hooks`, `.git/config`) at the MCP JSON-RPC proxy layer breaks the exploit chain even before upgrading.
3. **IDE fork parity (CVE-2026-120779):** Reading local `product.json` reveals the underlying `vscodeVersion` inside Cursor/Windsurf/VSCodium forks, and stripping `command:` URIs in MCP elicitation notifications protects unpatched editors at runtime.

Repo (pure Python 3 stdlib, MIT, includes full `pytest` sandbox reproductions and SARIF 2.1.0 GitHub Action):
https://github.com/SiliconDeskHQ/mcp-shield

Stateless browser config checker (zero signup, zero storage):
https://mcpshield.wallstreetdebug.com

Happy to answer questions on the symlink/alternates reproductions or JSON-RPC proxy overhead.
```

### B. Founder / Builder Subreddit (`r/SaaS`)

**Title:**
```text
How we shipped an MIT open-core MCP runtime firewall in 48h after 4 zero-day advisories dropped (with a stateless 5-sec diagnostic magnet)
```

**Body:**
```text
When 4 official Model Context Protocol security advisories dropped on Nov 27 (plus VS Code's CVSS 9.6 MCP RCE earlier in November), AppSec teams started pausing Cursor/Claude/MCP rollouts because existing scanners only check static manifests.

Instead of gating behind a sales call, we built an open-core wedge:
- **Free MIT Core:** Pure Python CLI (`mcp-shield audit`), stdio/Streamable HTTP runtime firewall proxy, and a blocking SARIF 2.1.0 GitHub Action.
- **Zero-Signup Traffic Magnet:** A stateless 5-second browser diagnostic on the homepage where DevSecOps engineers paste `mcp.json` + their Cursor/VS Code version and immediately get a risk grade and 1-line fix.
- **Simple Self-Serve Upgrades:** $29/mo Club Pro (continuous advisory sync + signed policy packs) and $199/mo Team Desk (5 seats + fleet IDE parity & org namespace monitoring).

Zero paid ads — all distribution is technical sandbox reproductions, GitHub SARIF adoption, and AEO (`/llms.txt`).

Live diagnostic: https://mcpshield.wallstreetdebug.com
MIT code: https://github.com/SiliconDeskHQ/mcp-shield

Curious how other dev-tools founders structure the boundary between the MIT CLI and paid Team monitoring.
```

---

## 5. Dev.to Long-Form Technical Article Outline ($0 Organic SEO + AEO)

**Title:** `How to Block the Nov 2026 MCP Exploits at Runtime (Symlink Races, Git Alternates, and Cursor/VS Code Patch Drift)`
**Tags:** `#security`, `#mcp`, `#devsecops`, `#opensource`
**Canonical URL:** `https://mcpshield.wallstreetdebug.com/`

**Sections:**
1. **Why Static MCP Scanners Fail in Production** — Explain the gap between manifest linting and live TOCTOU races across 208,719 public MCP GitHub repos.
2. **Walkthrough of All 5 Primary Advisories (With Sandbox Code)**
   - `GHSA-6whf-f7gm-x9cg`: How a GitHub Pages collaborator hijacks an org MCP registry namespace (`< 1.8.1`).
   - `GHSA-wqm4-g6j3-7272`: Auditing repos and `.gitignore` for `.mcpregistry_github_token`, `.mcpregistry_registry_token`, and `.mcp_publisher_token`.
   - `GHSA-48j5-hj63-c82c`: Reproducing the `saveGraph` `.tmp` symlink `chmod` race against a `0600` canary and fixing it with `O_NOFOLLOW` + `os.fchmod`.
   - `GHSA-5pwg-5xfw-x322`: How co-locating `mcp-server-git` + `server-filesystem` breaks `--repository` confinement via `.git/objects/info/alternates`.
   - `CVE-2026-120779` (CVSS 9.6): Checking `product.json` across VS Code, Cursor, Windsurf, and VSCodium + stripping `command:` links in MCP elicitations.
3. **Deploying the 1-Line Stdio & Streamable HTTP Firewall** — Show exact `mcp-shield proxy` commands for anti-symlink jails, allowlist-only child envs, secret redaction, and write idempotency keys.
4. **Adding a Blocking SARIF 2.1.0 Gate to GitHub Actions** — Copy-paste `action.yml` workflow snippet.
5. **5-Second Stateless Audit Workbench** — Link to `https://mcpshield.wallstreetdebug.com` and MIT repo.

---

## 6. 48-Hour Execution Checklist (Post-CEO `OUI` Approval)

- **Hour 0–2 (Deploy & Smoke Test):**
  1. Push public MIT repo `SiliconDeskHQ/mcp-shield` with the 10 SEO topics.
  2. Deploy Cloudflare Worker (`cd worker && npx wrangler deploy`) mapped to `mcpshield.wallstreetdebug.com`.
  3. Verify `HEAD` + `GET` HTTP 200 on `/`, `/app.js`, `/styles.css`, `/api/health`, `/api/metrics`, `/llms.txt`, `/robots.txt`, `/sitemap.xml`, `/og-image.png`.
  4. Verify `GET /go/buy?plan=pro` -> `302` Stripe `$29/mo` and `plan=team` -> `302` Stripe `$199/mo`.
- **Hour 2–8 (Organic Seeding):**
  1. Schedule Buffer X Thread (`thread[0]` 0-link + `assets/mcp-shield-launch-chart.png`, `thread[1]` canonical URL + GitHub repo).
  2. Publish Dev.to deep-dive article with canonical URL.
  3. Submit Show HN (only after HN account warm-up check) and post first technical comment.
- **Hour 8–24 (Community & Feedback):**
  1. Post value-first technical breakdown on `r/netsec` or `r/devsecops` (mature account only).
  2. Monitor `GET https://mcpshield.wallstreetdebug.com/api/metrics?days=7` for `page_views`, `llms_txt_fetches`, `analyze_runs`, `stripe_clicks`, and top `referrers`.
- **Hour 24–48 (Conversion & Signal Review):**
  1. Share `r/SaaS` founder breakdown if organic engagement is strong.
  2. Review 48h KPIs via Growth Doctor (`analyze_runs`, GitHub stars, `/go/buy` Stripe clicks) and double down on the top-converting channel.
