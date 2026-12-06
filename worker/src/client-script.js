// External client JS served at /app.js (ZERO inline <script>, ZERO inline onclick= handlers)

export const APP_JS = `(() => {
  "use strict";

  const PRESETS = {
    nov2026: {
      ideClient: "Cursor",
      ideVersion: "0.49.2",
      upstreamBase: "1.145.1",
      config: JSON.stringify({
        name: "io.github.acme-corp/internal-mcp",
        websiteUrl: "https://acme-corp.github.io/mcp",
        mcpServers: {
          memory: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-memory@2.2.1"]
          },
          legacyRemote: {
            type: "sse",
            url: "https://mcp.internal.example/sse"
          },
          github: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-github"],
            env: {
              GITHUB_TOKEN: "ghp_ExamplePlaceholderToken1234567890"
            }
          }
        }
      }, null, 2)
    },
    gitrace: {
      ideClient: "VS Code",
      ideVersion: "1.145.2",
      upstreamBase: "1.145.2",
      config: JSON.stringify({
        servers: {
          git: {
            command: "uvx",
            args: ["mcp-server-git==2026.1.14", "--repository", "/workspace/app"]
          },
          filesystem: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-filesystem", "/workspace/app"]
          }
        }
      }, null, 2)
    },
    hardened: {
      ideClient: "VS Code",
      ideVersion: "1.145.3",
      upstreamBase: "1.145.3",
      config: JSON.stringify({
        servers: {
          memory: {
            command: "mcp-shield",
            args: [
              "proxy", "--mode", "stdio", "--root", "/workspace",
              "--secret-mode", "redact", "--",
              "npx", "-y", "@modelcontextprotocol/server-memory@2.2.2"
            ]
          },
          git: {
            command: "mcp-shield",
            args: [
              "proxy", "--mode", "stdio", "--root", "/workspace", "--",
              "uvx", "mcp-server-git==2026.11.27", "--repository", "/workspace"
            ]
          }
        }
      }, null, 2)
    }
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderResults(container, data) {
    container.innerHTML = "";
    container.classList.remove("hidden");

    const banner = el("div", "score-banner");
    const left = el("div");
    const sevClass = data.passed ? "sev-pass" : data.counts.critical > 0 ? "sev-critical" : "sev-high";
    const badge = el("div", "score-badge " + sevClass, "Risk " + data.risk_score + "/100  |  Grade " + data.grade);
    const statusText = data.passed
      ? "PASS - No critical or high MCP vulnerabilities detected."
      : "BLOCKED - " + data.counts.critical + " critical, " + data.counts.high + " high, " + data.counts.medium + " medium findings.";
    left.appendChild(badge);
    left.appendChild(el("div", "privacy-note", statusText));
    banner.appendChild(left);

    if (data.ide_parity) {
      const ideTag = el(
        "span",
        "tag " + (data.ide_parity.status === "vulnerable" ? "critical" : data.ide_parity.status === "needs_validation" ? "high" : ""),
        "IDE: " + data.ide_parity.client + " " + data.ide_parity.version + " (" + data.ide_parity.status.toUpperCase() + ")"
      );
      banner.appendChild(ideTag);
    }
    container.appendChild(banner);

    const list = el("div", "finding-list");
    if (!data.findings || data.findings.length === 0) {
      const cleanCard = el("div", "finding-card");
      cleanCard.appendChild(el("div", "finding-title sev-pass", "All Nov 2026 GHSA & IDE parity checks passed."));
      cleanCard.appendChild(el("div", "finding-detail", "Keep CI locked with the MCP-Shield GitHub Action and runtime stdio/HTTP proxy."));
      list.appendChild(cleanCard);
    } else {
      for (const f of data.findings) {
        const card = el("div", "finding-card " + (f.severity || "medium"));
        const meta = el("div", "finding-meta");
        meta.appendChild(el("span", "tag " + (f.severity || ""), String(f.severity || "info").toUpperCase()));
        meta.appendChild(el("span", "tag", f.rule_id));
        if (f.advisory_id) meta.appendChild(el("span", "tag", f.advisory_id));
        if (f.cve_id) meta.appendChild(el("span", "tag critical", f.cve_id));
        card.appendChild(meta);
        card.appendChild(el("div", "finding-title", f.title));
        card.appendChild(el("div", "finding-detail", f.detail));
        card.appendChild(el("div", "finding-fix", "Fix: " + f.remediation));
        list.appendChild(card);
      }
    }
    container.appendChild(list);

    if (data.recommended_cli) {
      const pre = el("pre", "code-box", "# 1-Line Runtime Firewall Wrapper\\n" + data.recommended_cli);
      container.appendChild(pre);
    }

    // Post-audit conversion funnel (Free SARIF Remediation Kit + Direct Pro/Team CTA)
    const funnel = el("div", "finding-card");
    funnel.appendChild(el("div", "finding-title", "Download your SARIF Remediation Pack + Cursor/VS Code Patch Matrix (Free)"));
    funnel.appendChild(el("div", "finding-detail", "Enter your work email to export the CI GitHub Action snippet + runtime proxy wrapper for these findings — zero spam."));

    const formRow = document.createElement("form");
    formRow.style.display = "flex";
    formRow.style.gap = "8px";
    formRow.style.flexWrap = "wrap";
    formRow.style.marginTop = "10px";

    const emailInput = document.createElement("input");
    emailInput.type = "email";
    emailInput.required = true;
    emailInput.placeholder = "security@company.com";
    emailInput.style.flex = "1";
    emailInput.style.minWidth = "200px";
    emailInput.style.padding = "8px 10px";
    emailInput.style.borderRadius = "6px";
    emailInput.style.border = "1px solid #334155";
    emailInput.style.background = "#090b10";
    emailInput.style.color = "#f8fafc";

    const submitBtn = el("button", "btn btn-primary", "Unlock Free Pack");
    submitBtn.type = "submit";
    formRow.appendChild(emailInput);
    formRow.appendChild(submitBtn);

    const statusLine = el("div", "privacy-note", "");
    formRow.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = (emailInput.value || "").trim();
      if (!email) return;
      submitBtn.disabled = true;
      submitBtn.textContent = "Preparing...";
      try {
        const res = await fetch("/api/lead", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email,
            risk_score: data.risk_score,
            grade: data.grade,
            findings_count: (data.findings || []).length
          })
        });
        const out = await res.json();
        if (res.ok && out.ok) {
          statusLine.textContent = "Pack unlocked! Downloading mcp-shield-remediation-pack.json.";
          const blob = new Blob([JSON.stringify(out.pack || {}, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "mcp-shield-remediation-pack.json";
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        } else {
          statusLine.textContent = out.error || "Please enter a valid email.";
        }
      } catch {
        statusLine.textContent = "Network error. Please retry.";
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Unlock Free Pack";
      }
    });

    funnel.appendChild(formRow);
    funnel.appendChild(statusLine);

    const upsell = el("div", "privacy-note", "");
    upsell.style.marginTop = "8px";
    const proLink = el("a", "", "Start Club Pro ($29/mo)");
    proLink.href = "/go/buy?plan=pro";
    proLink.rel = "nofollow noopener noreferrer";
    const teamLink = el("a", "", "Team Desk 5 Seats ($199/mo)");
    teamLink.href = "/go/buy?plan=team";
    teamLink.rel = "nofollow noopener noreferrer";
    upsell.append("Need automated zero-day MCP GHSA feeds & signed IDE policy packs? ");
    upsell.appendChild(proLink);
    upsell.append(" · ");
    upsell.appendChild(teamLink);
    funnel.appendChild(upsell);

    container.appendChild(funnel);
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("audit-form");
    const configInput = document.getElementById("config-input");
    const ideClientInput = document.getElementById("ide-client");
    const ideVersionInput = document.getElementById("ide-version");
    const upstreamBaseInput = document.getElementById("upstream-base");
    const runBtn = document.getElementById("run-audit-btn");
    const resultsBox = document.getElementById("audit-results");

    if (!form || !configInput || !resultsBox) return;

    function loadPreset(name) {
      const p = PRESETS[name];
      if (!p) return;
      configInput.value = p.config;
      if (ideClientInput) ideClientInput.value = p.ideClient;
      if (ideVersionInput) ideVersionInput.value = p.ideVersion;
      if (upstreamBaseInput) upstreamBaseInput.value = p.upstreamBase;
    }

    async function executeAudit(isAuto) {
      if (runBtn) {
        runBtn.disabled = true;
        runBtn.textContent = "Auditing...";
      }
      try {
        const headers = { "Content-Type": "application/json" };
        if (isAuto) headers["X-MCPShield-Auto"] = "1";
        const res = await fetch("/api/analyze", {
          method: "POST",
          headers,
          body: JSON.stringify({
            configText: configInput.value,
            ideClient: ideClientInput ? ideClientInput.value : "",
            ideVersion: ideVersionInput ? ideVersionInput.value : "",
            upstreamBase: upstreamBaseInput ? upstreamBaseInput.value : ""
          })
        });
        const data = await res.json();
        if (!res.ok) {
          resultsBox.classList.remove("hidden");
          resultsBox.textContent = data.error || "Audit failed.";
        } else {
          renderResults(resultsBox, data);
        }
      } catch (err) {
        resultsBox.classList.remove("hidden");
        resultsBox.textContent = "Network error while running diagnostic.";
      } finally {
        if (runBtn) {
          runBtn.disabled = false;
          runBtn.textContent = "Run 5-Second Audit";
        }
      }
    }

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        loadPreset(btn.getAttribute("data-preset"));
        executeAudit(false);
      });
    });

    // Pre-populate realistic Nov 2026 sample and show live findings immediately
    if (!configInput.value.trim()) {
      loadPreset("nov2026");
    }
    executeAudit(true);

    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      await executeAudit(false);
    });
  });
})();
`;
