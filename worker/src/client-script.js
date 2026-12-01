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

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        loadPreset(btn.getAttribute("data-preset"));
      });
    });

    // Pre-populate realistic Nov 2026 sample so visitors can test in 1 click (<5s)
    if (!configInput.value.trim()) {
      loadPreset("nov2026");
    }

    form.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (runBtn) {
        runBtn.disabled = true;
        runBtn.textContent = "Auditing...";
      }
      try {
        const res = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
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
    });
  });
})();
`;
