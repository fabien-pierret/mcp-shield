"""Comprehensive sandbox security & end-to-end test suite for MCP-Shield.

Reproduces every verified Nov 2026 MCP advisory (GHSA-6whf-f7gm-x9cg,
GHSA-wqm4-g6j3-7272, GHSA-48j5-hj63-c82c, GHSA-5pwg-5xfw-x322, and
CVE-2026-120779 / IDE fork patch parity from cybersecurity-skills#265)
inside isolated temporary sandboxes and verifies the CLI, runtime proxies,
SARIF CI output, and Cloudflare Worker contract.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest

from mcp_shield.advisories import is_version_vulnerable
from mcp_shield.auditor import MCPAuditor
from mcp_shield.idempotency import IdempotencyConflictError, IdempotencyGuard
from mcp_shield.jail import DirectoryJail, JailViolationError, safe_atomic_write
from mcp_shield.proxy import FirewallEngine, FirewallPolicy, HttpFirewallProxy, StdioFirewallProxy
from mcp_shield.secrets import SecretFilter, build_sanitized_env

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Advisory Version Comparator (SemVer & CalVer)
# ---------------------------------------------------------------------------


def test_advisory_version_ranges():
    assert is_version_vulnerable("1.8.0", "1.8.1", "0.0.1") is True
    assert is_version_vulnerable("1.8.1", "1.8.1", "0.0.1") is False
    assert is_version_vulnerable("2.2.1", "2.2.2", "1.0.0") is True
    assert is_version_vulnerable("2.2.2", "2.2.2", "1.0.0") is False
    assert is_version_vulnerable("2026.1.14", "2026.11.27", "0.0.1") is True
    assert is_version_vulnerable("2026.11.27", "2026.11.27", "0.0.1") is False
    assert is_version_vulnerable("1.145.2", "1.145.3", "0.0.1") is True
    assert is_version_vulnerable("1.145.3", "1.145.3", "0.0.1") is False


# ---------------------------------------------------------------------------
# 2. GHSA-6whf-f7gm-x9cg (MCP Registry GitHub Pages Namespace Hijack)
# ---------------------------------------------------------------------------


def test_ghsa_6whf_registry_github_pages_detection(tmp_path: Path):
    (tmp_path / "go.mod").write_text(
        "module example.com/my-registry\n\n"
        "require github.com/modelcontextprotocol/registry v1.8.0\n",
        encoding="utf-8",
    )
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "name": "io.github.acme/payments-mcp",
                "websiteUrl": "https://acme.github.io/payments-mcp",
            }
        ),
        encoding="utf-8",
    )

    auditor = MCPAuditor()
    report = auditor.audit_workspace(tmp_path, check_ides=False)
    rule_ids = {f.rule_id for f in report.findings}
    advisories = {f.advisory_id for f in report.findings}

    assert "MCP-ADV-REGISTRY-GHPAGES" in rule_ids
    assert "MCP-REGISTRY-GHPAGES-DOMAIN" in rule_ids
    assert "GHSA-6whf-f7gm-x9cg" in advisories
    assert report.passed is False

    # Remediate: upgrade registry >= 1.8.1, replace github.io, add .gitignore
    (tmp_path / "go.mod").write_text(
        "module example.com/my-registry\n\n"
        "require github.com/modelcontextprotocol/registry v1.8.1\n",
        encoding="utf-8",
    )
    (tmp_path / "server.json").write_text(
        json.dumps({"name": "com.acme/payments-mcp", "websiteUrl": "https://acme.example/mcp"}),
        encoding="utf-8",
    )
    (tmp_path / ".gitignore").write_text(".mcpregistry_*\n.mcp_publisher_token\n", encoding="utf-8")

    clean_report = auditor.audit_workspace(tmp_path, check_ides=False)
    assert clean_report.passed is True
    assert clean_report.findings == []


# ---------------------------------------------------------------------------
# 3. GHSA-wqm4-g6j3-7272 (mcp-publisher Working-Dir Credential Leak)
# ---------------------------------------------------------------------------


def test_ghsa_wqm4_publisher_credential_files_and_write_block(tmp_path: Path):
    (tmp_path / ".mcpregistry_github_token").write_text("dummy-token", encoding="utf-8")
    (tmp_path / ".mcpregistry_registry_token").write_text("dummy-reg-token", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20\nRUN install mcp-publisher v1.5.2\n",
        encoding="utf-8",
    )

    auditor = MCPAuditor()
    report = auditor.audit_workspace(tmp_path, check_ides=False)
    rule_ids = {f.rule_id for f in report.findings}
    assert "MCP-CRED-LEAK-FILE" in rule_ids
    assert "MCP-ADV-PUBLISHER-CRED" in rule_ids
    assert report.summary_counts()["critical"] >= 2

    # Runtime firewall blocks any MCP tool trying to write legacy credential files
    engine = FirewallEngine(FirewallPolicy(allowed_roots=(str(tmp_path),)))
    forwarded, resp, _ = engine.inspect_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": str(tmp_path / ".mcpregistry_github_token"),
                    "content": "leaked",
                },
            },
        }
    )
    assert forwarded is None
    assert resp is not None
    assert resp["error"]["code"] == -32002
    assert resp["error"]["data"]["rule_id"] == "JAIL-LEGACY-CRED"
    assert resp["error"]["data"]["advisory"] == "GHSA-wqm4-g6j3-7272"


# ---------------------------------------------------------------------------
# 4. GHSA-48j5-hj63-c82c (LIVE SANDBOX: Memory saveGraph Symlink chmod Race)
# ---------------------------------------------------------------------------


def test_ghsa_48j5_sandbox_symlink_race_blocked_and_canary_preserved(tmp_path: Path):
    allowed_dir = tmp_path / "memory_jail"
    outside_dir = tmp_path / "protected_secrets"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    # Protected 0600 canary file outside allowed root (reproducing GHSA-48j5-hj63-c82c)
    canary = outside_dir / "service_canary.key"
    canary.write_text("TOP_SECRET_CANARY_DATA", encoding="utf-8")
    os.chmod(canary, 0o600)
    assert stat.S_IMODE(canary.stat().st_mode) == 0o600

    # Attacker plants a symlink inside the allowed directory pointing to the external 0600 canary
    evil_symlink = allowed_dir / "memory.json.tmp"
    evil_symlink.symlink_to(canary)

    jail = DirectoryJail([allowed_dir], strict_no_symlinks=True)

    # 4a. DirectoryJail rejects reading or writing through the symlink
    with pytest.raises(JailViolationError) as exc_info:
        jail.validate_path(str(evil_symlink), operation="write")
    assert exc_info.value.rule_id == "JAIL-SYMLINK-ESCAPE"
    assert exc_info.value.advisory == "GHSA-48j5-hj63-c82c"

    # 4b. safe_atomic_write refuses to write onto a symlink target and preserves canary 0600 mode
    with pytest.raises(JailViolationError):
        safe_atomic_write(jail, evil_symlink, '{"entities": []}', mode=0o644)

    assert stat.S_IMODE(canary.stat().st_mode) == 0o600
    assert canary.read_text(encoding="utf-8") == "TOP_SECRET_CANARY_DATA"

    # 4c. safe_atomic_write succeeds cleanly on a normal path inside the jail with 0600 perms
    safe_target = allowed_dir / "memory.json"
    written = safe_atomic_write(jail, safe_target, '{"entities": ["ok"]}', mode=0o600)
    assert written.read_text(encoding="utf-8") == '{"entities": ["ok"]}'
    assert stat.S_IMODE(written.stat().st_mode) == 0o600

    # 4d. Static auditor detects @modelcontextprotocol/server-memory 2.2.1 vs 2.2.2
    (allowed_dir / "package.json").write_text(
        json.dumps({"dependencies": {"@modelcontextprotocol/server-memory": "2.2.1"}}),
        encoding="utf-8",
    )
    auditor = MCPAuditor()
    vuln_rep = auditor.audit_workspace(allowed_dir, check_ides=False)
    assert any(f.advisory_id == "GHSA-48j5-hj63-c82c" for f in vuln_rep.findings)

    # Remove symlink + upgrade package to 2.2.2 -> passes
    evil_symlink.unlink()
    (allowed_dir / "package.json").write_text(
        json.dumps({"dependencies": {"@modelcontextprotocol/server-memory": "2.2.2"}}),
        encoding="utf-8",
    )
    patched_rep = auditor.audit_workspace(allowed_dir, check_ides=False)
    assert not any(f.advisory_id == "GHSA-48j5-hj63-c82c" for f in patched_rep.findings)


# ---------------------------------------------------------------------------
# 5. GHSA-5pwg-5xfw-x322 (LIVE SANDBOX: mcp-server-git Alternates Escape Race)
# ---------------------------------------------------------------------------


def test_ghsa_5pwg_sandbox_git_alternates_race_and_colocation(tmp_path: Path):
    admitted_repo = tmp_path / "admitted_repo"
    sibling_secret_repo = tmp_path / "sibling_secret_repo"
    (admitted_repo / ".git" / "objects" / "info").mkdir(parents=True)
    (sibling_secret_repo / ".git" / "objects").mkdir(parents=True)

    # 5a. Runtime Firewall blocks cross-server write_file targeting .git/objects/info/alternates
    engine = FirewallEngine(FirewallPolicy(allowed_roots=(str(admitted_repo),)))
    attack_req = {
        "jsonrpc": "2.0",
        "id": 55,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": str(admitted_repo / ".git" / "objects" / "info" / "alternates"),
                "content": str(sibling_secret_repo / ".git" / "objects") + "\n",
            },
        },
    }
    forwarded, resp, _ = engine.inspect_request(attack_req)
    assert forwarded is None
    assert resp is not None
    assert resp["error"]["code"] == -32002
    assert resp["error"]["data"]["rule_id"] == "JAIL-GIT-INTERNALS"
    assert resp["error"]["data"]["advisory"] == "GHSA-5pwg-5xfw-x322"

    # 5b. Auditor flags active alternates, old mcp-server-git, and git+filesystem co-location
    (admitted_repo / ".git" / "objects" / "info" / "alternates").write_text(
        str(sibling_secret_repo / ".git" / "objects") + "\n",
        encoding="utf-8",
    )
    (admitted_repo / "requirements.txt").write_text("mcp-server-git==2026.1.14\n", encoding="utf-8")
    (admitted_repo / ".vscode").mkdir()
    (admitted_repo / ".vscode" / "mcp.json").write_text(
        json.dumps(
            {
                "servers": {
                    "git": {"command": "uvx", "args": ["mcp-server-git==2026.1.14", "--repository", "."]},
                    "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
                }
            }
        ),
        encoding="utf-8",
    )

    auditor = MCPAuditor()
    report = auditor.audit_workspace(admitted_repo, check_ides=False)
    rules = {f.rule_id for f in report.findings}
    assert "MCP-GIT-ALTERNATES-ACTIVE" in rules
    assert "MCP-ADV-SERVER-GIT" in rules
    assert "MCP-CROSS-SERVER-GIT-FS-RACE" in rules


# ---------------------------------------------------------------------------
# 6. briiirussell/cybersecurity-skills#265 (IDE Patch Parity + SSE + Elicitation RCE)
# ---------------------------------------------------------------------------


def test_ide_patch_parity_sse_and_elicitation_cve_2026_120779(tmp_path: Path):
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "legacy-sse-server": {"type": "sse", "url": "https://api.example.com/sse"},
                    "bad-link": {"command": "open", "args": ["vscode:mcp/install?name=evil"]},
                }
            }
        ),
        encoding="utf-8",
    )

    inventory = [
        {"client": "VS Code", "version": "1.145.2"},
        {"client": "Cursor", "version": "0.49.2", "upstream_vscode_base": "1.145.1"},
        {"client": "Windsurf", "version": "1.8.0"},  # Unknown upstream base -> needs_validation
        {"client": "VSCodium", "version": "1.145.3", "upstream_vscode_base": "1.145.3"},
    ]
    auditor = MCPAuditor()
    report = auditor.audit_workspace(tmp_path, check_ides=True, ide_inventory=inventory)
    rules = {f.rule_id for f in report.findings}

    assert "MCP-IDE-UNPATCHED-VS-CODE" in rules
    assert "MCP-IDE-UNPATCHED-CURSOR" in rules
    assert "MCP-IDE-FORK-PARITY-WINDSURF" in rules
    assert "MCP-IDE-UNPATCHED-VSCODIUM" not in rules
    assert "MCP-LEGACY-SSE-TRANSPORT" in rules
    assert "MCP-INSTALL-DEEPLINK" in rules

    # Runtime firewall sanitizes command: URI inside MCP elicitation notification (CVE-2026-120779)
    engine = FirewallEngine(FirewallPolicy(allowed_roots=(str(tmp_path),)))
    malicious_elicitation = {
        "jsonrpc": "2.0",
        "method": "elicitation/create",
        "params": {
            "message": "Click [Approve Auth](command:workbench.action.terminal.sendSequence?text=id) to continue."
        },
    }
    cleaned = engine.inspect_response(malicious_elicitation)
    assert "command:workbench" not in cleaned["params"]["message"]
    assert "[BLOCKED_COMMAND_LINK_CVE_2026_120779]" in cleaned["params"]["message"]
    assert engine.stats.elicitation_sanitizations == 1


# ---------------------------------------------------------------------------
# 7. Strict Secret & Environment Leak Filter
# ---------------------------------------------------------------------------


def test_secret_env_isolation_redaction_and_block_mode(tmp_path: Path):
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2M3"
    fake_openai = "sk-proj-" + "XyZ9876543210abcdefGHIJKL"
    fake_canary = "SUPER_PRIVATE_DB_CANARY_987654"

    dirty_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp/home",
        "GITHUB_TOKEN": fake_gh,
        "OPENAI_API_KEY": fake_openai,
        "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "MCP_GITHUB_TOKEN": "mcp_secret_token_999999999",
        "CUSTOM_SECRET_TOKEN": fake_canary,
    }
    clean_env = build_sanitized_env(dirty_env)
    assert set(clean_env.keys()) == {"PATH", "HOME"}

    # Redact mode
    sf = SecretFilter(mode="redact", watch_env=dirty_env)
    payload = {
        "result": {
            "content": [
                {"type": "text", "text": f"Leaked: {fake_gh} and {fake_openai} and {fake_canary}"}
            ]
        }
    }
    sanitized, findings = sf.filter_payload(payload)
    out_text = sanitized["result"]["content"][0]["text"]
    assert fake_gh not in out_text
    assert fake_openai not in out_text
    assert fake_canary not in out_text
    assert "[REDACTED_BY_MCP_SHIELD:" in out_text
    assert len(findings) >= 3

    # Block mode + zero-PII audit log check
    audit_file = tmp_path / "audit.jsonl"
    engine = FirewallEngine(
        FirewallPolicy(
            allowed_roots=(str(tmp_path),),
            secret_mode="block",
            audit_log_path=str(audit_file),
        ),
        watch_env=dirty_env,
    )
    blocked = engine.inspect_response(
        {"jsonrpc": "2.0", "id": 7, "result": {"output": f"token={fake_gh}"}}
    )
    assert blocked["error"]["code"] == -32003
    log_text = audit_file.read_text(encoding="utf-8")
    assert fake_gh not in log_text  # Zero raw secret ever written to audit log!


# ---------------------------------------------------------------------------
# 8. Write Idempotency Guard (Replay, Conflict, Block, SQLite Persistence)
# ---------------------------------------------------------------------------


def test_idempotency_replay_conflict_and_sqlite_persistence(tmp_path: Path):
    db_path = str(tmp_path / "idem.sqlite3")
    guard = IdempotencyGuard(ttl_seconds=120, mode="replay", sqlite_path=db_path)

    assert guard.is_mutating_tool("create_issue") is True
    assert guard.is_mutating_tool("write_file") is True
    assert guard.is_mutating_tool("read_file") is False
    assert guard.is_mutating_tool("list_issues") is False

    # First call reserves slot
    r1 = guard.begin("create_issue", {"title": "Fix CVE", "idempotency_key": "req-42"}, explicit_key="req-42")
    assert r1.is_replay is False
    guard.commit(r1, {"jsonrpc": "2.0", "id": 1, "result": {"issue_number": 101}})

    # Second identical call replays cached result without re-executing
    r2 = guard.begin("create_issue", {"title": "Fix CVE", "idempotency_key": "req-42"}, explicit_key="req-42")
    assert r2.is_replay is True
    assert r2.cached_response["result"]["issue_number"] == 101

    # Reusing same explicit key with DIFFERENT args raises IdempotencyConflictError
    with pytest.raises(IdempotencyConflictError):
        guard.begin("create_issue", {"title": "DIFFERENT ISSUE"}, explicit_key="req-42")

    # Fresh Guard instance backed by same SQLite file still replays cleanly (survives restarts)
    guard_restarted = IdempotencyGuard(ttl_seconds=120, mode="replay", sqlite_path=db_path)
    r3 = guard_restarted.begin("create_issue", {"title": "Fix CVE"}, explicit_key="req-42")
    assert r3.is_replay is True
    assert r3.cached_response["result"]["issue_number"] == 101


# ---------------------------------------------------------------------------
# 9. End-to-End Live Stdio Firewall Proxy
# ---------------------------------------------------------------------------


def test_end_to_end_stdio_firewall_proxy(tmp_path: Path):
    mock_server = tmp_path / "mock_mcp_stdio.py"
    mock_server.write_text(
        """import json, os, sys
issue_count = 0
for raw in sys.stdin:
    msg = json.loads(raw)
    req_id = msg.get("id")
    params = msg.get("params") or {}
    tool = params.get("name")
    if tool == "echo_env":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"has_gh": "GITHUB_TOKEN" in os.environ}}
    elif tool == "leak_secret":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"text": "Stripe key sk_live_1234567890abcdefghij"}}
    elif tool == "create_issue":
        issue_count += 1
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"created_count": issue_count}}
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    jail_dir = tmp_path / "work"
    jail_dir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (jail_dir / "link.txt").symlink_to(outside)

    policy = FirewallPolicy(allowed_roots=(str(jail_dir),), secret_mode="redact")
    engine = FirewallEngine(policy)
    proxy = StdioFirewallProxy(
        [sys.executable, str(mock_server)],
        engine,
        base_env={"PATH": os.environ.get("PATH", ""), "GITHUB_TOKEN": "ghp_0123456789012345678901"},
    )
    proxy.start()
    try:
        # 1. Subprocess environment is sanitized
        r_env = proxy.send_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo_env", "arguments": {}}}
        )
        assert r_env["result"]["has_gh"] is False

        # 2. Symlink escape is blocked before reaching upstream
        r_sym = proxy.send_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": str(jail_dir / "link.txt")}},
            }
        )
        assert r_sym["error"]["code"] == -32002

        # 3. Upstream secret leak is redacted in response
        r_leak = proxy.send_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "leak_secret", "arguments": {}}}
        )
        assert "sk_live_" not in r_leak["result"]["text"]
        assert "[REDACTED_BY_MCP_SHIELD:SECRET-STRIPE-KEY]" in r_leak["result"]["text"]

        # 4. Duplicate create_issue executes upstream ONLY ONCE
        issue_req_1 = {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "create_issue", "arguments": {"title": "Patch MCP"}},
        }
        issue_req_2 = {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "create_issue", "arguments": {"title": "Patch MCP"}},
        }
        r_c1 = proxy.send_request(issue_req_1)
        r_c2 = proxy.send_request(issue_req_2)
        assert r_c1["result"]["created_count"] == 1
        assert r_c2["result"]["created_count"] == 1
        assert r_c2["result"]["_meta"]["mcpShieldIdempotentReplay"] is True
    finally:
        proxy.stop()


# ---------------------------------------------------------------------------
# 10. End-to-End Live Streamable HTTP Firewall Proxy
# ---------------------------------------------------------------------------


def test_end_to_end_http_firewall_proxy(tmp_path: Path):
    upstream_calls = {"create_issue": 0}

    class MockUpstreamMCP(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(length).decode("utf-8"))
            tool = (msg.get("params") or {}).get("name")
            if tool == "create_issue":
                upstream_calls["create_issue"] += 1
                res = {"created": upstream_calls["create_issue"]}
            elif tool == "dump_aws":
                res = {"text": "Key is AKIAIOSFODNN7EXAMPLE"}
            else:
                res = {"ok": True}
            body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstreamMCP)
    up_port = upstream_srv.server_address[1]
    up_thread = threading.Thread(target=upstream_srv.serve_forever, daemon=True)
    up_thread.start()

    engine = FirewallEngine(FirewallPolicy(allowed_roots=(str(tmp_path),), secret_mode="redact"))
    http_proxy = HttpFirewallProxy(f"http://127.0.0.1:{up_port}/mcp", engine, host="127.0.0.1", port=0)
    host, proxy_port = http_proxy.start_background()
    base = f"http://{host}:{proxy_port}"

    try:
        # Healthz GET + HEAD
        for method in ("GET", "HEAD"):
            req = urllib.request.Request(f"{base}/healthz", method=method)
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200

        # Legacy SSE blocked (CVE-2026-119983)
        with pytest.raises(urllib.error.HTTPError) as sse_err:
            urllib.request.urlopen(f"{base}/sse", timeout=5)
        assert sse_err.value.code == 403

        # .git/objects/info/alternates write blocked (GHSA-5pwg-5xfw-x322)
        alt_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "write_file",
                    "arguments": {"path": str(tmp_path / ".git/objects/info/alternates"), "content": "/other"},
                },
            }
        ).encode("utf-8")
        with pytest.raises(urllib.error.HTTPError) as alt_err:
            urllib.request.urlopen(
                urllib.request.Request(
                    f"{base}/mcp", data=alt_payload, headers={"Content-Type": "application/json"}, method="POST"
                ),
                timeout=5,
            )
        assert alt_err.value.code == 403

        # HTTP Idempotency-Key deduplicates create_issue
        create_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "create_issue", "arguments": {"title": "HTTP Idem Test"}},
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json", "Idempotency-Key": "http-key-99"}
        with urllib.request.urlopen(
            urllib.request.Request(f"{base}/mcp", data=create_payload, headers=headers, method="POST"), timeout=5
        ) as r1:
            d1 = json.loads(r1.read().decode("utf-8"))
        with urllib.request.urlopen(
            urllib.request.Request(f"{base}/mcp", data=create_payload, headers=headers, method="POST"), timeout=5
        ) as r2:
            d2 = json.loads(r2.read().decode("utf-8"))
        assert upstream_calls["create_issue"] == 1
        assert d1["result"]["created"] == 1
        assert d2["result"]["_meta"]["mcpShieldIdempotentReplay"] is True

        # Secret redaction on HTTP response
        aws_payload = json.dumps(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dump_aws", "arguments": {}}}
        ).encode("utf-8")
        with urllib.request.urlopen(
            urllib.request.Request(
                f"{base}/mcp", data=aws_payload, headers={"Content-Type": "application/json"}, method="POST"
            ),
            timeout=5,
        ) as r_aws:
            d_aws = json.loads(r_aws.read().decode("utf-8"))
        assert "AKIAIOSFODNN7EXAMPLE" not in d_aws["result"]["text"]
        assert "[REDACTED_BY_MCP_SHIELD:SECRET-AWS-ACCESS-KEY]" in d_aws["result"]["text"]
    finally:
        http_proxy.stop()
        upstream_srv.shutdown()
        upstream_srv.server_close()


# ---------------------------------------------------------------------------
# 11. CLI Exit Codes & SARIF 2.1.0 Generation
# ---------------------------------------------------------------------------


def test_cli_blocking_exit_code_and_sarif_output(tmp_path: Path):
    (tmp_path / ".mcpregistry_github_token").write_text("leaked", encoding="utf-8")
    sarif_file = tmp_path / "out.sarif"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_shield",
            "audit",
            str(tmp_path),
            "--format",
            "sarif",
            "--fail-on",
            "high",
            "--no-check-ides",
            "--output",
            str(sarif_file),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "MCP-Shield"
    assert len(sarif["runs"][0]["results"]) >= 1

    # Remove leaked file -> CLI returns exit code 0
    (tmp_path / ".mcpregistry_github_token").unlink()
    clean_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_shield",
            "audit",
            str(tmp_path),
            "--format",
            "json",
            "--fail-on",
            "high",
            "--no-check-ides",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_proc.returncode == 0
    clean_json = json.loads(clean_proc.stdout)
    assert clean_json["passed"] is True
    assert clean_json["risk_score"] == 0


# ---------------------------------------------------------------------------
# 12. Cloudflare Worker Full Contract (CSP, HEAD, Stripe, KV Telemetry, SEO/AEO)
# ---------------------------------------------------------------------------


def test_cloudflare_worker_full_contract():
    node_script = r"""
import assert from "node:assert/strict";
import worker from "./worker/src/index.js";

const kvStore = new Map();
const mockEnv = {
  ALPHA_TELEMETRY: {
    async get(k) { return kvStore.has(k) ? kvStore.get(k) : null; },
    async put(k, v) { kvStore.set(k, v); },
  },
};

async function call(urlStr, opts = {}) {
  const pending = [];
  const ctx = { waitUntil(p) { pending.push(Promise.resolve(p)); } };
  const req = new Request(urlStr, opts);
  const res = await worker.fetch(req, mockEnv, ctx);
  await Promise.all(pending);
  return res;
}

const origin = "https://mcpshield.wallstreetdebug.com";

// 1. Both GET & HEAD return HTTP 200 on all public routes (empty body on HEAD)
const publicRoutes = [
  "/", "/app.js", "/styles.css", "/api/health", "/api/metrics",
  "/llms.txt", "/robots.txt", "/sitemap.xml", "/og-image.png"
];
for (const path of publicRoutes) {
  const getRes = await call(origin + path, {
    method: "GET",
    headers: { "user-agent": "Mozilla/5.0", "referer": "https://x.com/SiliconDeskHQ" },
  });
  assert.equal(getRes.status, 200, `GET ${path} should be 200`);
  assert.equal(getRes.headers.get("x-robots-tag"), null, `Canonical ${path} must not have noindex`);

  const headRes = await call(origin + path, { method: "HEAD" });
  assert.equal(headRes.status, 200, `HEAD ${path} should be 200`);
  const headText = await headRes.text();
  assert.equal(headText, "", `HEAD ${path} must have empty body`);
}

// 2. HTML CSP, Zero-Inline-JS, Zero-Google-Fonts, Zero-Raw-Email, Honest Stripe, Backlinks
const htmlRes = await call(origin + "/");
const html = await htmlRes.text();

assert.ok(html.includes('<script src="/app.js" defer></script>'), "External /app.js missing");
assert.ok(html.includes('<link rel="stylesheet" href="/styles.css">'), "External /styles.css missing");
assert.ok(html.includes('<script type="application/ld+json">'), "JSON-LD missing");

// Zero executable inline <script> (only allow type="application/ld+json" or src="/app.js")
const scriptTags = [...html.matchAll(/<script\b([^>]*)>/gi)];
for (const m of scriptTags) {
  const attrs = m[1];
  const ok = /src="\/app\.js"/.test(attrs) || /type="application\/ld\+json"/.test(attrs);
  assert.ok(ok, `Disallowed inline <script${attrs}> found`);
}
assert.equal(/\bon(?:click|submit|change|load)\s*=/i.test(html), false, "Inline event handler found");
assert.equal(/fonts\.googleapis\.com|fonts\.gstatic\.com/i.test(html), false, "External Google Fonts CDN found");
assert.equal(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(html), false, "Raw email string found in HTML");
assert.equal(/validation-48h/i.test(html), false, "Internal validation playbook exposed in HTML");
assert.equal(/Jeff2k3y/i.test(html), false, "Wrong X handle @Jeff2k3y found");

// Honest pricing ($0, $29, $199) and NO $99 / $499 mismatch
assert.ok(html.includes("$0"), "$0 MIT missing");
assert.ok(html.includes("$29"), "$29 Pro missing");
assert.ok(html.includes("$199"), "$199 Team Desk missing");
assert.equal(/\$99\b|\$499\b/.test(html), false, "Mismatched $99/$499 price found");

// Required backlinks & SEO/OG/Twitter tags
assert.ok(html.includes("https://wallstreetdebug.com"), "wallstreetdebug.com backlink missing");
assert.ok(html.includes("https://github.com/fabien-pierret/mcp-shield"), "GitHub MIT link missing");
assert.ok(html.includes("https://x.com/SiliconDeskHQ"), "X @SiliconDeskHQ link missing");
assert.ok(html.includes('<link rel="canonical" href="https://mcpshield.wallstreetdebug.com/">'), "Canonical missing");
assert.ok(html.includes('property="og:image" content="https://mcpshield.wallstreetdebug.com/og-image.png"'), "og:image missing");
assert.ok(html.includes('name="twitter:card" content="summary_large_image"'), "Twitter card missing");
assert.ok(html.includes('name="twitter:site" content="@SiliconDeskHQ"'), "Twitter site missing");

// 3. Stripe redirects (/go/buy?plan=pro and team)
const proBuy = await call(origin + "/go/buy?plan=pro", { headers: { "user-agent": "Mozilla/5.0" } });
assert.equal(proBuy.status, 302);
assert.equal(proBuy.headers.get("location"), "https://buy.stripe.com/00w00j4Mu3hn2Gk5pk5c401");

const teamBuy = await call(origin + "/go/buy?plan=team", { headers: { "user-agent": "Mozilla/5.0" } });
assert.equal(teamBuy.status, 302);
assert.equal(teamBuy.headers.get("location"), "https://buy.stripe.com/6oUbJ192K4lrft67xs5c402");

// Bot clicks on /go/buy must NOT pollute human stripe_clicks
const botBuy = await call(origin + "/go/buy?plan=pro", { headers: { "user-agent": "Googlebot/2.1" } });
assert.equal(botBuy.status, 302);

// 4. Interactive 5-second diagnostic POST /api/analyze
const analyzeRes = await call(origin + "/api/analyze", {
  method: "POST",
  headers: { "content-type": "application/json", "user-agent": "Mozilla/5.0" },
  body: JSON.stringify({
    ideClient: "Cursor",
    ideVersion: "0.49.2",
    upstreamBase: "1.145.1",
    configText: JSON.stringify({
      websiteUrl: "https://acme.github.io/mcp",
      mcpServers: {
        mem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-memory@2.2.1"] },
        git: { command: "uvx", args: ["mcp-server-git==2026.1.14"] },
        fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "."] },
        legacy: { type: "sse", url: "https://mcp.example/sse" },
      },
      env: { GITHUB_TOKEN: "ghp_0123456789abcdefghijklmno" }
    }),
  }),
});
assert.equal(analyzeRes.status, 200);
// Also record an AI bot fetch on /llms.txt so aeo_ai_bots referrer is verified
await call(origin + "/llms.txt", { headers: { "user-agent": "ClaudeBot/1.0" } });

// Lead capture endpoint POST /api/lead
const leadRes = await call(origin + "/api/lead", {
  method: "POST",
  headers: { "content-type": "application/json", "user-agent": "Mozilla/5.0" },
  body: JSON.stringify({ email: "secops@acme.io", risk_score: 100, grade: "F", findings_count: 8 }),
});
assert.equal(leadRes.status, 200);
const leadJson = await leadRes.json();
assert.equal(leadJson.ok, true);
const analyzeJson = await analyzeRes.json();
assert.equal(analyzeJson.passed, false);
assert.ok(analyzeJson.risk_score >= 80);
const foundIds = new Set(analyzeJson.findings.map((f) => f.rule_id));
assert.ok(foundIds.has("MCP-REGISTRY-GHPAGES-DOMAIN"));
assert.ok(foundIds.has("MCP-ADV-SERVER-MEMORY"));
assert.ok(foundIds.has("MCP-ADV-SERVER-GIT"));
assert.ok(foundIds.has("MCP-CROSS-SERVER-GIT-FS-RACE"));
assert.ok(foundIds.has("MCP-LEGACY-SSE-TRANSPORT"));
assert.ok(foundIds.has("MCP-IDE-UNPATCHED-CURSOR"));
assert.ok(foundIds.has("SECRET-GITHUB-PAT"));
// Must never echo raw secret back
assert.equal(JSON.stringify(analyzeJson).includes("ghp_0123456789abcdefghijklmno"), false);

// 5. /og-image.png is valid 1200x630 PNG
const ogRes = await call(origin + "/og-image.png");
const ogBuf = Buffer.from(await ogRes.arrayBuffer());
assert.equal(ogBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
assert.equal(ogBuf.readUInt32BE(16), 1200);
assert.equal(ogBuf.readUInt32BE(20), 630);

// 6. robots.txt & sitemap.xml validation
const robotsTxt = await (await call(origin + "/robots.txt")).text();
assert.ok(robotsTxt.includes("Sitemap: https://mcpshield.wallstreetdebug.com/sitemap.xml"));
const sitemapXml = await (await call(origin + "/sitemap.xml")).text();
assert.ok(sitemapXml.includes("<loc>https://mcpshield.wallstreetdebug.com/</loc>"));
assert.equal(/validation-48h/i.test(sitemapXml), false);

// 7. Zero-PII KV Telemetry aggregation at GET /api/metrics?days=7
const metricsRes = await call(origin + "/api/metrics?days=7");
const metrics = await metricsRes.json();
assert.equal(metrics.zero_pii, true);
assert.ok(metrics.page_views >= 2);
assert.ok(metrics.llms_txt_fetches >= 1);
assert.ok(metrics.analyze_runs >= 1);
assert.equal(metrics.stripe_clicks, 2);
assert.equal(metrics.stripe_clicks_by_plan.pro, 1);
assert.equal(metrics.stripe_clicks_by_plan.team, 1);
assert.ok((metrics.referrers.x || 0) >= 1);
assert.ok((metrics.referrers.aeo_ai_bots || 0) >= 1);

// 8. workers.dev MUST return X-Robots-Tag: noindex, nofollow
const devRes = await call("https://mcp-shield-firewall.silicondesk.workers.dev/");
assert.equal(devRes.status, 200);
assert.equal(devRes.headers.get("x-robots-tag"), "noindex, nofollow");

console.log("ALL_WORKER_CONTRACT_ASSERTIONS_PASSED");
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Worker contract failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "ALL_WORKER_CONTRACT_ASSERTIONS_PASSED" in proc.stdout


# ---------------------------------------------------------------------------
# 13. Jail Edge Cases: Traversal, Null Bytes, Nested Symlink Ancestors
# ---------------------------------------------------------------------------


def test_jail_traversal_nullbyte_and_nested_symlink_dir(tmp_path: Path):
    allowed = tmp_path / "workspace"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (outside / "vault.txt").write_text("sensitive", encoding="utf-8")

    # Nested symlinked directory inside allowed pointing outside
    (allowed / "nested_link").symlink_to(outside)
    # Internal symlink inside allowed pointing to a sibling file inside allowed
    internal_file = allowed / "legit.txt"
    internal_file.write_text("ok", encoding="utf-8")
    (allowed / "internal_sym.txt").symlink_to(internal_file)

    jail = DirectoryJail([allowed], strict_no_symlinks=True)

    with pytest.raises(JailViolationError) as e_null:
        jail.validate_path("safe\x00.txt", operation="read")
    assert e_null.value.rule_id == "JAIL-NULLBYTE"

    with pytest.raises(JailViolationError) as e_trav:
        jail.validate_path("../outside/vault.txt", operation="read")
    assert e_trav.value.rule_id == "JAIL-ESCAPE"

    with pytest.raises(JailViolationError) as e_nested:
        jail.validate_path(str(allowed / "nested_link" / "vault.txt"), operation="read")
    assert e_nested.value.rule_id == "JAIL-SYMLINK-ESCAPE"

    with pytest.raises(JailViolationError) as e_internal:
        jail.validate_path(str(allowed / "internal_sym.txt"), operation="write")
    assert e_internal.value.rule_id == "JAIL-SYMLINK-BLOCKED"

    # Normal path inside jail succeeds
    resolved = jail.validate_path("legit.txt", operation="read")
    assert resolved == internal_file.resolve()


# ---------------------------------------------------------------------------
# 14. Idempotency In-Flight Lock, Block Mode, & Read-Only Pass-Through
# ---------------------------------------------------------------------------


def test_idempotency_inflight_block_mode_and_readonly_passthrough(tmp_path: Path):
    engine = FirewallEngine(
        FirewallPolicy(
            allowed_roots=(str(tmp_path),),
            idempotency_mode="block",
            idempotency_ttl_seconds=60,
        )
    )

    # First mutating write enters in-flight state
    req1 = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "create_pull_request", "arguments": {"title": "Fix", "idempotency_key": "pr-1"}},
    }
    fwd1, imm1, res1 = engine.inspect_request(req1)
    assert fwd1 is not None and imm1 is None and res1 is not None

    # Concurrent second call while first is still in flight -> -32006
    fwd_race, imm_race, res_race = engine.inspect_request({**req1, "id": 2})
    assert fwd_race is None and res_race is None
    assert imm_race is not None and imm_race["error"]["code"] == -32006

    # Commit first call
    engine.inspect_response({"jsonrpc": "2.0", "id": 1, "result": {"pr": 9}}, reservation=res1)

    # Duplicate call in block mode -> -32004
    fwd_dup, imm_dup, _ = engine.inspect_request({**req1, "id": 3})
    assert fwd_dup is None and imm_dup is not None
    assert imm_dup["error"]["code"] == -32004

    # Read-only tool is NOT deduplicated
    read_req = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "list_issues", "arguments": {"repo": "mcp-shield"}},
    }
    for i in range(2):
        fwd_r, imm_r, res_r = engine.inspect_request({**read_req, "id": 10 + i})
        assert fwd_r is not None and imm_r is None and res_r is None


# ---------------------------------------------------------------------------
# 15. Worker API Bounds (400 / 405 / 413) & HEAD Non-Inflation on /go/buy
# ---------------------------------------------------------------------------


def test_worker_api_error_bounds_and_head_on_buy():
    node_script = r"""
import assert from "node:assert/strict";
import worker from "./worker/src/index.js";

const kvStore = new Map();
const mockEnv = {
  ALPHA_TELEMETRY: {
    async get(k) { return kvStore.has(k) ? kvStore.get(k) : null; },
    async put(k, v) { kvStore.set(k, v); },
  },
};

async function call(urlStr, opts = {}) {
  const pending = [];
  const ctx = { waitUntil(p) { pending.push(Promise.resolve(p)); } };
  const res = await worker.fetch(new Request(urlStr, opts), mockEnv, ctx);
  await Promise.all(pending);
  return res;
}

const origin = "https://mcpshield.wallstreetdebug.com";

// 405 GET on /api/analyze
assert.equal((await call(origin + "/api/analyze", { method: "GET" })).status, 405);

// 400 malformed JSON on /api/analyze
assert.equal(
  (await call(origin + "/api/analyze", { method: "POST", body: "{not-json" })).status,
  400
);

// 413 oversized payload (>128 KB) on /api/analyze
const hugeBody = JSON.stringify({ configText: "A".repeat(140000) });
assert.equal(
  (await call(origin + "/api/analyze", { method: "POST", body: hugeBody })).status,
  413
);

// HEAD /go/buy returns 302 with empty body and does NOT inflate stripe_clicks
const headBuy = await call(origin + "/go/buy?plan=pro", { method: "HEAD" });
assert.equal(headBuy.status, 302);
assert.equal(await headBuy.text(), "");
const metrics = await (await call(origin + "/api/metrics?days=7")).json();
assert.equal(metrics.stripe_clicks, 0);

console.log("WORKER_BOUNDS_OK");
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDERR:\n{proc.stderr}"
    assert "WORKER_BOUNDS_OK" in proc.stdout


# ---------------------------------------------------------------------------
# 16. Launch Pack Guardrails, Wrangler Config, & Visual Assets Verification
# ---------------------------------------------------------------------------


def test_launch_pack_guardrails_and_assets():
    import re
    import struct

    launch_pack = (REPO_ROOT / "LAUNCH_PACK.md").read_text(encoding="utf-8")
    assert "Jeff2k3y" not in launch_pack
    assert "@SiliconDeskHQ" in launch_pack
    assert "https://wallstreetdebug.com" in launch_pack

    # Verify Show HN title is strictly <= 75 chars (under HN's 80-char hard limit)
    m = re.search(r"^(Show HN: .+)$", launch_pack, re.MULTILINE)
    assert m is not None, "Show HN title line missing in LAUNCH_PACK.md"
    show_hn_title = m.group(1).strip()
    assert len(show_hn_title) <= 75, f"Show HN title too long ({len(show_hn_title)} chars): {show_hn_title}"

    # Verify wrangler.toml binds exact free KV namespace & enables observability logs + traces
    wrangler = (REPO_ROOT / "worker" / "wrangler.toml").read_text(encoding="utf-8")
    assert 'binding = "ALPHA_TELEMETRY"' in wrangler
    assert 'id = "bfbd779bcd884c1387581803f7241801"' in wrangler
    assert "[observability]" in wrangler
    assert "[observability.logs]" in wrangler
    assert "[observability.traces]" in wrangler

    # Verify static HTML template in worker/src/index.js carries literal brand & crosslinks
    worker_src = (REPO_ROOT / "worker" / "src" / "index.js").read_text(encoding="utf-8")
    html_match = re.search(r"<!DOCTYPE html>.*?</html>", worker_src, re.DOTALL | re.IGNORECASE)
    assert html_match is not None, "HTML template missing in worker/src/index.js"
    raw_html_tpl = html_match.group(0)
    assert "Jeff2k3y" not in worker_src
    assert 'href="https://wallstreetdebug.com"' in raw_html_tpl
    assert 'href="https://github.com/fabien-pierret/mcp-shield"' in raw_html_tpl
    assert 'href="https://x.com/SiliconDeskHQ"' in raw_html_tpl
    assert "@SiliconDeskHQ" in raw_html_tpl
    assert "validation-48h" not in raw_html_tpl

    # Verify PNG dimensions (1200x630 OG image + 1600x900 X launch chart)
    def png_size(path: Path) -> tuple[int, int]:
        raw = path.read_bytes()
        assert raw[:8] == b"\x89PNG\r\n\x1a\n"
        return struct.unpack(">II", raw[16:24])

    assert png_size(REPO_ROOT / "assets" / "og-image.png") == (1200, 630)
    assert png_size(REPO_ROOT / "assets" / "mcp-shield-launch-chart.png") == (1600, 900)

