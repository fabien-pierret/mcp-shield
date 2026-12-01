"""Command-line interface for MCP-Shield (`mcp-shield`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from mcp_shield import __version__
from mcp_shield.advisories import ADVISORIES
from mcp_shield.auditor import MCPAuditor
from mcp_shield.proxy import FirewallEngine, FirewallPolicy, HttpFirewallProxy, StdioFirewallProxy


def _cmd_audit(args: argparse.Namespace) -> int:
    auditor = MCPAuditor()
    ide_inventory = None
    if args.ide_inventory:
        ide_inventory = json.loads(Path(args.ide_inventory).read_text(encoding="utf-8"))

    if args.config_stdin:
        raw = sys.stdin.read()
        report = auditor.audit_config_text(
            raw,
            filename=args.filename or "mcp.json",
            fail_on=args.fail_on,
            ide_inventory=ide_inventory,
        )
    else:
        report = auditor.audit_workspace(
            args.path,
            fail_on=args.fail_on,
            check_ides=args.check_ides,
            ide_inventory=ide_inventory,
        )

    if args.format == "json":
        output = json.dumps(report.to_dict(), indent=2)
    elif args.format == "sarif":
        output = json.dumps(report.to_sarif(), indent=2)
    else:
        output = report.format_text()

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    return 0 if report.passed else 1


def _cmd_proxy(args: argparse.Namespace) -> int:
    roots = tuple(args.root or [str(Path.cwd())])
    policy = FirewallPolicy(
        allowed_roots=roots,
        strict_no_symlinks=not args.allow_internal_symlinks,
        block_git_internals=True,
        block_legacy_credential_writes=True,
        secret_mode=args.secret_mode,
        idempotency_ttl_seconds=args.idempotency_ttl,
        idempotency_mode=args.idempotency_mode,
        idempotency_sqlite_path=args.idempotency_db,
        blocked_tools=frozenset(args.block_tool or ()),
        audit_log_path=args.audit_log,
        env_allowlist=tuple(args.allow_env or ()),
    )
    engine = FirewallEngine(policy, watch_env=dict(**__import__("os").environ))

    if args.mode == "stdio":
        cmd = list(args.upstream_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("error: stdio proxy requires an upstream command after '--'", file=sys.stderr)
            return 2
        proxy = StdioFirewallProxy(cmd, engine)
        return proxy.run_forever()

    if not args.upstream:
        print("error: http proxy requires --upstream URL", file=sys.stderr)
        return 2
    host, _, port_str = args.listen.partition(":")
    port = int(port_str) if port_str else 8787
    http_proxy = HttpFirewallProxy(args.upstream, engine, host=host or "127.0.0.1", port=port)
    print(f"MCP-Shield HTTP Firewall listening on http://{host}:{port} -> {args.upstream}", file=sys.stderr)
    http_proxy.serve_forever()
    return 0


def _cmd_advisories(_args: argparse.Namespace) -> int:
    payload = [
        {
            "advisory_id": a.advisory_id,
            "cve_id": a.cve_id,
            "package": a.package,
            "severity": a.severity,
            "published_at": a.published_at,
            "patched_version": a.patched_version,
            "title": a.title,
            "url": a.url,
        }
        for a in ADVISORIES
    ]
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_policy_init(args: argparse.Namespace) -> int:
    starter = {
        "version": "1",
        "allowed_roots": ["./workspace"],
        "strict_no_symlinks": True,
        "block_git_internals": True,
        "block_legacy_credential_writes": True,
        "secret_mode": "redact",
        "idempotency_ttl_seconds": 300,
        "idempotency_mode": "replay",
        "block_legacy_sse": True,
        "sanitize_elicitation_links": True,
        "blocked_tools": [],
        "audit_log_path": ".mcp-shield/audit.jsonl",
    }
    target = Path(args.output)
    target.write_text(json.dumps(starter, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote MCP-Shield starter policy to {target}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-shield",
        description="MCP-Shield: Runtime Firewall Proxy & Continuous Supply-Chain Auditor for MCP.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-shield {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = subparsers.add_parser("audit", help="Audit MCP configs, dependencies, credentials, and IDE patch parity.")
    p_audit.add_argument("path", nargs="?", default=".", help="Workspace directory or MCP config file to audit.")
    p_audit.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_audit.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="high")
    p_audit.add_argument("--output", "-o", help="Write report output to a file instead of stdout.")
    p_audit.add_argument("--check-ides", dest="check_ides", action="store_true", default=True)
    p_audit.add_argument("--no-check-ides", dest="check_ides", action="store_false")
    p_audit.add_argument("--ide-inventory", help="Path to JSON IDE inventory file for fleet/CI parity checks.")
    p_audit.add_argument("--stdin", dest="config_stdin", action="store_true", help="Audit config pasted via stdin.")
    p_audit.add_argument("--filename", default="mcp.json", help="Virtual filename when reading from --stdin.")
    p_audit.set_defaults(func=_cmd_audit)

    # proxy
    p_proxy = subparsers.add_parser("proxy", help="Run the MCP-Shield stdio or Streamable HTTP runtime firewall.")
    p_proxy.add_argument("--mode", choices=("stdio", "http"), default="stdio")
    p_proxy.add_argument("--root", action="append", help="Allowed root directory for DirectoryJail (repeatable).")
    p_proxy.add_argument("--allow-internal-symlinks", action="store_true", default=False)
    p_proxy.add_argument("--secret-mode", choices=("redact", "block"), default="redact")
    p_proxy.add_argument("--idempotency-ttl", type=float, default=300.0)
    p_proxy.add_argument("--idempotency-mode", choices=("replay", "block"), default="replay")
    p_proxy.add_argument("--idempotency-db", help="Optional SQLite DB path for durable write idempotency.")
    p_proxy.add_argument("--block-tool", action="append", help="Tool name to block by policy (repeatable).")
    p_proxy.add_argument("--allow-env", action="append", help="Extra env var name allowed into stdio child.")
    p_proxy.add_argument("--audit-log", help="Path to zero-PII JSONL audit log.")
    p_proxy.add_argument("--listen", default="127.0.0.1:8787", help="HTTP proxy listen host:port.")
    p_proxy.add_argument("--upstream", help="Upstream Streamable HTTP MCP URL (for --mode http).")
    p_proxy.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Upstream stdio MCP command after '--'.")
    p_proxy.set_defaults(func=_cmd_proxy)

    # advisories
    p_adv = subparsers.add_parser("advisories", help="Print the verified MCP GHSA & IDE CVE advisory catalog.")
    p_adv.set_defaults(func=_cmd_advisories)

    # policy init
    p_pol = subparsers.add_parser("policy-init", help="Generate a starter mcp-shield.json policy file.")
    p_pol.add_argument("--output", default="mcp-shield.json")
    p_pol.set_defaults(func=_cmd_policy_init)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
