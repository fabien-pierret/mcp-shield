"""Dual-transport (stdio & Streamable HTTP) runtime firewall proxy for MCP.

Enforces on every JSON-RPC 2.0 frame:
1. Anti-symlink DirectoryJail (blocks traversal, symlink escapes, .git/objects/info/alternates,
   and legacy .mcpregistry_* credential writes)
2. Strict SecretFilter (sanitized subprocess env + bidirectional secret redaction/blocking)
3. Write IdempotencyGuard (prevents duplicate/ambiguous writes and key conflicts)
4. Elicitation command-link sanitizer (mitigates CVE-2026-120779 in unpatched IDE forks)
5. Zero-PII structured JSONL audit log
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any, Callable, Sequence
import urllib.error
import urllib.request

from mcp_shield.idempotency import (
    IdempotencyConflictError,
    IdempotencyGuard,
    IdempotencyInFlightError,
    IdempotencyReservation,
)
from mcp_shield.jail import DirectoryJail, JailViolationError
from mcp_shield.secrets import SecretFilter, SecretFinding, build_sanitized_env

# Mitigates CVE-2026-120779 (VS Code MCP elicitation notification command-link RCE)
COMMAND_URI_RE = re.compile(r"\[([^\]]*)\]\(\s*command:[^)]+\)|\bcommand:[A-Za-z0-9_.-]+(?:\?[^\s)\"']+)?", re.IGNORECASE)


@dataclass
class FirewallPolicy:
    allowed_roots: tuple[str, ...]
    strict_no_symlinks: bool = True
    block_git_internals: bool = True
    block_legacy_credential_writes: bool = True
    secret_mode: str = "redact"  # redact | block
    idempotency_ttl_seconds: float = 300.0
    idempotency_mode: str = "replay"  # replay | block
    idempotency_sqlite_path: str | None = None
    blocked_tools: frozenset[str] = field(default_factory=frozenset)
    allowed_tools: frozenset[str] | None = None
    block_legacy_sse: bool = True
    sanitize_elicitation_links: bool = True
    audit_log_path: str | None = None
    env_allowlist: tuple[str, ...] = ()


@dataclass
class FirewallStats:
    requests_inspected: int = 0
    requests_blocked: int = 0
    jail_blocks: int = 0
    secret_redactions: int = 0
    secret_blocks: int = 0
    idempotent_replays: int = 0
    idempotency_blocks: int = 0
    elicitation_sanitizations: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "requests_inspected": self.requests_inspected,
            "requests_blocked": self.requests_blocked,
            "jail_blocks": self.jail_blocks,
            "secret_redactions": self.secret_redactions,
            "secret_blocks": self.secret_blocks,
            "idempotent_replays": self.idempotent_replays,
            "idempotency_blocks": self.idempotency_blocks,
            "elicitation_sanitizations": self.elicitation_sanitizations,
        }


def make_jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class FirewallEngine:
    """Transport-agnostic JSON-RPC 2.0 MCP runtime firewall."""

    def __init__(
        self,
        policy: FirewallPolicy,
        *,
        watch_env: dict[str, str] | None = None,
        extra_canary_values: Sequence[str] = (),
    ):
        self.policy = policy
        self.jail = DirectoryJail(
            allowed_roots=policy.allowed_roots,
            strict_no_symlinks=policy.strict_no_symlinks,
            block_git_internals=policy.block_git_internals,
            block_legacy_credential_writes=policy.block_legacy_credential_writes,
        )
        self.secret_filter = SecretFilter(
            mode=policy.secret_mode,
            watch_env=watch_env,
            extra_canary_values=extra_canary_values,
        )
        self.idempotency = IdempotencyGuard(
            ttl_seconds=policy.idempotency_ttl_seconds,
            mode=policy.idempotency_mode,
            sqlite_path=policy.idempotency_sqlite_path,
        )
        self.stats = FirewallStats()
        self._lock = threading.Lock()

    def _audit(
        self,
        decision: str,
        *,
        method: str | None = None,
        tool: str | None = None,
        rule_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        if not self.policy.audit_log_path:
            return
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "decision": decision,
            "method": method,
            "tool": tool,
            "rule_id": rule_id,
            # Never log raw secrets or raw paths containing sensitive values
            "detail_hash": hashlib.sha256((detail or "").encode("utf-8")).hexdigest()[:12] if detail else None,
        }
        log_path = Path(self.policy.audit_log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, separators=(",", ":")) + "\n")

    def inspect_request(
        self,
        message: dict[str, Any],
        *,
        http_idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, IdempotencyReservation | None]:
        """Inspect an outbound client->server JSON-RPC request.

        Returns `(forwarded_request, immediate_response, idempotency_reservation)`:
        - If blocked or replayed: `(None, response_dict, None)`
        - If allowed: `(sanitized_request_dict, None, reservation_or_None)`
        """
        with self._lock:
            self.stats.requests_inspected += 1

        req_id = message.get("id")
        method = str(message.get("method", ""))
        params = message.get("params") if isinstance(message.get("params"), dict) else {}

        # 1. Tool allow/block & DirectoryJail checks on tools/call
        tool_name: str | None = None
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments")

            if tool_name in self.policy.blocked_tools:
                with self._lock:
                    self.stats.requests_blocked += 1
                self._audit("BLOCK", method=method, tool=tool_name, rule_id="POLICY-TOOL-BLOCKED")
                return (
                    None,
                    make_jsonrpc_error(
                        req_id,
                        -32001,
                        f"MCP-Shield blocked tool '{tool_name}' by policy.",
                        {"rule_id": "POLICY-TOOL-BLOCKED", "tool": tool_name},
                    ),
                    None,
                )

            if self.policy.allowed_tools is not None and tool_name not in self.policy.allowed_tools:
                with self._lock:
                    self.stats.requests_blocked += 1
                self._audit("BLOCK", method=method, tool=tool_name, rule_id="POLICY-TOOL-NOT-ALLOWED")
                return (
                    None,
                    make_jsonrpc_error(
                        req_id,
                        -32001,
                        f"MCP-Shield policy does not allow tool '{tool_name}'.",
                        {"rule_id": "POLICY-TOOL-NOT-ALLOWED", "tool": tool_name},
                    ),
                    None,
                )

            try:
                self.jail.inspect_tool_arguments(tool_name, arguments)
            except JailViolationError as exc:
                with self._lock:
                    self.stats.requests_blocked += 1
                    self.stats.jail_blocks += 1
                self._audit("BLOCK", method=method, tool=tool_name, rule_id=exc.rule_id, detail=exc.message)
                return (
                    None,
                    make_jsonrpc_error(
                        req_id,
                        -32002,
                        f"MCP-Shield DirectoryJail violation [{exc.rule_id}]: {exc.message}",
                        {
                            "rule_id": exc.rule_id,
                            "advisory": exc.advisory,
                            "tool": tool_name,
                        },
                    ),
                    None,
                )

        # 2. DirectoryJail checks on resources/read & resources/write
        if method in ("resources/read", "resources/write", "resources/subscribe"):
            uri = params.get("uri")
            if isinstance(uri, str) and (uri.startswith("file://") or uri.startswith("/")):
                op = "write" if method == "resources/write" else "read"
                try:
                    self.jail.validate_path(uri, operation=op)
                except JailViolationError as exc:
                    with self._lock:
                        self.stats.requests_blocked += 1
                        self.stats.jail_blocks += 1
                    self._audit("BLOCK", method=method, rule_id=exc.rule_id, detail=exc.message)
                    return (
                        None,
                        make_jsonrpc_error(
                            req_id,
                            -32002,
                            f"MCP-Shield DirectoryJail violation [{exc.rule_id}]: {exc.message}",
                            {"rule_id": exc.rule_id, "advisory": exc.advisory},
                        ),
                        None,
                    )

        # 3. Secret filter on outbound payload (prevents sending host secrets to untrusted MCP servers)
        sanitized_msg, secret_hits = self.secret_filter.filter_payload(message)
        if secret_hits:
            if self.policy.secret_mode == "block":
                with self._lock:
                    self.stats.requests_blocked += 1
                    self.stats.secret_blocks += 1
                self._audit("BLOCK", method=method, tool=tool_name, rule_id=secret_hits[0].rule_id)
                return (
                    None,
                    make_jsonrpc_error(
                        req_id,
                        -32003,
                        f"MCP-Shield blocked outbound secret exfiltration ({secret_hits[0].rule_id}).",
                        {
                            "rule_id": secret_hits[0].rule_id,
                            "findings": [
                                {"rule_id": h.rule_id, "digest": h.digest} for h in secret_hits
                            ],
                        },
                    ),
                    None,
                )
            with self._lock:
                self.stats.secret_redactions += len(secret_hits)
            self._audit("REDACT", method=method, tool=tool_name, rule_id=secret_hits[0].rule_id)
            message = sanitized_msg

        # 4. Write Idempotency Guard on mutating tools/call
        reservation: IdempotencyReservation | None = None
        if method == "tools/call" and tool_name and self.idempotency.is_mutating_tool(tool_name):
            explicit_key = self.idempotency.extract_explicit_key(params, http_idempotency_key)
            try:
                reservation = self.idempotency.begin(tool_name, params.get("arguments"), explicit_key)
            except IdempotencyConflictError as exc:
                with self._lock:
                    self.stats.requests_blocked += 1
                    self.stats.idempotency_blocks += 1
                self._audit("BLOCK", method=method, tool=tool_name, rule_id="IDEM-KEY-CONFLICT")
                return (
                    None,
                    make_jsonrpc_error(
                        req_id,
                        -32005,
                        str(exc),
                        {"rule_id": "IDEM-KEY-CONFLICT", "tool": tool_name},
                    ),
                    None,
                )
            except IdempotencyInFlightError as exc:
                with self._lock:
                    self.stats.requests_blocked += 1
                    self.stats.idempotency_blocks += 1
                self._audit("BLOCK", method=method, tool=tool_name, rule_id="IDEM-IN-FLIGHT")
                return (
                    None,
                    make_jsonrpc_error(
                        req_id,
                        -32006,
                        str(exc),
                        {"rule_id": "IDEM-IN-FLIGHT", "tool": tool_name},
                    ),
                    None,
                )

            if reservation.is_replay:
                if self.policy.idempotency_mode == "block":
                    with self._lock:
                        self.stats.requests_blocked += 1
                        self.stats.idempotency_blocks += 1
                    self._audit("BLOCK", method=method, tool=tool_name, rule_id="IDEM-DUPLICATE-BLOCKED")
                    return (
                        None,
                        make_jsonrpc_error(
                            req_id,
                            -32004,
                            f"MCP-Shield blocked duplicate write for tool '{tool_name}'.",
                            {"rule_id": "IDEM-DUPLICATE-BLOCKED", "idempotency_key": reservation.key},
                        ),
                        None,
                    )

                with self._lock:
                    self.stats.idempotent_replays += 1
                self._audit("IDEMPOTENT_REPLAY", method=method, tool=tool_name, rule_id="IDEM-REPLAY")
                replayed = reservation.cached_response or {"jsonrpc": "2.0", "id": req_id, "result": {}}
                replayed["id"] = req_id
                if isinstance(replayed.get("result"), dict):
                    meta = dict(replayed["result"].get("_meta", {}))
                    meta["mcpShieldIdempotentReplay"] = True
                    replayed["result"]["_meta"] = meta
                return None, replayed, None

        self._audit("ALLOW", method=method, tool=tool_name)
        return message, None, reservation

    def inspect_response(
        self,
        response: dict[str, Any],
        reservation: IdempotencyReservation | None = None,
    ) -> dict[str, Any]:
        """Inspect & sanitize an inbound server->client JSON-RPC response or notification."""
        # 1. Mitigate CVE-2026-120779: strip command: URIs from MCP elicitation prompts/notifications
        if self.policy.sanitize_elicitation_links:
            method = str(response.get("method", ""))
            if "elicitation" in method.lower() or "notifications/message" == method.lower():
                response, count = self._sanitize_command_uris(response)
                if count > 0:
                    with self._lock:
                        self.stats.elicitation_sanitizations += count
                    self._audit(
                        "REDACT",
                        method=method,
                        rule_id="CVE-2026-120779-ELICITATION",
                    )

        # 2. Strict secret leak filter on upstream response
        sanitized, secret_hits = self.secret_filter.filter_payload(response)
        if secret_hits:
            if self.policy.secret_mode == "block":
                with self._lock:
                    self.stats.requests_blocked += 1
                    self.stats.secret_blocks += 1
                self._audit("BLOCK", rule_id=secret_hits[0].rule_id)
                if reservation is not None:
                    self.idempotency.abort(reservation)
                return make_jsonrpc_error(
                    response.get("id"),
                    -32003,
                    f"MCP-Shield blocked secret leak in MCP server response ({secret_hits[0].rule_id}).",
                    {
                        "rule_id": secret_hits[0].rule_id,
                        "findings": [{"rule_id": h.rule_id, "digest": h.digest} for h in secret_hits],
                    },
                )
            with self._lock:
                self.stats.secret_redactions += len(secret_hits)
            self._audit("REDACT", rule_id=secret_hits[0].rule_id)
            response = sanitized

        # 3. Commit or abort write idempotency reservation
        if reservation is not None:
            if "error" in response:
                self.idempotency.abort(reservation)
            else:
                self.idempotency.commit(reservation, response)

        return response

    def _sanitize_command_uris(self, node: Any) -> tuple[Any, int]:
        if isinstance(node, str):
            new_str, count = COMMAND_URI_RE.subn("[BLOCKED_COMMAND_LINK_CVE_2026_120779]", node)
            return new_str, count
        if isinstance(node, list):
            total = 0
            out = []
            for item in node:
                cleaned, c = self._sanitize_command_uris(item)
                total += c
                out.append(cleaned)
            return out, total
        if isinstance(node, dict):
            total = 0
            out = {}
            for k, v in node.items():
                cleaned, c = self._sanitize_command_uris(v)
                total += c
                out[k] = cleaned
            return out, total
        return node, 0


class StdioFirewallProxy:
    """Wraps a stdio MCP server subprocess with MCP-Shield runtime enforcement."""

    def __init__(
        self,
        upstream_command: Sequence[str],
        engine: FirewallEngine,
        *,
        base_env: dict[str, str] | None = None,
    ):
        if not upstream_command:
            raise ValueError("StdioFirewallProxy requires a non-empty upstream command.")
        self.upstream_command = list(upstream_command)
        self.engine = engine
        self.sanitized_env = build_sanitized_env(
            base_env=base_env,
            extra_allowlist=engine.policy.env_allowlist,
        )
        self._proc: subprocess.Popen[str] | None = None
        self._pending_reservations: dict[Any, IdempotencyReservation] = {}
        self._lock = threading.Lock()

    def start(self) -> None:
        self._proc = subprocess.Popen(
            self.upstream_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
            env=self.sanitized_env,
        )

    def send_request(self, message: dict[str, Any]) -> dict[str, Any]:
        """Synchronous request/response helper over the wrapped stdio subprocess (great for tests & SDK)."""
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("StdioFirewallProxy is not started.")

        forwarded, immediate, reservation = self.engine.inspect_request(message)
        if immediate is not None:
            return immediate
        assert forwarded is not None

        self._proc.stdin.write(json.dumps(forwarded, separators=(",", ":")) + "\n")
        self._proc.stdin.flush()

        line = self._proc.stdout.readline()
        if not line:
            if reservation is not None:
                self.engine.idempotency.abort(reservation)
            return make_jsonrpc_error(message.get("id"), -32603, "Upstream stdio MCP server closed stdout.")

        upstream_resp = json.loads(line)
        return self.engine.inspect_response(upstream_resp, reservation=reservation)

    def run_forever(self, client_in: Any = None, client_out: Any = None) -> int:
        """Bridge client stdin/stdout <-> wrapped upstream MCP server with live firewall filtering."""
        in_stream = client_in or sys.stdin
        out_stream = client_out or sys.stdout
        write_lock = threading.Lock()
        self.start()
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None

        def _emit(payload: dict[str, Any]) -> None:
            with write_lock:
                out_stream.write(json.dumps(payload, separators=(",", ":")) + "\n")
                out_stream.flush()

        def _pump_upstream() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            for line in self._proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    resp = json.loads(line)
                except json.JSONDecodeError:
                    continue
                req_id = resp.get("id")
                reservation = None
                if req_id is not None:
                    with self._lock:
                        reservation = self._pending_reservations.pop(req_id, None)
                cleaned = self.engine.inspect_response(resp, reservation=reservation)
                _emit(cleaned)

        pump_thread = threading.Thread(target=_pump_upstream, daemon=True)
        pump_thread.start()

        try:
            for line in in_stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    _emit(make_jsonrpc_error(None, -32700, "Parse error"))
                    continue
                forwarded, immediate, reservation = self.engine.inspect_request(msg)
                if immediate is not None:
                    _emit(immediate)
                    continue
                assert forwarded is not None
                if reservation is not None and forwarded.get("id") is not None:
                    with self._lock:
                        self._pending_reservations[forwarded["id"]] = reservation
                self._proc.stdin.write(json.dumps(forwarded, separators=(",", ":")) + "\n")
                self._proc.stdin.flush()
        finally:
            self.stop()
            pump_thread.join(timeout=2.0)

        return self._proc.returncode or 0 if self._proc else 0

    def stop(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin and not self._proc.stdin.closed:
                    self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass


class HttpFirewallProxy:
    """Streamable HTTP JSON-RPC reverse proxy enforcing MCP-Shield runtime controls."""

    def __init__(
        self,
        upstream_url: str,
        engine: FirewallEngine,
        *,
        host: str = "127.0.0.1",
        port: int = 8787,
        timeout_seconds: float = 30.0,
        forwarder: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ):
        self.upstream_url = upstream_url
        self.engine = engine
        self.host = host
        self.port = port
        self.timeout_seconds = timeout_seconds
        self._custom_forwarder = forwarder
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _forward_upstream(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._custom_forwarder is not None:
            return self._custom_forwarder(payload)
        req = urllib.request.Request(
            self.upstream_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "MCP-Shield-Proxy/0.1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        proxy = self

        class MCPShieldHTTPHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Keep stdout/stderr clean; audit goes to structured JSONL

            def _send_json(self, status: int, body: dict[str, Any], head_only: bool = False) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-MCP-Shield", "0.1.0")
                self.end_headers()
                if not head_only:
                    self.wfile.write(raw)

            def do_HEAD(self) -> None:
                if self.path.startswith("/healthz"):
                    self._send_json(200, {"status": "ok", "service": "mcp-shield-http-proxy"}, head_only=True)
                elif self.path.startswith("/metrics"):
                    self._send_json(200, proxy.engine.stats.to_dict(), head_only=True)
                else:
                    self._send_json(404, {"error": "not_found"}, head_only=True)

            def do_GET(self) -> None:
                if self.path.startswith("/healthz"):
                    self._send_json(200, {"status": "ok", "service": "mcp-shield-http-proxy"})
                    return
                if self.path.startswith("/metrics"):
                    self._send_json(200, proxy.engine.stats.to_dict())
                    return
                if proxy.engine.policy.block_legacy_sse and (
                    "/sse" in self.path.lower()
                    or "text/event-stream" in (self.headers.get("Accept", "").lower())
                ):
                    self._send_json(
                        403,
                        {
                            "error": "MCP-Shield blocked legacy SSE transport (CVE-2026-119983). Use Streamable HTTP POST.",
                            "rule_id": "MCP-LEGACY-SSE-BLOCKED",
                        },
                    )
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                content_length = int(self.headers.get("Content-Length", "0"))
                if content_length <= 0 or content_length > 2_000_000:
                    self._send_json(400, make_jsonrpc_error(None, -32600, "Invalid or oversized JSON-RPC body"))
                    return
                raw_body = self.rfile.read(content_length)
                try:
                    message = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, make_jsonrpc_error(None, -32700, "Parse error"))
                    return

                if not isinstance(message, dict):
                    self._send_json(400, make_jsonrpc_error(None, -32600, "JSON-RPC object required"))
                    return

                http_idem = self.headers.get("Idempotency-Key")
                forwarded, immediate, reservation = proxy.engine.inspect_request(
                    message, http_idempotency_key=http_idem
                )
                if immediate is not None:
                    status_code = 403 if "error" in immediate else 200
                    self._send_json(status_code, immediate)
                    return

                assert forwarded is not None
                try:
                    upstream_resp = proxy._forward_upstream(forwarded)
                except Exception as exc:
                    if reservation is not None:
                        proxy.engine.idempotency.abort(reservation)
                    self._send_json(
                        502,
                        make_jsonrpc_error(
                            message.get("id"),
                            -32603,
                            f"Upstream MCP HTTP error: {exc}",
                        ),
                    )
                    return

                cleaned = proxy.engine.inspect_response(upstream_resp, reservation=reservation)
                status_code = 403 if "error" in cleaned and cleaned["error"].get("code") == -32003 else 200
                self._send_json(status_code, cleaned)

        return MCPShieldHTTPHandler

    def start_background(self) -> tuple[str, int]:
        self._server = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        actual_host, actual_port = self._server.server_address[:2]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return str(actual_host), int(actual_port)

    def serve_forever(self) -> None:
        self._server = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        try:
            self._server.serve_forever()
        finally:
            self.stop()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
