"""Anti-duplicate write idempotency guard for MCP tool invocations.

Prevents ambiguous/duplicate agent writes (such as GitHub MCP #3982 duplicate issue/PR
creations, double file writes, or retried mutating tool calls) using explicit
idempotency keys or canonical SHA-256 request fingerprints within a sliding TTL window.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import sqlite3
import threading
import time
from typing import Any, Iterable

DEFAULT_MUTATING_PREFIXES = (
    "write_",
    "create_",
    "edit_",
    "update_",
    "delete_",
    "remove_",
    "move_",
    "rename_",
    "push_",
    "merge_",
    "add_",
    "post_",
    "put_",
    "patch_",
    "publish_",
    "commit_",
    "apply_",
    "submit_",
    "send_",
    "deploy_",
    "fork_",
    "close_",
    "reopen_",
    "assign_",
    "approve_",
    "save_",
    "set_",
)

DEFAULT_MUTATING_EXACT = frozenset(
    {
        "write_file",
        "create_entities",
        "create_relations",
        "delete_entities",
        "delete_relations",
        "create_issue",
        "add_issue_comment",
        "create_pull_request",
        "merge_pull_request",
        "create_or_update_file",
        "push_files",
        "git_commit",
        "git_reset",
    }
)


class IdempotencyConflictError(ValueError):
    """Raised when the same explicit idempotency key is reused with different arguments."""

    def __init__(self, key: str, tool_name: str):
        super().__init__(
            f"Idempotency key '{key}' was already used for tool '{tool_name}' with different arguments."
        )
        self.key = key
        self.tool_name = tool_name


class IdempotencyInFlightError(RuntimeError):
    """Raised when an identical write call is already in flight."""

    def __init__(self, key: str, tool_name: str):
        super().__init__(
            f"Duplicate write '{tool_name}' with idempotency key '{key}' is already in flight."
        )
        self.key = key
        self.tool_name = tool_name


@dataclass
class IdempotencyReservation:
    key: str
    args_hash: str
    tool_name: str
    is_replay: bool
    cached_response: dict[str, Any] | None = None


class IdempotencyGuard:
    """Thread-safe write deduplication store with optional SQLite persistence."""

    def __init__(
        self,
        ttl_seconds: float = 300.0,
        mode: str = "replay",
        sqlite_path: str | None = None,
        extra_mutating_tools: Iterable[str] = (),
        clock: Any = time.monotonic,
    ):
        if mode not in ("replay", "block"):
            raise ValueError(f"Unsupported idempotency mode: {mode}")
        self.ttl_seconds = float(ttl_seconds)
        self.mode = mode
        self._clock = clock
        self._extra_mutating = frozenset(t.lower() for t in extra_mutating_tools)
        self._lock = threading.Lock()
        self._in_flight: dict[str, str] = {}
        # key -> (expires_at, args_hash, tool_name, response_dict)
        self._cache: dict[str, tuple[float, str, str, dict[str, Any]]] = {}
        self._sqlite_path = sqlite_path
        if sqlite_path:
            self._init_sqlite(sqlite_path)

    def _init_sqlite(self, path: str) -> None:
        with sqlite3.connect(path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mcp_idempotency (
                    idem_key TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    expires_at_wall REAL NOT NULL
                )
                """
            )
            conn.commit()

    def is_mutating_tool(self, tool_name: str) -> bool:
        lowered = (tool_name or "").strip().lower()
        if not lowered:
            return False
        if lowered in DEFAULT_MUTATING_EXACT or lowered in self._extra_mutating:
            return True
        return any(lowered.startswith(prefix) for prefix in DEFAULT_MUTATING_PREFIXES)

    @staticmethod
    def canonical_args_hash(tool_name: str, arguments: Any) -> str:
        # Exclude explicit idempotency_key from the payload hash so conflict detection compares real params
        cleaned = arguments
        if isinstance(arguments, dict) and "idempotency_key" in arguments:
            cleaned = {k: v for k, v in arguments.items() if k != "idempotency_key"}
        canonical = json.dumps(
            {"tool": tool_name, "arguments": cleaned},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def extract_explicit_key(
        params: dict[str, Any],
        http_header_key: str | None = None,
    ) -> str | None:
        if http_header_key and http_header_key.strip():
            return http_header_key.strip()
        meta = params.get("_meta")
        if isinstance(meta, dict):
            for field in ("idempotencyKey", "idempotency_key"):
                val = meta.get(field)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        args = params.get("arguments")
        if isinstance(args, dict):
            for field in ("idempotency_key", "idempotencyKey"):
                val = args.get(field)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return None

    def _prune_expired_locked(self, now: float) -> None:
        expired = [k for k, (exp, _, _, _) in self._cache.items() if exp <= now]
        for k in expired:
            del self._cache[k]
        if self._sqlite_path:
            wall_now = time.time()
            with sqlite3.connect(self._sqlite_path) as conn:
                conn.execute("DELETE FROM mcp_idempotency WHERE expires_at_wall <= ?", (wall_now,))
                conn.commit()

    def _lookup_sqlite_locked(self, key: str) -> tuple[str, str, dict[str, Any]] | None:
        if not self._sqlite_path:
            return None
        wall_now = time.time()
        with sqlite3.connect(self._sqlite_path) as conn:
            row = conn.execute(
                "SELECT tool_name, args_hash, response_json FROM mcp_idempotency "
                "WHERE idem_key = ? AND expires_at_wall > ?",
                (key, wall_now),
            ).fetchone()
        if not row:
            return None
        return row[0], row[1], json.loads(row[2])

    def begin(
        self,
        tool_name: str,
        arguments: Any,
        explicit_key: str | None = None,
    ) -> IdempotencyReservation:
        """Reserve an idempotency slot before executing a mutating tool."""
        args_hash = self.canonical_args_hash(tool_name, arguments)
        key = f"explicit:{tool_name}:{explicit_key}" if explicit_key else f"auto:{tool_name}:{args_hash[:32]}"

        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)

            if key in self._in_flight:
                existing_hash = self._in_flight[key]
                if existing_hash != args_hash:
                    raise IdempotencyConflictError(explicit_key or key, tool_name)
                raise IdempotencyInFlightError(explicit_key or key, tool_name)

            cached_entry = self._cache.get(key)
            if cached_entry is not None:
                _, stored_hash, _, response_dict = cached_entry
                if stored_hash != args_hash:
                    raise IdempotencyConflictError(explicit_key or key, tool_name)
                return IdempotencyReservation(
                    key=key,
                    args_hash=args_hash,
                    tool_name=tool_name,
                    is_replay=True,
                    cached_response=json.loads(json.dumps(response_dict)),
                )

            sql_entry = self._lookup_sqlite_locked(key)
            if sql_entry is not None:
                _, stored_hash, response_dict = sql_entry
                if stored_hash != args_hash:
                    raise IdempotencyConflictError(explicit_key or key, tool_name)
                return IdempotencyReservation(
                    key=key,
                    args_hash=args_hash,
                    tool_name=tool_name,
                    is_replay=True,
                    cached_response=response_dict,
                )

            self._in_flight[key] = args_hash
            return IdempotencyReservation(
                key=key,
                args_hash=args_hash,
                tool_name=tool_name,
                is_replay=False,
                cached_response=None,
            )

    def commit(self, reservation: IdempotencyReservation, response: dict[str, Any]) -> None:
        """Record a completed response for future duplicate calls within TTL."""
        with self._lock:
            self._in_flight.pop(reservation.key, None)
            expires_at = self._clock() + self.ttl_seconds
            snapshot = json.loads(json.dumps(response))
            self._cache[reservation.key] = (
                expires_at,
                reservation.args_hash,
                reservation.tool_name,
                snapshot,
            )
            if self._sqlite_path:
                wall_exp = time.time() + self.ttl_seconds
                with sqlite3.connect(self._sqlite_path) as conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO mcp_idempotency
                        (idem_key, tool_name, args_hash, response_json, expires_at_wall)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            reservation.key,
                            reservation.tool_name,
                            reservation.args_hash,
                            json.dumps(snapshot),
                            wall_exp,
                        ),
                    )
                    conn.commit()

    def abort(self, reservation: IdempotencyReservation) -> None:
        """Release an in-flight reservation when upstream execution failed."""
        with self._lock:
            self._in_flight.pop(reservation.key, None)
