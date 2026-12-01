"""Anti-symlink directory jail and atomic safe-write guard for MCP runtime protection.

Structurally blocks:
- Directory traversal escapes outside allowed roots
- Symlink escapes and temp-path symlink chmod/rename races (GHSA-48j5-hj63-c82c)
- Protected Git internal mutations such as .git/objects/info/alternates (GHSA-5pwg-5xfw-x322)
- Working-directory credential writes like .mcpregistry_* / .mcp_publisher_token (GHSA-wqm4-g6j3-7272)
"""

from __future__ import annotations

import errno
import os
from pathlib import Path, PurePosixPath
import secrets
from typing import Any, Iterable, Sequence
from urllib.parse import unquote, urlparse

from mcp_shield.advisories import LEGACY_MCP_CREDENTIAL_FILES

PROTECTED_GIT_SUBPATHS = (
    ".git/objects/info/alternates",
    ".git/config",
    ".git/hooks",
    ".git/HEAD",
    ".git/packed-refs",
    ".git/info/grafts",
)

PATH_ARG_KEYWORDS = (
    "path",
    "file",
    "filepath",
    "file_path",
    "filename",
    "dir",
    "directory",
    "folder",
    "root",
    "source",
    "src",
    "dest",
    "destination",
    "target",
    "output",
    "repo",
    "repository",
    "repo_path",
    "memory_file_path",
    "cwd",
    "workdir",
    "uri",
)

WRITE_TOOL_PREFIXES = (
    "write",
    "create",
    "edit",
    "update",
    "delete",
    "remove",
    "unlink",
    "move",
    "rename",
    "copy",
    "append",
    "patch",
    "chmod",
    "chown",
    "save",
    "set",
    "put",
    "mkdir",
    "rmdir",
    "touch",
)


class JailViolationError(PermissionError):
    """Raised when a path or write operation violates MCP-Shield's directory jail."""

    def __init__(self, rule_id: str, message: str, path: str, advisory: str | None = None):
        super().__init__(message)
        self.rule_id = rule_id
        self.message = message
        self.path = path
        self.advisory = advisory


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _normalize_posix_parts(path_str: str) -> str:
    return path_str.replace("\\", "/")


def _matches_protected_git_path(path_str: str) -> str | None:
    norm = _normalize_posix_parts(path_str).lower()
    segments = [seg for seg in norm.split("/") if seg]
    joined = "/".join(segments)
    for protected in PROTECTED_GIT_SUBPATHS:
        prot_lower = protected.lower()
        if (
            joined == prot_lower
            or joined.endswith("/" + prot_lower)
            or ("/" + prot_lower + "/") in ("/" + joined + "/")
        ):
            return protected
    return None


def _matches_legacy_credential_file(path_str: str) -> str | None:
    name = PurePosixPath(_normalize_posix_parts(path_str)).name
    if name in LEGACY_MCP_CREDENTIAL_FILES:
        return name
    return None


class DirectoryJail:
    """Enforces strict directory confinement and anti-symlink invariants."""

    def __init__(
        self,
        allowed_roots: Sequence[str | os.PathLike[str]],
        strict_no_symlinks: bool = True,
        block_git_internals: bool = True,
        block_legacy_credential_writes: bool = True,
    ):
        if not allowed_roots:
            raise ValueError("DirectoryJail requires at least one allowed root directory.")
        self.allowed_roots: tuple[Path, ...] = tuple(
            Path(os.path.realpath(os.fspath(root))) for root in allowed_roots
        )
        self.strict_no_symlinks = strict_no_symlinks
        self.block_git_internals = block_git_internals
        self.block_legacy_credential_writes = block_legacy_credential_writes

    def validate_path(self, raw_path: str, operation: str = "read") -> Path:
        """Validate a path against allowed roots, symlink rules, and protected paths.

        Returns the canonical resolved Path inside the jail if permitted.
        Raises JailViolationError otherwise.
        """
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise JailViolationError("JAIL-EMPTY", "Empty path is not permitted.", str(raw_path))
        if "\x00" in raw_path:
            raise JailViolationError("JAIL-NULLBYTE", "Null byte detected in path.", raw_path)

        candidate_str = raw_path.strip()
        if candidate_str.startswith("file://"):
            parsed = urlparse(candidate_str)
            candidate_str = unquote(parsed.path)

        # Reject protected Git internal mutations (GHSA-5pwg-5xfw-x322)
        if self.block_git_internals and operation == "write":
            git_hit = _matches_protected_git_path(candidate_str)
            if git_hit:
                raise JailViolationError(
                    "JAIL-GIT-INTERNALS",
                    f"Blocked write to protected Git internal path '{git_hit}' (mitigates GHSA-5pwg-5xfw-x322).",
                    raw_path,
                    advisory="GHSA-5pwg-5xfw-x322",
                )

        # Reject writes to legacy mcp-publisher credential files (GHSA-wqm4-g6j3-7272)
        if self.block_legacy_credential_writes and operation == "write":
            cred_hit = _matches_legacy_credential_file(candidate_str)
            if cred_hit:
                raise JailViolationError(
                    "JAIL-LEGACY-CRED",
                    f"Blocked write to legacy MCP credential file '{cred_hit}' (mitigates GHSA-wqm4-g6j3-7272).",
                    raw_path,
                    advisory="GHSA-wqm4-g6j3-7272",
                )

        raw_obj = Path(candidate_str)
        if not raw_obj.is_absolute():
            # Anchor relative paths to the first allowed root.
            lexical = Path(os.path.normpath(os.path.join(str(self.allowed_roots[0]), candidate_str)))
        else:
            # First check if an absolute path contains a symlink *before* normalization strips `..`
            lexical = Path(os.path.normpath(candidate_str))

        # Check raw path directly for symlink leaf or ancestor before realpath collapse
        matching_root: Path | None = None
        for root in self.allowed_roots:
            if _is_within_root(lexical, root):
                matching_root = root
                break

        # Even if raw_obj was given via a symlink alias to the root (e.g. /var -> /private/var on macOS),
        # check against realpath of parent directory while still inspecting symlink components inside root.
        resolved = Path(os.path.realpath(str(lexical)))
        if matching_root is None:
            for root in self.allowed_roots:
                if _is_within_root(resolved, root):
                    # Verify that the original lexical path wasn't a symlink outside the root
                    # pointing inside OR vice-versa; only allow OS root canonical aliases like /var -> /private/var
                    orig_prefix = Path(os.path.realpath(str(lexical.parent)))
                    if _is_within_root(orig_prefix, root) and not lexical.is_symlink():
                        matching_root = root
                        break

        if matching_root is None:
            raise JailViolationError(
                "JAIL-ESCAPE",
                f"Path '{raw_path}' escapes allowed roots {[str(r) for r in self.allowed_roots]}.",
                raw_path,
            )

        # Also check resolved path stays strictly inside the matching root!
        if not _is_within_root(resolved, matching_root):
            raise JailViolationError(
                "JAIL-SYMLINK-ESCAPE",
                f"Path '{raw_path}' resolves via symlink outside allowed root '{matching_root}' -> '{resolved}'.",
                raw_path,
                advisory="GHSA-48j5-hj63-c82c",
            )

        # Re-check protected Git internals on the canonical resolved path too
        if self.block_git_internals and operation == "write":
            git_hit_resolved = _matches_protected_git_path(str(resolved))
            if git_hit_resolved:
                raise JailViolationError(
                    "JAIL-GIT-INTERNALS",
                    f"Blocked resolved write to protected Git internal path '{git_hit_resolved}'.",
                    raw_path,
                    advisory="GHSA-5pwg-5xfw-x322",
                )

        # Walk every component below matching_root using lstat to detect symlinks (GHSA-48j5-hj63-c82c)
        try:
            rel_parts = lexical.relative_to(matching_root).parts
        except ValueError:
            rel_parts = resolved.relative_to(matching_root).parts

        cursor = matching_root
        for part in rel_parts:
            cursor = cursor / part
            try:
                st = os.lstat(cursor)
            except FileNotFoundError:
                # Non-existent leaf or parent directory to be created — safe so far
                break
            except OSError as exc:
                raise JailViolationError(
                    "JAIL-STAT-ERROR",
                    f"Unable to lstat path component '{cursor}': {exc}",
                    raw_path,
                ) from exc

            if os.path.islink(cursor) or (st.st_mode & 0o170000) == 0o120000:
                link_target = Path(os.path.realpath(str(cursor)))
                if not _is_within_root(link_target, matching_root):
                    raise JailViolationError(
                        "JAIL-SYMLINK-ESCAPE",
                        f"Symlink component '{cursor}' escapes jail root '{matching_root}' to '{link_target}'.",
                        raw_path,
                        advisory="GHSA-48j5-hj63-c82c",
                    )
                if self.strict_no_symlinks or operation == "write":
                    raise JailViolationError(
                        "JAIL-SYMLINK-BLOCKED",
                        f"Symlink component '{cursor}' rejected under anti-symlink policy (mitigates GHSA-48j5-hj63-c82c).",
                        raw_path,
                        advisory="GHSA-48j5-hj63-c82c",
                    )

        return resolved

    def inspect_tool_arguments(self, tool_name: str, arguments: Any) -> list[Path]:
        """Recursively inspect MCP tool arguments for path values and validate all of them."""
        operation = "write" if self._is_write_tool(tool_name) else "read"
        validated: list[Path] = []
        self._walk_arguments(arguments, operation=operation, key_hint="", out=validated)
        return validated

    @staticmethod
    def _is_write_tool(tool_name: str) -> bool:
        lowered = (tool_name or "").lower()
        return any(
            lowered == prefix
            or lowered.startswith(prefix + "_")
            or lowered.startswith(prefix + "-")
            or ("_" + prefix) in lowered
            for prefix in WRITE_TOOL_PREFIXES
        )

    def _walk_arguments(self, node: Any, operation: str, key_hint: str, out: list[Path]) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                key_str = str(key).lower()
                if isinstance(value, str) and self._looks_like_path_key(key_str, value):
                    out.append(self.validate_path(value, operation=operation))
                elif isinstance(value, list) and self._looks_like_path_key(key_str, ""):
                    for item in value:
                        if isinstance(item, str):
                            out.append(self.validate_path(item, operation=operation))
                        else:
                            self._walk_arguments(item, operation=operation, key_hint=key_str, out=out)
                else:
                    self._walk_arguments(value, operation=operation, key_hint=key_str, out=out)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, str) and key_hint and self._looks_like_path_key(key_hint, item):
                    out.append(self.validate_path(item, operation=operation))
                else:
                    self._walk_arguments(item, operation=operation, key_hint=key_hint, out=out)

    @staticmethod
    def _looks_like_path_key(key_lower: str, value: str) -> bool:
        if value.startswith("file://"):
            return True
        for kw in PATH_ARG_KEYWORDS:
            if key_lower == kw or key_lower.endswith("_" + kw) or key_lower.endswith(kw):
                # Avoid false positives on HTTP(S) URLs for generic `uri` or `target`
                if value.startswith(("http://", "https://")):
                    return False
                return True
        return False


def safe_atomic_write(
    jail: DirectoryJail,
    target_path: str | os.PathLike[str],
    data: bytes | str,
    mode: int = 0o600,
) -> Path:
    """Atomically write data inside the jail using O_EXCL|O_NOFOLLOW + fd-based fchmod.

    Eliminates the GHSA-48j5-hj63-c82c TOCTOU temp-path symlink chmod/rename race:
    1. Validates target path & all ancestor components via DirectoryJail.
    2. Creates a randomized temp file strictly with O_CREAT | O_EXCL | O_NOFOLLOW.
    3. Applies permissions via os.fchmod(fd, mode) on the open file descriptor (never path-based chmod).
    4. Verifies via lstat that temp_path still matches the open fd's (st_dev, st_ino) before os.replace.
    """
    resolved_target = jail.validate_path(os.fspath(target_path), operation="write")
    parent_dir = resolved_target.parent
    parent_dir.mkdir(parents=True, exist_ok=True)
    # Re-validate parent after creation to guarantee no symlink swap occurred
    jail.validate_path(str(parent_dir), operation="write")

    payload = data.encode("utf-8") if isinstance(data, str) else data
    tmp_name = f".{resolved_target.name}.{secrets.token_hex(16)}.tmp"
    tmp_path = parent_dir / tmp_name

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(str(tmp_path), flags, mode)
    try:
        fd_stat = os.fstat(fd)
        os.write(fd, payload)
        os.fchmod(fd, mode)
        os.fsync(fd)

        # Verify temp path was not unlinked and swapped with a symlink before replace
        path_stat = os.lstat(tmp_path)
        if os.path.islink(tmp_path) or (path_stat.st_dev, path_stat.st_ino) != (
            fd_stat.st_dev,
            fd_stat.st_ino,
        ):
            raise JailViolationError(
                "JAIL-TMP-RACE",
                f"Detected temp-file symlink/inode race on '{tmp_path}' (GHSA-48j5-hj63-c82c).",
                str(tmp_path),
                advisory="GHSA-48j5-hj63-c82c",
            )
    except Exception:
        os.close(fd)
        try:
            if not os.path.islink(tmp_path):
                os.unlink(tmp_path)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                pass
        raise
    else:
        os.close(fd)

    # Final target check before atomic replace
    jail.validate_path(str(resolved_target), operation="write")
    os.replace(tmp_path, resolved_target)
    return resolved_target
