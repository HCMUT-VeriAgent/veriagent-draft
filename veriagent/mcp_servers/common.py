"""Shared utilities for isolated stdio MCP audit servers (ADR D1, D2, D9)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from veriagent.schemas.ids import new_run_id

DEFAULT_INLINE_LIMIT_BYTES = 16_384


def veriagent_meta(
    *,
    phases: list[str],
    capability: str,
    stage: int,
    timeout_s: float = 120.0,
) -> dict[str, Any]:
    """Build standardized `_meta.veriagent` dictionary for MCP tool registration (ADR D2)."""
    return {
        "veriagent": {
            "phases": phases,
            "capability": capability,
            "stage": stage,
            "timeout_s": timeout_s,
        }
    }


def file_uri_to_path(uri: str) -> Path:
    """Convert a `file://` MCP root URI to a resolved local Path."""
    parsed = urlparse(uri)
    if parsed.scheme != "file":
        return Path(uri).resolve()
    raw_path = unquote(parsed.path)
    # On Windows, file:///C:/foo has a leading slash before drive letter
    if os.name == "nt" and len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[2] == ":":
        raw_path = raw_path[1:]
    return Path(raw_path).resolve()


def resolve_within_roots(target: str | Path, roots: list[Path]) -> Path:
    """Ensure `target` resolves strictly inside at least one allowed MCP root (ADR D9)."""
    if not roots:
        raise PermissionError("No workspace MCP roots configured; refusing path access")

    raw = Path(target)
    candidates: list[Path] = []
    if raw.is_absolute():
        candidates.append(raw.resolve())
    else:
        for root in roots:
            candidates.append((root / raw).resolve())

    resolved_roots = [r.resolve() for r in roots]
    for candidate in candidates:
        for root in resolved_roots:
            try:
                candidate.relative_to(root)
                return candidate
            except ValueError:
                continue

    raise PermissionError(
        f"Path '{target}' escapes allowed workspace roots: {[str(r) for r in resolved_roots]}"
    )


class ArtifactStore:
    """Stores large MCP tool outputs and serves them via `veriagent://runs/<id>/<name>` URIs."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self._base_dir = (
            base_dir or Path(os.environ.get("VERIAGENT_ARTIFACTS_DIR", ".veriagent/artifacts"))
        ).resolve()
        self._memory_index: dict[str, tuple[Path, str]] = {}

    def save_text(
        self, artifact_name: str, content: str, run_id: str | None = None
    ) -> tuple[str, str]:
        """Persist text content and return `(resource_uri, sha256)`."""
        rid = run_id or new_run_id()
        safe_name = Path(artifact_name).name
        target_dir = self._base_dir / rid
        target_dir.mkdir(parents=True, exist_ok=True)
        target_file = target_dir / safe_name

        encoded = content.encode("utf-8")
        digest = hashlib.sha256(encoded).hexdigest()
        target_file.write_bytes(encoded)

        uri = f"veriagent://runs/{rid}/{safe_name}"
        self._memory_index[uri] = (target_file, digest)
        return uri, digest

    def save_json(
        self, artifact_name: str, payload: Any, run_id: str | None = None
    ) -> tuple[str, str]:
        return self.save_text(artifact_name, json.dumps(payload, indent=2), run_id=run_id)

    def read_uri(self, uri: str) -> str:
        if uri in self._memory_index:
            path, _ = self._memory_index[uri]
            return path.read_text(encoding="utf-8")

        prefix = "veriagent://runs/"
        if not uri.startswith(prefix):
            raise FileNotFoundError(f"Unsupported resource URI: {uri}")
        rel = uri[len(prefix) :]
        parts = rel.split("/", 1)
        if len(parts) != 2:
            raise FileNotFoundError(f"Malformed resource URI: {uri}")
        run_id, name = parts
        candidate = (self._base_dir / run_id / Path(name).name).resolve()
        try:
            candidate.relative_to(self._base_dir)
        except ValueError as exc:
            raise PermissionError(f"Resource URI escapes artifact store: {uri}") from exc
        if not candidate.exists():
            raise FileNotFoundError(f"Artifact not found for URI: {uri}")
        return candidate.read_text(encoding="utf-8")


def detect_binary_version(binary: str, version_arg: str = "--version") -> str:
    """Return binary version string or 'unavailable' if binary is not installed."""
    resolved = shutil.which(binary)
    if not resolved:
        return "unavailable"
    try:
        proc = subprocess.run(
            [resolved, version_arg],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = (proc.stdout or proc.stderr).strip().splitlines()
        return out[0] if out else "unknown"
    except Exception:
        return "unknown"


async def run_subprocess_isolated(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
) -> tuple[int, str, str, bool]:
    """Run a child process in its own process group and kill the group on timeout.

    Returns `(return_code, stdout, stderr, timed_out)`.
    """
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    creationflags = 0
    start_new_session = False
    if sys.platform == "win32":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        start_new_session = True

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd),
        env=merged_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        creationflags=creationflags,
        start_new_session=start_new_session,
    )

    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        return (
            proc.returncode if proc.returncode is not None else -1,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
            False,
        )
    except TimeoutError:
        await _kill_process_group(proc)
        return (-1, "", f"Subprocess timed out after {timeout_s}s", True)


async def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    try:
        if sys.platform == "win32":
            if proc.pid:
                # Kill the entire Windows process tree (parent + spawned grandchildren)
                killer = await asyncio.create_subprocess_exec(
                    "taskkill",
                    "/PID",
                    str(proc.pid),
                    "/T",
                    "/F",
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(killer.wait(), timeout=5.0)
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
        elif proc.pid:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(proc.wait(), timeout=3.0)


def get_env_workspace_roots() -> list[Path]:
    """Fallback workspace roots from `VERIAGENT_WORKSPACE_ROOT` env var."""
    env_root = os.environ.get("VERIAGENT_WORKSPACE_ROOT")
    if env_root:
        return [Path(env_root).resolve()]
    return [Path.cwd().resolve()]
