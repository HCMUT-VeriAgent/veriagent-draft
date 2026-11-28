"""Unit tests for MCP workspace root containment and ArtifactStore (ADR D1, D9)."""

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from veriagent.mcp_servers.common import (
    ArtifactStore,
    file_uri_to_path,
    resolve_within_roots,
    run_subprocess_isolated,
)


def _is_pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return str(pid) in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def test_resolve_within_roots_allows_workspace_and_blocks_traversal(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    inside = workspace / "src" / "Vault.sol"
    inside.parent.mkdir()
    inside.write_text("// ok", encoding="utf-8")

    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")

    assert resolve_within_roots("src/Vault.sol", [workspace]) == inside.resolve()
    assert resolve_within_roots(inside, [workspace]) == inside.resolve()

    with pytest.raises(PermissionError):
        resolve_within_roots("../secret.txt", [workspace])

    with pytest.raises(PermissionError):
        resolve_within_roots(outside, [workspace])


def test_file_uri_to_path_roundtrip(tmp_path: Path) -> None:
    uri = tmp_path.resolve().as_uri()
    assert file_uri_to_path(uri) == tmp_path.resolve()


def test_artifact_store_save_and_read_with_sha256(tmp_path: Path) -> None:
    store = ArtifactStore(base_dir=tmp_path / "artifacts")
    body = '{"trace": "vault->attacker->vault"}'
    uri, digest = store.save_text("trace.json", body, run_id="RUN-TEST")

    assert uri == "veriagent://runs/RUN-TEST/trace.json"
    assert digest == hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert store.read_uri(uri) == body


async def test_run_subprocess_isolated_kills_entire_process_tree_on_timeout(
    tmp_path: Path,
) -> None:
    pids_file = tmp_path / "pids.txt"
    script = (
        "import os, subprocess, sys, time; "
        "from pathlib import Path; "
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"Path({str(pids_file)!r}).write_text(f'{{os.getpid()}},{{child.pid}}', encoding='utf-8'); "
        "time.sleep(60)"
    )

    rc, _stdout, stderr, timed_out = await run_subprocess_isolated(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        timeout_s=0.6,
    )
    assert timed_out is True
    assert rc == -1
    assert "timed out" in stderr.lower()

    # Confirm BOTH parent and spawned grandchild PIDs were terminated (no orphans)
    deadline = time.monotonic() + 3.0
    assert pids_file.exists()
    parent_pid, child_pid = (int(x) for x in pids_file.read_text(encoding="utf-8").split(","))
    while time.monotonic() < deadline and (_is_pid_alive(parent_pid) or _is_pid_alive(child_pid)):
        time.sleep(0.1)
    assert not _is_pid_alive(parent_pid), f"Parent PID {parent_pid} still alive after timeout"
    assert not _is_pid_alive(child_pid), f"Child PID {child_pid} still alive after timeout"
