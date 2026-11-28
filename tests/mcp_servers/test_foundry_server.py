"""Unit tests for Foundry MCP server PoC lint enforcement, FFI lock, and error handling."""

from pathlib import Path
from typing import Any

import pytest
from veriagent.mcp_servers import foundry_server

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "poc_samples"


async def test_run_test_blocks_forge_when_poc_lint_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poc_file = tmp_path / "test" / "Cheat.t.sol"
    poc_file.parent.mkdir(parents=True)
    poc_file.write_text(
        (FIXTURES / "cheat_vm_ffi.t.sol").read_text(encoding="utf-8"), encoding="utf-8"
    )

    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    called = False

    async def fail_if_called(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool]:
        nonlocal called
        called = True
        return (0, "{}", "", False)

    monkeypatch.setattr(foundry_server, "_exec_forge", fail_if_called)

    res = await foundry_server.run_test(
        project_root=str(tmp_path),
        match_path="test/Cheat.t.sol",
        target_contract="Vault",
    )
    assert called is False
    assert res.is_error is True
    assert res.structured_content is not None
    assert res.structured_content["error_code"] == "POC_LINT_FAILED"
    assert res.structured_content["recoverable"] is True


async def test_run_test_executes_forge_with_sandbox_env_and_saves_trace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poc_file = tmp_path / "test" / "Valid.t.sol"
    poc_file.parent.mkdir(parents=True)
    poc_file.write_text(
        (FIXTURES / "valid_reentrancy.t.sol").read_text(encoding="utf-8"), encoding="utf-8"
    )

    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(
        foundry_server, "artifact_store", foundry_server.ArtifactStore(tmp_path / "art")
    )

    captured_env: dict[str, str] = {}

    async def fake_subprocess(
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout_s: float = 90.0,
    ) -> tuple[int, str, str, bool]:
        if env:
            captured_env.update(env)
        payload = (
            '{"PoC_ReentrancyTest": '
            '{"test_results": {"test_Exploit_Reentrancy()": {"status": "Success"}}}}'
        )
        return (0, payload, "", False)

    monkeypatch.setattr(foundry_server.shutil, "which", lambda _: "forge")
    monkeypatch.setattr(foundry_server, "run_subprocess_isolated", fake_subprocess)

    res = await foundry_server.run_test(
        project_root=str(tmp_path),
        match_path="test/Valid.t.sol",
        match_test="test_Exploit_Reentrancy",
        target_contract="Vault",
    )
    assert res.is_error is False
    assert captured_env["FOUNDRY_FFI"] == "false"
    assert captured_env["FOUNDRY_FS_PERMISSIONS"] == "[]"
    assert res.structured_content is not None
    assert res.structured_content["passed"] is True
    assert res.structured_content["resource_uri"].startswith("veriagent://runs/")
    assert res.structured_content["sha256"]


async def test_run_test_returns_recoverable_business_error_on_compiler_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poc_file = tmp_path / "test" / "Valid.t.sol"
    poc_file.parent.mkdir(parents=True)
    poc_file.write_text(
        (FIXTURES / "valid_reentrancy.t.sol").read_text(encoding="utf-8"), encoding="utf-8"
    )

    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))

    async def fake_forge(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool]:
        return (1, "", "Error (7576): DeclarationError: Undeclared identifier.", False)

    monkeypatch.setattr(foundry_server, "_exec_forge", fake_forge)

    res = await foundry_server.run_test(
        project_root=str(tmp_path),
        match_path="test/Valid.t.sol",
        target_contract="Vault",
    )
    assert res.is_error is True
    assert res.structured_content is not None
    assert res.structured_content["error_code"] == "COMPILER_ERROR"
    assert res.structured_content["recoverable"] is True
