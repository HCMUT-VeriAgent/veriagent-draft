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
    assert "DeclarationError" in res.structured_content["message"]


async def test_run_test_surfaces_lint_violations_and_preserves_large_failure_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. POC_LINT_FAILED includes exact violation rules in message
    cheat_file = tmp_path / "test" / "Cheat.t.sol"
    cheat_file.parent.mkdir(parents=True)
    cheat_file.write_text(
        (FIXTURES / "cheat_vm_ffi.t.sol").read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))

    lint_res = await foundry_server.run_test(
        project_root=str(tmp_path),
        match_path="test/Cheat.t.sol",
        target_contract="Vault",
    )
    assert lint_res.is_error is True
    assert lint_res.structured_content is not None
    assert "FORBIDDEN_VM_FFI" in lint_res.structured_content["message"]

    # 2. Large (>4096 bytes) forge JSON failure keeps exact failure reason & decoded logs
    valid_file = tmp_path / "test" / "Valid.t.sol"
    valid_file.write_text(
        (FIXTURES / "valid_reentrancy.t.sol").read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.setattr(
        foundry_server, "artifact_store", foundry_server.ArtifactStore(tmp_path / "art")
    )
    huge_padding = "x" * 6000
    huge_forge_json = (
        '{"test/Valid.t.sol:PoC_ReentrancyTest": {"test_results": {'
        '"test_Exploit_Reentrancy()": {"status": "Failure", '
        '"reason": "assertion failed: 0 != 1000000000000000000", '
        f'"decoded_logs": ["balance=100", "{huge_padding}"]'
        "}}}}"
    )
    assert len(huge_forge_json) > 4096

    async def fake_forge_fail(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool]:
        return (1, huge_forge_json, "", False)

    monkeypatch.setattr(foundry_server, "_exec_forge", fake_forge_fail)
    fail_res = await foundry_server.run_test(
        project_root=str(tmp_path),
        match_path="test/Valid.t.sol",
        target_contract="Vault",
    )
    assert fail_res.is_error is False
    assert fail_res.structured_content is not None
    assert fail_res.structured_content["passed"] is False
    assert fail_res.structured_content["exploit_reproduced"] is False
    assert "assertion failed" in fail_res.structured_content["failure_summary"]
    assert fail_res.structured_content["summary"]["test_count"] == 1
    assert fail_res.structured_content["summary"]["tests"][0]["status"] == "Failure"


async def test_run_test_verify_guard_and_atomic_write_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(
        foundry_server, "artifact_store", foundry_server.ArtifactStore(tmp_path / "art")
    )

    async def fake_forge_ok(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool]:
        payload = (
            '{"test/veriagent_poc/PoC_HYP-99.t.sol:PoC_HYP_99": '
            '{"test_results": {"test_GuardBlocksCaller()": {"status": "Success"}}}}'
        )
        return (0, payload, "", False)

    monkeypatch.setattr(foundry_server, "_exec_forge", fake_forge_ok)

    guard_code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract PoC_HYP_99 {
        Vault vault;
        function test_GuardBlocksCaller() public {
            vm.prank(user);
            vm.expectRevert();
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 1 ether);
        }
    }
    """
    res = await foundry_server.run_test(
        project_root=str(tmp_path),
        hypothesis_id="HYP-99",
        test_contract_code=guard_code,
        target_contract="Vault",
        verify_guard=True,
    )
    assert res.is_error is False
    assert res.structured_content is not None
    assert (tmp_path / "test" / "veriagent_poc" / "PoC_HYP-99.t.sol").is_file()
    assert res.structured_content["passed"] is True
    assert res.structured_content["exploit_reproduced"] is False
    assert res.structured_content["guard_proved"] is True
    assert res.structured_content["reverted_at_guard"] == "test_GuardBlocksCaller()"


async def test_run_test_rejects_zero_matched_tests_as_error(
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

    async def fake_forge_empty(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool]:
        return (0, "{}\n", "", False)

    monkeypatch.setattr(foundry_server, "_exec_forge", fake_forge_empty)

    res = await foundry_server.run_test(
        project_root=str(tmp_path),
        match_path="test/Valid.t.sol",
        match_test="test_NonExistentFunction",
        target_contract="Vault",
    )
    assert res.is_error is True
    assert res.structured_content is not None
    assert res.structured_content["error_code"] == "NO_TESTS_MATCHED"
    assert res.structured_content["passed"] is False
    assert res.structured_content["exploit_reproduced"] is False
    assert "test_Exploit_Reentrancy" in res.structured_content["available_tests"]


async def test_run_test_enforces_vulnerability_type_poc_lint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))

    called = False

    async def fail_if_called(*args: Any, **kwargs: Any) -> tuple[int, str, str, bool]:
        nonlocal called
        called = True
        return (0, "{}", "", False)

    monkeypatch.setattr(foundry_server, "_exec_forge", fail_if_called)

    no_callback_code = """
    pragma solidity ^0.8.20;
    contract PoC_HYP_77 {
        Vault vault;
        function test_ReentrancyWithoutCallback() public {
            vault.withdraw(1 ether);
            assertEq(address(vault).balance, 0);
        }
    }
    """
    res = await foundry_server.run_test(
        project_root=str(tmp_path),
        hypothesis_id="HYP-77",
        test_contract_code=no_callback_code,
        target_contract="Vault",
        vulnerability_type="REENTRANCY",
    )
    assert called is False
    assert res.is_error is True
    assert res.structured_content is not None
    assert res.structured_content["error_code"] == "POC_LINT_FAILED"
    assert "MISSING_REENTRANCY_CALLBACK" in res.structured_content["message"]
