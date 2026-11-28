"""Unit and stdio McpClientHub tests for the `fs` MCP server (ADR D1, D7, D9)."""

import hashlib
from pathlib import Path

from veriagent.core.mcp_hub import McpClientHub
from veriagent.schemas import AuditPhase, ExecutionErrorType, ToolRunStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
MCP_CONFIG = REPO_ROOT / "mcp_servers.json"
VAULT_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "vulnerable_vault.sol"


def _seed_workspace(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "Vault.sol").write_text(VAULT_FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
    # Excluded directory should not appear in list_project or search_code
    lib_dir = tmp_path / "lib" / "forge-std"
    lib_dir.mkdir(parents=True)
    (lib_dir / "Test.sol").write_text(
        "contract Test { function withdraw() external {} }", encoding="utf-8"
    )
    return tmp_path


async def test_fs_mcp_server_end_to_end_via_mcp_client_hub(tmp_path: Path) -> None:
    ws = _seed_workspace(tmp_path)

    async with McpClientHub.from_config_file(
        MCP_CONFIG,
        workspace_root=ws,
        only_servers={"fs"},
    ) as hub:
        # 1. initialize + tools/list
        ver = await hub.initialize_server("fs")
        assert ver == "0.1.0"

        tools = await hub.list_tools()
        names = {t.full_name for t in tools}
        assert names == {
            "fs.list_project",
            "fs.read_file",
            "fs.search_code",
            "fs.find_symbol",
            "fs.write_poc",
        }

        spec_map = {t.full_name: t for t in tools}
        assert spec_map["fs.read_file"].read_only_hint is True
        assert spec_map["fs.search_code"].read_only_hint is True
        assert spec_map["fs.find_symbol"].read_only_hint is True
        assert spec_map["fs.write_poc"].read_only_hint is False

        scoping_tools = {t.full_name for t in await hub.list_tools(phase=AuditPhase.SCOPING)}
        assert "fs.list_project" in scoping_tools
        assert "fs.write_poc" not in scoping_tools

        verify_tools = {t.full_name for t in await hub.list_tools(phase=AuditPhase.VERIFY)}
        assert "fs.write_poc" in verify_tools

        # 2. list_project excludes lib/ and detects foundry.toml + pragma
        list_res = await hub.call_tool("fs.list_project", {"root_dir": "."})
        assert list_res.status == ToolRunStatus.OK
        assert list_res.output is not None
        assert list_res.output.data["solidity_files"] == ["src/Vault.sol"]
        assert "foundry.toml" in list_res.output.data["config_files"]
        assert "^0.8.20" in list_res.output.data["pragmas"]

        # 3. read_file with line numbers and windowing
        read_res = await hub.call_tool(
            "fs.read_file",
            {"file_path": "src/Vault.sol", "start_line": 8, "end_line": 14},
        )
        assert read_res.status == ToolRunStatus.OK
        assert read_res.output is not None
        assert "8: contract Vault is BaseVault {" in read_res.output.data["content"]
        assert read_res.output.data["truncated"] is True

        # 4. search_code finds withdraw in src/Vault.sol and skips excluded lib/
        search_res = await hub.call_tool("fs.search_code", {"query": "withdraw"})
        assert search_res.status == ToolRunStatus.OK
        assert search_res.output is not None
        matched_files = {m["file"] for m in search_res.output.data["matches"]}
        assert matched_files == {"src/Vault.sol"}

        # 5. find_symbol locates definitions and references
        sym_res = await hub.call_tool("fs.find_symbol", {"symbol": "balances"})
        assert sym_res.status == ToolRunStatus.OK
        assert sym_res.output is not None
        assert sym_res.output.data["definition_count"] == 1
        assert sym_res.output.data["definitions"][0]["kind"] == "state_variable"
        assert sym_res.output.data["reference_count"] >= 2

        fn_res = await hub.call_tool("fs.find_symbol", {"symbol": "withdraw"})
        assert fn_res.status == ToolRunStatus.OK
        assert fn_res.output is not None
        assert fn_res.output.data["definitions"][0]["kind"] == "function"
        assert fn_res.output.data["definitions"][0]["file"] == "src/Vault.sol"

        # 6. write_poc writes atomically inside test/veriagent_poc/ only
        poc_code = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract PoC {}\n"
        write_res = await hub.call_tool(
            "fs.write_poc",
            {"hypothesis_id": "HYP-01", "test_contract_code": poc_code},
            hypothesis_id="HYP-01",
            workspace_epoch=1,
        )
        assert write_res.status == ToolRunStatus.OK
        assert write_res.output is not None
        assert write_res.output.data["relative_path"] == "test/veriagent_poc/PoC_HYP-01.t.sol"
        expected_sha = hashlib.sha256(poc_code.encode("utf-8")).hexdigest()
        assert write_res.output.data["sha256"] == expected_sha
        written_file = ws / "test" / "veriagent_poc" / "PoC_HYP-01.t.sol"
        assert written_file.read_text(encoding="utf-8") == poc_code


async def test_fs_mcp_roots_sandbox_blocks_traversal_and_unsafe_poc_id(tmp_path: Path) -> None:
    ws = _seed_workspace(tmp_path)
    secret = tmp_path.parent / "outside_secret_probe.sol"

    async with McpClientHub.from_config_file(
        MCP_CONFIG,
        workspace_root=ws,
        only_servers={"fs"},
    ) as hub:
        # Path traversal on read_file, search_code, find_symbol
        for tool_name, args in [
            ("fs.read_file", {"file_path": "../../topic.md"}),
            ("fs.search_code", {"query": "VeriAgent", "target_path": "../.."}),
            ("fs.find_symbol", {"symbol": "Vault", "target_path": str(secret)}),
        ]:
            res = await hub.call_tool(tool_name, args)
            assert res.status == ToolRunStatus.FAILED
            assert res.error is not None
            assert res.error.error_type == ExecutionErrorType.BUSINESS
            assert res.error.error_code == "SANDBOX_VIOLATION"

        # Traversal attempt via hypothesis_id on write_poc (trying to overwrite src/Vault.sol)
        bad_write = await hub.call_tool(
            "fs.write_poc",
            {
                "hypothesis_id": "../../src/Vault",
                "test_contract_code": "contract Hacked {}",
            },
        )
        assert bad_write.status == ToolRunStatus.FAILED
        assert bad_write.error is not None
        assert bad_write.error.error_code == "SANDBOX_VIOLATION"
        # Original Vault.sol untouched
        assert "contract Vault" in (ws / "src" / "Vault.sol").read_text(encoding="utf-8")

        # Missing file returns server-owned not_applicable
        missing = await hub.call_tool("fs.read_file", {"file_path": "src/DoesNotExist.sol"})
        assert missing.status == ToolRunStatus.NOT_APPLICABLE
