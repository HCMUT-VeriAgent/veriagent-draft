"""Walking Skeleton integration tests over real stdio JSON-RPC (ADR D1, D2, D3, D9).

Verifies McpClientHub -> initialize -> tools/list -> tools/call against the real
`slither` and `foundry` MCP servers configured in `mcp_servers.json`.
"""

from pathlib import Path

from veriagent.core.mcp_hub import McpClientHub
from veriagent.schemas import AuditPhase, ExecutionErrorType, ToolRunStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
MCP_CONFIG = REPO_ROOT / "mcp_servers.json"
FIXTURES = REPO_ROOT / "tests" / "fixtures"


async def test_walking_skeleton_slither_and_foundry_over_stdio(tmp_path: Path) -> None:
    # Prepare isolated workspace copy with Vault.sol and a cheating PoC
    src_dir = tmp_path / "src"
    test_dir = tmp_path / "test"
    src_dir.mkdir()
    test_dir.mkdir()

    vault_file = src_dir / "Vault.sol"
    vault_file.write_text(
        (FIXTURES / "vulnerable_vault.sol").read_text(encoding="utf-8"), encoding="utf-8"
    )

    cheat_poc = test_dir / "CheatFFI.t.sol"
    cheat_poc.write_text(
        (FIXTURES / "poc_samples" / "cheat_vm_ffi.t.sol").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    async with McpClientHub.from_config_file(
        MCP_CONFIG,
        workspace_root=tmp_path,
        only_servers={"slither", "foundry"},
    ) as hub:
        assert set(hub.configured_servers) == {"slither", "foundry"}
        assert hub.is_server_running("slither") is False
        assert hub.is_server_running("foundry") is False

        # 1. initialize (lazy-start + health-check)
        slither_ver = await hub.initialize_server("slither")
        foundry_ver = await hub.initialize_server("foundry")
        assert slither_ver == "0.1.0"
        assert foundry_ver == "0.1.0"

        # 2. tools/list (dynamic metadata discovery, zero hard-coded lists)
        all_tools = await hub.list_tools()
        names = {t.full_name for t in all_tools}
        assert {
            "slither.get_ast",
            "slither.get_inheritance_graph",
            "slither.get_call_graph",
            "slither.run_detectors",
            "slither.query_findings",
            "foundry.compile_project",
            "foundry.run_test",
            "foundry.run_fuzz_invariant",
            "foundry.get_storage_layout",
        } == names

        recon_tools = {t.full_name for t in await hub.list_tools(phase=AuditPhase.RECON)}
        verify_tools = {t.full_name for t in await hub.list_tools(phase=AuditPhase.VERIFY)}
        assert "slither.run_detectors" in recon_tools
        assert "foundry.run_test" not in recon_tools
        assert "foundry.run_test" in verify_tools
        assert "slither.query_findings" in verify_tools

        # 3. tools/call -> slither.get_ast & slither.get_inheritance_graph over stdio
        ast_res = await hub.call_tool("slither.get_ast", {"file_path": "src/Vault.sol"})
        assert ast_res.status == ToolRunStatus.OK
        assert ast_res.output is not None
        contracts = {c["name"] for c in ast_res.output.data["ast"]["contracts"]}
        assert {"BaseVault", "Vault"} == contracts

        inh_res = await hub.call_tool("slither.get_inheritance_graph", {"target_path": "src"})
        assert inh_res.status == ToolRunStatus.OK
        assert inh_res.output is not None
        assert {
            "child": "Vault",
            "parent": "BaseVault",
            "file": "Vault.sol",
        } in inh_res.output.data["edges"]

        # 4. tools/call -> slither sandbox root boundary enforced inside server
        escape_res = await hub.call_tool("slither.get_ast", {"file_path": "../../topic.md"})
        assert escape_res.status == ToolRunStatus.FAILED
        assert escape_res.error is not None
        assert escape_res.error.error_code == "SANDBOX_VIOLATION"

        # 5. tools/call -> server-owned not_applicable
        na_res = await hub.call_tool(
            "slither.query_findings",
            {"target_path": "src", "file": "README.md"},
        )
        assert na_res.status == ToolRunStatus.NOT_APPLICABLE
        assert na_res.tool_run is not None
        assert na_res.tool_run.not_applicable_reason

        # 6. tools/call -> foundry.run_test enforces PoC Lint (vm.ffi, vm.store, vm.prank)
        cheat_store_prank = test_dir / "CheatStorePrank.t.sol"
        cheat_store_prank.write_text(
            """
            contract PoC_CheatStorePrank is Test {
                Vault public vault;
                address public vaultOwner = address(0x1);
                function test_Exploit() public {
                    vm.store(address(vault), bytes32(0), bytes32(uint256(100 ether)));
                    vm.prank(vaultOwner);
                    vault.withdraw(1 ether);
                    assertEq(address(vault).balance, 0);
                }
            }
            """,
            encoding="utf-8",
        )

        lint_res = await hub.call_tool(
            "foundry.run_test",
            {
                "project_root": str(tmp_path),
                "match_path": "test/CheatFFI.t.sol",
                "target_contract": "Vault",
            },
            hypothesis_id="HYP-WALKING-SKELETON",
        )
        assert lint_res.status == ToolRunStatus.FAILED
        assert lint_res.tool_run is not None
        assert lint_res.tool_run.hypothesis_id == "HYP-WALKING-SKELETON"
        assert lint_res.error is not None
        assert lint_res.error.error_type == ExecutionErrorType.BUSINESS
        assert lint_res.error.is_business_error is True
        assert lint_res.error.error_code == "POC_LINT_FAILED"

        lint_store_prank_res = await hub.call_tool(
            "foundry.run_test",
            {
                "project_root": str(tmp_path),
                "match_path": "test/CheatStorePrank.t.sol",
                "target_contract": "Vault",
            },
            hypothesis_id="HYP-CHEAT-STORE-PRANK",
        )
        assert lint_store_prank_res.status == ToolRunStatus.FAILED
        assert lint_store_prank_res.error is not None
        assert lint_store_prank_res.error.error_code == "POC_LINT_FAILED"
        assert lint_store_prank_res.output is not None
        violation_rules = {v["rule"] for v in lint_store_prank_res.output.data["violations"]}
        assert {"FORBIDDEN_VM_STORE", "FORBIDDEN_PRIVILEGED_PRANK"} <= violation_rules

        # 7. tools/call -> foundry.compile_project returns not_applicable for non-dir
        comp_na = await hub.call_tool(
            "foundry.compile_project",
            {"project_root": "src/Vault.sol"},
        )
        assert comp_na.status == ToolRunStatus.NOT_APPLICABLE


async def test_verify_phase_tool_schemas_include_write_poc_and_run_test(tmp_path: Path) -> None:
    from veriagent.core.context_manager import ContextManager
    from veriagent.memory.project_store import ProjectStore

    async with McpClientHub.from_config_file(
        MCP_CONFIG,
        workspace_root=tmp_path,
        only_servers={"fs", "slither", "foundry"},
    ) as hub:
        with ProjectStore(tmp_path / "store.sqlite") as store:
            proj = store.get_or_create_project(tmp_path)
            ctx_mgr = ContextManager(hub, store, proj.project_id)
            verify_schemas = await ctx_mgr.build_native_tool_schemas(AuditPhase.VERIFY)
            verify_tool_names = {t["name"] for t in verify_schemas}
            assert "fs.write_poc" in verify_tool_names
            assert "foundry.run_test" in verify_tool_names
            assert "request_phase_transition" in verify_tool_names
