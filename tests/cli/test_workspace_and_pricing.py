"""Unit tests for isolated workspace copy, single-.sol scaffolding, dotenv & token pricing."""

from __future__ import annotations

from pathlib import Path

import pytest
from veriagent.cli.main import build_parser, load_dotenv_file, resolve_model_pricing
from veriagent.cli.workspace import prepare_isolated_workspace


def test_prepare_isolated_workspace_copies_directory_without_modifying_source(
    tmp_path: Path,
) -> None:
    src_project = tmp_path / "user_project"
    (src_project / "src").mkdir(parents=True)
    (src_project / ".git").mkdir()
    (src_project / "out").mkdir()
    (src_project / "src" / "Vault.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract Vault {}\n",
        encoding="utf-8",
    )
    (src_project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nffi = false\n',
        encoding="utf-8",
    )
    (src_project / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (src_project / "out" / "stale.json").write_text("{}", encoding="utf-8")

    ws_root = tmp_path / "workspaces"
    prepared = prepare_isolated_workspace(
        src_project,
        "AUD-ISO-1",
        workspaces_root=ws_root,
        forge_std_source=tmp_path / "nonexistent_vendor",
    )

    assert prepared.is_single_file is False
    assert prepared.scaffolded is False
    assert prepared.workspace_dir == (ws_root / "AUD-ISO-1" / "workspace").resolve()
    assert (prepared.workspace_dir / "src" / "Vault.sol").is_file()
    assert not (prepared.workspace_dir / ".git").exists()
    assert not (prepared.workspace_dir / "out").exists()

    # Mutating isolated workspace never affects the user's original directory
    poc_file = prepared.workspace_dir / "test" / "veriagent_poc" / "PoC_HYP-1.t.sol"
    poc_file.parent.mkdir(parents=True, exist_ok=True)
    poc_file.write_text("contract PoC {}", encoding="utf-8")
    assert not (src_project / "test" / "veriagent_poc").exists()


def test_prepare_isolated_workspace_auto_scaffolds_single_sol_file_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VERIAGENT_FORGE_STD_PATH", raising=False)

    legacy_sol = tmp_path / "simple_dao.sol"
    legacy_sol.write_text(
        "pragma solidity ^0.4.24;\n"
        "contract SimpleDAO { mapping(address => uint) public credit; }\n",
        encoding="utf-8",
    )

    ws_root = tmp_path / ".veriagent" / "workspaces"
    prepared = prepare_isolated_workspace(
        legacy_sol,
        "AUD-SINGLE-1",
        workspaces_root=ws_root,
    )

    assert prepared.is_single_file is True
    assert prepared.scaffolded is True
    assert prepared.solc_pragma == "^0.4.24"
    assert prepared.forge_std_mode == "minimal_offline"

    ws = prepared.workspace_dir
    assert (ws / "src" / "simple_dao.sol").is_file()
    toml = (ws / "foundry.toml").read_text(encoding="utf-8")
    assert "auto_detect_solc = true" in toml
    assert "ffi = false" in toml
    assert "fs_permissions = []" in toml
    assert "forge-std/=lib/forge-std/src/" in (ws / "remappings.txt").read_text(encoding="utf-8")

    vm_sol = (ws / "lib" / "forge-std" / "src" / "Vm.sol").read_text(encoding="utf-8")
    test_sol = (ws / "lib" / "forge-std" / "src" / "Test.sol").read_text(encoding="utf-8")
    assert "function deployCode(" in vm_sol
    assert "abstract contract Test" in test_sol
    # Original directory remains untouched (no foundry.toml created next to simple_dao.sol)
    assert not (tmp_path / "foundry.toml").exists()

    # Vendored forge-std copy path when available
    vendor_std = tmp_path / "vendor" / "forge-std"
    (vendor_std / "src").mkdir(parents=True)
    (vendor_std / "src" / "Test.sol").write_text("// vendored forge-std\n", encoding="utf-8")
    prepared_vendored = prepare_isolated_workspace(
        legacy_sol,
        "AUD-SINGLE-2",
        workspaces_root=ws_root,
        forge_std_source=vendor_std,
    )
    assert prepared_vendored.forge_std_mode == "vendored_copy"
    assert (prepared_vendored.workspace_dir / "lib" / "forge-std" / "src" / "Test.sol").read_text(
        encoding="utf-8"
    ) == "// vendored forge-std\n"


def test_load_dotenv_and_resolve_model_pricing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VERIAGENT_INPUT_COST_PER_1M_USD", raising=False)
    monkeypatch.delenv("VERIAGENT_OUTPUT_COST_PER_1M_USD", raising=False)
    monkeypatch.delenv("VERIAGENT_TEST_KEY_FROM_DOTENV", raising=False)
    monkeypatch.setenv("VERIAGENT_KEEP_EXISTING", "from_shell")

    env_file = tmp_path / ".env"
    env_file.write_text(
        "VERIAGENT_TEST_KEY_FROM_DOTENV=loaded_ok\nVERIAGENT_KEEP_EXISTING=from_dotenv\n",
        encoding="utf-8",
    )
    assert load_dotenv_file(env_file) is True
    assert (
        pytest.MonkeyPatch().setenv is not None
        and __import__("os").environ["VERIAGENT_TEST_KEY_FROM_DOTENV"] == "loaded_ok"
    )
    assert __import__("os").environ["VERIAGENT_KEEP_EXISTING"] == "from_shell"

    # Built-in pricing table lookup
    assert resolve_model_pricing("gpt-4o") == (2.50, 10.00)
    assert resolve_model_pricing("gpt-4o-mini") == (0.15, 0.60)
    assert resolve_model_pricing("gemini-2.5-flash") == (0.15, 0.60)
    assert resolve_model_pricing("claude-3-7-sonnet-latest") == (3.00, 15.00)
    assert resolve_model_pricing("unknown-custom-model") == (0.0, 0.0)

    # Env override takes precedence over table; CLI override takes precedence over env
    monkeypatch.setenv("VERIAGENT_INPUT_COST_PER_1M_USD", "1.2")
    monkeypatch.setenv("VERIAGENT_OUTPUT_COST_PER_1M_USD", "4.8")
    assert resolve_model_pricing("gpt-4o") == (1.2, 4.8)
    assert resolve_model_pricing("gpt-4o", input_cost_override=0.5, output_cost_override=2.0) == (
        0.5,
        2.0,
    )

    parser = build_parser()
    args = parser.parse_args(
        [
            "audit",
            str(tmp_path),
            "--input-cost-per-1m",
            "0.75",
            "--output-cost-per-1m",
            "3.0",
        ]
    )
    assert args.input_cost_per_1m == 0.75
    assert args.output_cost_per_1m == 3.0


def test_minimal_offline_includes_console_and_selective_build_cache_reuse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from veriagent.cli.workspace import save_project_build_cache

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VERIAGENT_FORGE_STD_PATH", raising=False)

    # 1. Verify minimal_offline provides console.sol, console2.sol, and extended Vm/Test helpers
    single = tmp_path / "Legacy.sol"
    single.write_text("pragma solidity ^0.4.24;\ncontract Legacy {}\n", encoding="utf-8")
    prep_single = prepare_isolated_workspace(
        single,
        "AUD-OFFLINE-1",
        workspaces_root=tmp_path / "ws",
    )
    assert prep_single.forge_std_mode == "minimal_offline"
    std_src = prep_single.workspace_dir / "lib" / "forge-std" / "src"
    assert (std_src / "console.sol").is_file()
    assert (std_src / "console2.sol").is_file()
    assert "function expectEmit(" in (std_src / "Vm.sol").read_text(encoding="utf-8")
    assert "function assertNotEq(" in (std_src / "Test.sol").read_text(encoding="utf-8")

    # 2. Selective build cache: miss -> save -> hit on unchanged src -> miss after src edit
    proj = tmp_path / "repo"
    (proj / "src").mkdir(parents=True)
    (proj / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
    (proj / "src" / "Core.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract Core {}\n", encoding="utf-8"
    )
    cache_dir = tmp_path / "build_cache"

    run1 = prepare_isolated_workspace(
        proj,
        "AUD-CACHE-1",
        workspaces_root=tmp_path / "ws",
        forge_std_source=tmp_path / "missing_vendor",
        build_cache_dir=cache_dir,
    )
    assert run1.build_cache_hit is False
    assert run1.solc_pragma == "^0.8.20"
    (run1.workspace_dir / "out").mkdir()
    (run1.workspace_dir / "cache").mkdir()
    (run1.workspace_dir / "out" / "Core.json").write_text('{"abi": []}', encoding="utf-8")
    (run1.workspace_dir / "cache" / "solidity-files-cache.json").write_text(
        '{"files": {'
        '"src/Core.sol": {"lastModificationDate": 1}, '
        '"test/veriagent_poc/PoC_OLD.t.sol": {"lastModificationDate": 1}'
        "}}",
        encoding="utf-8",
    )
    fp = save_project_build_cache(run1.workspace_dir, cache_dir)
    assert fp is not None

    run2 = prepare_isolated_workspace(
        proj,
        "AUD-CACHE-2",
        workspaces_root=tmp_path / "ws",
        forge_std_source=tmp_path / "missing_vendor",
        build_cache_dir=cache_dir,
    )
    assert run2.build_cache_hit is True
    assert (run2.workspace_dir / "out" / "Core.json").is_file()
    import json as _json

    restored_cache = _json.loads(
        (run2.workspace_dir / "cache" / "solidity-files-cache.json").read_text(encoding="utf-8")
    )
    assert "test/veriagent_poc/PoC_OLD.t.sol" not in restored_cache["files"]
    expected_mtime = int((run2.workspace_dir / "src" / "Core.sol").stat().st_mtime * 1000)
    assert restored_cache["files"]["src/Core.sol"]["lastModificationDate"] == expected_mtime

    # Modifying src/Core.sol invalidates fingerprint -> clean cache miss
    (proj / "src" / "Core.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract Core { uint256 x; }\n", encoding="utf-8"
    )
    run3 = prepare_isolated_workspace(
        proj,
        "AUD-CACHE-3",
        workspaces_root=tmp_path / "ws",
        forge_std_source=tmp_path / "missing_vendor",
        build_cache_dir=cache_dir,
    )
    assert run3.build_cache_hit is False
    assert not (run3.workspace_dir / "out").exists()
