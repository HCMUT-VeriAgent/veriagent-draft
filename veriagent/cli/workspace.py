"""Isolated workspace preparation and single-.sol Foundry auto-scaffolding (ADR D9)."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from pydantic import BaseModel

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);", re.IGNORECASE)
_COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    ".veriagent",
    "out",
    "cache",
    "artifacts",
    "node_modules",
    "__pycache__",
    "reports",
)

_MINIMAL_VM_SOL = """// SPDX-License-Identifier: MIT
pragma solidity >=0.6.2 <0.9.0;

interface Vm {
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address account, uint256 newBalance) external;
    function hoax(address msgSender, uint256 give) external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function expectRevert() external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertData) external;
    function addr(uint256 privateKey) external pure returns (address keyAddr);
    function deployCode(string calldata what) external returns (address addr);
    function deployCode(string calldata what, bytes calldata args) external returns (address addr);
    function deployCode(string calldata what, uint256 val) external returns (address addr);
}
"""

_MINIMAL_TEST_SOL = """// SPDX-License-Identifier: MIT
pragma solidity >=0.6.2 <0.9.0;

import {Vm} from "./Vm.sol";

abstract contract Test {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function makeAddr(string memory name) internal pure returns (address addr) {
        addr = address(uint160(uint256(keccak256(abi.encodePacked(name)))));
    }

    function assertTrue(bool data) internal pure {
        require(data, "assertTrue failed");
    }

    function assertTrue(bool data, string memory err) internal pure {
        require(data, err);
    }

    function assertFalse(bool data) internal pure {
        require(!data, "assertFalse failed");
    }

    function assertFalse(bool data, string memory err) internal pure {
        require(!data, err);
    }

    function assertEq(uint256 a, uint256 b) internal pure {
        require(a == b, "assertEq(uint256) failed");
    }

    function assertEq(uint256 a, uint256 b, string memory err) internal pure {
        require(a == b, err);
    }

    function assertEq(address a, address b) internal pure {
        require(a == b, "assertEq(address) failed");
    }

    function assertEq(address a, address b, string memory err) internal pure {
        require(a == b, err);
    }

    function assertGt(uint256 a, uint256 b) internal pure {
        require(a > b, "assertGt failed");
    }

    function assertGt(uint256 a, uint256 b, string memory err) internal pure {
        require(a > b, err);
    }

    function assertGe(uint256 a, uint256 b) internal pure {
        require(a >= b, "assertGe failed");
    }

    function assertLt(uint256 a, uint256 b) internal pure {
        require(a < b, "assertLt failed");
    }

    function assertLe(uint256 a, uint256 b) internal pure {
        require(a <= b, "assertLe failed");
    }
}
"""


class PreparedWorkspace(BaseModel):
    audit_id: str
    source_target: Path
    workspace_dir: Path
    is_single_file: bool
    scaffolded: bool
    solc_pragma: str | None = None
    forge_std_mode: str = "existing"


def _detect_pragma(sol_file: Path) -> str | None:
    text = sol_file.read_text(encoding="utf-8", errors="replace")
    match = _PRAGMA_RE.search(text)
    return match.group(1).strip() if match else None


def _build_foundry_toml() -> str:
    return (
        "[profile.default]\n"
        'src = "src"\n'
        'out = "out"\n'
        'libs = ["lib"]\n'
        'test = "test"\n'
        "auto_detect_solc = true\n"
        "ffi = false\n"
        "fs_permissions = []\n"
    )


def _find_local_forge_std(explicit_source: Path | str | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit_source is not None:
        candidates.append(Path(explicit_source))
    env_path = os.environ.get("VERIAGENT_FORGE_STD_PATH")
    if env_path:
        candidates.append(Path(env_path))
    cwd = Path.cwd()
    candidates.extend(
        [
            cwd / "vendor" / "forge-std",
            cwd / ".veriagent" / "vendor" / "forge-std",
            cwd / ".veriagent" / "smoke_vault" / "lib" / "forge-std",
        ]
    )
    for cand in candidates:
        resolved = cand.resolve()
        if (resolved / "src" / "Test.sol").is_file():
            return resolved
    return None


def _ensure_forge_std(
    workspace_dir: Path,
    *,
    forge_std_source: Path | str | None = None,
) -> str:
    target_lib = workspace_dir / "lib" / "forge-std"
    if (target_lib / "src" / "Test.sol").is_file():
        return "existing"

    local_vendor = _find_local_forge_std(forge_std_source)
    if local_vendor is not None:
        target_lib.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            local_vendor,
            target_lib,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".git"),
        )
        mode = "vendored_copy"
    else:
        src_dir = target_lib / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "Vm.sol").write_text(_MINIMAL_VM_SOL, encoding="utf-8")
        (src_dir / "Test.sol").write_text(_MINIMAL_TEST_SOL, encoding="utf-8")
        mode = "minimal_offline"

    remappings_file = workspace_dir / "remappings.txt"
    remap_line = "forge-std/=lib/forge-std/src/"
    if remappings_file.is_file():
        existing = remappings_file.read_text(encoding="utf-8", errors="replace")
        if "forge-std/=" not in existing:
            sep = "" if existing.endswith("\n") or not existing else "\n"
            remappings_file.write_text(f"{existing}{sep}{remap_line}\n", encoding="utf-8")
    else:
        remappings_file.write_text(f"{remap_line}\n", encoding="utf-8")

    return mode


def prepare_isolated_workspace(
    target_path: Path | str,
    audit_id: str,
    *,
    workspaces_root: Path | str = Path(".veriagent") / "workspaces",
    forge_std_source: Path | str | None = None,
) -> PreparedWorkspace:
    """Copy `target_path` into `.veriagent/workspaces/<audit_id>/workspace` (ADR D9).

    Never modifies `target_path`. If `target_path` is a single `.sol` file (or a directory
    without `foundry.toml`), scaffolds `foundry.toml` (multi-solc, FFI disabled) and offline
    `forge-std` so Foundry PoCs (including `vm.deployCode` for legacy 0.4.x contracts) run cleanly.
    """
    source = Path(target_path).resolve()
    if not source.exists():
        raise FileNotFoundError(f"Audit target does not exist: {source}")

    ws_root = Path(workspaces_root).resolve()
    workspace_dir = (ws_root / audit_id / "workspace").resolve()
    if workspace_dir.exists():
        shutil.rmtree(workspace_dir)

    if source.is_file():
        if source.suffix.lower() != ".sol":
            raise ValueError(f"Single-file audit target must be a .sol file, got: {source.name}")
        (workspace_dir / "src").mkdir(parents=True, exist_ok=True)
        (workspace_dir / "test").mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, workspace_dir / "src" / source.name)
        (workspace_dir / "foundry.toml").write_text(_build_foundry_toml(), encoding="utf-8")
        forge_std_mode = _ensure_forge_std(workspace_dir, forge_std_source=forge_std_source)
        return PreparedWorkspace(
            audit_id=audit_id,
            source_target=source,
            workspace_dir=workspace_dir,
            is_single_file=True,
            scaffolded=True,
            solc_pragma=_detect_pragma(source),
            forge_std_mode=forge_std_mode,
        )

    # Directory target: copy to isolated workspace without mutating original directory
    workspace_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, workspace_dir, ignore=_COPY_IGNORE)
    (workspace_dir / "test").mkdir(parents=True, exist_ok=True)

    scaffolded = False
    if not (workspace_dir / "foundry.toml").is_file():
        (workspace_dir / "foundry.toml").write_text(_build_foundry_toml(), encoding="utf-8")
        scaffolded = True

    forge_std_mode = _ensure_forge_std(workspace_dir, forge_std_source=forge_std_source)
    return PreparedWorkspace(
        audit_id=audit_id,
        source_target=source,
        workspace_dir=workspace_dir,
        is_single_file=False,
        scaffolded=scaffolded,
        solc_pragma=None,
        forge_std_mode=forge_std_mode,
    )
