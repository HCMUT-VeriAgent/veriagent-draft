"""Isolated workspace preparation and single-.sol Foundry auto-scaffolding (ADR D9)."""

from __future__ import annotations

import contextlib
import hashlib
import json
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
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function prank(address msgSender) external;
    function prank(address msgSender, address txOrigin) external;
    function startPrank(address msgSender) external;
    function startPrank(address msgSender, address txOrigin) external;
    function stopPrank() external;
    function deal(address account, uint256 newBalance) external;
    function hoax(address msgSender, uint256 give) external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function expectRevert() external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertData) external;
    function expectEmit() external;
    function expectEmit(
        bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData
    ) external;
    function expectEmit(
        bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter
    ) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
    function snapshot() external returns (uint256);
    function revertTo(uint256 snapshotId) external returns (bool);
    function assume(bool condition) external pure;
    function load(address target, bytes32 slot) external view returns (bytes32 data);
    function addr(uint256 privateKey) external pure returns (address keyAddr);
    function sign(
        uint256 privateKey, bytes32 digest
    ) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function deployCode(string calldata what) external returns (address addr);
    function deployCode(string calldata what, bytes calldata args) external returns (address addr);
    function deployCode(string calldata what, uint256 val) external returns (address addr);
    function deployCode(
        string calldata what, bytes calldata args, uint256 val
    ) external returns (address addr);
}
"""

_MINIMAL_CONSOLE_SOL = """// SPDX-License-Identifier: MIT
pragma solidity >=0.6.2 <0.9.0;

library console {
    function log(string memory) internal pure {}
    function log(uint256) internal pure {}
    function log(address) internal pure {}
    function log(bool) internal pure {}
    function log(bytes32) internal pure {}
    function log(string memory, uint256) internal pure {}
    function log(string memory, address) internal pure {}
    function log(string memory, bool) internal pure {}
    function log(string memory, string memory) internal pure {}
}

library console2 {
    function log(string memory) internal pure {}
    function log(uint256) internal pure {}
    function log(address) internal pure {}
    function log(bool) internal pure {}
    function log(bytes32) internal pure {}
    function log(string memory, uint256) internal pure {}
    function log(string memory, address) internal pure {}
    function log(string memory, bool) internal pure {}
    function log(string memory, string memory) internal pure {}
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

    function makeAddrAndKey(
        string memory name
    ) internal pure returns (address addr, uint256 privateKey) {
        privateKey = uint256(keccak256(abi.encodePacked(name)));
        addr = vm.addr(privateKey);
    }

    function bound(uint256 x, uint256 min, uint256 max) internal pure returns (uint256 result) {
        require(min <= max, "bound: min > max");
        if (x >= min && x <= max) return x;
        uint256 size = max - min + 1;
        return min + (x % size);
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

    function assertEq(bytes32 a, bytes32 b) internal pure {
        require(a == b, "assertEq(bytes32) failed");
    }

    function assertEq(bytes32 a, bytes32 b, string memory err) internal pure {
        require(a == b, err);
    }

    function assertEq(bool a, bool b) internal pure {
        require(a == b, "assertEq(bool) failed");
    }

    function assertEq(string memory a, string memory b) internal pure {
        require(keccak256(bytes(a)) == keccak256(bytes(b)), "assertEq(string) failed");
    }

    function assertNotEq(uint256 a, uint256 b) internal pure {
        require(a != b, "assertNotEq(uint256) failed");
    }

    function assertNotEq(uint256 a, uint256 b, string memory err) internal pure {
        require(a != b, err);
    }

    function assertNotEq(address a, address b) internal pure {
        require(a != b, "assertNotEq(address) failed");
    }

    function assertNotEq(address a, address b, string memory err) internal pure {
        require(a != b, err);
    }

    function assertNotEq(bytes32 a, bytes32 b) internal pure {
        require(a != b, "assertNotEq(bytes32) failed");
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

    function assertGe(uint256 a, uint256 b, string memory err) internal pure {
        require(a >= b, err);
    }

    function assertLt(uint256 a, uint256 b) internal pure {
        require(a < b, "assertLt failed");
    }

    function assertLt(uint256 a, uint256 b, string memory err) internal pure {
        require(a < b, err);
    }

    function assertLe(uint256 a, uint256 b) internal pure {
        require(a <= b, "assertLe failed");
    }

    function assertLe(uint256 a, uint256 b, string memory err) internal pure {
        require(a <= b, err);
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
    build_cache_hit: bool = False
    build_fingerprint: str | None = None


def _detect_pragma(sol_file: Path) -> str | None:
    text = sol_file.read_text(encoding="utf-8", errors="replace")
    match = _PRAGMA_RE.search(text)
    return match.group(1).strip() if match else None


def _detect_project_pragmas(workspace_dir: Path) -> str | None:
    src_dir = workspace_dir / "src"
    scan_root = src_dir if src_dir.is_dir() else workspace_dir
    pragmas: list[str] = []
    for sol in sorted(scan_root.rglob("*.sol"))[:50]:
        if "lib" in sol.parts or "node_modules" in sol.parts:
            continue
        found = _detect_pragma(sol)
        if found and found not in pragmas:
            pragmas.append(found)
    return ", ".join(pragmas[:4]) if pragmas else None


def compute_project_build_fingerprint(workspace_dir: Path) -> str | None:
    """Compute a deterministic SHA-256 fingerprint over Foundry config and `src/**/*.sol`."""
    hasher = hashlib.sha256()
    hashed_any = False

    for cfg_name in ("foundry.toml", "remappings.txt"):
        cfg_file = workspace_dir / cfg_name
        if cfg_file.is_file():
            hasher.update(cfg_name.encode("utf-8"))
            hasher.update(b"\0")
            hasher.update(cfg_file.read_bytes())
            hasher.update(b"\0")
            hashed_any = True

    src_dir = workspace_dir / "src"
    if src_dir.is_dir():
        for sol in sorted(src_dir.rglob("*.sol")):
            if sol.is_file():
                rel = sol.relative_to(workspace_dir).as_posix()
                hasher.update(rel.encode("utf-8"))
                hasher.update(b"\0")
                hasher.update(sol.read_bytes())
                hasher.update(b"\0")
                hashed_any = True

    return hasher.hexdigest()[:24] if hashed_any else None


def _win_long_path(path: Path) -> str:
    """Prefix Windows paths with `\\\\?\\` so deep Foundry cache dirs never hit MAX_PATH (260)."""
    resolved = str(path.resolve())
    if os.name == "nt" and not resolved.startswith("\\\\?\\"):
        if resolved.startswith("\\\\"):
            return "\\\\?\\UNC\\" + resolved[2:]
        return "\\\\?\\" + resolved
    return resolved


_BUILD_CACHE_IGNORE = shutil.ignore_patterns("PoC_*.t.sol", "*.abi")


def _normalize_solidity_files_cache(workspace_dir: Path) -> None:
    """Prune ephemeral PoC entries and sync `lastModificationDate` to restored files on disk."""
    cache_json = workspace_dir / "cache" / "solidity-files-cache.json"
    if not cache_json.is_file():
        return
    try:
        data = json.loads(cache_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    files_map = data.get("files")
    if not isinstance(files_map, dict):
        return

    cleaned: dict[str, object] = {}
    changed = False
    for rel_key, entry in files_map.items():
        norm_key = str(rel_key).replace("\\", "/")
        if "test/veriagent_poc/" in norm_key or norm_key.startswith("test/veriagent_poc/"):
            changed = True
            continue
        if isinstance(entry, dict):
            disk_path = workspace_dir / Path(norm_key)
            if disk_path.is_file():
                disk_mtime_ms = int(disk_path.stat().st_mtime * 1000)
                if entry.get("lastModificationDate") != disk_mtime_ms:
                    entry = dict(entry)
                    entry["lastModificationDate"] = disk_mtime_ms
                    changed = True
            else:
                changed = True
                continue
        cleaned[rel_key] = entry

    if changed:
        data["files"] = cleaned
        with contextlib.suppress(OSError):
            cache_json.write_text(json.dumps(data), encoding="utf-8")


def _restore_project_build_cache(
    workspace_dir: Path,
    build_cache_dir: Path | str | None,
) -> tuple[bool, str | None]:
    if build_cache_dir is None:
        return (False, None)
    fingerprint = compute_project_build_fingerprint(workspace_dir)
    if not fingerprint:
        return (False, None)
    slot = Path(build_cache_dir).resolve() / fingerprint
    cached_out = slot / "out"
    cached_cache = slot / "cache"
    if cached_out.is_dir() and cached_cache.is_dir():
        try:
            shutil.copytree(
                _win_long_path(cached_out),
                _win_long_path(workspace_dir / "out"),
                dirs_exist_ok=True,
                ignore=_BUILD_CACHE_IGNORE,
            )
            shutil.copytree(
                _win_long_path(cached_cache),
                _win_long_path(workspace_dir / "cache"),
                dirs_exist_ok=True,
                ignore=_BUILD_CACHE_IGNORE,
            )
            _normalize_solidity_files_cache(workspace_dir)
            return (True, fingerprint)
        except (OSError, shutil.Error):
            return (False, fingerprint)
    return (False, fingerprint)


def save_project_build_cache(
    workspace_dir: Path,
    build_cache_dir: Path | str | None,
) -> str | None:
    """Best-effort persist validated `out/` and `cache/` artifacts under content-addressed cache.

    Ignores ephemeral per-run PoC artifacts (`PoC_*.t.sol`) and Foundry `*.abi` subdirs, and
    handles Windows long paths (`\\\\?\\`) so build-cache persistence can never fail an audit.
    """
    if build_cache_dir is None:
        return None
    out_dir = workspace_dir / "out"
    cache_dir = workspace_dir / "cache"
    if not (out_dir.is_dir() and cache_dir.is_dir()):
        return None
    fingerprint = compute_project_build_fingerprint(workspace_dir)
    if not fingerprint:
        return None
    slot = Path(build_cache_dir).resolve() / fingerprint
    try:
        slot.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            _win_long_path(out_dir),
            _win_long_path(slot / "out"),
            dirs_exist_ok=True,
            ignore=_BUILD_CACHE_IGNORE,
        )
        shutil.copytree(
            _win_long_path(cache_dir),
            _win_long_path(slot / "cache"),
            dirs_exist_ok=True,
            ignore=_BUILD_CACHE_IGNORE,
        )
    except (OSError, shutil.Error):
        return None
    return fingerprint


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
        (src_dir / "console.sol").write_text(_MINIMAL_CONSOLE_SOL, encoding="utf-8")
        (src_dir / "console2.sol").write_text(_MINIMAL_CONSOLE_SOL, encoding="utf-8")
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
    build_cache_dir: Path | str | None = None,
) -> PreparedWorkspace:
    """Copy `target_path` into `.veriagent/workspaces/<audit_id>/workspace` (ADR D9).

    Never modifies `target_path`. If `target_path` is a single `.sol` file (or a directory
    without `foundry.toml`), scaffolds `foundry.toml` (multi-solc, FFI disabled) and offline
    `forge-std` so Foundry PoCs (including `vm.deployCode` for legacy 0.4.x contracts) run cleanly.
    When `build_cache_dir` is provided, selectively restores validated `out/` and `cache/`
    artifacts matching the project's SHA-256 source/config fingerprint.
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
        cache_hit, fingerprint = _restore_project_build_cache(workspace_dir, build_cache_dir)
        return PreparedWorkspace(
            audit_id=audit_id,
            source_target=source,
            workspace_dir=workspace_dir,
            is_single_file=True,
            scaffolded=True,
            solc_pragma=_detect_pragma(source),
            forge_std_mode=forge_std_mode,
            build_cache_hit=cache_hit,
            build_fingerprint=fingerprint,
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
    cache_hit, fingerprint = _restore_project_build_cache(workspace_dir, build_cache_dir)
    return PreparedWorkspace(
        audit_id=audit_id,
        source_target=source,
        workspace_dir=workspace_dir,
        is_single_file=False,
        scaffolded=scaffolded,
        solc_pragma=_detect_project_pragmas(workspace_dir),
        forge_std_mode=forge_std_mode,
        build_cache_hit=cache_hit,
        build_fingerprint=fingerprint,
    )
