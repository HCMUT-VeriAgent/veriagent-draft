"""Dataset loaders and category normalizers for SmartBugs, DVD, and public audits (ADR D8)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from veriagent.eval.datasets.schemas import (
    BenchmarkCase,
    BenchmarkDataset,
    BenchmarkSuite,
    GroundTruthBug,
)
from veriagent.schemas import Severity, VulnerabilityType

_CATEGORY_ALIASES: dict[str, VulnerabilityType] = {
    # SmartBugs Curated DASP10 / SWC categories
    "reentrancy": VulnerabilityType.REENTRANCY,
    "reentrancy_eth": VulnerabilityType.REENTRANCY,
    "reentrancy_no_eth": VulnerabilityType.REENTRANCY,
    "reentrancy_benign": VulnerabilityType.REENTRANCY,
    "reentrancy_events": VulnerabilityType.REENTRANCY,
    "reentrancy_unlimited_gas": VulnerabilityType.REENTRANCY,
    "high_reentrancy_pattern": VulnerabilityType.REENTRANCY,
    "cross_function_reentrancy": VulnerabilityType.REENTRANCY,
    "access_control": VulnerabilityType.ACCESS_CONTROL,
    "authorization": VulnerabilityType.ACCESS_CONTROL,
    "auth": VulnerabilityType.ACCESS_CONTROL,
    "tx_origin": VulnerabilityType.ACCESS_CONTROL,
    "medium_tx_origin_auth": VulnerabilityType.ACCESS_CONTROL,
    "suicidal": VulnerabilityType.ACCESS_CONTROL,
    "arbitrary_send_eth": VulnerabilityType.ACCESS_CONTROL,
    "arbitrary_send_erc20": VulnerabilityType.ACCESS_CONTROL,
    "controlled_delegatecall": VulnerabilityType.ACCESS_CONTROL,
    "critical_delegatecall_user_input": VulnerabilityType.ACCESS_CONTROL,
    "critical_selfdestruct_unprotected": VulnerabilityType.ACCESS_CONTROL,
    "high_arbitrary_low_level_call": VulnerabilityType.ACCESS_CONTROL,
    "high_unprotected_initializer": VulnerabilityType.ACCESS_CONTROL,
    "high_unrestricted_transferownership": VulnerabilityType.ACCESS_CONTROL,
    "unprotected_upgrade": VulnerabilityType.ACCESS_CONTROL,
    "unprotected_selfdestruct": VulnerabilityType.ACCESS_CONTROL,
    "privilege_escalation": VulnerabilityType.ACCESS_CONTROL,
    "arithmetic": VulnerabilityType.ARITHMETIC,
    "integer_overflow": VulnerabilityType.ARITHMETIC,
    "integer_underflow": VulnerabilityType.ARITHMETIC,
    "overflow_underflow": VulnerabilityType.ARITHMETIC,
    "medium_unchecked_arithmetic": VulnerabilityType.ARITHMETIC,
    "high_incorrect_exp": VulnerabilityType.ARITHMETIC,
    "unchecked_low_level_calls": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_low_level_call": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_ll_calls": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_calls": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_lowlevel": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_send": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_transfer": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "high_unchecked_erc20_transfer": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "medium_unchecked_lowlevel_call": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "medium_unchecked_send": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "unchecked_return_value": VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL,
    "denial_of_service": VulnerabilityType.DENIAL_OF_SERVICE,
    "dos": VulnerabilityType.DENIAL_OF_SERVICE,
    "gas_limit": VulnerabilityType.DENIAL_OF_SERVICE,
    "calls_loop": VulnerabilityType.DENIAL_OF_SERVICE,
    "locked_ether": VulnerabilityType.DENIAL_OF_SERVICE,
    "front_running": VulnerabilityType.FRONT_RUNNING,
    "tod": VulnerabilityType.FRONT_RUNNING,
    "high_no_slippage_check": VulnerabilityType.FRONT_RUNNING,
    "transaction_order_dependence": VulnerabilityType.FRONT_RUNNING,
    "bad_randomness": VulnerabilityType.BAD_RANDOMNESS,
    "weak_randomness": VulnerabilityType.BAD_RANDOMNESS,
    "weak_prng": VulnerabilityType.BAD_RANDOMNESS,
    "high_weak_prng": VulnerabilityType.BAD_RANDOMNESS,
    "randomness": VulnerabilityType.BAD_RANDOMNESS,
    "time_manipulation": VulnerabilityType.TIME_MANIPULATION,
    "timestamp": VulnerabilityType.TIME_MANIPULATION,
    "timestamp_dependency": VulnerabilityType.TIME_MANIPULATION,
    "block_timestamp": VulnerabilityType.TIME_MANIPULATION,
    "short_addresses": VulnerabilityType.SHORT_ADDRESS,
    "short_address": VulnerabilityType.SHORT_ADDRESS,
    # DeFi / Public Audit categories
    "oracle_manipulation": VulnerabilityType.ORACLE_MANIPULATION,
    "price_manipulation": VulnerabilityType.ORACLE_MANIPULATION,
    "flash_loan": VulnerabilityType.FLASH_LOAN,
    "flashloan": VulnerabilityType.FLASH_LOAN,
    "signature_replay": VulnerabilityType.SIGNATURE_REPLAY,
    "replay": VulnerabilityType.SIGNATURE_REPLAY,
    "proxy_storage_collision": VulnerabilityType.PROXY_STORAGE_COLLISION,
    "storage_collision": VulnerabilityType.PROXY_STORAGE_COLLISION,
    "precision_loss": VulnerabilityType.PRECISION_LOSS,
    "divide_before_multiply": VulnerabilityType.PRECISION_LOSS,
    "medium_divide_before_multiply": VulnerabilityType.PRECISION_LOSS,
    "rounding": VulnerabilityType.PRECISION_LOSS,
    "rounding_error": VulnerabilityType.PRECISION_LOSS,
    "logic_error": VulnerabilityType.LOGIC_ERROR,
    "business_logic": VulnerabilityType.LOGIC_ERROR,
    "accounting_error": VulnerabilityType.LOGIC_ERROR,
    "other": VulnerabilityType.LOGIC_ERROR,
    "unknown": VulnerabilityType.LOGIC_ERROR,
}


def normalize_category(raw: str, *, strict: bool = False) -> VulnerabilityType:
    """Normalize dataset-specific vulnerability labels into `VulnerabilityType`."""
    cleaned = re.sub(r"[^a-z0-9]+", "_", raw.strip().lower()).strip("_")
    if cleaned in _CATEGORY_ALIASES:
        return _CATEGORY_ALIASES[cleaned]

    # Exact Enum name match (case-insensitive)
    upper = cleaned.upper()
    if upper in VulnerabilityType.__members__:
        return VulnerabilityType[upper]

    if strict:
        raise ValueError(f"Unknown vulnerability category: '{raw}'")
    return VulnerabilityType.LOGIC_ERROR


def _parse_severity(raw: Any) -> Severity | None:
    if raw is None:
        return None
    text = str(raw).strip().upper()
    if text in Severity.__members__:
        return Severity[text]
    return None


def _extract_line_bounds(entry: dict[str, Any]) -> tuple[int | None, int | None]:
    line_start = entry.get("line_start")
    line_end = entry.get("line_end")
    lines = entry.get("lines")
    if line_start is None and isinstance(lines, list) and lines:
        int_lines = sorted(int(x) for x in lines if isinstance(x, int))
        if int_lines:
            line_start = int_lines[0]
            line_end = int_lines[-1]
    elif line_start is not None and line_end is None:
        line_end = int(line_start)
    return (
        int(line_start) if line_start is not None else None,
        int(line_end) if line_end is not None else None,
    )


def _resolve_target_path(raw_path: str, manifest_parent: Path, base_dir: Path | None) -> str:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return str(candidate)
    anchor = base_dir if base_dir is not None else manifest_parent
    return str((anchor / candidate).resolve())


def _read_manifest_entries(manifest_path: Path) -> tuple[list[dict[str, Any]], str]:
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return raw, "1.0"
    if isinstance(raw, dict):
        version = str(raw.get("version", "1.0"))
        entries = raw.get("cases") or raw.get("challenges") or raw.get("items") or []
        if not isinstance(entries, list):
            raise ValueError(f"Expected list of cases in manifest: {manifest_path}")
        return entries, version
    raise ValueError(f"Unsupported JSON manifest root in {manifest_path}")


def _build_ground_truth_list(
    case_id: str,
    default_file: str,
    vulns: list[dict[str, Any]],
) -> list[GroundTruthBug]:
    bugs: list[GroundTruthBug] = []
    for idx, vuln in enumerate(vulns, start=1):
        raw_cat = str(
            vuln.get("category")
            or vuln.get("vulnerability_type")
            or vuln.get("type")
            or "logic_error"
        )
        line_start, line_end = _extract_line_bounds(vuln)
        bugs.append(
            GroundTruthBug(
                bug_id=str(vuln.get("bug_id") or f"{case_id}_bug_{idx}"),
                vulnerability_type=normalize_category(raw_cat),
                raw_category=raw_cat,
                file=str(vuln.get("file") or default_file),
                contract=vuln.get("contract"),
                function=vuln.get("function"),
                line_start=line_start,
                line_end=line_end,
                severity=_parse_severity(vuln.get("severity")),
                description=str(vuln.get("description") or ""),
            )
        )
    return bugs


def load_smartbugs_curated(
    manifest_path: Path | str,
    *,
    base_dir: Path | str | None = None,
) -> BenchmarkDataset:
    """Load SmartBugs-curated `vulnerabilities.json` manifest into `BenchmarkDataset`."""
    path = Path(manifest_path).resolve()
    base = Path(base_dir).resolve() if base_dir is not None else None
    entries, version = _read_manifest_entries(path)

    cases: list[BenchmarkCase] = []
    for idx, item in enumerate(entries, start=1):
        raw_rel_path = str(item.get("path") or item.get("target_path") or item.get("name"))
        name = str(item.get("name") or Path(raw_rel_path).stem)
        case_id = str(item.get("case_id") or f"sb_{idx:03d}_{name}")
        resolved_target = _resolve_target_path(raw_rel_path, path.parent, base)
        default_file = Path(raw_rel_path).name
        vulns = item.get("vulnerabilities") or item.get("ground_truth") or []
        pragma = item.get("pragma") or item.get("solc_version") or "unknown"
        cases.append(
            BenchmarkCase(
                case_id=case_id,
                suite=BenchmarkSuite.SMARTBUGS_CURATED,
                name=name,
                target_path=resolved_target,
                solc_version=str(pragma),
                ground_truth=_build_ground_truth_list(case_id, default_file, vulns),
                metadata={
                    "source": item.get("source"),
                    "raw_path": raw_rel_path,
                },
            )
        )

    return BenchmarkDataset(
        suite=BenchmarkSuite.SMARTBUGS_CURATED,
        cases=cases,
        version=version,
    )


def load_damn_vulnerable_defi(
    manifest_path: Path | str,
    *,
    base_dir: Path | str | None = None,
) -> BenchmarkDataset:
    """Load Damn Vulnerable DeFi challenge manifest into `BenchmarkDataset`."""
    path = Path(manifest_path).resolve()
    base = Path(base_dir).resolve() if base_dir is not None else None
    entries, version = _read_manifest_entries(path)

    cases: list[BenchmarkCase] = []
    for idx, item in enumerate(entries, start=1):
        name = str(item.get("name") or item.get("challenge") or f"challenge_{idx}")
        raw_path = str(item.get("target_path") or item.get("path") or name)
        case_id = str(item.get("case_id") or f"dvd_{idx:02d}_{name}")
        resolved_target = _resolve_target_path(raw_path, path.parent, base)
        vulns = item.get("ground_truth") or item.get("vulnerabilities") or []
        default_file = str(item.get("main_file") or f"{name}.sol")
        cases.append(
            BenchmarkCase(
                case_id=case_id,
                suite=BenchmarkSuite.DAMN_VULNERABLE_DEFI,
                name=name,
                target_path=resolved_target,
                solc_version=str(item.get("solc_version") or "^0.8.0"),
                ground_truth=_build_ground_truth_list(case_id, default_file, vulns),
                metadata=dict(item.get("metadata") or {}),
            )
        )

    return BenchmarkDataset(
        suite=BenchmarkSuite.DAMN_VULNERABLE_DEFI,
        cases=cases,
        version=version,
    )


def load_public_audit_manifest(
    manifest_path: Path | str,
    *,
    base_dir: Path | str | None = None,
) -> BenchmarkDataset:
    """Load public audit benchmark cases from a JSON manifest."""
    path = Path(manifest_path).resolve()
    base = Path(base_dir).resolve() if base_dir is not None else None
    entries, version = _read_manifest_entries(path)

    cases: list[BenchmarkCase] = []
    for idx, item in enumerate(entries, start=1):
        name = str(item.get("name") or item.get("case_id") or f"audit_{idx}")
        case_id = str(item.get("case_id") or f"pub_{idx:03d}_{name}")
        raw_path = str(item.get("target_path") or item.get("path") or name)
        resolved_target = _resolve_target_path(raw_path, path.parent, base)
        vulns = item.get("ground_truth") or item.get("vulnerabilities") or []
        default_file = str(item.get("main_file") or Path(raw_path).name)
        cases.append(
            BenchmarkCase(
                case_id=case_id,
                suite=BenchmarkSuite.PUBLIC_AUDIT,
                name=name,
                target_path=resolved_target,
                solc_version=str(item.get("solc_version") or "unknown"),
                ground_truth=_build_ground_truth_list(case_id, default_file, vulns),
                metadata=dict(item.get("metadata") or {}),
            )
        )

    return BenchmarkDataset(
        suite=BenchmarkSuite.PUBLIC_AUDIT,
        cases=cases,
        version=version,
    )


def load_dataset(
    suite: BenchmarkSuite | str,
    manifest_path: Path | str,
    *,
    base_dir: Path | str | None = None,
) -> BenchmarkDataset:
    """Dispatch loader by `BenchmarkSuite`."""
    resolved_suite = BenchmarkSuite(suite)
    if resolved_suite == BenchmarkSuite.SMARTBUGS_CURATED:
        return load_smartbugs_curated(manifest_path, base_dir=base_dir)
    if resolved_suite == BenchmarkSuite.DAMN_VULNERABLE_DEFI:
        return load_damn_vulnerable_defi(manifest_path, base_dir=base_dir)
    return load_public_audit_manifest(manifest_path, base_dir=base_dir)
