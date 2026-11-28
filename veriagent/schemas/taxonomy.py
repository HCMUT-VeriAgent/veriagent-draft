"""Fixed vulnerability taxonomy and deterministic severity matrix (ADR D11)."""

from __future__ import annotations

from enum import StrEnum


class VulnerabilityType(StrEnum):
    REENTRANCY = "REENTRANCY"
    ACCESS_CONTROL = "ACCESS_CONTROL"
    ARITHMETIC = "ARITHMETIC"
    UNCHECKED_LOW_LEVEL_CALL = "UNCHECKED_LOW_LEVEL_CALL"
    ORACLE_MANIPULATION = "ORACLE_MANIPULATION"
    FLASH_LOAN = "FLASH_LOAN"
    DENIAL_OF_SERVICE = "DENIAL_OF_SERVICE"
    FRONT_RUNNING = "FRONT_RUNNING"
    BAD_RANDOMNESS = "BAD_RANDOMNESS"
    TIME_MANIPULATION = "TIME_MANIPULATION"
    SHORT_ADDRESS = "SHORT_ADDRESS"
    SIGNATURE_REPLAY = "SIGNATURE_REPLAY"
    PROXY_STORAGE_COLLISION = "PROXY_STORAGE_COLLISION"
    PRECISION_LOSS = "PRECISION_LOSS"
    LOGIC_ERROR = "LOGIC_ERROR"


VULNERABILITY_STANDARD_MAP: dict[VulnerabilityType, list[str]] = {
    VulnerabilityType.REENTRANCY: ["SWC-107", "OWASP-SC01", "DASP-1"],
    VulnerabilityType.ACCESS_CONTROL: ["SWC-105", "SWC-106", "OWASP-SC02", "DASP-2"],
    VulnerabilityType.ARITHMETIC: ["SWC-101", "OWASP-SC03", "DASP-3"],
    VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL: ["SWC-104", "OWASP-SC06", "DASP-4"],
    VulnerabilityType.ORACLE_MANIPULATION: ["OWASP-SC02-ORACLE", "DASP-8"],
    VulnerabilityType.FLASH_LOAN: ["OWASP-SC07", "DASP-8"],
    VulnerabilityType.DENIAL_OF_SERVICE: ["SWC-113", "SWC-128", "OWASP-SC05", "DASP-5"],
    VulnerabilityType.FRONT_RUNNING: ["SWC-114", "OWASP-SC09", "DASP-7"],
    VulnerabilityType.BAD_RANDOMNESS: ["SWC-120", "OWASP-SC08", "DASP-6"],
    VulnerabilityType.TIME_MANIPULATION: ["SWC-116", "DASP-8"],
    VulnerabilityType.SHORT_ADDRESS: ["SWC-135", "DASP-9"],
    VulnerabilityType.SIGNATURE_REPLAY: ["SWC-121", "SWC-122", "OWASP-SC04"],
    VulnerabilityType.PROXY_STORAGE_COLLISION: ["SWC-124", "OWASP-SC10"],
    VulnerabilityType.PRECISION_LOSS: ["SWC-101", "OWASP-SC03"],
    VulnerabilityType.LOGIC_ERROR: ["OWASP-SC04", "DASP-10"],
}


class Impact(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Likelihood(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


_SEVERITY_MATRIX: dict[tuple[Impact, Likelihood], Severity] = {
    (Impact.HIGH, Likelihood.HIGH): Severity.CRITICAL,
    (Impact.HIGH, Likelihood.MEDIUM): Severity.HIGH,
    (Impact.HIGH, Likelihood.LOW): Severity.MEDIUM,
    (Impact.MEDIUM, Likelihood.HIGH): Severity.HIGH,
    (Impact.MEDIUM, Likelihood.MEDIUM): Severity.MEDIUM,
    (Impact.MEDIUM, Likelihood.LOW): Severity.LOW,
    (Impact.LOW, Likelihood.HIGH): Severity.MEDIUM,
    (Impact.LOW, Likelihood.MEDIUM): Severity.LOW,
    (Impact.LOW, Likelihood.LOW): Severity.INFORMATIONAL,
}


def compute_severity(impact: Impact, likelihood: Likelihood) -> Severity:
    """Compute severity deterministically from Impact x Likelihood matrix."""
    return _SEVERITY_MATRIX[(impact, likelihood)]


def standard_ids_for(vuln_type: VulnerabilityType) -> list[str]:
    """Return industry standard identifiers (SWC/OWASP/DASP10) for a vulnerability type."""
    return list(VULNERABILITY_STANDARD_MAP[vuln_type])
