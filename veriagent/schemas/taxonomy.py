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

VULNERABILITY_DEFAULT_RISK: dict[VulnerabilityType, tuple[Impact, Likelihood]] = {
    VulnerabilityType.REENTRANCY: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.ACCESS_CONTROL: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.ARITHMETIC: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.ORACLE_MANIPULATION: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.FLASH_LOAN: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.SIGNATURE_REPLAY: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.PROXY_STORAGE_COLLISION: (Impact.HIGH, Likelihood.HIGH),
    VulnerabilityType.LOGIC_ERROR: (Impact.HIGH, Likelihood.MEDIUM),
    VulnerabilityType.BAD_RANDOMNESS: (Impact.HIGH, Likelihood.MEDIUM),
    VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL: (Impact.MEDIUM, Likelihood.HIGH),
    VulnerabilityType.DENIAL_OF_SERVICE: (Impact.MEDIUM, Likelihood.HIGH),
    VulnerabilityType.FRONT_RUNNING: (Impact.MEDIUM, Likelihood.MEDIUM),
    VulnerabilityType.PRECISION_LOSS: (Impact.MEDIUM, Likelihood.MEDIUM),
    VulnerabilityType.TIME_MANIPULATION: (Impact.MEDIUM, Likelihood.LOW),
    VulnerabilityType.SHORT_ADDRESS: (Impact.LOW, Likelihood.LOW),
}

VULNERABILITY_RECOMMENDATION_MAP: dict[VulnerabilityType, str] = {
    VulnerabilityType.REENTRANCY: (
        "Follow the Checks-Effects-Interactions (CEI) pattern by updating state variables before "
        "making external calls, and protect state-changing entry points with OpenZeppelin "
        "`ReentrancyGuard` (`nonReentrant`)."
    ),
    VulnerabilityType.ACCESS_CONTROL: (
        "Enforce explicit caller authorization (`onlyOwner` / `AccessControl` role checks) on "
        "privileged state transitions, avoid `tx.origin` for authentication, and guard upgradeable "
        "initializers with `initializer` and `_disableInitializers()`."
    ),
    VulnerabilityType.ARITHMETIC: (
        "Upgrade to Solidity >=0.8.0 checked arithmetic (or SafeMath on <0.8.0), avoid `unchecked` "
        "blocks on user-controlled operands, and validate bounds before unsafe integer downcasts."
    ),
    VulnerabilityType.UNCHECKED_LOW_LEVEL_CALL: (
        "Explicitly check the boolean return value of every low-level `.call`/`.send` "
        '(`(bool ok, ) = target.call{...}(...); require(ok, "Call failed");`) or use '
        "OpenZeppelin `Address.sendValue` / `SafeERC20` so failed transfers revert state updates."
    ),
    VulnerabilityType.ORACLE_MANIPULATION: (
        "Avoid spot AMM reserve ratios as price oracles; use manipulation-resistant TWAP oracles "
        "or decentralized feeds (e.g., Chainlink) with staleness, sequencer, and bounds checks."
    ),
    VulnerabilityType.FLASH_LOAN: (
        "Eliminate single-transaction balance/price dependency, enforce multi-block checkpoints "
        "or TWAPs for governance/valuation, and verify accounting invariants across callbacks."
    ),
    VulnerabilityType.DENIAL_OF_SERVICE: (
        "Prefer pull-over-push payment patterns, bound loop iterations or support pagination, and "
        "isolate untrusted external call reverts so one failing recipient cannot block other users."
    ),
    VulnerabilityType.FRONT_RUNNING: (
        "Add user-specified slippage (`minAmountOut`), deadline parameters, or commit-reveal "
        "schemes so mempool observers cannot profitably reorder or sandwich user transactions."
    ),
    VulnerabilityType.BAD_RANDOMNESS: (
        "Do not derive randomness from predictable block attributes (`block.timestamp`, "
        "`blockhash`, `prevrandao`); use verifiable off-chain randomness (e.g., Chainlink VRF)."
    ),
    VulnerabilityType.TIME_MANIPULATION: (
        "Avoid relying on exact `block.timestamp` equality or sub-minute windows for critical "
        "logic; use coarse time tolerances or block-height intervals where appropriate."
    ),
    VulnerabilityType.SHORT_ADDRESS: (
        "Compile with Solidity >=0.5.0 ABI strict decoding and validate calldata/parameter lengths "
        "explicitly before decoding external inputs."
    ),
    VulnerabilityType.SIGNATURE_REPLAY: (
        "Sign EIP-712 structured hashes bound to `block.chainid`, `address(this)`, a per-signer "
        "monotonic nonce, and an expiration deadline, and reject malleable signatures via ECDSA."
    ),
    VulnerabilityType.PROXY_STORAGE_COLLISION: (
        "Adopt EIP-1967 unstructured storage slots or ERC-7201 namespaced storage, preserve "
        "append-only storage variable layouts across upgrades, and include storage gaps."
    ),
    VulnerabilityType.PRECISION_LOSS: (
        "Perform multiplication before division, scale intermediate values with fixed-point "
        "precision (e.g., 1e18), and round explicitly in favor of protocol solvency."
    ),
    VulnerabilityType.LOGIC_ERROR: (
        "Enforce explicit state-machine preconditions and accounting invariants on all state "
        "transitions, and add unit/invariant tests covering adversarial edge cases."
    ),
}

_DOWNGRADE_LIKELIHOOD: dict[Likelihood, Likelihood] = {
    Likelihood.HIGH: Likelihood.MEDIUM,
    Likelihood.MEDIUM: Likelihood.LOW,
    Likelihood.LOW: Likelihood.LOW,
}


def compute_severity(impact: Impact, likelihood: Likelihood) -> Severity:
    """Compute severity deterministically from Impact x Likelihood matrix."""
    return _SEVERITY_MATRIX[(impact, likelihood)]


def assess_impact_likelihood(
    vuln_type: VulnerabilityType,
    *,
    confirmed: bool = True,
    verification_level: str | None = None,
) -> tuple[Impact, Likelihood]:
    """Derive deterministic `(Impact, Likelihood)` from taxonomy and verification confidence."""
    impact, likelihood = VULNERABILITY_DEFAULT_RISK[vuln_type]
    if not confirmed:
        likelihood = _DOWNGRADE_LIKELIHOOD[likelihood]
    elif verification_level == "L2" and likelihood == Likelihood.HIGH:
        likelihood = Likelihood.MEDIUM
    return impact, likelihood


def recommendation_for(
    vuln_type: VulnerabilityType,
    *,
    file: str | None = None,
    function: str | None = None,
) -> str:
    """Return concrete SWC/OWASP remediation guidance tailored to `vuln_type` and location."""
    guidance = VULNERABILITY_RECOMMENDATION_MAP[vuln_type]
    if file:
        target = f"{file} ({function})" if function else file
        return f"At {target}: {guidance}"
    return guidance


def standard_ids_for(vuln_type: VulnerabilityType) -> list[str]:
    """Return industry standard identifiers (SWC/OWASP/DASP10) for a vulnerability type."""
    return list(VULNERABILITY_STANDARD_MAP[vuln_type])
