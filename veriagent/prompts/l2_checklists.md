# Layer L2 — Smart Contract Vulnerability Checklist (SWC / OWASP / DASP10)

Map every hypothesis to the fixed `VulnerabilityType` taxonomy:

- `REENTRANCY` (`SWC-107`, `OWASP-SC01`, `DASP-1`): External call (`call`, `send`, `transfer`, token callbacks) before state update; cross-function or read-only reentrancy; missing `nonReentrant` guard.
- `ACCESS_CONTROL` (`SWC-105`, `SWC-106`, `OWASP-SC02`, `DASP-2`): Missing `onlyOwner`/role check on fund withdrawal, mint/burn, proxy upgrade, pause, or `selfdestruct`; `tx.origin` authentication.
- `ARITHMETIC` (`SWC-101`, `OWASP-SC03`, `DASP-3`): Unchecked overflow/underflow (`< 0.8.0` or `unchecked {}`), unsafe downcasting.
- `PRECISION_LOSS` (`SWC-101`, `OWASP-SC03`): Division before multiplication, rounding favoring attacker, ERC-4626 first-depositor / share-inflation lacking virtual offset.
- `UNCHECKED_LOW_LEVEL_CALL` (`SWC-104`, `OWASP-SC06`, `DASP-4`): Ignored boolean return of `.call`, `.delegatecall`, or non-standard ERC-20 `transfer`/`approve`.
- `ORACLE_MANIPULATION` (`OWASP-SC02-ORACLE`, `DASP-8`): Spot AMM reserve pricing (`getReserves` / `balanceOf`) manipulable intra-tx; stale Chainlink feed missing `updatedAt` / `roundId` checks.
- `FLASH_LOAN` (`OWASP-SC07`, `DASP-8`): Single-transaction liquidity, governance snapshot, or collateral ratio distortion.
- `DENIAL_OF_SERVICE` (`SWC-113`, `SWC-128`, `OWASP-SC05`, `DASP-5`): Unbounded loops over dynamic arrays, unexpected revert blocking push-payments or queue processing.
- `FRONT_RUNNING` (`SWC-114`, `OWASP-SC09`, `DASP-7`): Transaction-ordering dependence, ERC-20 `approve` race, unslippage-protected swaps.
- `BAD_RANDOMNESS` (`SWC-120`, `OWASP-SC08`, `DASP-6`): Predictable on-chain entropy (`block.timestamp`, `blockhash`, `prevrandao`).
- `TIME_MANIPULATION` (`SWC-116`, `DASP-8`): Tight timestamp comparisons exploitable by validator drift.
- `SIGNATURE_REPLAY` (`SWC-121`, `SWC-122`, `OWASP-SC04`): `ecrecover` missing `nonce`, `block.chainid`, `address(this)`, deadline, `address(0)` check, or `s`-malleability.
- `PROXY_STORAGE_COLLISION` (`SWC-124`, `OWASP-SC10`): Unstructured proxy slots, uninitialized implementation contract, `delegatecall` to untrusted target.
- `SHORT_ADDRESS` (`SWC-135`, `DASP-9`) & `LOGIC_ERROR` (`OWASP-SC04`, `DASP-10`): Broken accounting invariants, fee-on-transfer mismatch, or business-state machine flaws.
