"""1-to-1 ground-truth vulnerability matcher (function > line_range > file_contract)."""

from __future__ import annotations

from enum import StrEnum
from pathlib import PurePosixPath

from pydantic import BaseModel, Field

from veriagent.eval.datasets.schemas import GroundTruthBug
from veriagent.schemas import (
    AuditFinding,
    AuditSessionOutput,
    CodeLocation,
    HypothesisStatus,
    VerificationLevel,
    VulnerabilityType,
)


def _norm_file(raw: str) -> str:
    return PurePosixPath(raw.replace("\\", "/")).as_posix().lstrip("./").lower()


def _files_match(left: str, right: str) -> bool:
    a = _norm_file(left)
    b = _norm_file(right)
    return a == b or a.endswith(f"/{b}") or b.endswith(f"/{a}")


def _contracts_compatible(left: str | None, right: str | None) -> bool:
    if left and right:
        return left.strip().lower() == right.strip().lower()
    return True


def _norm_fn(fn_name: str | None) -> str:
    if not fn_name:
        return ""
    return fn_name.split("(")[0].strip().lower()


class PredictedFinding(BaseModel):
    """Unified finding shape produced by VeriAgent or an evaluation baseline."""

    prediction_id: str = Field(..., min_length=1)
    vulnerability_type: VulnerabilityType
    location: CodeLocation
    verification_level: VerificationLevel | None = None
    status: HypothesisStatus | None = None
    title: str = ""

    @classmethod
    def from_audit_finding(cls, finding: AuditFinding) -> PredictedFinding:
        return cls(
            prediction_id=finding.finding_id,
            vulnerability_type=finding.vulnerability_type,
            location=finding.location,
            verification_level=finding.verification_level,
            status=finding.status,
            title=finding.title,
        )

    @classmethod
    def from_session_output(
        cls,
        output: AuditSessionOutput,
        *,
        verified_only: bool = False,
    ) -> list[PredictedFinding]:
        items: list[PredictedFinding] = []
        for finding in output.findings:
            if verified_only and finding.status != HypothesisStatus.CONFIRMED:
                continue
            items.append(cls.from_audit_finding(finding))
        return items


class MatchGranularity(StrEnum):
    FUNCTION = "function"
    LINE_RANGE = "line_range"
    FILE_CONTRACT = "file_contract"


class MatchPair(BaseModel):
    ground_truth_id: str
    prediction_id: str
    granularity: MatchGranularity
    score: float
    exact_category: bool


class MatchResult(BaseModel):
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float
    matched_pairs: list[MatchPair] = Field(default_factory=list)
    unmatched_ground_truth_ids: list[str] = Field(default_factory=list)
    unmatched_prediction_ids: list[str] = Field(default_factory=list)


def _score_candidate(
    gt: GroundTruthBug,
    pred: PredictedFinding,
    *,
    line_tolerance: int,
    require_same_category: bool,
    allow_file_contract_fallback: bool,
) -> tuple[MatchGranularity, float, bool] | None:
    exact_category = gt.vulnerability_type == pred.vulnerability_type
    if require_same_category and not exact_category:
        return None

    gt_loc = gt.to_code_location()
    pred_loc = pred.location
    if not _files_match(gt_loc.file, pred_loc.file):
        return None
    if not _contracts_compatible(gt_loc.contract, pred_loc.contract):
        return None

    gt_fn = _norm_fn(gt_loc.function)
    pred_fn = _norm_fn(pred_loc.function)

    # Explicit function mismatch precludes weaker fallback matches
    if gt_fn and pred_fn and gt_fn != pred_fn:
        return None

    # Tier 1: function-level match
    if gt_fn and pred_fn and gt_fn == pred_fn:
        bonus = 0.25 if exact_category else 0.0
        if gt_loc.line_start is not None and pred_loc.line_start is not None:
            gt_end = gt_loc.line_end if gt_loc.line_end is not None else gt_loc.line_start
            pred_end = pred_loc.line_end if pred_loc.line_end is not None else pred_loc.line_start
            if not (
                pred_end < gt_loc.line_start - line_tolerance
                or pred_loc.line_start > gt_end + line_tolerance
            ):
                bonus += 0.25
        return MatchGranularity.FUNCTION, 3.0 + bonus, exact_category

    # Tier 2: line-range match within tolerance
    if gt_loc.line_start is not None and pred_loc.line_start is not None:
        gt_end = gt_loc.line_end if gt_loc.line_end is not None else gt_loc.line_start
        pred_end = pred_loc.line_end if pred_loc.line_end is not None else pred_loc.line_start
        if not (
            pred_end < gt_loc.line_start - line_tolerance
            or pred_loc.line_start > gt_end + line_tolerance
        ):
            overlap_start = max(gt_loc.line_start, pred_loc.line_start)
            overlap_end = min(gt_end, pred_end)
            overlap_bonus = max(0, overlap_end - overlap_start + 1) / max(
                gt_end - gt_loc.line_start + 1, 1
            )
            cat_bonus = 0.25 if exact_category else 0.0
            return (
                MatchGranularity.LINE_RANGE,
                2.0 + min(overlap_bonus, 0.5) + cat_bonus,
                exact_category,
            )
        # Explicit non-overlapping line ranges disagree; do not fall back to file_contract
        return None

    # Tier 3: file + contract match (for coarse baselines that lack line/function detail)
    if allow_file_contract_fallback:
        cat_bonus = 0.25 if exact_category else 0.0
        return MatchGranularity.FILE_CONTRACT, 1.0 + cat_bonus, exact_category

    return None


def match_findings(
    ground_truth: list[GroundTruthBug],
    predictions: list[PredictedFinding],
    *,
    line_tolerance: int = 5,
    require_same_category: bool = True,
    allow_file_contract_fallback: bool = True,
) -> MatchResult:
    """Perform deterministic 1-to-1 greedy matching (function > line_range > file_contract)."""
    candidates: list[tuple[float, int, int, MatchPair]] = []
    for gt_idx, gt in enumerate(ground_truth):
        for pred_idx, pred in enumerate(predictions):
            scored = _score_candidate(
                gt,
                pred,
                line_tolerance=line_tolerance,
                require_same_category=require_same_category,
                allow_file_contract_fallback=allow_file_contract_fallback,
            )
            if scored is None:
                continue
            granularity, score, exact_cat = scored
            candidates.append(
                (
                    score,
                    -gt_idx,
                    -pred_idx,
                    MatchPair(
                        ground_truth_id=gt.bug_id,
                        prediction_id=pred.prediction_id,
                        granularity=granularity,
                        score=score,
                        exact_category=exact_cat,
                    ),
                )
            )

    candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)

    used_gt: set[str] = set()
    used_pred: set[str] = set()
    matched_pairs: list[MatchPair] = []
    for _, _, _, pair in candidates:
        if pair.ground_truth_id in used_gt or pair.prediction_id in used_pred:
            continue
        used_gt.add(pair.ground_truth_id)
        used_pred.add(pair.prediction_id)
        matched_pairs.append(pair)

    unmatched_gt = [gt.bug_id for gt in ground_truth if gt.bug_id not in used_gt]
    unmatched_pred = [p.prediction_id for p in predictions if p.prediction_id not in used_pred]

    tp = len(matched_pairs)
    fp = len(unmatched_pred)
    fn = len(unmatched_gt)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return MatchResult(
        tp=tp,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        matched_pairs=matched_pairs,
        unmatched_ground_truth_ids=unmatched_gt,
        unmatched_prediction_ids=unmatched_pred,
    )
