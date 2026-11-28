"""Evaluation metrics, N >= 3 aggregation, and ablation runner utilities (ADR D8)."""

from __future__ import annotations

import statistics
from collections.abc import Awaitable, Callable

from pydantic import BaseModel, Field

from veriagent.eval.baselines.chat_only import BaselineRunResult
from veriagent.eval.datasets.schemas import BenchmarkDataset, GroundTruthBug
from veriagent.eval.matcher import MatchResult, PredictedFinding, match_findings
from veriagent.memory.trace_logger import TraceSummary
from veriagent.schemas import (
    AuditFinding,
    AuditSessionOutput,
    HypothesisStatus,
    VerificationLevel,
)


class AblationConfig(BaseModel):
    """Experimental ablation toggles aligned with ADR D8."""

    disable_coverage_gate: bool = False
    disable_poc_verification: bool = False

    def label(self) -> str:
        flags: list[str] = []
        if self.disable_coverage_gate:
            flags.append("no_coverage_gate")
        if self.disable_poc_verification:
            flags.append("no_poc_verification")
        return "+".join(flags) if flags else "full"


class SingleRunMetrics(BaseModel):
    system_name: str
    run_index: int = Field(default=0, ge=0)
    ablation: AblationConfig = Field(default_factory=AblationConfig)
    tp: int = Field(default=0, ge=0)
    fp: int = Field(default=0, ge=0)
    fn: int = Field(default=0, ge=0)
    precision: float = Field(default=0.0, ge=0.0, le=1.0)
    recall: float = Field(default=0.0, ge=0.0, le=1.0)
    f1: float = Field(default=0.0, ge=0.0, le=1.0)
    poc_pass_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    false_confirmed_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    confirmed_count: int = Field(default=0, ge=0)
    l3_count: int = Field(default=0, ge=0)
    l2_count: int = Field(default=0, ge=0)
    l1_count: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    total_tokens: int = Field(default=0, ge=0)
    duration_ms: int = Field(default=0, ge=0)


class MetricStats(BaseModel):
    mean: float
    std: float
    min: float
    max: float
    n: int

    def format_mean_std(self, decimals: int = 4) -> str:
        return f"{self.mean:.{decimals}f} ± {self.std:.{decimals}f}"


class AggregatedEvalReport(BaseModel):
    system_name: str
    n_runs: int
    ablation: AblationConfig
    precision: MetricStats
    recall: MetricStats
    f1: MetricStats
    poc_pass_rate: MetricStats
    false_confirmed_rate: MetricStats
    cost_usd: MetricStats
    total_tokens: MetricStats
    duration_ms: MetricStats
    runs: list[SingleRunMetrics] = Field(default_factory=list)


def _stats(values: list[float]) -> MetricStats:
    n = len(values)
    mean_val = statistics.mean(values)
    std_val = statistics.stdev(values) if n >= 2 else 0.0
    return MetricStats(
        mean=mean_val,
        std=std_val,
        min=min(values),
        max=max(values),
        n=n,
    )


def compute_run_metrics(
    *,
    system_name: str,
    run_index: int,
    ground_truth: list[GroundTruthBug],
    predictions: list[PredictedFinding],
    cost_usd: float = 0.0,
    total_tokens: int = 0,
    duration_ms: int = 0,
    line_tolerance: int = 5,
    allow_file_contract_fallback: bool = True,
    ablation: AblationConfig | None = None,
) -> SingleRunMetrics:
    """Compute detection, verification-rate, and cost metrics for one benchmark run."""
    cfg = ablation or AblationConfig()
    effective_predictions = list(predictions)
    if cfg.disable_poc_verification:
        effective_predictions = [
            pred.model_copy(
                update={
                    "verification_level": (
                        VerificationLevel.L2
                        if pred.verification_level == VerificationLevel.L3
                        else pred.verification_level
                    ),
                    "status": (
                        HypothesisStatus.UNVERIFIED
                        if pred.verification_level == VerificationLevel.L3
                        and pred.status == HypothesisStatus.CONFIRMED
                        else pred.status
                    ),
                }
            )
            for pred in effective_predictions
        ]

    match_res: MatchResult = match_findings(
        ground_truth,
        effective_predictions,
        line_tolerance=line_tolerance,
        allow_file_contract_fallback=allow_file_contract_fallback,
    )

    matched_pred_ids = {pair.prediction_id for pair in match_res.matched_pairs}
    confirmed_preds = [
        pred for pred in effective_predictions if pred.status == HypothesisStatus.CONFIRMED
    ]
    false_confirmed = sum(
        1 for pred in confirmed_preds if pred.prediction_id not in matched_pred_ids
    )
    false_confirmed_rate = false_confirmed / len(confirmed_preds) if confirmed_preds else 0.0

    l3_count = sum(
        1 for pred in effective_predictions if pred.verification_level == VerificationLevel.L3
    )
    l2_count = sum(
        1 for pred in effective_predictions if pred.verification_level == VerificationLevel.L2
    )
    l1_count = sum(
        1 for pred in effective_predictions if pred.verification_level == VerificationLevel.L1
    )
    poc_pass_rate = l3_count / len(effective_predictions) if effective_predictions else 0.0

    return SingleRunMetrics(
        system_name=system_name,
        run_index=run_index,
        ablation=cfg,
        tp=match_res.tp,
        fp=match_res.fp,
        fn=match_res.fn,
        precision=match_res.precision,
        recall=match_res.recall,
        f1=match_res.f1,
        poc_pass_rate=poc_pass_rate,
        false_confirmed_rate=false_confirmed_rate,
        confirmed_count=len(confirmed_preds),
        l3_count=l3_count,
        l2_count=l2_count,
        l1_count=l1_count,
        cost_usd=cost_usd,
        total_tokens=total_tokens,
        duration_ms=duration_ms,
    )


def evaluate_session_output(
    *,
    system_name: str,
    run_index: int,
    ground_truth: list[GroundTruthBug],
    session_output: AuditSessionOutput,
    trace_summary: TraceSummary | None = None,
    ablation: AblationConfig | None = None,
    verified_only: bool = False,
    line_tolerance: int = 5,
) -> SingleRunMetrics:
    """Convert an `AuditSessionOutput` (+ optional `TraceSummary`) into `SingleRunMetrics`."""
    findings: list[AuditFinding] = list(session_output.findings)
    if verified_only and not (ablation and ablation.disable_coverage_gate):
        findings = [f for f in findings if f.status == HypothesisStatus.CONFIRMED]
    preds = [PredictedFinding.from_audit_finding(f) for f in findings]

    cost_usd = (
        trace_summary.total_cost_usd
        if trace_summary
        else float(session_output.execution_summary.get("cost_usd", 0.0))
    )
    total_tokens = (
        trace_summary.total_tokens
        if trace_summary
        else int(session_output.execution_summary.get("total_tokens", 0))
    )
    duration_ms = (
        trace_summary.total_llm_latency_ms + trace_summary.total_mcp_duration_ms
        if trace_summary
        else int(session_output.execution_summary.get("duration_ms", 0))
    )

    return compute_run_metrics(
        system_name=system_name,
        run_index=run_index,
        ground_truth=ground_truth,
        predictions=preds,
        cost_usd=cost_usd,
        total_tokens=total_tokens,
        duration_ms=duration_ms,
        line_tolerance=line_tolerance,
        ablation=ablation,
    )


def evaluate_baseline_results(
    *,
    baseline_name: str,
    run_index: int,
    ground_truth: list[GroundTruthBug],
    results: list[BaselineRunResult],
    line_tolerance: int = 5,
    allow_file_contract_fallback: bool = True,
) -> SingleRunMetrics:
    """Aggregate case-level `BaselineRunResult` items across a dataset for one run."""
    all_preds: list[PredictedFinding] = []
    cost_usd = 0.0
    total_tokens = 0
    duration_ms = 0
    for item in results:
        all_preds.extend(item.predictions)
        cost_usd += item.cost_usd
        total_tokens += item.total_tokens
        duration_ms += item.duration_ms

    return compute_run_metrics(
        system_name=baseline_name,
        run_index=run_index,
        ground_truth=ground_truth,
        predictions=all_preds,
        cost_usd=cost_usd,
        total_tokens=total_tokens,
        duration_ms=duration_ms,
        line_tolerance=line_tolerance,
        allow_file_contract_fallback=allow_file_contract_fallback,
    )


def aggregate_runs(
    runs: list[SingleRunMetrics],
    *,
    min_runs: int = 3,
    enforce_min_runs: bool = True,
) -> AggregatedEvalReport:
    """Aggregate repeated runs into `mean ± std` statistics (`N >= 3` enforced by default)."""
    if enforce_min_runs and len(runs) < min_runs:
        raise ValueError(f"Evaluation requires at least {min_runs} repeated runs (got {len(runs)})")
    if not runs:
        raise ValueError("Cannot aggregate an empty list of runs")

    first = runs[0]
    return AggregatedEvalReport(
        system_name=first.system_name,
        n_runs=len(runs),
        ablation=first.ablation,
        precision=_stats([r.precision for r in runs]),
        recall=_stats([r.recall for r in runs]),
        f1=_stats([r.f1 for r in runs]),
        poc_pass_rate=_stats([r.poc_pass_rate for r in runs]),
        false_confirmed_rate=_stats([r.false_confirmed_rate for r in runs]),
        cost_usd=_stats([r.cost_usd for r in runs]),
        total_tokens=_stats([float(r.total_tokens) for r in runs]),
        duration_ms=_stats([float(r.duration_ms) for r in runs]),
        runs=list(runs),
    )


async def evaluate_repeated(
    *,
    system_name: str,
    dataset: BenchmarkDataset,
    runner: Callable[[BenchmarkDataset, int], Awaitable[SingleRunMetrics]],
    n_runs: int = 3,
    min_runs: int = 3,
) -> AggregatedEvalReport:
    """Execute an async benchmark runner `n_runs` times (`N >= 3`) and aggregate metrics."""
    if n_runs < min_runs:
        raise ValueError(f"n_runs ({n_runs}) must be >= min_runs ({min_runs})")
    run_metrics: list[SingleRunMetrics] = []
    for run_idx in range(n_runs):
        metrics = await runner(dataset, run_idx)
        run_metrics.append(metrics)
    return aggregate_runs(run_metrics, min_runs=min_runs, enforce_min_runs=True)


def format_comparison_markdown(reports: list[AggregatedEvalReport]) -> str:
    """Render a side-by-side Markdown evaluation table (`mean ± std`)."""
    lines = [
        "| System | Ablation | N | Precision | Recall | F1 | PoC Pass Rate | "
        "False Confirmed | Cost (USD) | Tokens | Duration (ms) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for rep in reports:
        lines.append(
            f"| `{rep.system_name}` | `{rep.ablation.label()}` | {rep.n_runs} | "
            f"{rep.precision.format_mean_std(3)} | {rep.recall.format_mean_std(3)} | "
            f"{rep.f1.format_mean_std(3)} | {rep.poc_pass_rate.format_mean_std(3)} | "
            f"{rep.false_confirmed_rate.format_mean_std(3)} | "
            f"${rep.cost_usd.format_mean_std(4)} | {rep.total_tokens.format_mean_std(1)} | "
            f"{rep.duration_ms.format_mean_std(1)} |"
        )
    return "\n".join(lines) + "\n"
