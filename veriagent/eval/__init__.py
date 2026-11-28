"""Benchmark datasets, matching, baselines, and N >= 3 statistical evaluation (ADR D8)."""

from veriagent.eval.baselines import BaselineRunResult, ChatOnlyBaseline, ManualToolsBaseline
from veriagent.eval.datasets import (
    BenchmarkCase,
    BenchmarkDataset,
    BenchmarkSuite,
    GroundTruthBug,
    load_damn_vulnerable_defi,
    load_dataset,
    load_public_audit_manifest,
    load_smartbugs_curated,
    normalize_category,
)
from veriagent.eval.matcher import (
    MatchGranularity,
    MatchPair,
    MatchResult,
    PredictedFinding,
    match_findings,
)
from veriagent.eval.metrics import (
    AblationConfig,
    AggregatedEvalReport,
    MetricStats,
    SingleRunMetrics,
    aggregate_runs,
    compute_run_metrics,
    evaluate_baseline_results,
    evaluate_repeated,
    evaluate_session_output,
    format_comparison_markdown,
)

__all__ = [
    "AblationConfig",
    "AggregatedEvalReport",
    "BaselineRunResult",
    "BenchmarkCase",
    "BenchmarkDataset",
    "BenchmarkSuite",
    "ChatOnlyBaseline",
    "GroundTruthBug",
    "ManualToolsBaseline",
    "MatchGranularity",
    "MatchPair",
    "MatchResult",
    "MetricStats",
    "PredictedFinding",
    "SingleRunMetrics",
    "aggregate_runs",
    "compute_run_metrics",
    "evaluate_baseline_results",
    "evaluate_repeated",
    "evaluate_session_output",
    "format_comparison_markdown",
    "load_damn_vulnerable_defi",
    "load_dataset",
    "load_public_audit_manifest",
    "load_smartbugs_curated",
    "match_findings",
    "normalize_category",
]
