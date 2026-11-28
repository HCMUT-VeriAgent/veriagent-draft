"""Benchmark dataset schemas and loaders for VeriAgent evaluation (ADR D8)."""

from veriagent.eval.datasets.loaders import (
    load_damn_vulnerable_defi,
    load_dataset,
    load_public_audit_manifest,
    load_smartbugs_curated,
    normalize_category,
)
from veriagent.eval.datasets.schemas import (
    BenchmarkCase,
    BenchmarkDataset,
    BenchmarkSuite,
    GroundTruthBug,
)

__all__ = [
    "BenchmarkCase",
    "BenchmarkDataset",
    "BenchmarkSuite",
    "GroundTruthBug",
    "load_damn_vulnerable_defi",
    "load_dataset",
    "load_public_audit_manifest",
    "load_smartbugs_curated",
    "normalize_category",
]
