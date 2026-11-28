"""Deterministic Markdown and JSON audit report generator (`IAuditReport`, ADR D3/D8/D10)."""

from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from veriagent.memory.trace_logger import TraceLogger, TraceSummary
from veriagent.schemas import (
    AuditFinding,
    AuditSessionOutput,
    Evidence,
    HypothesisStatus,
    Severity,
    VerificationLevel,
)

_SEVERITY_ORDER: dict[Severity | None, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
    None: 5,
}

_LEVEL_ORDER: dict[VerificationLevel, int] = {
    VerificationLevel.L3: 0,
    VerificationLevel.L2: 1,
    VerificationLevel.L1: 2,
}

_FORMAT_ALIASES: dict[str, str] = {
    "md": "markdown",
    "markdown": "markdown",
    "json": "json",
}


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _format_location(loc: Any) -> str:
    parts = [loc.file]
    if loc.contract:
        parts.append(loc.contract)
    if loc.function:
        parts.append(f"{loc.function}()")
    location_str = "::".join(parts)
    if loc.line_start is not None:
        if loc.line_end is not None and loc.line_end != loc.line_start:
            location_str = f"{location_str}:{loc.line_start}-{loc.line_end}"
        else:
            location_str = f"{location_str}:{loc.line_start}"
    return location_str


class ReportGenerator:
    """Implements `IAuditReport` to render atomic Markdown and JSON audit reports."""

    def __init__(
        self,
        output_dir: Path | str | None = None,
        trace_path: Path | str | None = None,
    ) -> None:
        self._output_dir = Path(output_dir).resolve() if output_dir is not None else None
        self._trace_path = Path(trace_path).resolve() if trace_path is not None else None

    def generate_report(
        self,
        session_output: AuditSessionOutput,
        formats: list[str],
    ) -> dict[str, Path]:
        """Generate audit reports in requested formats (`markdown`, `json`)."""
        normalized_formats = self._normalize_formats(formats)
        target_dir = self._resolve_output_dir(session_output)
        target_dir.mkdir(parents=True, exist_ok=True)

        trace_path, trace_summary, trace_available = self._load_trace_summary(session_output)
        payload = self._build_payload(
            session_output=session_output,
            trace_path=trace_path,
            trace_summary=trace_summary,
            trace_available=trace_available,
        )

        outputs: dict[str, Path] = {}
        for fmt in normalized_formats:
            if fmt == "json":
                out_path = target_dir / f"{session_output.audit_id}_report.json"
                _atomic_write_text(out_path, json.dumps(payload, indent=2, default=str) + "\n")
                outputs["json"] = out_path
            elif fmt == "markdown":
                out_path = target_dir / f"{session_output.audit_id}_report.md"
                _atomic_write_text(out_path, self._render_markdown(payload))
                outputs["markdown"] = out_path
        return outputs

    def _normalize_formats(self, formats: list[str]) -> list[str]:
        if not formats:
            raise ValueError("At least one report format must be specified")
        normalized: list[str] = []
        for raw in formats:
            key = raw.strip().lower()
            canonical = _FORMAT_ALIASES.get(key)
            if canonical is None:
                raise ValueError(f"Unsupported report format: '{raw}'")
            if canonical not in normalized:
                normalized.append(canonical)
        return normalized

    def _resolve_output_dir(self, session_output: AuditSessionOutput) -> Path:
        if self._output_dir is not None:
            return self._output_dir
        workspace_dir = session_output.execution_summary.get("workspace_dir")
        if isinstance(workspace_dir, str) and workspace_dir.strip():
            return Path(workspace_dir).resolve() / "reports"
        return (Path(".veriagent") / "reports" / session_output.audit_id).resolve()

    def _load_trace_summary(
        self,
        session_output: AuditSessionOutput,
    ) -> tuple[Path | None, TraceSummary, bool]:
        candidate = self._trace_path
        if candidate is None:
            raw_trace = session_output.execution_summary.get("trace_path")
            if isinstance(raw_trace, str) and raw_trace.strip():
                candidate = Path(raw_trace).resolve()
            else:
                workspace_dir = session_output.execution_summary.get("workspace_dir")
                if isinstance(workspace_dir, str) and workspace_dir.strip():
                    candidate = Path(workspace_dir).resolve() / "trace.jsonl"

        if candidate is not None and candidate.is_file():
            summary = TraceLogger(candidate).summarize()
            return candidate, summary, True

        return candidate, TraceSummary(), False

    def _build_payload(
        self,
        *,
        session_output: AuditSessionOutput,
        trace_path: Path | None,
        trace_summary: TraceSummary,
        trace_available: bool,
    ) -> dict[str, Any]:
        evidence_by_id: dict[str, Evidence] = {
            ev.evidence_id: ev for ev in session_output.evidence_records
        }
        sorted_findings = sorted(
            session_output.findings,
            key=lambda item: (
                _SEVERITY_ORDER.get(item.severity, 5),
                _LEVEL_ORDER.get(item.verification_level, 9),
                item.finding_id,
            ),
        )

        severity_counts: Counter[str] = Counter()
        level_counts: Counter[str] = Counter()
        status_counts: Counter[str] = Counter()
        referenced_evidence_ids: set[str] = set()
        finding_entries: list[dict[str, Any]] = []

        for finding in sorted_findings:
            sev_key = finding.severity.value if finding.severity is not None else "UNKNOWN"
            severity_counts[sev_key] += 1
            level_counts[finding.verification_level.value] += 1
            status_counts[finding.status.value] += 1

            linked_evidence: list[dict[str, Any]] = []
            missing_evidence_ids: list[str] = []
            for ev_id in finding.evidence_ids:
                referenced_evidence_ids.add(ev_id)
                ev = evidence_by_id.get(ev_id)
                if ev is None:
                    missing_evidence_ids.append(ev_id)
                    continue
                linked_evidence.append(ev.model_dump(mode="json"))

            entry = finding.model_dump(mode="json")
            entry["location_formatted"] = _format_location(finding.location)
            entry["linked_evidence"] = linked_evidence
            entry["missing_evidence_ids"] = missing_evidence_ids
            finding_entries.append(entry)

        unlinked_evidence = [
            ev.model_dump(mode="json")
            for ev in session_output.evidence_records
            if ev.evidence_id not in referenced_evidence_ids
        ]

        return {
            "schema_version": "1.0",
            "audit_id": session_output.audit_id,
            "status": session_output.status.value,
            "termination_reason": session_output.termination_reason,
            "generated_at": datetime.now(UTC).isoformat(),
            "summary": {
                "total_findings": len(sorted_findings),
                "confirmed_findings": status_counts.get(HypothesisStatus.CONFIRMED.value, 0),
                "unverified_findings": status_counts.get(HypothesisStatus.UNVERIFIED.value, 0),
                "by_severity": {sev.value: severity_counts.get(sev.value, 0) for sev in Severity},
                "by_verification_level": {
                    lvl.value: level_counts.get(lvl.value, 0) for lvl in VerificationLevel
                },
                "total_evidence_records": len(session_output.evidence_records),
            },
            "telemetry": {
                "trace_available": trace_available,
                "trace_path": str(trace_path) if trace_path is not None else None,
                **trace_summary.model_dump(mode="json"),
            },
            "findings": finding_entries,
            "unlinked_evidence": unlinked_evidence,
            "execution_summary": dict(session_output.execution_summary),
        }

    def _render_markdown(self, payload: dict[str, Any]) -> str:
        summary = payload["summary"]
        telemetry = payload["telemetry"]
        lines: list[str] = [
            f"# VeriAgent Security Audit Report — `{payload['audit_id']}`",
            "",
            f"- **Session Status:** `{payload['status']}`",
            f"- **Termination Reason:** `{payload['termination_reason']}`",
            f"- **Generated At:** `{payload['generated_at']}`",
            f"- **Total Findings:** {summary['total_findings']} "
            f"(Confirmed: {summary['confirmed_findings']}, "
            f"Unverified: {summary['unverified_findings']})",
            "",
            "## Verification Levels & Severity Summary",
            "",
            "| Verification Level | Count |",
            "| --- | ---: |",
        ]
        for lvl in (VerificationLevel.L3, VerificationLevel.L2, VerificationLevel.L1):
            lines.append(f"| `{lvl.value}` | {summary['by_verification_level'][lvl.value]} |")

        lines.extend(
            [
                "",
                "| Severity | Count |",
                "| --- | ---: |",
            ]
        )
        for sev in Severity:
            lines.append(f"| `{sev.value}` | {summary['by_severity'][sev.value]} |")

        lines.extend(
            [
                "",
                "## Findings",
                "",
            ]
        )

        findings: list[dict[str, Any]] = payload["findings"]
        if not findings:
            lines.append("No confirmed or unverified findings recorded in this session.")
            lines.append("")
        else:
            for idx, item in enumerate(findings, start=1):
                lines.extend(self._render_finding_markdown(idx, item))

        lines.extend(
            [
                "## Telemetry & Cost (`trace.jsonl`)",
                "",
                f"- **Trace Available:** `{telemetry['trace_available']}`",
                f"- **Trace Path:** `{telemetry['trace_path'] or 'N/A'}`",
                f"- **LLM Calls:** {telemetry['llm_calls']}",
                f"- **MCP Calls:** {telemetry['mcp_calls']} "
                f"(Cached: {telemetry['cached_mcp_calls']})",
                f"- **Tokens:** {telemetry['total_tokens']} "
                f"(Input: {telemetry['total_input_tokens']}, "
                f"Output: {telemetry['total_output_tokens']})",
                f"- **Total Cost (USD):** `${telemetry['total_cost_usd']:.6f}`",
                f"- **LLM Latency (ms):** {telemetry['total_llm_latency_ms']}",
                f"- **MCP Duration (ms):** {telemetry['total_mcp_duration_ms']}",
                "",
            ]
        )
        return "\n".join(lines)

    def _render_finding_markdown(self, index: int, item: dict[str, Any]) -> list[str]:
        standards = ", ".join(item["standard_ids"]) if item["standard_ids"] else "N/A"
        lines = [
            f"### {index}. [{item['severity']}] {item['title']} (`{item['finding_id']}`)",
            "",
            f"- **Hypothesis ID:** `{item['hypothesis_id']}`",
            f"- **Vulnerability Type:** `{item['vulnerability_type']}` ({standards})",
            f"- **Status:** `{item['status']}`",
            f"- **Verification Level:** `{item['verification_level']}`",
            f"- **Impact / Likelihood:** `{item['impact']}` x `{item['likelihood']}`",
            f"- **Location:** `{item['location_formatted']}`",
            "",
            "**Description:**",
            "",
            item["description"],
            "",
            "**Recommendation:**",
            "",
            item["recommendation"],
            "",
        ]
        if item["limitations"]:
            lines.append("**Limitations:**")
            lines.append("")
            for note in item["limitations"]:
                lines.append(f"- {note}")
            lines.append("")

        lines.extend(
            [
                "**Evidence Cross-Check:**",
                "",
                "| Evidence ID | Type | Source Tool | Run ID | Resource URI | SHA-256 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for ev in item["linked_evidence"]:
            uri = ev.get("resource_uri") or "inline"
            digest = ev.get("sha256") or "-"
            lines.append(
                f"| `{ev['evidence_id']}` | `{ev['evidence_type']}` | `{ev['source_tool']}` "
                f"| `{ev['run_id']}` | `{uri}` | `{digest}` |"
            )
        for missing_id in item["missing_evidence_ids"]:
            lines.append(f"| `{missing_id}` | `MISSING` | `-` | `-` | `unresolved` | `-` |")
        lines.append("")
        return lines


__all__ = ["AuditFinding", "ReportGenerator"]
