"""Unit tests for structured JSONL TraceLogger (ADR D13)."""

from pathlib import Path

from veriagent.memory.trace_logger import TraceLogger, hash_prompt


def test_trace_logger_records_llm_and_mcp_calls_and_summarizes(tmp_path: Path) -> None:
    trace_file = tmp_path / "workspaces" / "AUD-TEST" / "trace.jsonl"
    logger = TraceLogger(trace_file)

    p_hash = hash_prompt("System prompt + AuditContext")
    llm_ev = logger.log_llm_call(
        audit_id="AUD-TEST",
        phase="HYPOTHESIS",
        step_id="STP-1",
        model="claude-sonnet-4",
        temperature=0.0,
        prompt_hash=p_hash,
        input_tokens=4200,
        output_tokens=650,
        cost_usd=0.0225,
        latency_ms=1450,
    )
    assert llm_ev.temperature == 0.0

    logger.log_mcp_call(
        audit_id="AUD-TEST",
        phase="VERIFY",
        step_id="STP-2",
        server="foundry",
        tool="run_test",
        tool_version="forge Version: 1.10.1",
        args_hash="abc123",
        workspace_epoch=1,
        hypothesis_id="HYP-01",
        status="ok",
        duration_ms=152,
        resource_uri="veriagent://runs/RUN-1/forge_test_trace.json",
        sha256="deadbeef",
        cached=False,
    )
    logger.log_mcp_call(
        audit_id="AUD-TEST",
        phase="VERIFY",
        step_id="STP-3",
        server="slither",
        tool="get_ast",
        tool_version="0.1.0",
        args_hash="def456",
        workspace_epoch=1,
        hypothesis_id="HYP-01",
        status="ok",
        duration_ms=2,
        cached=True,
    )

    events = logger.read_events()
    assert len(events) == 3
    assert events[0]["event_type"] == "llm_call"
    assert events[0]["model"] == "claude-sonnet-4"
    assert events[0]["prompt_hash"] == p_hash
    assert events[1]["event_type"] == "mcp_call"
    assert events[1]["full_tool_name"] == "foundry.run_test"
    assert events[1]["resource_uri"] == "veriagent://runs/RUN-1/forge_test_trace.json"
    assert events[2]["cached"] is True

    summary = logger.summarize()
    assert summary.total_events == 3
    assert summary.llm_calls == 1
    assert summary.mcp_calls == 2
    assert summary.cached_mcp_calls == 1
    assert summary.total_input_tokens == 4200
    assert summary.total_output_tokens == 650
    assert summary.total_tokens == 4850
    assert summary.total_cost_usd == 0.0225
    assert summary.total_llm_latency_ms == 1450
    assert summary.total_mcp_duration_ms == 154
