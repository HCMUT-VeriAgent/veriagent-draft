"""CLI entrypoint for VeriAgent (`veriagent audit ...`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

from veriagent.cli.mode_controller import ModeController
from veriagent.cli.policies import AutonomousPolicy, ReplApprovalPolicy
from veriagent.cli.workspace import prepare_isolated_workspace, save_project_build_cache
from veriagent.core.agent_loop import AgentLoop
from veriagent.core.context_manager import ContextManager
from veriagent.core.coverage_gate import CoverageGate
from veriagent.core.mcp_hub import McpClientHub
from veriagent.core.orchestrator import Orchestrator
from veriagent.core.planner import Planner
from veriagent.core.verdict_engine import VerdictEngine
from veriagent.llm.client import LLMClient, LlmConfig, LlmProviderFormat
from veriagent.memory.project_store import DEFAULT_STORE_PATH, ProjectStore
from veriagent.memory.trace_logger import TraceLogger
from veriagent.report.generator import ReportGenerator
from veriagent.schemas import (
    AuditPhase,
    AuditTaskRequest,
    BudgetConfig,
    ContractContext,
    OperationMode,
)

# Approximate USD per 1M tokens (input, output) for cost tracking & --max-cost enforcement.
# Override via VERIAGENT_INPUT_COST_PER_1M_USD / VERIAGENT_OUTPUT_COST_PER_1M_USD or CLI flags.
MODEL_PRICING_PER_1M_USD: tuple[tuple[str, tuple[float, float]], ...] = (
    ("gpt-4o-mini", (0.15, 0.60)),
    ("gpt-4o", (2.50, 10.00)),
    ("gpt-4.1-mini", (0.40, 1.60)),
    ("gpt-4.1", (2.00, 8.00)),
    ("gpt-5", (1.25, 10.00)),
    ("gpt-6", (2.00, 8.00)),
    ("claude-3-5-haiku", (0.80, 4.00)),
    ("claude-3-5-sonnet", (3.00, 15.00)),
    ("claude-3-7-sonnet", (3.00, 15.00)),
    ("claude-sonnet-4", (3.00, 15.00)),
    ("claude-opus-4", (15.00, 75.00)),
    ("gemini-2.5-flash", (0.15, 0.60)),
    ("gemini-2.5-pro", (1.25, 10.00)),
    ("gemini-3-flash", (0.15, 0.60)),
    ("gemini-3.6-flash", (0.15, 0.60)),
)


def load_dotenv_file(dotenv_path: Path | str | None = None) -> bool:
    """Load `.env` into `os.environ` without overriding already-set shell variables."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return False

    if dotenv_path is not None:
        return bool(load_dotenv(dotenv_path=Path(dotenv_path), override=False))
    return bool(load_dotenv(override=False))


def resolve_model_pricing(
    model_id: str,
    *,
    input_cost_override: float | None = None,
    output_cost_override: float | None = None,
) -> tuple[float, float]:
    """Resolve `(input_cost_per_1m_usd, output_cost_per_1m_usd)` from CLI/env/table."""
    default_in, default_out = 0.0, 0.0
    lower_model = model_id.strip().lower()
    for prefix, rates in MODEL_PRICING_PER_1M_USD:
        if lower_model == prefix or lower_model.startswith(prefix):
            default_in, default_out = rates
            break

    env_in = os.environ.get("VERIAGENT_INPUT_COST_PER_1M_USD")
    env_out = os.environ.get("VERIAGENT_OUTPUT_COST_PER_1M_USD")

    in_cost = (
        input_cost_override
        if input_cost_override is not None
        else (float(env_in) if env_in is not None and env_in.strip() else default_in)
    )
    out_cost = (
        output_cost_override
        if output_cost_override is not None
        else (float(env_out) if env_out is not None and env_out.strip() else default_out)
    )
    return max(in_cost, 0.0), max(out_cost, 0.0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veriagent",
        description="VeriAgent — Evidence-first Agentic Smart Contract Security Audit Assistant",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    audit = sub.add_parser("audit", help="Run a smart contract security audit")
    audit.add_argument("target", help="Path to a .sol file or Foundry project root")
    audit.add_argument(
        "--mode",
        choices=["autonomous", "repl"],
        default="autonomous",
        help="Execution mode (default: autonomous)",
    )
    audit.add_argument(
        "--scope", nargs="*", default=[], help="Optional priority contract/file list"
    )
    audit.add_argument("--objective", default="Comprehensive smart contract security audit")
    audit.add_argument("--max-steps", type=int, default=80)
    audit.add_argument(
        "--max-recon-steps",
        type=int,
        default=6,
        help="Maximum steps allowed in RECON phase before advancing (default: 6)",
    )
    audit.add_argument(
        "--max-verify-steps",
        type=int,
        default=None,
        help=(
            "Maximum steps allowed in VERIFY phase (default: auto-scaled from --max-steps, min 40)"
        ),
    )
    audit.add_argument(
        "--no-bootstrap-scoping",
        action="store_true",
        help="Disable deterministic SCOPING bootstrap and let LLM drive SCOPING turns",
    )
    audit.add_argument(
        "--no-build-cache",
        action="store_true",
        help="Disable selective content-addressed Foundry build cache reuse across sessions",
    )
    audit.add_argument(
        "--max-tokens",
        type=int,
        default=800_000,
        help="Maximum cumulative LLM tokens per audit session (default: 800000)",
    )
    audit.add_argument(
        "--max-duration-s",
        type=int,
        default=1800,
        help="Maximum wall-clock duration in seconds per audit session (default: 1800)",
    )
    audit.add_argument("--max-cost", type=float, default=5.0)
    audit.add_argument(
        "--llm-timeout-s",
        type=float,
        default=float(os.environ.get("VERIAGENT_LLM_TIMEOUT_S", "90.0")),
        help="HTTP timeout in seconds per LLM API call (default: 90.0)",
    )
    audit.add_argument("--model", default=os.environ.get("VERIAGENT_MODEL", "gpt-4o"))
    audit.add_argument(
        "--provider",
        choices=[p.value for p in LlmProviderFormat],
        default=os.environ.get("VERIAGENT_PROVIDER", LlmProviderFormat.OPENAI_COMPAT.value),
    )
    audit.add_argument(
        "--input-cost-per-1m",
        type=float,
        default=None,
        help="Override USD cost per 1M input tokens (else env or built-in table)",
    )
    audit.add_argument(
        "--output-cost-per-1m",
        type=float,
        default=None,
        help="Override USD cost per 1M output tokens (else env or built-in table)",
    )
    audit.add_argument("--mcp-config", default="mcp_servers.json")
    audit.add_argument("--db", default=str(DEFAULT_STORE_PATH))
    audit.add_argument(
        "--report-dir",
        default=None,
        help="Output directory for generated audit reports (default: workspace reports dir)",
    )
    audit.add_argument(
        "--report-formats",
        nargs="+",
        choices=["markdown", "md", "json"],
        default=["markdown", "json"],
        help="Report formats to emit at session completion",
    )
    return parser


async def _run_audit_async(args: argparse.Namespace) -> int:
    target_path = Path(args.target).resolve()
    mode = OperationMode.REPL if args.mode == "repl" else OperationMode.AUTONOMOUS

    budget_cfg = BudgetConfig(
        max_steps=args.max_steps,
        max_duration_s=args.max_duration_s,
        max_tokens=args.max_tokens,
        max_cost_usd=args.max_cost,
    )
    budget_cfg.max_steps_per_phase[AuditPhase.RECON] = max(1, int(args.max_recon_steps))
    verify_cap = (
        max(1, int(args.max_verify_steps))
        if args.max_verify_steps is not None
        else max(40, int(args.max_steps) - int(args.max_recon_steps) - 15)
    )
    budget_cfg.max_steps_per_phase[AuditPhase.VERIFY] = verify_cap

    request = AuditTaskRequest(
        audit_target=str(target_path),
        scope=list(args.scope),
        objective=args.objective,
        operation_mode=mode,
        budget_config=budget_cfg,
    )

    # Copy target to isolated `.veriagent/workspaces/<audit_id>/workspace` (ADR D9)
    build_cache_dir = None if args.no_build_cache else (Path(".veriagent") / "build_cache")
    prepared = prepare_isolated_workspace(
        target_path,
        request.audit_id,
        build_cache_dir=build_cache_dir,
    )
    workspace = prepared.workspace_dir

    trace_path = Path(".veriagent") / "workspaces" / request.audit_id / "trace.jsonl"
    trace_logger = TraceLogger(trace_path)

    raw_fallbacks = os.environ.get("VERIAGENT_FALLBACK_MODELS", "")
    fallback_models = [m.strip() for m in raw_fallbacks.split(",") if m.strip()]
    input_cost, output_cost = resolve_model_pricing(
        args.model,
        input_cost_override=args.input_cost_per_1m,
        output_cost_override=args.output_cost_per_1m,
    )
    fallback_pricing = {fb: resolve_model_pricing(fb) for fb in fallback_models}
    llm_cfg = LlmConfig(
        provider=LlmProviderFormat(args.provider),
        model_id=args.model,
        api_key=os.environ.get("VERIAGENT_API_KEY", os.environ.get("OPENAI_API_KEY", "")),
        base_url=os.environ.get("VERIAGENT_BASE_URL", ""),
        timeout_s=args.llm_timeout_s,
        max_retries=int(os.environ.get("VERIAGENT_MAX_RETRIES", "3")),
        fallback_models=fallback_models,
        input_cost_per_1m_usd=input_cost,
        output_cost_per_1m_usd=output_cost,
        fallback_pricing_per_1m_usd=fallback_pricing,
    )
    llm_client = LLMClient(llm_cfg, trace_logger=trace_logger)

    project_identity = target_path if target_path.is_dir() else target_path.parent
    try:
        with ProjectStore(args.db) as store:
            proj = store.get_or_create_project(project_identity)
            store.sync_project_files(proj.project_id, workspace)

            async with McpClientHub.from_config_file(
                Path(args.mcp_config),
                workspace_root=workspace,
            ) as hub:
                gate = CoverageGate(hub, store, proj.project_id)
                verdict_engine = VerdictEngine()
                orchestrator = Orchestrator(
                    hub,
                    store,
                    proj.project_id,
                    trace_logger=trace_logger,
                    coverage_gate=gate,
                )
                ctx_mgr = ContextManager(
                    hub,
                    store,
                    proj.project_id,
                    contract_context=ContractContext(
                        project_root=str(workspace),
                        solidity_version=prepared.solc_pragma or "unknown",
                    ),
                )
                planner = Planner(llm_client, ctx_mgr, hub)
                policy = ReplApprovalPolicy() if mode == OperationMode.REPL else AutonomousPolicy()

                loop = AgentLoop(
                    planner=planner,
                    orchestrator=orchestrator,
                    coverage_gate=gate,
                    verdict_engine=verdict_engine,
                    context_manager=ctx_mgr,
                    catalog=hub,
                    store=store,
                    project_id=proj.project_id,
                    approval_policy=policy,
                    trace_logger=trace_logger,
                    bootstrap_scoping=not args.no_bootstrap_scoping,
                )
                controller = ModeController(
                    agent_loop=loop,
                    orchestrator=orchestrator,
                    coverage_gate=gate,
                    catalog=hub,
                    store=store,
                    project_id=proj.project_id,
                    approval_policy=policy,
                    workspace_root=workspace,
                    context_manager=ctx_mgr,
                )
                output = await controller.run(request)
                if build_cache_dir is not None and not prepared.build_cache_hit:
                    save_project_build_cache(workspace, build_cache_dir)
                output.execution_summary["workspace_dir"] = str(workspace)
                output.execution_summary["scaffolded"] = prepared.scaffolded
                output.execution_summary["forge_std_mode"] = prepared.forge_std_mode
                output.execution_summary["build_cache_hit"] = prepared.build_cache_hit

                report_dir = (
                    Path(args.report_dir).resolve()
                    if args.report_dir
                    else Path(".veriagent") / "workspaces" / request.audit_id / "reports"
                )
                reporter = ReportGenerator(output_dir=report_dir, trace_path=trace_path)
                report_paths = reporter.generate_report(output, list(args.report_formats))
                payload = output.model_dump(mode="json")
                payload["reports"] = {fmt: str(path) for fmt, path in report_paths.items()}
                print(json.dumps(payload, indent=2))
                return 0
    finally:
        await llm_client.aclose()


def main(argv: list[str] | None = None) -> int:
    load_dotenv_file()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "audit":
        return asyncio.run(_run_audit_async(args))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
