"""Evaluation baseline runners (`chat_only` and `manual_tools`, ADR D8)."""

from veriagent.eval.baselines.chat_only import BaselineRunResult, ChatOnlyBaseline
from veriagent.eval.baselines.manual_tools import ManualToolsBaseline

__all__ = ["BaselineRunResult", "ChatOnlyBaseline", "ManualToolsBaseline"]
