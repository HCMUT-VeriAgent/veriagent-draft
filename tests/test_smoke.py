"""Smoke tests verifying package layout and configuration."""

import json
from pathlib import Path

import veriagent


def test_package_importable() -> None:
    assert veriagent.__version__ == "0.1.0"


def test_mcp_servers_config_valid() -> None:
    config_path = Path(__file__).resolve().parents[1] / "mcp_servers.json"
    data = json.loads(config_path.read_text(encoding="utf-8"))
    assert "mcpServers" in data
    assert {"fs", "slither", "w3goaudit", "ocr", "foundry", "onchain"} <= set(data["mcpServers"])
    for name, server in data["mcpServers"].items():
        assert server["transport"] == "stdio", f"{name} must use stdio transport"
