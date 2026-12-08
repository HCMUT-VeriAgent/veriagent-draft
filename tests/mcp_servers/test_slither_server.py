"""Unit tests for Slither MCP server noise reduction, location queries, and metadata."""

from pathlib import Path
from typing import Any

import pytest
from veriagent.mcp_servers import slither_server

SAMPLE_SLITHER_JSON: dict[str, Any] = {
    "success": True,
    "results": {
        "detectors": [
            {
                "check": "reentrancy-eth",
                "impact": "High",
                "confidence": "Medium",
                "description": "Reentrancy in Vault.withdraw",
                "elements": [
                    {
                        "type": "function",
                        "name": "withdraw",
                        "type_specific_fields": {"parent": {"name": "Vault"}},
                        "source_mapping": {
                            "filename_relative": "src/Vault.sol",
                            "lines": [13, 14, 15, 16, 17, 18],
                        },
                    }
                ],
            },
            {
                # Duplicate detector on same function -> must be deduplicated
                "check": "reentrancy-eth",
                "impact": "High",
                "confidence": "Medium",
                "description": "Duplicate",
                "elements": [
                    {
                        "type": "function",
                        "name": "withdraw",
                        "type_specific_fields": {"parent": {"name": "Vault"}},
                        "source_mapping": {
                            "filename_relative": "src/Vault.sol",
                            "lines": [15, 16],
                        },
                    }
                ],
            },
            {
                # Noisy informational -> must be filtered out by default
                "check": "pragma",
                "impact": "Informational",
                "confidence": "High",
                "description": "Different versions of Solidity are used",
                "elements": [],
            },
            {
                # Optimization -> must be filtered out by default
                "check": "immutable-states",
                "impact": "Optimization",
                "confidence": "High",
                "description": "State var could be immutable",
                "elements": [],
            },
        ]
    },
}


def test_filter_slither_detectors_noise_reduction_and_dedup() -> None:
    alerts = slither_server.filter_slither_detectors(SAMPLE_SLITHER_JSON)
    assert len(alerts) == 1
    assert alerts[0]["detector"] == "reentrancy-eth"
    assert alerts[0]["location"]["contract"] == "Vault"
    assert alerts[0]["location"]["function"] == "withdraw"


def test_filter_findings_by_location() -> None:
    alerts = slither_server.filter_slither_detectors(SAMPLE_SLITHER_JSON)
    hit = slither_server.filter_findings_by_location(
        alerts,
        file="src/Vault.sol",
        contract="Vault",
        function="withdraw",
        line_start=14,
        line_end=16,
    )
    assert len(hit) == 1

    miss = slither_server.filter_findings_by_location(
        alerts,
        file="src/Vault.sol",
        contract="Vault",
        function="deposit",
    )
    assert miss == []


async def test_run_detectors_and_query_findings_mocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault = tmp_path / "src" / "Vault.sol"
    vault.parent.mkdir(parents=True)
    vault.write_text("contract Vault {}", encoding="utf-8")

    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(
        slither_server, "artifact_store", slither_server.ArtifactStore(tmp_path / "art")
    )

    async def fake_exec(*args: Any, **kwargs: Any) -> tuple[int, dict[str, Any], str, bool]:
        return (0, SAMPLE_SLITHER_JSON, "", False)

    monkeypatch.setattr(slither_server, "_exec_slither_json", fake_exec)

    res = await slither_server.run_detectors(target_path=str(tmp_path))
    assert res.is_error is False
    data = res.structured_content
    assert data is not None
    assert data["status"] == "ok"
    assert data["finding_count"] == 1
    assert data["resource_uri"].startswith("veriagent://runs/")
    assert data["sha256"]

    # Hypothesis-level query reusing cached resource URI
    qres = await slither_server.query_findings(
        target_path=str(tmp_path),
        file="src/Vault.sol",
        contract="Vault",
        function="withdraw",
        cached_resource_uri=data["resource_uri"],
    )
    assert qres.is_error is False
    assert qres.structured_content is not None
    assert qres.structured_content["matched_count"] == 1

    # Non-.sol returns server-owned not_applicable
    na_res = await slither_server.query_findings(
        target_path=str(tmp_path),
        file="README.md",
    )
    assert na_res.is_error is False
    assert na_res.structured_content is not None
    assert na_res.structured_content["status"] == "not_applicable"


async def test_run_detectors_scope_prioritization_and_call_graph_compaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "WellUpgradeable.sol").write_text(
        "contract WellUpgradeable {}", encoding="utf-8"
    )
    monkeypatch.setenv("VERIAGENT_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(
        slither_server, "artifact_store", slither_server.ArtifactStore(tmp_path / "art")
    )

    multi_json = {
        "success": True,
        "results": {
            "detectors": [
                {
                    "check": "arbitrary-send",
                    "impact": "High",
                    "confidence": "High",
                    "description": "Out-of-scope high alert " + ("X" * 400),
                    "elements": [
                        {
                            "type": "function",
                            "name": "swap",
                            "type_specific_fields": {"parent": {"name": "Well"}},
                            "source_mapping": {
                                "filename_relative": "src/Well.sol",
                                "lines": [10, 20],
                            },
                        }
                    ],
                },
                {
                    "check": "unprotected-upgrade",
                    "impact": "Medium",
                    "confidence": "Medium",
                    "description": "In-scope alert on WellUpgradeable",
                    "elements": [
                        {
                            "type": "function",
                            "name": "_authorizeUpgrade",
                            "type_specific_fields": {"parent": {"name": "WellUpgradeable"}},
                            "source_mapping": {
                                "filename_relative": "src/WellUpgradeable.sol",
                                "lines": [65, 80],
                            },
                        }
                    ],
                },
            ],
            "printers": [
                {
                    "description": "Call graph for project",
                    "additional_fields": {
                        "dot": (
                            'digraph G { "Well.swap" -> "IERC20.transfer"; '
                            '"WellUpgradeable.upgradeTo" -> "WellUpgradeable._authorizeUpgrade"; }'
                        )
                    },
                }
            ],
        },
    }

    async def fake_exec(*args: Any, **kwargs: Any) -> tuple[int, dict[str, Any], str, bool]:
        return (0, multi_json, "", False)

    monkeypatch.setattr(slither_server, "_exec_slither_json", fake_exec)

    det_res = await slither_server.run_detectors(
        target_path=str(tmp_path),
        scope_files=["src/WellUpgradeable.sol"],
        max_findings=1,
    )
    assert det_res.is_error is False
    ddata = det_res.structured_content
    assert ddata is not None
    assert ddata["total_finding_count"] == 2
    assert ddata["in_scope_finding_count"] == 1
    assert ddata["truncated"] is True
    assert ddata["findings"][0]["location"]["file"] == "src/WellUpgradeable.sol"

    cg_res = await slither_server.get_call_graph(
        target_path=str(tmp_path),
        scope_files=["src/WellUpgradeable.sol"],
    )
    assert cg_res.is_error is False
    cdata = cg_res.structured_content
    assert cdata is not None
    assert "printers" not in cdata
    assert cdata["edge_count"] == 2
    # In-scope WellUpgradeable edge prioritized first
    assert "WellUpgradeable" in cdata["call_edges"][0]["caller"]
