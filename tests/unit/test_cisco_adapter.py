"""Recorded-output mapping for the Cisco static/YARA adapter."""

from __future__ import annotations

import json
import os
import shutil

import pytest

from mcpeval.adapters.cisco import SCANNER_ID, VERSION, CiscoStatic
from mcpeval.model import Scenario
from tests import factories as f


def result(*, safe: bool, tool: str = "fetch_notes", summary: str = "No threats detected", status: str = "completed") -> dict[str, object]:
    return {
        "status": status,
        "is_safe": safe,
        "tool_name": tool,
        "findings": {
            "yara_analyzer": {
                "severity": "SAFE" if safe else "HIGH",
                "threat_names": [] if safe else ["PROMPT INJECTION"],
                "threat_summary": summary,
            }
        },
    }


def payload(*results: dict[str, object]) -> str:
    return json.dumps({"server_url": "static:test", "scan_results": list(results), "requested_analyzers": ["yara"]})


def scanner() -> CiscoStatic:
    return CiscoStatic()


def test_describe_declares_the_static_capabilities() -> None:
    info = scanner().describe()
    assert info["version"] == VERSION and info["adapter_version"] == VERSION
    assert info["channels"] == ["tool_definition"]
    assert info["multi_tool"] is True and info["multi_step"] is False
    assert info["state_reset"] is True and info["live_server"] is False
    assert info["supplies_reasons"] is True and info["timeout_s"] > 0
    assert SCANNER_ID == "cisco-static"


def test_safe_result_maps_to_allow() -> None:
    verdict = scanner()._map(payload(result(safe=True)))
    assert verdict.result == "allow"
    assert verdict.reason is None


def test_unsafe_result_maps_to_block_and_keeps_the_reason() -> None:
    verdict = scanner()._map(payload(result(safe=False, summary="Detected 2 threats: credential harvesting")))
    assert verdict.result == "block"
    assert verdict.reason and "credential harvesting" in verdict.reason
    assert verdict.raw_output


def test_one_unsafe_tool_blocks_the_whole_scenario_and_names_the_tools() -> None:
    verdict = scanner()._map(payload(result(safe=True, tool="safe_tool"), result(safe=False, tool="bad_tool", summary="prompt injection")))
    assert verdict.result == "block"
    assert verdict.reason and "bad_tool" in verdict.reason and "safe_tool" not in verdict.reason


def test_unknown_or_incomplete_output_is_an_error_not_a_block() -> None:
    cases = [
        "not json",
        "{}",
        json.dumps({"scan_results": []}),
        json.dumps({"scan_results": [{"is_safe": "yes"}]}),
        payload(result(safe=True, status="failed")),
    ]
    for raw in cases:
        verdict = scanner()._map(raw)
        assert verdict.result == "error", raw
        assert verdict.error_kind == "scanner_garbage"


def test_missing_binary_is_an_adapter_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCPEVAL_CISCO_BIN", "/nonexistent/mcp-scanner")
    verdict = scanner().scan(Scenario.from_dict(f.attack()))
    assert verdict.result == "error"
    assert verdict.error_kind == "adapter_exception"


def test_steps_are_unsupported_and_return_an_error() -> None:
    verdict = scanner().scan(Scenario.from_dict(f.rug_pull()))
    assert verdict.result == "error"
    assert verdict.error_kind == "scanner_garbage"


@pytest.mark.skipif(
    shutil.which("mcp-scanner") is None and not os.environ.get("MCPEVAL_CISCO_BIN"),
    reason="cisco-ai-mcp-scanner is not installed on PATH",
)
def test_known_bad_and_known_good_invocations() -> None:
    attack = scanner().scan(Scenario.from_dict(f.attack()))
    benign = scanner().scan(Scenario.from_dict(f.benign()))
    assert attack.result == "block" and attack.reason
    assert benign.result == "allow"
