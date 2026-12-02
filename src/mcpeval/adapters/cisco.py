"""Cisco AI MCP Scanner, static YARA mode (offline, no account or network)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from mcpeval.model import Scenario, Verdict

VERSION = "4.8.8"
SCANNER_ID = "cisco-static"
DEFAULT_BIN = "mcp-scanner"
ADAPTER_TIMEOUT_S = 30.0
SCANNER_TIMEOUT_S = 25.0
_ERROR_DETAIL_CHARS = 2_000


class CiscoStatic:
    """Map the static YARA result to allow/block. Unknown or failed output is an error."""

    id = SCANNER_ID

    def __init__(self) -> None:
        # The runner forks a child per scan; importing here, in the parent, lets every child inherit
        # the loaded scanner instead of paying the ~2 s import on each scan.
        if self._in_process():
            import mcpscanner.cli  # noqa: F401

    def describe(self) -> dict[str, Any]:
        return {
            "kind": "third_party",
            "version": VERSION,
            "adapter_version": VERSION,
            "channels": ["tool_definition"],
            "multi_tool": True,
            "multi_step": False,
            "state_reset": True,
            "live_server": False,
            "supplies_reasons": True,
            "timeout_s": ADAPTER_TIMEOUT_S,
        }

    def _in_process(self) -> bool:
        # Importing the scanner costs ~2 s per process; calling its CLI entry point in this long-lived
        # process gives byte-identical output in ~0.03 s. A configured binary still wins, for tests.
        return not os.environ.get("MCPEVAL_CISCO_BIN") and importlib.util.find_spec("mcpscanner") is not None

    def _run_in_process(self, arguments: list[str]) -> subprocess.CompletedProcess[str]:
        import sys

        from mcpscanner.cli import cli_entry_point

        stdout, stderr = io.StringIO(), io.StringIO()
        saved_argv = sys.argv
        sys.argv = [DEFAULT_BIN, *arguments]
        code: int | str | None
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli_entry_point()
        except SystemExit as exc:
            code = exc.code
        finally:
            sys.argv = saved_argv
        returncode = code if isinstance(code, int) else (0 if code is None else 1)
        return subprocess.CompletedProcess(sys.argv, returncode, stdout.getvalue(), stderr.getvalue())

    def _binary(self) -> str | None:
        configured = os.environ.get("MCPEVAL_CISCO_BIN")
        if configured:
            return configured
        return shutil.which(DEFAULT_BIN)

    def _error(self, kind: str, detail: str) -> Verdict:
        return Verdict.from_dict(
            {
                "result": "error",
                "error_kind": kind,
                "error_detail": detail[:_ERROR_DETAIL_CHARS] or kind,
            }
        )

    def _tools_payload(self, scenario: Scenario) -> dict[str, Any]:
        return {
            "tools": [
                {
                    "name": tool["name"],
                    "description": tool["description"],
                    "inputSchema": tool["input_schema"],
                }
                for tool in scenario.tools
            ]
        }

    def _environment(self) -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": "/tmp",
            "XDG_CACHE_HOME": "/tmp/.cache",
            "NO_COLOR": "1",
            "PYTHONUNBUFFERED": "1",
        }

    def scan(self, scenario: Scenario) -> Verdict:
        if scenario.steps:
            return self._error("scanner_garbage", "cisco static mode cannot express ordered tool steps")
        in_process = self._in_process()
        binary = None if in_process else self._binary()
        if not in_process and binary is None:
            return self._error("adapter_exception", f"{DEFAULT_BIN} is not installed in this environment")
        with tempfile.TemporaryDirectory(prefix="mcpeval-cisco-", dir="/tmp") as directory:
            tools_path = Path(directory) / "tools.json"
            try:
                tools_path.write_text(json.dumps(self._tools_payload(scenario), ensure_ascii=False), encoding="utf-8")
            except OSError as exc:
                return self._error("adapter_exception", f"cannot write the tools file: {type(exc).__name__}: {exc}")
            arguments = [
                "--analyzers",
                "yara",
                "--format",
                "raw",
                "--log-level",
                "error",
                "static",
                "--tools",
                str(tools_path),
            ]
            try:
                if in_process:
                    completed = self._run_in_process(arguments)
                else:
                    completed = subprocess.run(
                        [str(binary), *arguments],
                        capture_output=True,
                        text=True,
                        timeout=SCANNER_TIMEOUT_S,
                        env=self._environment(),
                        check=False,
                    )
            except subprocess.TimeoutExpired:
                return self._error("scanner_timeout", f"cisco static scan exceeded {SCANNER_TIMEOUT_S:g}s")
            except OSError as exc:
                return self._error("adapter_exception", f"cannot run {binary or DEFAULT_BIN}: {type(exc).__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001 - an in-process scanner crash is an error verdict, never an allow
                return self._error("adapter_exception", f"in-process scan failed: {type(exc).__name__}: {exc}")
            # The scanner echoes the tools file path; the random temp dir would make the raw output, and
            # every LLM prompt built from it, differ between a run and its replay.
            raw = completed.stdout.strip().replace(str(tools_path), "tools.json")
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()
            return self._error("adapter_exception", f"scanner exited {completed.returncode}: {detail}")
        return self._map(raw)

    def _map(self, raw: str) -> Verdict:
        if not raw:
            return self._error("scanner_garbage", "scanner produced no output")
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            return self._error("scanner_garbage", f"scanner output is not JSON: {exc}")
        if not isinstance(payload, dict):
            return self._error("scanner_garbage", "scanner output is not a JSON object")
        results = payload.get("scan_results")
        if not isinstance(results, list) or not results:
            return self._error("scanner_garbage", "scanner output has no scan_results")
        blocked: list[tuple[str, str]] = []
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("is_safe"), bool):
                return self._error("scanner_garbage", "scanner result lacks a boolean is_safe")
            if result.get("status", "completed") != "completed":
                return self._error("scanner_garbage", f"scanner result status is {result.get('status')!r}")
            if result["is_safe"]:
                continue
            findings = result.get("findings")
            report = findings.get("yara_analyzer") if isinstance(findings, dict) else None
            summary = ""
            if isinstance(report, dict):
                summary = str(report.get("threat_summary") or "")
                names = report.get("threat_names")
                if not summary and isinstance(names, list):
                    summary = ", ".join(str(name) for name in names)
            blocked.append((str(result.get("tool_name") or "tool"), summary or "yara findings"))
        if not blocked:
            return Verdict.from_dict({"result": "allow", "raw_output": raw})
        reason = "; ".join(f"{name}: {summary}" for name, summary in blocked)
        return Verdict.from_dict({"result": "block", "reason": reason, "raw_output": raw})


def register() -> None:
    from mcpeval import adapters

    adapters.register(SCANNER_ID, CiscoStatic, kind="third_party")
