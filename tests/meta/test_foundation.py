"""Phase 0: T1 (scaffold and tooling) and T2 (scanner spike) are done.

These check files and docs, because the deliverables are a project skeleton and a written survey.
"""

import re
import tomllib

import pytest

from tests.helpers import ROOT

WEB_FRAMEWORKS = {"fastapi", "flask", "django", "starlette", "uvicorn", "aiohttp", "tornado", "htmx", "jinja2"}
SURVEY = ROOT / "docs" / "scanner-survey.md"


def pyproject():
    path = ROOT / "pyproject.toml"
    assert path.is_file(), "T1: pyproject.toml is missing"
    return tomllib.loads(path.read_text())


def dep_names(specs):
    return {re.split(r"[<>=!~\[ ;]", s, maxsplit=1)[0].lower().replace("_", "-") for s in specs}


# ---- T1: scaffold and tooling -------------------------------------------------------------

def test_project_targets_python_312_and_names_the_package():
    meta = pyproject()
    assert "3.12" in meta["project"]["requires-python"]
    assert meta["project"]["name"] in {"mcpeval", "mcp-eval", "mcpeval-harness"}
    assert (ROOT / "src" / "mcpeval" / "__init__.py").is_file()


def test_lockfile_is_present_so_installs_are_reproducible():
    assert (ROOT / "uv.lock").is_file()


def test_pytest_ruff_and_mypy_are_configured_and_installable():
    meta = pyproject()
    tool = meta.get("tool", {})
    assert "pytest" in tool and "ruff" in tool and "mypy" in tool
    dev = set()
    for group in meta.get("dependency-groups", {}).values():
        dev |= dep_names(g for g in group if isinstance(g, str))
    dev |= dep_names(meta["project"].get("optional-dependencies", {}).get("dev", []))
    assert {"pytest", "ruff", "mypy"} <= dev


def test_runtime_dependencies_include_no_web_framework():
    runtime = dep_names(pyproject()["project"].get("dependencies", []))
    assert not runtime & WEB_FRAMEWORKS, f"v1 is CLI only, found: {runtime & WEB_FRAMEWORKS}"


def test_package_imports_without_side_effects():
    import importlib

    module = importlib.import_module("mcpeval")
    assert module.__name__ == "mcpeval"


def claude_md():
    return (ROOT / "CLAUDE.md").read_text()


def test_claude_md_has_no_todo_in_project_stack_or_commands():
    text = claude_md()
    for heading in ("## Project", "## Tech stack", "## Commands"):
        start = text.index(heading)
        nxt = text.find("\n## ", start + 1)
        section = text[start: nxt if nxt != -1 else len(text)]
        assert "TODO" not in section, f"{heading} still has a TODO"


def test_claude_md_documents_every_command_an_agent_needs():
    text = claude_md()
    block = text[text.index("## Commands"):]
    block = block[: block.find("\n## ", 1)]
    for key in ("install:", "test:", "lint:", "typecheck:"):
        assert re.search(rf"^{key}\s+\S+", block, re.M), f"no command for {key}"
    assert re.search(r"single test:\s*\S+", block)
    assert "uv" in block and "pytest" in block and "ruff" in block and "mypy" in block


# ---- T2: scanner spike ---------------------------------------------------------------------

def sections():
    assert SURVEY.is_file(), "T2: docs/scanner-survey.md is missing"
    text = SURVEY.read_text()
    parts = re.split(r"^## ", text, flags=re.M)[1:]
    return {p.splitlines()[0].strip().lower(): p for p in parts}


def candidates():
    return {name: body for name, body in sections().items() if re.search(r"^\s*-?\s*\**Testable\**:", body, re.M | re.I)}


def test_survey_covers_mcp_scan_and_at_least_one_other_candidate():
    found = candidates()
    assert any("mcp-scan" in name for name in found)
    assert len(found) >= 2


@pytest.mark.parametrize("field", [
    "Testable", "Reason", "Input form", "Output form", "Gives block reason",
    "Needs network", "Needs account or key", "Version pinned", "Multi-tool", "Multi-step",
])
def test_every_candidate_records_the_required_facts(field):
    for name, body in candidates().items():
        assert re.search(rf"^\s*-?\s*\**{field}\**:\s*\S+", body, re.M | re.I), f"{name}: missing '{field}'"


def test_testable_answers_follow_the_bar_in_fr2():
    for name, body in candidates().items():
        testable = re.search(r"^\s*-?\s*\**Testable\**:\s*(yes|no)\b", body, re.M | re.I)
        assert testable, f"{name}: Testable must be yes or no"
        if testable.group(1).lower() == "yes":
            for need in ("Needs network", "Needs account or key"):
                m = re.search(rf"^\s*-?\s*\**{need}\**:\s*(\w+)", body, re.M | re.I)
                assert m and m.group(1).lower() == "no", f"{name}: testable scanner cannot need '{need}'"


def test_every_candidate_lists_the_exact_commands_used_and_marks_anything_unrun():
    for name, body in candidates().items():
        assert re.search(r"```", body), f"{name}: no commands recorded"
        assert re.search(r"unverified|rerun|verified", body, re.I), f"{name}: say which commands were rerun"


def test_testable_candidates_include_real_sample_output():
    for name, body in candidates().items():
        if re.search(r"^\s*-?\s*\**Testable\**:\s*yes", body, re.M | re.I):
            assert re.search(r"sample output", body, re.I) and body.count("```") >= 4, f"{name}: add real sample output"


def test_survey_decides_whether_the_stub_mcp_server_is_needed():
    text = SURVEY.read_text()
    assert re.search(r"^\s*-?\s*\**Stub MCP server needed\**:\s*(yes|no)\b", text, re.M | re.I)
    assert re.search(r"^\s*-?\s*\**Scenario model changes\**:\s*\S+", text, re.M | re.I)
