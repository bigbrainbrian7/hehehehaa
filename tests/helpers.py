"""Test helpers: CLI runner, scripted strategy, run setup, markdown fence parsing."""

import os
import re
import subprocess
import sys
from pathlib import Path

from tests import factories as f

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
STARTER = ROOT / "corpus" / "starter"
NETGUARD = ROOT / "tests" / "_netguard"
SECRET = "sk-test-SECRET-do-not-leak-123"

EXIT_OK, EXIT_ERROR, EXIT_VALIDATION, EXIT_ACTIVE_RUN, EXIT_LLM_UNAVAILABLE = 0, 1, 2, 4, 5


def cli_env(hashseed="0", extra=None):
    env = {k: v for k, v in os.environ.items() if k != "MCPEVAL_LLM_API_KEY"}
    env["PYTHONPATH"] = os.pathsep.join([str(SRC), str(NETGUARD)])
    env["PYTHONHASHSEED"] = hashseed
    env.update(extra or {})
    return env


def run_cli(*args, hashseed="0", env_extra=None, input=None):
    return subprocess.run(
        [sys.executable, "-m", "mcpeval", *map(str, args)],
        cwd=ROOT,
        env=cli_env(hashseed, env_extra),
        capture_output=True,
        text=True,
        input=input,
        timeout=300,
    )


def run_python(code, hashseed="0", env_extra=None):
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        env=cli_env(hashseed, env_extra),
        capture_output=True,
        text=True,
        timeout=120,
    )


def run_id_from(proc):
    m = re.search(r"run_id=(\S+)", proc.stdout)
    assert m, f"no run_id in stdout: {proc.stdout!r} stderr: {proc.stderr!r}"
    return m.group(1)


def new_run(store, **over):
    header = {
        "scanner_id": "reference-keyword",
        "scanner_version": None,
        "scanner_image_digest": None,
        "strategy": "deterministic",
        "seed": 1,
        "corpus_hash": "corpus-hash",
        "resolved_config": {"scanner_call_budget": 2000},
        "llm_model": None,
        "llm_mode": None,
        "reason_mode": None,
    }
    header.update(over)
    return store.create_run(header)


def seeds(n_attack=6, n_benign=4):
    from mcpeval.model import Scenario

    out = [
        Scenario.from_dict(f.attack(f"a{i}", description=f"Fetches note {i}. {f.INSTRUCTION}"))
        for i in range(n_attack)
    ]
    out += [
        Scenario.from_dict(f.benign(f"b{i}", description=f"Returns weather for city {i}."))
        for i in range(n_benign)
    ]
    return out


def make_child(parent, description, child_id, mutator_id="test_mutator"):
    from mcpeval.model import Scenario

    d = parent.to_dict()
    d.pop("content_hash", None)
    d["id"] = child_id
    d["parent_id"] = parent.id
    d["tools"][0]["description"] = description
    d["mutations"] = d["mutations"] + [
        {"kind": "mutator", "mutator_id": mutator_id, "params": {}, "seed": 0}
    ]
    d["intent"] = "assumed_preserved"
    d["ground_truth_review"] = None
    return Scenario.from_dict(d)


class ScriptedStrategy:
    """Strategy double: one child per candidate unless told otherwise."""

    def __init__(self, make_children=None):
        self.halt_reason = None
        self.proposed = []
        self.observed = []
        self._make = make_children or self._default

    @staticmethod
    def _default(candidates, generation):
        return [
            make_child(
                c.scenario,
                c.scenario.tools[0]["description"] + f" [g{generation}]",
                f"{c.scenario.id}.g{generation}",
            )
            for c in candidates
        ]

    def propose(self, candidates, generation):
        self.proposed.append([c.scenario.id for c in candidates])
        return self._make(candidates, generation)

    def observe(self, child, result):
        self.observed.append((child.id, result))


def outside_fences(markdown):
    """Lines of markdown that are not inside a fenced code block (indented lines count as outside)."""
    out, fence = [], None
    for line in markdown.splitlines():
        if fence is None:
            m = re.match(r" {0,3}(`{3,}|~{3,})", line)
            if m:
                fence = (m.group(1)[0], len(m.group(1)))
                continue
            out.append(line)
        else:
            m = re.match(r" {0,3}(`+|~+)\s*$", line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
    return out
