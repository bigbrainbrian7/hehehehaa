"""Phase 1 gates: the lint and typecheck commands documented in CLAUDE.md pass.

The test command is not run here because this file is part of the test run.
"""

import re
import shlex
import subprocess

import pytest

from tests.helpers import ROOT


def documented(key):
    text = (ROOT / "CLAUDE.md").read_text()
    m = re.search(rf"^{key}:\s+(.+?)(?:\s+#.*)?$", text, re.M)
    assert m, f"CLAUDE.md has no '{key}:' command"
    return shlex.split(m.group(1))


@pytest.mark.parametrize("key", ["lint", "typecheck"])
def test_documented_gate_command_passes(key):
    proc = subprocess.run(documented(key), cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, f"{key} failed:\n{proc.stdout}\n{proc.stderr}"
