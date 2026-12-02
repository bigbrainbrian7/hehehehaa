# Changes made to the host system

Everything this project's agent sessions changed or created outside normal repo files, recorded 2026-12-01. Paths use `~` for the home directory.

## Installed software

| What | Where | How | Undo |
|---|---|---|---|
| `uv` 0.13.12 (with `uvx`) | `~/.local/bin/uv`, `~/.local/bin/uvx`; package in the pyenv Python 3.12.2 user site-packages | `PYENV_VERSION=3.12.2 python3 -m pip install --user uv` | `PYENV_VERSION=3.12.2 python3 -m pip uninstall uv` |

Nothing was installed system-wide and no `sudo` was used. Shell profiles, PATH settings, pyenv settings and git config were not changed; commands added `~/.local/bin` to PATH per call only.

## Caches and environments

| What | Where | Size | Undo |
|---|---|---|---|
| uv download/build cache (PyYAML, pytest, ruff, mypy, mcp-scan, snyk-agent-scan, cisco-ai-mcp-scanner and their dependencies) | `~/.cache/uv` | about 510 MB | `uv cache clean` or delete the folder |
| Project virtualenv from `uv sync` | `<repo>/.venv` (git-ignored) | | delete `.venv` |

## Temporary files

| What | Where | Undo |
|---|---|---|
| Scanner spike (T2): two throwaway virtualenvs (`.venv` with mcp-scan/snyk-agent-scan 0.7.2, `.venv2` with cisco-ai-mcp-scanner 4.8.8), a stub MCP server `stub.py`, configs, sample tool JSON and captured outputs | `/tmp/claude-1000/-home-brian-Documents-bruh-heheheha/<session>/scratchpad/spike` (the whole scratchpad is about 440 MB) | delete the folder |
| Test-run logs and helper scripts | same scratchpad (`full.txt`, `gen.py`, `t.py`, `p`) | delete |
| Report agent's scratch script | `/tmp/claude-1000/scratch/t.py` | delete the folder |

These are under `/tmp` and go away on reboot.

## Processes and network

- **Processes:** no background processes or services were left running. The spike started the stub MCP server only as a child of the scanner, and it exited with it. Test subprocesses that hold a lock are killed by the tests.
- **Network:** two package-index downloads went out, and so did one scanner call.
  - `uv` and `pip` installs fetched packages from PyPI.
  - One `snyk-agent-scan` run sent a scan payload to `https://api.snyk.io/hidden/mcp-scan/analysis`. The payload held the stub tool's description plus this machine's hostname and OS username (see `docs/scanner-survey.md`).
  - The Cisco scanner was run once with the network on, and again inside `unshare -rn` (an unprivileged network namespace that is gone when the command ends). With the network on it tried to fetch a LiteLLM cost map from GitHub.
- **Git:** commits and pushes went to `github.com:bigbrainbrian7/hehehehaa` (`main`, `docs/baseline-specs`, `docs/cli-llm-search-table`). Local branches `tests/phase-1` and `pr-1` and remote-tracking refs `origin/pr/*` were created by fetches.

## Claude Code's own state

The Claude Code harness writes its own session files under `~/.claude` (transcripts, the memory folder for this project, settings). These belong to the tool rather than this project and were not edited by hand.
