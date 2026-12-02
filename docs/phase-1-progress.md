# Phase 0 / Phase 1 implementation progress

Updated 2026-12-01. Handoff note for whoever continues (the next session or model).

## How to work
- Commands (see CLAUDE.md): `export PATH=$HOME/.local/bin:$PATH`, then `uv sync`, `uv run pytest`, `uv run ruff check .`, `uv run mypy`.
- Order: T3 to T13 in `docs/specs/mcp-scanner-eval/tasks.md`. Read the tests for a task first, then implement the smallest code that passes them.
  `tests/README.md` is the interface contract; `phase-1.md` has the acceptance checks.
- Keep test edits minimal. Anything changed so far is listed under "Test changes" below. Tick tasks in `tasks.md` only when the task's tests, ruff and mypy pass and the behaviour was run.
- Do not push or commit unless asked; the user wants pushes to go to `main`.

## Done
- **T1** scaffold: `pyproject.toml` (PyYAML runtime; pytest, ruff, mypy, types-pyyaml dev), `uv.lock`, `src/mcpeval/__init__.py`, `.gitignore`, CLAUDE.md filled. Committed in `7f43cc7`. I installed `uv` with `pip install --user uv`, which took the dependency list in T1 as approved by the request to start Phase 0/1.
- **T2** spike: `docs/scanner-survey.md`, design.md note. Committed in `7f43cc7`. mcp-scan (snyk-agent-scan 0.7.2) is not testable offline. Cisco `cisco-ai-mcp-scanner==4.8.8` `static` mode is testable offline with block reasons.
  Disclosure: running mcp-scan once sent a payload containing the stub tool, hostname and OS username to `https://api.snyk.io`.
  Foundation tests: 22 pass.

## Phase 1 status (this commit)
- Written: model (T3), store (T4), metrics (T5), corpus loader (T6), loop and clients (T8), deterministic strategy (T8, untested),
  LLM client and strategy (T9), reference adapters (T10), starter corpus (T11), orchestrator, report, artifact and CLI (T12).
- `uv run pytest`: 269 passed, 54 failed, 13 collection errors. All failures and errors come from `src/mcpeval/mutators.py`
  not existing (T7). See `docs/safety-filter-block.md`.
- `uv run ruff check .` passes. `uv run mypy` reports 2 errors in `strategies.py`, both because `mcpeval.mutators` is missing.
- Not done: T7 mutators, then T13 acceptance pass (`docs/phase-1-acceptance.md`). Tasks are not ticked in tasks.md, because
  their tests cannot all run yet.

## Test changes so far
- `tests/meta/test_foundation.py`: `candidates()` regex accepts a `- ` bullet prefix, like the other field checks.
- `tests/factories.py`: `attack()` and `benign()` apply overrides after building the dict, so passing `attack_class=` no longer
  raises `TypeError: multiple values`.
- `tests/acceptance/test_phase1_acceptance.py`: the network test expects `OSError` (what the guard raises) and points the guard log
  at a temp file, like `tests/meta/test_netguard.py`, so its deliberate attempt does not fail the session.
- `ruff --fix` sorted imports and removed unused imports in six test files (no assertions changed).
- Tooling: `pyproject.toml` pins ruff rules (E, F, W, I, B, UP), line length 150, and relaxes E501/E731/E402/B905 under `tests/`.
