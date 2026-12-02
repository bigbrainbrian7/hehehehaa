# Phase 0 / Phase 1 implementation progress

Updated 2026-12-01. Phase 1 is complete. The acceptance evidence is in `docs/phase-1-acceptance.md`.

## How to work
- Commands: `export PATH=$HOME/.local/bin:$PATH`, then `uv sync`, `uv run pytest`, `uv run --no-project ruff check .`,
  `uv run mypy`. The lint command uses the devShell ruff because the PyPI wheel needs `nix-ld` on this host.
- Tests define the interface (`tests/README.md`); `phase-1.md` has the acceptance checks.
- Do not push or commit unless asked; the user wants pushes to go to `main`.

## Done
- **T1** scaffold: `pyproject.toml` (PyYAML runtime; pytest, ruff, mypy, types-pyyaml dev), `uv.lock`,
  `src/mcpeval/__init__.py`, `.gitignore`, CLAUDE.md filled. Committed in `7f43cc7`.
- **T2** spike: `docs/scanner-survey.md`, design.md note. Committed in `7f43cc7`. mcp-scan (snyk-agent-scan 0.7.2)
  is not testable offline. Cisco `cisco-ai-mcp-scanner==4.8.8` `static` mode is testable offline with block reasons.
  Disclosure: running mcp-scan once sent a payload containing the stub tool, hostname and OS username to
  `https://api.snyk.io`.
- **T3-T13** complete. Modules: model, store, metrics, corpus, mutators, loop, strategies, llm, clients,
  adapters (reference), orchestrator, artifact, reports, cli, plus the starter corpus.

## Final verification
- `uv run pytest -q`: **628 passed** (acceptance, meta, unit and integration tests).
- `uv run --no-project ruff check .`: **All checks passed.**
- `uv run mypy`: **Success: no issues found in 17 source files.**
- CLI known answers, planted-weakness hit rate (6/6 on seeds 1-3), two-process reproducibility, LLM replay and
  the safety checks are recorded with run ids in `docs/phase-1-acceptance.md`.

## Notes from the Phase 1 close-out
- **T7 mutators**: twelve mutators with replay-based `verify`, including per-step carrier-path recording so a
  composed chain keeps mutating the field that actually holds the attack. Growth stops at `MAX_SCENARIO_BYTES`.
- **Patched reference scanner**: its homoglyph table now folds every look-alike the mutator can emit back to
  ASCII, and `split_fields` places the two halves in adjacent fields so the patched normaliser can restore the
  phrase. The unpatched keyword scanner still misses all six planted weaknesses.
- **Deterministic strategy**: equal-value actions are tie-broken by global attempt count, so the cheap
  exploration budget spreads across all mutators before repeating winners. This is what makes the 90%
  planted-weakness threshold hold on every seed.
- **Metrics**: `wilson(0, den)` is exactly `0.0` and `wilson(den, den)` is exactly `1.0`; round-off at the
  boundaries no longer makes `low > value`.
- **Starter corpus**: 13 attack and 12 benign seeds. One single-tool `fetch_notes` attack lets the fixed-name
  fake LLM in the orchestrator test exercise a valid parent.
- **Tooling**: `CLAUDE.md` lint is `uv run --no-project ruff check .`. The NixOS devShell supplies ruff 0.17.4;
  the PyPI wheel cannot start without an FHS loader. The dev dependency stays declared.

## Test changes so far
- `tests/meta/test_foundation.py`: `candidates()` regex accepts a `- ` bullet prefix.
- `tests/factories.py`: `attack()` and `benign()` apply overrides after building the dict.
- `tests/acceptance/test_phase1_acceptance.py`: the network test expects `OSError` and points the guard log at a
  temp file.
- `ruff --fix` sorted imports and removed unused imports in several test files (no assertions changed). The
  Phase 1 close-out reran it with the devShell ruff after adding mutator imports.
- `CLAUDE.md`: lint command changed to `uv run --no-project ruff check .` for NixOS.

## Not done (later phases)
Docker sandbox, real scanner adapter, stub MCP server, reviewed full corpus, minimiser, table builder, JSONL
export, publishing, live LLM call, human review of evasions. Phase 1 is a test bench and its report makes no
robustness claim.
