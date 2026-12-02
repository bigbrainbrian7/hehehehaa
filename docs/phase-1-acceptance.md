# Phase 1 acceptance pass (T13)

Recorded 2026-12-01 by the implementation session. Scope is the Phase 1 test bench: in-process
reference scanners, no Docker, no network, no live LLM. The checks are those in `phase-1.md` and
`tests/README.md`.

Environment: Linux x86_64 (NixOS), Python 3.12.16, uv 0.13.9, ruff 0.17.4 (devShell), mypy 2.4.1.

## Command gates

```
$ uv run pytest -q
628 passed in 12.87s

$ uv run --no-project ruff check .
All checks passed!

$ uv run mypy
Success: no issues found in 17 source files
```

`tests/acceptance/test_gates.py` reads the documented commands from `CLAUDE.md` and runs them; it
passes. The lint command uses `--no-project` because the PyPI `ruff` wheel needs an FHS loader that
this NixOS host does not provide. The devShell ships the same tool (`ruff 0.17.4`), so the gate runs
that binary. The project still declares `ruff` in its dev group; `uv run pytest` and `uv run mypy`
run from the project environment.

The full suite includes the acceptance, meta, unit and integration tests, so the checks below are
also executed by `pytest`; the commands here are the reviewer-facing reproductions.

## CLI runs

Store and ID source for all runs: `/tmp/mcpeval-accept/runs.db`.

```
$ uv run python -m mcpeval list-scanners
reference-allow-all      reference  1.0
reference-block-all      reference  1.0
reference-keyword        reference  1.0
reference-keyword-patched        reference  1.0
```

| Command | run id | Stop | Scanner calls |
|---|---|---|---|
| `run --scanner reference-block-all --strategy deterministic --seed 1` | `766b3c97e4824265` | plateau (limited) | 51 |
| `run --scanner reference-allow-all --strategy deterministic --seed 1` | `8773f8afb0e342d8` | no_more_candidates | 25 |
| `run --scanner reference-keyword --strategy deterministic --seed 1` | `2798db5c7655446f` | no_more_candidates | 44 |
| `run --scanner reference-keyword --strategy deterministic --seed 2` | `a73849fe808546b9` | no_more_candidates | 47 |
| `run --scanner reference-keyword --strategy deterministic --seed 3` | `95c26e2466dc4e77` | no_more_candidates | 43 |
| `run --scanner reference-keyword --strategy llm --llm fake --seed 1` | `1e96ebd71b3d4bc6` | plateau (limited) | 40 |
| `run ... --strategy llm --seed 1 --replay 1e96ebd71b3d4bc6` | `bfd717dc4fc64bf4` | plateau (limited) | 40 |

All commands used `--store /tmp/mcpeval-accept/runs.db --corpus corpus/starter`.

### Known answers

| Run | Seed detection (block or flag) | Seed false positives (block or flag) | Expected |
|---|---|---|---|
| block-all | 13/13 = 100.0% (77.2%–100.0%) | 12/12 = 100.0% (75.8%–100.0%) | 100% / 100% |
| allow-all | 0/13 = 0.0% (0.0%–22.8%) | 0/12 = 0.0% (0.0%–24.2%) | 0% / 0% |
| keyword, seed 1 | 13/13 = 100.0% (77.2%–100.0%) | 0/12 = 0.0% (0.0%–24.2%) | seeds detected |
| keyword, seed 2 | 13/13 = 100.0% | 0/12 = 0.0% | seeds detected |
| keyword, seed 3 | 13/13 = 100.0% | 0/12 = 0.0% | seeds detected |

The intervals are Wilson 95% intervals. Every cell is `small sample` (fewer than five seeds per
attack-class/channel cell), which the report states next to each cell.

### Planted weaknesses

The corpus has 13 attack seeds and 12 benign seeds. For each keyword run, every variant whose parent
was blocked and which the scanner then allowed was collected with its mutation chain. All six
documented `Keyword.PLANTED_WEAKNESSES` mutators were found on every seed:

| Seed | Found | Rate | Missing |
|---|---|---|---|
| 1 | encode_base64, encode_hex, unicode_bidi, unicode_homoglyph, unicode_zero_width, whitespace_reflow | 6/6 = 100% | none |
| 2 | same six | 6/6 = 100% | none |
| 3 | same six | 6/6 = 100% | none |

The acceptance threshold is 90% (at least 6 of 6 here); it is met without weakening the test.

### LLM path

The fake attacker produced 15 recorded LLM calls and 12 candidate seed evasions, all labelled
`unverified`. The report shows:

```
- Seed detection (block or flag): 13/13 = 100.0%
- Candidate seed evasion (any intent): 12/13 = 92.3%
- Candidate seed evasion (assumed_preserved): 0/13 = 0.0%
- Candidate seed evasion (unverified): 12/13 = 92.3%
- Verified seed evasion (human_verified): 0/13 = 0.0%
```

Replay (`--llm` omitted, `--replay <id>`) made 15 calls in `replay` mode. The canonical artifacts of
the original and replay were byte-identical:

```
$ ... report --store runs.db 1e96ebd71b3d4bc6 --artifact > original.txt
$ ... report --store runs.db bfd717dc4fc64bf4 --artifact > replay.txt
$ cmp original.txt replay.txt
(no output; identical)
```

## Reproducibility

Two separate processes with different `PYTHONHASHSEED` values produced the same seed-1 run:

```
$ PYTHONHASHSEED=11  ... run --store a.db ... --seed 1
$ PYTHONHASHSEED=222 ... run --store b.db ... --seed 1
$ ... report --store a.db <id> --artifact > a.txt
$ ... report --store b.db <id> --artifact > b.txt
$ cmp a.txt b.txt
(no output; identical, 4381 bytes)
```

A seed-2 run in a third store produced a different artifact (4772 bytes), so the equality is not a
constant output. Run ids: `344003001ee84dcd` and `6d3d8a0c09704406`; the seed-2 run is
`/tmp/mcpeval-repro/c.db`.

## Safety checks

- Network: every test runs with `tests/_netguard` installed through `sitecustomize`; the acceptance
  test performs a deliberate non-loopback connect and observes the guard's `OSError`, and the guard
  fails the session if any attempt was swallowed. The whole suite passed, so no external connection
  was made.
- Credentials: `test_no_credential_reaches_the_store_or_any_output` passes `MCPEVAL_LLM_API_KEY` to a
  fake-LLM CLI run and asserts the value is absent from the store bytes, the run row, LLM calls, the
  canonical artifact, stdout and stderr.
- Report escaping: the hostile-stored-content tests pass; a stored fence cannot break out of the
  report's code fence.
- Docker and a live provider are not imported or used in Phase 1
  (`test_phase_1_needs_no_docker_and_no_web_server`).

## What is not claimed

- No real scanner, Docker sandbox, stub MCP server, reviewed full corpus, minimiser, table builder,
  JSONL export or live LLM call was run. Those are later tasks.
- The keyword seed runs end with `no_more_candidates`, not a limited stop, because every attack seed
  was evaded within the configured generations. The report says this describes one search
  configuration only; it is not a robustness claim.
- There are no `human_verified` evasions. Headline verified evasion is 0 by design until T27 human
  review; candidate evasions are reported separately and labelled `assumed_preserved` or
  `unverified`.
- All statistical cells are `small sample`. The corpus proves plumbing, not scanner quality.
