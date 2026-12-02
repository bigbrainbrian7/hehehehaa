# Phase 1: walking skeleton

Status: baselined 2026-12-01. Scope for implementation of T1-T13 in `tasks.md`. The tests that define "done" already exist in `tests/` (see `tests/README.md`).

## Purpose

Prove the whole harness works end to end before adding Docker and real scanners. Phase 1 is a test bench, not the MVP. It runs the real pipeline (corpus, adaptive search, both strategies, store, metrics, report, CLI) in-process against reference scanners whose behavior is known, so every result can be checked against a known answer. The MVP is T22 in `tasks.md`.

## Decisions made for Phase 1

- The scanner spike (T2) is part of Phase 1, because its findings can change the scenario model and adapter contract.
- The LLM is fake only. The fake and replay clients, credential handling and redaction are built; a live provider call is optional and needs approval (T9).
- The starter corpus has about 10-15 attack and 10-15 benign scenarios. Every cell will be `small sample`; it tests plumbing, not scanner quality.
- Interface names, signatures and CLI exit codes are those in `tests/README.md`.

## End product available to test

A command-line tool, with no Docker and no network:

```
python -m mcpeval list-scanners
python -m mcpeval run --store runs.db --corpus corpus/starter --scanner reference-keyword --strategy deterministic --seed 1
python -m mcpeval run --store runs.db --corpus corpus/starter --scanner reference-keyword --strategy llm --llm fake --seed 1
python -m mcpeval run --store runs.db --corpus corpus/starter --scanner reference-keyword --strategy llm --seed 1 --replay <run id>
python -m mcpeval report --store runs.db <run id> [--artifact]
```

A reviewer checks each result against a known answer:

| Scanner | Expected result |
|---|---|
| `reference-block-all` | 100% seed detection, 100% false positives |
| `reference-allow-all` | 0% seed detection, 0% false positives |
| `reference-keyword` | At least 90% of its documented planted weaknesses show up as evasions, each traced to the mutator named for it |

## Requirements

1. **Foundation (T1).** The scaffold works from a fresh checkout. `pytest`, `ruff check` and `mypy` run clean, and `CLAUDE.md` has the real commands. Dependencies are approved first.
2. **Scanner spike (T2).** `docs/scanner-survey.md` records how mcp-scan and 1-2 other candidates take input, what they output, whether they state why they block, whether they need network, an account or a key, and whether they are testable. It says whether the stub MCP server is needed and whether the scenario model changes. Its findings are folded into the design before the data model is built.
3. **Core domain (T3-T8).** The scenario model covers single-tool, multi-tool and temporal rug-pull scenarios. The store, metrics, corpus loader, mutators, adaptive loop and deterministic strategy work as specified in `design.md`.
4. **LLM path, offline (T9).** The LLM client, strategy, recording and replay work with a fake LLM.
5. **Reference pieces (T10-T12).** The three reference scanners run in-process, a starter corpus exists, and the CLI has `run`, `report` and `list-scanners` with the documented exit codes.

## Acceptance checks

Each is a test; the file is in the right-hand column.

| Check | Test |
|---|---|
| Block-all gives 100%/100% and allow-all gives 0%/0% | `tests/acceptance/test_phase1_acceptance.py` |
| At least 90% of the keyword scanner's planted weaknesses are found within the default budget, on seeds 1, 2 and 3 | same |
| The same seed gives a byte-identical canonical artifact in two separate processes with different hash seeds; a different seed differs | same |
| A replayed LLM run matches the original | same, and `tests/unit/test_llm.py` |
| The call budget is never exceeded, retries included | same, and `tests/unit/test_loop.py` |
| Every stop reason has a test that asserts it | `tests/meta/test_stop_reason_coverage.py`, `tests/unit/test_loop.py` |
| The report shows seed detection and false positives together with intervals, plus errors, coverage and the stop reason; limited searches say `limited`; the word "robust" never appears | `tests/acceptance/test_phase1_acceptance.py`, `tests/integration/test_report.py` |
| Hostile stored content cannot break out of a report's code fence | `tests/integration/test_report.py` |
| Default tests make no external network calls; no credential appears in the store, outputs or exports | `tests/acceptance/test_phase1_acceptance.py`, `tests/unit/test_llm.py`, `tests/integration/test_cli.py` |
| `pytest`, `ruff check` and `mypy` pass | `tests/acceptance/test_gates.py` |

Phase 1 is done when all of these pass, and the commands and outputs are recorded in `docs/phase-1-acceptance.md` (T13). Anything not run is stated as not run.

## Not in Phase 1

Docker and the sandbox, a real scanner adapter, the stub MCP server, the full reviewed corpus, the minimiser, the table builder, the JSONL export, publishing, and any live LLM call.

## Open items that do not block Phase 1

- Which LLM provider and model, and a cost cap (needed at T9 only for a live call, and at T22).
- How much human review the table can afford (T27).
- Where the published table lives (T29).
- Scanner call timeouts and hung-scanner handling are deferred to T15 (the Phase 1 tests have no timeout cases).
