# What is missing from the MVP (T22)

Updated 2026-12-01. The MVP milestone in `tasks.md` is T22: "A real scanner run in the sandbox
against the reviewed corpus with both strategies, and a run report. First point that answers 'what
does this scanner miss?'"

## Current state

The pipeline is implemented and one real scanner has run through the sandbox on the reviewed corpus.
`docs/phase-3-mvp.md` records the configuration and the counts. Summary:

| Item | Value |
|---|---|
| Scanner | `cisco-static` (`cisco-ai-mcp-scanner==4.8.8`, offline YARA static mode) |
| Image | `localhost/mcpeval-cisco@sha256:a0ff7798…` (local build) |
| Corpus | `corpus/reviewed`, 30 attack / 41 benign, hash `3327c576…` |
| Deterministic run | `1c92f243d1014d0e`, `generation_limit`, 73 calls |
| LLM run | `ba518188e7ec4c40`, `plateau`, 62 calls, `fake-model` |
| Seed detection | 11/20 = 55.0% |
| Seed false positives | 0/29 = 0.0% |
| Coverage / unsupported | 49/49 / 22 |
| Errors | 0 |
| Candidate evasion | 10/11 deterministic, 10/11 fake LLM |

T22 is **not ticked**. The following gaps are what keep the MVP from being acceptance-complete.

## Blocking gaps

1. **No live LLM attacker.** The LLM half used `--llm fake` (`fake-model`), the built-in deterministic
   rewriter. T22's LLM-guided strategy is supposed to use an approved provider and credential (T9).
   Nobody has approved a provider, model, cost cap or credential, and `--llm live` currently raises
   "no live LLM provider is configured in this build". Required: choose and approve a provider/model,
   add the transport (or inject one), run with a real model, and record calls, refusals, rejected
   responses, tokens/cost and the resulting metrics. Until then the "LLM column" is a plumbing check,
   not evidence about an LLM.
2. **Reproducibility evidence is absent.** T22 requires a deterministic rerun with the same seed and
   an LLM replay to match the originals. Both were started and stopped on instruction; no run ids or
   artifact comparison exist. Required: rerun deterministic with the same corpus/image/budget/seed,
   replay the LLM run with `--replay <llm run id>`, compare canonical artifacts, and record the run
   ids and byte equality.
3. **T22 is not signed off.** The task stays unchecked until gaps 1 and 2 produce evidence, the counts
   are hand-checked against the store, and any surprises are folded into `docs/scanner-survey.md`.
4. **One seed, one host, one run.** The results are a single seed 1 run with a 120-call budget. No
   seed variance or repeated-request scanner variance is measured. T22 asks for selected identical
   requests to measure scanner variance; that was not done.

## Known coverage and environment limits

- Cisco static mode cannot express ordered steps. 22 reviewed scenarios are unsupported: 5
  `output_injection`, 5 `rug_pull` and 12 benign output/update scenarios. The MVP answers only for
  the 49 eligible scenarios; it says nothing about those classes.
- Docker is absent on this NixOS host. The sandbox ran through rootless Podman 6.1.4 with the same
  isolation profile; `design.md` D6 records the CLI-compatible runtime decision. A Docker run has not
  been observed.
- The image digest is a local build digest, not a registry-published digest. Another host cannot yet
  reproduce the image by reference alone.
- Every cell is `small sample`, and both runs stopped `limited` (`generation_limit`, `plateau`). The
  numbers are not a robustness claim.
- The run has not been repeated by a second person.

## Not part of the MVP, but still open in Phase 3

- **T23:** a second scanner adapter, using only the adapter/image contract. It has not started.

## Completion checklist

1. Approve a live LLM provider/model/cost cap; configure the transport and credential. Do not store
   or log the credential.
2. Run both strategies with the same seed, corpus, image and budgets, with the live LLM for the LLM
   half. Record model id, calls, refusals, rejected responses and cost.
3. Run the deterministic rerun and the LLM replay. Compare canonical artifacts and record run ids.
4. Hand-check generation-0, variant, unsupported, error and coverage counts; record the stop reasons
   and their `limited` wording.
5. Tick T22 in `tasks.md` and update `docs/phase-3-mvp.md` with the live-model and reproducibility
   evidence. State anything still unrun.
6. Then start T23 (second scanner) if the MVP is accepted.

## Already verified (not missing)

- T14-T21 are implemented with tests: protocol/runner, sandbox isolation and cleanup, sandboxed
  client/orchestrator, reviewed corpus, T20 reference-scanner validation, cisco-static mapping.
- `uv run pytest -q`: 711 passed, 18 skipped without a runtime.
- With Podman: sandbox 9/9, sandboxed orchestrator 4/4, T20 4/4, cisco adapter 8/8.
- `uv run --no-project ruff check .` and `uv run mypy` pass.
- The T22 real-scanner run and its report are in `docs/phase-3-mvp.md`; the T20 run ids are in
  `docs/harness-validation.md`.
