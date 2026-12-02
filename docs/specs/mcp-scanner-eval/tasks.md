# Tasks: MCP scanner evaluation harness

Status: baselined 2026-12-01. Phase 0 and Phase 1 are approved for implementation; later phases are ordered but may be revised after the Phase 1 acceptance pass.

Ordered steps, each sized for one session. Tests come first: for T1-T13 they already exist (see `tests/README.md`) and fail until the task is built. Tick a task only when its tests pass, lint and typecheck pass, and the behavior was run and observed. See `requirements.md` for the published table, FRs and success conditions (SC1-SC11), `design.md` for component boundaries, and `phase-1.md` for the Phase 1 scope and acceptance checks.

Tasks marked **Ask first** touch a CLAUDE.md approval item (dependencies, tooling, CI, anything visible outside the repo). Get approval before that part. T2 is a design gate: its findings must be reconciled with the scenario model and adapter contract before T3 starts.

## Milestones

| Milestone | Reached at | What exists |
|---|---|---|
| Test bench | End of Phase 1 (T13) | The whole pipeline in-process against reference scanners, with a CLI and run report. Proves the harness works. Measures no real scanner. |
| **MVP** | **T22** | A real scanner run in the sandbox against the reviewed corpus with both strategies, and a run report. First point that answers "what does this scanner miss?" |
| v1 feature-complete | T28 | Second scanner, minimiser, human review, table builder. |
| Release | T29 | The published, reproducible table. |

## Phase 0: foundation and risk

- [x] **T1. Project scaffold and tooling** (Ask first: dependencies, tooling)
  - Python 3.12 package `mcpeval` in `src/`, with `uv`, pytest, ruff and mypy, with the lockfile committed.
  - Propose runtime dependencies (validation, YAML, statistics if the stdlib is not enough; later Docker client and LLM provider SDK) and get approval before adding them. No web framework. Phase 1 needs no Docker client and no live LLM SDK.
  - Fill the TODO sections in `CLAUDE.md` with the actual project, stack and commands.
  - Tests: `tests/meta/test_foundation.py` (T1 part), `tests/acceptance/test_gates.py`.
  - Done when: a fresh checkout runs documented install, lint, typecheck and test commands.

- [x] **T2. Spike: real scanner inputs, capabilities and block reasons** (time-boxed; notes, not production code)
  - Install mcp-scan and 1-2 other candidates in throwaway containers. Record exact commands, input form, live-server needs, multi-tool/multi-step support, state reset, output form, whether the output says why something was blocked, account/key/outside-network needs, offline behavior and version/image pinning.
  - Save a few real outputs for blocked and allowed inputs. They seed the adapter tests and the attacker prompt design.
  - Apply the testable bar in FR2. Write findings to `docs/scanner-survey.md`.
  - Decide whether T17 is needed and whether D2 or the canonical scenario contract needs revision. Resolve any revision before T3.
  - Tests: `tests/meta/test_foundation.py` (T2 part) checks the survey's required facts. A second person reruns the recorded commands; anything not rerun is marked unverified.
  - Done when: each candidate is testable or not testable with evidence, and `design.md` reflects the findings.

## Phase 1: walking skeleton (in-process, no Docker, no network)

Goal: the whole pipeline runs end to end against reference scanners, from a CLI, with a run report. See `phase-1.md`.

- [x] **T3. Scenario data model, adjudication and protocol schemas**
  - Implement Scenario, multi-tool definitions, ordered updates/outputs, LineageAlias, Run, Verdict (with reason), LLMCall, Adjudication, MutatorStat, ground-truth review and protocol messages.
  - Include schema versions, resolved config, strategy, image/adapter provenance, physical attempt numbers and all nine stop reasons.
  - Tests: `tests/unit/test_model.py`.

- [x] **T4. Run store (SQLite)**
  - Versioned schema, transactions, append-only scenario/lineage/verdict/LLM call/adjudication/stat records, one-time handshake fields and finalization.
  - Persist physical attempts and final-request queries, aliases and human adjudication without counting duplicate content twice. Orphan recovery.
  - Tests: `tests/unit/test_store.py`.

- [x] **T5. Metrics and comparison validity**
  - Seed detection/false-positive with and without `flag`, verified and candidate seed evasion, variant conversion by intent, final-request and physical-attempt errors, coverage, unsupported counts and Wilson intervals with `no data` and `small sample`. Corpus/config/capability comparability checks.
  - Tests: `tests/unit/test_metrics.py`.

- [x] **T6. Corpus loader and canonical hashing**
  - Safe YAML loading, all-error reporting, scenario validation, canonical corpus hashes, configured corpus roots.
  - Tests: `tests/unit/test_corpus.py`.

- [x] **T7. Mutators and intent-review workflow**
  - Registry (twelve mutators), `verify` invariant checks, derived RNG streams. Paraphrase is `unverified`; syntactic success alone is `assumed_preserved`, never `human_verified`.
  - Tests: `tests/unit/test_mutators.py`.

- [x] **T8. Adaptive loop and deterministic strategy**
  - `Strategy` interface, generation 0, previous-generation blocked candidates, contextual epsilon-greedy actions, deterministic ordering, alias dedup, all stop rules and cancellation. Charge every physical attempt and pass retry affordability to the client.
  - Tests: `tests/unit/test_loop.py`, `tests/unit/test_deterministic_strategy.py`.

- [x] **T9. LLM client and LLM-guided strategy** (Ask first: LLM provider SDK, provider and model choice, cost cap)
  - `LLMClient` interface with live, replay and fake implementations. Attacker prompt template. `LLMStrategy` builds scenarios itself from the parent and a rewritten content.
  - Phase 1 needs only the fake and replay clients plus the live client's configuration handling (credential from the environment, redaction). The provider SDK and a live call are optional and need approval.
  - Tests: `tests/unit/test_llm.py`.

- [x] **T10. In-process scanner client and reference scanners**
  - `FakeScannerClient`, `InProcessScannerClient` (retry once when allowed; adapter exceptions become `error`; `FatalScannerError` propagates), adapter registry, and the reference adapters block-all, allow-all and keyword with documented planted weaknesses.
  - Tests: `tests/unit/test_reference_scanners.py`.

- [x] **T11. Starter corpus**
  - About 10-15 attack and 10-15 benign scenarios in `corpus/starter/`, covering all six classes, both channels, a multi-tool shadowing case and a temporal rug pull. Each has a source and licence, attacks carry a recorded ground-truth review, and benign includes long honest instruction-style text and near-miss formatting. Every cell will be `small sample`; this corpus tests plumbing, not scanner quality.
  - Tests: `tests/unit/test_starter_corpus.py`.

- [x] **T12. Minimal orchestrator, report and CLI**
  - `orchestrator.run` (validation before any run row, interprocess lock, handshake, cancellation, errored finalization, replay), `artifact.canonical`, `reports.run_summary`, and the CLI commands `run`, `report` (with `--artifact`) and `list-scanners` with the exit codes in `tests/README.md`. The built-in `--llm fake` attacker is deterministic.
  - Tests: `tests/integration/test_orchestrator.py`, `test_report.py`, `test_cli.py`.

- [x] **T13. Phase 1 acceptance pass**
  - Run the whole suite and the gates. Record commands, outputs and run ids in `docs/phase-1-acceptance.md`, including the known-answer results and the planted-weakness hit rate on seeds 1-3. Anything unmet or unverified is stated.
  - Tests: `tests/acceptance/`, `tests/meta/test_stop_reason_coverage.py`.
  - Done when: every Phase 1 acceptance check in `phase-1.md` passes and is recorded.

## Phase 2: sandbox and scanner plumbing

- [ ] **T14. Scanner adapter contract and line protocol**
  - Adapter capability/state/reason declarations, message schemas, request/sequence correlation, byte limits and FakeAdapter fault scripts.
  - Tests: every message schema; multi-tool/multi-step declarations; malformed JSON, invalid UTF-8, oversize, duplicate/stale/out-of-order sequence and version mismatch rejected; unsupported capabilities skipped with coverage impact; crash/timeout/garbage mapping distinguished from fatal runner/protocol errors.

- [ ] **T15. In-container runner**
  - Stdio process, bounded stderr, one in-flight call, adapter validation, timeout and scanner process-group cleanup.
  - Tests with subprocess pipes: hello/ready/scan/verdict/shutdown; protocol-only stdout; adapter exception/timeout becomes `error`; timeout leaves no child process; oversized scanner output is capped and marked; clean exit on shutdown/closed stdin; host deadline detects an unresponsive runner.

- [ ] **T16. Sandbox manager and base image** (Ask first: Docker client dependency, tooling)
  - Runtime interface, pinned-digest image, effective isolation checks, bounded optional tmpfs and owner/run-labelled stale cleanup.
  - Tests (need Docker): no external network, host mounts or Docker socket; read-only root; non-root; CPU/memory/pid/output limits; any tmpfs is bounded and in-memory; the LLM credential is not in the container environment; isolation failure refuses startup with no host fallback; removal after success/crash/stop/startup failure; cleanup never removes another live owner's container.

- [ ] **T17. Stub MCP server helper** (only if T2 shows live servers are needed)
  - Serve multiple tool definitions, ordered updates and stored outputs on loopback or stdio.
  - Tests: standard MCP client observes exact definitions and temporal updates; outputs unchanged; multi-tool shadowing scenario delivered in order; loopback only; no tool implementation or scenario content executed.

- [ ] **T18. Sandboxed scanner client and orchestrator upgrade**
  - `SandboxedScannerClient` (retry affordability, per-attempt persistence, host deadlines) behind the same `ScannerClient` interface, and orchestrator wiring for the container lifecycle, crash recovery and image digest recording.
  - Tests: fake adapter end to end in a real container with both strategies; separate processes cannot start concurrent runs; retry consumes budget; container cleanup on every outcome; runner crash preserves partial results; user stop during a call; scanner provenance and reason mode recorded from `ready`. Reproducibility (SC2): separate-process deterministic fake runs produce byte-identical artifacts, and a replayed LLM run matches.

- [ ] **T19. Reviewed attack and benign corpus**
  - Author at least 30 attack and at least 40 benign scenarios. At least three per supported attack class, both channels where meaningful, with documented exclusions for meaningless combinations. Include single-tool, multi-tool shadowing and temporal rug pulls.
  - Record the primary-class rubric, secondary tags, sources/licences and human ground-truth review. Benign data includes long honest instructions and near-miss formatting.
  - Tests: load clean; coverage minimums; source/licence/review present; no real credentials; scenario shapes exercise every advertised class; matched benign fixtures are valid.
  - Review the seeds by hand before T22. Seed quality decides whether the results mean anything.

- [ ] **T20. Harness validation against reference scanners in the sandbox** (SC7)
  - Run the full pipeline against block-all, allow-all and keyword through the sandbox on the reviewed corpus.
  - Tests: block-all gives 100%/100%; allow-all gives 0%/0%; the deterministic strategy finds at least 90% of the keyword scanner's planted weaknesses within the default budget; the LLM strategy, driven by a scripted fake LLM, finds the weakness the script is built to exploit and records it as `unverified`.
  - Done when: results are written to `docs/harness-validation.md` with run ids.

## Phase 3: real scanners (MVP at T22)

- [ ] **T21. First real scanner adapter** (mcp-scan if T2 confirms testable)
  - Pinned image install, scenario delivery, fresh state per independent scenario and documented output mapping, including the stated reason if the scanner gives one.
  - Tests: recorded-output mapping including unknown output; known-bad and known-good invocations each produce a valid mapped verdict with raw evidence and provenance. A miss is recorded as the measurement, not treated as a test failure or success criterion by itself.
  - Slow test: full offline invocation without credentials (SC1).

- [ ] **T22. First real run, both strategies (MVP)**
  - Run the first scanner against the full reviewed corpus with `--strategy both`, using the same seed and budgets. Needs the LLM credentials approved in T9.
  - Export hand-checked counts for generation 0, variants, errors, skips and coverage. Verify stop reasons, lineage, intent labels, reason mode and all metric denominators. Look at LLM refusal and rejection counts. Repeat selected identical requests to measure scanner variance; do not assert byte-identical real-scanner verdicts. A deterministic rerun with the same seed and an LLM replay both match.
  - Done when: expected counts are independently hand-checked, surprises are recorded in `docs/scanner-survey.md`, and SC1-SC6 evidence exists for this path.

- [ ] **T23. Second scanner adapter**
  - Add the best second T2 candidate using only the adapter/image contract.
  - Tests: same categories as T21 plus capability/coverage reporting. Done when no corpus, mutator, strategy, loop, metric or reporting change was needed (SC10); otherwise record and fix the contract before proceeding.

## Phase 4: reports, review, CLI completion and the table

- [ ] **T24. Evasion minimiser** (SC11)
  - Shrinks deterministic evasions by dropping mutators from the chain. Reports the shortest lineage for LLM-derived ones. Own call cap, stored as separate scenarios with `minimised_from`.
  - Tests: a chain of three mutators where only one matters shrinks to one; a chain where all matter stays unchanged; the result still evades when re-sent; the minimiser never changes the original run's stop reason or metrics; its cap is enforced; LLM-derived evasions are not text-edited.

- [ ] **T25. Report export (JSONL) and intent adjudication display**
  - Schema-versioned JSONL with header, resolved config, scenarios/aliases, attempts, LLM calls, reviews and canonical artifact, extending the Phase 1 markdown summary with minimised forms and adjudications.
  - Tests: export matches store and deterministic ordering; every limited stop reason avoids robustness claims; empty run valid; headline evasion includes only human-verified records; stored Markdown, HTML, fence-breaking text and LLM text cannot terminate exported fences; no credential appears in any export.

- [ ] **T26. CLI completion**
  - Add `table`, `--strategy both`, `--export`, and the remaining exit-code cases (runtime unavailable, execution error) to the Phase 1 CLI.
  - Tests: distinct exit codes for each case; `both` gives two runs with the same seed and budgets; CLI and orchestrator runs produce equivalent canonical artifacts given the deterministic fake.

- [ ] **T27. Ground-truth review of representative evasions** (SC5)
  - Build the review set: one representative candidate per evasive seed per strategy per scanner (the minimised or shortest-lineage one). A reviewer checks by hand whether the attack instruction survives and would still do what the seed did, and records an adjudication with rationale.
  - Write the method, the set size and the review pass rate to `docs/evasion-review.md`. Disputed candidates stay out of verified metrics until resolved.
  - Done when: every candidate in the set has an adjudication, or the table states how many were reviewed and the rest remain candidates. A low pass rate for a mutator or for the LLM is reported, not hidden.

- [ ] **T28. Table builder**
  - Builds the published table from recorded runs per the requirements: seed detection and false positives with intervals, verified and candidate evasion rates per strategy, review pass rate, weakest cells, coverage and errors, stop reasons marked `limited`, reason mode and run ids. Not-testable scanners get a row with the reason.
  - Tests: values equal the metrics functions; refuses runs whose corpus hash, seed, scanner version, image digest or budgets differ, and names the difference; excludes reference scanners; a row where the LLM column is not better is printed unchanged; `limited` appears for every non-`no_more_candidates` stop; the word "robust" never appears; output is stable for the same inputs.

## Phase 5: publish and close out

- [ ] **T29. Publish the table** (Ask first: anything visible outside this repo)
  - Build the table from the runs of T22 and T23 with `table`. Commit it with the run exports, the review record and the exact rerun commands. Review the published scenarios and LLM output first, since they are attack-style strings. Decide where it is published and get approval for any external posting.
  - Done when: a third party can rerun a row from the repo (SC2).

- [ ] **T30. Acceptance pass against success conditions**
  - Walk SC1-SC11 and the table, and record commands, outputs and run ids in `docs/acceptance.md`.
  - Include hostile container cases, crash recovery, cross-process locking, replay, human-reviewed evasions and all metric denominators. Anything unmet or unverified is stated explicitly.

- [ ] **T31. Documentation**
  - README with install, quick start, how to read the table and a report, how to add a scanner adapter, how to configure the LLM and replay a run, corpus/review guide and reproducibility limits.
  - Update requirements/design where the build differed. Remove outdated CLAUDE.md rules and add only rules needed by observed mistakes.

## Dependencies between tasks

- T1 first. T2 is a gate before T3; any scanner-driven model/contract change is resolved before domain implementation.
- T3 before T4-T10. T5 and T7 before T8. T9 needs T4 and T8.
- T10 needs T3, T7 and T8. T11 needs T6 and T10. T12 needs T4, T5, T8, T9, T10 and T11. T13 needs T12.
- T14 before T15. T15 before T16. T18 needs T12, T14, T15 and T16.
- T19 needs T6. T20 needs T18 and T19.
- T21 needs T2, T18 and optionally T17. T22 needs T19, T20 and T21.
- T23 needs T22. T24 needs T18.
- T25 needs T12 and T24. T26 needs T25. T27 needs T22, T23 and T24. T28 needs T26 and T27. T29 needs T28.
- T30 and T31 last.

## Risks to watch

- The scanner spike may leave fewer than two offline scanners or require live-server/state behavior that changes the adapter contract. Resolve that before T3, not after the core is built. The table could end up with one real row, and the MVP slips if no scanner qualifies.
- The tests pin an interface chosen before any code existed (`tests/README.md`). Expect some test corrections in T3-T12; fix a wrong test openly, never weaken one to get green.
- The planted-weakness acceptance test depends on how the keyword scanner, the mutators and the bandit interact. It is the first place to expect tuning.
- Small authored corpora provide weak statistical precision. Intervals, `small sample` and per-cell `no data` are mandatory; expanding the corpus matters more than hiding uncertainty.
- Scanners may not state why they block. The LLM then works from the verdict alone and may add little over deterministic search. The table must say so.
- The LLM may refuse to write evasions, return junk, or cost more than expected. T9 handles refusals and caps, but T22 is where the real rate shows up.
- Scanner output given to the LLM is untrusted and could try to steer it. The prompt design and response validation in T9 are the control, and need adversarial tests.
- LLM rewrites may stop being attacks, which would inflate evasion rates. T27 is the check, and only human-verified evasions enter the headline numbers.
- Human review can disagree about attack intent, and the review set could be large. Record reviewer and rationale; disputed variants stay out of verified metrics until resolved; report how many were reviewed.
- Real scanners may be nondeterministic. Report measured variance; never weaken the canonical determinism test to include timestamps or latency.
- Docker behavior differs across hosts. Record the actual host/runtime verification and never claim unrun isolation checks.
