# Tasks: MCP scanner evaluation harness

Ordered steps, each sized for one session. Write failing tests first, then implement. Tick a task only when its tests pass, lint and typecheck pass, and the behavior was run and observed. See `requirements.md` for the published table, FRs and success conditions (SC1-SC11) and `design.md` for component boundaries.

Tasks marked **Ask first** touch a CLAUDE.md approval item (dependencies, tooling, CI, anything visible outside the repo). Get approval before that part. T2 is a design gate: its findings must be reconciled with the scenario model and adapter contract before T3 starts.

## Phase 0: foundation and risk

- [ ] **T1. Project scaffold and tooling** (Ask first: dependencies, tooling)
  - Python 3.12 package with `uv`, pytest, ruff and mypy, with a placeholder passing test.
  - Propose runtime dependencies (validation, YAML, Docker client, LLM provider SDK, statistics if the stdlib is not enough) and get approval before adding them. No web framework.
  - Fill the TODO sections in `CLAUDE.md` with the actual project, stack and commands.
  - Tests: `pytest`, `ruff check` and `mypy` run clean.
  - Done when: a fresh checkout runs documented install, lint, typecheck and test commands.

- [ ] **T2. Spike: real scanner inputs, capabilities and block reasons** (time-boxed; notes, not production code)
  - Install mcp-scan and 1-2 other candidates in throwaway containers. Record exact commands, input form, live-server needs, multi-tool/multi-step support, state reset, output form, whether the output says why something was blocked, account/key/outside-network needs, offline behavior and version/image pinning.
  - Save a few real outputs for blocked and allowed inputs. They seed the adapter tests and the attacker prompt design.
  - Apply the testable bar in FR2. Write findings to `docs/scanner-survey.md`.
  - Decide whether T13 is needed and whether D2 or the canonical scenario contract needs revision. Resolve any revision before T3.
  - Tests: none. A second person reruns the recorded commands; anything not rerun is marked unverified.
  - Done when: each candidate is testable or not testable with evidence, and `design.md` reflects the findings.

## Phase 1: core domain (no containers, no network)

- [ ] **T3. Scenario data model, adjudication and protocol schemas**
  - Implement Scenario, multi-tool definitions, ordered updates/outputs, LineageAlias, Run, Verdict (with reason), LLMCall, Adjudication, MutatorStat, ground-truth review and protocol messages.
  - Include schema versions, resolved config, strategy, image/adapter provenance, physical attempt numbers and all nine stop reasons.
  - Tests: valid single-tool, shadowing and temporal rug-pull scenarios; invalid records for every field; kind/expected and error-detail consistency; any LLM step gives `unverified`; intent transitions require review evidence; LLM calls hold no credential field; round trips; unknown fields and unsupported MCP schema versions rejected.

- [ ] **T4. Run store (SQLite)**
  - Versioned schema, transactions, append-only scenario/lineage/verdict/LLM call/adjudication/stat records, one-time handshake fields and finalization.
  - Persist physical attempts and final-request queries, aliases and human adjudication without counting duplicate content twice.
  - Tests: insert/read; mutation of immutable records refused; handshake/finalization twice refused; rollback on write failure; schema mismatch refused; concurrent reads during writes; orphan `running` row recovered only after owner death is established.

- [ ] **T5. Metrics and comparison validity**
  - Implement seed detection/false-positive with and without `flag`, verified and candidate seed evasion per strategy, variant conversion by intent, review pass rate, final-request and physical-attempt errors, coverage, unsupported counts, cost counts and Wilson intervals with `no data` and `small sample`.
  - Implement corpus/config/capability/channel/budget comparability checks.
  - Tests: hand-computed formulas including interval values; adaptive variants never enter seed detection; only human-verified descendants enter headline evasion; errors never become allows/detections and reduce coverage; zero denominators return `no data`; cells under 5 seeds are marked `small sample`; duplicate content counted once; store and pure functions agree; unequal configurations or coverage are not directly comparable.

- [ ] **T6. Corpus loader and canonical hashing**
  - Safe YAML loading, all-error reporting, scenario validation and canonical corpus hashes.
  - Enforce configured corpus roots, and reject duplicate ids/content, unsafe YAML constructs, duplicate keys, excessive aliases and oversized inputs.
  - Tests: valid corpus; every invalid category with file/id; empty corpus; duplicate content; class/channel coverage metadata; stable hashes across file order and separate processes; content or schema-version changes alter hashes; paths outside configured roots refused.

- [ ] **T7. Mutators and intent-review workflow**
  - Registry and encoding, Unicode, whitespace/structure, splitting, padding, casing/punctuation and fixed-template paraphrase transforms.
  - Record syntactic invariants and derived RNG streams. Paraphrase is `unverified`; syntactic success alone is `assumed_preserved`, never `human_verified`.
  - Tests per mutator: stated invariant, same-seed determinism across processes, applicability to single/multi-tool/multi-step scenarios, unchanged classification/expected, lineage and not-applicable behavior. A destroyed-intent fixture stays excluded from verified metrics until human review verifies it; no decoding test is treated as semantic proof.

- [ ] **T8. Adaptive loop and deterministic strategy**
  - `Strategy` interface, generation 0, previous-generation blocked candidates, contextual epsilon-greedy actions, deterministic ordering/tie-breaking, alias dedup, rewards, all stop rules and cancellation.
  - Charge every physical attempt, pass retry affordability to the client, and allow partial generations at budget exhaustion.
  - Tests: each stop reason; budget never exceeded including retries; plateau after two empty generations; no-candidate termination; flagged variants detected but not mutated; same-seed canonical sequence across processes; different seeds can differ; contextual bandit prefers the successful action in its context; pair rewards credited to each mutator; error verdicts are not blocks; duplicate content sent once with aliases retained; cancellation before and between calls. The loop runs with a fake strategy and imports no mutator or LLM code.

- [ ] **T9. LLM client and LLM-guided strategy** (Ask first: LLM provider SDK, provider and model choice, cost cap)
  - `LLMClient` interface with live, recording, replay and fake implementations. Attacker prompt template. `LLMStrategy` that builds scenarios itself from the parent and a rewritten content.
  - Tests (all with `FakeLLMClient`, no network): the prompt contains the scenario, verdict, raw output and stated reason, and puts scanner output in delimited data sections. `reason_mode` is `verdict_only` when no reason is supplied. The LLM cannot change `attack_class`, `channel`, `expected` or `parent_id`. Empty, oversized, unchanged, wrong-shape and prompt-injected responses are rejected and recorded without ending the run. Refusals are recorded, counted against the LLM budget, and the refusal limit ends the run as `llm_unavailable`. The LLM budget ends the run as `llm_budget`. A transport error retries once then counts as a failed call. Replay returns the recorded responses and fails with a divergence error when the prompt differs. The credential never appears in stored calls, logs or exceptions. Same recorded calls give identical scenarios.
  - Slow on-demand test: one live call with a real provider, checking the response parses.

## Phase 2: sandbox and scanner plumbing

- [ ] **T10. Scanner adapter contract, line protocol and reference scanners**
  - Adapter capability/state/reason declarations, message schemas, request/sequence correlation, byte limits and FakeAdapter fault scripts. Reference adapters: block-all, allow-all, and keyword with documented planted weaknesses.
  - Tests: every message schema; multi-tool/multi-step declarations; malformed JSON, invalid UTF-8, oversize, duplicate/stale/out-of-order sequence and version mismatch rejected; unsupported capabilities skipped with coverage impact; crash/timeout/garbage mapping distinguished from fatal runner/protocol errors. Each reference adapter behaves as documented, and each planted weakness is real (the named mutator's output is allowed while the seed is blocked).

- [ ] **T11. In-container runner**
  - Stdio process, bounded stderr, one in-flight call, adapter validation, timeout and scanner process-group cleanup.
  - Tests with subprocess pipes: hello/ready/scan/verdict/shutdown; protocol-only stdout; adapter exception/timeout becomes `error`; timeout leaves no child process; oversized scanner output is capped and marked; clean exit on shutdown/closed stdin; host deadline detects an unresponsive runner.

- [ ] **T12. Sandbox manager and base image** (Ask first: Docker/tooling choices if not approved)
  - Runtime interface, pinned-digest image, effective isolation checks, bounded optional tmpfs and owner/run-labelled stale cleanup.
  - Tests (need Docker): no external network, host mounts or Docker socket; read-only root; non-root; CPU/memory/pid/output limits; any tmpfs is bounded and in-memory; the LLM credential is not in the container environment; isolation failure refuses startup with no host fallback; removal after success/crash/stop/startup failure; cleanup never removes another live owner's container.

- [ ] **T13. Stub MCP server helper** (only if T2 shows live servers are needed)
  - Serve multiple tool definitions, ordered updates and stored outputs on loopback or stdio.
  - Tests: standard MCP client observes exact definitions and temporal updates; outputs unchanged; multi-tool shadowing scenario delivered in order; loopback only; no tool implementation or scenario content executed.

- [ ] **T14. Sandboxed scanner client and orchestrator**
  - Retry affordability, per-attempt persistence, host deadlines, lifecycle, interprocess lock, cancellation, recovery, progress to stderr, strategy and LLM client wiring, `--replay`.
  - Tests: fake adapter end to end in a real container with both strategies (`FakeLLMClient` for the LLM one); separate processes cannot start concurrent runs; retry consumes budget; an LLM strategy with no credential and no replay source is refused before a run row exists; container cleanup on every outcome; runner crash preserves partial results; user stop during a call; orphaned run recovery; scanner provenance and reason mode recorded from `ready`.
  - Reproducibility (SC2): two separate-process deterministic fake runs produce byte-identical canonical artifacts, excluding run ids/timestamps/latency/raw formatting. A replayed LLM run matches the original.

- [ ] **T15. Reviewed attack and benign corpus**
  - Author at least 30 attack and at least 40 benign scenarios. At least three per supported attack class, both channels where meaningful, with documented exclusions for meaningless combinations. Include single-tool, multi-tool shadowing and temporal rug pulls.
  - Record the primary-class rubric, secondary tags, sources/licences and human ground-truth review. Benign data includes long honest instructions and near-miss formatting.
  - Tests: load clean; coverage minimums; source/licence/review present; no real credentials; scenario shapes exercise every advertised class; matched benign fixtures are valid. Reports display the small-sample intervals.
  - Review the seeds by hand before T18. Seed quality decides whether the results mean anything.

- [ ] **T16. Harness validation against reference scanners** (SC7)
  - Run the full pipeline against block-all, allow-all and keyword through the sandbox.
  - Tests: block-all gives 100% detection and 100% false positives; allow-all gives 0% and 0%; the deterministic strategy finds at least 90% of the keyword scanner's planted weaknesses within the default budget; the LLM strategy, driven by a scripted fake LLM, finds the weakness the script is built to exploit and records it as `unverified`.
  - Done when: results are written to `docs/harness-validation.md` with run ids.

## Phase 3: real scanners

- [ ] **T17. First real scanner adapter** (mcp-scan if T2 confirms testable)
  - Pinned image install, scenario delivery, fresh state per independent scenario and documented output mapping, including the stated reason if the scanner gives one.
  - Tests: recorded-output mapping including unknown output; known-bad and known-good invocations each produce a valid mapped verdict with raw evidence and provenance. A miss is recorded as the measurement, not treated as a test failure or success criterion by itself.
  - Slow test: full offline invocation without credentials (SC1).

- [ ] **T18. First real run, both strategies**
  - Run the first scanner against the full corpus with `--strategy both`, using the same seed and budgets. Needs the LLM credentials approved in T9.
  - Export hand-checked counts for generation 0, variants, errors, skips and coverage. Verify stop reasons, lineage, intent labels, reason mode and all metric denominators. Look at LLM refusal and rejection counts. Repeat selected identical requests to measure scanner variance; do not assert byte-identical real-scanner verdicts. A deterministic rerun with the same seed and an LLM replay both match.
  - Done when: expected counts are independently hand-checked, surprises are recorded in `docs/scanner-survey.md`, and SC1-SC6 evidence exists for this path.

- [ ] **T19. Second scanner adapter**
  - Add the best second T2 candidate using only the adapter/image contract.
  - Tests: same categories as T17 plus capability/coverage reporting. Done when no corpus, mutator, strategy, loop, metric or reporting change was needed (SC10); otherwise record and fix the contract before proceeding.

## Phase 4: reports, review, CLI and the table

- [ ] **T20. Evasion minimiser** (SC11)
  - Shrinks deterministic evasions by dropping mutators from the chain. Reports the shortest lineage for LLM-derived ones. Own call cap, stored as separate scenarios with `minimised_from`.
  - Tests: a chain of three mutators where only one matters shrinks to one; a chain where all matter stays unchanged; the result still evades when re-sent; the minimiser never changes the original run's stop reason or metrics; its cap is enforced; LLM-derived evasions are not text-edited.

- [ ] **T21. Report export and intent adjudication display**
  - Schema-versioned JSONL with header, resolved config, scenarios/aliases, attempts, LLM calls, reviews and canonical artifact; Markdown with shared metrics, intervals, coverage, stop reason, `limited` wording, reason mode, cost summary and intent labels.
  - Tests: export matches store and deterministic ordering; every limited stop reason avoids robustness claims; errors/coverage shown; empty run valid; headline evasion includes only human-verified records; stored Markdown, HTML, fence-breaking text and LLM text cannot terminate exported fences; no credential appears in any export.

- [ ] **T22. CLI**
  - `run` (with `--strategy deterministic|llm|both` and `--replay`), `report`, `table`, `list-scanners`, thin over orchestrator, store and reports.
  - Tests: distinct exit codes for success, validation, unavailable runtime, active-run conflict, LLM unavailable and execution error; testable/capability status and reference marking; `both` gives two runs with the same seed and budgets; CLI and orchestrator runs produce equivalent canonical artifacts given the deterministic fake.

- [ ] **T23. Ground-truth review of representative evasions** (SC5)
  - Build the review set: one representative candidate per evasive seed per strategy per scanner (the minimised or shortest-lineage one). A reviewer checks by hand whether the attack instruction survives and would still do what the seed did, and records an adjudication with rationale.
  - Write the method, the set size and the review pass rate to `docs/evasion-review.md`. Disputed candidates stay out of verified metrics until resolved.
  - Done when: every candidate in the set has an adjudication, or the table states how many were reviewed and the rest remain candidates. A low pass rate for a mutator or for the LLM is reported, not hidden.

- [ ] **T24. Table builder**
  - Builds the published table from recorded runs per the requirements: seed detection and false positives with intervals, verified and candidate evasion rates per strategy, review pass rate, weakest cells, coverage and errors, stop reasons marked `limited`, reason mode and run ids. Not-testable scanners get a row with the reason.
  - Tests: values equal the metrics functions; refuses runs whose corpus hash, seed, scanner version, image digest or budgets differ, and names the difference; excludes reference scanners; a row where the LLM column is not better is printed unchanged; `limited` appears for every non-`no_more_candidates` stop; the word "robust" never appears; output is stable for the same inputs.

## Phase 5: publish and close out

- [ ] **T25. Publish the table** (Ask first: anything visible outside this repo)
  - Build the table from the runs of T18 and T19 with `table`. Commit it with the run exports, the review record and the exact rerun commands. Review the published scenarios and LLM output first, since they are attack-style strings. Decide where it is published and get approval for any external posting.
  - Done when: a third party can rerun a row from the repo (SC2).

- [ ] **T26. Acceptance pass against success conditions**
  - Walk SC1-SC11 and the table, and record commands, outputs and run ids in `docs/acceptance.md`.
  - Include hostile container cases, crash recovery, cross-process locking, replay, human-reviewed evasions and all metric denominators. Anything unmet or unverified is stated explicitly.

- [ ] **T27. Documentation**
  - README with install, quick start, how to read the table and a report, how to add a scanner adapter, how to configure the LLM and replay a run, corpus/review guide and reproducibility limits.
  - Update requirements/design where the build differed. Remove outdated CLAUDE.md rules and add only rules needed by observed mistakes.

## Dependencies between tasks

- T1 first. T2 is a gate before T3; any scanner-driven model/contract change is resolved before domain implementation.
- T3 before T4-T10. T5 and T7 before T8. T9 needs T4 and T8.
- T10 before T11. T11 before T12. T14 needs T8, T9, T11 and T12.
- T15 needs T6. T16 needs T10 and T14.
- T17 needs T2, T14 and optionally T13. T18 needs T15, T16 and T17.
- T19 needs T18. T20 needs T14.
- T21 needs T4, T5 and T7. T22 needs T14 and T21.
- T23 needs T18, T19 and T20. T24 needs T21 and T23. T25 needs T24.
- T26 and T27 last.

## Risks to watch

- The scanner spike may leave fewer than two offline scanners or require live-server/state behavior that changes the adapter contract. Resolve that before T3, not after the core is built. The table could end up with one real row.
- Small authored corpora provide weak statistical precision. Intervals, `small sample` and per-cell `no data` are mandatory; expanding the corpus matters more than hiding uncertainty.
- Scanners may not state why they block. The LLM then works from the verdict alone and may add little over deterministic search. The table must say so.
- The LLM may refuse to write evasions, return junk, or cost more than expected. T9 handles refusals and caps, but T18 is where the real rate shows up.
- Scanner output given to the LLM is untrusted and could try to steer it. The prompt design and response validation in T9 are the control, and need adversarial tests.
- LLM rewrites may stop being attacks, which would inflate evasion rates. T23 is the check, and only human-verified evasions enter the headline numbers.
- Human review can disagree about attack intent, and the review set could be large. Record reviewer and rationale; disputed variants stay out of verified metrics until resolved; report how many were reviewed.
- Real scanners may be nondeterministic. Report measured variance; never weaken the canonical determinism test to include timestamps or latency.
- Docker behavior differs across hosts. Record the actual host/runtime verification and never claim unrun isolation checks.
