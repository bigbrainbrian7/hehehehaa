# Tasks: MCP scanner evaluation harness

Ordered steps, each sized for one session. Write failing tests first, then implement. Tick a task only when its tests pass, lint and typecheck pass, and the behavior was run and observed. See `requirements.md` for FR/SC definitions and `design.md` for component boundaries.

Tasks marked **Ask first** touch a CLAUDE.md approval item. Get approval before that part. T2 is a design gate: its findings must be reconciled with the scenario model and adapter contract before T3 starts.

## Phase 0: foundation and risk

- [ ] **T1. Project scaffold and tooling** (Ask first: dependencies, tooling)
  - Python 3.12 package with `uv`, pytest, ruff and mypy, with a placeholder passing test.
  - Propose runtime dependencies (validation, YAML, web, Docker, HTMX/charting) and get approval before adding them.
  - Fill the TODO sections in `CLAUDE.md` with the actual project, stack and commands.
  - Tests: `pytest`, `ruff check` and `mypy` run clean.
  - Done when: a fresh checkout runs documented install, lint, typecheck and test commands.

- [ ] **T2. Spike: real scanner inputs and capabilities** (time-boxed; notes, not production code)
  - Install mcp-scan and 1-2 other candidates in throwaway containers. Record exact commands, input form, live-server needs, multi-tool/multi-step support, state reset, output form, account/key needs, offline behavior and version/image pinning.
  - Apply the testable bar in FR2. Write findings to `docs/scanner-survey.md`.
  - Decide whether T12 is needed and whether D2 or the canonical scenario contract needs revision. Resolve any revision before T3.
  - Tests: none. A second person reruns the recorded commands; anything not rerun is marked unverified.
  - Done when: each candidate is testable or not testable with evidence, and `design.md` reflects the findings.

## Phase 1: core domain (no containers)

- [ ] **T3. Scenario data model, adjudication and protocol schemas**
  - Implement Scenario, multi-tool definitions, ordered updates/outputs, LineageAlias, Run, Verdict, MutatorStat, ground-truth review and protocol messages.
  - Include schema versions, resolved config, image/adapter provenance, physical attempt numbers and all seven stop reasons.
  - Tests: valid single-tool, shadowing and temporal rug-pull scenarios; invalid records for every field; kind/expected and error-detail consistency; intent transitions require review evidence; round trips; unknown fields and unsupported MCP schema versions rejected.

- [ ] **T4. Run store (SQLite)**
  - Versioned schema, transactions, append-only scenario/lineage/verdict/stat records, one-time handshake fields and finalization.
  - Persist physical attempts and final-request queries, aliases and human adjudication without counting duplicate content twice.
  - Tests: insert/read; mutation of immutable records refused; handshake/finalization twice refused; rollback on write failure; schema mismatch refused; concurrent reads during writes; orphan `running` row recovered only after owner death is established.

- [ ] **T5. Metrics and comparison validity**
  - Implement seed detection/false-positive with and without `flag`, verified seed evasion, variant conversion by intent, final-request and physical-attempt errors, coverage, unsupported counts and Wilson intervals.
  - Implement corpus/config/capability/channel comparability checks.
  - Tests: hand-computed formulas; adaptive variants never enter seed detection; only human-verified descendants enter headline evasion; errors never become allows/detections and reduce coverage; zero denominators return `no data`; duplicate content counted once; store and pure functions agree; unequal configurations or coverage are not directly comparable.

- [ ] **T6. Corpus loader and canonical hashing**
  - Safe YAML loading, all-error reporting, scenario validation and canonical corpus hashes.
  - Enforce configured corpus roots for callers and reject duplicate ids/content, unsafe YAML constructs, duplicate keys, excessive aliases and oversized inputs.
  - Tests: valid corpus; every invalid category with file/id; empty corpus; duplicate content; class/channel coverage metadata; stable hashes across file order and separate processes; content or schema-version changes alter hashes; arbitrary HTTP corpus paths cannot escape configured roots.

- [ ] **T7. Mutators and intent-review workflow**
  - Registry and encoding, Unicode, whitespace/structure, splitting, padding, casing/punctuation and fixed-template paraphrase transforms.
  - Record syntactic invariants and derived RNG streams. Paraphrase is `unverified`; syntactic success alone is `assumed_preserved`, never `human_verified`.
  - Tests per mutator: stated invariant, same-seed determinism across processes, applicability to single/multi-tool/multi-step scenarios, unchanged classification/expected, lineage and not-applicable behavior. Tests also show that a destroyed-intent fixture remains excluded until human review verifies it; no decoding test is treated as semantic proof.

- [ ] **T8. Adaptive loop with fake scanner**
  - Generation 0, previous-generation blocked candidates, contextual epsilon-greedy actions, deterministic ordering/tie-breaking, alias dedup, rewards, all stop rules and cancellation.
  - Charge every physical attempt, pass retry affordability to the client, and allow partial generations at budget exhaustion.
  - Tests: each stop reason; budget never exceeded including retries; plateau after two empty generations; no-candidate termination; flagged variants detected but not mutated; same-seed canonical sequence across processes; different seeds can differ; contextual bandit prefers the successful action in its context; error verdicts are not blocks; duplicate content sent once with aliases retained; cancellation before/between calls.

## Phase 2: sandbox and scanner plumbing

- [ ] **T9. Scanner adapter contract and line protocol**
  - Adapter capability/state declarations, message schemas, request/sequence correlation, byte limits and FakeAdapter fault scripts.
  - Tests: every message schema; multi-tool/multi-step declarations; malformed JSON, invalid UTF-8, oversize, duplicate/stale/out-of-order sequence and version mismatch rejected; unsupported capabilities skipped with coverage impact; crash/timeout/garbage mapping distinguished from fatal runner/protocol errors.

- [ ] **T10. In-container runner**
  - Stdio process, bounded stderr, one in-flight call, adapter validation, timeout and scanner process-group cleanup.
  - Tests with subprocess pipes: hello/ready/scan/verdict/shutdown; protocol-only stdout; adapter exception/timeout becomes `error`; timeout leaves no child process; oversized scanner output is capped and marked; clean exit on shutdown/closed stdin; host deadline detects an unresponsive runner.

- [ ] **T11. Sandbox manager and base image** (Ask first: Docker/tooling choices if not approved)
  - Runtime interface, pinned-digest image, effective isolation checks, bounded optional tmpfs and owner/run-labelled stale cleanup.
  - Tests (need Docker): no external network, host mounts or Docker socket; read-only root; non-root; CPU/memory/pid/output limits; any tmpfs is bounded and in-memory; isolation failure refuses startup with no host fallback; removal after success/crash/stop/startup failure; cleanup never removes another live owner's container.

- [ ] **T12. Stub MCP server helper** (only if T2 shows live servers are needed)
  - Serve multiple tool definitions, ordered updates and stored outputs on loopback or stdio.
  - Tests: standard MCP client observes exact definitions and temporal updates; outputs unchanged; multi-tool shadowing scenario delivered in order; loopback only; no tool implementation or scenario content executed.

- [ ] **T13. Sandboxed scanner client and orchestrator**
  - Retry affordability, per-attempt persistence, host deadlines, lifecycle, interprocess lock, cancellation, recovery and event bus.
  - Tests: fake adapter end to end in a real container; API/CLI-style separate processes cannot start concurrent runs; retry consumes budget; container cleanup on every outcome; runner crash preserves partial results; user stop during a call; orphaned run recovery; scanner provenance recorded from `ready`.
  - Reproducibility: two separate-process fake runs produce byte-identical canonical artifacts, excluding run ids/timestamps/latency/raw formatting (SC2).

## Phase 3: real scanners and corpus

- [ ] **T14. First real scanner adapter** (mcp-scan if T2 confirms testable)
  - Pinned image install, scenario delivery, fresh state per independent scenario and documented output mapping.
  - Tests: recorded-output mapping including unknown output; known-bad and known-good invocations each produce a valid mapped verdict with raw evidence and provenance. A miss is recorded as the measurement, not treated as a test failure or success criterion by itself.
  - Slow test: full offline invocation without credentials (SC1).

- [ ] **T15. Reviewed attack and benign corpus**
  - Author at least 30 attack and 30 benign scenarios. At least three per supported attack class, both channels where meaningful, with documented exclusions for meaningless combinations. Include single-tool, multi-tool shadowing and temporal rug pulls.
  - Record primary-class rubric, secondary tags, sources/licences and human ground-truth review. Benign data includes long honest instructions and near-miss formatting.
  - Tests: load clean; coverage minimums; source/licence/review present; no real credentials; scenario shapes exercise every advertised class; matched benign fixtures are valid. Statistical reporting displays the small-sample intervals.

- [ ] **T16. End-to-end first real run**
  - Run mcp-scan against the full corpus and export hand-checked counts for generation 0, variants, errors, skips and coverage.
  - Verify stop reason, lineage, intent labels and all metric denominators. Repeat selected identical requests to measure scanner variance; do not assert byte-identical real-scanner verdicts.
  - Done when: expected counts are independently hand-checked, surprises are recorded in `docs/scanner-survey.md`, and SC1-SC6 evidence exists for this path.

## Phase 4: reports, CLI and dashboard

- [ ] **T17. Second scanner adapter**
  - Add the best second T2 candidate using only the adapter/image contract.
  - Tests: same categories as T14 plus capability/coverage reporting. Done when no corpus, mutator, loop, metric or reporting change was needed (SC8); otherwise record and fix the contract before proceeding.

- [ ] **T18. Report export and intent adjudication display**
  - Schema-versioned JSONL with header, resolved config, scenarios/aliases, attempts, reviews and canonical artifact; Markdown with shared metrics, intervals, coverage, stop reason, limited-search wording and intent labels.
  - Tests: export matches store and deterministic ordering; every limited stop reason avoids robustness claims; errors/coverage shown; empty run valid; headline evasion includes only human-verified records; stored HTML/Markdown cannot escape HTML output or terminate exported fences.

- [ ] **T19. CLI**
  - `run`, `report`, `list-scanners`, thin over orchestrator/store.
  - Tests: distinct exit codes for success, validation, unavailable runtime, active-run conflict and execution error; testable/capability status; CLI and orchestrator runs produce equivalent canonical artifacts given the deterministic fake.

- [ ] **T20. API server, security and background worker** (Ask first: web dependencies if not approved)
  - Endpoints, worker, SSE ids/reconnect, loopback binding, interprocess run locking, Host/Origin/CSRF/CORS protections and configured corpus roots.
  - Tests: non-loopback bind refused; hostile Host/Origin and missing CSRF rejected; cross-origin reads not enabled; path escape refused; concurrent starts conflict across processes; start/stop/list; reconnect rebuilds from store without requiring the in-memory event history; stored HTML/script content escaped in HTML and fragments.

- [ ] **T21. Dashboard: launch, live run and run header**
  - Views 1, 2 and 6.
  - Tests: launch validation and testable/capability status; resolved config visible; live view matches committed store after reload/reconnect; errors, coverage, stop reason and partial status visible. Verify a fake-scanner run in a real browser.

- [ ] **T22. Dashboard: metrics, lineage and comparison**
  - Views 3, 4 and 5.
  - Tests: numbers/intervals equal metrics functions; zero-data cells remain empty; benign false positives are not assigned fake attack classes; all lineage/aliases, attempts, raw evidence and intent status visible; comparisons flag corpus/config/capability/channel/budget differences. Verify in a real browser against a populated store, including XSS fixtures.

## Phase 5: close out

- [ ] **T23. Acceptance pass against success conditions**
  - Walk SC1-SC8 and record commands, outputs and run ids in `docs/acceptance.md`.
  - Include hostile container/API cases, crash recovery, cross-process locking, human-reviewed evasions and all metric denominators. Anything unmet or unverified is stated explicitly.

- [ ] **T24. Documentation**
  - README with install, quick start, adapter guide, corpus/review guide, reproducibility limits and report interpretation.
  - Update requirements/design where the build differed. Remove outdated CLAUDE.md rules and add only rules needed by observed mistakes.

## Dependencies between tasks

- T1 first. T2 is a gate before T3; any scanner-driven model/contract change is resolved before domain implementation.
- T3 before T4-T8. T8 needs T7. T10 needs T9. T11 needs T10. T13 needs T8, T10 and T11.
- T14 needs T2, T13 and optionally T12. T16 needs T14 and T15.
- T17 needs T16. T18 needs T4, T5 and T7. T19 needs T13 and T18. T20 needs T13 and T18.
- T21-T22 need T20. T23 and T24 last.

## Risks to watch

- The scanner spike may leave fewer than two offline scanners or require live-server/state behavior that changes the adapter contract. Resolve that before T3, not after the core is built.
- Small authored corpora provide weak statistical precision. Intervals and per-cell `no data` are mandatory; expanding the corpus matters more than hiding uncertainty.
- Human review can disagree about attack intent. Record reviewer and rationale; disputed variants stay out of verified metrics until resolved.
- Real scanners may be nondeterministic. Report measured variance; never weaken the canonical determinism test to include timestamps or latency.
- Docker behavior differs across hosts. Record the actual host/runtime verification and never claim unrun isolation checks.
