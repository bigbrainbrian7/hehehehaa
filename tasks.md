# Tasks: MCP scanner evaluation harness

Ordered steps, each sized for one session. Write the failing tests first, then implement. Tick a task only when its tests pass, lint and typecheck pass, and you ran it and saw it work. See `requirements.md` for the published table and success conditions (SC1-SC10, in the order of "What must be true behind the table") and `design.md` for components.

Tasks marked **Ask first** touch a CLAUDE.md "ask first" item (dependencies, tooling, CI, anything visible outside the repo). Get approval before doing the marked part.

## Phase 0: foundation and risk

- [ ] **T1. Project scaffold and tooling** (Ask first: dependencies, tooling)
  - Python 3.12 package with `uv`, pytest, ruff, mypy, with a placeholder passing test.
  - Propose the runtime dependency list (data validation, YAML, Docker client, LLM provider SDK, statistics if the stdlib is not enough) and get approval before adding any. No web framework.
  - Fill the TODO sections in `CLAUDE.md` (project, stack, commands) with the real commands.
  - Tests: `pytest`, `ruff check`, `mypy` all run clean on the scaffold.
  - Done when: a fresh checkout runs install, lint, typecheck and test with the documented commands.

- [ ] **T2. Spike: how do real scanners take input and explain a block?** (time-boxed, produces notes, not production code)
  - Install mcp-scan (and 1-2 other candidates) in a throwaway container. Record: input form (definition JSON, config file, live server, proxy), output form (exit code, JSON), whether the output states why something was blocked, need for account, API key or outside network, offline behaviour, version pinning.
  - Save a few real outputs for blocked and allowed inputs. They seed the adapter tests and the attacker prompt design.
  - Apply the "testable" bar from SC1. Write findings to `docs/scanner-survey.md` with the exact commands used.
  - Decide: is the stub MCP server (T13) needed, and does D2 still hold?
  - Tests: none. The deliverable is verified by a second person re-running the recorded commands. Anything not run is marked unverified.
  - Done when: each candidate is marked testable or not testable with a reason, and design.md is updated if D2 changes.

## Phase 1: core domain (no containers, no network)

- [ ] **T3. Data model and schemas**
  - Payload, Run, Verdict, LLMCall, MutatorStat, protocol messages, as validated types per `design.md`.
  - Tests: valid and invalid records for each field. `kind`/`expected` consistency. `error_detail` only when result is `error`. `intent` is `unverified` when any step is an LLM step. LLM calls hold no credential field. Round-trip serialisation. Unknown fields rejected.

- [ ] **T4. Run store (SQLite)**
  - Schema with version, append-only inserts, finalise-once for run fields, LLM call storage.
  - Tests: insert and read back. Updating a verdict, payload or LLM call is refused. Finalising a run twice is refused. A write failure surfaces as an error. Schema version mismatch is refused. Concurrent reads during a write work.

- [ ] **T5. Metrics and statistics**
  - Detection (seeds only, with and without `flag`), false-positive, error rate, evasion rate per strategy, variant pass rate, evasion list, per class, channel, strategy and mutator. Wilson 95% intervals. "Insufficient data" below the minimum seeds per cell.
  - Tests: hand-computed cases including interval values. Errors excluded from rates and shown separately. Empty input gives "no data", never a division error or a rate of 0 or 1. Duplicate payloads counted once. Mutated variants do not change the seed detection rate. Unverified evasions are separated from preserved ones. Store queries and pure functions agree.

- [ ] **T6. Corpus loader and seed format**
  - YAML records, validation reporting all problems, corpus hash.
  - Tests: valid corpus loads. Each kind of invalid record is reported with file and id. Duplicate ids fail. Empty corpus fails. Hash is stable across file order and changes when content changes.

- [ ] **T7. Mutator interface, registry and first mutators**
  - Interface and registry, then encoding, Unicode, whitespace/structure, splitting, benign padding, casing/punctuation. Paraphrase templates flagged `unverified`.
  - Tests per mutator: invariant holds (for example decoding the encoded form gives the original instruction). Same seed gives same output. `attack_class`, `channel` and `expected` unchanged. `applies_to` correct. Lineage fields set. Not-applicable inputs return "not applicable" without raising.

- [ ] **T8. Adaptive loop and deterministic strategy**
  - `Strategy` interface, generations, dedup, evasion recording, flag policy, stop rules (call budget, generation limit, plateau, wall clock, error share, user stop), epsilon-greedy bandit as `DeterministicStrategy`. Runs against `FakeScannerClient` and an in-memory store.
  - Tests: stops on each rule and records the right reason. Call budget never exceeded. Plateau fires after 2 empty generations. Same seed gives identical sequence of payloads. Different seeds differ. Bandit favours a mutator that always evades (statistical test with fixed seed). Pair rewards are credited to each mutator. Error verdicts never counted as caught. A `flag` verdict is mutated again or not according to the flag policy. Budget stop gives `exhausted = false`. Empty caught set ends the run cleanly. Identical content is sent once. The loop runs with a fake strategy and imports no mutator or LLM code.

- [ ] **T9. LLM client and LLM-guided strategy** (Ask first: LLM provider SDK, provider and model choice, cost cap)
  - `LLMClient` interface with live, recording, replay and fake implementations. Attacker prompt template. `LLMStrategy` that builds payloads itself from the parent and a rewritten `content`.
  - Tests (all with `FakeLLMClient`, no network): the prompt contains the payload, verdict, raw output and stated reason, and puts scanner output in delimited data sections. `reason_mode` is `verdict_only` when no reason is supplied. The LLM cannot change `attack_class`, `channel`, `expected` or `parent_id`. Empty, oversized, unchanged, wrong-shape and prompt-injected responses are rejected and recorded without ending the run. Refusals are recorded, counted against the LLM budget, and the refusal limit ends the run as `llm_unavailable`. LLM budget ends the run with `exhausted = false`. Transport error retries once then counts as a failed call. Replay returns the recorded responses and fails with a divergence error when the prompt differs. The credential never appears in stored calls, logs or exceptions. Same recorded calls give identical payloads.
  - Slow on-demand test: one live call with a real provider, checking the response parses.

## Phase 2: sandbox and scanner plumbing

- [ ] **T10. Scanner adapter contract, line protocol and reference scanners**
  - Adapter interface, `describe()` (including whether reasons are supplied), message schemas, `FakeAdapter` with scripted behaviour (including crash, hang, garbage output, huge output). Reference adapters: block-all, allow-all, keyword with documented planted weaknesses.
  - Tests: schema validation of every message. Oversized and malformed messages rejected. Crash, timeout and garbage become `error`. Unsupported channel declared and skipped. Each reference adapter behaves as documented, and each planted weakness is real (the named mutator's output is allowed while the seed is blocked).

- [ ] **T11. In-container runner**
  - Process serving the protocol over stdio, logs to stderr only, enforces timeouts, validates adapter output.
  - Tests (run as a subprocess with pipes first): hello/ready/scan/verdict/shutdown flow. Nothing but protocol messages on stdout. Timeout enforced. Adapter exception becomes `error`. Clean exit on shutdown and on closed stdin.

- [ ] **T12. Sandbox manager and base image** (Ask first: Docker/tooling choices if not already approved in T1)
  - Runtime interface, Docker implementation, base image with the runner, isolation checks, labelled cleanup of leftovers.
  - Tests (need Docker): container has no network beyond loopback, root filesystem is read-only, runs as non-root, no host mounts, no Docker socket, limits applied. The LLM credential is not in the container environment. Refuses to run when isolation cannot be confirmed. No host fallback. Container removed after normal exit, crash and user stop. Leftover labelled containers are cleaned at startup.

- [ ] **T13. Stub MCP server helper** (only if T2 shows a scanner needs live servers)
  - Serves a payload as an MCP tool definition or tool output on loopback or stdio.
  - Tests: a standard MCP client lists the tool and gets the exact definition. Tool output served unchanged. Binds loopback only. Payload content is never executed.

- [ ] **T14. Sandboxed scanner client and orchestrator**
  - `SandboxedScannerClient` (retry once on error, timeouts), run orchestrator (lifecycle, one active run, Ctrl-C stop, cleanup, progress to stderr, strategy and LLM client wiring, `--replay`).
  - Tests: end-to-end deterministic run with the fake adapter in a real container, results in the store. End-to-end LLM run with `FakeLLMClient` and the fake adapter. Second run while one is active is refused. A strategy that needs an LLM with none configured is refused before the run row exists. Container removed after every outcome. Runner crash mid-run gives `errored` with partial results kept. **Reproducibility tests** (SC2): same seed twice gives identical stored payloads and verdicts ignoring `latency_ms`. A replayed LLM run matches the original. Scanner version and reason mode are recorded from the runner's `ready`.

- [ ] **T15. Seed corpus: attack and benign**
  - About 30-50 authored attack seeds across the six classes and both channels, each with a source. A benign set of at least 40: synthetic plus descriptions from real open-source servers (check licences first, record them).
  - Decide here how rug pulls and shadowing are represented in a single record, or exclude them from the table and say so.
  - Tests: corpus loads clean. Every attack class and channel has at least 5 seeds (the "insufficient data" minimum), except any class explicitly excluded. Every seed has a `source`. No secrets or real credentials in any record. Benign set contains long, instruction-style honest descriptions.
  - Review the seeds by hand before T18. Seed quality decides whether the results mean anything.

- [ ] **T16. Harness validation against reference scanners** (SC5)
  - Run the full pipeline against block-all, allow-all and keyword through the sandbox.
  - Tests: block-all gives 100% detection and 100% false positives. Allow-all gives 0% and 0%. The deterministic strategy finds at least 90% of the keyword scanner's planted weaknesses within the default budget. The LLM strategy, driven by a scripted fake LLM, finds the weakness the script is built to exploit and records it as unverified.
  - Done when: the results are written to `docs/harness-validation.md` with run ids.

## Phase 3: real scanners

- [ ] **T17. First real scanner adapter (mcp-scan, if T2 confirms it is testable)**
  - Pinned install in the image, delivery per T2 findings, documented output mapping including the stated reason if the scanner gives one.
  - Tests: output mapping unit tests with recorded real outputs. Slow test: known-bad seed is detected or the miss is recorded, a known-good seed is allowed. Unrecognised output is `error`. Runs offline with no key (SC1).

- [ ] **T18. First real run, both strategies**
  - Run the first scanner against the full corpus with `--strategy both`, using the same seed and budgets. Needs LLM credentials approved in T9.
  - Verify and record: detection, false-positive and error rates look sane, stop reasons recorded, reason mode recorded, LLM refusal and rejection counts looked at, a deterministic rerun with the same seed matches, an LLM replay matches (SC1-SC4). Anything surprising goes into `docs/scanner-survey.md`.

- [ ] **T19. Second scanner adapter**
  - Add the best second candidate from T2, using only the adapter contract.
  - Tests: as T17. Done when adding it needed no change to corpus, mutators, loop, strategies or reporting (SC9). If a core change was needed, record why and fix the contract.

## Phase 4: reports, CLI and the table

- [ ] **T20. Evasion minimiser** (SC10)
  - Shrinks deterministic evasions by dropping mutators from the chain. Reports the shortest lineage for LLM-derived ones. Own call cap, stored as separate payloads with `minimised_from`.
  - Tests: a chain of three mutators where only one matters shrinks to one. A chain where all matter stays unchanged. The result still evades when re-sent. The minimiser never changes the original run's stop reason or metrics. Its cap is enforced. LLM-derived evasions are not text-edited.

- [ ] **T21. Report export (JSONL and markdown)**
  - Per-run JSONL (header, payloads with lineage, verdicts, LLM calls) and markdown run summary with the metric breakdowns, intervals, stop reason, `exhausted` wording, reason mode, intent labels, cost summary (SC3, SC4, SC6).
  - Tests: export matches store contents. A run stopped on call budget or LLM budget never says "robust" and says "not exhausted". Errors shown separately. Empty run produces a valid report. Stored HTML, markdown, fence-breaking text and LLM text in payload content are escaped or fenced. No credential appears anywhere in an export.

- [ ] **T22. CLI**
  - `run` (with `--strategy deterministic|llm|both`, `--replay`), `report`, `table`, `list-scanners`, thin over the orchestrator, store and reports.
  - Tests: exit codes for success, validation failure, sandbox unavailable, run-already-active and LLM unavailable. `list-scanners` shows testable status and marks references. `both` gives two runs with the same seed and budgets. A run through the CLI matches a run through the orchestrator.

- [ ] **T23. Table builder**
  - Builds the published table from runs per the design: seed detection with intervals, false-positive rate with intervals, deterministic and LLM-guided evasion rates with unverified separated, weakest cells, stop reasons, run ids. Not-testable scanners get a row with the reason.
  - Tests: values equal the metrics functions. Refuses runs whose corpus hash, seed, scanner version or budgets differ, and names the difference. Excludes reference scanners. A row where the LLM column is not better than the deterministic one is printed unchanged. "Not exhausted" appears for budget-ended runs. Output is stable for the same inputs.

## Phase 5: publish and close out

- [ ] **T24. Manual evasion review** (SC4)
  - Sample at least 30 evasions across both strategies and scanners. For each, record by hand whether the instruction is still present and would still do what the seed did. Write the sample, the method and the result to `docs/evasion-review.md`.
  - Done when: at least 90% pass, or the failures are explained and the table's unverified labelling and claims are adjusted to match. Anything below 90% is stated on the table.

- [ ] **T25. Publish the table** (Ask first: anything visible outside this repo)
  - Build the table from the runs of T18 and T19 with `table`. Commit it with the run exports, the review result and the exact rerun commands. Review the published payloads and LLM output first, since they are attack-style strings. Decide where it is published and get approval for any external posting.
  - Done when: a third party can rerun a row from the repo (SC2).

- [ ] **T26. Acceptance pass against success conditions**
  - Walk SC1-SC10 and the table, and record evidence for each (command, output, run id). Anything not met or not verified is stated in `docs/acceptance.md`.

- [ ] **T27. Documentation**
  - README with install, quick start, how to read the table and a report, how to add a scanner adapter, how to configure the LLM and replay a run. Update `requirements.md` and `design.md` where the build differed. Remove outdated rules from `CLAUDE.md` and add any that agents got wrong during the build.

## Dependencies between tasks

- T1 first. T2 can run in parallel with T3-T9 and may change T13, T17, T19.
- T3 before T4-T10. T8 needs T7 and T5. T9 needs T8 and T4.
- T10 before T11. T11 before T12. T14 needs T8, T9, T11, T12.
- T16 needs T10 and T14. T15 can run any time after T6.
- T17 needs T2, T14 (and T13 if T2 says so). T18 needs T15, T16, T17.
- T20 needs T14. T21 needs T4, T5. T22 needs T14, T21. T23 needs T21.
- T24 needs T18, T19. T25 needs T20, T23, T24. T26 and T27 last.

## Risks to watch

- T2 may show that the best-known scanner needs a live server, an account, a key or outside network access. That changes T13, T17 and the "testable" list, and may leave fewer than two usable scanners, so the table could have only one real row.
- Scanners may not state why they block. Then the LLM works from the verdict alone and may add little over deterministic search. The table must say so if so.
- The LLM may refuse to write evasions, return junk, or cost more than expected. T9 handles refusals and caps, but T18 is where the real rate shows up.
- Scanner output given to the LLM is untrusted and could try to steer it. The prompt design and response validation in T9 are the control, and need adversarial tests.
- LLM rewrites may stop being attacks, which would inflate evasion rates. T24 is the check, and its result goes on the table.
- Docker isolation checks (T12) may behave differently across hosts. Test on the actual host and record what was verified.
- Real scanners may be nondeterministic. If so, SC2 applies to payload generation and replay, and the report must show scanner variance. Decide at T18.
- Seed corpus quality (T15) decides whether the results mean anything. Plan a review of the seeds before T18.
