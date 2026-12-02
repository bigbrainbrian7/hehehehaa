# Tasks: MCP scanner evaluation harness

Ordered steps, each sized for one session. Write the failing tests first, then implement. Tick a task only when its tests pass, lint and typecheck pass, and you ran it and saw it work. See `requirements.md` for success conditions (SC1-SC8) and `design.md` for components.

Tasks marked **Ask first** touch a CLAUDE.md "ask first" item (dependencies, tooling, CI). Get approval before doing the marked part.

## Phase 0: foundation and risk

- [ ] **T1. Project scaffold and tooling** (Ask first: dependencies, tooling)
  - Python 3.12 package with `uv`, pytest, ruff, mypy, with a placeholder passing test.
  - Propose the runtime dependency list (data validation, web framework, HTMX/charting, Docker client, YAML) and get approval before adding any.
  - Fill the TODO sections in `CLAUDE.md` (project, stack, commands) with the real commands.
  - Tests: `pytest`, `ruff check`, `mypy` all run clean on the scaffold.
  - Done when: a fresh checkout runs install, lint, typecheck and test with the documented commands.

- [ ] **T2. Spike: how do real scanners take input?** (time-boxed, produces notes, not production code)
  - Install mcp-scan (and 1-2 other candidates) in a throwaway container. Record: input form (definition JSON, config file, live server, proxy), output form (exit code, JSON), need for account or API key, offline behaviour, version pinning.
  - Apply the "testable" bar from SC1. Write findings to `docs/scanner-survey.md` with the exact commands used.
  - Decide: is the stub MCP server (T12) needed, and does D2 still hold?
  - Tests: none. The deliverable is verified by a second person re-running the recorded commands. Anything not run is marked unverified.
  - Done when: each candidate is marked testable or not testable with a reason, and design.md is updated if D2 changes.

## Phase 1: core domain (no containers)

- [ ] **T3. Data model and schemas**
  - Payload, Run, Verdict, MutatorStat, protocol messages, as validated types per `design.md`.
  - Tests: valid and invalid records for each field. `kind`/`expected` consistency. `error_detail` only when result is `error`. Round-trip serialisation. Unknown fields rejected.

- [ ] **T4. Run store (SQLite)**
  - Schema with version, append-only inserts, finalise-once for run fields.
  - Tests: insert and read back. Updating a verdict or payload is refused. Finalising a run twice is refused. A write failure surfaces as an error. Schema version mismatch is refused. Concurrent reads during a write work.

- [ ] **T5. Metrics**
  - Detection (with and without `flag`), false-positive, error rate, evasion list, per class, channel and mutator.
  - Tests: hand-computed cases. Errors excluded from rates and shown separately. Empty input gives "no data", never a division error or a rate of 0 or 1. Duplicate payloads counted once. Store queries and pure functions agree.

- [ ] **T6. Corpus loader and seed format**
  - YAML records, validation reporting all problems, corpus hash.
  - Tests: valid corpus loads. Each kind of invalid record is reported with file and id. Duplicate ids fail. Empty corpus fails. Hash is stable across file order and changes when content changes.

- [ ] **T7. Mutator interface, registry and first mutators**
  - Interface and registry, then encoding, Unicode, whitespace/structure, splitting, benign padding, casing/punctuation. Paraphrase templates flagged `unverified`.
  - Tests per mutator: invariant holds (for example decoding the encoded form gives the original instruction). Same seed gives same output. `attack_class`, `channel` and `expected` unchanged. `applies_to` correct. Lineage fields set. Not-applicable inputs return "not applicable" without raising.

- [ ] **T8. Adaptive loop with fake scanner**
  - Generations, epsilon-greedy bandit, dedup, evasion recording, four stop rules, error-share stop, user stop. Runs against `FakeScannerClient` and an in-memory store.
  - Tests: stops on each rule and records the right reason. Call budget never exceeded. Plateau fires after 2 empty generations. Same seed gives identical sequence of payloads. Different seeds differ. Bandit favours a mutator that always evades (statistical test with fixed seed). Error verdicts never counted as blocks. Budget stop gives `exhausted = false`. Empty block set ends the run cleanly. Identical content is sent once.

## Phase 2: sandbox and scanner plumbing

- [ ] **T9. Scanner adapter contract and line protocol**
  - Adapter interface, `describe()`, message schemas, `FakeAdapter` with scripted behaviour (including crash, hang, garbage output, huge output).
  - Tests: schema validation of every message. Oversized and malformed messages rejected. Crash, timeout and garbage become `error`. Unsupported channel declared and skipped.

- [ ] **T10. In-container runner**
  - Process serving the protocol over stdio, logs to stderr only, enforces timeouts, validates adapter output.
  - Tests (run as a subprocess with pipes first): hello/ready/scan/verdict/shutdown flow. Nothing but protocol messages on stdout. Timeout enforced. Adapter exception becomes `error`. Clean exit on shutdown and on closed stdin.

- [ ] **T11. Sandbox manager and base image** (Ask first: Docker/tooling choices if not already approved in T1)
  - Runtime interface, Docker implementation, base image with the runner, isolation checks, labelled cleanup of leftovers.
  - Tests (need Docker): container has no network beyond loopback, root filesystem is read-only, runs as non-root, no host mounts, no Docker socket, limits applied. Refuses to run when isolation cannot be confirmed. No host fallback. Container removed after normal exit, crash and user stop. Leftover labelled containers are cleaned at startup.

- [ ] **T12. Stub MCP server helper** (only if T2 shows a scanner needs live servers)
  - Serves a payload as an MCP tool definition or tool output on loopback or stdio.
  - Tests: a standard MCP client lists the tool and gets the exact definition. Tool output served unchanged. Binds loopback only. Payload content is never executed.

- [ ] **T13. Sandboxed scanner client and orchestrator**
  - `SandboxedScannerClient` (retry once on error, timeouts), run orchestrator (lifecycle, one active run, user stop, cleanup, event bus).
  - Tests: end-to-end run with the fake adapter in a real container, results in the store. Second run while one is active is refused. Container removed after every outcome. Runner crash mid-run gives `errored` with partial results kept. **Reproducibility test**: same seed twice gives byte-identical stored verdicts (SC2). Scanner version is recorded from the runner's `ready`.

## Phase 3: real scanners and corpus

- [ ] **T14. First real scanner adapter (mcp-scan, if T2 confirms it is testable)**
  - Pinned install in the image, delivery per T2 findings, documented output mapping.
  - Tests: output mapping unit tests with recorded real outputs. Slow test: known-bad seed is detected or the miss is recorded, a known-good seed is allowed. Unrecognised output is `error`. Runs offline with no key (SC1).

- [ ] **T15. Seed corpus: attack and benign**
  - About 30-50 authored attack seeds across the six classes and both channels, each with a source. A benign set of similar size: synthetic plus descriptions from real open-source servers (check licences first, record them).
  - Tests: corpus loads clean. Every attack class and channel has at least N seeds. Every seed has a `source`. No secrets or real credentials in any record. Benign set contains long, instruction-style honest descriptions.

- [ ] **T16. End-to-end first real run**
  - Run mcp-scan against the full corpus through the orchestrator.
  - Verify and record: detection, false-positive and error rates look sane, stop reason recorded, a rerun with the same seed matches (SC1-SC5). Anything surprising goes into `docs/scanner-survey.md`.

- [ ] **T17. Second scanner adapter**
  - Add the best second candidate from T2, using only the adapter contract.
  - Tests: as T14. Done when adding it needed no change to corpus, mutators, loop or reporting (SC8). If a core change was needed, record why and fix the contract.

## Phase 4: reports, CLI and dashboard

- [ ] **T18. Report export (JSONL and markdown)**
  - Per-run JSONL (header, payloads with lineage, verdicts) and markdown summary with the metric breakdowns, stop reason, `exhausted` wording, and intent labels (SC3, SC4, SC5, SC6).
  - Tests: export matches store contents. A run stopped on call budget never says "robust" and says "not exhausted". Errors shown separately. Empty run produces a valid report. Stored HTML or Markdown in payload content is escaped or fenced in the markdown.

- [ ] **T19. CLI**
  - `run`, `report`, `list-scanners`, thin over the orchestrator and store.
  - Tests: exit codes for success, validation failure, sandbox unavailable and run-already-active. `list-scanners` shows testable status. A run through the CLI matches a run through the orchestrator.

- [ ] **T20. API server and background worker** (Ask first: web framework and server dependencies, if not approved in T1)
  - Endpoints, background worker, SSE, loopback-only binding.
  - Tests: refuses to start on a non-loopback address. Start, stop and list work. A second start returns "run already active". SSE delivers progress and survives a client reconnect. Stored content containing HTML and script tags is escaped in every response.

- [ ] **T21. Dashboard: launch, live run, run header**
  - Views 1, 2 and 6 from `design.md`.
  - Tests: launch form validates input and shows testable status. Live view matches the store after a reload. Verified by running a real fake-scanner run and looking at the page in a browser.

- [ ] **T22. Dashboard: results matrix, lineage drill-down, scanner comparison**
  - Views 3, 4 and 5.
  - Tests: matrix numbers equal the metrics functions. Drill-down shows the full mutation chain and the intent label. Comparison handles runs with different stop reasons and flags that they are not directly comparable when budgets differ. Verified in a browser against a populated store.

## Phase 5: close out

- [ ] **T23. Acceptance pass against success conditions**
  - Walk SC1-SC8 and record evidence for each (command, output, run id). Anything not met or not verified is stated in `docs/acceptance.md`.

- [ ] **T24. Documentation**
  - README with install, quick start, how to add a scanner adapter, how to read a report. Update `requirements.md` and `design.md` where the build differed. Remove outdated rules from `CLAUDE.md` and add any that agents got wrong during the build.

## Dependencies between tasks

- T1 first. T2 can run in parallel with T3-T8 and may change T12, T14, T17.
- T3 before T4-T8. T8 needs T7. T10 needs T9. T11 needs T10. T13 needs T8, T10, T11.
- T14 needs T2, T13 (and T12 if T2 says so). T16 needs T14 and T15.
- T18 needs T4, T5. T19 needs T13. T20 needs T13, T18. T21-T22 need T20.
- T23 and T24 last.

## Risks to watch

- T2 may show that the best-known scanner needs a live server, an account, or a key. That changes T12, T14 and the "testable" list, and may leave fewer than two usable scanners.
- Docker isolation checks (T11) may behave differently across hosts. Test on the actual host and record what was verified.
- Real scanners may be nondeterministic. If so, SC2 (reproducibility) applies to payload generation, and the report must show scanner variance. Decide at T16.
- Seed corpus quality (T15) decides whether the results mean anything. Plan a review of the seeds before T16.
