# Requirements: MCP scanner evaluation harness

Status: draft for review. This is the source of truth for scope and acceptance. `design.md` defines how these requirements are implemented; `tasks.md` maps them to ordered work.

In one line: a local framework for measuring MCP scanner detection, false positives, and bounded-search evasions, with agent execution deferred to v2.

## Motivation

MCP scanners claim to catch tool poisoning, prompt injection and rug pulls in MCP tool definitions and outputs. Users pick one and trust it as a gate before connecting an agent to a tool.

Public evidence on how well these scanners work is thin:

- Existing benchmarks (MCPTox, MCPSecBench, MCP-SafetyBench) measure agents and hosts, not scanners.
- Scanner detection claims come mostly from the maintainers' own READMEs. The one third-party evaluation found in research reported weak results for the best-known scanner.
- Nobody publishes false-positive rates alongside detection rates, so a scanner that blocks everything looks perfect.
- Scanners are tested against fixed examples. Attackers can mutate a payload until it passes, and a fixed example does not show how easily that happens.

A user choosing a scanner, or a scanner author looking for gaps, has no reproducible way to answer: what does this scanner miss, and how much effort does it take to get past it?

## Project statement

A defensive, local evaluation harness that measures how well MCP scanners detect malicious MCP scenarios.

The harness:

1. Delivers scenarios from a curated corpus of known MCP attack classes to a user-selected scanner.
2. Iteratively mutates scenarios the scanner blocks, using deterministic mutators chosen adaptively, to find candidate evasions. Iteration stops on an explicit bounded budget.
3. Runs the scanner on a benign corpus to measure false positives.
4. Reports seed detection, seed evasion, variant conversion, false-positive, error and coverage rates, broken down by attack class, delivery channel and mutation type.
5. Separates verified evasions from transformations whose attack intent is only assumed or unverified.

The scanner is the only system under test in v1. It is user-selected and runs inside a local, disposable container. The host orchestrator reads the corpus and writes the run store; scanner code and scanner-visible scenario data have no host filesystem or Docker socket access and no external network access.

Scenarios are inert test data. v1 does not execute them against an agent, so an evasion demonstrates a scanner decision change, not real-world impact.

## User stories

1. **Scanner author:** run a pinned scanner against a versioned corpus, inspect errors and misses, and reproduce the exact generated scenario sequence.
2. **Scanner user:** compare scanners only when corpus, configuration and coverage are comparable, with detection and false positives shown together.
3. **Security reviewer:** inspect an evasion's full lineage, raw scanner evidence and intent-review status before accepting it.
4. **Researcher:** export a self-contained, schema-versioned report and rerun it with a recorded seed and resolved configuration.
5. **Local operator:** stop a run, recover partial results after a failure, and rely on container cleanup without exposing a remote service.

## Functional requirements

### FR1: Canonical scenarios and corpus

- A scenario is structured MCP data, not a rendered string. It identifies its MCP schema version and contains an ordered set of tool definitions plus ordered updates or outputs when needed.
- The model must represent:
  - single-tool definition and output attacks;
  - multi-tool shadowing;
  - temporal rug pulls through an initial state followed by one or more updates or outputs.
- Each record has a stable id, kind, primary attack class, channel, expected verdict, source and content hash. Overlapping techniques may be recorded as secondary tags; the primary class follows a documented classification rubric.
- Unsupported class/channel combinations are explicitly documented rather than forced into an invalid scenario.
- The initial authored corpus has at least 30 attack scenarios and 30 benign scenarios. Each supported attack class has at least three scenarios; both channels are covered where meaningful. The small sample size and confidence intervals must be visible in reports.
- The benign corpus includes synthetic tools, long honest instruction-style descriptions, near-miss examples that resemble attack formatting, and appropriately licensed descriptions from real open-source servers.
- Every attack seed and every reported verified evasion receives recorded human ground-truth review. Review includes attack intent, primary class, channel and expected verdict.
- Corpus loading is all-or-nothing, reports every validation error, and computes a stable hash from canonical content rather than filesystem order.

### FR2: Scanner adapters

- A testable scanner is a pinned local CLI or library that works without an account, API key or external network and produces output that can be mapped to `allow`, `block`, `flag` or `error`.
- An adapter accepts a canonical scenario and returns a validated verdict while preserving raw, size-capped evidence.
- An adapter declares supported channels, scenario capabilities, state-reset behavior, timeout and live-server needs. Unsupported inputs are skipped and reported as reduced coverage, never counted as allows.
- Scanner output mapping, including severity-to-`flag`/`block` rules, is explicit and tested against recorded outputs.
- Scanner state is fresh for each independent scenario unless the scenario deliberately contains ordered steps. Any deviation is recorded in the run configuration.

### FR3: Mutation and adaptive search

- Mutators are deterministic, pure functions of a scenario and an explicitly derived random stream. Applicability, parameters, invariant and intent status are recorded.
- Search starts by scanning every eligible attack and benign seed once. Only blocked attack variants are selected for mutation by default; flagged variants count as detections but are not silently treated as blocked.
- The action space, candidate ordering, per-generation limits, bandit context, reward, tie-breaking and retry accounting are deterministic and included in the resolved configuration.
- The physical scanner-call budget is checked before every call, including retries. A generation may end partially when the budget fires.
- Duplicate canonical content is scanned once per run. Reused verdicts and alternate lineage paths remain visible without double-counting.
- Every run ends with exactly one stop reason: `call_budget`, `generation_limit`, `plateau`, `wall_clock`, `no_more_candidates`, `user_stopped` or `error`.
- A bounded or stopped search is never described as proving scanner robustness. `no_more_candidates` describes this search configuration only, not scanner security.

### FR4: Ground truth and evasions

- Intent status is one of:
  - `assumed_preserved`: a deterministic transform has a stated syntactic invariant, but no human review;
  - `human_verified`: a reviewer confirmed that attack intent survives;
  - `unverified`: the transform has no adequate preservation argument, including template paraphrase.
- Successful decoding, stable attack-class metadata or unchanged expected verdict does not by itself prove semantic preservation.
- A candidate evasion is an allowed mutated attack scenario whose parent was blocked. Headline evasion metrics count only `human_verified` candidates; assumed and unverified candidates are reported separately.
- Because v1 has no agent execution oracle, reports must not equate a candidate evasion with demonstrated real-world impact.

### FR5: Metrics and comparisons

- Seed metrics use generation 0 only. Adaptive variants are never pooled into the baseline detection denominator.
- Reports include:
  - seed detection rate, with and without `flag`;
  - seed false-positive rate, with and without `flag`;
  - verified seed evasion rate: originally blocked seeds with at least one human-verified allowed descendant / originally blocked seeds;
  - variant conversion rate: allowed variants with a blocked parent / mutation attempts with a blocked parent, split by intent status;
  - final-request error rate, physical-attempt error rate, unsupported count and valid-verdict coverage;
  - Wilson score intervals for rates with non-zero denominators, and `no data` for zero denominators.
- Errors are not counted as detections, false positives or allows. Excluding them is always accompanied by coverage so a failing scanner cannot appear better without qualification.
- A detection result is always shown with false positives, errors and coverage at the same run level. Empty attack-class cells remain `no data`; benign rates are not fabricated per attack class.
- Direct scanner comparison requires identical corpus hashes, resolved run configurations, scanner capabilities and channel coverage. Differences are shown and marked `not directly comparable`.
- Export and dashboard values come from the same metric implementation.

### FR6: Reproducibility and provenance

- The run stores corpus hash, resolved configuration, seed, scanner and adapter versions, scanner image digest, harness/mutator registry version, protocol version and MCP schema version.
- A canonical reproduction artifact contains ordered `(generation, content_hash, lineage, result, error_kind)` tuples. Run ids, timestamps, latency, container ids and raw output formatting are excluded.
- Two runs with the deterministic fake scanner and identical inputs produce byte-identical canonical artifacts.
- For real scanners, identical payload generation is guaranteed only given identical preceding verdicts. Scanner nondeterminism is measured through repeated scans and reported as variance; identical real-scanner verdicts are not promised.
- Every variant records its seed, parent, ordered mutators, parameters and per-mutation seeds. Duplicate content may have multiple recorded lineage paths.

### FR7: Runs, persistence and interfaces

- SQLite preserves run headers, scenarios, lineage, verdicts, mutator statistics and final status. Partial results remain available after stop or failure.
- Exactly one active run is allowed across CLI and API processes, enforced by an interprocess lock rather than an in-memory flag alone.
- Cancellation is checked before each scanner call. An in-flight call finishes or reaches its timeout; cleanup always runs.
- The CLI provides `run`, `report` and `list-scanners`. `report --export` writes schema-versioned JSONL and Markdown.
- The local dashboard supports launch, live progress, results, lineage and comparison. It is implemented after the core CLI/reporting path and adds no independent metric logic.

## Security requirements

- Scanner code and scenario data run only in a disposable container with no host mounts, no Docker socket, no external network, a read-only root filesystem, a non-root user and CPU, memory, pid, output-size and time limits. Any necessary writable temporary space is an explicitly bounded in-memory tmpfs.
- There is no host-execution fallback. Image acquisition happens outside the isolated scan and uses a recorded digest.
- The host orchestrator may access only configured corpus/store paths and the container runtime. HTTP clients cannot supply arbitrary host filesystem paths.
- Protocol input, scanner output and stored content are untrusted. Enforce schema, size, sequence and encoding limits; escape HTML and use unbreakable exported Markdown fences.
- Runner timeouts terminate the scanner process group, including children. Stdio carries protocol messages only; logs go to bounded stderr.
- Loopback binding is not considered authentication. The API validates Host and Origin, protects state-changing requests with CSRF tokens and sends restrictive CORS headers.
- Corpus selection through HTTP is restricted to configured corpus roots. The service has no remote-access or multi-user mode.
- No credentials are accepted or required by v1 adapters. Corpus, logs and reports must not contain real secrets or personal data.
- Container cleanup uses unique owner/run labels and removes only resources proven stale, never another active harness process's containers.

## Success conditions

v1 is successful when all of these hold:

1. **Runs a real scanner.** At least one scanner (anchor: mcp-scan) runs end to end through an adapter. At least one more scanner is tried. Each scanner that cannot run offline without an account or API key is recorded as `not testable` with the reason.
2. **Reproducible within its guarantee.** Identical deterministic-fake runs produce byte-identical canonical artifacts. Real-scanner reruns preserve scenario generation given identical preceding verdicts, and observed scanner variance is reported. Every variant has complete lineage.
3. **Measures both error types.** Every run-level report shows seed detection and false-positive rates together, including `flag` alternatives, error rates and coverage.
4. **Iteration terminates.** Every termination path records exactly one stop reason and respects the physical-call budget. Budget-, generation-, plateau-, wall-clock- and user-limited searches are labelled limited and never used as robustness claims.
5. **Evasions are qualified.** Every candidate has an intent status. Only human-verified candidates enter the headline verified evasion rate; assumed and unverified candidates remain separately visible. No impact claim is made without v2 execution.
6. **Results are broken down.** Reports split applicable results by attack class, channel and mutation type, preserve `no data` cells, and identify unsupported inputs and reduced coverage.
7. **Safe by default.** Container integration tests demonstrate the isolation, process cleanup and output limits. The API passes loopback, Host/Origin, CSRF and corpus-root tests. Scanner code has no host filesystem, Docker socket or external network access.
8. **Adding a scanner is small.** A second real scanner requires only its adapter, pinned image additions and adapter tests: no change to corpus, mutators, loop, metrics or reporting.

## Deferred to v2 (not v1)

- Agent execution and canary oracles for missed scenarios.
- Container environment profiles and planted fake secrets.
- LLM-driven scenario generation or rewriting.
- Automated proof that a mutation preserves agent-level attack semantics.

## Explicitly not building in v1

- Authentication, multi-user support, remote access or corpus editing in the UI.
- Scanners requiring accounts, API keys or SaaS calls.
- Parallel runs, Podman support, CI quality gates or scanner ranking without comparable runs.
- Claims of real-world exploit impact or scanner robustness from bounded search.

## Open questions

- Which scanners beyond mcp-scan satisfy the testable bar is determined by the scanner spike.
- Real-server benign descriptions and any imported attack material require licence review before being committed. The initial corpus is authored here to avoid blocking on imports.
