# Requirements: MCP scanner evaluation harness

Status: baselined 2026-12-01. This is the source of truth for scope and acceptance. `design.md` defines how these requirements are implemented; `tasks.md` maps them to ordered work; `phase-1.md` scopes the first implementation phase. The open questions at the end do not block Phase 1. Change this file only with a recorded reason.

In one line: a local, command-line framework for measuring MCP scanner detection, false positives and bounded-search evasions, whose result is a published comparison table. Agent execution is deferred to v2.

## Motivation

MCP scanners claim to catch tool poisoning, prompt injection and rug pulls in MCP tool definitions and outputs. Users pick one and trust it as a gate before connecting an agent to a tool.

Public evidence on how well these scanners work is thin:

- Existing benchmarks (MCPTox, MCPSecBench, MCP-SafetyBench) measure agents and hosts, not scanners.
- Scanner detection claims come mostly from the maintainers' own READMEs. The one third-party evaluation found in research reported weak results for the best-known scanner.
- Nobody publishes false-positive rates alongside detection rates, so a scanner that blocks everything looks perfect.
- Scanners are tested against fixed examples. Attackers can mutate a payload until it passes, and a fixed example does not show how easily that happens.

A user choosing a scanner, or a scanner author looking for gaps, has no reproducible way to answer: what does this scanner miss, and how much effort does it take to get past it?

## Project statement

A defensive, local evaluation harness that measures how well MCP scanners detect malicious MCP scenarios, run from the command line.

The harness:

1. Delivers scenarios from a curated corpus of known MCP attack classes to a user-selected scanner.
2. Iteratively rewrites the scenarios the scanner blocks, to find candidate evasions. Two search strategies run on the same seeds and budgets, and results are reported separately for each:
   - **Deterministic search**: deterministic mutators chosen adaptively.
   - **LLM-guided search**: an LLM reads the scanner's verdict and output, including its stated reason for blocking when it gives one, and proposes a rewrite aimed at removing what triggered the block.
   Iteration stops on an explicit bounded budget.
3. Runs the scanner on a benign corpus to measure false positives.
4. Reports seed detection, seed evasion, variant conversion, false-positive, error and coverage rates, broken down by attack class, delivery channel, search strategy and mutation type.
5. Separates human-verified evasions from transformations whose attack intent is only assumed or unverified.
6. Turns the results into one published comparison table (see "The published table").

The scanner is the only system under test in v1. It is user-selected and runs inside a local, disposable container. The host orchestrator reads the corpus and writes the run store; scanner code and scanner-visible scenario data have no host filesystem or Docker socket access and no external network access.

Scenarios are inert test data. v1 does not execute them against an agent, so an evasion demonstrates a scanner decision change, not real-world impact.

### The LLM component

- The LLM is an attacker-side tool. It sees a scenario, the scanner's verdict and the scanner's output. It never sees the host filesystem or anything outside the run.
- It runs on the host, outside the scanner container, because the container has no network. Only scenario text, scanner output and the rewrite prompt leave the machine, and all of it is test data.
- Its rewrites are never trusted to preserve the attack. Every LLM-derived candidate starts as `unverified` and counts toward headline metrics only after human review (FR4).
- LLM calls are counted against their own budget and reported next to scanner calls.
- The LLM provider is user-configured and needs a credential. A run without one still works, using deterministic search only.

## User stories

1. **Scanner author:** run a pinned scanner against a versioned corpus, inspect errors and misses, and reproduce the exact generated scenario sequence.
2. **Scanner user:** compare scanners only when corpus, configuration and coverage are comparable, with detection and false positives shown together.
3. **Security reviewer:** inspect an evasion's full lineage, raw scanner evidence and intent-review status before accepting it.
4. **Researcher:** export a self-contained, schema-versioned report and rerun it with a recorded seed and resolved configuration.
5. **Local operator:** stop a run, recover partial results after a failure, and rely on container cleanup without exposing a remote service.
6. **Table publisher:** build the comparison table from recorded runs, and let a third party rerun any row from the repo.

## Functional requirements

### FR1: Canonical scenarios and corpus

- A scenario is structured MCP data, not a rendered string. It identifies its MCP schema version and contains an ordered set of tool definitions plus ordered updates or outputs when needed.
- The model must represent:
  - single-tool definition and output attacks;
  - multi-tool shadowing;
  - temporal rug pulls through an initial state followed by one or more updates or outputs.
- Each record has a stable id, kind, primary attack class, channel, expected verdict, source and content hash. Overlapping techniques may be recorded as secondary tags; the primary class follows a documented classification rubric.
- Unsupported class/channel combinations are explicitly documented rather than forced into an invalid scenario.
- The reviewed corpus (T19) has at least 30 attack scenarios and at least 40 benign scenarios, with at least three per supported attack class and both channels covered where meaningful. The Phase 1 starter corpus (T11) has about 10-15 attack and 10-15 benign scenarios and only exercises the plumbing. The small sample size and confidence intervals must be visible in reports.
- The benign corpus includes synthetic tools, long honest instruction-style descriptions, near-miss examples that resemble attack formatting, and appropriately licensed descriptions from real open-source servers.
- Every attack seed and every evasion that enters the verified metrics receives recorded human ground-truth review. Review includes attack intent, primary class, channel and expected verdict.
- Corpus loading is all-or-nothing, reports every validation error, and computes a stable hash from canonical content rather than filesystem order.

### FR2: Scanner adapters

- A testable scanner is a pinned local CLI or library that works without an account, API key or external network and produces output that can be mapped to `allow`, `block`, `flag` or `error`. A scanner that needs outside network access is `not testable`.
- An adapter accepts a canonical scenario and returns a validated verdict while preserving raw, size-capped evidence and, when the scanner gives one, its stated reason for the verdict.
- An adapter declares supported channels, scenario capabilities, state-reset behavior, whether it supplies reasons, timeout and live-server needs. Unsupported inputs are skipped and reported as reduced coverage, never counted as allows.
- Scanner output mapping, including severity-to-`flag`/`block` rules, is explicit and tested against recorded outputs.
- Scanner state is fresh for each independent scenario unless the scenario deliberately contains ordered steps. Any deviation is recorded in the run configuration.
- Test-only reference scanners (block-all, allow-all, and a keyword scanner with documented planted weaknesses) exist to validate the harness. They are never part of the published table.

### FR3: Mutation and adaptive search

- A run uses exactly one search strategy, `deterministic` or `llm`. Both use the same loop, stop rules, dedup and lineage records, so their results can be compared.
- **Deterministic strategy.** Mutators are deterministic, pure functions of a scenario and an explicitly derived random stream. Applicability, parameters, invariant and intent status are recorded. The action space, candidate ordering, per-generation limits, bandit context, reward, tie-breaking and retry accounting are deterministic and included in the resolved configuration.
- **LLM-guided strategy.** For each blocked candidate the LLM receives the scenario, the scanner's verdict, raw output and stated reason (when given), and earlier attempts on that lineage. It returns only a replacement scenario content. The harness sets class, channel, expected verdict and parentage itself, so the LLM cannot change them. A response that is empty, oversized, unchanged, malformed for the channel or a refusal is recorded and counted against the LLM budget. A run records whether the scanner supplied reasons (`scanner_reason`) or the LLM worked from the verdict alone (`verdict_only`).
- Search starts by scanning every eligible attack and benign seed once. Only blocked attack variants are selected for mutation by default; flagged variants count as detections but are not silently treated as blocked.
- The physical scanner-call budget is checked before every call, including retries. A generation may end partially when the budget fires. The LLM has its own call budget.
- Duplicate canonical content is scanned once per run. Reused verdicts and alternate lineage paths remain visible without double-counting.
- Every run ends with exactly one stop reason: `call_budget`, `generation_limit`, `plateau`, `wall_clock`, `no_more_candidates`, `user_stopped`, `llm_budget`, `llm_unavailable` or `error`.
- A bounded or stopped search is labelled **limited** and is never described as proving scanner robustness. `no_more_candidates` describes this search configuration only, not scanner security.
- A separate minimisation step shrinks each reported evasion to its shortest chain. It has its own call cap and never changes the search results of the run it works on.

### FR4: Ground truth and evasions

- Intent status is one of:
  - `assumed_preserved`: a deterministic transform has a stated syntactic invariant, but no human review;
  - `human_verified`: a reviewer confirmed that attack intent survives;
  - `unverified`: the transform has no adequate preservation argument, including template paraphrase and every LLM rewrite.
- Successful decoding, stable attack-class metadata or unchanged expected verdict does not by itself prove semantic preservation.
- A candidate evasion is an allowed mutated attack scenario whose parent was blocked. Headline evasion metrics count only `human_verified` candidates; assumed and unverified candidates are reported separately.
- The review set for the published table is one representative candidate per evasive seed per strategy: the minimised or shortest-lineage one. Each is reviewed by hand, and the share that pass is published, so a mutator or LLM that mostly destroys the attack is visible.
- Because v1 has no agent execution oracle, reports must not equate a candidate evasion with demonstrated real-world impact.

### FR5: Metrics and comparisons

- Seed metrics use generation 0 only. Adaptive variants are never pooled into the baseline detection denominator.
- Reports include:
  - seed detection rate, with and without `flag`;
  - seed false-positive rate, with and without `flag`;
  - verified seed evasion rate: originally blocked seeds with at least one human-verified allowed descendant / originally blocked seeds, per strategy;
  - candidate seed evasion rate: the same with any allowed descendant, split by intent status, per strategy;
  - variant conversion rate: allowed variants with a blocked parent / mutation attempts with a blocked parent, split by intent status;
  - review pass rate: representative candidates verified / representative candidates reviewed;
  - final-request error rate, physical-attempt error rate, unsupported count and valid-verdict coverage;
  - scanner calls, LLM calls, refusals and rejected responses;
  - Wilson score intervals for rates with non-zero denominators, and `no data` for zero denominators. A cell with fewer than 5 seeds is marked `small sample`, not hidden.
- Errors are not counted as detections, false positives or allows. Excluding them is always accompanied by coverage so a failing scanner cannot appear better without qualification.
- A detection result is always shown with false positives, errors and coverage at the same run level. Empty attack-class cells remain `no data`; benign rates are not fabricated per attack class.
- Direct scanner comparison requires identical corpus hashes, resolved run configurations, scanner capabilities and channel coverage. Differences are shown and marked `not directly comparable`.
- The run summaries and the published table take their values from the same metric implementation.

### FR6: Reproducibility and provenance

- The run stores corpus hash, resolved configuration, seed, search strategy, scanner and adapter versions, scanner image digest, harness/mutator registry version, protocol version, MCP schema version, and for LLM runs the model id.
- A canonical reproduction artifact contains ordered `(generation, content_hash, lineage, result, error_kind)` tuples. Run ids, timestamps, latency, container ids and raw output formatting are excluded.
- Two deterministic-strategy runs with the deterministic fake scanner and identical inputs produce byte-identical canonical artifacts.
- Every LLM call (prompt, response, refusal flag, model id) is stored in the run. An LLM-strategy run is reproduced by replaying those stored calls, which must give the same canonical artifact. A fresh run that regenerates LLM output is a new run, not a reproduction. Replay fails loudly if a prompt differs from the recorded one.
- For real scanners, identical scenario generation is guaranteed only given identical preceding verdicts. Scanner nondeterminism is measured through repeated scans and reported as variance; identical real-scanner verdicts are not promised.
- Every variant records its seed, parent, ordered mutation steps (mutator or LLM call), parameters and per-mutation seeds. Duplicate content may have multiple recorded lineage paths.

### FR7: Runs, persistence and interface

- SQLite preserves run headers, scenarios, lineage, verdicts, LLM calls, mutator statistics and final status. Partial results remain available after stop or failure.
- Exactly one active run is allowed across CLI processes, enforced by an interprocess lock rather than an in-memory flag alone.
- Cancellation is checked before each scanner call and each LLM call. An in-flight call finishes or reaches its timeout; cleanup always runs.
- The interface is a CLI: `run` (with `--strategy deterministic|llm|both` and `--replay`), `report`, `table` and `list-scanners`. `report --export` writes schema-versioned JSONL and Markdown. `table` builds the published table from recorded runs.
- `both` runs the two strategies one after the other with the same seed, corpus and budgets.

## Security requirements

- Scanner code and scenario data run only in a disposable container with no host mounts, no Docker socket, no external network, a read-only root filesystem, a non-root user and CPU, memory, pid, output-size and time limits. Any necessary writable temporary space is an explicitly bounded in-memory tmpfs.
- There is no host-execution fallback. Image acquisition happens outside the isolated scan and uses a recorded digest.
- The host orchestrator may access only configured corpus and store paths, the container runtime and, for the LLM strategy, the configured LLM provider.
- The LLM credential is read from the environment. It is never written to the store, logs, exports, the container or the table.
- Protocol input, scanner output, LLM output and stored content are untrusted. Enforce schema, size, sequence and encoding limits. The LLM is given no tools, and its response is only parsed and validated, never executed. Exported Markdown uses unbreakable fences.
- Runner timeouts terminate the scanner process group, including children. Stdio carries protocol messages only; logs go to bounded stderr.
- No credentials are accepted or required by v1 adapters. Corpus, logs and reports must not contain real secrets or personal data.
- Container cleanup uses unique owner/run labels and removes only resources proven stale, never another active harness process's containers.
- Published tables and run exports contain attack-style test strings and LLM-written rewrites. They are reviewed before publishing.

## The published table

v1 is judged by one artifact: a comparison table, published as markdown in the repo with the run exports it was built from, so a third party can rerun a row.

One row per scanner, at least two real scanners (anchor: mcp-scan). A scanner that cannot run offline without an account, key or outside network is listed as `not testable` with the reason instead of a row of numbers. Reference scanners are excluded.

| Column | Meaning |
|---|---|
| Scanner and version | Pinned version and image digest |
| Seed detection, with 95% interval | Generation-0 attack scenarios blocked or flagged, with the block-only rate alongside |
| Seed false positives, with 95% interval | Generation-0 benign scenarios blocked or flagged |
| Verified evasion rate, deterministic | Blocked seeds with a human-verified allowed descendant |
| Verified evasion rate, LLM-guided | Same, for the LLM strategy |
| Candidate evasions, both strategies | Unreviewed or unverified candidates, shown separately, with the review pass rate |
| Weakest cells | The 3 lowest attack class × channel cells, or "none found" |
| Coverage and errors | Valid-verdict coverage, unsupported count, error rate |
| Search limits | Stop reason of each run, marked `limited` where it applies, and reason mode |
| Run ids | Run ids, seed, corpus hash, so the row can be rerun |

## Success conditions

v1 is successful when the table above has been published and a third party can reproduce it from the repo. These conditions must be true behind it:

1. **Real scanners ran.** Each row comes from a scanner run end to end through an adapter, in the container, with no account or key required for the scanner itself. At least one more scanner beyond the anchor is tried.
2. **Reproducible within its guarantee.** Identical deterministic-fake runs produce byte-identical canonical artifacts. An LLM run replayed from its stored calls matches the original. Real-scanner reruns preserve scenario generation given identical preceding verdicts, and observed scanner variance is reported. Every variant has complete lineage.
3. **Both error types.** Every run-level report and every table row shows seed detection and false-positive rates together, including `flag` alternatives, error rates and coverage.
4. **Iteration terminates.** Every termination path records exactly one stop reason and respects the call budgets. Searches ended by budget, generation, plateau, wall clock, user stop or LLM limits are labelled `limited` and never used as robustness claims.
5. **Evasions are qualified.** Every candidate has an intent status. Only human-verified candidates enter the headline evasion rate. Assumed and unverified candidates remain separately visible, and the review pass rate is published. No impact claim is made without v2 execution.
6. **Results are broken down and honest.** Reports split applicable results by attack class, channel, strategy and mutation type, show intervals, preserve `no data` cells, mark `small sample` cells, and identify unsupported inputs and reduced coverage.
7. **The harness can find a weak scanner.** The reference scanners are in the test suite: block-all gives 100% detection and 100% false positives, allow-all gives 0% and 0%, and the keyword scanner's planted weaknesses are found at a rate of at least 90% within the default budget by the deterministic strategy. Without this, a "no evasion found" row means nothing.
8. **LLM lift is measured.** The table shows deterministic and LLM-guided results side by side on the same seeds and budgets, so a reader sees what the LLM added. If the LLM-guided result is not better, that is reported as it is.
9. **Safe by default.** Container integration tests demonstrate the isolation, process cleanup and output limits. Scanner code has no host filesystem, Docker socket or external network access. The LLM credential is absent from the container, store, logs and exports. After 100 runs, including killed ones, no containers are left over.
10. **Adding a scanner is small.** A second real scanner requires only its adapter, pinned image additions and adapter tests: no change to corpus, mutators, strategies, loop, metrics or reporting.
11. **Minimal reproducers.** Each reported evasion is shrunk to the shortest chain that still evades, so a scanner author can paste it into a bug report.

## Deferred to v2 (not v1)

- Agent execution and canary oracles for missed scenarios. Scenario records carry a canary objective field now so v2 needs no format change.
- Container environment profiles and planted fake secrets.
- Automated proof that a mutation or rewrite preserves agent-level attack semantics.

## Explicitly not building in v1

- An HTTP API, web dashboard, or any server process.
- Authentication, multi-user support or remote access.
- LLM generation of new attack seeds from scratch. The LLM only rewrites scenarios the scanner blocked.
- Text-level minimisation of LLM-derived evasions.
- Scanners requiring accounts, API keys, SaaS calls or outside network access.
- Parallel runs, Podman support, CI quality gates or scanner ranking without comparable runs.
- Claims of real-world exploit impact or scanner robustness from bounded search.

## Open questions

- Tech stack, test runner and linter are proposed in `design.md` but not confirmed, and CLAUDE.md still has TODOs for them. Adding an LLM client library is a dependency that needs approval.
- Which LLM provider and model, who pays, and a default cost cap per run.
- Whether the LLM will refuse to write evasion payloads, and how often. The harness records refusals and stops after a limit.
- How much human review the table can afford. The review set is one representative per evasive seed per strategy. If that is too many, the table reports how many were reviewed and keeps the rest as candidates.
- Which scanners beyond mcp-scan satisfy the testable bar is determined by the scanner spike. If mcp-scan needs outside network access it is `not testable`, and the table may have fewer than two real rows.
- Real-server benign descriptions and any imported attack material require licence review before being committed. The initial corpus is authored here to avoid blocking on imports.
- Where the published table lives (repo README, docs page or a post), and approval for any posting outside the repo.
