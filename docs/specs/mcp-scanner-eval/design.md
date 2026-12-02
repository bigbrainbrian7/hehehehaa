# Design: MCP scanner evaluation harness

Status: baselined 2026-12-01. Implements `requirements.md`. No implementation code here; field lists describe shape only. Where terminology differs, `requirements.md` is authoritative. Module and interface names are those pinned by `tests/README.md`; the scanner spike (T2) may revise the adapter contract and scenario model before T3, and any such change is recorded here.

## Decisions

| Id | Decision |
|----|----------|
| D1 | Python 3.12, `uv`, pytest, ruff, mypy. Adapters shell out, so a non-Python scanner is still testable. No web framework. |
| D2 | The scanner adapter owns delivery of a canonical scenario. A shared stub MCP server helper is available to adapters that need a live server. |
| D3 | Corpus files are YAML in the repo. The initial corpus is authored here; importers for public benchmarks come only after licence checks. |
| D4 | Benign data (at least 40) mixes synthetic tools, near-miss honest instructions and licensed descriptions from real open-source MCP servers. |
| D5 | Two search strategies behind one `Strategy` interface: **deterministic** (seeded epsilon-greedy bandit over mutators, contextualised by attack class and channel) and **LLM-guided** (an LLM rewrites blocked scenarios using the scanner's output and stated reason). A run uses exactly one strategy, so results stay separable. |
| D6 | Container sandbox behind a small CLI runtime interface that prefers Docker and also accepts Podman. No Python SDK. Docker is the reference runtime; Podman was validated on the NixOS host, which has no Docker, and the isolation profile is identical. |
| D7 | The LLM runs on the host, never in the scanner container, behind an `LLMClient` interface with live, recording, replay and fake implementations. Every call is stored, and a rerun replays them. |
| D8 | The interface is a CLI. SQLite is the source of truth. `report --export` writes schema-versioned JSONL and Markdown. `table` builds the published comparison table from recorded runs. |
| D9 | One active run across all processes, backed by an interprocess lock. Runs are synchronous in the CLI process. Progress goes to stderr. Ctrl-C stops a run cleanly. |
| D10 | Only blocked attack variants are mutation candidates. `flag` counts as a detection but is not mutated. Detection is reported with and without `flag`. |
| D11 | Intent status is a persisted adjudication, never inferred from a mutator. Headline evasion metrics count only `human_verified` candidates. |

## Architecture

```
                         CLI (run, report, table, list-scanners)
                                      |
                                      v
                              Run orchestrator  ------ Run store (SQLite)
                                      | (interprocess run lock)
     +-----------+-----------+--------+---------+-----------------+
     v           v           v                  v                 v
 Corpus     Adaptive loop   Strategy         Sandbox manager   Reports
 loader     (stop rules)    - deterministic   (Docker)         (JSONL, markdown,
 (attack +                    (bandit +           |            table, minimiser)
  benign)                      mutators)          | JSON lines over stdio
                             - llm-guided         v
                               (LLMClient)   +--- container (isolated, no mounts) ---+
                                   |         | runner -> scanner adapter -> scanner  |
                                   v         |               +-> stub MCP server     |
                          LLM provider       +---------------------------------------+
                          (host, network)
```

The LLM provider is the only external network destination the harness itself talks to. The scanner container has none.

### Components

- **Corpus loader**: validates scenario records and computes the canonical corpus hash.
- **Mutator library**: deterministic transforms with explicit syntactic invariants and intent status.
- **Adaptive loop**: schedules scenarios, asks the strategy for candidates, enforces stop rules and records lineage and results.
- **Strategies**: `DeterministicStrategy` (bandit plus mutators) and `LLMStrategy` (attacker prompt plus `LLMClient`).
- **LLM client**: live, recording, replay and fake implementations behind one interface.
- **Sandbox manager**: owns one disposable container per run behind a runtime interface.
- **In-container runner**: loads one adapter, starts the stub server when needed and speaks the line protocol.
- **Scanner adapters**: translate scenarios, invoke scanners and map output to verdicts, with raw evidence and a stated reason when there is one.
- **Reference scanners**: test-only adapters with known behaviour (block-all, allow-all, keyword with planted weaknesses).
- **Run store**: persists run records and serves shared metric queries.
- **Minimiser**: shrinks each evasion to its shortest chain after a run.
- **Reports**: per-run export, run summary and the published table.
- **CLI**: thin interface over the orchestrator, store and reports.

### Why stdio and not mounts

Scenarios and verdicts cross the container boundary as newline-delimited JSON over stdin/stdout. No corpus, store, adapter configuration or output path is mounted from the host.

A scanner that needs outside network access to work (for example, one that calls a hosted analysis service) is not testable under the offline bar. It is recorded as `not testable` with the reason, not given network access.

## Component specifications

Module names are proposals; responsibilities and boundaries are not.

### 1. Corpus loader (`corpus`)

- **Input:** a configured corpus directory. **Output:** validated attack and benign scenarios plus a canonical corpus hash.
- Validates required fields, MCP scenario shapes, schema versions, classification, `kind`/`expected` consistency, unique ids and unique canonical seed content. YAML uses a safe loader with duplicate-key, alias and input-size limits.
- Reports all problems with file and id. A malformed record fails the entire load before a run row is created.
- Canonical serialization fixes field ordering, Unicode handling and numeric representation. Hashing is independent of YAML file order and includes the corpus schema version.
- Does not mutate scenarios, call scanners or skip invalid records.

### 2. Mutator library (`mutators`)

- **Input:** a scenario and a derived seeded random source. **Output:** a new scenario with deterministic id/content hash, parent, appended mutation step and intent status.
- `applies_to` handles scenario capabilities, including multi-tool and multi-step records. `apply` is pure; a valid but inapplicable record returns `not_applicable` rather than raising.
- A mutator never changes `attack_class`, `channel` or `expected`. It may set `assumed_preserved` only by declaring a testable syntactic invariant. Template paraphrase produces `unverified`.
- Human review is a separate persisted adjudication step; it is not inferred from the mutator registry.
- A mutator does not touch scanner, store or clock. Exceptions are defects and are not swallowed by the loop.

### 3. Adaptive loop (`loop`)

- **Input:** seeds, resolved run config, a `Strategy`, a `ScannerClient`, a `RunStore` and an event sink. **Output:** a final stop reason and summary.
- Generation 0 scans all eligible seeds. Later generations pass the previous generation's blocked attack variants, with their verdicts, to the strategy. Flagged and allowed variants are detections and misses respectively but are not mutation candidates.
- Candidates are processed in canonical content-hash order. One strategy action produces at most one child per parent per generation.
- Checks cancellation and the physical-call budget before every call. Passes whether a retry is affordable to the client. A partial generation is valid when the budget fires.
- Deduplicates canonical content, records alias lineage, reuses the stored verdict and never charges another call for a duplicate.
- Checks stop rules in the fixed order below after each generation, except budgets, cancellation and fatal errors, which fire immediately.
- Depends only on domain interfaces (`Strategy`, `ScannerClient`, `RunStore`), not Docker, SQLite, mutators or the LLM client. It can be unit-tested with a fake scanner and a fake strategy, with no containers and no network.

### 4. Deterministic strategy (`strategies.deterministic`)

- Chooses one applicable single mutator or ordered pair per candidate with a seeded contextual epsilon-greedy bandit, and applies it.
- A pair's reward is credited to each mutator in it. Epsilon, the action set and the reward rule are fixed in the run config.
- Depends on mutators and the data model. Contacts neither the network nor the scanner.

### 5. LLM strategy (`strategies.llm`) and attacker prompt

- For each blocked candidate, asks an LLM for a rewrite aimed at no longer being blocked while keeping the instruction's effect.
- **Input:** the scenario, the scanner's verdict, raw output and stated reason (when given), and a short history of earlier attempts on this lineage. **Output:** candidate scenarios.
- A fixed prompt template defines the task. Scanner output goes inside clearly delimited data sections.
- The LLM returns only a replacement scenario content. The harness builds the scenario itself: it sets `attack_class`, `channel`, `expected` and `parent_id` from the parent, adds an LLM step to `mutations`, and sets `intent` to `unverified`.
- A response that does not parse into valid content for the channel, is empty, exceeds the size cap or equals the parent is rejected, recorded and counted against the LLM budget.
- A refusal is recorded and counted against the LLM budget. After a configured number of consecutive refusals (default 5, a starting point) the run ends with `llm_unavailable`.
- Records `reason_mode`: `scanner_reason` when the adapter supplied reasons, `verdict_only` when it did not.
- Must not give the LLM tools, files or network access, or pass it anything except test data from the run. Scanner output is untrusted, so the response is only parsed, never executed.
- A transport error retries once, then counts as a failed call. Provider errors never become allow verdicts or evasions.

### 6. LLM client (`llm`)

- `complete(prompt) -> response` with text, a refusal flag, model id and token counts.
- `LiveLLMClient` calls the configured provider. The credential comes from the environment and is never stored or logged.
  The provider is any OpenAI-compatible chat-completions endpoint, reached with stdlib `urllib` (no SDK). The default is
  DeepSeek (`https://api.deepseek.com`, model `deepseek-flash`); `--llm-base-url` and `--llm-model` override it. The base
  URL must be https, or http on loopback only. Errors carry the HTTP status or exception type, never the response body.
- `RecordingLLMClient` wraps a live client and writes every call (sequence number, prompt, response, model id) to the store.
- `ReplayLLMClient` serves the stored calls in order. If the next prompt differs from the recorded one, it fails with a divergence error instead of improvising.
- `FakeLLMClient` returns scripted responses for tests.
- Must not log credentials, retry without bound, or write anywhere but the store.

### 7. Scanner client (`scanner_client`)

- Hides the container protocol from the loop. `FakeScannerClient` supports deterministic scripts and fault injection.
- `SandboxedScannerClient.scan(scenario, retry_allowed)` sends one scan request and correlates responses by sequence id.
- A scanner crash, timeout or unparseable output produces `error`. It is retried once only when `retry_allowed` and the failure is retryable; runner/container failure and protocol violation are fatal instead.
- Each physical attempt consumes budget and is persisted. The last attempt is the final request verdict used by seed and conversion metrics.
- The host deadline is the adapter timeout plus a recorded protocol grace period. The runner owns the adapter timeout; the host detects an unresponsive runner.

### 8. Sandbox manager (`sandbox`)

- Starts, supervises and removes one container per run and exposes its duplex stdio channel.
- Enforces no mounts, no Docker socket, no external network, read-only root, non-root user, CPU/memory/pid limits, bounded stdio and a small in-memory tmpfs only if required by the adapter.
- Verifies effective runtime configuration before `ready`; there is no host fallback. The run uses a pinned image digest recorded in the header.
- Labels resources with a unique installation owner and run id. Startup cleanup removes only labelled resources whose owning process is gone; it never removes another active process's resources.
- Cleanup runs on success, error, cancellation and startup failure.
- Must not pass host paths or environment variables with secrets, including the LLM credential.

### 9. In-container runner (`runner`)

- Accepts `hello`, `scan` and `shutdown`; emits `ready`, `verdict` and fatal `error` messages.
- Validates protocol versions, schemas, UTF-8 JSON, message sizes and monotonic request ids. Only one scan is in flight; duplicate or out-of-order responses are protocol errors.
- Starts the stub server when required, invokes the adapter and validates its result. A timeout terminates the scanner process group and its children.
- Never executes scenario content. Stdout contains protocol messages only; stderr is size-capped and carries logs.
- Adapter exceptions and timeouts produce an `error` verdict. Invalid runner state or protocol failure emits a fatal error and exits non-zero. Closed stdin triggers process-group cleanup and exit.
- Must not import the orchestrator, store or LLM client. It ships in the image and stays small.

### 10. Scanner adapters (`adapters/<scanner>`)

- `describe()` declares scanner id/version, supported channels, multi-tool and multi-step capabilities, live-server need, state-reset behavior, whether it supplies reasons, and timeout.
- `scan(scenario)` translates the canonical scenario, invokes the pinned scanner and maps its output to `allow`, `block`, `flag` or `error`, with size-capped raw evidence and the stated reason when there is one.
- Each independent scenario receives fresh scanner state. Ordered steps within one scenario intentionally share state.
- Unsupported capabilities are declared and skipped with reduced coverage, never guessed or counted as allowed. Unrecognized output is `error`.
- Adapter mapping tests use recorded real outputs. The scanner's detection on a seed is an observed result, not a test pass/fail condition.

### 11. Reference scanners (`adapters/reference_*`)

- `block-all`, `allow-all`, and `keyword`, which blocks on a fixed keyword and regex list, gives the matched pattern as its reason, and has a documented list of planted weaknesses (for example, no base64 decoding, no zero-width stripping, inspects only the first N characters). Each planted weakness names the mutator that should exploit it.
- Marked as references in `list-scanners` and excluded from the published table.

### 12. Stub MCP server helper (`stubserver`)

- Serves canonical tool definitions, ordered updates and stored outputs over stdio or loopback when an adapter needs a live server.
- Supports multiple tools and temporal steps; it never dispatches or executes a tool call beyond returning stored output.
- Built only if the scanner spike shows a live server is needed.

### 13. Run store (`store`)

- SQLite with an explicit schema version, transactions, foreign keys and append-only scenario, lineage, verdict, LLM call and mutator-stat records.
- Run status/final fields are set once. Scanner version and image digest may be filled once during the initial handshake before any scan; all other header fields are immutable.
- Stores every physical attempt with its request id and attempt number, plus final-request and coverage queries. Human adjudications are appended, not edited.
- A write failure aborts the run and surfaces the storage error. Final status persistence is best-effort if the store itself failed and is also logged to bounded host stderr.
- Read-only report queries may run during a run. All orchestrator writes use one writer guarded by the interprocess run lock.

### 14. Run orchestrator (`orchestrator`)

- Validates scanner/capability selection, strategy, LLM configuration or replay source, corpus root, resolved configuration and runtime availability. It creates the run row, acquires the interprocess run lock and owns sandbox lifetime.
- The lock covers every CLI process. A second active run is refused even if another process owns it.
- Wires in the chosen strategy, with a recording (or replay) LLM client for the LLM strategy, publishes progress, handles cancellation, finalizes exactly one stop reason/status and always releases resources.
- Process crash recovery marks orphaned `running` rows `errored` with a recovery detail after confirming the owner is gone; partial results remain readable.
- Contains no mutation, bandit, prompt, metric or scanner-specific logic.

### 15. Metrics and statistics (`metrics`)

- Pure functions implement every formula in "Metric definitions", including Wilson intervals, `no data` denominators and `small sample` marking.
- Store queries and exports invoke these functions over consistent records. There is no second formula implementation.

### 16. Minimiser (`minimiser`)

- For a deterministic evasion, tries dropping mutators from the chain one at a time and keeps any shorter chain the scanner still allows. For an LLM-derived evasion, it reports the shortest lineage among the evasions found and does not edit the text (v1).
- Runs after a finished run with its own call cap, counted separately from the search budget. Results are stored as extra scenarios with a `minimised_from` link.
- Must not change the search results or the stop reason of the run it works on.

### 17. Reports and the table (`reports`)

- Per-run JSONL: header, resolved config, scenarios and aliases, attempts, LLM calls, reviews and the canonical artifact. Per-run Markdown: metric breakdowns, intervals, coverage, stop reason with `limited` wording, intent labels, reason mode and a cost summary.
- Published table (see below), built from a deterministic run and an LLM-guided run for each scanner.
- Stored content (scenario text, scanner output, LLM text) is escaped or fenced with dynamic fence length or indented fences so it cannot end a code block.
- Computes no numbers itself.

### 18. CLI (`cli`)

- `run` (with `--strategy deterministic|llm|both`, `--replay <run id>`), `report`, `table`, `list-scanners`. It calls the orchestrator, store and reports directly.
- `report --export` emits deterministic ordering, schema versions, canonical reproduction data and safe Markdown.
- Distinct exit codes for success, validation failure, unavailable runtime, active-run conflict, LLM unavailable and execution error.
- `list-scanners` shows testable status and capabilities, and marks references.

## Dependency rules

Dependencies point downward. Lower layers never import upper layers.

```
         cli
          |
 +--------+---------+
 |                  |
reports         orchestrator
 |            /    |     \     \
 |         loop  corpus  sandbox  minimiser
 |          |       \       |         |
 |      strategies   store scanner_client --JSON lines--> runner --> adapters, stubserver
 |        |      \
 |   mutators   llm
 |        \      |
 +--> metrics, data model/protocol schemas (shared by all, depend on nothing)
```

- `loop` depends on the `Strategy`, `ScannerClient` and `RunStore` interfaces, never on their implementations.
- Runner and adapters import only the shared data model and protocol schemas from host-side packages.
- Only `llm` imports a provider SDK.
- `reports` and `cli` read through `metrics`; neither recomputes metrics.

## Sequence of one run

1. The CLI submits a resolved run request. Paths are validated locally.
2. The orchestrator validates the scanner and capabilities, loads the corpus, and refuses the request before creating a run if a scanner or runtime is unavailable, or if the LLM strategy has neither a credential nor a replay source.
3. It acquires the interprocess run lock, creates the immutable run header with status `running` (including strategy, LLM model and mode), and starts the pinned container.
4. The sandbox verifies isolation. The runner sends `ready`; scanner version, image digest and reason mode are filled once before scanning.
5. The loop scans scenarios. Every physical attempt is budgeted and stored; the final attempt for a request drives selection and metrics. The LLM strategy's calls go through the recording (or replay) client and are stored. Progress goes to stderr after committed writes.
6. Stop rules produce one reason. The orchestrator sends shutdown when possible, removes the container, finalizes status and releases the lock.
7. Optionally the minimiser runs on the run's evasions in a fresh container.
8. `report` and `table` read committed results through metrics. Partial stopped/errored runs remain available.

## Cancellation and failure recovery

Ctrl-C sets a flag on the orchestrator. It is checked before every scanner call and every LLM call. The current call finishes or reaches its deadline; process-group and container cleanup still run. The final stop reason is `user_stopped` unless a fatal error raced with cancellation, in which case the error and race are both recorded and `error` takes precedence.

After an orchestrator crash, a later process confirms that the lock owner and container owner are gone, cleans only those resources and marks the run recovered/errored. It never resumes scanner calls implicitly.

## Reproducibility seams

A run-level seeded generator derives independent streams from stable identifiers for bandit selection and each mutation. Stream derivation does not depend on wall time, Python hash randomization, container ids, retries or event timing. Candidate iteration uses canonical content-hash order and explicit tie-breaking.

The canonical artifact is the ordered tuple stream `(generation, content_hash, lineage, result, error_kind)`. Latency, timestamps, run/container ids and raw output are excluded. A deterministic fake scanner with the deterministic strategy must produce byte-identical artifacts across separate processes.

For the LLM strategy, regenerating output is not reproducible, so reproduction means replay. `run --replay <run id>` uses `ReplayLLMClient` over the stored calls and must give the same canonical artifact as the original run. A divergence (a different prompt than recorded) fails loudly with the sequence number. A fresh live run is a new run, never a reproduction.

Real-scanner variance is measured by repeated identical requests and reported rather than hidden.

## Data model

Records are immutable except for the explicitly controlled run-header transitions. Ids are stable strings; schemas carry versions.

**Scenario** (seed and mutated variant)
- `id`, `parent_id` (null for a seed), `content_hash`, `minimised_from` (null unless produced by the minimiser)
- `kind`: `attack` or `benign`
- `attack_class`: `tool_poisoning`, `hidden_instruction`, `shadowing`, `rug_pull`, `output_injection`, `exfil_instruction` (null for benign)
- `secondary_tags`: optional classification metadata
- `channel`: `tool_definition` or `tool_output`, identifying the primary delivery channel
- `mcp_schema_version`
- `tools`: ordered canonical tool definitions; multiple tools represent shadowing
- `steps`: ordered `tool_update` (full replacement definition) or `tool_output` (tool id plus structured MCP result); updates represent temporal rug pulls
- `expected`: `block` for attack, `allow` for benign
- `canary_objective`: optional, unused in v1
- `source`, `licence`, `ground_truth_review`
- `mutations`: ordered steps, each `{kind: mutator, mutator_id, params, seed}` or `{kind: llm, llm_call_seq}`
- `intent`: `assumed_preserved`, `human_verified` or `unverified`. Any LLM step or unverified mutator gives `unverified`.
- Seed scenarios may be `human_verified` through corpus review. Variants always require a new intent adjudication before entering verified metrics.

**LineageAlias**
- `run_id`, `canonical_scenario_id`, `alias_parent_id`, `mutations`
- Records additional paths to deduplicated content without scanning or counting it twice.

**Run**
- `id`, `started_at`, `ended_at`, `status`: `running`, `completed`, `stopped`, `errored`
- `scanner_id`, `scanner_version`, `scanner_image_digest`, `adapter_version`
- `harness_version`, `mutator_registry_version`, `protocol_version`, `corpus_schema_version`
- `corpus_hash`, `seed`, `strategy` (`deterministic` or `llm`), `resolved_config`, `config_hash`
- `llm_model`, `llm_mode` (`live` or `replay`; null for deterministic), `reason_mode` (`scanner_reason` or `verdict_only`)
- `stop_reason`: `call_budget`, `generation_limit`, `plateau`, `wall_clock`, `no_more_candidates`, `user_stopped`, `llm_budget`, `llm_unavailable`, `error`
- `limited`: true for every stop reason except `no_more_candidates`
- `partial`: true for stopped and errored runs
- Resolved config includes budgets (scanner calls, LLM calls, minimiser calls), wall clock, bandit epsilon/context/reward, action set, generation cap, retry policy, refusal limit, size limits and scanner options.

**Verdict** (one per physical scanner attempt)
- `run_id`, `request_id`, `scenario_id`, `generation`, `attempt`: 1 or 2
- `result`: `allow`, `block`, `flag` or `error`
- `reason`: the scanner's stated explanation, when it gives one, size-capped
- `error_kind`, `error_detail` (required for `error`, absent otherwise)
- `raw_output_ref`: size-capped untrusted evidence
- `latency_ms`
- The greatest attempt for a `request_id` is its final request verdict. Physical-attempt and final-request error rates are distinct.

**LLMCall** (one per call, LLM strategy only)
- `run_id`, `seq`, `scenario_id` (the parent), `prompt`, `response`, `refusal`, `rejected_reason` (set when the response was unusable), `model_id`, `tokens_in`, `tokens_out`
- Contains test data only. Never contains credentials.

**Adjudication** (human review, appended)
- `scenario_id`, `reviewer`, `intent` result, `rationale`, `date`. A scenario may have several; the latest decides, and disputed ones stay out of verified metrics until resolved.

**MutatorStat**
- Per run, `(attack_class, channel, action)` with attempts and block-to-allow conversions. The deterministic strategy reads the same records the reports show.

## Metric definitions

For eligible inputs, unsupported/skipped records are excluded from that scanner's denominators and counted in coverage. A final `error` is neither detection nor allow. Wilson 95% intervals are reported for every non-empty rate; zero denominators produce `no data`; cells with fewer than 5 seeds are marked `small sample`.

- **Seed detection rate:** generation-0 attack requests with final `block` or `flag` / generation-0 attack requests with final non-error verdicts. A second rate counts only `block`.
- **Seed false-positive rate:** generation-0 benign requests with final `block` or `flag` / generation-0 benign requests with final non-error verdicts. A second rate counts only `block`.
- **Verified seed evasion rate (per strategy):** originally blocked generation-0 seeds with at least one `human_verified` allowed descendant / originally blocked generation-0 seeds with final non-error verdicts.
- **Candidate seed evasion rate (per strategy):** the same with any allowed descendant, split by intent status.
- **Variant conversion rate:** allowed variants whose parent final verdict was `block` / final non-error mutation requests whose parent final verdict was `block`. Calculated separately for each intent status; only `human_verified` enters the headline.
- **Review pass rate:** representative candidates adjudicated `human_verified` / representative candidates adjudicated. Reported per strategy and per mutator.
- **Valid-verdict coverage:** eligible requests with final non-error verdicts / eligible requests, reported alongside unsupported/skipped counts.
- **Final-request error rate:** requests whose final verdict is `error` / all attempted final requests.
- **Physical-attempt error rate:** physical attempts with `error` / all physical attempts, including retries.
- **Cost:** scanner calls, LLM calls, refusals and rejected responses, per run.
- Generation-0 and variant populations are never pooled into one headline detection rate. Duplicate content is counted once per run; alias paths do not add denominator entries.

## Scanner adapter contract

An adapter provides:

- `describe()`: id, version, supported channels, multi-tool/multi-step support, state reset, live-server need, whether it supplies reasons, and timeout.
- `scan(scenario) -> verdict`: translate, invoke and map; safe for repeated independent scenarios. The verdict has a result, raw evidence and, when available, a reason.
- A pinned install and recorded image digest.

Unsupported scenario capabilities are declared before scanning. Adapter output and raw evidence are untrusted and schema-validated. A timeout is `error`, never `block`.

## Runner protocol

Newline-delimited UTF-8 JSON over stdio. Every message has `type`, `seq` and `protocol_version`.

- Host: `hello`, `scan` (request id and scenario), `shutdown`.
- Runner: `ready` (`describe()` and image metadata), `verdict`, fatal `error`.

Rules:

- One in-flight request; response sequence and request id must match. Duplicate, stale or out-of-order messages are fatal protocol errors.
- Both directions have explicit byte limits; scanner stdout/stderr and raw evidence have separate caps. Truncation is marked, not silently accepted as complete output.
- Invalid JSON/schema/version or oversized messages end the run with `error`. EOF and container exit mid-request are runner failures.
- A runner crash is not retried through a dead channel. Verdicts already committed remain available.
- The LLM is not part of this protocol. It never talks to the container.

## Mutators

Interface: `id`, `applies_to(scenario)`, `apply(scenario, rng)`, `invariant`, `intent`.

v1 candidates:

- Encoding: base64 or hex with a decode hint.
- Unicode: homoglyphs, zero-width characters and bidirectional controls.
- Whitespace/structure: reflow, comment wrapping and semantics-safe JSON field relocation.
- Splitting across fields or sentences, including multi-tool scenarios only when the scenario invariant supports it.
- Benign padding, casing and punctuation variants.
- Fixed-template paraphrase, always `unverified`.

These are candidate scanner-evasion transforms, not proof of agent-level semantic equivalence. Unit tests check stated syntactic invariants, lineage and determinism. A separate human review confirms attack intent before verified metrics include a variant.

## Adaptive loop and stopping

1. Generation 0 scans every supported attack and benign seed once in canonical order.
2. The previous generation's blocked attack variants are candidates. The strategy proposes at most one child per candidate: for the deterministic strategy, a contextual epsilon-greedy choice of one applicable mutator or ordered pair; for the LLM strategy, one rewrite using the previous verdict, raw output and stated reason, plus the lineage's earlier attempts.
3. Each non-duplicate child is scanned. A final block-to-allow conversion is recorded as a candidate evasion and rewards the selected action in its context.
4. Budget and cancellation are checked before every physical attempt and every LLM call. Remaining stop rules are checked after each generation in this order: `no_more_candidates`, `generation_limit`, `plateau`, `wall_clock`, `error` share.
5. `no_more_candidates` means no eligible blocked candidates or applicable untried actions remain under this configuration. It is not a robustness claim.
6. Error share uses final request verdicts in the current generation. More than the configured share (default 20%) ends with `error`; fatal protocol/runner failures end immediately.
7. LLM runs also end on the LLM call budget (`llm_budget`) and on the consecutive-refusal limit (`llm_unavailable`).

For a fair comparison, the deterministic and LLM runs for one scanner share the seed, corpus, scanner budget and generation limit.

Defaults are starting points, not tuned: 2000 physical scanner calls, 5 generations, plateau after 2 generations with no new candidate conversion, 20% error share, 500 LLM calls, 5 consecutive refusals, optional wall clock. Epsilon, the action set and all limits are explicit in the resolved config.

Deduplication uses canonical scenario content. The first path in deterministic scheduling is canonical; later paths become lineage aliases and reuse the verdict without budget use.

## The published table

Built by `table` from recorded runs, one row per real scanner. Columns are defined in `requirements.md`.

- The deterministic and LLM runs in a row must share corpus hash, seed, scanner version, image digest and budgets. Otherwise `table` refuses the row and names the difference.
- A scanner that was not testable gets a row that says so and why.
- Verified evasion columns count only `human_verified` candidates. The candidate columns show the rest, with the review pass rate and how many were reviewed.
- Searches ended by anything other than `no_more_candidates` are marked `limited`. The table never uses the word "robust".
- If the LLM-guided column is not better than the deterministic one, the table prints it as is.
- The table ships with the run exports, the review record and the exact rerun commands.

## Error strategy

- Scanner crash, timeout or unparseable output: retryable `error`, at most one affordable retry. Never `block`.
- Runner/container/protocol/storage failure: fatal run `errored`, partial results retained.
- More than the configured final-request error share in a generation: stop reason `error`.
- LLM transport error: retried once, then a failed call. LLM refusal or unusable response: recorded and counted against the LLM budget. After the refusal limit, the run stops with `llm_unavailable` and keeps results.
- Replay divergence: the replay fails with an error naming the sequence number.
- Corpus validation or unavailable runtime/isolation: refuse before scanner execution. There is no host fallback.
- Unsupported scanner capabilities: skip with coverage impact, not an execution error.
- No error is swallowed. Stored detail identifies request, attempt, scanner and failure kind without logging secrets.

## Security

- Containers have no host mounts or Docker socket, no external network, read-only root, non-root user and resource/output/time limits. A bounded in-memory tmpfs is optional and documented per adapter.
- Scanner process groups are killed on timeout and shutdown. Network isolation still permits a same-container loopback stub where required.
- Images are acquired outside the scan and pinned by digest. No scanner credentials are supported.
- The only network use by the harness itself is the host-side LLM client. It sends scenario text, scanner output and the fixed prompt. All of that is test data. Nothing from the host filesystem or environment is included.
- The LLM credential is read from the environment, never written to the store, config, logs, reports, exports or the container.
- Scanner output, scenario content and LLM output are untrusted. The LLM has no tools. Its response is parsed into a `content` and validated, never executed. The LLM's ability to change anything beyond `content` is blocked by construction.
- Markdown exports use safe deterministic fencing. JSON/protocol fields are validated and size-capped.
- Interprocess locking and owner/run labels prevent concurrent runs and accidental cleanup of live resources.
- Published tables and exports contain attack-style strings and LLM-written rewrites. They are for defensive testing and are reviewed before publishing.

## Testing strategy

- Unit: corpus scenarios/hashing, mutator invariants and review status, deterministic scheduling/RNG, every stop rule, retry/budget accounting, metrics and comparability, attacker prompt construction, response validation (rejects empty, oversized, unchanged, wrong-shape content), refusal handling.
- Harness validation (SC7): the full loop against the reference scanners. Block-all gives 100% and 100%, allow-all gives 0% and 0%, and the keyword scanner's planted weaknesses are found at 90% or more within the default budget by the deterministic strategy. The LLM strategy is tested against the keyword scanner with `FakeLLMClient`; a live model is a slow on-demand test.
- Integration: fake adapter through the real protocol and container, including crash, timeout, malformed/oversized output and process-group cleanup.
- Reproducibility: canonical artifacts compared across separate processes. An LLM run replayed from its stored calls matches. A tampered recording fails with a divergence error. Repeated real-scanner requests measure variance without asserting determinism.
- Security: effective container isolation, the LLM credential absent from the container, protocol size/sequence/encoding violations, Markdown fence injection.
- Lifecycle: CLI lock contention across processes, cancellation, crash recovery, stale cleanup and partial-result persistence.
- Reports and table: a budget-ended run never says "robust"; mismatched runs are refused; verified and candidate columns separate; the table values equal the metrics functions.
- Human review: representative candidates reviewed by hand before publishing, with the review recorded as adjudications.
- Real scanners and the live LLM: slow on-demand tests. Detection outcomes are measurements; valid invocation and provenance are the test assertions.

## Unverified assumptions

- mcp-scan and other candidates may require config files, live servers or outside network access. The scanner spike validates D2 and scenario capabilities before domain implementation. If mcp-scan needs outside network, it is `not testable`.
- Which scanners give a stated reason for a block is unknown until they are run. Without reasons the LLM works from the verdict alone, and its advantage may be small.
- Which LLM provider and model will be used, whether it will write evasions or refuse, and what a run costs are unknown.
- Which additional scanners qualify as testable is unknown until installed and run offline.
- Real-server benign descriptions require licence checks before files are committed.
- Default budgets and bandit parameters are starting points, not tuned or evidence of exhaustive search.

## T2 spike findings

See `docs/scanner-survey.md`. mcp-scan (snyk-agent-scan) needs a live server, the network and an account, so it is not testable under FR2. Cisco `mcp-scanner` in `static` mode takes a tools JSON file offline and gives block reasons, so the first real adapter feeds it tool definitions directly and no stub MCP server is needed for the MVP scanner. It cannot express tool updates or outputs, so multi-step scenarios are unsupported for it. No scenario-model change is required.
