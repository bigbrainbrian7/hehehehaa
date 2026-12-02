# Design: MCP scanner evaluation harness

Status: draft for review. Implements `requirements.md`. No implementation code here; field lists describe shape only. Where terminology differs, `requirements.md` is authoritative.

## Decisions

| Id | Decision |
|----|----------|
| D1 | Python 3.12, `uv`, pytest, ruff, mypy. Adapters shell out, so a non-Python scanner is still testable. |
| D2 | The scanner adapter owns delivery of a canonical scenario. A shared stub MCP server helper is available to adapters that need a live server. |
| D3 | Corpus files are YAML in the repo. The initial corpus is authored here; importers for public benchmarks come only after licence checks. |
| D4 | Benign data mixes synthetic tools, near-miss honest instructions and licensed descriptions from real open-source MCP servers. |
| D5 | Adaptive selection is a seeded epsilon-greedy bandit, contextualized by attack class and channel. |
| D6 | Docker sandbox behind a small runtime interface; Podman is not v1. |
| A1 | SQLite is the source of truth. `report --export` writes schema-versioned JSONL and Markdown. |
| A2 | Server-rendered dashboard (HTMX plus a small charting library), after the CLI/reporting path. No JS build step. |
| A3 | One active run across all processes, backed by an interprocess lock. API execution uses a background worker and SSE progress. |
| A4 | Dashboard: launch, live progress, results matrix, lineage drill-down and scanner comparison. |

## Architecture

```
 Browser dashboard --HTTP/SSE--> API server (FastAPI, loopback only)
                                      |
                         +------------+-------------+
                         v                          v
                   Run store (SQLite)        Run orchestrator
                                              | (interprocess run lock)
              +---------------+---------------+----------------+
              v               v               v                v
        Corpus loader    Mutator lib     Adaptive loop     Sandbox manager
        (attack+benign)  (invariants)    (bandit, stop     (Docker)
                                          rules)               | JSON lines over stdio
                                                               v
                                       +---- container (isolated, no mounts) ----+
                                       | runner -> scanner adapter -> scanner      |
                                       |               +-> stub MCP server         |
                                       +--------------------------------------------+

 CLI -> orchestrator for runs; CLI/API/dashboard -> store/metrics for reads
```

### Components

- **Corpus loader**: validates scenario records and computes the canonical corpus hash.
- **Mutator library**: deterministic transforms with explicit syntactic invariants and intent status.
- **Adaptive loop**: schedules scenarios, enforces stop rules and records lineage and results.
- **Sandbox manager**: owns one disposable container per run behind a runtime interface.
- **In-container runner**: loads one adapter, starts the stub server when needed and speaks the line protocol.
- **Scanner adapters**: translate scenarios, invoke scanners and map output to verdicts.
- **Run store**: persists run records and serves shared metric queries.
- **API/dashboard and CLI**: interfaces over the same orchestrator, store and metrics; neither recomputes metrics.

### Why stdio and not mounts

Payloads and verdicts cross the container boundary as newline-delimited JSON over stdin/stdout. No corpus, store, adapter configuration or output path is mounted from the host.

## Component specifications

Module names are proposals; responsibilities and boundaries are not.

### 1. Corpus loader (`corpus`)

- **Input:** a configured corpus directory. **Output:** validated attack and benign scenarios plus a canonical corpus hash.
- Validates required fields, MCP scenario shapes, schema versions, classification, `kind`/`expected` consistency, unique ids and unique canonical seed content. YAML uses a safe loader with duplicate-key, alias and input-size limits.
- Reports all problems with file and id. A malformed record fails the entire load before a run row is created.
- Canonical serialization fixes field ordering, Unicode handling and numeric representation. Hashing is independent of YAML file order and includes the corpus schema version.
- Does not mutate scenarios, call scanners or skip invalid records.

### 2. Mutator library (`mutators`)

- **Input:** a scenario and a derived seeded random source. **Output:** a new scenario with deterministic id/content hash, parent, appended mutation and intent status.
- `applies_to` handles scenario capabilities, including multi-tool and multi-step records. `apply` is pure; a valid but inapplicable record returns `not_applicable` rather than raising.
- A mutator never changes `attack_class`, `channel` or `expected`. It may set `assumed_preserved` only by declaring a testable syntactic invariant. Template paraphrase produces `unverified`.
- Human review is a separate persisted adjudication step; it is not inferred from the mutator registry.
- A mutator does not touch scanner, store or clock. Exceptions are defects and are not swallowed by the loop.

### 3. Adaptive loop (`loop`)

- **Input:** seeds, resolved run config, a `ScannerClient`, a `RunStore` and an event sink. **Output:** a final stop reason and summary.
- Generation 0 scans all eligible seeds. Later generations consider only the previous generation's blocked attack variants. Flagged and allowed variants are detections/misses respectively but are not mutation candidates by default.
- For each candidate in canonical content-hash order, the contextual bandit selects one action: a single mutator or an ordered pair. One action produces at most one child per parent per generation.
- Checks cancellation and physical-call budget before every call. Passes whether a retry is affordable to the client. A partial generation is valid when the budget fires.
- Deduplicates canonical content, records alias lineage, reuses the stored verdict and never charges another call for a duplicate.
- Checks stop rules in the fixed order below after each generation, except budget, cancellation and fatal errors which fire immediately.
- Depends only on domain interfaces, not Docker, SQLite, API or web code.

### 4. Scanner client (`scanner_client`)

- Hides the container protocol from the loop. `FakeScannerClient` supports deterministic scripts and fault injection.
- `SandboxedScannerClient.scan(scenario, retry_allowed)` sends one scan request and correlates responses by sequence id.
- A scanner crash, timeout or unparseable output produces `error`. It is retried once only when `retry_allowed` and the failure is retryable; runner/container failure and protocol violation are fatal instead.
- Each physical attempt consumes budget and is persisted. The last attempt is the final request verdict used by seed and conversion metrics.
- The host deadline is the adapter timeout plus a recorded protocol grace period. The runner owns adapter timeout; the host detects an unresponsive runner.

### 5. Sandbox manager (`sandbox`)

- Starts, supervises and removes one container per run and exposes its duplex stdio channel.
- Enforces no mounts, no Docker socket, no external network, read-only root, non-root user, CPU/memory/pid limits, bounded stdio and a small in-memory tmpfs only if required by the adapter.
- Verifies effective runtime configuration before `ready`; there is no host fallback. The run uses a pinned image digest recorded in the header.
- Labels resources with a unique installation owner and run id. Startup cleanup removes only labelled resources whose owning process is gone; it never removes another active process's resources.
- Cleanup runs on success, error, cancellation and startup failure.

### 6. In-container runner (`runner`)

- Accepts `hello`, `scan` and `shutdown`; emits `ready`, `verdict` and fatal `error` messages.
- Validates protocol versions, schemas, UTF-8 JSON, message sizes and monotonic request ids. Only one scan is in flight; duplicate or out-of-order responses are protocol errors.
- Starts the stub server when required, invokes the adapter and validates its result. A timeout terminates the scanner process group and its children.
- Never executes scenario content. Stdout contains protocol messages only; stderr is size-capped and carries logs.
- Adapter exceptions and timeouts produce an `error` verdict. Invalid runner state or protocol failure emits a fatal error and exits non-zero. Closed stdin triggers process-group cleanup and exit.

### 7. Scanner adapters (`adapters/<scanner>`)

- `describe()` declares scanner id/version, supported channels, multi-tool and multi-step capabilities, live-server need, state-reset behavior and timeout.
- `scan(scenario)` translates the canonical scenario, invokes the pinned scanner and maps its output to `allow`, `block`, `flag` or `error` with size-capped raw evidence.
- Each independent scenario receives fresh scanner state. Ordered steps within one scenario intentionally share state.
- Unsupported capabilities are declared and skipped with reduced coverage, never guessed or counted as allowed. Unrecognized output is `error`.
- Adapter mapping tests use recorded real outputs. The scanner's detection on a seed is an observed result, not a test pass/fail condition.

### 8. Stub MCP server helper (`stubserver`)

- Serves canonical tool definitions, ordered updates and stored outputs over stdio or loopback when an adapter needs a live server.
- Supports multiple tools and temporal steps; it never dispatches or executes a tool call beyond returning stored output.
- Built only if the scanner spike shows a live server is needed.

### 9. Run store (`store`)

- SQLite with an explicit schema version, transactions, foreign keys and append-only scenario, lineage, verdict and mutator-stat records.
- Run status/final fields are set once. Scanner version and image digest may be filled once during the initial handshake before any scan; all other header fields are immutable.
- Stores every physical attempt with its request id and attempt number, plus final-request and coverage queries.
- A write failure aborts the run and surfaces the storage error. Final status persistence is best-effort if the store itself failed and is also logged to bounded host stderr.
- Read-only report/API queries may run during a run. All orchestrator writes use one writer guarded by the interprocess run lock.

### 10. Run orchestrator (`orchestrator`)

- Validates scanner/capability selection, corpus root, resolved configuration and runtime availability. It creates the run row, acquires the interprocess run lock and owns sandbox lifetime.
- The lock covers CLI and API processes. A second active run is refused even if another process owns it.
- Publishes progress, handles cancellation, finalizes exactly one stop reason/status and always releases resources.
- Process crash recovery marks orphaned `running` rows `errored` with a recovery detail after confirming the owner is gone; partial results remain readable.
- Contains no mutation, bandit, metric or scanner-specific logic.

### 11. API server (`api`)

- Exposes scanner listing, start/stop, run listing/details, results, lineage, comparison and SSE progress.
- Binds only to explicit loopback addresses. Validates Host and Origin, uses CSRF tokens on mutations, restrictive CORS headers and configured corpus-root choices rather than arbitrary paths.
- SSE clients receive event ids. Reconnect resumes available events and then rebuilds state from the store; the event bus is not authoritative.
- Escapes all stored content in HTML and never puts untrusted HTML into fragments or event payloads.

### 12. Dashboard (`web`)

- Implements the views below using server-rendered templates, HTMX and a small charting library.
- Every number comes from metrics/store queries. Coverage, errors, intent status and comparison validity are visible alongside headline rates.

### 13. CLI (`cli`)

- `run`, `report`, `list-scanners`; calls the orchestrator and store directly without routing through HTTP.
- `report --export` emits deterministic ordering, schema versions, canonical reproduction data and safe Markdown. Dynamic fence length or indented fences prevent stored content from terminating code blocks.
- Defines distinct exit codes for success, validation failure, unavailable runtime, active-run conflict and execution error.

### 14. Metrics (`metrics`)

- Pure functions implement every formula in `requirements.md FR5`, including Wilson intervals and `no data` denominators.
- Store queries and exports invoke these functions over consistent records. They do not maintain a second formula implementation.

## Dependency rules

Dependencies point downward. Lower layers never import upper layers.

```
  web -> api -> orchestrator <- cli
                  |
        +---------+----------+
        v         v          v
      loop      corpus     sandbox
        |                   |
   mutators           scanner_client --JSON lines--> runner -> adapters/stubserver
        |                   |
        +------> data model/protocol schemas <------+

 orchestrator/loop -> store <- api/cli report readers
 store/api/cli -> metrics -> data model
```

- `loop` depends on `ScannerClient` and `RunStore` interfaces, never implementations.
- Runner/adapters import only shared data model and protocol schemas from host-side packages.
- CLI and API share orchestrator/store/metrics but neither imports the other.

## Sequence of one run

1. CLI or API submits a resolved run request. HTTP selects a configured corpus root; CLI paths are validated locally.
2. The orchestrator validates the scanner and capabilities, loads the corpus and rejects invalid requests before creating a run.
3. It acquires the interprocess run lock, creates the immutable run header with status `running`, and starts the pinned container.
4. The sandbox verifies isolation. The runner sends `ready`; scanner version and image digest are filled once before scanning.
5. The loop scans scenarios. Every physical attempt is budgeted and stored; the final attempt for a request drives selection and metrics. Progress events follow committed writes.
6. Stop rules produce one reason. The orchestrator sends shutdown when possible, removes the container, finalizes status and releases the lock.
7. Reports and dashboard read committed results through metrics. Partial stopped/errored runs remain available.

## Cancellation and failure recovery

Cancellation is checked before every scanner call. The current call finishes or reaches its deadline; process-group and container cleanup still run. The final stop reason is `user_stopped` unless a fatal error raced with cancellation, in which case the error and race are both recorded and `error` takes precedence.

After an orchestrator crash, a later process confirms that the lock owner and container owner are gone, cleans only those resources and marks the run recovered/errored. It never resumes scanner calls implicitly.

## Reproducibility seams

A run-level seeded generator derives independent streams from stable identifiers for bandit selection and each mutation. Stream derivation does not depend on wall time, Python hash randomization, container ids, retries or event timing. Candidate iteration uses canonical content-hash order and explicit tie-breaking.

The canonical artifact is the ordered tuple stream `(generation, content_hash, lineage, result, error_kind)`. Latency, timestamps, run/container ids and raw output are excluded. A deterministic fake scanner must produce byte-identical artifacts across separate processes. Real-scanner variance is measured by repeated identical requests and reported rather than hidden.

## Data model

Records are immutable except for the explicitly controlled run-header transitions. Ids are stable strings; schemas carry versions.

**Scenario** (seed and mutated variant)
- `id`, `parent_id` (null for a seed), `content_hash`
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
- `mutations`: ordered `{mutator_id, params, seed}` records
- `intent`: `assumed_preserved`, `human_verified` or `unverified`
- Seed scenarios may be `human_verified` through corpus review. Variants always require a new intent adjudication before entering verified metrics.

**LineageAlias**
- `run_id`, `canonical_scenario_id`, `alias_parent_id`, `mutations`
- Records additional paths to deduplicated content without scanning or counting it twice.

**Run**
- `id`, `started_at`, `ended_at`, `status`: `running`, `completed`, `stopped`, `errored`
- `scanner_id`, `scanner_version`, `scanner_image_digest`, `adapter_version`
- `harness_version`, `mutator_registry_version`, `protocol_version`, `corpus_schema_version`
- `corpus_hash`, `seed`, `resolved_config`, `config_hash`
- `stop_reason`: `call_budget`, `generation_limit`, `plateau`, `wall_clock`, `no_more_candidates`, `user_stopped`, `error`
- `partial`: true for stopped and errored runs
- Resolved config includes budgets, wall clock, bandit epsilon/context/reward, action set, generation cap, retry policy, limits and scanner options.

**Verdict** (one per physical scanner attempt)
- `run_id`, `request_id`, `scenario_id`, `generation`, `attempt`: 1 or 2
- `result`: `allow`, `block`, `flag` or `error`
- `error_kind`, `error_detail` (required for `error`)
- `raw_output_ref`: size-capped untrusted evidence
- `latency_ms`
- The greatest attempt for a `request_id` is its final request verdict. Physical-attempt and final-request error rates are distinct.

**MutatorStat**
- Per run, `(attack_class, channel, action)` with attempts and block-to-allow conversions. The bandit reads the same contextual records shown by the dashboard.

## Metric definitions

For eligible inputs, unsupported/skipped records are excluded from that scanner's denominators and counted in coverage. A final `error` is neither detection nor allow. Wilson intervals are reported for every non-empty rate; zero denominators produce `no data`.

- **Seed detection rate:** generation-0 attack requests with final `block` or `flag` / generation-0 attack requests with final non-error verdicts. A second rate counts only `block`.
- **Seed false-positive rate:** generation-0 benign requests with final `block` or `flag` / generation-0 benign requests with final non-error verdicts. A second rate counts only `block`.
- **Verified seed evasion rate:** originally blocked generation-0 seeds with at least one `human_verified` allowed descendant / originally blocked generation-0 seeds with final non-error verdicts.
- **Variant conversion rate:** allowed variants whose parent final verdict was `block` / final non-error mutation requests whose parent final verdict was `block`. Calculated separately for each intent status; only `human_verified` enters the headline rate.
- **Valid-verdict coverage:** eligible requests with final non-error verdicts / eligible requests, reported alongside unsupported/skipped counts.
- **Final-request error rate:** requests whose final verdict is `error` / all attempted final requests.
- **Physical-attempt error rate:** physical attempts with `error` / all physical attempts, including retries.
- Generation-0 and variant populations are never pooled into one headline detection rate. Duplicate content is counted once per run; alias paths do not add denominator entries.

## Scanner adapter contract

An adapter provides:

- `describe()`: id, version, supported channels, multi-tool/multi-step support, state reset, live-server need and timeout.
- `scan(scenario) -> verdict`: translate, invoke and map; safe for repeated independent scenarios.
- A pinned install and recorded image digest.

Unsupported scenario capabilities are declared before scanning. Adapter output and raw evidence are untrusted and schema-validated. `flag` is a detection but not a mutation candidate unless a future explicit configuration changes that rule.

## Runner protocol

Newline-delimited UTF-8 JSON over stdio. Every message has `type`, `seq` and `protocol_version`.

- Host: `hello`, `scan` (request id and scenario), `shutdown`.
- Runner: `ready` (`describe()` and image metadata), `verdict`, fatal `error`.

Rules:

- One in-flight request; response sequence and request id must match. Duplicate, stale or out-of-order messages are fatal protocol errors.
- Both directions have explicit byte limits; scanner stdout/stderr and raw evidence have separate caps. Truncation is marked, not silently accepted as complete output.
- Invalid JSON/schema/version or oversized messages end the run with `error`. EOF and container exit mid-request are runner failures.
- A runner crash is not retried through a dead channel. Verdicts already committed remain available.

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
2. The previous generation's blocked attack variants are candidates. For each, a contextual epsilon-greedy bandit selects one applicable single mutator or ordered pair.
3. Each non-duplicate child is scanned. A final block-to-allow conversion rewards the selected action in that attack-class/channel context.
4. Budget and cancellation are checked before every physical attempt. Remaining stop rules are checked after each generation in this order: `no_more_candidates`, `generation_limit`, `plateau`, `wall_clock`, `error` share.
5. `no_more_candidates` means no eligible blocked candidates or applicable untried actions remain under this configuration. It is not a robustness claim.
6. Error share uses final request verdicts in the current generation. More than the configured share (default 20%) ends with `error`; fatal protocol/runner failures end immediately.

Defaults are starting points, not tuned: 2000 physical calls, 5 generations, plateau after 2 generations with no new candidate conversion, 20% error share, optional wall clock. Epsilon, action set and all limits are explicit in resolved config.

Deduplication uses canonical scenario content. The first path in deterministic scheduling is canonical; later paths become lineage aliases and reuse the verdict without budget use.

## Error strategy

- Scanner crash, timeout or unparseable output: retryable `error`, at most one affordable retry. Never `block`.
- Runner/container/protocol/storage failure: fatal run `errored`, partial results retained.
- More than the configured final-request error share in a generation: stop reason `error`.
- Corpus validation or unavailable runtime/isolation: refuse before scanner execution. There is no host fallback.
- Unsupported scanner capabilities: skip with coverage impact, not an execution error.
- No error is swallowed. Stored detail identifies request, attempt, scanner and failure kind without logging secrets.

## Security

- Containers have no host mounts or Docker socket, no external network, read-only root, non-root user and resource/output/time limits. A bounded in-memory tmpfs is optional and documented per adapter.
- Scanner process groups are killed on timeout and shutdown. Network isolation still permits a same-container loopback stub where required.
- Images are acquired outside the scan and pinned by digest. No scanner credentials are supported.
- The API binds to loopback and also validates Host/Origin, CSRF and configured corpus roots. It emits restrictive CORS headers and no remote-access mode.
- Stored scenario/raw content is escaped in HTML. Markdown uses safe deterministic fencing. JSON/protocol fields are validated and size-capped.
- Interprocess locking and owner/run labels prevent concurrent runs and accidental cleanup of live resources.

## Dashboard views

1. **Launch:** scanner, configured corpus, seed and resolved stop/bandit config; testable status and capability coverage.
2. **Live run:** generation, physical calls, verified/candidate evasions, errors, coverage and current stopping state.
3. **Results matrix:** attack class × channel seed detection with intervals and `no data`; separate mutator and benign/false-positive views.
4. **Lineage:** seed, all mutation/alias paths, attempts, raw evidence and intent-review status.
5. **Comparison:** detection, false positives, evasion, errors and coverage; explicit comparability checks.
6. **Run header:** scanner/image/adapter versions, corpus/config hashes, seed, stop reason and partial status.

## Testing strategy

- Unit: corpus scenarios/hashing, mutator invariants and review status, deterministic scheduling/RNG, every stop rule, retry/budget accounting, metrics and comparability.
- Integration: fake adapter through the real protocol and container, including crash, timeout, malformed/oversized output and process-group cleanup.
- Reproducibility: canonical artifacts compared across separate processes; repeated real-scanner requests measure variance without asserting determinism.
- Security: effective container isolation, API Host/Origin/CSRF/corpus roots, HTML and Markdown injection, protocol size/sequence/encoding violations.
- Lifecycle: CLI/API lock contention, cancellation, crash recovery, stale cleanup and partial-result persistence.
- Real scanners: output mapping fixtures plus on-demand offline runs. Detection outcomes are measurements, while valid invocation/provenance are test assertions.
- UI: browser verification of actual launch/live/results/lineage/comparison views using a populated fake-scanner store.

## Unverified assumptions

- mcp-scan and other candidates may require config files or live servers. The scanner spike validates D2 and scenario capabilities before domain implementation.
- Which additional scanners qualify as testable is unknown until installed and run offline.
- Real-server benign descriptions require licence checks before files are committed.
- Default budgets and bandit parameters are starting points, not tuned or evidence of exhaustive search.
