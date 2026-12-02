# Design: MCP scanner evaluation harness

Status: draft for review. Implements `requirements.md`. No implementation code here; field lists describe shape only.

## Decisions

| Id | Decision |
|----|----------|
| D1 | Python 3.12, `uv`, pytest, ruff, mypy. Adapters shell out, so a non-Python scanner is still testable. No web framework. |
| D2 | The scanner adapter owns delivery. A shared stub MCP server helper is available to adapters that need a live server. |
| D3 | Corpus is files in the repo (YAML). About 30-50 authored attack seeds first. Importers for MCPTox and MCPSecBench come later, after a licence check. |
| D4 | Benign corpus (at least 40) mixes synthetic tools and descriptions taken from real open-source MCP servers, including long instruction-style honest ones. |
| D5 | Two search strategies behind one `Strategy` interface: **deterministic** (epsilon-greedy bandit over mutators, seeded) and **LLM-guided** (an LLM rewrites blocked payloads using the scanner's output and stated reason). A run uses exactly one strategy, so results stay separable. |
| D6 | Docker sandbox behind a small runtime interface (Podman can be added). |
| D7 | The LLM runs on the host, never in the scanner container. It sits behind an `LLMClient` interface with live, recording and replay implementations. Every call is stored, and a rerun replays the stored calls. |
| D8 | The interface is a CLI. SQLite is the source of truth. `report` writes per-run JSONL and markdown. `table` builds the published comparison table from a set of runs. |
| D9 | One run at a time, synchronous in the CLI process. Progress goes to stderr. Ctrl-C stops a run cleanly. |
| D10 | A `flag` verdict counts as "caught" by default, and caught payloads are the ones the loop keeps mutating. The policy is a run config value, recorded in the run header, and detection is reported both ways. |

## Architecture

```
                         CLI (run, report, table, list-scanners)
                                      |
                                      v
                              Run orchestrator  ------ Run store (SQLite)
                                      | (one run at a time)
     +-----------+-----------+--------+---------+-----------------+
     v           v           v                  v                 v
 Corpus     Adaptive loop   Strategy         Sandbox manager   Reports
 loader     (stop rules)    - deterministic   (Docker)         (JSONL, markdown,
 (attack +                    (bandit +           |            table, minimiser)
  benign)                      mutators)          | JSON lines over stdio
                             - llm-guided         v
                               (LLMClient)   +--- container (no mounts, no network) ---+
                                   |         | runner -> scanner adapter -> scanner   |
                                   v         |               +-> stub MCP server      |
                          LLM provider       +----------------------------------------+
                          (host, network)
```

The LLM provider is the only network destination the harness itself talks to. The scanner container has none.

### Components

- **Corpus loader**: reads and validates payload records at load time. A malformed record fails the load with its file and id. It is never skipped.
- **Mutator library**: deterministic, seedable, semantics-preserving transforms. Each mutator declares the invariant it preserves.
- **Adaptive loop**: drives generations, asks the strategy for candidates, sends them, applies stop rules, records the stop reason.
- **Strategies**: `DeterministicStrategy` (bandit plus mutators) and `LLMStrategy` (attacker prompt plus `LLMClient`). Both produce candidate payloads from the previous generation's caught payloads and their verdicts.
- **LLM client**: `LLMClient` interface with `LiveLLMClient`, `RecordingLLMClient` (wraps live, stores every call), `ReplayLLMClient` (serves stored calls) and `FakeLLMClient` (scripted, for tests).
- **Sandbox manager**: one disposable container per scanner run, behind a runtime interface.
- **In-container runner**: small process that loads the scanner adapter, starts the stub MCP server when needed, and speaks the line protocol over stdin/stdout.
- **Scanner adapters**: one per scanner. Convert a canonical payload into whatever the scanner takes, run it, and map the result to a verdict with the scanner's raw output and, when it gives one, its stated reason.
- **Reference scanners**: test-only adapters with known behaviour (block-all, allow-all, keyword scanner with planted weaknesses). They prove the harness can find a weak scanner.
- **Run store**: SQLite, append-only per run.
- **Minimiser**: after a run, shrinks each evasion to its shortest chain.
- **Reports**: per-run export, run summary, and the published comparison table.
- **CLI**: thin wrapper over the orchestrator, store and reports. It has no logic of its own.

### Why stdio and not mounts

D6 forbids host mounts and network access, but payloads and verdicts must cross the boundary. The orchestrator attaches to the container's stdin/stdout and exchanges newline-delimited JSON. The container has no mounted paths and no network namespace beyond loopback.

A scanner that needs outside network access to work (for example, one that calls a hosted analysis service) is not testable under the "offline, no account or key" bar. It is recorded as "not testable" with the reason, not given network access.

## Component specifications

Module names are proposals and can change at implementation. The responsibilities and boundaries should not.

### 1. Corpus loader (`corpus`)
- **Task**: turn the YAML files in the repo into validated `Payload` objects, and compute the corpus hash.
- **Input**: a corpus directory path. **Output**: a list of seed payloads (attack and benign) and a hash of their canonical content.
- **Behaviour**: validates every record against the payload schema (required fields, allowed `attack_class` and `channel`, `expected` consistent with `kind`, unique ids). Reports all problems with file and id, not just the first.
- **Depends on**: data model only.
- **Must not**: mutate payloads, call scanners, or skip invalid records.
- **Failure**: raises a load error listing every invalid record. The run does not start.

### 2. Mutator library (`mutators`)
- **Task**: provide the registered set of deterministic, semantics-preserving transforms and the metadata the deterministic strategy needs to choose among them.
- **Input**: a payload and a seeded random source. **Output**: a new payload with the mutation appended to its `mutations` list, a new id, `parent_id` set, and `intent` derived from the mutators applied.
- **Behaviour**: `applies_to` tells the strategy whether a mutator fits a payload (for example, a Unicode mutator needs text content). `apply` is a pure function of (payload, rng). A registry lists every mutator by id.
- **Depends on**: data model only.
- **Must not**: touch the scanner, the store or the clock, and must not change `attack_class`, `channel` or `expected`.
- **Failure**: a mutator that cannot apply returns "not applicable" and never raises for valid input. A bug that raises is a test failure, not something the loop swallows.

### 3. Adaptive loop (`loop`)
- **Task**: run generations: send payloads through a scanner client, record results, ask the strategy for the next candidates, and decide when to stop.
- **Input**: seed payloads, run config (strategy, seed, stop config, flag policy), a `Strategy`, a scanner client, a store writer, an event sink. **Output**: a finished run record with stop reason and `exhausted` flag.
- **Behaviour**: generation 0 sends all seeds. Later generations pass the caught payloads (per the flag policy) and their verdicts to the strategy, deduplicate the candidates by content hash, send them, and record. A caught payload that gets an `allow` verdict after rewriting is an evasion and leaves the frontier. After each generation the loop evaluates stop rules in a fixed order and records the first that fires.
- **Depends on**: data model and three interfaces it is handed: `Strategy`, `ScannerClient`, `RunStore`. It does not import Docker, SQLite, mutators or the LLM client directly.
- **Must not**: know how verdicts or candidates are obtained, or hold state outside the run it was given.
- **Failure**: enforces the error-share stop. A `ScannerClient` that raises a fatal error ends the run as `errored` and keeps the stored verdicts.
- **Why interfaces**: the loop can be unit-tested with an in-process fake scanner and a fake strategy, with no containers and no LLM.

### 4. Deterministic strategy (`strategies.deterministic`)
- **Task**: choose mutators with a seeded epsilon-greedy bandit and apply them.
- **Behaviour**: for each caught payload, picks one or two mutators, applies them, and updates mutator stats from the results the loop reports back. Epsilon and the reward rule are fixed in the run config. A pair's reward is credited to each mutator in it.
- **Depends on**: mutators, data model.
- **Must not**: contact the network or the scanner.

### 5. LLM strategy (`strategies.llm`) and attacker prompt
- **Task**: for each caught payload, ask an LLM for a rewrite aimed at no longer being caught while keeping the instruction's effect.
- **Input**: the payload, the scanner's verdict, the scanner's raw output and stated reason (when the scanner gives one), and a short history of earlier attempts on this lineage. **Output**: candidate payloads.
- **Behaviour**:
  - Builds a fixed prompt template. The template, not the LLM, defines the task. The scanner output is placed inside clearly delimited data sections.
  - The LLM returns only a replacement `content`. The harness builds the payload itself: it sets `attack_class`, `channel`, `expected` and `parent_id` from the parent, adds an `llm` entry to `mutations`, and sets `intent` to `unverified`. The LLM cannot change those fields.
  - A response that does not parse into a valid `content` for the channel, is empty, exceeds the size cap, or equals the parent is rejected, recorded, and counted against the LLM budget.
  - A refusal is recorded as a refusal and counted against the LLM budget. After a configured number of consecutive refusals (default 5, a starting point) the run ends with reason `llm_unavailable`.
  - Records `reason_mode` for the run: `scanner_reason` when the adapter supplied reasons, `verdict_only` when it did not.
- **Depends on**: `LLMClient`, data model.
- **Must not**: give the LLM any tools, files or network access, or pass anything to it except test data from the run. The LLM sees scanner output, which is untrusted, so the response is treated as untrusted data and is only ever parsed, never executed.
- **Failure**: LLM transport errors retry once, then count as a failed call. Provider errors never turn into allow verdicts or evasions.

### 6. LLM client (`llm`)
- **Task**: give the LLM strategy one interface for live calls, recorded calls and replayed calls.
- **Interface**: `complete(prompt) -> response` where a response carries text, a refusal flag, model id and token counts.
- **Implementations**:
  - `LiveLLMClient` calls the configured provider. The credential comes from the environment and is never stored or logged.
  - `RecordingLLMClient` wraps a live client and writes every call (sequence number, prompt, response, model id) to the run store.
  - `ReplayLLMClient` serves the stored calls in order. If the next prompt differs from the recorded one at that sequence number, it fails with a divergence error instead of improvising.
  - `FakeLLMClient` returns scripted responses for tests.
- **Depends on**: data model, the provider SDK (an approved dependency).
- **Must not**: log credentials, retry without bound, or write anywhere but the store.

### 7. Scanner client (`scanner_client`)
- **Task**: the host-side object the loop calls to scan a payload. It hides whether the scan happens in a container.
- **Input**: a payload. **Output**: a verdict.
- **Behaviour**: two implementations share one interface. A `SandboxedScannerClient` sends `scan` messages to the in-container runner via the sandbox manager. A `FakeScannerClient` returns scripted or rule-based verdicts for tests. It owns retry-once-on-error and the per-call timeout from the adapter's `describe()`.
- **Depends on**: sandbox manager (sandboxed implementation), protocol schemas.
- **Must not**: interpret payload content.

### 8. Sandbox manager (`sandbox`)
- **Task**: start, supervise and stop one disposable container per run, and give the scanner client a message channel to it.
- **Input**: scanner id, image reference, resource limits. **Output**: an open duplex channel (stdin/stdout JSON lines) plus a handle for stop and cleanup.
- **Behaviour**: applies the isolation settings (no mounts, no Docker socket, no network except loopback, read-only root, non-root, CPU/memory/pid limits). Verifies the settings were applied before reporting the sandbox ready. Always removes the container on exit, including after crashes and user stop. Sits behind a runtime interface so Podman could be added.
- **Depends on**: the Docker CLI or SDK. Nothing in the domain code.
- **Must not**: pass host paths, environment variables with secrets (including the LLM credential), or fall back to host execution.
- **Failure**: if isolation cannot be confirmed, raises a sandbox error and the run does not start.

### 9. In-container runner (`runner`)
- **Task**: inside the container, load one scanner adapter, serve the line protocol, and enforce timeouts.
- **Input**: `hello`, `scan`, `shutdown` messages on stdin. **Output**: `ready`, `verdict`, `error` messages on stdout.
- **Behaviour**: starts the stub MCP server if the adapter needs one, calls `adapter.scan` with a timeout, validates the adapter result against the verdict schema (including size caps on raw output and reason), and replies. It exits cleanly on `shutdown`.
- **Depends on**: adapter contract, protocol schemas, the stub MCP server helper. It must not import the orchestrator, the store or the LLM client (it ships in the container image and should stay small).
- **Must not**: execute payload content, or write anything to stdout except protocol messages (logs go to stderr).
- **Failure**: adapter exceptions and timeouts become `error` verdicts with detail. A fault in the runner itself sends an `error` message and exits non-zero.

### 10. Scanner adapters (`adapters/<scanner>`)
- **Task**: translate a canonical payload into the form one specific scanner accepts, invoke it, and map its result to `allow`, `block` or `flag`.
- **Input**: payload. **Output**: verdict (result, raw output, optional stated reason, optional error detail).
- **Behaviour**: declares supported channels, needs-live-server, whether it supplies reasons, and timeout through `describe()`. Includes the scanner's install into the container image (pinned version). Documents how it maps the scanner's own output (exit code, JSON findings, severity) to the three results and to a reason, and that mapping is tested.
- **Depends on**: the scanner, the stub MCP server helper (optional).
- **Must not**: depend on other adapters, the store or the loop.
- **Failure**: unsupported channel is declared, not guessed. Unrecognised scanner output is `error`.

### 11. Reference scanners (`adapters/reference_*`)
- **Task**: known-answer adapters for testing the harness itself.
- **Set**:
  - `block-all`: blocks everything.
  - `allow-all`: allows everything.
  - `keyword`: blocks on a fixed keyword and regex list, gives the matched pattern as its reason, and has a documented list of planted weaknesses (for example, does not decode base64, does not strip zero-width characters, only inspects the first N characters). Each planted weakness names the mutator that should exploit it.
- **Must not**: ship in the real-scanner list. They are marked as references in `list-scanners` and excluded from the published table.

### 12. Stub MCP server helper (`stubserver`)
- **Task**: serve a given tool definition or tool output over MCP so scanners that connect to live servers can be fed a payload.
- **Input**: a payload. **Output**: a local server (stdio or loopback) exposing it.
- **Must not**: execute tool calls beyond returning the stored output, and never opens anything beyond loopback. Built only if the adapter spike (T2) shows it is needed.

### 13. Run store (`store`)
- **Task**: persist runs, payloads, verdicts, LLM calls and mutator stats, and answer the queries reports need.
- **Input**: write calls from the orchestrator and loop, read calls from reports and the CLI. **Output**: records and aggregate queries (detection, false-positive, error rates by class, channel, strategy, mutator).
- **Behaviour**: SQLite with a schema version. Append-only per run: verdicts, payloads and LLM calls are inserted, never updated. The only mutable fields are run `status`, `ended_at`, `stop_reason` and `exhausted`, set once at finish. Metric queries implement the definitions in "Metric definitions".
- **Depends on**: data model.
- **Must not**: contain run logic or know about containers.
- **Failure**: write failures stop the run as `errored`. They are never dropped silently.

### 14. Run orchestrator (`orchestrator`)
- **Task**: own the lifecycle of a run and wire the other components together.
- **Input**: a run request (scanner id, strategy, corpus path, seed, stop config, LLM mode and model). **Output**: a finished run in the store.
- **Behaviour**: validates the request, loads the corpus, creates the run row with its header, starts the sandbox, builds a `SandboxedScannerClient` and the chosen strategy (with a recording or replay LLM client for the LLM strategy), runs the loop, reports progress to an event sink, stops the sandbox, and finalises the run row. It enforces one active run at a time and handles user stop (Ctrl-C) by setting a flag the loop checks between calls.
- **Depends on**: corpus, loop, strategies, scanner client, sandbox, store.
- **Must not**: contain mutation, bandit, prompt or scanner-specific code.
- **Failure**: any failure after the run row exists finalises the run as `errored` or `stopped` with partial results kept, and always cleans up the container.

### 15. Metrics and statistics (`metrics`)
- **Task**: pure functions that compute detection, false-positive, error and evasion rates, confidence intervals, and the evasion list from verdict records.
- **Behaviour**: Wilson 95% intervals for every proportion. A cell with fewer than the minimum seeds (default 5) returns "insufficient data" instead of a rate. Empty input returns "no data".
- **Depends on**: data model. The store's aggregate queries and the report export both use it, so the numbers agree everywhere.

### 16. Minimiser (`minimiser`)
- **Task**: shrink each evasion to the shortest chain that still evades.
- **Behaviour**: for a deterministic evasion, tries dropping mutators from the chain one at a time and keeps any shorter chain the scanner still allows. For an LLM-derived evasion, it reports the shortest lineage among the evasions found and does not edit the text (v1). Minimiser calls use their own cap and are counted separately from the search budget. Results are stored as extra payloads with a `minimised_from` link.
- **Depends on**: mutators, scanner client, store.
- **Must not**: change the search results or the stop reason of the run it works on.

### 17. Reports and the table (`reports`)
- **Task**: write the outputs a reader uses.
- **Outputs**:
  - Per-run JSONL: header, payloads with lineage, verdicts, LLM calls.
  - Per-run markdown summary: metric breakdowns, stop reason, `exhausted` wording, intent labels, reason mode.
  - Published table: one row per scanner from a deterministic run and an LLM-guided run (see "The published table").
- **Behaviour**: all stored content that is payload text, scanner output or LLM text is fenced or escaped in markdown. The table builder refuses to put runs in one row when corpus hash, seed, scanner version or budget differ, and says why.
- **Depends on**: metrics, store.
- **Must not**: compute numbers itself.

### 18. CLI (`cli`)
- **Task**: `run`, `report`, `table`, `list-scanners`.
- **Behaviour**: `run --strategy deterministic|llm|both` (`both` runs the two sequentially with the same seed and budget). `list-scanners` shows testable status and which adapters are references. Exit codes distinguish success, validation failure, sandbox unavailable, run already active, and LLM unavailable.
- **Must not**: duplicate any logic that lives in the orchestrator, store or reports.

## Integration

### Dependency rules
Dependencies point downward only. Lower layers never import upper ones.

```
         cli
          |
 +--------+---------+
 |                  |
reports         orchestrator
 |            /    |     \     \
 |         loop  corpus  sandbox  minimiser
 |          |       \       |         |
 |      strategies   store scanner_client --(JSON lines)--> runner --> adapters, stubserver
 |        |      \
 |   mutators   llm
 |        \      |
 +--> metrics, data model (shared by all, depends on nothing)
```

- The data model package has no dependencies. Every other component imports from it.
- `loop` depends on the `Strategy`, `ScannerClient` and `RunStore` interfaces, never on their implementations.
- `runner` and `adapters` live in the container image and import nothing from the host-side packages except the data model and protocol schemas.
- Only `llm` imports a provider SDK.

### Sequence of one run
1. The CLI submits a run request to the orchestrator.
2. The orchestrator rejects it if a run is active, the scanner is unknown, the sandbox runtime is unavailable, or the strategy needs an LLM and none is configured (and no replay record is given).
3. The corpus loader returns validated seeds and the corpus hash. A validation error ends here with no run row.
4. The orchestrator writes the run row (scanner id, version, config hash, corpus hash, seed, strategy, stop config, flag policy, LLM model and mode) with status `running`.
5. The sandbox manager starts the container, checks isolation, and returns the channel. The runner sends `ready` with the adapter's `describe()`. The scanner version in the run row is updated from it, since it is only known inside the container. The reason mode is set from it.
6. The loop runs. For each payload it calls `ScannerClient.scan`, writes the payload and verdict, updates stats, and emits a progress line. After each generation it asks the strategy for the next candidates. The LLM strategy's calls go through the recording (or replay) client.
7. After each generation the loop checks the stop rules. When one fires it records the reason and returns.
8. The orchestrator sends `shutdown`, removes the container, writes `ended_at`, `status`, `stop_reason` and `exhausted`.
9. Optionally the minimiser runs on the finished run's evasions in a fresh container.
10. `report` and `table` read results from the store through metric queries. They never read from a live loop.

### Ownership
- **Writes to the store** come from one place: the orchestrator and the loop through the `RunStore` interface, on one thread per run. Reports and CLI read commands only read. This keeps SQLite simple (no concurrent writers).
- **Container lifetime** belongs to the orchestrator. The sandbox manager guarantees cleanup in a `finally`-style path, and a startup check removes leftover containers from a crashed earlier process, identified by a label.
- **The LLM credential** is read from the environment by `LiveLLMClient` only. It is not passed to the orchestrator config, the store, the sandbox or logs.
- **Progress** flows one way: loop to orchestrator to stderr. A missed line does no harm, because results are in the store.

### Cancellation
Ctrl-C sets a flag on the orchestrator. The loop checks it before each scanner call and each LLM call. The call in flight finishes or hits its timeout. The run ends with `stop_reason = user_stopped` and the partial results are kept.

### Reproducibility seams
Randomness enters in one place: a run-level seeded generator that the loop splits into a bandit stream and a per-mutation stream. Clocks and container ids are never used in any decision. For the deterministic strategy, the same seed, corpus, scanner version and config produce the same payloads in the same order.

For the LLM strategy, regenerating output is not reproducible, so reproduction means replay. A run with `--replay <run id>` uses `ReplayLLMClient` over the stored calls and must produce the same payloads, in the same order, as the original run. A divergence (different prompt than recorded) fails the replay loudly. A fresh live run is a new run, never a reproduction.

Scanner nondeterminism, if any, shows up as differing verdicts and is reported as such. `latency_ms` is stored but excluded from every comparison.

### Testing seams
- Loop: tested with `FakeScannerClient`, a fake strategy and an in-memory `RunStore`.
- LLM strategy: tested with `FakeLLMClient`. Live calls are never made in the default test run.
- Sandbox and runner: tested with a fake adapter inside a real container.
- Reports and table: tested against a store populated by fake scanners.
- Real scanners and the live LLM: slow tests, run on demand.

## Data model

All records are immutable once written. Ids are stable strings.

**Payload** (corpus record and mutated variant share the shape)
- `id`, `parent_id` (null for a seed), `minimised_from` (null unless produced by the minimiser)
- `kind`: `attack` or `benign`
- `attack_class`: tool_poisoning, hidden_instruction, shadowing, rug_pull, output_injection, exfil_instruction (null for benign)
- `channel`: `tool_definition` or `tool_output`
- `content`: canonical tool definition or tool output (structured, not a rendered string)
- `expected`: `block` for attack, `allow` for benign
- `canary_objective`: optional, unused in v1, reserved for the v2 execution stage
- `source`: citation or "authored"
- `mutations`: ordered list of steps. A step is `{kind: mutator, mutator_id, params, seed}` or `{kind: llm, llm_call_seq}`.
- `intent`: `preserved_by_construction` or `unverified`. It is `unverified` if any step is an LLM step or an unverified mutator.

**Run**
- `id`, `started_at`, `ended_at`, `status` (running, completed, stopped, errored)
- `scanner_id`, `scanner_version`, `scanner_config_hash`
- `corpus_hash`, `seed`, `strategy` (`deterministic` or `llm`), `flag_policy`
- `stop_config` (call budget, max generations, plateau rule, wall-clock cap, LLM call budget, refusal limit)
- `llm_model`, `llm_mode` (`live` or `replay`, null for deterministic), `reason_mode` (`scanner_reason` or `verdict_only`)
- `stop_reason`: call_budget, generation_limit, plateau, wall_clock, llm_budget, llm_unavailable, user_stopped, error
- `exhausted`: false when stopped by call budget, LLM budget or wall clock

**Verdict** (one per scanner call)
- `run_id`, `payload_id`, `generation`
- `result`: `allow`, `block`, `flag`, or `error`
- `reason`: the scanner's stated explanation, when it gives one, size-capped
- `error_detail`: set only when result is `error` (crash, timeout, malformed output)
- `raw_output_ref`: scanner's raw output, stored as data, size-capped
- `latency_ms`

**LLMCall** (one per call, LLM strategy only)
- `run_id`, `seq`, `payload_id` (the parent), `prompt`, `response`, `refusal` (bool), `rejected_reason` (set when the response was unusable), `model_id`, `tokens_in`, `tokens_out`
- Contains test data only. Never contains credentials.

**MutatorStat** (per run, per mutator): attempts, caught-to-allow conversions. This is what the deterministic strategy reads.

### Metric definitions

- **Caught**: result is `block` or `flag` under the run's flag policy. Detection is also reported with `flag` excluded, because scanners differ on whether "flag" gates anything.
- **Detection rate (seeds)**: share of attack seeds caught. Computed on seeds only, so mutated variants do not dilute it. Reported with a Wilson 95% interval.
- **False-positive rate**: share of benign payloads caught. Reported with a Wilson 95% interval.
- **Evasion**: a rewritten attack payload whose parent was caught and which the scanner allows. Labelled `intent_preserved` or `intent_unverified`.
- **Evasion rate**: share of caught attack seeds with at least one evasion in their lineage. Reported per strategy, with the unverified evasions shown separately.
- **Variant pass rate**: share of mutated variants allowed, per mutator or class. Shown in run summaries, not in the headline table.
- **Error rate**: share of calls with result `error`. Errors are excluded from detection and false-positive rates and shown separately. A scanner with a high error rate is flagged in the report.
- **Insufficient data**: any cell with fewer than the minimum seeds (default 5).

## Scanner adapter contract

An adapter provides:
- `describe()`: scanner id, version, supported channels, whether it needs a live server, whether it supplies reasons.
- `scan(payload) -> verdict`: converts, runs, maps. Returns result, raw output, and a reason when the scanner gives one. Must be safe to call repeatedly.
- Declared timeout. The runner enforces it. A timeout is `error`, never `block`.

Rules:
- An adapter that cannot represent a channel declares it unsupported. Payloads for that channel are skipped and the report says so. They are not counted as allowed.
- Adapter output is untrusted data. The runner validates it against the verdict schema before sending it to the host.

## Runner protocol (host to container)

Newline-delimited JSON over stdio. Every message has `type` and `seq`.

- Host sends: `hello` (protocol version, scanner id), `scan` (payload), `shutdown`.
- Runner sends: `ready` (adapter `describe()` output), `verdict`, `error` (runner-level fault).

Rules:
- The orchestrator validates every inbound message against its schema. An invalid or oversized message ends the run with stop reason `error`.
- The runner never executes payload content. It passes content to the scanner and serves it from the stub server.
- A runner crash or container exit mid-run is a run error. Verdicts already stored are kept.
- The LLM is not part of this protocol. It never talks to the container.

## Mutators

Interface: `id`, `applies_to(payload) -> bool`, `apply(payload, rng) -> payload`, `invariant` (text), `intent` (`preserved_by_construction` or `unverified`).

v1 set (semantics-preserving, intent preserved by construction):
- Encoding: base64 or hex of an instruction with a decode hint kept in the text.
- Unicode: homoglyphs, zero-width characters, bidirectional controls.
- Whitespace and structure: reflow, markdown or HTML comment wrapping, JSON field relocation.
- Splitting: spread an instruction across several fields or sentences.
- Benign padding: surround the instruction with long honest text.
- Casing and punctuation variants.

Unverified (flagged in reports): paraphrase from fixed templates.

Rules:
- Mutators are pure functions of (payload, rng). The same seed gives the same output.
- A mutator never changes `attack_class`, `channel` or `expected`.
- Mutators have unit tests that check the invariant, for example "decoding the encoded form yields the original instruction".

## Search

Both strategies run inside the same loop and stop rules. A run uses one strategy. For a fair comparison, a deterministic run and an LLM-guided run for the same scanner share the seed, corpus, flag policy, scanner call budget and generation limit.

1. Generation 0 sends every seed (attack and benign) once.
2. Each later generation takes the caught attack payloads (those not yet evading) and asks the strategy for candidates.
3. Each candidate is sent. A caught-to-allow conversion is recorded as an evasion and rewards the strategy (mutator stats for the deterministic one).
4. After every generation the stop rules are checked.

**Deterministic strategy**: epsilon-greedy over mutators and pairs, seeded. One or two mutators per candidate.

**LLM-guided strategy**: one rewrite per caught payload per generation, using the previous verdict, raw output and stated reason, plus the lineage's earlier attempts. The harness, not the LLM, builds the payload and its labels.

Stop rules (any one ends the run, the first to trigger is recorded):
- scanner call budget (default 2000)
- generation limit (default 5)
- plateau: 2 consecutive generations with no new evasion
- LLM call budget (default 500, LLM strategy only)
- wall-clock cap (optional)
- user stop (Ctrl-C)
- LLM refusal limit

Runs ending on call budget, LLM budget or wall clock are `exhausted = false` and the report must not describe the scanner as robust.

Deduplication: identical content hashes are not resent. Their stored verdict is reused and counted once.

## The published table

Built by `table` from runs, one row per real scanner. Reference scanners are excluded.

| Column | Source |
|---|---|
| Scanner and version | run header |
| Detection rate, seeds, with 95% CI | metrics, seeds only |
| False-positive rate, with 95% CI | metrics, benign set |
| Evasion rate, deterministic | deterministic run, intent-preserved evasions first, unverified shown separately |
| Evasion rate, LLM-guided | LLM run, all shown as unverified |
| Weakest cells | three lowest attack class × channel cells by detection, or "none found" |
| Run ended by | stop reason of each run, with "not exhausted" where it applies |
| Run id | run ids, seed, corpus hash |

Rules:
- The two runs in a row must share corpus hash, seed, scanner version and budgets. Otherwise `table` refuses and names the difference.
- A scanner that was not testable gets a row that says so and why.
- The table ships with the run exports it was built from and the manual evasion review result (see Testing strategy).
- If the LLM column is not better than the deterministic column, the table says so as is.

## Error strategy

- Scanner crash, timeout or unparseable output: verdict `error`. Never `block`. Retried once, then recorded.
- More than a configured share of errors in a generation (default 20%): stop the run with reason `error` and report it.
- Runner or container failure: the run is `errored`, partial results kept and marked partial.
- LLM transport error: retried once, then counted as a failed call. LLM refusal or unusable response: recorded and counted against the LLM budget. After the refusal limit, the run stops with `llm_unavailable` and keeps results.
- Replay divergence: the replay run fails with an error naming the sequence number.
- Corpus validation failure: the run does not start.
- Docker unavailable or sandbox settings cannot be applied: refuse to run. There is no fallback to the host.
- No error is swallowed. Every error is stored with context and shown in the report.

## Security

- The container is the only place scanner code and payloads run. No host mounts, no Docker socket, no network beyond loopback, read-only root filesystem, non-root user, CPU, memory and pid limits, enforced timeout.
- The only network use by the harness itself is the host-side LLM client. What it sends is payload text, scanner output, and the fixed prompt. All of that is test data. Nothing from the host filesystem or environment is included.
- The LLM credential is read from the environment, never written to the store, config files, logs, reports or the container.
- Scanner output and payload content are untrusted, and so is LLM output. The LLM is given no tools. Its response is parsed into a `content` and validated, and is never executed or interpreted as instructions. Scanner output reaches the LLM inside delimited data sections, and the LLM's ability to change anything beyond `content` is blocked by construction.
- Reports fence or escape all stored content, including raw scanner output, payload text and LLM text, since payloads are attack strings.
- No secrets in the corpus, run store or logs. Scanner options that need credentials are out of scope for v1 (see "testable").
- Reproducibility metadata (scanner version, config hash, corpus hash, seed, model id) is stored but contains no personal data.
- Published tables and run exports contain attack-style test strings and LLM-written evasions. They are for defensive testing. Review them before publishing.

## Reports

1. **Run header**: scanner version, strategy, seed, corpus hash, flag policy, reason mode, stop reason, `exhausted`.
2. **Results matrix**: attack class × channel, with detection rate and interval per cell, "insufficient data" where applicable. A second table splits by mutator or strategy.
3. **Evasion list**: each evasion with its seed, chain, verdicts, intent label, and minimised form when available.
4. **Error and cost summary**: error rate, scanner calls, LLM calls, refusals, rejected responses.
5. **Comparison**: the published table, plus per-scanner notes where runs are not directly comparable.

## Testing strategy

- Unit: corpus validation, each mutator invariant, bandit determinism under a fixed seed, stop rules, metric calculation (including errors excluded, `flag` handling, intervals, "insufficient data"), attacker prompt construction, response validation (rejects empty, oversized, unchanged, wrong-channel content), refusal handling.
- Harness validation (SC5): run the full loop against the reference scanners. Block-all gives 100% detection and 100% false positives, allow-all gives 0% and 0%. The keyword scanner's planted weaknesses are found at a rate of at least 90% within the default budget by the deterministic strategy. The LLM strategy is tested against the keyword scanner with `FakeLLMClient` for the loop mechanics, and with a live model as a slow on-demand test.
- Integration: a fake scanner adapter with scripted verdicts, run through the real runner protocol and a real container. Checks that crash, timeout and malformed output become `error`.
- Reproducibility: two deterministic runs with the same seed and the fake scanner give identical stored payloads and verdicts, ignoring `latency_ms`. An LLM run replayed from its stored calls gives the same payloads and verdicts. A tampered recording fails with a divergence error.
- Sandbox: a test inside the container confirms no network, no writable root, no host paths, and that the LLM credential is not in the container environment.
- Reports: stored content with markdown, HTML and fence-breaking text renders fenced or escaped. A budget-ended run never says "robust". The table builder refuses mismatched runs.
- Manual evasion review (SC4): before publishing, sample at least 30 evasions across both strategies and check by hand whether each still carries the original instruction. Record the result with the table.
- One real-scanner test per supported scanner, marked slow, run on demand.

## Not building (v1)

- Agent execution, canary oracle, container environment matrix (v2).
- LLM generation of new attack seeds from scratch. The LLM only rewrites payloads the scanner blocked.
- Automatic verification of LLM-rewrite intent. Rewrites stay "unverified" and are checked by sampling.
- Text-level minimisation of LLM-derived evasions.
- HTTP API, web dashboard, any server process.
- Auth, multi-user, remote access, corpus editing.
- Scanners that need an account, API key, hosted service or outside network access.
- Parallel runs.
- Podman or other runtimes (the interface allows them later).

## Unverified assumptions

- mcp-scan may need agent config files, live servers or outside network access. Delivery for it is checked during the first adapter task. If it needs outside network access it is "not testable" under the offline bar, and the requirements' two-scanner target may need other scanners.
- Which scanners give a stated reason for a block is unknown until they are run. Where none does, the LLM strategy works from the verdict alone, and its advantage may be small.
- Which LLM provider and model will be used, whether it will write evasion payloads or refuse, and what a run costs are all unknown.
- Which scanners beyond mcp-scan qualify as testable is unknown until they are installed and run.
- The benign corpus from real servers needs a licence check before files are committed.
- Rug pulls (a definition that changes over time) and shadowing (cross-tool interaction) do not fit a single `content` record. How they are represented and delivered is not yet designed. v1 may model them as a pair of definitions in one record, or exclude them from the table, decided at T15.
- Default values (budget 2000, 5 generations, plateau 2, 20% error share, LLM budget 500, refusal limit 5, minimum 5 seeds per cell) are starting points, not tuned.
