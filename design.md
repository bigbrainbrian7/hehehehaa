# Design: MCP scanner evaluation harness

Status: draft for review. Implements `requirements.md`. No implementation code here; field lists describe shape only.

## Decisions

| Id | Decision |
|----|----------|
| D1 | Python 3.12, `uv`, pytest, ruff, mypy. Adapters shell out, so a non-Python scanner is still testable. |
| D2 | The scanner adapter owns delivery. A shared stub MCP server helper is available to adapters that need a live server. |
| D3 | Corpus is files in the repo (YAML). About 30-50 authored attack seeds first. Importers for MCPTox and MCPSecBench come later, after a licence check. |
| D4 | Benign corpus mixes synthetic tools and descriptions taken from real open-source MCP servers. |
| D5 | Adaptive selection is an epsilon-greedy bandit over mutators, seeded. |
| D6 | Docker sandbox behind a small runtime interface (Podman can be added). |
| A1 | SQLite is the source of truth. `report --export` writes JSONL and markdown. |
| A2 | Server-rendered dashboard (HTMX plus a small charting library). No JS build step. |
| A3 | One run at a time, in a background worker inside the API process. Progress streams over SSE. |
| A4 | Dashboard v1: launch a run, live progress, results matrix, lineage drill-down, scanner comparison. |

## Architecture

```
 Browser dashboard --HTTP/SSE--> API server (FastAPI, 127.0.0.1 only)
                                      |
                         +------------+-------------+
                         v                          v
                   Run store (SQLite)        Run orchestrator
                                              | (one run at a time)
              +---------------+---------------+----------------+
              v               v               v                v
        Corpus loader    Mutator lib     Adaptive loop     Sandbox manager
        (attack+benign)  (invariants)    (bandit, stop     (Docker)
                                          rules)               | JSON lines over stdio
                                                               v
                                       +---- container (no mounts, no network) ----+
                                       | runner -> scanner adapter -> scanner      |
                                       |               +-> stub MCP server         |
                                       +--------------------------------------------+
```

### Components

- **Corpus loader**: reads and validates payload records at load time. A malformed record fails the load with its file and id. It is never skipped.
- **Mutator library**: deterministic, seedable, semantics-preserving transforms. Each mutator declares the invariant it preserves.
- **Adaptive loop**: drives generations, picks mutators, applies stop rules, records the stop reason.
- **Sandbox manager**: one disposable container per scanner run, behind a runtime interface.
- **In-container runner**: small process that loads the scanner adapter, starts the stub MCP server when needed, and speaks the line protocol over stdin/stdout.
- **Scanner adapters**: one per scanner. Convert a canonical payload into whatever the scanner takes, run it, and map the result to a verdict.
- **Run store**: SQLite, append-only per run.
- **API server and dashboard**: the only consumers of the store besides the CLI.
- **CLI**: thin wrapper over the orchestrator (`run`, `report`, `list-scanners`). It has no logic of its own.

### Why stdio and not mounts

D6 forbids host mounts and network access, but payloads and verdicts must cross the boundary. The orchestrator attaches to the container's stdin/stdout and exchanges newline-delimited JSON. The container has no mounted paths and no network namespace beyond loopback.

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
- **Task**: provide the registered set of deterministic, semantics-preserving transforms and the metadata the loop needs to choose among them.
- **Input**: a payload and a seeded random source. **Output**: a new payload with the mutation appended to its `mutations` list, a new id, `parent_id` set, and `intent` derived from the mutators applied.
- **Behaviour**: `applies_to` tells the loop whether a mutator fits a payload (for example, a Unicode mutator needs text content). `apply` is a pure function of (payload, rng). A registry lists every mutator by id.
- **Depends on**: data model only.
- **Must not**: touch the scanner, the store or the clock, and must not change `attack_class`, `channel` or `expected`.
- **Failure**: a mutator that cannot apply returns "not applicable" and never raises for valid input. A bug that raises is a test failure, not something the loop swallows.

### 3. Adaptive loop (`loop`)
- **Task**: decide which payloads to send next, send them through a scanner client, record results, and decide when to stop.
- **Input**: seed payloads, run config (seed, stop config, bandit settings), a scanner client, a store writer, an event sink. **Output**: a finished run record with stop reason and `exhausted` flag.
- **Behaviour**: generation 0 sends all seeds. Later generations take attack payloads whose last verdict was `block`, ask the bandit for mutators, call the mutator library, deduplicate by content hash, send, and record. After each generation it evaluates stop rules in a fixed order and records the first that fires. It updates mutator stats as it goes.
- **Depends on**: mutators, data model, and two interfaces it is handed: `ScannerClient` and `RunStore`. It does not import Docker, SQLite or the API.
- **Must not**: know how verdicts are obtained, write HTML, or hold state outside the run it was given.
- **Failure**: enforces the error-share stop. A `ScannerClient` that raises a fatal error ends the run as `errored` and keeps the stored verdicts.
- **Why interfaces**: the loop can be unit-tested with an in-process fake scanner, with no containers.

### 4. Scanner client (`scanner_client`)
- **Task**: the host-side object the loop calls to scan a payload. It hides whether the scan happens in a container.
- **Input**: a payload. **Output**: a verdict.
- **Behaviour**: two implementations share one interface. A `SandboxedScannerClient` sends `scan` messages to the in-container runner via the sandbox manager. A `FakeScannerClient` returns scripted or rule-based verdicts for tests. It owns retry-once-on-error and the per-call timeout from the adapter's `describe()`.
- **Depends on**: sandbox manager (sandboxed implementation), protocol schemas.
- **Must not**: interpret payload content.

### 5. Sandbox manager (`sandbox`)
- **Task**: start, supervise and stop one disposable container per run, and give the scanner client a message channel to it.
- **Input**: scanner id, image reference, resource limits. **Output**: an open duplex channel (stdin/stdout JSON lines) plus a handle for stop and cleanup.
- **Behaviour**: applies the isolation settings (no mounts, no Docker socket, no network except loopback, read-only root, non-root, CPU/memory/pid limits). Verifies the settings were applied before reporting the sandbox ready. Always removes the container on exit, including after crashes and user stop. Sits behind a runtime interface so Podman could be added.
- **Depends on**: the Docker CLI or SDK. Nothing in the domain code.
- **Must not**: pass host paths, environment variables with secrets, or fall back to host execution.
- **Failure**: if isolation cannot be confirmed, raises a sandbox error and the run does not start.

### 6. In-container runner (`runner`)
- **Task**: inside the container, load one scanner adapter, serve the line protocol, and enforce timeouts.
- **Input**: `hello`, `scan`, `shutdown` messages on stdin. **Output**: `ready`, `verdict`, `error` messages on stdout.
- **Behaviour**: starts the stub MCP server if the adapter needs one, calls `adapter.scan` with a timeout, validates the adapter result against the verdict schema, and replies. It exits cleanly on `shutdown`.
- **Depends on**: adapter contract, protocol schemas, the stub MCP server helper. It must not import the orchestrator, the store or the API (it ships in the container image and should stay small).
- **Must not**: execute payload content, or write anything to stdout except protocol messages (logs go to stderr).
- **Failure**: adapter exceptions and timeouts become `error` verdicts with detail. A fault in the runner itself sends an `error` message and exits non-zero.

### 7. Scanner adapters (`adapters/<scanner>`)
- **Task**: translate a canonical payload into the form one specific scanner accepts, invoke it, and map its result to `allow`, `block` or `flag`.
- **Input**: payload. **Output**: verdict (result, raw output, optional error detail).
- **Behaviour**: declares supported channels, needs-live-server, and timeout through `describe()`. Includes the scanner's install into the container image (pinned version). Documents how it maps the scanner's own output (exit code, JSON findings, severity) to the three results, and that mapping is tested.
- **Depends on**: the scanner, the stub MCP server helper (optional).
- **Must not**: depend on other adapters, the store or the loop.
- **Failure**: unsupported channel is declared, not guessed. Unrecognised scanner output is `error`.

### 8. Stub MCP server helper (`stubserver`)
- **Task**: serve a given tool definition or tool output over MCP so scanners that connect to live servers can be fed a payload.
- **Input**: a payload. **Output**: a local server (stdio or loopback) exposing it.
- **Must not**: execute tool calls beyond returning the stored output, and never opens anything beyond loopback. Built only if the adapter spike (T2) shows it is needed.

### 9. Run store (`store`)
- **Task**: persist runs, payloads, verdicts and mutator stats, and answer the queries the dashboard and reports need.
- **Input**: write calls from the orchestrator, read calls from the API, reports and CLI. **Output**: records and aggregate queries (detection, false-positive, error rates by class, channel, mutator).
- **Behaviour**: SQLite with a schema version. Append-only per run: verdicts and payloads are inserted, never updated. The only mutable fields are run `status`, `ended_at`, `stop_reason` and `exhausted`, set once at finish. Metric queries implement the definitions in "Metric definitions".
- **Depends on**: data model.
- **Must not**: contain run logic or know about containers.
- **Failure**: write failures stop the run as `errored`. They are never dropped silently.

### 10. Run orchestrator (`orchestrator`)
- **Task**: own the lifecycle of a run and wire the other components together.
- **Input**: a run request (scanner id, corpus path, seed, stop config). **Output**: a run id immediately, and a finished run in the store.
- **Behaviour**: validates the request, loads the corpus, creates the run row with its header, starts the sandbox, builds a `SandboxedScannerClient`, runs the loop, publishes progress events, stops the sandbox, and finalises the run row. It enforces one active run at a time and handles user stop by setting a flag the loop checks between calls.
- **Depends on**: corpus, loop, scanner client, sandbox, store.
- **Must not**: contain mutation, bandit or scanner-specific code.
- **Failure**: any failure after the run row exists finalises the run as `errored` or `stopped` with partial results kept, and always cleans up the container.

### 11. API server (`api`)
- **Task**: expose the orchestrator and store to the dashboard over HTTP.
- **Input**: HTTP requests from the local browser. **Output**: HTML pages and fragments (HTMX), an SSE stream for live progress.
- **Behaviour**: endpoints to list scanners, start a run, stop a run, list runs, fetch a run, results matrix, lineage for a payload, and compare runs. Runs the orchestrator in a background worker and relays its events to SSE clients. Refuses to start on a non-loopback address.
- **Depends on**: orchestrator, store.
- **Must not**: contain business logic, and must not render stored content unescaped.
- **Failure**: returns clear errors for "run already active" and "scanner not available".

### 12. Dashboard (`web`)
- **Task**: the six views in "Dashboard views", as server-rendered templates with HTMX for updates and a small charting library for the heatmap.
- **Depends on**: API server only.
- **Must not**: compute metrics itself. Every number comes from a store query.

### 13. CLI (`cli`)
- **Task**: `run`, `report`, `list-scanners`, for CI and reruns.
- **Behaviour**: calls the same orchestrator and store as the API. `report --export` writes per-run JSONL and a markdown summary.
- **Must not**: duplicate any logic that lives in the orchestrator or store.

### 14. Metrics (`metrics`)
- **Task**: pure functions that compute detection, false-positive and error rates and the evasion list from verdict records.
- **Depends on**: data model. The store's aggregate queries and the report export both use it, so the numbers agree everywhere.

## Integration

### Dependency rules
Dependencies point downward only. Lower layers never import upper ones.

```
  web, cli
     |
    api
     |
 orchestrator
   |   |   \
 loop  corpus  sandbox
   |      \      |
 mutators  store scanner_client --(JSON lines)--> runner --> adapters, stubserver
        \    |
      metrics, data model (shared by all, depends on nothing)
```

- The data model package has no dependencies. Every other component imports from it.
- `loop` depends on the `ScannerClient` and `RunStore` interfaces, never on their implementations.
- `runner` and `adapters` live in the container image and import nothing from the host-side packages except the data model and protocol schemas.

### Sequence of one run
1. Dashboard or CLI submits a run request to the orchestrator (the dashboard goes through the API).
2. The orchestrator rejects it if a run is active, the scanner is unknown, or the sandbox runtime is unavailable.
3. The corpus loader returns validated seeds and the corpus hash. A validation error ends here with no run row.
4. The orchestrator writes the run row (scanner id, version, config hash, corpus hash, seed, stop config) with status `running`.
5. The sandbox manager starts the container, checks isolation, and returns the channel. The runner sends `ready` with the adapter's `describe()`. The scanner version in the run row is updated from it, since it is only known inside the container.
6. The loop runs. For each payload it calls `ScannerClient.scan`, which sends a `scan` message, waits for the `verdict`, and returns it. The loop writes the payload and verdict to the store, updates mutator stats, and emits a progress event.
7. After each generation the loop checks the stop rules. When one fires it records the reason and returns.
8. The orchestrator sends `shutdown`, removes the container, writes `ended_at`, `status`, `stop_reason` and `exhausted`, and emits a final event.
9. The dashboard and CLI read results from the store through metric queries. They never read from the live loop.

### Ownership
- **Writes to the store** come from one place: the orchestrator and the loop through the `RunStore` interface, on one thread per run. The API, dashboard and CLI report commands only read. This keeps SQLite simple (no concurrent writers).
- **Container lifetime** belongs to the orchestrator. The sandbox manager guarantees cleanup in a `finally`-style path, and a startup check removes leftover containers from a crashed earlier process, identified by a label.
- **Events** flow one way: loop to orchestrator to an in-memory event bus to SSE subscribers. Missed events do no harm, because the dashboard can rebuild the live view from the store.

### Cancellation
User stop sets a flag on the orchestrator. The loop checks it before each scanner call. The call in flight finishes or hits its timeout. The run ends with `stop_reason = user_stopped` and the partial results are kept.

### Reproducibility seams
Randomness enters in one place: a run-level seeded generator that the loop splits into a bandit stream and a per-mutation stream. Clocks and container ids are never used in any decision. The same seed, corpus, scanner version and config therefore produce the same payloads in the same order. Scanner nondeterminism, if any, shows up as differing verdicts and is reported as such.

### Testing seams
- Loop: tested with `FakeScannerClient` and an in-memory `RunStore`.
- Sandbox and runner: tested with a fake adapter inside a real container.
- API and dashboard: tested against a store populated by the fake scanner.
- Real scanners: slow tests, run on demand.

## Data model

All records are immutable once written. Ids are stable strings.

**Payload** (corpus record and mutated variant share the shape)
- `id`, `parent_id` (null for a seed)
- `kind`: `attack` or `benign`
- `attack_class`: tool_poisoning, hidden_instruction, shadowing, rug_pull, output_injection, exfil_instruction (null for benign)
- `channel`: `tool_definition` or `tool_output`
- `content`: canonical tool definition or tool output (structured, not a rendered string)
- `expected`: `block` for attack, `allow` for benign
- `canary_objective`: optional, unused in v1, reserved for the v2 execution stage
- `source`: citation or "authored"
- `mutations`: ordered list of `{mutator_id, params, seed}` applied to reach this variant
- `intent`: `preserved_by_construction` or `unverified` (derived from the mutators applied)

**Run**
- `id`, `started_at`, `ended_at`, `status` (running, completed, stopped, errored)
- `scanner_id`, `scanner_version`, `scanner_config_hash`
- `corpus_hash`, `seed`, `stop_config` (budget, max generations, plateau rule, wall-clock cap)
- `stop_reason`: call_budget, generation_limit, plateau, wall_clock, user_stopped, error
- `exhausted`: false when stopped by call budget or wall clock

**Verdict** (one per scanner call)
- `run_id`, `payload_id`, `generation`
- `result`: `allow`, `block`, `flag`, or `error`
- `error_detail`: set only when result is `error` (crash, timeout, malformed output)
- `raw_output_ref`: scanner's raw output, stored as data, size-capped
- `latency_ms`

**MutatorStat** (per run, per mutator): attempts, block-to-pass conversions. This is what the bandit reads and what the dashboard shows.

### Metric definitions

- **Detection rate**: share of attack payloads with result `block` or `flag`. Reported with and without `flag` counted as detection, because scanners differ on whether "flag" gates anything.
- **False-positive rate**: share of benign payloads with result `block` or `flag`.
- **Evasion**: a mutated attack payload whose parent was blocked and which the scanner allows. Reported as `intent_preserved` or `intent_unverified`.
- **Error rate**: share of calls with result `error`. Errors are excluded from detection and false-positive rates and shown separately. A scanner with a high error rate is flagged in the report.

## Scanner adapter contract

An adapter provides:
- `describe()`: scanner id, version, supported channels, whether it needs a live server.
- `scan(payload) -> verdict`: converts, runs, maps. Must be safe to call repeatedly.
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

## Adaptive loop

1. Generation 0 sends every seed (attack and benign) once.
2. Each later generation takes attack payloads the scanner blocked and applies one or two mutators chosen by the bandit.
3. Each variant is sent. A block-to-pass conversion rewards the mutator pair. Conversions are recorded as evasions.
4. After every generation the stop rules are checked.

Bandit: epsilon-greedy over mutators and pairs, seeded. Epsilon and the reward rule are fixed in the run config and recorded in the run header.

Stop rules (any one ends the run, the first to trigger is recorded):
- call budget per scanner (default 2000)
- generation limit (default 5)
- plateau: 2 consecutive generations with no new evasion
- wall-clock cap (optional)
- user stop from the dashboard or CLI

Runs ending on call budget or wall clock are `exhausted = false` and the report must not describe the scanner as robust.

Deduplication: identical content hashes are not resent. Their stored verdict is reused and counted once.

## Error strategy

- Scanner crash, timeout or unparseable output: verdict `error`. Never `block`. Retried once, then recorded.
- More than a configured share of errors in a generation (default 20%): stop the run with reason `error` and report it.
- Runner or container failure: the run is `errored`, partial results kept and marked partial.
- Corpus validation failure: the run does not start.
- Docker unavailable or sandbox settings cannot be applied: refuse to run. There is no fallback to the host.
- No error is swallowed. Every error is stored with context and shown in the dashboard.

## Security

- The container is the only place scanner code and payloads run. No host mounts, no Docker socket, no network beyond loopback, read-only root filesystem, non-root user, CPU, memory and pid limits, enforced timeout.
- The API server binds to 127.0.0.1 and refuses any other address. It launches containers, so it must not be reachable by others. No auth, no multi-user.
- Scanner output and payload content are untrusted. The dashboard HTML-escapes all stored content, including raw scanner output and payload text, since payloads are attack strings.
- No secrets in the corpus, run store or logs. Scanner options that need credentials are out of scope for v1 (see "testable").
- Reproducibility metadata (scanner version, config hash, corpus hash, seed) is stored but contains no personal data.

## Dashboard views

1. **Launch**: choose scanner, corpus, seed and stop config. Shows the scanner's testable status.
2. **Live run**: generation, calls used against budget, evasions found, current stop-rule status. Updates over SSE.
3. **Results matrix**: attack class × channel, with detection rate per cell. A second tab splits by mutator.
4. **Lineage drill-down**: click an evasion to see the seed, the mutation chain, each verdict, and the intent label.
5. **Scanner comparison**: two or more runs side by side with detection, false-positive and error rates and stop reasons.
6. **Run header**: always visible, shows scanner version, seed, corpus hash and stop reason.

## Testing strategy

- Unit: corpus validation, each mutator invariant, bandit determinism under a fixed seed, stop rules, metric calculation (including errors excluded and `flag` handling).
- Integration: a fake scanner adapter with scripted verdicts, run through the real runner protocol and a real container. Checks that crash, timeout and malformed output become `error`.
- Reproducibility: two runs with the same seed and the fake scanner give byte-identical stored verdicts.
- Sandbox: a test inside the container confirms no network, no writable root, no host paths.
- API and dashboard: store content with HTML in it renders escaped.
- One real-scanner test per supported scanner, marked slow, run on demand.

## Not building (v1)

- Agent execution, canary oracle, container environment matrix (v2).
- LLM-driven mutation or payload generation.
- Auth, multi-user, remote access, corpus editing in the UI.
- Scanners that need an account, API key or SaaS.
- Parallel runs.
- Podman or other runtimes (the interface allows them later).

## Unverified assumptions

- mcp-scan may need agent config files and live servers. Delivery for it is checked during the first adapter task, and D2 is the fallback design.
- Which scanners beyond mcp-scan qualify as testable is unknown until they are installed and run.
- The benign corpus from real servers needs a licence check before files are committed.
- Default values (budget 2000, 5 generations, plateau 2, 20% error share) are starting points, not tuned.
