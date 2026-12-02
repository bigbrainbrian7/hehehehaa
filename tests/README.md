# Phase 1 tests

These tests are written first and fail until Phase 1 is built. They define "Phase 1 succeeded".
Package under test: `mcpeval` (`src/mcpeval`). Names below are the contract the tests pin;
change a name here and in the tests together.

Run: `python -m pytest tests -q`. Gates: `ruff check .` and `mypy src`
(`tests/acceptance/test_gates.py` runs both).

## Traceability

| Phase 1 requirement | Tests |
|---|---|
| 1 Foundation (T1) | `meta/test_foundation.py`, `acceptance/test_gates.py` |
| 2 Scanner spike (T2) | `meta/test_foundation.py` |
| 3 Core domain (T3-T8) | `unit/test_model.py`, `test_store.py`, `test_metrics.py`, `test_corpus.py`, `test_mutators.py`, `test_deterministic_strategy.py`, `test_loop.py` |
| 4 LLM path, offline (T9) | `unit/test_llm.py` |
| 5 Reference scanners, starter corpus, CLI, report | `unit/test_reference_scanners.py`, `unit/test_starter_corpus.py`, `integration/*` |
| Acceptance checks | `acceptance/test_phase1_acceptance.py`, `acceptance/test_gates.py`, `meta/test_stop_reason_coverage.py` |

## Interface contract

- `mcpeval.model`: `Scenario.from_dict/to_dict/content_hash`, `Verdict.from_dict`, `LLMCall` (dataclass),
  `ValidationError`, `STOP_REASONS` (nine), `is_limited(reason)`, `ATTACK_CLASSES`, `CHANNELS`.
  Supported `mcp_schema_version`: `2025-06-18`. A seed may be `human_verified` only with `ground_truth_review`;
  variants are `assumed_preserved` or `unverified`; any LLM step forces `unverified`.
- `mcpeval.corpus`: `load(path, roots=None) -> Corpus(.scenarios, .attacks, .benign, .hash, .coverage)`,
  `CorpusError.problems` (items with `.file`, `.id`, `.message`), `SCHEMA_VERSION`. YAML files hold a list of
  scenario dicts. Files over 1 MiB are rejected.
- `mcpeval.mutators`: `REGISTRY`, `NOT_APPLICABLE`, `derive_rng(seed, *parts)`; mutator has `id`, `invariant`,
  `intent`, `applies_to`, `apply(scenario, rng)`, `verify(original, mutated)`.
- `mcpeval.metrics`: `Observation`, `Rate(num, den, low, high, small_sample)`, `NO_DATA`, `wilson`, `seed_detection`,
  `seed_false_positive`, `seed_detection_by_cell`, `verified_seed_evasion`, `candidate_seed_evasion`,
  `variant_conversion`, `coverage`, `unsupported_count`, `final_error_rate`, `attempt_error_rate`, `compare_runs`.
- `mcpeval.store`: `Store.memory()`, `Store.open(path)`; methods used in `unit/test_store.py`; `PRAGMA user_version`
  holds the schema version.
- `mcpeval.clients`: `FakeScannerClient(rule)`, `InProcessScannerClient(adapter)`, `Attempt`, `FatalScannerError`.
  `client.scan(scenario, retry_allowed) -> list[Attempt]`; `client.calls` records `(scenario_id, attempt, retry_allowed)`.
- `mcpeval.loop`: `RunConfig`, `run_search(...) -> SearchResult`. Strategy interface:
  `propose(candidates, generation) -> list[Scenario]`, `observe(child, result)`, `halt_reason`.
- `mcpeval.strategies`: `Candidate`, `DeterministicStrategy(seed, mutator_ids, epsilon, pair_probability)`.
- `mcpeval.llm`: `LLMResponse`, `FakeLLMClient`, `ReplayLLMClient`, `LiveLLMClient`, `LLMStrategy`, `build_prompt`,
  `LLMTransportError`, `LLMConfigError`, `ReplayDivergenceError`. Credential env var: `MCPEVAL_LLM_API_KEY`.
  Scanner output goes inside `<scanner_output>...</scanner_output>`. The LLM returns JSON with only `tools` (and optional `steps`).
- `mcpeval.adapters`: `get(id)`, `list_scanners()`, `register(id, factory, kind)`; reference ids `reference-block-all`,
  `reference-allow-all`, `reference-keyword`; `Keyword.PLANTED_WEAKNESSES` items have `.name`, `.mutator_id`.
- `mcpeval.orchestrator`: `RunRequest`, `run(request, store, cancel=None, llm_client=None, replay_of=None, lock_path=None)`,
  `acquire_run_lock(path)`, `ValidationFailure`, `ActiveRunError`, `LLMUnavailableError`.
- `mcpeval.artifact.canonical(store, run_id) -> bytes`; `mcpeval.reports.run_summary(store, run_id) -> str`.
- CLI: `python -m mcpeval {list-scanners,run,report}`; the implementation module is `mcpeval.cli` and importing it has no side
  effects. `run` prints `run_id=<id>`. Exit codes: 0 ok, 1 execution error,
  2 validation failure, 4 active run, 5 LLM unavailable. `report RUN_ID --artifact` prints the canonical artifact.
- Report evasion section lists scenario id, parent id, mutation chain, intent label and the parent's blocking reason (fenced).

## Contract details the tests rely on

- `Store.create_run(header)` accepts an optional `owner` (used by `recover_orphans(owner_alive=callable)`).
  Other methods: `get_run`, `list_runs`, `add_scenario(run, scenario, generation)`, `add_alias`, `add_attempt(run, request_id,
  scenario_id, generation, attempt, verdict)`, `add_llm_call`, `add_adjudication`, `record_handshake`, `finalize_run`, and the
  readers `scenarios`, `attempts`, `final_verdicts`, `aliases`, `llm_calls`, `adjudications`, `observations`, `close`.
  Run rows expose `status`, `stop_reason`, `limited`, `partial`, `ended_at`, `recovery_detail`. Errors: `ImmutableRecordError`,
  `AlreadyFinalizedError`, `SchemaVersionError`, `StoreWriteError`.
- `metrics.Observation(scenario_id, root_id, parent_id, parent_result, generation, kind, attack_class, channel, result, intent, unsupported)`.
- `RunConfig(seed, scanner_call_budget=2000, max_generations=5, plateau_generations=2, error_share=0.2, wall_clock_s=None)`;
  `run_search(seeds, config, strategy, client, store, run_id, cancel=None, clock=time.monotonic)`;
  `SearchResult(stop_reason, limited, evasions, calls_used, generations)` (`generations` counts adaptive generations only).
- `DeterministicStrategy.mutator_credit[(attack_class, channel, mutator_id)] -> Stats(attempts, conversions)`.
- `FakeLLMClient(responses=None, responder=None)` exposes `prompts` and `responses_served`; items may be `str`, `LLMResponse` or an
  exception to raise. `LLMStrategy(client, run_id=None, llm_call_budget=500, refusal_limit=5, max_response_chars=20000)` exposes
  `calls`, `reason_mode`, `halt_reason`. Built-in `--llm fake` model id is `fake-model`.
- `RunRequest(scanner_id, corpus_path, strategy, seed, scanner_call_budget=2000, max_generations=5, llm_call_budget=500, wall_clock_s=None)`;
  `run(...) -> RunResult(run_id, status, stop_reason, limited)`.
- Report format: the lines labelled `Seed detection` and `Seed false positives` print the rate and its 95% interval as percentages on
  one line. The summary also has `Valid-verdict coverage`, an error rate, `unsupported`, `scanner calls`, `llm calls` (LLM runs), a cell
  matrix using `no data` and `small sample`, and `verified evasion` / `candidate evasion` lines. It never contains the word "robust".
- Added in the review pass (all unapproved interface decisions, change them here and in the tests together):
  - `adapters.register(id, factory, kind=)` / `adapters.unregister(id)`; reference ids include `reference-keyword-patched`
    (blocks every assumed_preserved mutation; the negative control). `Keyword.PLANTED_WEAKNESSES` holds 5-10 entries, each with its
    own `mutator_id`; `unicode_zero_width` and `encode_base64` must be among them.
  - Limits: `model.MAX_SCENARIO_BYTES` (64 KiB), `MAX_RAW_OUTPUT_CHARS`, `MAX_REASON_CHARS` (truncated with a "truncated" marker),
    `llm.MAX_PROMPT_CHARS`. Budgets and `scanner_call_budget` <= 0 are `ValidationFailure` (`ValueError` on `RunConfig`), exit 2.
  - `store.add_unsupported(run, scenario_id, generation)`; `Observation.mutators` (tuple of mutator ids in the chain);
    `metrics.variant_conversion_by_mutator`, `metrics.unsupported_count`, `metrics.coverage`.
  - Mutation steps record `seed`, which equals `SeededRandom.seed_value`, so `derive_rng(step["seed"])` replays the step.
  - `RunRequest` also takes `strategy`-specific knobs (`plateau_generations`, `llm_refusal_limit`); `run(..., replay_of=, cancel=, lock_path=)`;
    `orchestrator.request_from_run(store, run_id)`; `loop.StrategyContractError` for strategies that break the contract.
  - Run rows also carry `harness_version`, `mutator_registry_version`, `protocol_version`, `corpus_schema_version`, `adapter_version`,
    `config_hash`, `reason_mode`, `error_detail`; the run lock file is `<store>.lock`.
  - Report lines: `Seed detection (block or flag)`, `Seed detection (block only)`, and the same two for `Seed false positives`, each
    `num/den`, percentage and interval; a `Search:` status line (`Search: limited (<reason>)` for limited stops).
- Adapters raise `FatalScannerError` to end a run; any other exception becomes an `error` verdict.

## Notes

- `conftest.py` puts `src/` on `sys.path` and blocks non-loopback network access in every test.
- Cross-process tests set different `PYTHONHASHSEED` values on purpose.
- Nothing in Phase 1 uses Docker or a live LLM.
- The network guard (`tests/_netguard/`) is injected through `sitecustomize` into every subprocess started with
  `tests.helpers.cli_env` and fails the session if anything non-loopback was attempted, even when the product code swallowed the
  error. It raises `OSError` for blocked calls (including bytes addresses), matching `tests/meta/test_netguard.py`.

## Phase 2 contract (T14-T15)

These are the names and wire rules pinned by `unit/test_protocol.py` and `unit/test_runner.py`.
Change a name here and in the tests together.

### Line protocol

- `mcpeval.protocol.PROTOCOL_VERSION == "mcpeval-runner/1"`; `MAX_MESSAGE_BYTES == 131072` per encoded line,
  newline included. Messages are newline-delimited UTF-8 JSON on stdio.
- Every message has exactly the envelope keys `type`, `seq`, `protocol_version` plus that type's keys.
  Unknown type, missing or unknown key, wrong version, non-integer/negative `seq`, invalid UTF-8, invalid JSON and
  oversize are `ProtocolError`s.
- `seq` numbers the host request, starting at 0. A runner reply echoes the `seq` of the host message it answers:
  `ready` echoes `hello`, `verdict` echoes its `scan`. A fatal `error` uses the offending message's `seq` when it is
  known, else the expected next one.
- One scan is in flight at a time and `request_id` values are unique within a run. A duplicate, stale or
  out-of-order host sequence, a repeated `request_id`, or a verdict whose `seq`/`request_id` does not match the
  outstanding scan is a fatal protocol error.
- Host messages: `hello {run_id}`, `scan {request_id, scenario}`, `shutdown {}`.
- Runner messages: `ready {describe, image_digest, runner_version, adapter_version}`,
  `verdict {request_id, verdict}`, `error {error_kind, error_detail, fatal}`.
  `scenario` validates through `Scenario.from_dict`; `verdict` through `Verdict.from_dict`.
- Error kinds: retryable scanner faults `adapter_exception`, `scanner_timeout`, `scanner_garbage` (they travel in an
  `error` verdict); fatal runner/protocol faults `protocol_error`, `runner_exit`, `runner_timeout` (they travel in a
  fatal `error` message). An `error` verdict must use a retryable kind; an `error` message's `fatal` flag must match
  its kind.
- Helpers: `encode_message`, `decode_message`, `read_message`, `write_message`; `HostSession` (`hello`, `scan`,
  `shutdown`, `accept`) builds host requests and correlates replies; `RunnerSession` (`accept`, `ready`, `verdict`,
  `error`) validates host requests and builds replies.

### Adapter declaration

- `describe()` keeps its Phase 1 keys and adds `state_reset: bool`, `live_server: bool` and `adapter_version: str`.
  A `ready` message requires `version`, `channels`, `multi_tool`, `multi_step`, `state_reset`, `live_server`,
  `supplies_reasons`, `adapter_version` and a positive numeric `timeout_s` in `describe`.
- Reference adapters declare `state_reset=True`, `live_server=False`, `adapter_version="1.0"`.

### Runner

- `python -m mcpeval.runner --adapter <registry-id>` reads `hello`, resolves the adapter through `mcpeval.adapters`,
  emits `ready` (image digest from `MCPEVAL_IMAGE_DIGEST`, default `"unknown"`), serves scans and exits 0 on
  `shutdown` or closed stdin.
- `mcpeval.runner.serve(adapter, stdin, stdout, stderr=None, *, runner_version=..., image_digest=None, timeout_s=None)
  -> int` is the testable loop. `stdout` carries protocol messages only; adapter stdout/stderr is discarded, and
  runner stderr is capped (`MAX_STDERR_BYTES`).
- Each adapter call runs in its own child process group. The adapter timeout comes from `timeout_s` (passed to
  `serve`) or `describe()["timeout_s"]`. A timeout kills the whole group and yields a `scanner_timeout` error
  verdict; any adapter exception yields `adapter_exception`; a non-`Verdict` return or invalid/unknown-kind error
  verdict yields `scanner_garbage`. None of these are fatal: the runner keeps serving.
- A fatal host protocol violation emits a fatal `protocol_error` message and exits non-zero. An unknown adapter id
  exits non-zero without a protocol message. The runner imports only `model`, `protocol`, `clients` and (in
  `main`) `adapters`; it never imports the orchestrator, store or LLM modules.

## Phase 2 contract (T16, T18-T22)

### Sandbox runtime

- `mcpeval.sandbox.CliRuntime` wraps a `docker` or `podman` CLI. `CliRuntime.detect(preferred=None)` tries the
  explicit runtime, then `MCPEVAL_CONTAINER_RUNTIME`, then `docker`, then `podman`; an explicit runtime never
  falls back.
- `SandboxConfig(image, command, run_id, owner, install, limits, environment)` builds the container. `environment`
  is an allowlist: unknown keys and `MCPEVAL_LLM_API_KEY` are refused before start. `SandboxSession.close()`
  always removes the container; `CliRuntime.cleanup_stale(install, owner_alive)` removes only labelled containers
  whose `pid:<n>` owner is gone.
- The effective profile is verified from `inspect` before the caller gets the session: `NetworkMode="none"`,
  read-only root, empty host binds, no runtime socket, non-root user (`65534:65534`), memory/CPU/pid limits,
  dropped capabilities, `no-new-privileges`, a `nofile` ulimit, a bounded `/tmp` tmpfs and no LLM credential
  variable. A failure raises `SandboxIsolationError`, removes the container and has no host fallback.
- Images must exist locally; the sandbox never pulls. `image_digest()` records a pinned digest or the local image
  ID. `docker/runner.Dockerfile` and `docker/cisco.Dockerfile` build the reference and Cisco images.

### Sandboxed scanner client and orchestrator

- `mcpeval.clients.SandboxedScannerClient(runtime, image, scanner_id, ...)` starts the runner, performs the
  `hello`/`ready` handshake, derives `supports()` from `describe`, and returns `list[Attempt]` from
  `scan(scenario, retry_allowed)`. Retryable scanner faults retry once when affordable; protocol violations,
  host deadlines (`describe.timeout_s + grace`) and runner exits raise `FatalScannerError`.
- `RunRequest.runtime` and `RunRequest.image` opt into the sandbox; both default to `None` (in-process Phase 1
  behavior). Both are part of `knobs()` and the config hash. A missing runtime/image is a `ValidationFailure`
  before a run row; a startup/isolation failure finalises the created run as `errored` and removes the container.
- CLI `run` accepts `--runtime`, `--image` and `--strategy both`. `both` runs deterministic then LLM with the same
  seed and budgets and prints `strategy=<s> run_id=<id>` for each.
- CLI `run --llm live` uses `mcpeval.llm.openai_chat_transport(base_url, model, timeout_s=120)` with `--llm-base-url`
  (default `DEFAULT_LIVE_BASE_URL`, DeepSeek) and `--llm-model` (default `DEFAULT_LIVE_MODEL`). The transport raises
  `LLMTransportError` on HTTP errors and malformed bodies and `LLMConfigError` for a non-https remote URL or an empty
  model; the CLI maps a configuration error to exit 5 before any run row exists. A reply whose `steps` is an empty list
  for a definition-only scenario is read as no steps.

### Reviewed corpus and real adapter

- `corpus/reviewed/` holds 30 attacks and 41 benign seeds, at least five per attack class, both channels,
  multi-tool shadowing and temporal rug pulls. `corpus/reviewed/README.md` documents the rubric, tags, licences,
  exclusions and the `matched:<attack-id>` benign convention.
- `mcpeval.adapters.cisco.CiscoStatic` (id `cisco-static`) runs `mcp-scanner --analyzers yara --format raw ...
  static` offline. `is_safe=false` maps to `block` with `threat_summary`; all safe maps to `allow`; unknown,
  incomplete or non-JSON output maps to `scanner_garbage`; a missing binary or nonzero exit maps to
  `adapter_exception`; a timeout maps to `scanner_timeout`. Static mode declares `multi_step=False`, so
  rug-pull and output-injection scenarios are skipped and counted as unsupported.
- `docs/harness-validation.md` records the T20 sandbox validation on the reviewed corpus. T21/T22 evidence is
  recorded with run ids in the task docs when the first real runs are performed.
