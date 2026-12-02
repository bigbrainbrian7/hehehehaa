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
- Per-call timeouts for scanners are deferred to T15; Phase 1 tests do not cover them.
