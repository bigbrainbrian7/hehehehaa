# Phase 2 progress (T14-T22)

Updated 2026-12-01. Phase 2 is implemented; T22 is the first real-scanner MVP run.

## Environment

- Docker is not installed on this NixOS host. Rootless Podman 6.1.4 is installed on demand through Nix
  and is reached by the same CLI runtime interface. The isolation profile is identical; `design.md` D6 was
  updated to record Docker as the reference runtime and Podman as the validated compatible runtime.
- The Podman user needs `~/.config/containers/policy.json` (`insecureAcceptAnything`) and a v2
  `registries.conf`; images are pulled/built outside a scan.

## Implemented

| Task | Files |
|---|---|
| T14 | `src/mcpeval/protocol.py`: strict line schemas, codecs, `HostSession`/`RunnerSession`, error taxonomy, 128 KiB cap. |
| T15 | `src/mcpeval/runner.py`: stdio loop, `serve()`, process-group adapter timeout, bounded stderr, protocol-only stdout. |
| T16 | `src/mcpeval/sandbox.py`: `CliRuntime` (docker/podman), isolation inspection, owner/run labels, stale cleanup, bounded tmpfs, credential allowlist. `docker/runner.Dockerfile`. |
| T17 | Closed as not needed: `docs/scanner-survey.md` says the first real scanner is static and needs no live server. |
| T18 | `SandboxedScannerClient` in `clients.py`; `RunRequest.runtime`/`image`; orchestrator start/handshake/cleanup; CLI `--runtime`/`--image`. |
| T19 | `corpus/reviewed/` (30 attacks, 41 benign, 5 per class) + rubric README + tests. |
| T20 | `docs/harness-validation.md` with run ids; acceptance tests under `tests/acceptance/test_phase2_harness_validation.py`. |
| T21 | `src/mcpeval/adapters/cisco.py` (`cisco-static`, 4.8.8, offline YARA static mode) + `docker/cisco.Dockerfile`. |
| T22 | `--strategy both`; first real run in progress (see below). |

`tests/README.md` records the Phase 2 wire/sandbox/adapter contract.

## Verification (Phase 2)

Without a runtime in `PATH`, container tests skip and the rest passes:

```
uv run pytest -q        # 711 passed, 18 skipped
uv run --no-project ruff check .   # All checks passed
uv run mypy             # Success: no issues found in 21 source files
```

With Podman and the images:

```
uv run pytest tests/unit/test_sandbox.py -q                                  # 9 passed
uv run pytest tests/integration/test_sandboxed_orchestrator.py -q            # 4 passed
uv run pytest tests/acceptance/test_phase2_harness_validation.py -q          # 4 passed
MCPEVAL_CISCO_BIN=... uv run pytest tests/unit/test_cisco_adapter.py -q      # 8 passed
```

T20 run ids (`docs/harness-validation.md`): `4cc6e4255d0e4890` (block-all),
`c43334b788c5466d` (allow-all), `39586a8dce534a2a` (keyword deterministic),
`ae246f7822274c67` (keyword + fake LLM). Block-all 100/100, allow-all 0/0, keyword found 6/6 planted
weaknesses, and the fake LLM produced 28/30 unverified candidate evasions.

## T22 status

The first real run used `cisco-static` on `corpus/reviewed` with
`--strategy both --llm fake --seed 1 --budget 120` through Podman. Results and run ids are in
`docs/phase-3-mvp.md`. T22 is **not ticked**: the LLM half used the fake attacker rather than a live
model, and the reproducibility rerun/replay was skipped on instruction. T23 (second scanner) has not
started.

## Open limits

- No live LLM provider is configured (T9 approval still needed).
- The cisco static adapter cannot express multi-step scenarios, so rug-pull and output-injection
  seeds are skipped and reported as unsupported.
- The image digests are local build digests, not registry-published digests.
- T20/T22 evidence is from one host and has not been rerun by a second person.
