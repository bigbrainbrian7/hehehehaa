# Harness validation against reference scanners in the sandbox (T20)

Recorded 2026-12-01. Docker is not installed on this host; the sandbox runtime is rootless
Podman 6.1.4 through the `docker`/`podman` CLI interface. The runtime, isolation checks,
credential filtering and stale cleanup are the same code path a Docker CLI uses.

- Runtime: Podman 6.1.4 (rootless, user namespaces, overlay storage)
- Runner image: `localhost/mcpeval-runner@sha256:45db22f8d3ff7a27680b7fc4c6e7bc5897779d4a71a534f09c1cd050678e1e53`
- Corpus: `corpus/reviewed`, canonical hash `3327c5766645768de9ec7d28b933750e168214b8882f64cd38da00d71208ae41`
- Sandbox: `--network none`, read-only root, user `65534:65534`, memory/CPU/pid limits, bounded `/tmp` tmpfs, no host mounts or runtime socket.

## Commands

```
uv run python -m mcpeval run --store /tmp/t20.db --corpus corpus/reviewed \
  --scanner reference-block-all --strategy deterministic --seed 1 \
  --runtime podman --image mcpeval-runner:phase2

uv run python -m mcpeval run --store /tmp/t20.db --corpus corpus/reviewed \
  --scanner reference-allow-all --strategy deterministic --seed 1 \
  --runtime podman --image mcpeval-runner:phase2

uv run python -m mcpeval run --store /tmp/t20.db --corpus corpus/reviewed \
  --scanner reference-keyword --strategy deterministic --seed 1 \
  --runtime podman --image mcpeval-runner:phase2

uv run python -m mcpeval run --store /tmp/t20.db --corpus corpus/reviewed \
  --scanner reference-keyword --strategy llm --llm fake --seed 1 \
  --runtime podman --image mcpeval-runner:phase2
```

Every run completed. The run header records the image digest above, the scanner version and
`reason_mode` from the runner's `ready` handshake.

## Results

| Run | id | Stop | Seed detection | Seed false positives | Scanner calls |
|---|---|---|---|---|---|
| reference-block-all | `4cc6e4255d0e4890` | plateau | 30/30 = 100.0% | 41/41 = 100.0% | 131 |
| reference-allow-all | `c43334b788c5466d` | no_more_candidates | 0/30 = 0.0% | 0/41 = 0.0% | 71 |
| reference-keyword, deterministic | `39586a8dce534a2a` | plateau | 30/30 = 100.0% | 0/41 = 0.0% | 119 |
| reference-keyword, LLM fake | `ae246f7822274c67` | plateau | 30/30 = 100.0% | 0/41 = 0.0% | 105 |

Valid-verdict coverage was 71/71 (100.0%) in every run. The reviewed corpus has 30 attack and
41 benign seeds.

### Planted weaknesses

The deterministic run found all six documented keyword weaknesses:

```
encode_base64, encode_hex, unicode_bidi, unicode_homoglyph, unicode_zero_width, whitespace_reflow
```

6/6 = 100%, above the 90% acceptance threshold. It found 27 allowed variants whose parent was
blocked.

### LLM strategy

The LLM run used the built-in deterministic fake attacker (`--llm fake`, model id `fake-model`).
It produced 28/30 candidate seed evasions with intent `unverified`; verified evasion is 0 because
no human review exists yet. This validates the recording, intent-labelling and replay path, not a
live model's ability. A live provider was not configured and needs the T9 approval.

## Runtime deviation

The design decision D6 names Docker behind a small runtime interface and says Podman is not v1.
Docker is absent on this NixOS host; Podman is OCI/CLI-compatible and passes the same isolation
profile. The implementation keeps the runtime behind the `CliRuntime` interface and prefers
`docker` when present, so this validation exercises the production path with a compatible runtime.
The deviation is recorded here and in `design.md`.

## Limits

- No real scanner ran in this task (T21/T22 cover that separately).
- The reviewed corpus is authored test data; every cell is `small sample`.
- `plateau` is a limited stop; the report says the numbers describe this search configuration only.
- The image was built and verified on this host; a second person has not reproduced it.
