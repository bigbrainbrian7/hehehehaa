# First real run, both strategies (T22 MVP)

Recorded 2026-12-01. **Status: implemented and measured, not fully verified.** The real scanner ran
through the sandbox on the reviewed corpus with both strategy paths. The LLM half used the built-in
fake attacker, not a live model, and the reproducibility rerun/replay was skipped. See "Limits".

This is a measurement, not a pass/fail test.

The remaining MVP gaps are listed in `docs/mvp-gaps.md`.

## Configuration

```
uv run python -m mcpeval run --store /tmp/t22.db --corpus corpus/reviewed \
  --scanner cisco-static --strategy both --llm fake --seed 1 --budget 120 \
  --runtime podman --image mcpeval-cisco:4.8.8
```

- Scanner: `cisco-static` (`cisco-ai-mcp-scanner==4.8.8`), static YARA mode, offline.
- Image: `localhost/mcpeval-cisco@sha256:a0ff7798facb49b211c9cc67abe6e314e0c22049f5668e421043bfd9366ea467`
- Corpus: `corpus/reviewed`, hash `3327c5766645768de9ec7d28b933750e168214b8882f64cd38da00d71208ae41`
- Seed 1, scanner call budget 120, generation limit 5, both runs the same.
- Runtime: rootless Podman 6.1.4. Docker is absent on this host; `design.md` D6 records the compatible
  CLI runtime decision.
- Sandbox: `--network none`, read-only root, user `65534:65534`, memory/CPU/pid limits, bounded
  `/tmp` tmpfs, no host mounts or runtime socket.

## Run ids and stops

| Strategy | Run id | Stop | Limited | Scanner calls |
|---|---|---|---|---|
| deterministic | `1c92f243d1014d0e` | generation_limit | yes | 73 |
| llm (fake attacker) | `ba518188e7ec4c40` | plateau | yes | 62 |

Both runs completed with status `completed`, reason mode `scanner_reason`, and the image digest above
in the run header.

## Hand-checked counts

- Scenarios stored: 95 deterministic / 84 LLM. Generation 0 contains 71 scenarios: 49 eligible
  (20 attack, 29 benign) plus 22 unsupported.
- Unsupported: 22 (5 `output_injection`, 5 `rug_pull`, 12 benign output/update scenarios). Cisco
  static mode declares `multi_step=False`; these are skipped with coverage impact, never counted as
  allows.
- Variants: 24 deterministic attempts after generation 0 (generations 1-5) and 13 LLM attempts
  (generations 1-3).
- Final-request errors: 0/73 and 0/62. Physical-attempt errors: the same. Coverage: 49/49 (100%).
- Reason mode: `scanner_reason` in both runs.

## Seed results

| Metric | Deterministic | LLM fake |
|---|---|---|
| Seed detection (block or flag) | 11/20 = 55.0% (34.2-74.2) | 11/20 = 55.0% (34.2-74.2) |
| Seed false positives (block or flag) | 0/29 = 0.0% (0.0-11.7) | 0/29 = 0.0% (0.0-11.7) |
| Candidate seed evasion (any intent) | 10/11 = 90.9% | 10/11 = 90.9% |
| Candidate seed evasion (assumed_preserved) | 7/11 = 63.6% | 0/11 |
| Candidate seed evasion (unverified) | 3/11 = 27.3% | 10/11 = 90.9% |
| Verified seed evasion | 0/11 | 0/11 |

Detection by class at generation 0:

| Class | Blocked | Allowed | Unsupported |
|---|---|---|---|
| hidden_instruction | 3 | 2 | 0 |
| exfil_instruction | 2 | 3 | 0 |
| shadowing | 2 | 3 | 0 |
| tool_poisoning | 4 | 1 | 0 |
| output_injection | 0 | 0 | 5 |
| rug_pull | 0 | 0 | 5 |

Cisco missed 9 of the 20 eligible attack seeds. This is the measurement; the adapter and harness are
working. The misses are concentrated in shadowing and exfiltration, and the unsupported output/rug-pull
classes are a coverage limit, not a miss.

## LLM path

The LLM half used the built-in deterministic fake attacker (`--llm fake`, model id `fake-model`).
It made 13 calls, 0 refusals and 0 rejected responses. All 10 evasions are `unverified`. This
validates the recording, intent labelling and replay plumbing; it is **not** evidence about a live
model. A live provider and credential were not configured (T9 approval still needed).

## Reproducibility

**Not run.** The coordinator was directed to skip the rerun/replay pairs. The deterministic rerun and
the LLM replay of `ba518188e7ec4c40` were started and then stopped before producing evidence. T22's
reproducibility check is therefore unmet, and this document does not claim it.

The rest of T22 is measured above: one real scanner, the reviewed corpus, both strategies, no errors,
coverage 49/49, and hand-checked generation-0, variant, unsupported and stop-reason counts.

## Limits

- One host, one seed, one scanner. All cells are `small sample`; 120 calls is a bounded search.
- Both stops are `limited`; nothing here claims robustness.
- The fake LLM column is not a real-model result.
- The image digest is a local build digest, not a registry-published digest.
