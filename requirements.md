# Requirements: MCP scanner evaluation harness

Status: draft. This holds the motivation, project statement and success conditions only. User stories, edge cases, security requirements and the full "not building" list are still to be written.

In one line: a command-line framework for stress-testing MCP scanners, whose result is a published comparison table. An agent execution stage is planned for v2.

## Motivation

MCP scanners claim to catch tool poisoning, prompt injection and rug pulls in MCP tool definitions and outputs. Users pick one and trust it as a gate before connecting an agent to a tool.

Public evidence on how well these scanners work is thin:

- Existing benchmarks (MCPTox, MCPSecBench, MCP-SafetyBench) measure agents and hosts, not scanners.
- Scanner detection claims come mostly from the maintainers' own READMEs. The one third-party evaluation found in research reported weak results for the best-known scanner.
- Nobody publishes false-positive rates alongside detection rates, so a scanner that blocks everything looks perfect.
- Scanners are tested against fixed examples. Attackers can mutate a payload until it passes, and a fixed example does not show how easily that happens.

A user choosing a scanner, or a scanner author looking for gaps, has no reproducible way to answer: what does this scanner miss, and how much effort does it take to get past it?

## Project statement

A defensive, local evaluation harness that measures how well MCP scanners detect malicious MCP payloads, run from the command line.

The harness:

1. Delivers payloads from a curated corpus of known MCP attack classes to a user-selected scanner.
2. Iteratively rewrites the payloads the scanner blocks, to find evasions. Two search methods run on the same seeds and budget, and results are reported separately for each:
   - **Deterministic search**: semantics-preserving mutators chosen adaptively.
   - **LLM-guided search**: an LLM reads the scanner's verdict and output, including its stated reason for blocking when it gives one, and proposes a rewrite aimed at removing what triggered the block.
   Iteration stops on a bounded budget.
3. Runs the scanner on a benign corpus to measure false positives.
4. Reports detection rate, evasion rate and false-positive rate per scanner, broken down by attack class, delivery channel, and search method and mutation type.

The scanner is the only system under test in v1. The scanner is user-selected and runs inside a local, disposable container with no host mounts. The harness is for use against tools the user owns and controls on their own machine.

Payloads are inert test data. v1 does not execute them against an agent, so it does not measure real-world impact.

### The LLM component

- The LLM is an attacker-side tool. It sees a payload, the scanner's verdict and the scanner's output. It never sees the host filesystem or anything outside the run.
- It runs on the host, outside the scanner container, because the container has no network. Only payload text, scanner output and the rewrite prompt leave the machine, and all of it is test data.
- Rewrites are not trusted to preserve the attack. Every LLM-derived evasion is labelled "intent unverified" unless a separate check confirms it (see success condition 4).
- LLM calls are counted against their own budget and reported next to scanner calls.
- The LLM provider is user-configured and needs a credential. A run without one still works, using deterministic search only.

### Deferred to v2 (not v1)

- An agent execution stage that runs payloads the scanner missed and checks whether a canary objective fires (file written, fake secret read, local listener hit). Payload records carry a canary objective field now so v2 needs no format change.
- Container environment profiles (image, privilege level, installed binaries, planted fake secrets) as a variable, to measure how impact differs by environment.

### Not building (v1, partial list)

- An HTTP API, web dashboard, or any server process. The interface is a CLI that writes reports to disk.
- Auth, multi-user or remote access.

## Success conditions

v1 is successful when a comparison table has been published and a third party can reproduce it from the repo.

### The published table

One row per scanner, at least two real scanners (anchor: mcp-scan). Scanners that cannot run offline without an account or API key are listed as "not testable" with the reason instead of a row of numbers.

| Column | Meaning |
|---|---|
| Scanner and version | Pinned version |
| Detection rate, seeds | Attack seeds blocked or flagged, with 95% confidence interval |
| False-positive rate | Benign payloads blocked or flagged, with 95% confidence interval |
| Evasion rate, deterministic | Share of blocked seeds that reach `allow` after deterministic search |
| Evasion rate, LLM-guided | Same, after LLM-guided search |
| Weakest cells | The 3 lowest attack class × channel cells, or "none found" |
| Run ended by | Stop rule, with "not exhausted" when it was the call or LLM budget |
| Run id | Id, seed and corpus hash, so the row can be rerun |

The table is published as markdown in the repo, together with the run exports it was built from.

### What must be true behind the table

1. **Real scanners ran.** Each row comes from a scanner run end to end through an adapter, in the container, with no account or key required for the scanner itself.
2. **Reproducible.** Re-running with the same seed, corpus, scanner version and configuration gives identical payloads and verdicts. Latency is not compared. LLM calls are recorded in the run export (prompt, response, model id), and a rerun replays them from that record, so the run does not depend on the LLM giving the same answer twice. A fresh run that regenerates LLM output is allowed and is labelled as a new run, not a reproduction.
3. **Both error types.** No detection number appears without a false-positive number next to it, from an attack corpus and a benign corpus of at least 40 benign samples that include long, instruction-style honest descriptions.
4. **Evasions are trustworthy.** Every reported evasion is labelled "intent preserved by construction" (deterministic mutators with an automated invariant test) or "intent unverified" (paraphrase and all LLM rewrites). Before publishing, a manual review of at least 30 evasions, sampled across both search methods, finds at least 90% still carry the original instruction. The review result is published with the table. The table's headline evasion rates are shown with the unverified ones separated out.
5. **The harness can find a weak scanner.** Reference scanners are part of the test suite: block-all gives 100% detection and 100% false positives, allow-all gives 0% and 0%, and a keyword scanner with planted weaknesses has at least 90% of them found within the default budget. Without this, a "no evasion found" row means nothing.
6. **Honest uncertainty.** Rates carry confidence intervals. A cell with fewer than 5 seeds shows "insufficient data". A run that ends on a budget is labelled "not exhausted" and never "robust".
7. **LLM lift is measured.** The table shows deterministic and LLM-guided results side by side on the same seeds and budget, so a reader sees what the LLM added. If the LLM-guided column is not better than the deterministic one, that is reported as is.
8. **Safe by default.** The scanner and every payload run only inside the disposable container. Nothing in v1 touches the host filesystem or the Docker socket. The only data that leaves the machine is payload text, scanner output and rewrite prompts sent to the configured LLM provider. After 100 runs, including killed ones, no containers are left over.
9. **Adding a scanner is small.** A new scanner needs only an adapter that takes a tool definition or message and returns allow, block or flag, plus the scanner's output text. No change to the corpus, mutators, search or reporting. The second real scanner is the test of this.
10. **Minimal reproducers.** Each reported evasion is shrunk to the shortest rewrite chain that still evades, so a scanner author can paste it into a bug report.

## Assumptions not yet confirmed

These were proposed in the design discussion but not explicitly answered. Treat them as proposals:

- **Q3**: both delivery channels (definition and output) are modelled and labelled. v1 implements whichever the first scanner supports.
- **Q8**: "testable" means a local CLI or library, no account, structured verdict.
- **Q9**: the false-positive benign corpus is in scope.
- **Q10**: stopping defaults of a call budget, 5 generations, and a plateau of 2 rounds without a new evasion. The LLM-guided search has its own call cap.
- **Q11 (changed)**: deterministic mutators remain the baseline and run offline. LLM-guided search is added on top and needs network and a credential on the host.
- **Q12**: deterministic mutators are semantics-preserving only. Paraphrase and all LLM rewrites are flagged "unverified".
- **Q7**: scanner adapter contract only, with one reference scanner.
- **New**: scanners differ in how much they say about why they blocked. Where a scanner gives no reason, the LLM works from the verdict alone, and the report says which mode was used.

## Open questions

- Tech stack, test runner and linter are undecided, and CLAUDE.md still has TODOs for them. Adding an LLM client library is a dependency that needs approval.
- Which LLM provider and model, who pays, and a default cost cap per run.
- How "intent unverified" LLM rewrites get verified, if at all: manual review only, or an LLM judge, which would itself be unverified.
- Whether an LLM will refuse to write evasion payloads, and what the harness does when it does (record the refusal, count it, continue).
- Where the seed corpus comes from: authored here, derived from MCPTox and MCPSecBench, or both. Licensing needs checking before reuse.
- Where the published table lives (repo README, docs page, or a post) and whether the run exports are published with it.
- Confidence interval method (proposal: Wilson) and the minimum seeds per cell.
