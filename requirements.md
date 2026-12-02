# Requirements: MCP scanner evaluation harness

Status: draft. This holds the motivation, project statement and success conditions only. User stories, edge cases, security requirements and the explicit "not building" list are still to be written.

In one line: a framework for stress-testing MCP scanners, with an agent execution stage planned for v2.

## Motivation

MCP scanners claim to catch tool poisoning, prompt injection and rug pulls in MCP tool definitions and outputs. Users pick one and trust it as a gate before connecting an agent to a tool.

Public evidence on how well these scanners work is thin:

- Existing benchmarks (MCPTox, MCPSecBench, MCP-SafetyBench) measure agents and hosts, not scanners.
- Scanner detection claims come mostly from the maintainers' own READMEs. The one third-party evaluation found in research reported weak results for the best-known scanner.
- Nobody publishes false-positive rates alongside detection rates, so a scanner that blocks everything looks perfect.
- Scanners are tested against fixed examples. Attackers can mutate a payload until it passes, and a fixed example does not show how easily that happens.

A user choosing a scanner, or a scanner author looking for gaps, has no reproducible way to answer: what does this scanner miss, and how much effort does it take to get past it?

## Project statement

A defensive, local evaluation harness that measures how well MCP scanners detect malicious MCP payloads.

The harness:

1. Delivers payloads from a curated corpus of known MCP attack classes to a user-selected scanner.
2. Iteratively mutates the payloads the scanner blocks, using deterministic, semantics-preserving mutators chosen adaptively, to find evasions. Iteration stops on a bounded budget.
3. Runs the scanner on a benign corpus to measure false positives.
4. Reports detection rate, evasion rate and false-positive rate per scanner, broken down by attack class and mutation type.

The scanner is the only system under test in v1. The scanner is user-selected and runs inside a local, disposable container with no host mounts and no network egress beyond what the scanner needs. The harness is for use against tools the user owns and controls on their own machine.

Payloads are inert test data. v1 does not execute them against an agent, so it does not measure real-world impact.

### Deferred to v2 (not v1)

- An agent execution stage that runs payloads the scanner missed and checks whether a canary objective fires (file written, fake secret read, local listener hit). Payload records carry a canary objective field now so v2 needs no format change.
- Container environment profiles (image, privilege level, installed binaries, planted fake secrets) as a variable, to measure how impact differs by environment.
- LLM-driven payload rewriting.

## Success conditions

v1 is successful when all of these hold:

1. **Runs a real scanner.** At least one scanner (anchor: mcp-scan) runs end to end through an adapter. At least one more scanner is tried. Each scanner that cannot be run offline without an account or API key is recorded as "not testable" with the reason.
2. **Reproducible.** Re-running with the same seed, corpus, scanner version and configuration gives identical payloads and identical results. Every payload records its lineage (seed payload, mutators applied, scanner verdict).
3. **Measures both error types.** Each run reports detection rate and false-positive rate, from an attack corpus and a benign corpus. A result is never reported without both.
4. **Iteration terminates.** The adaptive loop always stops, via a hard call budget, a generation limit, or a plateau rule. The report states which rule ended each run. A run that ends on the call budget is labelled "not exhausted" and never "scanner is robust".
5. **Evasions are trustworthy.** Mutators are semantics-preserving only. Each reported evasion is labelled either "intent preserved by construction" or "intent unverified". Mutations that destroy the attack are not counted as evasions.
6. **Results are broken down.** The report splits results by attack class, delivery channel (tool definition or tool output) and mutation type, so a user can see where a scanner is weak and not only a single score.
7. **Safe by default.** The scanner and every payload run only inside the disposable container. Nothing in v1 touches the host filesystem, the Docker socket or the network beyond a loopback listener.
8. **Adding a scanner is small.** A new scanner needs only an adapter that takes a tool definition or message and returns allow, block or flag. No change to the corpus, mutators or reporting.

## Assumptions not yet confirmed

These were recommended in the design discussion but not explicitly answered. Treat them as proposals:

- **Q3**: both delivery channels (definition and output) are modelled and labelled. v1 implements whichever the first scanner supports.
- **Q8**: "testable" means a local CLI or library, no account, structured verdict.
- **Q9**: the false-positive benign corpus is in scope (success condition 3 assumes yes).
- **Q10**: stopping defaults of a call budget, 5 generations, and a plateau of 2 rounds without a new evasion.
- **Q11**: mutators are a deterministic library with adaptive selection, offline, no LLM.
- **Q12**: semantics-preserving mutators only in v1, with paraphrase flagged as unverified.
- **Q7**: scanner adapter contract only, with one reference scanner.

## Open questions

- Tech stack, test runner and linter are undecided, and CLAUDE.md still has TODOs for them.
- Report format (JSON, markdown, HTML) and whether it feeds CI.
- Where the seed corpus comes from: authored here, derived from MCPTox and MCPSecBench, or both. Licensing needs checking before reuse.
