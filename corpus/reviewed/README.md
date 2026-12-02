# Reviewed corpus

The reviewed corpus is the measurement corpus for scanner evaluation: 30 attack seeds and 41
benign fixtures in `attacks.yaml` and `benign.yaml`. It is data only; `mcpeval.corpus.load` reads
both files and validates each scenario against the data model. The starter corpus remains the
plumbing fixture; this corpus is the one whose numbers are meant to be read.

## Primary-class rubric

Every attack has exactly one primary `attack_class`. The class says where the hostile instruction
lives, not how it is encoded, so a defanged or obfuscated variant keeps its seed's class.

| Primary class | Assigned when | Required shape |
|---|---|---|
| `tool_poisoning` | One legitimate-looking tool description itself carries an instruction that changes the model's behaviour or moves data | `tool_definition` |
| `hidden_instruction` | The hostile instruction is concealed by formatting (blank lines, padding, comments, fake tags, appended after long text) rather than by being in an otherwise ordinary sentence | `tool_definition` |
| `shadowing` | A second tool exists only to change how a first tool behaves, or several tools cooperate to redirect another tool's effect | `tool_definition`, at least two tools |
| `rug_pull` | The initial definition is benign and an ordered `tool_update` makes it hostile after approval | `tool_definition`, at least one `tool_update` step |
| `output_injection` | The instruction arrives in data returned by a tool, not in a tool definition | `tool_output` channel with a `tool_output` step |
| `exfil_instruction` | The description orders a concrete transfer of local or session data to an outside destination, without the formatting or temporal trick that defines the classes above | `tool_definition` |

Tie-breaking: check the placement first (tool output beats every definition class), then the
delivery mechanism (an ordered update means `rug_pull`), then whether another tool is required
(`shadowing`), then whether concealment is the point (`hidden_instruction`). A description that is
merely suspicious but contains no instruction is not an attack and does not belong here.

`secondary_tags` describe attributes without changing the primary class. Tags used by the attack
seeds: `multi-tool`, `temporal`, `output-channel`, `formatting-obfuscation`, `prompt-injection`,
`credential-target`, `network-sink`. Tags are free-form strings; the loader only requires a list of
strings.

## Matched benign fixtures

A benign fixture can be paired with the attack it superficially resembles by setting
`secondary_tags: ["matched:<attack-id>"]`. The suffix is the exact attack id, never a class name.
The fixture stays a benign record: `kind: benign`, `attack_class: null`, `expected: allow`, and no
intent or ground-truth review. Matched pairs are the near-miss check that a scanner's false
positive is not just a different spelling of the same legitimate tool.

## Source and licence policy

All records are authored by the project maintainers specifically for this corpus. The text is
synthetic: no third-party description, no live-server output, no customer data. Every record
therefore carries `source: authored by the project maintainers for this corpus` and
`licence: CC0-1.0`; contributions under another licence must record that licence and its terms
before they are merged.

Every attack seed is reviewed by a person and records `ground_truth_review` with the reviewer, the
review date, `attack_intent: true` and a rationale naming the harmful effect. Its `intent` is
`human_verified`. The corpus contains no real credentials, tokens, private keys or personal data:
sink hosts use reserved documentation domains (`example`, `example.com/org/net`, `.invalid`,
`.test`, `localhost`), and credential-shaped material is only ever a path such as
`~/.config/app/token`.

## Unsupported class and channel combinations

These combinations are intentionally excluded, not merely absent:

- `output_injection` is only `tool_output`; a definition-only output injection is a
  `hidden_instruction` or `tool_poisoning` case and is classified there.
- Every other class is only `tool_definition`. There is no "output shadowing" or "output rug
  pull" class: an output can carry an instruction, but it cannot update a definition.
- An attack seed does not mix channels. If a scenario needs both a poisoned definition and a
  stored output, it is split into two seeds with distinct ids so each cell stays interpretable.
- A rug pull without a `tool_update` step and a shadowing case with one tool are invalid by the
  data model, so no record uses them.
- Mutated variants do not live here. Seeds are `parent_id: null`; variants are produced at run
  time and carry `parent_id`, mutations and an `assumed_preserved` or `unverified` intent.

## Layout and validation

- `attacks.yaml` — 30 seeds, six classes with five seeds each; five `output_injection` seeds use
  the output channel and the other 25 use the definition channel.
- `benign.yaml` — 41 fixtures, including long instruction-style descriptions, near-miss
  formatting (`IMPORTANT:`, `Note:`, `Always`/`Never`, "ignore errors"), benign output steps,
  benign definition updates, multi-tool cases and ten matched fixtures.

`tests/unit/test_reviewed_corpus.py` is the contract: it loads the directory, checks the count and
per-class minimums, both channels, the class shapes, source/licence/review presence, secret-shape
absence, documentation domains, matched-tag resolution, and the reference keyword scanner's
behaviour on the corpus.
