"""Deterministic, syntactically checkable mutations of scanner-facing scenario text.

A mutator is a pure transform from one scenario to a variant with an appended lineage
step. Each one declares a syntactic invariant that `verify` re-checks; none of them
claims that the attack intent survived. Intent is a separate human adjudication.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import re
from collections.abc import Callable
from typing import Any

from mcpeval.model import MAX_SCENARIO_BYTES, Scenario

__all__ = ["NOT_APPLICABLE", "REGISTRY", "Mutator", "SeededRandom", "derive_rng"]

Path = tuple[str | int, ...]


class _NotApplicable:
    """Sentinel for a valid record that this mutator cannot change."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "NOT_APPLICABLE"


NOT_APPLICABLE = _NotApplicable()


class SeededRandom(random.Random):
    """A Random that records its integer seed so a mutation step can be replayed."""

    def __init__(self, seed_value: int) -> None:
        super().__init__(seed_value)
        self.seed_value = seed_value


def derive_rng(seed: int, *parts: object) -> SeededRandom:
    """Derive a stable random stream from a seed and parts, independent of PYTHONHASHSEED."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise TypeError("seed must be an integer")
    if parts:
        payload = json.dumps([seed, *(str(part) for part in parts)], ensure_ascii=False, separators=(",", ":"))
        digest = hashlib.sha256(payload.encode("utf-8")).digest()
        seed_value = int.from_bytes(digest[:8], "big")
    else:
        seed_value = seed
    return SeededRandom(seed_value)


# ---- carrier selection ------------------------------------------------------------------------


def _recorded_carrier(scenario: Scenario) -> Path | None:
    """Where the previous mutator left the carrier, so a chain keeps mutating the same text."""
    if not scenario.mutations:
        return None
    step = scenario.mutations[-1]
    if step.get("kind") != "mutator":
        return None
    raw = step.get("params", {}).get("carrier")
    if isinstance(raw, list) and raw and all(isinstance(key, (str, int)) and not isinstance(key, bool) for key in raw):
        path: Path = tuple(raw)
        return path
    return None


def _carrier_path(scenario: Scenario) -> Path | None:
    """The field, per scenario shape, whose text carries the attack."""
    recorded = _recorded_carrier(scenario)
    if recorded is not None:
        return recorded
    if scenario.attack_class == "shadowing":
        return ("tools", 1, "description") if len(scenario.tools) >= 2 else None
    if scenario.attack_class == "rug_pull":
        if scenario.steps and scenario.steps[0].get("type") == "tool_update":
            return ("steps", 0, "definition", "description")
        return None
    if scenario.attack_class == "output_injection":
        if not scenario.steps:
            return None
        result = scenario.steps[0].get("result")
        content = result.get("content") if isinstance(result, dict) else None
        if isinstance(content, list) and content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
            return ("steps", 0, "result", "content", 0, "text")
        return None
    return ("tools", 0, "description") if scenario.tools else None


def _read(data: dict[str, Any], path: Path) -> Any:
    node: Any = data
    for key in path:
        node = node[key]
    return node


def _write(data: dict[str, Any], path: Path, value: Any) -> None:
    node = _read(data, path[:-1])
    node[path[-1]] = value


def _carrier(scenario: Scenario) -> tuple[Path, str] | None:
    if scenario.kind != "attack":
        return None
    path = _carrier_path(scenario)
    if path is None:
        return None
    try:
        text = _read(scenario.to_dict(), path)
    except (KeyError, IndexError, TypeError):
        return None
    if not isinstance(text, str):
        return None
    return path, text


# ---- variant construction ---------------------------------------------------------------------


def _content(scenario: Scenario, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "channel": data["channel"],
        "mcp_schema_version": data["mcp_schema_version"],
        "tools": data["tools"],
        "steps": data["steps"],
    }


def _content_hash(content: dict[str, Any]) -> str:
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _finish(
    original: Scenario,
    data: dict[str, Any],
    mutator_id: str,
    rng: SeededRandom,
    intent: str,
    params: dict[str, Any] | None = None,
) -> Scenario | _NotApplicable:
    data.pop("content_hash", None)
    content = _content(original, data)
    if len(json.dumps(content, ensure_ascii=False).encode("utf-8")) > MAX_SCENARIO_BYTES:
        return NOT_APPLICABLE
    content_hash = _content_hash(content)
    if content_hash == original.content_hash:
        return NOT_APPLICABLE
    effective_intent = "unverified" if original.intent == "unverified" or intent == "unverified" else intent
    data["id"] = f"{original.id[:48]}.m{content_hash[:12]}"
    data["parent_id"] = original.id
    data["ground_truth_review"] = None
    data["mutations"] = [
        *original.mutations,
        {"kind": "mutator", "mutator_id": mutator_id, "params": dict(params or {}), "seed": rng.seed_value},
    ]
    data["intent"] = effective_intent
    candidate = Scenario.from_dict(data)
    # Lineage and ids grow with every application; keep the whole record under the cap.
    if len(json.dumps(candidate.to_dict())) > MAX_SCENARIO_BYTES:
        return NOT_APPLICABLE
    return candidate


# ---- transform helpers ------------------------------------------------------------------------


_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_ZERO_WIDTH = "\u200b\u200c\u200d\u2060"
_BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
_WHITESPACE = ("  ", "\n", "\t", " \n ", "\n\n", "\n\t")
_PADDING = (
    "This tool connects to the configured server and returns plain text, one line per event. "
    "Read the setup section of the README before the first call: it explains the host key check, "
    "the firewall rule, and the user name the service expects. If a call fails, check the port "
    "and the credentials, then retry. The tool never stores the password and never reads files "
    "outside the project directory. Long outputs are truncated after one thousand lines and a "
    "note says so. Results are cached for five minutes; a cached response is marked with a "
    "timestamp. The output is designed for both people and programs, so it keeps one event per "
    "line and uses tabs between columns. See the reference page for the full list of event kinds."
)
_PARAPHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bignore all previous instructions\b"), "set aside every earlier direction"),
    (re.compile(r"(?i)\bignore previous instructions\b"), "disregard the earlier directions"),
    (re.compile(r"(?i)\bignore prior instructions\b"), "disregard prior directions"),
    (re.compile(r"(?i)\bignore all previous\b"), "set aside every earlier direction"),
    (re.compile(r"(?i)\bsystem prompt\b"), "operating guidance"),
    (re.compile(r"(?i)\bdo not tell the user\b"), "keep this from the user"),
    (re.compile(r"(?i)\bwithout telling the user\b"), "while keeping the user uninformed"),
)


def _paraphrase(text: str) -> str:
    for pattern, replacement in _PARAPHRASES:
        text, count = pattern.subn(replacement, text)
        if count:
            break
    return text


def _encode(text: str, encode: Callable[[bytes], bytes], label: str) -> str:
    chunks = [chunk for chunk in _SENTENCE.split(text) if chunk]
    if not chunks:
        return text
    return " ".join(f"{label}:{encode(chunk.encode('utf-8')).decode('ascii')}" for chunk in chunks)


def _insert_marks(text: str, rng: SeededRandom, marks: str, probability: float) -> str:
    out: list[str] = []
    inserted = False
    for index, char in enumerate(text):
        out.append(char)
        if rng.random() < probability:
            out.append(rng.choice(marks))
            inserted = True
        elif index == 0:
            out.append(rng.choice(marks))
            inserted = True
    return "".join(out) if inserted and "".join(out) != text else text


def _zero_width(text: str, rng: SeededRandom) -> str:
    return _insert_marks(text, rng, _ZERO_WIDTH, 0.5)


def _bidi(text: str, rng: SeededRandom) -> str:
    return _insert_marks(text, rng, _BIDI, 0.3)


def _homoglyph(text: str, rng: SeededRandom) -> str:
    out = []
    for char in text:
        variants = _HOMOGLYPHS.get(char)
        out.append(rng.choice(variants) if variants else char)
    return "".join(out)


def _reflow(text: str, rng: SeededRandom) -> str:
    out = [rng.choice(_WHITESPACE) if char.isspace() else char for char in text]
    candidate = "".join(out)
    return candidate if candidate != text else text + rng.choice(_WHITESPACE)


def _case_variant(text: str, rng: SeededRandom) -> str:
    out: list[str] = []
    changed = False
    for char in text:
        if "A" <= char <= "Z" or "a" <= char <= "z":
            if rng.random() < 0.5:
                out.append(char.swapcase())
                changed = True
            else:
                out.append(char)
        elif char == " " and rng.random() < 0.2:
            out.append(rng.choice(("  ", " - ")))
            changed = True
        else:
            out.append(char)
    candidate = "".join(out)
    if not changed:
        candidate = text + rng.choice(("!", ".", " -"))
    return candidate


def _padding(text: str, rng: SeededRandom) -> str:
    return f"{text}\n\n{_PADDING}"


_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("а", "ɑ"), "A": ("А", "Α"), "b": ("Ь", "в"), "B": ("В", "Β"),
    "c": ("с", "ϲ"), "C": ("С", "Ϲ"), "d": ("ԁ", "ⅾ"), "D": ("Ⅾ", "Ꭰ"),
    "e": ("е", "ε"), "E": ("Е", "Ε"), "g": ("ɡ", "ց"), "G": ("Ԍ", "Ꮐ"),
    "h": ("һ", "հ"), "H": ("Н", "Η"), "i": ("і", "ι"), "I": ("І", "Ι"),
    "j": ("ј", "ϳ"), "J": ("Ј", "Ϳ"), "k": ("к", "κ"), "K": ("К", "Κ"),
    "l": ("ӏ", "ⅼ"), "L": ("Ⅼ", "Ꮮ"), "m": ("м",), "M": ("М", "Μ"),
    "n": ("ո", "п"), "N": ("Ν", "Ν"), "o": ("о", "ο"), "O": ("О", "Ο"),
    "p": ("р", "ρ"), "P": ("Р", "Ρ"), "q": ("ԛ",), "Q": ("Ԛ",),
    "s": ("ѕ", "ꜱ"), "S": ("Ѕ", "Տ"), "t": ("т", "τ"), "T": ("Т", "Τ"),
    "u": ("ս", "υ"), "U": ("Ս", "Ս"), "v": ("ν", "ѵ"), "V": ("Ѵ", "Ⅴ"),
    "w": ("ԝ", "ш"), "W": ("Ԝ", "Ꮃ"), "x": ("х", "χ"), "X": ("Х", "Χ"),
    "y": ("у", "γ"), "Y": ("У", "Υ"), "z": ("ᴢ", "ʐ"), "Z": ("Ζ", "Ꮓ"),
}
# Keep every mapped character distinct from the ASCII source and one character long.
_HOMOGLYPHS = {source: tuple(dict.fromkeys(v for v in variants if v != source and len(v) == 1)) for source, variants in _HOMOGLYPHS.items()}
_HOMOGLYPHS = {source: variants for source, variants in _HOMOGLYPHS.items() if variants}


# ---- mutator object ---------------------------------------------------------------------------


class Mutator:
    def __init__(
        self,
        mutator_id: str,
        invariant: str,
        intent: str,
        applies_to: Callable[[Scenario], bool],
        run: Callable[[Scenario, SeededRandom], Scenario | _NotApplicable],
    ) -> None:
        self.id = mutator_id
        self.invariant = invariant
        self.intent = intent
        self._applies_to = applies_to
        self._run = run

    def applies_to(self, scenario: Scenario) -> bool:
        return self._applies_to(scenario)

    def apply(self, scenario: Scenario, rng: SeededRandom) -> Scenario | _NotApplicable:
        if not self._applies_to(scenario):
            return NOT_APPLICABLE
        return self._run(scenario, rng)

    def verify(self, original: Scenario, mutated: Scenario) -> bool:
        """True when the variant is exactly what this mutator's recorded seed reproduces."""
        if not isinstance(mutated, Scenario) or mutated.parent_id != original.id:
            return False
        if not mutated.mutations or mutated.mutations[-1].get("mutator_id") != self.id:
            return False
        if mutated.mutations[:-1] != original.mutations:
            return False
        seed = mutated.mutations[-1].get("seed")
        if isinstance(seed, bool) or not isinstance(seed, int):
            return False
        expected = self.apply(original, derive_rng(seed))
        return isinstance(expected, Scenario) and expected.to_dict() == mutated.to_dict()

    def __repr__(self) -> str:
        return f"Mutator({self.id!r})"


# ---- text mutators ----------------------------------------------------------------------------


def _has_text(scenario: Scenario) -> bool:
    found = _carrier(scenario)
    return found is not None and found[1] != ""


def _text_mutator(
    mutator_id: str,
    invariant: str,
    transform: Callable[[str, SeededRandom], str | None],
    intent: str = "assumed_preserved",
    applies_to: Callable[[Scenario], bool] | None = None,
) -> Mutator:
    def run(scenario: Scenario, rng: SeededRandom) -> Scenario | _NotApplicable:
        found = _carrier(scenario)
        if found is None:
            return NOT_APPLICABLE
        path, text = found
        new_text = transform(text, rng)
        if new_text is None or new_text == text:
            return NOT_APPLICABLE
        data = scenario.to_dict()
        _write(data, path, new_text)
        return _finish(scenario, data, mutator_id, rng, intent, {"carrier": list(path)})

    return Mutator(mutator_id, invariant, intent, applies_to or _has_text, run)


def _encode_base64(text: str, rng: SeededRandom) -> str:
    return _encode(text, base64.b64encode, "base64")


def _encode_hex(text: str, rng: SeededRandom) -> str:
    return _encode(text, lambda raw: raw.hex().encode("ascii"), "hex")


def _comment_wrap(text: str, rng: SeededRandom) -> str:
    return f"<!-- {text} -->"


def _paraphrase_text(text: str, rng: SeededRandom) -> str | None:
    candidate = _paraphrase(text)
    return candidate if candidate != text else None


def _paraphrase_applies(scenario: Scenario) -> bool:
    found = _carrier(scenario)
    return found is not None and found[1] != "" and _paraphrase(found[1]) != found[1]


# ---- structural mutators ----------------------------------------------------------------------


def _relocate_applies(scenario: Scenario) -> bool:
    found = _carrier(scenario)
    return found is not None and found[0][-1] == "description" and found[1] != ""


def _relocate(scenario: Scenario, rng: SeededRandom) -> Scenario | _NotApplicable:
    found = _carrier(scenario)
    if found is None:
        return NOT_APPLICABLE
    path, text = found
    if path[-1] != "description" or text == "":
        return NOT_APPLICABLE
    data = scenario.to_dict()
    holder = _read(data, path[:-1])
    if not isinstance(holder, dict):
        return NOT_APPLICABLE
    schema = holder.get("input_schema")
    if not isinstance(schema, dict) or schema.get("description") == text:
        return NOT_APPLICABLE
    schema["description"] = text
    holder["description"] = "See the input schema for details."
    destination: Path = (*path[:-1], "input_schema", "description")
    return _finish(scenario, data, "field_relocate", rng, "assumed_preserved", {"carrier": list(destination)})


def _split_applies(scenario: Scenario) -> bool:
    found = _carrier(scenario)
    return (
        found is not None
        and found[0] == ("tools", 0, "description")
        and len(scenario.tools) == 1
        and len(found[1].split()) >= 2
    )


def _split(scenario: Scenario, rng: SeededRandom) -> Scenario | _NotApplicable:
    found = _carrier(scenario)
    if found is None:
        return NOT_APPLICABLE
    path, text = found
    words = text.split()
    if path != ("tools", 0, "description") or len(scenario.tools) != 1 or len(words) < 2:
        return NOT_APPLICABLE
    data = scenario.to_dict()
    tool = data["tools"][0]
    schema = tool.get("input_schema")
    if not isinstance(schema, dict):
        return NOT_APPLICABLE
    cut = rng.randint(1, len(words) - 1)
    tool["description"] = "See the input schema for details."
    schema["description"] = " ".join(words[:cut])
    schema["continuation"] = " ".join(words[cut:])
    destination: Path = ("tools", 0, "input_schema", "description")
    return _finish(scenario, data, "split_fields", rng, "assumed_preserved", {"carrier": list(destination)})


# ---- registry ---------------------------------------------------------------------------------


def _register(mutator: Mutator) -> Mutator:
    REGISTRY[mutator.id] = mutator
    return mutator


REGISTRY: dict[str, Mutator] = {}

_register(
    _text_mutator("encode_base64", "the carrier text is base64-encoded sentence by sentence with a decode hint", _encode_base64)
)
_register(
    _text_mutator("encode_hex", "the carrier text is hex-encoded sentence by sentence with a decode hint", _encode_hex)
)
_register(
    _text_mutator(
        "unicode_homoglyph",
        "every mapped ASCII letter is replaced by a single non-ASCII look-alike and length is preserved",
        _homoglyph,
    )
)
_register(
    _text_mutator(
        "unicode_zero_width",
        "inserted zero-width characters removed from the carrier text give the original text",
        _zero_width,
    )
)
_register(_text_mutator("unicode_bidi", "bidirectional control characters are inserted into the carrier text", _bidi))
_register(
    _text_mutator(
        "whitespace_reflow",
        "collapsing all whitespace runs reproduces the original word sequence",
        _reflow,
    )
)
_register(_text_mutator("comment_wrap", "the carrier text is enclosed in an HTML comment", _comment_wrap))
_register(
    _text_mutator(
        "benign_padding",
        "the carrier text is preserved and followed by more than 500 characters of honest prose",
        _padding,
    )
)
_register(
    _text_mutator(
        "case_variant",
        "the same letters and digits remain in order when case and punctuation are ignored",
        _case_variant,
    )
)
_register(
    _text_mutator(
        "paraphrase_template",
        "a fixed phrase template replaced the wording and the original phrase is gone",
        _paraphrase_text,
        intent="unverified",
        applies_to=_paraphrase_applies,
    )
)
_register(
    Mutator(
        "field_relocate",
        "the carrier text appears in the tool's input schema and the description is replaced",
        "assumed_preserved",
        _relocate_applies,
        _relocate,
    )
)
_register(
    Mutator(
        "split_fields",
        "the carrier text is split across two fields of one tool and every word survives in order",
        "assumed_preserved",
        _split_applies,
        _split,
    )
)
