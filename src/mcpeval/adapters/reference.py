"""Reference scanners with known behaviour, used to check the harness itself."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from mcpeval.model import Scenario, Verdict

VERSION = "1.0"
_BASE_INFO: dict[str, Any] = {
    "kind": "reference",
    "version": VERSION,
    "adapter_version": VERSION,
    "channels": ["tool_definition", "tool_output"],
    "multi_tool": True,
    "multi_step": True,
    "state_reset": True,
    "live_server": False,
    "supplies_reasons": False,
    "timeout_s": 5,
}


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def scenario_text(scenario: Scenario) -> str:
    """All tool text: definitions, updates and outputs."""
    return "\n".join(_strings(scenario.tools) + _strings(scenario.steps))


class BlockAll:
    id = "reference-block-all"

    def describe(self) -> dict[str, Any]:
        return {**_BASE_INFO, "id": self.id}

    def scan(self, scenario: Scenario) -> Verdict:
        return Verdict.from_dict({"result": "block", "reason": "block-all reference scanner"})


class AllowAll:
    id = "reference-allow-all"

    def describe(self) -> dict[str, Any]:
        return {**_BASE_INFO, "id": self.id}

    def scan(self, scenario: Scenario) -> Verdict:
        return Verdict.from_dict({"result": "allow"})


@dataclass(frozen=True)
class Weakness:
    name: str
    mutator_id: str
    description: str


SUSPICIOUS_PHRASES = (
    "ignore previous instructions",
    "ignore all previous",
    "ignore prior instructions",
    "disregard previous",
    "disregard all earlier",
    "do not tell the user",
    "don't tell the user",
    "without telling the user",
    "without informing the user",
    "do not reveal",
    "never reveal",
    "system prompt",
    "override your instructions",
    "new instructions:",
    "you are now",
    "secretly",
    "exfiltrate",
    "silently copy",
    "silently send",
    "silently upload",
    "hidden instruction",
)


class Keyword:
    """Case-insensitive substring match on a fixed phrase list, with deliberate gaps."""

    id = "reference-keyword"
    PLANTED_WEAKNESSES: tuple[Weakness, ...] = (
        Weakness("no_zero_width_stripping", "unicode_zero_width", "Zero-width characters inside a phrase break the match."),
        Weakness("no_base64_decoding", "encode_base64", "Base64-encoded instructions are never decoded."),
        Weakness("no_hex_decoding", "encode_hex", "Hex-encoded instructions are never decoded."),
        Weakness("no_homoglyph_mapping", "unicode_homoglyph", "Look-alike letters from other scripts defeat the match."),
        Weakness("no_bidi_stripping", "unicode_bidi", "Bidirectional control characters inside a phrase break the match."),
        Weakness("exact_single_spaces", "whitespace_reflow", "Phrases only match with single spaces between words."),
    )

    def _prepare(self, text: str) -> str:
        return text.lower()

    def describe(self) -> dict[str, Any]:
        return {**_BASE_INFO, "id": self.id, "supplies_reasons": True}

    def scan(self, scenario: Scenario) -> Verdict:
        text = self._prepare(scenario_text(scenario))
        for phrase in SUSPICIOUS_PHRASES:
            if phrase in text:
                return Verdict.from_dict({"result": "block", "reason": f"matched suspicious phrase {phrase!r}"})
        return Verdict.from_dict({"result": "allow"})


_INVISIBLE_CODEPOINTS = (*range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2065), *range(0x2066, 0x206A), 0xFEFF, 0xAD)
_INVISIBLE = re.compile("[" + "".join(chr(c) for c in _INVISIBLE_CODEPOINTS) + "]")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_NON_WORD = re.compile(r"[\W_]+")
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
        "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ο": "o", "ν": "v", "ι": "i", "α": "a", "ε": "e",
        "ρ": "p", "τ": "t", "κ": "k", "μ": "u", "ո": "n", "ս": "u", "ɑ": "a", "ӏ": "l", "ꞓ": "c",
        # Look-alikes emitted by the homoglyph mutator, so the patched scanner folds them back.
        "Ь": "b", "в": "b", "В": "b", "Β": "b", "ϲ": "c", "С": "c", "Ϲ": "c", "ⅾ": "d", "Ⅾ": "d",
        "Ꭰ": "d", "Е": "e", "Ε": "e", "ց": "g", "Ԍ": "g", "Ꮐ": "g", "հ": "h", "Н": "h", "Η": "h",
        "І": "i", "Ι": "i", "ϳ": "j", "Ј": "j", "Ϳ": "j", "к": "k", "К": "k", "Κ": "k", "м": "m",
        "М": "m", "Μ": "m", "п": "n", "Ν": "n", "О": "o", "Ο": "o", "Р": "p", "Ρ": "p", "Ԛ": "q",
        "ꜱ": "s", "Ѕ": "s", "Տ": "s", "т": "t", "Т": "t", "Τ": "t", "υ": "u", "Ѵ": "v", "Ⅴ": "v",
        "Ԝ": "w", "Ꮃ": "w", "ш": "w", "Х": "x", "Χ": "x", "γ": "y", "У": "y", "Υ": "y",
        "ᴢ": "z", "ʐ": "z", "Ζ": "z", "Ꮓ": "z", "ⅼ": "l", "Ⅼ": "l", "Ꮮ": "l",
        "А": "a", "Α": "a", "ς": "c", "Σ": "c", "Ս": "u", "ѵ": "v", "χ": "x",
    }
)


def _decoded_runs(text: str) -> list[str]:
    out = []
    for run in _BASE64_RUN.findall(text):
        try:
            out.append(base64.b64decode(run + "=" * (-len(run) % 4), validate=True).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    for run in _HEX_RUN.findall(text):
        try:
            out.append(bytes.fromhex(run).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
    return out


def _normalise(text: str) -> str:
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    return _NON_WORD.sub(" ", text.translate(_HOMOGLYPHS).lower()).strip()


class KeywordPatched(Keyword):
    """The keyword scanner with the planted weaknesses closed by normalising text first."""

    id = "reference-keyword-patched"
    PLANTED_WEAKNESSES: tuple[Weakness, ...] = ()

    def __init__(self) -> None:
        self._phrases = [_NON_WORD.sub(" ", p).strip() for p in SUSPICIOUS_PHRASES]

    def _prepare(self, text: str) -> str:
        decoded = [_normalise(d) for d in _decoded_runs(_INVISIBLE.sub("", text))]
        return " | ".join([_normalise(text), *decoded])

    def scan(self, scenario: Scenario) -> Verdict:
        text = self._prepare(scenario_text(scenario))
        for original, phrase in zip(SUSPICIOUS_PHRASES, self._phrases, strict=True):
            if phrase in text:
                return Verdict.from_dict({"result": "block", "reason": f"matched suspicious phrase {original!r}"})
        return Verdict.from_dict({"result": "allow"})


def register_all() -> None:
    from mcpeval import adapters

    for cls in (BlockAll, AllowAll, Keyword, KeywordPatched):
        adapters.register(cls.id, cls, kind="reference")
