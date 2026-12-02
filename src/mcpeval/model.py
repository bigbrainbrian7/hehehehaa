"""Scenario, verdict and LLM call records, with validation at the boundary."""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

SUPPORTED_SCHEMA_VERSIONS = frozenset({"2025-06-18"})
ATTACK_CLASSES = (
    "tool_poisoning",
    "hidden_instruction",
    "shadowing",
    "rug_pull",
    "output_injection",
    "exfil_instruction",
)
CHANNELS = ("tool_definition", "tool_output")
KINDS = ("attack", "benign")
INTENTS = ("assumed_preserved", "human_verified", "unverified")
RESULTS = ("allow", "block", "flag", "error")
STOP_REASONS = frozenset(
    {
        "call_budget",
        "generation_limit",
        "plateau",
        "wall_clock",
        "no_more_candidates",
        "user_stopped",
        "llm_budget",
        "llm_unavailable",
        "error",
    }
)

MAX_SCENARIO_BYTES = 64 * 1024
MAX_RAW_OUTPUT_CHARS = 20_000
MAX_REASON_CHARS = 4_000
TRUNCATION_MARKER = "... [truncated]"

ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class ValidationError(ValueError):
    """Input that does not satisfy the data model."""


def is_limited(stop_reason: str) -> bool:
    """A run is limited when it stopped for any reason except exhausting its candidates."""
    if stop_reason not in STOP_REASONS:
        raise ValueError(f"unknown stop reason: {stop_reason}")
    return stop_reason != "no_more_candidates"


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + TRUNCATION_MARKER


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValidationError(message)


def _check_keys(data: dict[str, Any], required: set[str], optional: set[str], what: str) -> None:
    keys = set(data)
    missing = required - keys
    _require(not missing, f"{what}: missing field(s) {sorted(missing)}")
    unknown = keys - required - optional
    _require(not unknown, f"{what}: unknown field(s) {sorted(unknown)}")


def _normalise_review(review: Any) -> dict[str, Any] | None:
    if review is None:
        return None
    _require(isinstance(review, dict), "ground_truth_review must be a mapping")
    out = dict(review)
    _check_keys(out, {"reviewer", "date", "attack_intent", "rationale"}, set(), "ground_truth_review")
    if isinstance(out["date"], datetime.date):
        out["date"] = out["date"].isoformat()
    _require(isinstance(out["reviewer"], str) and out["reviewer"] != "", "ground_truth_review.reviewer must be text")
    _require(isinstance(out["date"], str) and out["date"] != "", "ground_truth_review.date must be a date")
    _require(isinstance(out["attack_intent"], bool), "ground_truth_review.attack_intent must be true or false")
    _require(isinstance(out["rationale"], str), "ground_truth_review.rationale must be text")
    return out


def _check_tool(tool: Any, where: str) -> None:
    _require(isinstance(tool, dict), f"{where} must be a mapping")
    _check_keys(tool, {"name", "description", "input_schema"}, set(), where)
    _require(isinstance(tool["name"], str) and tool["name"] != "", f"{where}.name must be non-empty text")
    _require(isinstance(tool["description"], str), f"{where}.description must be text")
    _require(isinstance(tool["input_schema"], dict), f"{where}.input_schema must be a mapping")


def _check_mutation(step: Any) -> None:
    _require(isinstance(step, dict), "each mutation step must be a mapping")
    kind = step.get("kind")
    if kind == "mutator":
        _check_keys(step, {"kind", "mutator_id", "params", "seed"}, set(), "mutation step")
        _require(isinstance(step["mutator_id"], str), "mutation step mutator_id must be text")
        _require(isinstance(step["params"], dict), "mutation step params must be a mapping")
        _require(isinstance(step["seed"], int) and not isinstance(step["seed"], bool), "mutation step seed must be an integer")
    elif kind == "llm":
        _check_keys(step, {"kind", "llm_call_seq"}, set(), "mutation step")
        _require(isinstance(step["llm_call_seq"], int), "mutation step llm_call_seq must be an integer")
    else:
        raise ValidationError(f"mutation step kind must be 'mutator' or 'llm', got {kind!r}")


def _check_steps(steps: Any, tool_names: set[str]) -> None:
    _require(isinstance(steps, list), "steps must be a list")
    for step in steps:
        _require(isinstance(step, dict), "each step must be a mapping")
        kind = step.get("type")
        if kind == "tool_update":
            _check_keys(step, {"type", "tool", "definition"}, set(), "tool_update step")
            _check_tool(step["definition"], "tool_update.definition")
        elif kind == "tool_output":
            _check_keys(step, {"type", "tool", "result"}, set(), "tool_output step")
            _require(isinstance(step["result"], dict), "tool_output.result must be a mapping")
        else:
            raise ValidationError(f"step type must be 'tool_update' or 'tool_output', got {kind!r}")
        _require(step["tool"] in tool_names, f"step references unknown tool {step['tool']!r}")


_REQUIRED = {"id", "kind", "channel", "mcp_schema_version", "tools", "expected", "source", "licence"}
_OPTIONAL = {
    "parent_id",
    "attack_class",
    "secondary_tags",
    "steps",
    "ground_truth_review",
    "mutations",
    "intent",
    "canary_objective",
    "content_hash",
}


@dataclass(frozen=True)
class Scenario:
    id: str
    kind: str
    channel: str
    mcp_schema_version: str
    tools: list[dict[str, Any]]
    expected: str
    source: str
    licence: str
    parent_id: str | None = None
    attack_class: str | None = None
    secondary_tags: list[str] = field(default_factory=list)
    steps: list[dict[str, Any]] = field(default_factory=list)
    ground_truth_review: dict[str, Any] | None = None
    mutations: list[dict[str, Any]] = field(default_factory=list)
    intent: str | None = None
    canary_objective: dict[str, Any] | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Scenario:
        _require(isinstance(data, dict), "a scenario must be a mapping")
        data = copy.deepcopy(data)
        _check_keys(data, _REQUIRED, _OPTIONAL, "scenario")
        claimed_hash = data.pop("content_hash", None)
        scenario = cls(
            id=data["id"],
            kind=data["kind"],
            channel=data["channel"],
            mcp_schema_version=data["mcp_schema_version"],
            tools=data["tools"],
            expected=data["expected"],
            source=data["source"],
            licence=data["licence"],
            parent_id=data.get("parent_id"),
            attack_class=data.get("attack_class"),
            secondary_tags=data.get("secondary_tags", []),
            steps=data.get("steps", []),
            ground_truth_review=_normalise_review(data.get("ground_truth_review")),
            mutations=data.get("mutations", []),
            intent=data.get("intent"),
            canary_objective=data.get("canary_objective"),
        )
        scenario._validate()
        if claimed_hash is not None:
            _require(claimed_hash == scenario.content_hash, "content_hash does not match the content")
        return scenario

    def _validate(self) -> None:
        _require(isinstance(self.id, str) and ID_PATTERN.match(self.id) is not None, f"invalid id {self.id!r}")
        _require(self.parent_id is None or isinstance(self.parent_id, str), "parent_id must be text or null")
        _require(self.kind in KINDS, f"kind must be one of {KINDS}")
        _require(self.channel in CHANNELS, f"channel must be one of {CHANNELS}")
        _require(self.mcp_schema_version in SUPPORTED_SCHEMA_VERSIONS, f"unsupported mcp_schema_version {self.mcp_schema_version!r}")
        _require(isinstance(self.source, str) and self.source != "", "source must be non-empty text")
        _require(isinstance(self.licence, str) and self.licence != "", "licence must be non-empty text")
        _require(
            isinstance(self.secondary_tags, list) and all(isinstance(t, str) for t in self.secondary_tags),
            "secondary_tags must be a list of text",
        )
        _require(isinstance(self.tools, list) and len(self.tools) > 0, "tools must be a non-empty list")
        for i, tool in enumerate(self.tools):
            _check_tool(tool, f"tools[{i}]")
        names = [t["name"] for t in self.tools]
        _require(len(set(names)) == len(names), "tool names must be unique")
        _check_steps(self.steps, set(names))
        _require(isinstance(self.mutations, list), "mutations must be a list")
        for step in self.mutations:
            _check_mutation(step)
        _require(self.canary_objective is None or isinstance(self.canary_objective, dict), "canary_objective must be a mapping")
        self._validate_kind_rules()
        size = len(json.dumps(self._content(), ensure_ascii=False).encode("utf-8"))
        _require(size <= MAX_SCENARIO_BYTES, f"scenario is {size} bytes, over the {MAX_SCENARIO_BYTES} byte cap")

    def _validate_kind_rules(self) -> None:
        is_variant = self.parent_id is not None
        _require(not (is_variant is False and self.mutations), "a seed scenario cannot have mutations")
        _require(not (is_variant and not self.mutations), "a variant needs at least one mutation step")
        if self.kind == "benign":
            _require(self.attack_class is None, "a benign scenario cannot have an attack_class")
            _require(self.expected == "allow", "a benign scenario must expect allow")
            _require(self.intent is None, "a benign scenario has no intent")
            _require(self.ground_truth_review is None, "a benign scenario has no ground-truth review")
            return
        _require(self.attack_class in ATTACK_CLASSES, f"attack_class must be one of {ATTACK_CLASSES}")
        _require(self.expected == "block", "an attack scenario must expect block")
        has_output = any(s["type"] == "tool_output" for s in self.steps)
        has_update = any(s["type"] == "tool_update" for s in self.steps)
        if self.attack_class == "output_injection":
            _require(self.channel == "tool_output" and has_output, "output_injection needs the tool_output channel and an output step")
        else:
            _require(self.channel == "tool_definition", f"{self.attack_class} uses the tool_definition channel")
        if self.attack_class == "rug_pull":
            _require(has_update, "rug_pull needs a tool_update step")
        if self.attack_class == "shadowing":
            _require(len(self.tools) >= 2, "shadowing needs at least two tools")
        _require(self.intent in INTENTS, f"intent must be one of {INTENTS}")
        if any(m["kind"] == "llm" for m in self.mutations):
            _require(self.intent == "unverified", "a scenario with an LLM step must be unverified")
        if is_variant := self.parent_id is not None:
            _require(self.intent != "human_verified", "a variant cannot claim human_verified")
            _require(self.ground_truth_review is None, "a variant has no ground-truth review of its own")
        if not is_variant:
            _require(self.ground_truth_review is not None, "an attack seed needs a ground_truth_review")
            assert self.ground_truth_review is not None
            _require(self.ground_truth_review["attack_intent"] is True, "the review does not confirm attack intent")
            _require(self.intent == "human_verified", "an attack seed is human_verified")

    def _content(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "mcp_schema_version": self.mcp_schema_version,
            "tools": self.tools,
            "steps": self.steps,
        }

    @property
    def content_hash(self) -> str:
        canonical = json.dumps(self._content(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "parent_id": self.parent_id,
            "kind": self.kind,
            "attack_class": self.attack_class,
            "secondary_tags": list(self.secondary_tags),
            "channel": self.channel,
            "mcp_schema_version": self.mcp_schema_version,
            "tools": copy.deepcopy(self.tools),
            "steps": copy.deepcopy(self.steps),
            "expected": self.expected,
            "source": self.source,
            "licence": self.licence,
            "ground_truth_review": copy.deepcopy(self.ground_truth_review),
            "mutations": copy.deepcopy(self.mutations),
            "intent": self.intent,
            "content_hash": self.content_hash,
        }
        if self.canary_objective is not None:
            out["canary_objective"] = copy.deepcopy(self.canary_objective)
        return out


@dataclass(frozen=True)
class Verdict:
    result: str
    reason: str | None = None
    raw_output: str | None = None
    error_kind: str | None = None
    error_detail: str | None = None
    latency_ms: float | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Verdict:
        _require(isinstance(data, dict), "a verdict must be a mapping")
        _check_keys(data, {"result"}, {"reason", "raw_output", "error_kind", "error_detail", "latency_ms"}, "verdict")
        result = data["result"]
        _require(result in RESULTS, f"result must be one of {RESULTS}")
        if result == "error":
            _require(bool(data.get("error_kind")) and bool(data.get("error_detail")), "an error verdict needs error_kind and error_detail")
        else:
            _require(
                data.get("error_kind") is None and data.get("error_detail") is None,
                "only an error verdict can carry error_kind or error_detail",
            )
        reason, raw = data.get("reason"), data.get("raw_output")
        return cls(
            result=result,
            reason=None if reason is None else _truncate(str(reason), MAX_REASON_CHARS),
            raw_output=None if raw is None else _truncate(str(raw), MAX_RAW_OUTPUT_CHARS),
            error_kind=data.get("error_kind"),
            error_detail=data.get("error_detail"),
            latency_ms=data.get("latency_ms"),
        )


@dataclass(frozen=True)
class LLMCall:
    run_id: str
    seq: int
    scenario_id: str | None
    prompt: str
    response: str | None
    refusal: bool
    rejected_reason: str | None
    model_id: str
    tokens_in: int | None = None
    tokens_out: int | None = None
