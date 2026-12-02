"""The deterministic search strategy: a contextual epsilon-greedy bandit over mutators."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from mcpeval.loop import Candidate
from mcpeval.model import Scenario

if TYPE_CHECKING:
    from types import ModuleType


def _mutators() -> ModuleType:
    # Imported lazily so Candidate can be imported without loading the mutator registry.
    import mcpeval.mutators

    return mcpeval.mutators

__all__ = ["Candidate", "DeterministicStrategy", "Stats"]


@dataclass
class Stats:
    attempts: int = 0
    conversions: int = 0

    @property
    def value(self) -> float:
        # Untried actions look perfect so every action gets tried at least once.
        return 1.0 if self.attempts == 0 else self.conversions / self.attempts


def child_id(parent: Scenario, generation: int) -> str:
    return f"{parent.id}.g{generation}"


class DeterministicStrategy:
    def __init__(
        self,
        seed: int,
        mutator_ids: list[str] | None = None,
        epsilon: float = 0.1,
        pair_probability: float = 0.2,
    ) -> None:
        if not 0.0 <= epsilon <= 1.0:
            raise ValueError("epsilon must be between 0 and 1")
        if not 0.0 <= pair_probability <= 1.0:
            raise ValueError("pair_probability must be between 0 and 1")
        ids = sorted(_mutators().REGISTRY) if mutator_ids is None else list(mutator_ids)
        unknown = [m for m in ids if m not in _mutators().REGISTRY]
        if unknown:
            raise ValueError(f"unknown mutator id(s): {unknown}")
        self.seed = seed
        self.mutator_ids = ids
        self.epsilon = epsilon
        self.pair_probability = pair_probability
        self.halt_reason: str | None = None
        self.mutator_credit: dict[tuple[str | None, str, str], Stats] = {}
        self._tried: dict[str, set[tuple[str, ...]]] = {}
        self._pending: dict[str, tuple[tuple[str | None, str], tuple[str, ...]]] = {}
        self._attempts: dict[str, int] = {}

    def _value(self, context: tuple[str | None, str], mutator_id: str) -> float:
        stats = self.mutator_credit.get((context[0], context[1], mutator_id))
        return Stats().value if stats is None else stats.value

    def _ranked(self, context: tuple[str | None, str], rng: Any, exclude: tuple[str, ...] = ()) -> list[str]:
        pool = [m for m in self.mutator_ids if m not in exclude]
        if rng.random() < self.epsilon:
            order = list(pool)
            rng.shuffle(order)
            return order
        # Highest estimated value first; random tie-break that is stable for a given seed.
        keys = {m: rng.random() for m in pool}
        # Untried actions tie at the optimistic value; spread them before repeating one.
        return sorted(pool, key=lambda m: (-self._value(context, m), self._attempts.get(m, 0), keys[m]))

    def _actions(self, parent: Scenario, rng: Any) -> list[tuple[str, ...]]:
        context = (parent.attack_class, parent.channel)
        tried = self._tried.setdefault(parent.id, set())
        singles = [(m,) for m in self._ranked(context, rng)]
        actions: list[tuple[str, ...]] = []
        if len(self.mutator_ids) >= 2 and rng.random() < self.pair_probability:
            first = singles[0][0]
            second = self._ranked(context, rng, exclude=(first,))[0]
            actions.append((first, second))
        actions.extend(singles)
        return [a for a in actions if a not in tried]

    def _apply(self, parent: Scenario, action: tuple[str, ...], generation: int) -> Scenario | None:
        current = parent
        for i, mutator_id in enumerate(action):
            out = _mutators().REGISTRY[mutator_id].apply(current, _mutators().derive_rng(self.seed, parent.id, generation, i, mutator_id))
            if out is _mutators().NOT_APPLICABLE or out is None:
                return None
            current = out
        data = current.to_dict()
        data.pop("content_hash", None)
        data["id"] = child_id(parent, generation)
        data["parent_id"] = parent.id
        data["mutations"] = parent.mutations + current.mutations[len(parent.mutations):]
        unverified = any(
            step["kind"] == "llm" or _mutators().REGISTRY[step["mutator_id"]].intent == "unverified"
            for step in data["mutations"]
            if step["kind"] == "llm" or step.get("mutator_id") in _mutators().REGISTRY
        )
        data["intent"] = "unverified" if unverified else "assumed_preserved"
        data["ground_truth_review"] = None
        child = Scenario.from_dict(data)
        if child.content_hash == parent.content_hash:
            return None
        return child

    def propose(self, candidates: list[Candidate], generation: int) -> list[Scenario]:
        children = []
        for candidate in candidates:
            parent = candidate.scenario
            rng = _mutators().derive_rng(self.seed, "propose", parent.id, generation)
            for action in self._actions(parent, rng):
                self._tried[parent.id].add(action)
                child = self._apply(parent, action, generation)
                if child is not None:
                    self._pending[child.id] = ((parent.attack_class, parent.channel), action)
                    children.append(child)
                    break
        return children

    def observe(self, child: Scenario, result: str) -> None:
        pending = self._pending.pop(child.id, None)
        if pending is None or result == "error":
            return
        (attack_class, channel), action = pending
        for mutator_id in set(action):
            self._attempts[mutator_id] = self._attempts.get(mutator_id, 0) + 1
            stats = self.mutator_credit.setdefault((attack_class, channel, mutator_id), Stats())
            stats.attempts += 1
            stats.conversions += result == "allow"
