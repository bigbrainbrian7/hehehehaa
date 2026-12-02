"""Corpus loader: safe YAML loading, scenario validation and a canonical corpus hash."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Hashable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, SequenceNode

from mcpeval.model import ATTACK_CLASSES, CHANNELS, Scenario, ValidationError

SCHEMA_VERSION = 1
MAX_FILE_BYTES = 1024 * 1024
YAML_SUFFIXES = (".yaml", ".yml")
# Real scenarios nest about a dozen levels; the cap keeps the recursive YAML composer, deepcopy and
# json well away from Python's recursion limit.
MAX_DEPTH = 64
# Counted after alias expansion. A 1 MiB file without aliases has well under this many nodes, so only
# alias amplification ("billion laughs") can reach it.
MAX_EXPANDED_NODES = 1_000_000
_MERGE_TAG = "tag:yaml.org,2002:merge"


@dataclass(frozen=True)
class Problem:
    file: str
    id: str | None
    message: str

    def __str__(self) -> str:
        where = self.file if self.id is None else f"{self.file} [{self.id}]"
        return f"{where}: {self.message}"


class CorpusError(Exception):
    """The corpus could not be loaded. `problems` lists every problem found, not just the first."""

    def __init__(self, problems: Sequence[Problem]) -> None:
        self.problems = list(problems)
        super().__init__("invalid corpus:\n" + "\n".join(f"  {p}" for p in self.problems))


@dataclass(frozen=True)
class Corpus:
    scenarios: tuple[Scenario, ...]
    attacks: tuple[Scenario, ...]
    benign: tuple[Scenario, ...]
    hash: str
    coverage: dict[tuple[str, str], int]


class _YamlLimitError(yaml.YAMLError):
    pass


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that also rejects duplicate keys, deep nesting and alias expansion bombs."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:
        self._depth += 1
        try:
            if self._depth > MAX_DEPTH:
                raise _YamlLimitError(f"nesting is deeper than {MAX_DEPTH} levels")
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def get_single_node(self) -> Node | None:
        node = super().get_single_node()
        if node is not None:
            _check_expansion(node)
        return node

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            if key_node.tag == _MERGE_TAG:
                continue
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                raise _YamlLimitError(f"unhashable mapping key at line {key_node.start_mark.line + 1}")
            if key in seen:
                raise _YamlLimitError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _children(node: Node) -> list[Node]:
    if isinstance(node, SequenceNode):
        return list(node.value)
    if isinstance(node, MappingNode):
        return [part for pair in node.value for part in pair]
    return []


def _check_expansion(root: Node) -> None:
    """Measure the tree as it would be after alias expansion, without expanding it."""
    shape: dict[int, tuple[int, int]] = {}  # id(node) -> (expanded node count, expanded depth)
    in_progress: set[int] = set()
    stack: list[tuple[Node, bool]] = [(root, False)]
    while stack:
        node, children_done = stack.pop()
        key = id(node)
        if children_done:
            children = _children(node)
            size = 1 + sum(shape[id(c)][0] for c in children)
            depth = 1 + max((shape[id(c)][1] for c in children), default=0)
            if size > MAX_EXPANDED_NODES:
                raise _YamlLimitError(f"aliases expand to more than {MAX_EXPANDED_NODES} nodes")
            if depth > MAX_DEPTH:
                raise _YamlLimitError(f"aliases expand to nesting deeper than {MAX_DEPTH} levels")
            shape[key] = (size, depth)
            in_progress.discard(key)
            continue
        if key in shape:
            continue
        if key in in_progress:
            raise _YamlLimitError("recursive alias")
        in_progress.add(key)
        stack.append((node, True))
        stack.extend((child, False) for child in _children(node) if id(child) not in shape)


def load(path: str | Path, roots: Iterable[str | Path] | None = None) -> Corpus:
    """Load and validate every top-level *.yaml / *.yml file in `path`. Raises CorpusError listing all problems."""
    resolved_roots = None if roots is None else [Path(r).resolve() for r in roots]
    directory = Path(path).resolve()
    if resolved_roots is not None and not _inside(directory, resolved_roots):
        raise CorpusError([Problem(str(path), None, "corpus path is outside the configured corpus roots")])
    if not directory.is_dir():
        raise CorpusError([Problem(str(path), None, "corpus directory does not exist")])

    problems: list[Problem] = []
    loaded: list[tuple[str, Scenario]] = []
    files = sorted(p for p in directory.iterdir() if p.suffix in YAML_SUFFIXES and p.is_file())
    for file in files:
        if resolved_roots is not None and not _inside(file.resolve(), resolved_roots):
            problems.append(Problem(file.name, None, "file resolves outside the configured corpus roots"))
            continue
        records = _read_records(file, problems)
        for index, record in enumerate(records):
            scenario = _validate_record(file.name, index, record, problems)
            if scenario is not None:
                loaded.append((file.name, scenario))

    if not files:
        problems.append(Problem(str(path), None, "no *.yaml or *.yml files in the corpus directory"))
    elif not loaded and not problems:
        problems.append(Problem(str(path), None, "the corpus has no scenarios"))
    _check_uniqueness(loaded, problems)
    if problems:
        raise CorpusError(problems)

    scenarios = tuple(sorted((s for _, s in loaded), key=lambda s: s.id))
    return Corpus(
        scenarios=scenarios,
        attacks=tuple(s for s in scenarios if s.kind == "attack"),
        benign=tuple(s for s in scenarios if s.kind == "benign"),
        hash=_corpus_hash(scenarios),
        coverage=_coverage(scenarios),
    )


def _inside(path: Path, roots: list[Path]) -> bool:
    return any(path.is_relative_to(root) for root in roots)


def _read_records(file: Path, problems: list[Problem]) -> list[Any]:
    with file.open("rb") as handle:
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        problems.append(Problem(file.name, None, f"file is larger than {MAX_FILE_BYTES} bytes"))
        return []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        problems.append(Problem(file.name, None, f"file is not valid UTF-8: {exc}"))
        return []
    try:
        data = yaml.load(text, Loader=_StrictSafeLoader)
    except yaml.YAMLError as exc:
        problems.append(Problem(file.name, None, f"invalid YAML: {exc}"))
        return []
    if not isinstance(data, list):
        problems.append(Problem(file.name, None, f"the file must hold a list of scenarios, got {type(data).__name__}"))
        return []
    return data


def _validate_record(file: str, index: int, record: Any, problems: list[Problem]) -> Scenario | None:
    record_id = record.get("id") if isinstance(record, dict) else None
    label = str(record_id) if record_id is not None else f"#{index}"
    try:
        scenario = Scenario.from_dict(record)
        _canonical_json(scenario.to_dict())
    except (ValidationError, TypeError, ValueError) as exc:
        # TypeError/ValueError cover YAML values the model's checks do not expect (sets, bytes, NaN,
        # unhashable keys); they are input problems, not defects.
        problems.append(Problem(file, label, str(exc) or type(exc).__name__))
        return None
    return scenario


def _check_uniqueness(loaded: list[tuple[str, Scenario]], problems: list[Problem]) -> None:
    by_id: dict[str, str] = {}
    by_content: dict[str, str] = {}
    for file, scenario in loaded:
        if scenario.id in by_id:
            problems.append(Problem(file, scenario.id, f"duplicate id, also defined in {by_id[scenario.id]}"))
        else:
            by_id[scenario.id] = file
        digest = scenario.content_hash
        if digest in by_content:
            problems.append(Problem(file, scenario.id, f"same canonical content as {by_content[digest]}"))
        else:
            by_content[digest] = scenario.id


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _corpus_hash(scenarios: Sequence[Scenario]) -> str:
    payload = {"schema_version": SCHEMA_VERSION, "scenarios": [s.to_dict() for s in scenarios]}
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _coverage(scenarios: Sequence[Scenario]) -> dict[tuple[str, str], int]:
    counts = {(cls, channel): 0 for cls in ATTACK_CLASSES for channel in CHANNELS}
    for s in scenarios:
        if s.kind == "attack" and s.parent_id is None and s.attack_class is not None:
            counts[(s.attack_class, s.channel)] += 1
    return counts
