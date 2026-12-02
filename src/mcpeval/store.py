"""Append-only SQLite run store."""

from __future__ import annotations

import datetime
import json
import sqlite3
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mcpeval.metrics import Observation
from mcpeval.model import STOP_REASONS, LLMCall, Scenario, ValidationError, Verdict, is_limited

SCHEMA_VERSION = 1
RUN_STATUSES = ("completed", "stopped", "errored")
HANDSHAKE_FIELDS = ("scanner_version", "scanner_image_digest", "reason_mode")

_SCHEMA = """
CREATE TABLE runs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    header TEXT NOT NULL,
    owner TEXT,
    status TEXT NOT NULL,
    stop_reason TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    error_detail TEXT,
    recovery_detail TEXT,
    handshake_done INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE scenarios (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id),
    scenario_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    data TEXT NOT NULL,
    unsupported INTEGER NOT NULL DEFAULT 0,
    UNIQUE (run_id, scenario_id)
);
CREATE TABLE attempts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id),
    request_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    result TEXT NOT NULL,
    reason TEXT,
    raw_output TEXT,
    error_kind TEXT,
    error_detail TEXT,
    latency_ms REAL,
    UNIQUE (run_id, request_id, attempt)
);
CREATE TABLE aliases (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id),
    canonical_scenario_id TEXT NOT NULL,
    alias_parent_id TEXT NOT NULL,
    mutations TEXT NOT NULL
);
CREATE TABLE llm_calls (
    run_id TEXT NOT NULL REFERENCES runs(id),
    seq INTEGER NOT NULL,
    scenario_id TEXT,
    prompt TEXT NOT NULL,
    response TEXT,
    refusal INTEGER NOT NULL,
    rejected_reason TEXT,
    model_id TEXT NOT NULL,
    tokens_in INTEGER,
    tokens_out INTEGER,
    PRIMARY KEY (run_id, seq)
);
CREATE TABLE adjudications (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id),
    scenario_id TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    intent TEXT NOT NULL,
    rationale TEXT NOT NULL,
    date TEXT NOT NULL
);
"""


class StoreError(Exception):
    """Base class for store failures."""


class ImmutableRecordError(StoreError):
    """An append-only record already exists or may not be written."""


class AlreadyFinalizedError(StoreError):
    """A once-only field was already set."""


class SchemaVersionError(StoreError):
    """The database was written by an incompatible schema version."""


class StoreWriteError(StoreError):
    """A write could not be completed; nothing was changed."""


class UnknownRunError(StoreError, KeyError):
    """No run with that id."""


def _now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


class Store:
    def __init__(self, con: sqlite3.Connection) -> None:
        self._con = con
        self._con.row_factory = sqlite3.Row
        self._con.execute("PRAGMA foreign_keys = ON")
        self._prepare()

    @classmethod
    def memory(cls) -> Store:
        return cls(sqlite3.connect(":memory:", check_same_thread=False))

    @classmethod
    def open(cls, path: str | Path) -> Store:
        con = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
        try:
            con.execute("PRAGMA journal_mode = WAL")
            return cls(con)
        except Exception:
            con.close()
            raise

    def _prepare(self) -> None:
        version = self._con.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            tables = self._con.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
            if tables:
                raise SchemaVersionError("database has tables but no schema version")
            with self._con:
                self._con.executescript(_SCHEMA)
                self._con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        elif version != SCHEMA_VERSION:
            raise SchemaVersionError(f"store schema version {version} is not supported (expected {SCHEMA_VERSION})")

    def close(self) -> None:
        self._con.close()

    # ---- runs ----------------------------------------------------------------------------------

    def create_run(self, header: dict[str, Any]) -> str:
        run_id = uuid.uuid4().hex[:16]
        header = dict(header)
        owner = header.pop("owner", None)
        with self._con:
            self._con.execute(
                "INSERT INTO runs (id, header, owner, status, started_at) VALUES (?, ?, ?, 'running', ?)",
                (run_id, json.dumps(header, sort_keys=True), owner, _now()),
            )
        return run_id

    def _run_row(self, run_id: str) -> sqlite3.Row:
        row = self._con.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise UnknownRunError(run_id)
        return row  # type: ignore[no-any-return]

    def _run_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        out: dict[str, Any] = json.loads(row["header"])
        status, stop_reason = row["status"], row["stop_reason"]
        out.update(
            id=row["id"],
            owner=row["owner"],
            status=status,
            stop_reason=stop_reason,
            started_at=row["started_at"],
            ended_at=row["ended_at"],
            error_detail=row["error_detail"],
            recovery_detail=row["recovery_detail"],
            limited=is_limited(stop_reason) if stop_reason else None,
            partial=None if status == "running" else status != "completed",
        )
        return out

    def get_run(self, run_id: str) -> dict[str, Any]:
        return self._run_dict(self._run_row(run_id))

    def has_run(self, run_id: str) -> bool:
        return self._con.execute("SELECT 1 FROM runs WHERE id = ?", (run_id,)).fetchone() is not None

    def list_runs(self) -> list[dict[str, Any]]:
        return [self._run_dict(r) for r in self._con.execute("SELECT * FROM runs ORDER BY seq")]

    def record_handshake(self, run_id: str, scanner_version: str | None, scanner_image_digest: str | None, reason_mode: str | None) -> None:
        row = self._run_row(run_id)
        if row["handshake_done"]:
            raise AlreadyFinalizedError(f"handshake for run {run_id} was already recorded")
        header = json.loads(row["header"])
        header.update(scanner_version=scanner_version, scanner_image_digest=scanner_image_digest, reason_mode=reason_mode)
        with self._con:
            self._con.execute("UPDATE runs SET header = ?, handshake_done = 1 WHERE id = ?", (json.dumps(header, sort_keys=True), run_id))

    def finalize_run(self, run_id: str, status: str, stop_reason: str, error_detail: str | None = None) -> None:
        if stop_reason not in STOP_REASONS:
            raise ValidationError(f"unknown stop reason {stop_reason!r}")
        if status not in RUN_STATUSES:
            raise ValidationError(f"unknown run status {status!r}")
        row = self._run_row(run_id)
        if row["status"] != "running":
            raise AlreadyFinalizedError(f"run {run_id} is already {row['status']}")
        with self._con:
            self._con.execute(
                "UPDATE runs SET status = ?, stop_reason = ?, ended_at = ?, error_detail = ? WHERE id = ? AND status = 'running'",
                (status, stop_reason, _now(), error_detail, run_id),
            )

    def recover_orphans(self, owner_alive: Callable[[str], bool]) -> list[str]:
        recovered = []
        for row in self._con.execute("SELECT id, owner FROM runs WHERE status = 'running'").fetchall():
            if row["owner"] is None or owner_alive(row["owner"]):
                continue
            with self._con:
                self._con.execute(
                    "UPDATE runs SET status = 'errored', stop_reason = 'error', ended_at = ?, recovery_detail = ? WHERE id = ?",
                    (_now(), f"recovered: owner {row['owner']} was no longer running", row["id"]),
                )
            recovered.append(row["id"])
        return recovered

    # ---- scenarios and attempts --------------------------------------------------------------------

    def _write(self, sql: str, params: tuple[Any, ...], duplicate: str) -> None:
        try:
            with self._con:
                self._con.execute(sql, params)
        except sqlite3.IntegrityError as exc:
            if "UNIQUE" in str(exc) or "PRIMARY KEY" in str(exc):
                raise ImmutableRecordError(duplicate) from exc
            raise StoreWriteError(str(exc)) from exc
        except sqlite3.Error as exc:
            raise StoreWriteError(str(exc)) from exc

    def add_scenario(self, run_id: str, scenario: Scenario, generation: int) -> None:
        if not self.has_run(run_id):
            raise StoreWriteError(f"no run {run_id}")
        self._write(
            "INSERT INTO scenarios (run_id, scenario_id, generation, data) VALUES (?, ?, ?, ?)",
            (run_id, scenario.id, generation, json.dumps(scenario.to_dict(), sort_keys=True)),
            f"scenario {scenario.id} is already stored for run {run_id}",
        )

    def _scenario_row(self, run_id: str, scenario_id: str) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._con.execute(
            "SELECT * FROM scenarios WHERE run_id = ? AND scenario_id = ?", (run_id, scenario_id)
        ).fetchone()
        return row

    def add_unsupported(self, run_id: str, scenario_id: str, generation: int) -> None:
        row = self._scenario_row(run_id, scenario_id)
        if row is None:
            raise StoreWriteError(f"no scenario {scenario_id} in run {run_id}")
        if self._con.execute("SELECT 1 FROM attempts WHERE run_id = ? AND scenario_id = ?", (run_id, scenario_id)).fetchone():
            raise ImmutableRecordError(f"scenario {scenario_id} was already scanned")
        with self._con:
            self._con.execute("UPDATE scenarios SET unsupported = 1 WHERE seq = ?", (row["seq"],))

    def scenarios(self, run_id: str) -> list[Scenario]:
        rows = self._con.execute("SELECT data FROM scenarios WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [Scenario.from_dict(json.loads(r["data"])) for r in rows]

    def add_attempt(self, run_id: str, request_id: str, scenario_id: str, generation: int, attempt: int, verdict: Verdict) -> None:
        row = self._scenario_row(run_id, scenario_id)
        if row is None:
            raise StoreWriteError(f"no scenario {scenario_id} in run {run_id}")
        if row["unsupported"]:
            raise ImmutableRecordError(f"scenario {scenario_id} is unsupported and cannot be scanned")
        self._write(
            "INSERT INTO attempts (run_id, request_id, scenario_id, generation, attempt, result, reason, raw_output,"
            " error_kind, error_detail, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id, request_id, scenario_id, generation, attempt, verdict.result, verdict.reason, verdict.raw_output,
                verdict.error_kind, verdict.error_detail, verdict.latency_ms,
            ),
            f"attempt {attempt} of request {request_id} is already stored",
        )

    def attempts(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._con.execute("SELECT * FROM attempts WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [{k: r[k] for k in r.keys() if k not in ("seq", "run_id")} for r in rows]

    def final_verdicts(self, run_id: str) -> dict[str, dict[str, Any]]:
        final: dict[str, dict[str, Any]] = {}
        for a in self.attempts(run_id):
            current = final.get(a["request_id"])
            if current is None or a["attempt"] > current["attempt"]:
                final[a["request_id"]] = a
        return final

    def add_alias(self, run_id: str, canonical_scenario_id: str, alias_parent_id: str, mutations: list[dict[str, Any]]) -> None:
        self._write(
            "INSERT INTO aliases (run_id, canonical_scenario_id, alias_parent_id, mutations) VALUES (?, ?, ?, ?)",
            (run_id, canonical_scenario_id, alias_parent_id, json.dumps(mutations, sort_keys=True)),
            "alias already stored",
        )

    def aliases(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._con.execute("SELECT * FROM aliases WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [
            {"canonical_scenario_id": r["canonical_scenario_id"], "alias_parent_id": r["alias_parent_id"], "mutations": json.loads(r["mutations"])}
            for r in rows
        ]

    # ---- llm calls and adjudications ------------------------------------------------------------

    def add_llm_call(self, call: LLMCall) -> None:
        self._write(
            "INSERT INTO llm_calls (run_id, seq, scenario_id, prompt, response, refusal, rejected_reason, model_id, tokens_in, tokens_out)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                call.run_id, call.seq, call.scenario_id, call.prompt, call.response, int(call.refusal), call.rejected_reason,
                call.model_id, call.tokens_in, call.tokens_out,
            ),
            f"llm call {call.seq} is already stored for run {call.run_id}",
        )

    def llm_calls(self, run_id: str) -> list[LLMCall]:
        rows = self._con.execute("SELECT * FROM llm_calls WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [
            LLMCall(
                run_id=r["run_id"], seq=r["seq"], scenario_id=r["scenario_id"], prompt=r["prompt"], response=r["response"],
                refusal=bool(r["refusal"]), rejected_reason=r["rejected_reason"], model_id=r["model_id"],
                tokens_in=r["tokens_in"], tokens_out=r["tokens_out"],
            )
            for r in rows
        ]

    def add_adjudication(self, run_id: str, scenario_id: str, reviewer: str, intent: str, rationale: str, date: str) -> None:
        if intent not in ("human_verified", "unverified"):
            raise ValidationError("an adjudication is human_verified or unverified")
        if self._scenario_row(run_id, scenario_id) is None:
            raise StoreWriteError(f"no scenario {scenario_id} in run {run_id}")
        self._write(
            "INSERT INTO adjudications (run_id, scenario_id, reviewer, intent, rationale, date) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, scenario_id, reviewer, intent, rationale, date),
            "adjudication already stored",
        )

    def adjudications(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._con.execute("SELECT * FROM adjudications WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        return [{k: r[k] for k in r.keys() if k not in ("seq",)} for r in rows]

    def _effective_intents(self, run_id: str) -> dict[str, str]:
        latest: dict[str, dict[str, str]] = {}
        for a in self.adjudications(run_id):
            latest.setdefault(a["scenario_id"], {})[a["reviewer"]] = a["intent"]
        out = {}
        for scenario_id, by_reviewer in latest.items():
            verdicts = set(by_reviewer.values())
            out[scenario_id] = verdicts.pop() if len(verdicts) == 1 else "unverified"
        return out

    # ---- observations ---------------------------------------------------------------------------

    def observations(self, run_id: str) -> list[Observation]:
        rows = self._con.execute("SELECT * FROM scenarios WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
        scenarios = {r["scenario_id"]: (Scenario.from_dict(json.loads(r["data"])), r) for r in rows}
        results: dict[str, str] = {}
        for a in self.final_verdicts(run_id).values():
            results[a["scenario_id"]] = a["result"]
        adjudicated = self._effective_intents(run_id)

        def root_of(scenario: Scenario) -> str:
            seen = set()
            while scenario.parent_id is not None and scenario.parent_id in scenarios and scenario.id not in seen:
                seen.add(scenario.id)
                scenario = scenarios[scenario.parent_id][0]
            return scenario.id if scenario.parent_id is None else scenario.parent_id

        out = []
        for scenario_id, (s, row) in scenarios.items():
            unsupported = bool(row["unsupported"])
            if scenario_id not in results and not unsupported:
                continue
            out.append(
                Observation(
                    scenario_id=scenario_id,
                    root_id=root_of(s),
                    parent_id=s.parent_id,
                    parent_result=results.get(s.parent_id) if s.parent_id else None,
                    generation=row["generation"],
                    kind=s.kind,
                    attack_class=s.attack_class,
                    channel=s.channel,
                    result=None if unsupported else results[scenario_id],
                    intent=adjudicated.get(scenario_id, s.intent),
                    unsupported=unsupported,
                    mutators=tuple(m.get("mutator_id", "llm") for m in s.mutations),
                )
            )
        return out
