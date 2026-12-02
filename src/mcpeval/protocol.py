"""Line protocol between the host and the in-container runner (T14).

Newline-delimited UTF-8 JSON over stdio. Every message carries exactly ``type``,
``seq`` and ``protocol_version``. ``seq`` numbers a host request and the runner's
reply echoes it, so a reply is correlated by both sequence and request id.

The host sends ``hello``, ``scan`` and ``shutdown``. The runner replies with
``ready`` (to ``hello``), ``verdict`` (to ``scan``) and fatal ``error``.
"""

from __future__ import annotations

import json
from typing import Any, BinaryIO

from mcpeval.model import Scenario, ValidationError, Verdict

PROTOCOL_VERSION = "mcpeval-runner/1"
MAX_MESSAGE_BYTES = 131_072

HOST_MESSAGE_TYPES = frozenset({"hello", "scan", "shutdown"})
RUNNER_MESSAGE_TYPES = frozenset({"ready", "verdict", "error"})

# Retryable scanner faults: the run may retry the scan when budget allows.
RETRYABLE_ERROR_KINDS = frozenset({"adapter_exception", "scanner_timeout", "scanner_garbage"})
# Fatal runner/protocol faults: the channel is dead and the run must stop.
FATAL_ERROR_KINDS = frozenset({"protocol_error", "runner_exit", "runner_timeout"})
ERROR_KINDS = RETRYABLE_ERROR_KINDS | FATAL_ERROR_KINDS

_ENVELOPE = frozenset({"type", "seq", "protocol_version"})
_SCHEMAS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "hello": (frozenset({"run_id"}), frozenset()),
    "scan": (frozenset({"request_id", "scenario"}), frozenset()),
    "shutdown": (frozenset(), frozenset()),
    "ready": (frozenset({"describe", "image_digest", "runner_version", "adapter_version"}), frozenset()),
    "verdict": (frozenset({"request_id", "verdict"}), frozenset()),
    "error": (frozenset({"error_kind", "error_detail", "fatal"}), frozenset()),
}

# Every adapter declares these before it is asked to scan anything.
DESCRIBE_REQUIRED = frozenset(
    {
        "version",
        "channels",
        "multi_tool",
        "multi_step",
        "state_reset",
        "live_server",
        "supplies_reasons",
        "adapter_version",
        "timeout_s",
    }
)
_DESCRIBE_BOOLS = ("multi_tool", "multi_step", "state_reset", "live_server", "supplies_reasons")


class ProtocolError(ValueError):
    """A message or exchange violated the line protocol."""

    def __init__(self, detail: str, *, seq: int | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.seq = seq


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require(condition: bool, message: str, *, seq: int | None = None) -> None:
    if not condition:
        raise ProtocolError(message, seq=seq)


def is_retryable_error_kind(error_kind: str | None) -> bool:
    return error_kind in RETRYABLE_ERROR_KINDS


def is_fatal_error_kind(error_kind: str | None) -> bool:
    return error_kind in FATAL_ERROR_KINDS


def _validate_describe(describe: Any, *, seq: int) -> None:
    _require(isinstance(describe, dict), "ready.describe must be a mapping", seq=seq)
    missing = DESCRIBE_REQUIRED - set(describe)
    _require(not missing, f"ready.describe is missing field(s) {sorted(missing)}", seq=seq)
    _require(isinstance(describe["version"], str) and describe["version"] != "", "ready.describe.version must be non-empty text", seq=seq)
    _require(
        isinstance(describe["adapter_version"], str) and describe["adapter_version"] != "",
        "ready.describe.adapter_version must be non-empty text",
        seq=seq,
    )
    channels = describe["channels"]
    _require(
        isinstance(channels, list) and all(isinstance(channel, str) for channel in channels),
        "ready.describe.channels must be a list of text",
        seq=seq,
    )
    for key in _DESCRIBE_BOOLS:
        _require(isinstance(describe[key], bool), f"ready.describe.{key} must be true or false", seq=seq)
    timeout = describe["timeout_s"]
    _require(
        isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and timeout > 0,
        "ready.describe.timeout_s must be a positive number",
        seq=seq,
    )


def _validate_verdict_payload(payload: Any, *, seq: int) -> Verdict:
    try:
        verdict = Verdict.from_dict(payload)
    except ValidationError as exc:
        raise ProtocolError(f"invalid verdict: {exc}", seq=seq) from exc
    if verdict.result == "error":
        _require(
            verdict.error_kind in RETRYABLE_ERROR_KINDS,
            f"verdict error_kind must be one of {sorted(RETRYABLE_ERROR_KINDS)}",
            seq=seq,
        )
    return verdict


def validate_message(message: Any) -> dict[str, Any]:
    """Return a validated message or raise :class:`ProtocolError`.

    Keys are strict: only the envelope plus the fields of that message type are
    accepted. ``seq`` is a non-negative integer; the runner's reply echoes the
    host request's ``seq``.
    """
    _require(isinstance(message, dict), "a message must be a JSON object")
    assert isinstance(message, dict)
    seq = message.get("seq")
    seq_hint = seq if isinstance(seq, int) and not isinstance(seq, bool) and seq >= 0 else None
    message_type = message.get("type")
    _require(isinstance(message_type, str) and message_type in _SCHEMAS, f"unknown message type {message_type!r}", seq=seq_hint)
    assert isinstance(message_type, str)
    required, optional = _SCHEMAS[message_type]
    keys = set(message)
    missing = (_ENVELOPE | required) - keys
    unknown = keys - _ENVELOPE - required - optional
    _require(not missing, f"{message_type}: missing field(s) {sorted(missing)}", seq=seq_hint)
    _require(not unknown, f"{message_type}: unknown field(s) {sorted(unknown)}", seq=seq_hint)
    _require(
        message["protocol_version"] == PROTOCOL_VERSION,
        f"protocol_version must be {PROTOCOL_VERSION!r}, got {message['protocol_version']!r}",
        seq=seq_hint,
    )
    _require(_is_int(message["seq"]) and message["seq"] >= 0, "seq must be a non-negative integer", seq=seq_hint)
    seq = message["seq"]

    if message_type == "hello":
        _require(isinstance(message["run_id"], str) and message["run_id"] != "", "hello.run_id must be non-empty text", seq=seq)
    elif message_type == "scan":
        _require(
            isinstance(message["request_id"], str) and message["request_id"] != "",
            "scan.request_id must be non-empty text",
            seq=seq,
        )
        _require(isinstance(message["scenario"], dict), "scan.scenario must be a mapping", seq=seq)
        try:
            Scenario.from_dict(message["scenario"])
        except ValidationError as exc:
            raise ProtocolError(f"invalid scan scenario: {exc}", seq=seq) from exc
    elif message_type == "ready":
        _validate_describe(message["describe"], seq=seq)
        for key in ("image_digest", "runner_version", "adapter_version"):
            _require(
                isinstance(message[key], str) and message[key] != "",
                f"ready.{key} must be non-empty text",
                seq=seq,
            )
    elif message_type == "verdict":
        _require(
            isinstance(message["request_id"], str) and message["request_id"] != "",
            "verdict.request_id must be non-empty text",
            seq=seq,
        )
        _validate_verdict_payload(message["verdict"], seq=seq)
    elif message_type == "error":
        kind = message["error_kind"]
        _require(kind in ERROR_KINDS, f"error.error_kind must be one of {sorted(ERROR_KINDS)}", seq=seq)
        _require(isinstance(message["error_detail"], str) and message["error_detail"] != "", "error.error_detail must be non-empty text", seq=seq)
        _require(isinstance(message["fatal"], bool), "error.fatal must be true or false", seq=seq)
        _require(message["fatal"] == (kind in FATAL_ERROR_KINDS), "error.fatal must match the error kind", seq=seq)

    return dict(message)


def encode_message(message: dict[str, Any]) -> bytes:
    """Validate and encode one message as a newline-terminated UTF-8 line."""
    validate_message(message)
    payload = json.dumps(message, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    line = payload + b"\n"
    _require(
        len(line) <= MAX_MESSAGE_BYTES,
        f"message is {len(line)} bytes, over the {MAX_MESSAGE_BYTES} byte cap",
    )
    return line


def decode_message(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Decode and validate one message, including its terminating newline."""
    _require(isinstance(data, (bytes, bytearray, memoryview)), "an encoded message must be bytes")
    raw = bytes(data)
    _require(
        len(raw) <= MAX_MESSAGE_BYTES,
        f"message is {len(raw)} bytes, over the {MAX_MESSAGE_BYTES} byte cap",
    )
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(f"message is not valid UTF-8: {exc.reason} at byte {exc.start}") from exc
    try:
        message = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"message is not valid JSON: {exc.msg} at position {exc.pos}") from exc
    return validate_message(message)


def read_message(stream: BinaryIO) -> dict[str, Any] | None:
    """Read one newline-delimited message; ``None`` means clean end of input."""
    line = stream.readline(MAX_MESSAGE_BYTES + 1)
    if not line:
        return None
    _require(
        len(line) <= MAX_MESSAGE_BYTES,
        f"message is over the {MAX_MESSAGE_BYTES} byte cap",
    )
    return decode_message(line)


def write_message(stream: BinaryIO, message: dict[str, Any]) -> None:
    stream.write(encode_message(message))
    stream.flush()


class HostSession:
    """Host-side request builder and reply validator for one runner session."""

    def __init__(self) -> None:
        self._next_seq = 0
        self._hello_sent = False
        self._ready = False
        self._pending_request_id: str | None = None
        self._pending_seq = -1
        self._closed = False

    def _build(self, message_type: str, **fields: Any) -> dict[str, Any]:
        _require(not self._closed, "the session is already shut down")
        _require(not (message_type == "hello" and self._hello_sent), "hello was already sent")
        _require(not (message_type != "hello" and not self._hello_sent), "hello must be sent first")
        if message_type == "scan":
            _require(self._pending_request_id is None, "a scan is already in flight")
        if message_type == "shutdown":
            _require(self._pending_request_id is None, "cannot shut down with a scan in flight")
        message = {"type": message_type, "seq": self._next_seq, "protocol_version": PROTOCOL_VERSION, **fields}
        validate_message(message)
        self._next_seq += 1
        if message_type == "hello":
            self._hello_sent = True
        elif message_type == "scan":
            self._pending_request_id = message["request_id"]
            self._pending_seq = message["seq"]
        else:
            self._closed = True
        return message

    def hello(self, run_id: str) -> dict[str, Any]:
        return self._build("hello", run_id=run_id)

    def scan(self, request_id: str, scenario: dict[str, Any]) -> dict[str, Any]:
        return self._build("scan", request_id=request_id, scenario=scenario)

    def shutdown(self) -> dict[str, Any]:
        return self._build("shutdown")

    def accept(self, message: dict[str, Any]) -> dict[str, Any]:
        """Validate a runner reply and correlate it with the outstanding request."""
        reply = validate_message(message)
        message_type = reply["type"]
        _require(message_type in RUNNER_MESSAGE_TYPES, f"host cannot accept a {message_type!r} message")
        if message_type == "ready":
            _require(self._hello_sent, "ready arrived before hello was sent")
            _require(not self._ready, "duplicate ready", seq=reply["seq"])
            _require(reply["seq"] == 0, f"ready seq must echo hello seq 0, got {reply['seq']}", seq=reply["seq"])
            self._ready = True
            return reply
        if message_type == "error":
            self._pending_request_id = None
            return reply
        _require(self._ready, "verdict arrived before ready", seq=reply["seq"])
        _require(self._pending_request_id is not None, "verdict arrived without an outstanding scan", seq=reply["seq"])
        _require(
            reply["seq"] == self._pending_seq,
            f"stale or out-of-order response seq {reply['seq']} (expected {self._pending_seq})",
            seq=reply["seq"],
        )
        _require(
            reply["request_id"] == self._pending_request_id,
            f"response request_id {reply['request_id']!r} does not match the outstanding request {self._pending_request_id!r}",
            seq=reply["seq"],
        )
        self._pending_request_id = None
        return reply


class RunnerSession:
    """Runner-side request validator and reply builder for one runner session."""

    def __init__(self) -> None:
        self._next_host_seq = 0
        self._hello_seq: int | None = None
        self._request_ids: set[str] = set()
        self._last_seq: int | None = None
        self._closed = False

    @property
    def hello_seq(self) -> int | None:
        return self._hello_seq

    def accept(self, message: dict[str, Any]) -> dict[str, Any]:
        """Validate the next host request, enforcing order and unique request ids."""
        request = validate_message(message)
        message_type = request["type"]
        _require(message_type in HOST_MESSAGE_TYPES, f"runner cannot accept a {message_type!r} message")
        seq = request["seq"]
        _require(not self._closed, "a message arrived after shutdown", seq=seq)
        _require(
            seq == self._next_host_seq,
            f"stale, duplicate or out-of-order request seq {seq} (expected {self._next_host_seq})",
            seq=seq,
        )
        if seq == 0:
            _require(message_type == "hello", "the first host message must be hello", seq=seq)
            self._hello_seq = seq
        else:
            _require(message_type != "hello", "duplicate hello", seq=seq)
        if message_type == "scan":
            request_id = request["request_id"]
            _require(request_id not in self._request_ids, f"duplicate scan request_id {request_id!r}", seq=seq)
            self._request_ids.add(request_id)
        elif message_type == "shutdown":
            self._closed = True
        self._next_host_seq += 1
        self._last_seq = seq
        return request

    def _error_seq(self, seq: int | None) -> int:
        if seq is not None and seq >= 0:
            return seq
        if self._last_seq is not None:
            return self._last_seq
        return self._next_host_seq

    def ready(
        self,
        *,
        describe: dict[str, Any],
        image_digest: str,
        runner_version: str,
        adapter_version: str,
    ) -> dict[str, Any]:
        _require(self._hello_seq is not None, "ready cannot be sent before hello")
        message = {
            "type": "ready",
            "seq": self._hello_seq,
            "protocol_version": PROTOCOL_VERSION,
            "describe": describe,
            "image_digest": image_digest,
            "runner_version": runner_version,
            "adapter_version": adapter_version,
        }
        return validate_message(message)

    def verdict(self, request: dict[str, Any], verdict: dict[str, Any]) -> dict[str, Any]:
        _require(request.get("type") == "scan", "only a scan request receives a verdict")
        message = {
            "type": "verdict",
            "seq": request["seq"],
            "protocol_version": PROTOCOL_VERSION,
            "request_id": request["request_id"],
            "verdict": verdict,
        }
        return validate_message(message)

    def error(self, error_kind: str, error_detail: str, *, seq: int | None = None) -> dict[str, Any]:
        message = {
            "type": "error",
            "seq": self._error_seq(seq),
            "protocol_version": PROTOCOL_VERSION,
            "error_kind": error_kind,
            "error_detail": error_detail,
            "fatal": error_kind in FATAL_ERROR_KINDS,
        }
        return validate_message(message)
