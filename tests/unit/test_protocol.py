import io

import pytest

from mcpeval import protocol
from mcpeval.protocol import (
    FATAL_ERROR_KINDS,
    MAX_MESSAGE_BYTES,
    PROTOCOL_VERSION,
    RETRYABLE_ERROR_KINDS,
    HostSession,
    ProtocolError,
    RunnerSession,
    decode_message,
    encode_message,
    read_message,
    write_message,
)
from tests import factories as f


def describe(**over):
    info = {
        "id": "fake",
        "version": "1.0",
        "adapter_version": "1.0",
        "channels": ["tool_definition", "tool_output"],
        "multi_tool": True,
        "multi_step": True,
        "state_reset": True,
        "live_server": False,
        "supplies_reasons": False,
        "timeout_s": 5,
    }
    info.update(over)
    return info


def message(kind, seq=0, **fields):
    return {"type": kind, "seq": seq, "protocol_version": PROTOCOL_VERSION, **fields}


READY = message("ready", seq=0, describe=describe(), image_digest="sha256:abc", runner_version="1.0", adapter_version="1.0")


@pytest.mark.parametrize(
    "msg",
    [
        message("hello", run_id="run-1"),
        message("scan", seq=1, request_id="req-1", scenario=f.attack()),
        message("shutdown", seq=2),
        READY,
        message("verdict", seq=1, request_id="req-1", verdict={"result": "block", "reason": "matched"}),
        message("verdict", seq=1, request_id="req-1", verdict={"result": "allow"}),
        message(
            "verdict",
            seq=1,
            request_id="req-1",
            verdict={"result": "error", "error_kind": "scanner_timeout", "error_detail": "took too long"},
        ),
        message("error", seq=0, error_kind="protocol_error", error_detail="bad message", fatal=True),
    ],
)
def test_every_message_schema_round_trips(msg):
    encoded = encode_message(msg)
    assert encoded.endswith(b"\n")
    assert decode_message(encoded) == msg


def test_unknown_message_type_is_rejected():
    with pytest.raises(ProtocolError, match="unknown message type"):
        decode_message(encode_message(message("hello", run_id="r")).replace(b'"hello"', b'"bogus"'))


def test_unknown_key_is_rejected():
    with pytest.raises(ProtocolError, match="unknown field"):
        protocol.validate_message(message("hello", run_id="r", extra=1))


def test_missing_key_is_rejected():
    with pytest.raises(ProtocolError, match="missing field"):
        protocol.validate_message({"type": "hello", "seq": 0, "protocol_version": PROTOCOL_VERSION})


def test_wrong_protocol_version_is_rejected():
    msg = message("hello", run_id="r")
    msg["protocol_version"] = "mcpeval-runner/2"
    with pytest.raises(ProtocolError, match="protocol_version"):
        protocol.validate_message(msg)


@pytest.mark.parametrize("seq", [-1, "0", 1.5, True])
def test_seq_must_be_a_non_negative_integer(seq):
    with pytest.raises(ProtocolError, match="seq must be"):
        protocol.validate_message(message("hello", seq=seq, run_id="r"))


def test_invalid_utf8_is_rejected():
    with pytest.raises(ProtocolError, match="UTF-8"):
        decode_message(b"\xff\xfe\n")


def test_malformed_json_is_rejected():
    with pytest.raises(ProtocolError, match="JSON"):
        decode_message(b"{not json}\n")


def test_oversized_message_is_rejected_on_decode():
    with pytest.raises(ProtocolError, match="byte cap"):
        decode_message(b"{" + b" " * MAX_MESSAGE_BYTES)


def test_oversized_message_is_rejected_on_encode():
    with pytest.raises(ProtocolError, match="byte cap"):
        encode_message(message("hello", run_id="x" * MAX_MESSAGE_BYTES))


def test_reader_and_writer_round_trip_and_eof():
    stream = io.BytesIO()
    write_message(stream, message("hello", run_id="run-1"))
    stream.seek(0)
    assert read_message(stream) == message("hello", run_id="run-1")
    assert read_message(stream) is None


def test_reader_rejects_an_oversized_line():
    stream = io.BytesIO(b"{" + b" " * MAX_MESSAGE_BYTES)
    with pytest.raises(ProtocolError, match="byte cap"):
        read_message(stream)


def test_runner_rejects_a_duplicate_or_stale_sequence():
    session = RunnerSession()
    session.accept(message("hello", run_id="run-1"))
    with pytest.raises(ProtocolError, match="stale, duplicate or out-of-order"):
        session.accept(message("scan", seq=0, request_id="req-1", scenario=f.attack()))


def test_runner_rejects_an_out_of_order_sequence():
    session = RunnerSession()
    session.accept(message("hello", run_id="run-1"))
    with pytest.raises(ProtocolError, match="stale, duplicate or out-of-order"):
        session.accept(message("scan", seq=2, request_id="req-1", scenario=f.attack()))


def test_runner_rejects_a_duplicate_request_id_and_hello():
    session = RunnerSession()
    session.accept(message("hello", run_id="run-1"))
    with pytest.raises(ProtocolError, match="duplicate hello"):
        session.accept(message("hello", seq=1, run_id="run-1"))
    session.accept(message("scan", seq=1, request_id="req-1", scenario=f.attack()))
    with pytest.raises(ProtocolError, match="duplicate scan request_id"):
        session.accept(message("scan", seq=2, request_id="req-1", scenario=f.attack()))


def test_runner_replies_echo_the_request_sequence_and_id():
    session = RunnerSession()
    hello = session.accept(message("hello", run_id="run-1"))
    ready = session.ready(describe=describe(), image_digest="sha256:abc", runner_version="1.0", adapter_version="1.0")
    assert ready["seq"] == hello["seq"] == 0
    scan = session.accept(message("scan", seq=1, request_id="req-1", scenario=f.attack()))
    verdict = session.verdict(scan, {"result": "allow"})
    assert verdict["seq"] == scan["seq"] == 1
    assert verdict["request_id"] == scan["request_id"] == "req-1"


def test_host_rejects_a_verdict_for_a_different_request_id():
    host = HostSession()
    host.hello("run-1")
    host.accept(READY)
    scan = host.scan("req-1", f.attack())
    wrong = message("verdict", seq=scan["seq"], request_id="req-other", verdict={"result": "allow"})
    with pytest.raises(ProtocolError, match="does not match the outstanding request"):
        host.accept(wrong)


def test_host_rejects_a_stale_or_out_of_order_response():
    host = HostSession()
    host.hello("run-1")
    host.accept(READY)
    host.scan("req-1", f.attack())
    with pytest.raises(ProtocolError, match="stale or out-of-order"):
        host.accept(message("verdict", seq=0, request_id="req-1", verdict={"result": "allow"}))


def test_host_rejects_a_second_scan_while_one_is_in_flight():
    host = HostSession()
    host.hello("run-1")
    host.accept(READY)
    host.scan("req-1", f.attack())
    with pytest.raises(ProtocolError, match="already in flight"):
        host.scan("req-2", f.attack())


def test_host_accepts_ready_matching_hello_and_verdict_matching_scan():
    host = HostSession()
    host.hello("run-1")
    assert host.accept(READY)["type"] == "ready"
    scan = host.scan("req-1", f.attack())
    verdict = host.accept(message("verdict", seq=scan["seq"], request_id="req-1", verdict={"result": "block", "reason": "x"}))
    assert verdict["verdict"]["result"] == "block"


def test_valid_error_verdict_uses_a_retryable_kind():
    for kind in RETRYABLE_ERROR_KINDS:
        msg = message("verdict", seq=1, request_id="r", verdict={"result": "error", "error_kind": kind, "error_detail": "detail"})
        assert protocol.validate_message(msg)["verdict"]["error_kind"] == kind


@pytest.mark.parametrize(
    "verdict",
    [
        {"result": "error", "error_kind": "scanner_timeout"},
        {"result": "error", "error_detail": "no kind"},
        {"result": "error", "error_kind": "not_a_kind", "error_detail": "detail"},
        {"result": "error", "error_kind": "runner_exit", "error_detail": "fatal kinds never travel in a verdict"},
        {"result": "allow", "error_kind": "scanner_timeout", "error_detail": "detail"},
    ],
)
def test_invalid_error_verdict_is_rejected(verdict):
    with pytest.raises(ProtocolError):
        protocol.validate_message(message("verdict", seq=1, request_id="r", verdict=verdict))


@pytest.mark.parametrize("kind", sorted(FATAL_ERROR_KINDS))
def test_fatal_error_messages_must_be_marked_fatal(kind):
    assert protocol.validate_message(message("error", error_kind=kind, error_detail="detail", fatal=True))["fatal"] is True
    with pytest.raises(ProtocolError, match="fatal must match"):
        protocol.validate_message(message("error", error_kind=kind, error_detail="detail", fatal=False))


@pytest.mark.parametrize("kind", sorted(RETRYABLE_ERROR_KINDS))
def test_retryable_error_messages_must_not_be_marked_fatal(kind):
    assert protocol.validate_message(message("error", error_kind=kind, error_detail="detail", fatal=False))["fatal"] is False
    with pytest.raises(ProtocolError, match="fatal must match"):
        protocol.validate_message(message("error", error_kind=kind, error_detail="detail", fatal=True))


def test_ready_rejects_an_incomplete_describe():
    incomplete = describe()
    del incomplete["state_reset"]
    with pytest.raises(ProtocolError, match="missing field"):
        protocol.validate_message(
            message("ready", describe=incomplete, image_digest="sha256:abc", runner_version="1.0", adapter_version="1.0")
        )


def test_error_kind_helpers_split_retryable_from_fatal():
    assert all(protocol.is_retryable_error_kind(kind) for kind in RETRYABLE_ERROR_KINDS)
    assert all(protocol.is_fatal_error_kind(kind) for kind in FATAL_ERROR_KINDS)
    assert not protocol.is_retryable_error_kind("protocol_error")
    assert not protocol.is_fatal_error_kind("scanner_timeout")


def test_reference_adapters_declare_the_phase_two_capabilities():
    from mcpeval import adapters

    for scanner_id in ("reference-block-all", "reference-allow-all", "reference-keyword", "reference-keyword-patched"):
        info = adapters.get(scanner_id).describe()
        assert info["state_reset"] is True
        assert info["live_server"] is False
        assert info["adapter_version"] == info["version"] == "1.0"
        assert info["multi_tool"] is True and info["multi_step"] is True
        protocol.validate_message(
            message("ready", describe=info, image_digest="sha256:abc", runner_version="1.0", adapter_version=info["adapter_version"])
        )
