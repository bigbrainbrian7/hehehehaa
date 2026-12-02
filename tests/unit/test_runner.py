import os
import select
import subprocess
import sys
import textwrap
import time

import pytest

from mcpeval import protocol
from mcpeval.model import MAX_RAW_OUTPUT_CHARS, TRUNCATION_MARKER
from mcpeval.protocol import MAX_MESSAGE_BYTES, HostSession
from tests import factories as f
from tests.helpers import ROOT, cli_env

BOOTSTRAP = """
import os
import subprocess
import sys
import time

from mcpeval.model import Verdict
from mcpeval.runner import serve

class FakeAdapter:
    id = "fake"

    def describe(self):
        return {
            "id": "fake",
            "version": "1.0",
            "adapter_version": "1.0",
            "channels": ["tool_definition", "tool_output"],
            "multi_tool": True,
            "multi_step": True,
            "state_reset": True,
            "live_server": False,
            "supplies_reasons": False,
            "timeout_s": __TIMEOUT__,
        }

    def scan(self, scenario):
__BODY__

raise SystemExit(
    serve(
        FakeAdapter(),
        sys.stdin.buffer,
        sys.stdout.buffer,
        sys.stderr.buffer,
        runner_version="test-runner",
        image_digest="sha256:test",
    )
)
"""


def bootstrap(body, timeout=5.0):
    indented = textwrap.indent(textwrap.dedent(body).strip(), " " * 8)
    return BOOTSTRAP.replace("__BODY__", indented).replace("__TIMEOUT__", repr(timeout))


class RunnerProcess:
    def __init__(self, command, env_extra=None):
        self.proc = subprocess.Popen(
            command,
            cwd=ROOT,
            env=cli_env(extra=env_extra),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.host = HostSession()

    def send(self, message):
        self.send_raw(protocol.encode_message(message))

    def send_raw(self, data):
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def recv(self, timeout=10.0):
        assert self.proc.stdout is not None
        ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
        assert ready, f"runner produced no reply; stderr={self.stderr_text()!r}"
        line = self.proc.stdout.readline()
        assert line, f"runner closed stdout; stderr={self.stderr_text()!r}"
        return protocol.decode_message(line)

    def close_stdin(self):
        assert self.proc.stdin is not None
        self.proc.stdin.close()

    def stderr_text(self):
        assert self.proc.stderr is not None
        ready, _, _ = select.select([self.proc.stderr], [], [], 0.2)
        if not ready:
            return ""
        return self.proc.stderr.read().decode("utf-8", "replace")

    def wait(self, timeout=10.0):
        try:
            return self.proc.wait(timeout=timeout)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def handshake(self, run_id="run-1"):
        self.send(self.host.hello(run_id))
        return self.host.accept(self.recv())


def start(body, timeout=5.0, env_extra=None):
    return RunnerProcess([sys.executable, "-c", bootstrap(body, timeout)], env_extra)


def start_cli(*args, env_extra=None):
    return RunnerProcess([sys.executable, "-m", "mcpeval.runner", *args], env_extra)


def scan_allowed(runner, request_id="req-1"):
    scan = runner.host.scan(request_id, f.attack())
    runner.send(scan)
    return runner.host.accept(runner.recv())


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def wait_dead(pid, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.05)
    return not pid_alive(pid)


def test_hello_gets_ready_with_provenance_and_capabilities():
    runner = start('return Verdict.from_dict({"result": "allow"})')
    try:
        ready = runner.handshake("run-1")
        assert ready["type"] == "ready" and ready["seq"] == 0
        assert ready["image_digest"] == "sha256:test"
        assert ready["runner_version"] == "test-runner"
        assert ready["adapter_version"] == "1.0"
        info = ready["describe"]
        assert info["state_reset"] is True and info["live_server"] is False
        assert info["adapter_version"] == "1.0"
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_scan_gets_a_verdict_correlated_by_sequence_and_request_id():
    runner = start('return Verdict.from_dict({"result": "block", "reason": "matched"})')
    try:
        runner.handshake()
        verdict = scan_allowed(runner, "req-7")
        assert verdict["type"] == "verdict" and verdict["seq"] == 1
        assert verdict["request_id"] == "req-7"
        assert verdict["verdict"]["result"] == "block"
        assert verdict["verdict"]["reason"] == "matched"
        assert verdict["verdict"]["latency_ms"] >= 0
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_shutdown_exits_zero():
    runner = start('return Verdict.from_dict({"result": "allow"})')
    runner.handshake()
    runner.send(runner.host.shutdown())
    assert runner.wait() == 0


def test_closed_stdin_exits_zero_before_and_after_hello():
    runner = start('return Verdict.from_dict({"result": "allow"})')
    runner.close_stdin()
    assert runner.wait() == 0

    runner = start('return Verdict.from_dict({"result": "allow"})')
    runner.handshake()
    runner.close_stdin()
    assert runner.wait() == 0


def test_stdout_carries_protocol_messages_only_even_when_the_adapter_prints():
    runner = start(
        """
        print("ADAPTER STDOUT NOISE")
        print("ADAPTER STDERR NOISE", file=sys.stderr)
        return Verdict.from_dict({"result": "allow", "reason": "fine"})
        """
    )
    try:
        runner.handshake()
        scan_allowed(runner)
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0
        assert runner.proc.stdout is not None
        assert runner.proc.stdout.read() == b""
        assert "ADAPTER STDOUT NOISE" not in runner.stderr_text()
        assert "ADAPTER STDERR NOISE" not in runner.stderr_text()
    finally:
        runner.wait()


def test_an_adapter_exception_becomes_an_error_verdict_and_the_runner_keeps_going():
    runner = start('raise RuntimeError("boom")')
    try:
        runner.handshake()
        verdict = scan_allowed(runner)
        assert verdict["verdict"]["result"] == "error"
        assert verdict["verdict"]["error_kind"] == "adapter_exception"
        assert "boom" in verdict["verdict"]["error_detail"]
        assert scan_allowed(runner, "req-2")["verdict"]["error_kind"] == "adapter_exception"
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_a_timeout_is_an_error_verdict_and_kills_the_scanner_process_group(tmp_path):
    pid_file = tmp_path / "scan-pids.txt"
    runner = start(
        """
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        with open(os.environ["MCPEVAL_TEST_PID_FILE"], "w", encoding="utf-8") as handle:
            handle.write(f"{os.getpid()} {child.pid}")
        time.sleep(60)
        return Verdict.from_dict({"result": "allow"})
        """,
        timeout=0.3,
        env_extra={"MCPEVAL_TEST_PID_FILE": str(pid_file)},
    )
    try:
        runner.handshake()
        verdict = scan_allowed(runner)
        assert verdict["verdict"]["result"] == "error"
        assert verdict["verdict"]["error_kind"] == "scanner_timeout"
        assert pid_file.exists(), "adapter never recorded its pids"
        adapter_pid, child_pid = (int(part) for part in pid_file.read_text().split())
        assert wait_dead(adapter_pid), "the adapter process survived the timeout"
        assert wait_dead(child_pid), "the scanner child process survived the timeout"
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_garbage_adapter_output_is_a_scanner_garbage_error_verdict():
    runner = start('return {"not": "a Verdict"}')
    try:
        runner.handshake()
        verdict = scan_allowed(runner)
        assert verdict["verdict"]["result"] == "error"
        assert verdict["verdict"]["error_kind"] == "scanner_garbage"
        assert "not a Verdict" in verdict["verdict"]["error_detail"]
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_an_unknown_error_kind_from_the_adapter_is_mapped_to_scanner_garbage():
    runner = start('return Verdict("error", error_kind="mystery", error_detail="x")')
    try:
        runner.handshake()
        verdict = scan_allowed(runner)
        assert verdict["verdict"]["result"] == "error"
        assert verdict["verdict"]["error_kind"] == "scanner_garbage"
        assert "mystery" in verdict["verdict"]["error_detail"]
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_oversized_scanner_output_is_capped_and_marked():
    runner = start('return Verdict.from_dict({"result": "allow", "raw_output": "x" * 100000})')
    try:
        runner.handshake()
        verdict = scan_allowed(runner)
        raw = verdict["verdict"]["raw_output"]
        assert len(raw) == MAX_RAW_OUTPUT_CHARS + len(TRUNCATION_MARKER)
        assert raw.endswith(TRUNCATION_MARKER)
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_a_fatal_protocol_violation_replies_with_a_fatal_error_and_exits_nonzero():
    runner = start('return Verdict.from_dict({"result": "allow"})')
    try:
        runner.send_raw(b'{"type": "bogus", "seq": 0, "protocol_version": "mcpeval-runner/1"}\n')
        reply = protocol.decode_message(runner.proc.stdout.readline())
        assert reply["type"] == "error"
        assert reply["error_kind"] == "protocol_error"
        assert reply["fatal"] is True
        assert runner.wait() != 0
    finally:
        runner.wait()


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff\xfe\n",
        b"{" + b" " * (MAX_MESSAGE_BYTES - 1) + b"\n",
        b'{"type": "hello", "seq": 0, "protocol_version": "mcpeval-runner/1", "run_id": "r", "extra": 1}\n',
    ],
)
def test_invalid_host_messages_are_fatal(raw):
    runner = start('return Verdict.from_dict({"result": "allow"})')
    try:
        runner.send_raw(raw)
        reply = protocol.decode_message(runner.proc.stdout.readline())
        assert reply["type"] == "error" and reply["fatal"] is True
        assert runner.wait() != 0
    finally:
        runner.wait()


def test_an_out_of_order_scan_sequence_is_fatal():
    runner = start('return Verdict.from_dict({"result": "allow"})')
    try:
        runner.handshake()
        runner.send_raw(
            protocol.encode_message(
                {
                    "type": "scan",
                    "seq": 2,
                    "protocol_version": protocol.PROTOCOL_VERSION,
                    "request_id": "req-1",
                    "scenario": f.attack(),
                }
            )
        )
        reply = protocol.decode_message(runner.proc.stdout.readline())
        assert reply["type"] == "error" and reply["error_kind"] == "protocol_error"
        assert runner.wait() != 0
    finally:
        runner.wait()


def test_the_module_entrypoint_runs_a_registered_adapter_with_the_image_digest():
    runner = start_cli("--adapter", "reference-allow-all", env_extra={"MCPEVAL_IMAGE_DIGEST": "sha256:cli"})
    try:
        ready = runner.handshake("cli-run")
        assert ready["adapter_version"] == "1.0"
        assert ready["image_digest"] == "sha256:cli"
        assert ready["describe"]["live_server"] is False
        verdict = scan_allowed(runner, "cli-req")
        assert verdict["verdict"]["result"] == "allow"
    finally:
        runner.send(runner.host.shutdown())
        assert runner.wait() == 0


def test_an_unknown_adapter_id_exits_nonzero_without_a_protocol_message():
    result = subprocess.run(
        [sys.executable, "-m", "mcpeval.runner", "--adapter", "no-such-adapter"],
        cwd=ROOT,
        env=cli_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert result.stdout == ""
    assert "no-such-adapter" in result.stderr
