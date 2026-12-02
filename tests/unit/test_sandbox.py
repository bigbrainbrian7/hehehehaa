"""Docker/Podman sandbox tests. They skip when no runtime or image is available."""

from __future__ import annotations

import os
import time

import pytest

from mcpeval.sandbox import (
    CliRuntime,
    SandboxConfig,
    SandboxIsolationError,
    SandboxUnavailableError,
    _isolation_failures,
    installation_id,
)

RUNTIME = CliRuntime.detect()
IMAGE = os.environ.get("MCPEVAL_TEST_IMAGE", "docker.io/library/python:3.12-slim")
pytestmark = pytest.mark.skipif(
    RUNTIME is None or not RUNTIME.has_image(IMAGE),
    reason=f"container test needs a runtime and local image {IMAGE!r}",
)


def config(*command: str, owner: str | None = None, environment: dict[str, str] | None = None) -> SandboxConfig:
    return SandboxConfig(
        image=IMAGE,
        command=tuple(command),
        run_id="test",
        owner=owner or f"pid:{os.getpid()}",
        environment=environment or {},
    )


def run_once(script: str, *, timeout: float = 30.0) -> tuple[str, dict[str, object]]:
    """Start a long-enough container, run the script, return combined output and inspect data."""
    assert RUNTIME is not None
    session = RUNTIME.start(config("python", "-c", f"import time; time.sleep(3)\n{script}"))
    try:
        output = session.stdout.read().decode("utf-8", "replace") if session.stdout is not None else ""
        return output, session.inspect_info
    finally:
        session.close(timeout=timeout)


def test_missing_image_is_refused_without_pulling() -> None:
    assert RUNTIME is not None
    with pytest.raises(SandboxUnavailableError):
        RUNTIME.start(SandboxConfig(image="mcpeval-does-not-exist:never", command=("python", "-c", "print(1)")))


def test_environment_allowlist_rejects_secrets_and_unknown_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCPEVAL_LLM_API_KEY", "secret")
    with pytest.raises(SandboxUnavailableError):
        SandboxConfig(image=IMAGE, environment={"MCPEVAL_LLM_API_KEY": "secret"}).safe_environment()
    with pytest.raises(SandboxUnavailableError):
        SandboxConfig(image=IMAGE, environment={"SOMETHING_ELSE": "x"}).safe_environment()
    assert SandboxConfig(image=IMAGE, environment={"MCPEVAL_TEST_OK": "1"}).safe_environment() == {"MCPEVAL_TEST_OK": "1"}


def test_started_container_matches_the_isolation_profile_and_is_removed() -> None:
    assert RUNTIME is not None
    session = RUNTIME.start(config("python", "-c", "import time; time.sleep(30)"))
    name = session.name
    try:
        assert _isolation_failures(session.inspect_info, session.config.limits) == []
        assert session.image_digest.startswith("sha256:") or "@sha256:" in session.image_digest
        host = session.inspect_info["HostConfig"]
        assert host["NetworkMode"] == "none"
        assert host["ReadonlyRootfs"] is True
        assert host["Binds"] in ([], None)
        assert int(host["PidsLimit"]) > 0
        assert int(host["Memory"]) > 0
        assert int(host["NanoCpus"]) > 0
        assert session.inspect_info["Config"]["User"] == "65534:65534"
    finally:
        session.close()
    with pytest.raises(SandboxUnavailableError):
        RUNTIME.inspect(name)


def test_container_is_non_root_and_read_only() -> None:
    script = """
import sys
print('uid', __import__('os').getuid())
try:
    open('/probe', 'w').write('x')
    print('write-ok')
except OSError as exc:
    print('write-fail', type(exc).__name__)
"""
    output, info = run_once(script)
    assert "uid 65534" in output
    assert "write-fail" in output
    assert info["HostConfig"]["ReadonlyRootfs"] is True


def test_container_has_no_external_network() -> None:
    script = """
import socket
try:
    socket.create_connection(('1.1.1.1', 53), timeout=1)
    print('network-ok')
except OSError as exc:
    print('network-fail', type(exc).__name__)
"""
    output, info = run_once(script)
    assert "network-fail" in output
    assert info["HostConfig"]["NetworkMode"] == "none"


def test_tmpfs_is_writable_and_bounded() -> None:
    script = """
from pathlib import Path
Path('/tmp/probe').write_text('ok')
print('tmp-ok', Path('/tmp/probe').read_text())
"""
    output, info = run_once(script)
    assert "tmp-ok ok" in output
    assert "size=16m" in info["HostConfig"]["Tmpfs"]["/tmp"]


def test_llm_credential_never_enters_the_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCPEVAL_LLM_API_KEY", "sk-should-not-leak")
    script = "import os; print('secret', os.environ.get('MCPEVAL_LLM_API_KEY'))"
    output, info = run_once(script)
    assert "secret None" in output
    entries = info["Config"].get("Env") or []
    assert not any(str(entry).startswith("MCPEVAL_LLM_API_KEY=") for entry in entries)


def test_cleanup_removes_only_stale_owners(monkeypatch: pytest.MonkeyPatch) -> None:
    assert RUNTIME is not None
    monkeypatch.setenv("MCPEVAL_INSTALL_ID", f"test-{os.getpid()}-{int(time.time() * 1000)}")
    install = installation_id()
    dead = RUNTIME.start(config("python", "-c", "import time; time.sleep(30)", owner="pid:99999999"))
    live = RUNTIME.start(config("python", "-c", "import time; time.sleep(30)", owner=f"pid:{os.getpid()}"))
    try:
        removed = RUNTIME.cleanup_stale(install, owner_alive=lambda owner: owner == f"pid:{os.getpid()}")
        assert dead.name in removed
        with pytest.raises(SandboxUnavailableError):
            RUNTIME.inspect(dead.name)
        assert RUNTIME.inspect(live.name)["Config"]["Labels"]["mcpeval.owner"] == f"pid:{os.getpid()}"
    finally:
        dead.close()
        live.close()


def test_isolation_failure_refuses_startup_and_removes_the_container(monkeypatch: pytest.MonkeyPatch) -> None:
    assert RUNTIME is not None
    removed: list[str] = []
    real_remove = RUNTIME.remove

    def record_remove(name: str) -> None:
        removed.append(name)
        real_remove(name)

    def bad_inspect(name: str) -> dict[str, object]:
        return {
            "Config": {"User": "0", "Env": ["MCPEVAL_LLM_API_KEY=leak"]},
            "HostConfig": {
                "NetworkMode": "bridge",
                "ReadonlyRootfs": False,
                "Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
                "Memory": 0,
                "NanoCpus": 0,
                "PidsLimit": 0,
                "CapDrop": [],
                "SecurityOpt": [],
                "Ulimits": [],
                "Tmpfs": {},
            },
            "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock"}],
        }

    monkeypatch.setattr(RUNTIME, "inspect", bad_inspect)
    monkeypatch.setattr(RUNTIME, "remove", record_remove)
    with pytest.raises(SandboxIsolationError):
        RUNTIME.start(config("python", "-c", "import time; time.sleep(30)"))
    assert removed
