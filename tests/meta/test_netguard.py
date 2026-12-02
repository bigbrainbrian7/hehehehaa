"""The network guard itself: it must catch violations in subprocesses and log them."""

import pytest

from tests.helpers import run_python

ATTEMPTS = {
    "connect": "import socket; socket.create_connection(('203.0.113.1', 80), timeout=1)",
    "connect_bytes": "import socket; s = socket.socket(); s.settimeout(1); s.connect((b'203.0.113.1', 443))",
    "dns": "import socket; socket.getaddrinfo('example.org', 80)",
    "udp": "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('203.0.113.1', 9))",
}


@pytest.mark.parametrize("name", sorted(ATTEMPTS))
def test_a_subprocess_that_reaches_for_the_network_is_blocked_and_logged(name, tmp_path):
    log = tmp_path / "guard.log"
    code = f"try:\n    {ATTEMPTS[name]}\nexcept Exception as exc:\n    print('swallowed', exc)"
    proc = run_python(code, env_extra={"MCPEVAL_NETGUARD_LOG": str(log)})
    assert "blocked" in proc.stdout, proc.stderr
    assert log.read_text().strip(), "a swallowed violation must still be logged"


def test_loopback_is_allowed_in_the_pytest_process(tmp_path, monkeypatch):
    import socket

    monkeypatch.setenv("MCPEVAL_NETGUARD_LOG", str(tmp_path / "guard.log"))
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.socket()
    client.connect(server.getsockname())
    client.close()
    server.close()
    assert not (tmp_path / "guard.log").exists()


def test_the_pytest_process_is_guarded_too(tmp_path, monkeypatch):
    import socket

    log = tmp_path / "guard.log"
    monkeypatch.setenv("MCPEVAL_NETGUARD_LOG", str(log))
    with pytest.raises(OSError, match="external network blocked"):
        socket.create_connection(("203.0.113.1", 80), timeout=1)
    assert log.read_text().strip()
