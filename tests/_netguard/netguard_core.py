"""Blocks and logs non-loopback network use. Installed in the pytest process and, through
sitecustomize, in every subprocess the tests start with the PYTHONPATH from tests/helpers.cli_env.

A violation is both raised and appended to the file named by MCPEVAL_NETGUARD_LOG, so a broad
`except Exception` in product code cannot hide it from the session check in conftest.py.
"""

import os
import socket

_LOCAL = {"127.0.0.1", "::1", "localhost", ""}
_installed = False


def _log(kind, target):
    path = os.environ.get("MCPEVAL_NETGUARD_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{kind} {target!r}\n")


def _check(kind, address):
    host = address[0] if isinstance(address, tuple) and address else None
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if isinstance(host, str) and host not in _LOCAL:
        _log(kind, address)
        raise OSError(f"external network blocked in tests: {address!r}")


def install():
    global _installed
    if _installed:
        return
    _installed = True
    connect, connect_ex, sendto, getaddrinfo = (
        socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto, socket.getaddrinfo)

    def guarded_connect(self, address):
        _check("connect", address)
        return connect(self, address)

    def guarded_connect_ex(self, address):
        _check("connect_ex", address)
        return connect_ex(self, address)

    def guarded_sendto(self, data, *args):
        _check("sendto", args[-1])
        return sendto(self, data, *args)

    def guarded_getaddrinfo(host, *args, **kwargs):
        if isinstance(host, (str, bytes)) and (host.decode() if isinstance(host, bytes) else host) not in _LOCAL:
            _log("getaddrinfo", host)
            raise OSError(f"external network blocked in tests: {host!r}")
        return getaddrinfo(host, *args, **kwargs)

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    socket.socket.sendto = guarded_sendto
    socket.getaddrinfo = guarded_getaddrinfo
