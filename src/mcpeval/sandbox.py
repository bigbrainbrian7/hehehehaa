"""Disposable container runtime for scanners, behind a small CLI interface.

The runtime is an external OCI CLI (`docker` or `podman`). Keeping it as a subprocess
avoids a Python SDK dependency and keeps the credential out of this process's imports.
Every container is checked against an effective-isolation profile before the caller
may send it a scan; a failed check removes the container and refuses the run.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any

OWNER_LABEL = "mcpeval.owner"
RUN_LABEL = "mcpeval.run"
INSTALL_LABEL = "mcpeval.install"
SECRET_ENV = "MCPEVAL_LLM_API_KEY"
SAFE_ENV_KEYS = frozenset(
    {
        "MCPEVAL_IMAGE_DIGEST",
        "MCPEVAL_INSTALL_ID",
        "MCPEVAL_TEST_OK",
        "PYTHONPATH",
        "PYTHONUNBUFFERED",
        "PYTHONDONTWRITEBYTECODE",
    }
)
HOST_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "CONTAINERS_POLICY",
        "CONTAINERS_REGISTRIES_CONF",
        "CONTAINERS_STORAGE_CONF",
        "DOCKER_HOST",
        "MCPEVAL_CONTAINER_RUNTIME",
    }
)
MAX_STDIN_BYTES = 131_072
MAX_STDERR_BYTES = 65_536


class SandboxError(Exception):
    """Base class for sandbox failures."""


class SandboxUnavailableError(SandboxError):
    """No usable runtime, image or isolation profile is available."""


class SandboxIsolationError(SandboxError):
    """The started container does not match the required isolation profile."""


def installation_id() -> str:
    """Stable id for this installation, used to scope stale cleanup."""
    configured = os.environ.get("MCPEVAL_INSTALL_ID")
    if configured:
        return configured
    seed = f"{socket.gethostname()}:{os.getuid()}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class SandboxLimits:
    memory: str = "768m"  # the Cisco scanner alone peaks near 305 MB after import
    cpus: str = "1"
    pids: int = 64
    nofile: int = 256
    tmpfs_size: str = "16m"
    stdin_bytes: int = MAX_STDIN_BYTES
    stderr_bytes: int = MAX_STDERR_BYTES

    def tmpfs_spec(self) -> str:
        return f"/tmp:rw,noexec,nosuid,nodev,size={self.tmpfs_size},mode=1777"


@dataclass(frozen=True)
class SandboxConfig:
    image: str
    command: tuple[str, ...] = ("python", "-m", "mcpeval.runner")
    run_id: str = ""
    owner: str = field(default_factory=lambda: f"pid:{os.getpid()}")
    install: str = field(default_factory=installation_id)
    limits: SandboxLimits = field(default_factory=SandboxLimits)
    environment: dict[str, str] = field(default_factory=dict)

    def container_name(self) -> str:
        token = uuid.uuid4().hex[:8]
        run = (self.run_id or "run")[:16]
        return f"mcpeval-{run}-{os.getpid()}-{token}"

    def safe_environment(self) -> dict[str, str]:
        unknown = set(self.environment) - SAFE_ENV_KEYS
        if unknown:
            raise SandboxUnavailableError(f"refusing to pass unsupported environment variable(s) to the container: {sorted(unknown)}")
        if SECRET_ENV in self.environment:
            raise SandboxUnavailableError(f"refusing to pass {SECRET_ENV} into the container")
        return dict(self.environment)


@dataclass
class SandboxSession:
    """One running container. Close removes it even after a crash or failed startup."""

    runtime: CliRuntime
    name: str
    config: SandboxConfig
    process: subprocess.Popen[bytes]
    image_digest: str
    inspect_info: dict[str, Any]
    _closed: bool = False

    @property
    def stdin(self) -> Any:
        return self.process.stdin

    @property
    def stdout(self) -> Any:
        return self.process.stdout

    @property
    def stderr(self) -> Any:
        return self.process.stderr

    def close(self, timeout: float = 5.0) -> None:
        if self._closed:
            return
        self._closed = True
        if self.process.stdin is not None:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    self.process.kill()
        self.runtime.remove(self.name)

    def __enter__(self) -> SandboxSession:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


class CliRuntime:
    """Docker/Podman CLI adapter. No Python SDK, no daemon socket from this process."""

    def __init__(self, executable: str) -> None:
        self.executable = executable
        self.name = Path(executable).name

    def __repr__(self) -> str:
        return f"CliRuntime({self.name!r})"

    @classmethod
    def detect(cls, preferred: str | None = None) -> CliRuntime | None:
        if preferred:
            candidates = [preferred]
        else:
            candidates = []
            runtime_env = os.environ.get("MCPEVAL_CONTAINER_RUNTIME")
            if runtime_env:
                candidates.append(runtime_env)
            candidates += ["docker", "podman"]
        seen: set[str] = set()
        for candidate in candidates:
            if not candidate or candidate in seen:
                continue
            seen.add(candidate)
            path = shutil.which(candidate)
            if path is None:
                continue
            runtime = cls(path)
            if runtime.available():
                return runtime
        return None

    def _host_env(self) -> dict[str, str]:
        env = {key: value for key, value in os.environ.items() if key in HOST_ENV_KEYS}
        env.pop(SECRET_ENV, None)
        return env

    def _run(self, args: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.executable, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self._host_env(),
            check=False,
        )

    def available(self) -> bool:
        try:
            return self._run(["version"], timeout=10).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def has_image(self, image: str) -> bool:
        try:
            return self._run(["image", "inspect", image], timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def inspect(self, name: str) -> dict[str, Any]:
        proc = self._run(["inspect", name], timeout=20)
        if proc.returncode != 0:
            raise SandboxUnavailableError(f"cannot inspect {name}: {proc.stderr.strip()}")
        try:
            parsed = json.loads(proc.stdout)
        except ValueError as exc:
            raise SandboxUnavailableError(f"{self.name} inspect returned invalid JSON") from exc
        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            raise SandboxUnavailableError(f"{self.name} inspect returned an unexpected shape")
        return parsed[0]

    def image_digest(self, image: str) -> str:
        proc = self._run(["image", "inspect", image, "--format", "{{json .}}"], timeout=20)
        if proc.returncode != 0:
            raise SandboxUnavailableError(f"image {image!r} is not available locally: {proc.stderr.strip()}")
        try:
            info = json.loads(proc.stdout)
        except ValueError as exc:
            raise SandboxUnavailableError(f"{self.name} image inspect returned invalid JSON") from exc
        digests = info.get("RepoDigests") or []
        if digests and isinstance(digests[0], str) and "@sha256:" in digests[0]:
            return digests[0]
        image_id = info.get("Id")
        if isinstance(image_id, str) and image_id:
            return image_id
        raise SandboxUnavailableError(f"image {image!r} has no recorded digest")

    def _start_args(self, config: SandboxConfig, name: str, digest: str) -> list[str]:
        limits = config.limits
        env = config.safe_environment()
        env["MCPEVAL_IMAGE_DIGEST"] = digest
        args = [
            "run",
            "--rm",
            "-i",
            "--name",
            name,
            "--label",
            f"{OWNER_LABEL}={config.owner}",
            "--label",
            f"{RUN_LABEL}={config.run_id}",
            "--label",
            f"{INSTALL_LABEL}={config.install}",
            "--network",
            "none",
            "--read-only",
            "--user",
            "65534:65534",
            "--memory",
            limits.memory,
            "--cpus",
            limits.cpus,
            "--pids-limit",
            str(limits.pids),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--ulimit",
            f"nofile={limits.nofile}:{limits.nofile}",
        ]
        if limits.tmpfs_size:
            args += ["--tmpfs", limits.tmpfs_spec()]
        for key, value in sorted(env.items()):
            args += ["--env", f"{key}={value}"]
        args.append(config.image)
        args.extend(config.command)
        return args

    def start(self, config: SandboxConfig) -> SandboxSession:
        if not self.has_image(config.image):
            raise SandboxUnavailableError(f"image {config.image!r} is not available locally; build or pull it before running")
        digest = self.image_digest(config.image)
        name = config.container_name()
        args = self._start_args(config, name, digest)
        try:
            process = subprocess.Popen(
                [self.executable, *args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self._host_env(),
                start_new_session=True,
            )
        except OSError as exc:
            raise SandboxUnavailableError(f"cannot start {self.name}: {exc}") from exc
        session = SandboxSession(self, name, config, process, digest, {})
        try:
            session.inspect_info = self._await_inspect(name, process)
            failures = _isolation_failures(session.inspect_info, config.limits)
            if failures:
                raise SandboxIsolationError("container isolation check failed: " + "; ".join(failures))
        except Exception:
            session.close()
            raise
        return session

    def _await_inspect(self, name: str, process: subprocess.Popen[bytes] | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + 10.0
        last: SandboxUnavailableError | None = None
        while time.monotonic() < deadline:
            try:
                return self.inspect(name)
            except SandboxUnavailableError as exc:
                last = exc
                if process is not None and process.poll() is not None:
                    stderr = process.stderr.read().decode("utf-8", "replace") if process.stderr is not None else ""
                    raise SandboxUnavailableError(f"container {name} exited before inspection: {stderr.strip()}") from exc
                time.sleep(0.05)
        raise SandboxUnavailableError(f"container {name} did not appear in {self.name} inspect: {last}")

    def remove(self, name: str) -> None:
        try:
            self._run(["rm", "-f", name], timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def cleanup_stale(self, install: str, owner_alive: Callable[[str], bool]) -> list[str]:
        try:
            proc = self._run(
                ["ps", "-a", "--filter", f"label={INSTALL_LABEL}={install}", "--format", "{{.Names}}"],
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        if proc.returncode != 0:
            return []
        removed: list[str] = []
        for name in [line.strip() for line in proc.stdout.splitlines() if line.strip()]:
            try:
                info = self.inspect(name)
            except SandboxUnavailableError:
                continue
            labels = (info.get("Config") or {}).get("Labels") or {}
            if labels.get(INSTALL_LABEL) != install:
                continue
            owner = labels.get(OWNER_LABEL) or ""
            if owner and not owner_alive(owner):
                self.remove(name)
                removed.append(name)
        return removed


def _isolation_failures(info: dict[str, Any], limits: SandboxLimits) -> list[str]:
    host = info.get("HostConfig") or {}
    config = info.get("Config") or {}
    failures: list[str] = []

    if host.get("NetworkMode") != "none":
        failures.append(f"network mode is {host.get('NetworkMode')!r}, expected 'none'")
    if host.get("ReadonlyRootfs") is not True:
        failures.append("root filesystem is not read-only")
    binds = host.get("Binds") or []
    if binds:
        failures.append(f"host binds present: {binds!r}")
    for mount in info.get("Mounts") or []:
        if mount.get("Type") not in ("tmpfs",):
            failures.append(f"unexpected mount type {mount.get('Type')!r}")
        source = str(mount.get("Source") or "")
        if "docker.sock" in source or "podman.sock" in source:
            failures.append("container runtime socket is mounted")

    user = str(config.get("User") or "")
    if user in ("", "0", "0:0", "root", "root:root"):
        failures.append(f"container user is {user!r}, expected a non-root uid")

    if int(host.get("Memory") or 0) <= 0:
        failures.append("memory limit is not set")
    if int(host.get("NanoCpus") or 0) <= 0:
        failures.append("CPU limit is not set")
    pids = host.get("PidsLimit")
    if pids is None or int(pids) <= 0:
        failures.append("pid limit is not set")

    cap_drop = {str(item).upper() for item in host.get("CapDrop") or []}
    # Docker reports ["ALL"]; Podman resolves the flag to the concrete dropped set.
    if not cap_drop:
        failures.append("capabilities are not dropped")
    security = {str(item) for item in host.get("SecurityOpt") or []}
    if not any(item.startswith("no-new-privileges") for item in security):
        failures.append("no-new-privileges is not set")

    ulimits = host.get("Ulimits") or []
    names = {
        str(item.get("Name", "")).lower().removeprefix("rlimit_")
        for item in ulimits
        if isinstance(item, dict)
    }
    if "nofile" not in names:
        failures.append("file descriptor limit is not set")

    tmpfs = host.get("Tmpfs") or {}
    if limits.tmpfs_size:
        spec = tmpfs.get("/tmp") if isinstance(tmpfs, dict) else None
        if not isinstance(spec, str) or "size=" not in spec:
            failures.append("bounded /tmp tmpfs is not set")

    for entry in config.get("Env") or []:
        key = str(entry).split("=", 1)[0]
        if key == SECRET_ENV or key.startswith("MCPEVAL_LLM"):
            failures.append(f"LLM credential variable {key} is present in the container environment")
    return failures


def default_runtime(preferred: str | None = None) -> CliRuntime:
    runtime = CliRuntime.detect(preferred)
    if runtime is None:
        raise SandboxUnavailableError("no usable container runtime (docker or podman) was found")
    return runtime
