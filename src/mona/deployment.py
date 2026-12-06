from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import http.client
import json
from pathlib import Path
import os
import re
import subprocess
import time
from typing import Protocol

from mona_subnet.wire import ProtocolError, canonical, decode_record, framed_hash, identifier, require


@dataclass(frozen=True, slots=True)
class Deployment:
    alias: str
    role: str
    root: str
    pm2: str
    process: str
    health_port: int

    def __post_init__(self) -> None:
        for value in (self.alias, self.role, self.process):
            identifier(value)
        require(self.process[0].isalnum() and self.process != "all" and Path(self.root).is_absolute()
                and Path(self.pm2).is_absolute(), "INVALID_DEPLOYMENT")
        require(type(self.health_port) is int and 1 <= self.health_port <= 65_535, "INVALID_HEALTH_PORT")

    @property
    def id(self) -> str:
        return framed_hash("pm2-adapter", asdict(self))


@dataclass(frozen=True, slots=True)
class Launch:
    entrypoint: str

    def __post_init__(self) -> None:
        require(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*(\.[A-Za-z_][A-Za-z_0-9]*)*", self.entrypoint) is not None,
                "INVALID_LAUNCH_ENTRYPOINT")


class Adapter(Protocol):
    def restart(self) -> None: ...
    def healthy(self, release: str) -> bool: ...


class PM2Adapter:
    def __init__(self, deployment: Deployment) -> None:
        self.deployment = deployment

    def _run(self, *args: str) -> bytes:
        try:
            return subprocess.run([self.deployment.pm2, *args], check=True, capture_output=True, timeout=15).stdout
        except (OSError, subprocess.SubprocessError) as error:
            raise ProtocolError("PM2_COMMAND_FAILED") from error

    def restart(self) -> None:
        self._run("restart", self.deployment.process)

    def healthy(self, release: str) -> bool:
        try:
            processes = [item for item in json.loads(self._run("jlist")) if item["name"] == self.deployment.process]
            if len(processes) != 1 or processes[0]["pm2_env"]["status"] != "online":
                return False
            pid = processes[0]["pid"]
            if type(pid) is not int or pid <= 0:
                return False
            with Path(f"/proc/{pid}/environ").open("rb") as environment:
                if f"MONA_RELEASE_ID={release}".encode() not in environment.read(1024 * 1024).split(b"\0"):
                    return False
            request = http.client.HTTPConnection("127.0.0.1", self.deployment.health_port, timeout=1)
            try:
                request.request("GET", "/health")
                response = request.getresponse()
                return response.status == 200 and json.loads(response.read(4096)) == {"release": release, "pid": pid}
            finally:
                request.close()
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            return False


def release_pointer(root: Path) -> str | None:
    try:
        location = os.readlink(root / "current")
    except FileNotFoundError:
        return None
    require(re.fullmatch(r"releases/release-[a-z0-9_]+", location) is not None, "INVALID_RELEASE_POINTER")
    return location.split("/")[1]


def _sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def prepare_release(release: Path, entrypoint: str) -> None:
    with (release / "launch.json").open("xb") as manifest:
        manifest.write(canonical(asdict(Launch(entrypoint))))
        manifest.flush()
        os.fsync(manifest.fileno())
    for directory, _, names in os.walk(release, topdown=False):
        for name in names:
            path = Path(directory, name)
            if not path.is_symlink():
                with path.open("rb") as installed:
                    os.fsync(installed.fileno())
        _sync_directory(Path(directory))
    _sync_directory(release.parent)


def switch(root: Path, release: str) -> None:
    temporary = root / ".next"
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(f"releases/{release}")
    temporary.replace(root / "current")
    _sync_directory(root)


@contextmanager
def serialize(root: Path) -> Iterator[None]:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not root.is_symlink() and root.stat().st_uid == os.getuid() and root.stat().st_mode & 0o077 == 0,
            "UNSAFE_DEPLOYMENT_ROOT")
    with (root / ".lock").open("ab") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def await_health(adapter: Adapter, release: str, wait: float = 15) -> bool:
    deadline = time.monotonic() + wait
    while True:
        if adapter.healthy(release):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def launch(root: Path) -> None:
    release = release_pointer(root)
    require(release is not None, "NO_ACTIVE_RELEASE")
    directory = root / "releases" / release
    configuration = decode_record(Launch, (directory / "launch.json").read_bytes())
    python = directory / "venv/bin/python"
    os.chdir(directory)
    os.execve(python, [str(python), "-I", "-m", configuration.entrypoint], {**os.environ, "MONA_RELEASE_ID": release})
