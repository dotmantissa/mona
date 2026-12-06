from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, closing
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from pathlib import Path
import sqlite3

from mona_subnet.wire import canonical, decode_record, digest, framed_hash, identifier, require, timestamp

from .models import Artifact
from .revocations import RevocationBundle, RevocationState


class Status(StrEnum):
    STAGED = "STAGED"
    PROMOTING = "PROMOTING"
    ACTIVE = "ACTIVE"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class Observation:
    profile: str
    deployment: str
    role: str
    plan_id: str
    report_id: str
    artifacts: tuple[Artifact, ...]
    observed_at: int
    status: str
    previous_active_id: str

    def __post_init__(self) -> None:
        identifier(self.profile)
        identifier(self.deployment)
        identifier(self.role)
        digest(self.plan_id)
        digest(self.report_id)
        if self.previous_active_id:
            digest(self.previous_active_id)
        require(self.status in {item.value for item in Status}, "INVALID_RECEIPT_STATUS")
        timestamp(self.observed_at)

    @property
    def id(self) -> str:
        return framed_hash("install-observation", asdict(self))


@dataclass(frozen=True, slots=True)
class Entry:
    release: str
    observation: Observation
    evidence_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        identifier(self.release)
        for value in self.evidence_ids:
            digest(value)

    def transition(self, status: Status, now: int) -> Entry:
        return replace(self, observation=replace(self.observation, status=status.value, observed_at=now))


class State:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def _connect(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        target = str(self.path) if write else (f"{self.path.resolve().as_uri()}?mode=ro" if self.path.exists() else ":memory:")
        with closing(sqlite3.connect(target, uri=not write)) as connection, connection:
            if write or target == ":memory:":
                connection.executescript("""
                    CREATE TABLE IF NOT EXISTS events (
                        seq INTEGER PRIMARY KEY, profile TEXT NOT NULL, deployment TEXT NOT NULL,
                        observation BLOB NOT NULL);
                    CREATE INDEX IF NOT EXISTS events_by_scope ON events(profile, deployment, seq);
                    CREATE TABLE IF NOT EXISTS revocations (profile TEXT PRIMARY KEY, state BLOB NOT NULL);
                    CREATE TABLE IF NOT EXISTS policies (profile TEXT PRIMARY KEY, version INTEGER NOT NULL, id TEXT NOT NULL);
                    CREATE TABLE IF NOT EXISTS alerts (profile TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(profile,id));
                    CREATE TABLE IF NOT EXISTS shared_status (
                        scope TEXT PRIMARY KEY, revision INTEGER NOT NULL, id TEXT NOT NULL, forked INTEGER NOT NULL);
                """)
            if write:
                connection.execute("PRAGMA synchronous = FULL")
                connection.execute("BEGIN IMMEDIATE")
            yield connection

    def entries(self, profile: str, deployment: str) -> tuple[Entry, ...]:
        with self._connect() as connection:
            return tuple(decode_record(Entry, row[0]) for row in connection.execute(
                "SELECT observation FROM events WHERE profile = ? AND deployment = ? ORDER BY seq", (profile, deployment)))

    def append(self, entry: Entry) -> None:
        with self._connect(write=True) as connection:
            connection.execute("INSERT INTO events(profile, deployment, observation) VALUES (?, ?, ?)",
                               (entry.observation.profile, entry.observation.deployment, canonical(asdict(entry))))

    def floor_policy(self, profile: str, version: int, envelope_id: str, *, persist: bool) -> None:
        with self._connect(write=persist) as connection:
            floor = connection.execute("SELECT version, id FROM policies WHERE profile = ?", (profile,)).fetchone()
            require(floor is None or version > floor[0] or (version, envelope_id) == floor, "POLICY_ROLLBACK_OR_FORK")
            if persist and (floor is None or version > floor[0]):
                connection.execute("INSERT OR REPLACE INTO policies VALUES (?, ?, ?)", (profile, version, envelope_id))

    @staticmethod
    def _read_revocations(connection: sqlite3.Connection, profile: str) -> RevocationState:
        row = connection.execute("SELECT state FROM revocations WHERE profile = ?", (profile,)).fetchone()
        return decode_record(RevocationState, row[0]) if row else RevocationState()

    def revocations(self, profile: str) -> RevocationState:
        with self._connect() as connection:
            return self._read_revocations(connection, profile)

    def import_revocations(self, profile: str, bundle: RevocationBundle, envelope_id: str, now: int, *,
                           persist: bool) -> RevocationState:
        require(bundle.profile == profile, "WRONG_REVOCATION_SCOPE")
        with self._connect(write=persist) as connection:
            state = self._read_revocations(connection, profile).advance(bundle, envelope_id, now)
            if persist:
                connection.execute("INSERT OR REPLACE INTO revocations VALUES (?, ?)", (profile, canonical(asdict(state))))
            return state

    def claim_alert(self, profile: str, alert_id: str) -> bool:
        with self._connect(write=True) as connection:
            return connection.execute("INSERT OR IGNORE INTO alerts VALUES (?, ?)", (profile, alert_id)).rowcount == 1

    def floor_status(self, scope: str, lineage: tuple[str, ...], *, persist: bool) -> None:
        require(bool(lineage), "SHARED_STATUS_MISSING")
        forked = False
        with self._connect(write=persist) as connection:
            if not connection.execute("SELECT 1 FROM sqlite_master WHERE name = 'shared_status'").fetchone():
                return
            floor = connection.execute("SELECT revision, id, forked FROM shared_status WHERE scope = ?", (scope,)).fetchone()
            if floor is not None:
                revision, head, flagged = floor
                require(not flagged, "SHARED_STATUS_FORK")
                require(len(lineage) >= revision, "SHARED_STATUS_ROLLBACK")
                forked = lineage[revision - 1] != head
            if persist and forked:
                connection.execute("UPDATE shared_status SET forked = 1 WHERE scope = ?", (scope,))
            elif persist and (floor is None or len(lineage) > floor[0]):
                connection.execute("INSERT OR REPLACE INTO shared_status VALUES (?, ?, ?, 0)",
                                   (scope, len(lineage), lineage[-1]))
        require(not forked, "SHARED_STATUS_FORK")
