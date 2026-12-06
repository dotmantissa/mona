from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
import sqlite3
from typing import Protocol

from .protocol import ReleaseIntent
from .wire import Envelope, ProtocolError, require, timestamp


class IntentTrust(Protocol):
    def intent(self, envelope: Envelope) -> ReleaseIntent: ...


class Channel(StrEnum):
    COMMIT = "commit"
    CANDIDATE = "candidate"
    REVEAL = "reveal"
    REFERENCE = "reference"
    CHALLENGE = "challenge"
    ARBITRATION = "arbitration"


@dataclass(frozen=True, slots=True)
class Receipt:
    channel: Channel
    received_at: int
    message: Envelope
    evidence: Envelope | None


@dataclass(frozen=True, slots=True)
class RoundSnapshot:
    intent_id: str
    frozen_at: int
    evaluated_at: int
    receipts: tuple[Receipt, ...]


def _receipts(connection: sqlite3.Connection) -> tuple[Receipt, ...]:
    records = connection.execute("SELECT channel, received_at, message, evidence FROM receipts "
                                 "ORDER BY channel, message_id, evidence_id")
    return tuple(Receipt(Channel(channel), received_at, Envelope.from_bytes(message),
                         Envelope.from_bytes(evidence) if evidence else None)
                 for channel, received_at, message, evidence in records)


def replay_snapshot(path: Path, signed_intent: Envelope, trust: IntentTrust, evaluated_at: int) -> RoundSnapshot:
    intent = trust.intent(signed_intent)
    timestamp(evaluated_at)
    require(evaluated_at >= intent.core.reveal_close, "REVEALS_NOT_CLOSED")
    with closing(sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True)) as connection:
        connection.execute("BEGIN")
        state = connection.execute("SELECT intent_id, last_seen, frozen_at FROM round_state WHERE singleton = 1").fetchone()
        require(state is not None and state[0] == signed_intent.id, "WRONG_JOURNAL_INTENT")
        require(state[2] is not None and evaluated_at <= state[1], "JOURNAL_NOT_FINALIZED")
        return RoundSnapshot(state[0], state[2], evaluated_at, _receipts(connection))


class RoundJournal:
    def __init__(self, path: Path, signed_intent: Envelope, trust: IntentTrust, clock: Callable[[], int]) -> None:
        self._path = path
        self._intent = trust.intent(signed_intent)
        self._intent_id = signed_intent.id
        self._clock = clock
        with self._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS round_state ("
                               "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
                               "intent_id TEXT NOT NULL, last_seen INTEGER NOT NULL, frozen_at INTEGER)")
            connection.execute("CREATE TABLE IF NOT EXISTS receipts ("
                               "channel TEXT NOT NULL, message_id TEXT NOT NULL, evidence_id TEXT NOT NULL, "
                               "received_at INTEGER NOT NULL, message BLOB NOT NULL, evidence BLOB, "
                               "PRIMARY KEY (channel, message_id, evidence_id))")
            state = connection.execute("SELECT intent_id FROM round_state").fetchone()
            if state is None:
                now = self._clock()
                timestamp(now)
                require(self._intent.core.frozen_at <= now < self._intent.core.commit_close, "INTENT_NOT_OPEN")
                connection.execute("INSERT INTO round_state VALUES (1, ?, ?, NULL)", (self._intent_id, now))
            else:
                require(state[0] == self._intent_id, "WRONG_JOURNAL_INTENT")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._path, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("BEGIN IMMEDIATE")
            with connection:
                yield connection
        finally:
            connection.close()

    def _time(self, connection: sqlite3.Connection) -> tuple[int, int | None]:
        last_seen, frozen_at = connection.execute("SELECT last_seen, frozen_at FROM round_state").fetchone()
        now = self._clock()
        timestamp(now)
        require(now >= last_seen, "CLOCK_REGRESSION")
        connection.execute("UPDATE round_state SET last_seen = ?", (now,))
        return now, frozen_at

    @contextmanager
    def _timed(self) -> Iterator[tuple[sqlite3.Connection, int, int | None]]:
        rejection = None
        with self._transaction() as connection:
            now, frozen_at = self._time(connection)
            try:
                yield connection, now, frozen_at
            except ProtocolError as error:
                rejection = error
        if rejection is not None:
            raise rejection

    def freeze_commits(self) -> int:
        with self._timed() as (connection, now, frozen_at):
            if frozen_at is not None:
                return frozen_at
            require(self._intent.core.commit_close <= now < self._intent.core.reveal_close, "OUTSIDE_FREEZE_WINDOW")
            connection.execute("UPDATE round_state SET frozen_at = ?", (now,))
            return now

    def submit(self, channel: Channel, message: Envelope, evidence: Envelope | None = None, *,
               limit_per_issuer: int | None = None) -> Receipt:
        require(isinstance(channel, Channel), "UNKNOWN_CHANNEL")
        require((evidence is not None) == (channel in (Channel.REVEAL, Channel.REFERENCE, Channel.ARBITRATION)),
                "WRONG_EVIDENCE_SHAPE")
        with self._timed() as (connection, now, frozen_at):
            identity = (channel, message.id, evidence.id if evidence else "")
            previous = connection.execute("SELECT received_at FROM receipts "
                                          "WHERE channel = ? AND message_id = ? AND evidence_id = ?", identity).fetchone()
            if previous is not None:
                return Receipt(channel, previous[0], message, evidence)
            if limit_per_issuer is not None:
                entries = connection.execute("SELECT message FROM receipts WHERE channel = ?", (channel,))
                count = sum(Envelope.from_bytes(raw).issuer == message.issuer for (raw,) in entries)
                require(count < limit_per_issuer, "ROUND_ISSUER_RECEIPT_LIMIT")
            if channel is Channel.COMMIT:
                require(now < self._intent.core.commit_close and frozen_at is None, "COMMIT_CLOSED")
            else:
                require(self._intent.core.commit_close <= now < self._intent.core.reveal_close, "OUTSIDE_REVEAL_WINDOW")
                require(frozen_at is not None, "COMMITS_NOT_FROZEN")
            connection.execute("INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?)",
                               (*identity, now, message.to_bytes(), evidence.to_bytes() if evidence else None))
            return Receipt(channel, now, message, evidence)

    def snapshot(self) -> RoundSnapshot:
        with self._timed() as (connection, now, frozen_at):
            require(now >= self._intent.core.reveal_close, "REVEALS_NOT_CLOSED")
            require(frozen_at is not None, "COMMITS_NOT_FROZEN")
            return RoundSnapshot(self._intent_id, frozen_at, now, _receipts(connection))
