"""Durable identities, nonce consumption and audit adapted from the MIT core."""

import json
import logging
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.crypto import handshake_message, hash_token, new_nonce
from app.models import Envelope
from engine.policy import Evidence

type Source = Literal["issuer", "resource"]
type Clock = Callable[[], float]
log = logging.getLogger("taskbound.events")

SHARED = """
CREATE TABLE IF NOT EXISTS service (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS challenges (
    nonce TEXT PRIMARY KEY, digest TEXT NOT NULL, agent TEXT NOT NULL,
    expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outstanding ON challenges(agent, used, expires);
CREATE INDEX IF NOT EXISTS stale ON challenges(expires);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, trace TEXT NOT NULL, decision TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS by_trace ON audit(trace,seq);
"""
ISSUING = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY, pem TEXT NOT NULL, thumbprint TEXT NOT NULL UNIQUE,
    version INTEGER NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL,
    policy TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS pins (thumbprint TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS grants (
    jti TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id), digest TEXT NOT NULL,
    version INTEGER NOT NULL, revision INTEGER NOT NULL, expires INTEGER NOT NULL, trace TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS agent_grants ON grants(agent_id,revoked);
"""
RECEIVING = """
CREATE TABLE IF NOT EXISTS invoices (id TEXT PRIMARY KEY, cents INTEGER NOT NULL);
INSERT OR IGNORE INTO invoices VALUES ('invoice-42', 3725);
CREATE TABLE IF NOT EXISTS effects (agent TEXT NOT NULL, resource TEXT NOT NULL, receipt TEXT NOT NULL UNIQUE,
    PRIMARY KEY(agent,resource));
"""


class Rejected(Exception):
    def __init__(self, code: str, status: int = 403) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.trace_id = new_nonce()


@dataclass
class Attempt:
    conn: sqlite3.Connection
    event: str
    now: int
    trace_id: str = field(default_factory=new_nonce)
    agent: str | None = None
    code: str = "ok"
    evidence: Evidence | None = None
    reference: str | None = None

    def require(self, passed: bool, code: str, status: int = 403) -> None:
        if not passed:
            raise Rejected(code, status)

    def save(self, value: Envelope) -> Envelope:
        self.conn.execute("DELETE FROM challenges WHERE expires<=?", (self.now - 300,))
        agent = value.intent.agent_id
        count = self.conn.execute(
            "SELECT COUNT(*) FROM challenges WHERE agent=? AND expires>? AND used=0",
            (agent, self.now),
        ).fetchone()[0]
        self.require(count < 32, "challenge_limit", 429)
        self.conn.execute(
            "INSERT INTO challenges(nonce,digest,agent,expires) VALUES(?,?,?,?)",
            (
                hash_token(value.nonce),
                hash_token(handshake_message(value).decode()),
                agent,
                value.expires_at,
            ),
        )
        return value

    def consume(self, value: Envelope) -> None:
        digest = hash_token(handshake_message(value).decode())
        cur = self.conn.execute(
            "UPDATE challenges SET used=1 WHERE nonce=? AND digest=? AND used=0",
            (hash_token(value.nonce), digest),
        )
        if self.evidence:
            self.evidence.fresh = cur.rowcount == 1 and self.now < value.expires_at
        self.require(cur.rowcount == 1, "challenge_invalid", 401)
        self.trace_id = value.trace_id
        self.agent = value.intent.agent_id
        self.require(self.now < value.expires_at, "challenge_expired", 401)


class Store:
    def __init__(self, path: str, source: Source, clock: Clock) -> None:
        self.source = source
        self.clock = clock
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=5)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA foreign_keys=ON")
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, 1}:
                raise ValueError("unsupported store revision")
            if (
                version == 0
                and self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchone()
            ):
                raise ValueError("not a Taskbound database")
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=FULL")
            if version == 0:
                self.conn.executescript(
                    "BEGIN IMMEDIATE;" + SHARED + (ISSUING if source == "issuer" else RECEIVING)
                )
                self.conn.execute("INSERT INTO service VALUES(?)", (source,))
                self.conn.execute("PRAGMA user_version=1")
                self.conn.commit()
            if [r[0] for r in self.conn.execute("SELECT name FROM service")] != [source]:
                raise ValueError("wrong service database")
        except Exception:
            self.conn.close()
            raise

    def close(self) -> None:
        self.conn.close()

    def record(self, a: Attempt, decision: str) -> str:
        data: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(a.now, UTC).isoformat().replace("+00:00", "Z"),
            "source": self.source,
            "event_id": new_nonce(),
            "trace_id": a.trace_id,
            "agent_id": a.agent,
            "event": a.event,
            "decision": decision,
            "code": a.code,
            "severity": "info" if decision == "allow" else "warning",
            "reference": a.reference,
        }
        if a.evidence is not None:
            data["policy"] = a.evidence.explain()
        raw = json.dumps(data, sort_keys=True, separators=(",", ":"))
        self.conn.execute(
            "INSERT INTO audit(trace,decision,data) VALUES (?,?,?)", (a.trace_id, decision, raw)
        )
        return raw

    @contextmanager
    def operation(
        self,
        event: str,
        *,
        trace: str | None = None,
        agent: str | None = None,
        evidence: Evidence | None = None,
    ) -> Iterator[Attempt]:
        # Anticipated denials commit the burned nonce and reason. Unexpected
        # failures (including a failed audit write) roll back all local mutations.
        denial = None
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                a = Attempt(
                    self.conn,
                    event,
                    int(self.clock()),
                    trace or new_nonce(),
                    agent,
                    evidence=evidence,
                )
                try:
                    yield a
                except Rejected as error:
                    error.trace_id = a.trace_id
                    denial = error
                    a.code = error.code
                raw = self.record(a, "deny" if denial else "allow")
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise
        log.info(raw)
        if denial:
            raise denial

    def events(self, after: int, limit: int, trace: str | None) -> list[dict[str, Any]]:
        with self.lock:
            if trace is not None:
                rows = self.conn.execute(
                    "SELECT seq,data FROM audit WHERE trace=? AND seq>? ORDER BY seq LIMIT ?",
                    (trace, after, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT seq,data FROM audit WHERE seq>? ORDER BY seq LIMIT ?", (after, limit)
                ).fetchall()
            return [{"seq": row["seq"], **json.loads(row["data"])} for row in rows]

    def metrics(self) -> dict[str, int]:
        with self.lock:
            counts = {
                r[0]: r[1]
                for r in self.conn.execute("SELECT decision,count(*) FROM audit GROUP BY decision")
            }
            if self.source == "issuer":
                counts["agents"] = self.conn.execute("SELECT count(*) FROM agents").fetchone()[0]
                counts["current_grants"] = self.conn.execute(
                    "SELECT count(*) FROM grants WHERE revoked=0 AND expires>?",
                    (int(self.clock()),),
                ).fetchone()[0]
            else:
                counts["effects"] = self.conn.execute("SELECT count(*) FROM effects").fetchone()[0]
            return counts
