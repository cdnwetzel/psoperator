"""A10 crash-safe SQLite step checkpoints (core store).

Step proof lives in ``psoperator``'s hash-chained ``AuditLog`` (referenced by
``audit_seq``) and the RL-011-redacted v2 bundle (``bundle_digest``); arbitrary
``evidence_json`` blobs are never stored here. A step transitions to
``running`` and commits **before** any mutation is sent, and a step can only
start once every prior step is ``verified`` or ``skipped``.
"""

from __future__ import annotations

import re
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

StepStatus = Literal["pending", "running", "verified", "failed", "skipped", "outcome_unknown"]
_AMBIGUOUS = frozenset({"running", "outcome_unknown"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    journey_sha256 TEXT NOT NULL CHECK (length(journey_sha256) = 64),
    status TEXT NOT NULL CHECK (status IN ('running', 'resuming', 'completed', 'halted', 'failed')),
    started_at REAL NOT NULL,
    finished_at REAL
);
CREATE TABLE IF NOT EXISTS run_steps (
    run_id TEXT NOT NULL REFERENCES runs(id),
    step_index INTEGER NOT NULL CHECK (step_index >= 0),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    status TEXT NOT NULL CHECK (status IN (
        'pending', 'running', 'verified', 'failed', 'skipped', 'outcome_unknown'
    )),
    audit_seq INTEGER CHECK (audit_seq IS NULL OR audit_seq >= 1),
    bundle_digest TEXT CHECK (bundle_digest IS NULL OR length(bundle_digest) = 64),
    ts REAL NOT NULL,
    PRIMARY KEY (run_id, step_index)
);
"""


class CheckpointError(RuntimeError):
    exit_code = 2


class CheckpointMismatch(CheckpointError):
    """Exit 2: unknown run, journey hash mismatch, completed run, or invalid transition."""

    exit_code = 2


class CheckpointLocked(CheckpointError):
    """Exit 2: another writer holds the run lock."""

    exit_code = 2


class CheckpointAmbiguous(CheckpointError):
    """Exit 3: a running/outcome_unknown or unverified prior step blocks progress."""

    exit_code = 3


@dataclass(frozen=True)
class RunRow:
    id: str
    journey_sha256: str
    status: str
    started_at: float
    finished_at: float | None


@dataclass(frozen=True)
class StepRow:
    step_index: int
    name: str
    status: StepStatus
    audit_seq: int | None
    bundle_digest: str | None
    ts: float


def _check_sha256(value: str, label: str) -> None:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{label} must be 64 lowercase hex characters")


def _check_audit_seq(audit_seq: int | None, *, required: bool = False) -> None:
    if audit_seq is None:
        if required:
            raise ValueError("verified steps must reference a gatekeeper audit_seq")
        return
    if type(audit_seq) is not int or audit_seq < 1:
        raise ValueError("audit_seq must be a positive integer or None")


class CheckpointStore:
    def __init__(self, db_path: str | Path, *, clock: Callable[[], float] = time.time) -> None:
        self._db_path = str(db_path)
        self._clock = clock
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            conn.commit()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path, timeout=10.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA synchronous = FULL")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def start_run(self, journey_sha256: str, step_names: Sequence[str]) -> str:
        _check_sha256(journey_sha256, "journey_sha256")
        if isinstance(step_names, (str, bytes)) or not step_names or len(step_names) > 1000:
            raise ValueError("step_names must contain 1..1000 entries")
        for name in step_names:
            if not isinstance(name, str) or not name.strip() or len(name) > 128:
                raise ValueError("every step name must be 1..128 non-blank characters")
        if len(set(step_names)) != len(step_names):
            raise ValueError("step names must be unique within a run")
        run_id = uuid.uuid4().hex
        now = self._clock()
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO runs (id, journey_sha256, status, started_at) "
                "VALUES (?, ?, 'running', ?)",
                (run_id, journey_sha256, now),
            )
            conn.executemany(
                "INSERT INTO run_steps (run_id, step_index, name, status, ts) "
                "VALUES (?, ?, ?, 'pending', ?)",
                [(run_id, i, name, now) for i, name in enumerate(step_names)],
            )
        return run_id

    @staticmethod
    def _rows(conn: sqlite3.Connection, run_id: str) -> tuple[StepRow, ...]:
        return tuple(
            StepRow(
                r["step_index"], r["name"], r["status"], r["audit_seq"], r["bundle_digest"], r["ts"]
            )
            for r in conn.execute(
                "SELECT step_index, name, status, audit_seq, bundle_digest, ts "
                "FROM run_steps WHERE run_id = ? ORDER BY step_index",
                (run_id,),
            )
        )

    def begin_step(self, run_id: str, step_index: int, name: str) -> None:
        """Commit ``status='running'`` before acting; never skip an unverified/ambiguous step."""
        now = self._clock()
        with self._tx() as conn:
            run = conn.execute("SELECT status FROM runs WHERE id = ?", (run_id,)).fetchone()
            if run is None or run["status"] not in ("running", "resuming"):
                raise CheckpointMismatch(f"run {run_id!r} is not active")
            row = conn.execute(
                "SELECT name, status FROM run_steps WHERE run_id = ? AND step_index = ?",
                (run_id, step_index),
            ).fetchone()
            if row is not None and row["name"] == name and row["status"] in _AMBIGUOUS:
                raise CheckpointAmbiguous(f"step {step_index}:{name!r} is {row['status']}")
            if row is None or row["name"] != name or row["status"] not in ("pending", "failed"):
                state = row["status"] if row else None
                raise CheckpointMismatch(f"step {step_index}:{name!r} not pending ({state})")
            blockers = conn.execute(
                "SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND ("
                "status IN ('running', 'outcome_unknown') OR "
                "(step_index < ? AND status NOT IN ('verified', 'skipped')))",
                (run_id, step_index),
            ).fetchone()[0]
            if blockers:
                raise CheckpointAmbiguous(
                    f"step {step_index} has unverified or ambiguous prior steps"
                )
            conn.execute(
                "UPDATE run_steps SET status = 'running', audit_seq = NULL, "
                "bundle_digest = NULL, ts = ? WHERE run_id = ? AND step_index = ?",
                (now, run_id, step_index),
            )

    def complete_step(
        self,
        run_id: str,
        step_index: int,
        *,
        status: Literal["verified", "failed", "skipped", "outcome_unknown"],
        audit_seq: int | None = None,
        bundle_digest: str | None = None,
    ) -> None:
        if status not in ("verified", "failed", "skipped", "outcome_unknown"):
            raise ValueError(f"invalid terminal step status {status!r}")
        _check_audit_seq(audit_seq, required=status == "verified")
        if bundle_digest is not None:
            _check_sha256(bundle_digest, "bundle_digest")
        now = self._clock()
        with self._tx() as conn:
            run = conn.execute("SELECT status FROM runs WHERE id = ?", (run_id,)).fetchone()
            if run is None or run["status"] not in ("running", "resuming"):
                raise CheckpointMismatch(f"run {run_id!r} is not active")
            cur = conn.execute(
                "UPDATE run_steps SET status = ?, audit_seq = ?, bundle_digest = ?, ts = ? "
                "WHERE run_id = ? AND step_index = ? AND status = 'running'",
                (status, audit_seq, bundle_digest, now, run_id, step_index),
            )
            if cur.rowcount != 1:
                raise CheckpointMismatch(f"step {step_index} of {run_id} is not running")

    def finish_run(self, run_id: str, status: Literal["completed", "halted", "failed"]) -> None:
        """Mark an active run finished; ``completed`` requires every step verified or skipped."""
        if status not in ("completed", "halted", "failed"):
            raise ValueError("invalid run status")
        now = self._clock()
        with self._tx() as conn:
            run = conn.execute("SELECT status FROM runs WHERE id = ?", (run_id,)).fetchone()
            if run is None or run["status"] not in ("running", "resuming"):
                raise CheckpointMismatch(f"run {run_id!r} is not active")
            if status == "completed":
                open_steps = conn.execute(
                    "SELECT COUNT(*) FROM run_steps WHERE run_id = ? "
                    "AND status NOT IN ('verified', 'skipped')",
                    (run_id,),
                ).fetchone()[0]
                if open_steps:
                    raise CheckpointMismatch("cannot complete a run with unverified steps")
            conn.execute(
                "UPDATE runs SET status = ?, finished_at = ? WHERE id = ?",
                (status, now, run_id),
            )

    def steps(self, run_id: str) -> tuple[StepRow, ...]:
        with self._connect() as conn:
            return self._rows(conn, run_id)

    def get_run(self, run_id: str) -> RunRow | None:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT id, journey_sha256, status, started_at, finished_at FROM runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            return (
                RunRow(r["id"], r["journey_sha256"], r["status"], r["started_at"], r["finished_at"])
                if r
                else None
            )
