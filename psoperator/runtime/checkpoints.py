"""A10 crash-safe SQLite step checkpoints and explicit ``--resume`` sessions.

Step proof lives in ``psoperator``'s hash-chained ``AuditLog`` (referenced by
``audit_seq``) and the RL-011-redacted v2 bundle (``bundle_digest``); arbitrary
``evidence_json`` blobs are never stored here. A step transitions to
``running`` and commits **before** any mutation is sent. ``open_run(..., resume=True)``
is explicit, holds a per-run OS lock across the session, refuses a
``journey_sha256`` mismatch (exit 2), and refuses with exit 3 if any prior step
is ``running`` or ``outcome_unknown`` until a human calls ``resolve_step``.
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, nullcontext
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

    @contextmanager
    def hold_lock(self, run_id: str) -> Iterator[None]:
        """Hold an OS-level single-writer lock for ``run_id`` (released on crash)."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", run_id):
            raise ValueError("run_id must be a 1..64 character filename-safe token")
        fd = os.open(f"{self._db_path}.{run_id}.lock", os.O_CREAT | os.O_RDWR, 0o600)
        acquired = False
        try:
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError as exc:
                raise CheckpointLocked(f"run {run_id} is locked by another writer") from exc
            yield
        finally:
            try:
                if acquired:
                    if os.name == "nt":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @contextmanager
    def open_run(
        self, run_id: str, journey_sha256: str, *, resume: bool = False
    ) -> Iterator[RunSession]:
        """Hold the single-writer lock across a run or explicit resume session."""
        _check_sha256(journey_sha256, "journey_sha256")
        with self.hold_lock(run_id):
            with self._tx() as conn:
                run = conn.execute(
                    "SELECT journey_sha256, status FROM runs WHERE id = ?", (run_id,)
                ).fetchone()
                if run is None:
                    raise CheckpointMismatch(f"unknown run_id {run_id!r}")
                if run["journey_sha256"] != journey_sha256:
                    raise CheckpointMismatch("journey_sha256 does not match the stored run")
                steps = self._rows(conn, run_id)
                if resume:
                    if run["status"] == "completed":
                        raise CheckpointMismatch(f"run {run_id} is already completed")
                    ambiguous = [s for s in steps if s.status in _AMBIGUOUS]
                    if ambiguous:
                        detail = ", ".join(f"{s.step_index}:{s.name}={s.status}" for s in ambiguous)
                        raise CheckpointAmbiguous(
                            f"refusing resume with ambiguous step state: {detail}"
                        )
                    conn.execute("UPDATE runs SET status = 'resuming' WHERE id = ?", (run_id,))
                elif run["status"] not in ("running", "resuming"):
                    raise CheckpointMismatch(f"run {run_id} is not active")
            session = RunSession(self, run_id, ResumePlan(run_id, steps))
            try:
                yield session
            finally:
                session._closed = True

    def resume(self, run_id: str, journey_sha256: str) -> ResumePlan:
        """Validate resumability under the writer lock and return the plan."""
        with self.open_run(run_id, journey_sha256, resume=True) as session:
            return session.plan

    def resolve_step(
        self,
        run_id: str,
        step_index: int,
        *,
        resolution: Literal["verified", "failed"],
        inspection_sha256: str,
        audit_seq: int | None = None,
        _lock_held: bool = False,
    ) -> None:
        """Record an explicit human disposition after inspecting the target app."""
        if resolution not in ("verified", "failed"):
            raise ValueError("resolution must be 'verified' or 'failed'")
        _check_sha256(inspection_sha256, "inspection_sha256")
        _check_audit_seq(audit_seq, required=resolution == "verified")
        now = self._clock()
        lock = self.hold_lock(run_id) if not _lock_held else nullcontext()
        with lock, self._tx() as conn:
            row = conn.execute(
                "SELECT status FROM run_steps WHERE run_id = ? AND step_index = ?",
                (run_id, step_index),
            ).fetchone()
            if row is None or row["status"] not in _AMBIGUOUS:
                raise CheckpointMismatch("only a running or outcome_unknown step can be resolved")
            digest = inspection_sha256 if resolution == "verified" else None
            conn.execute(
                "UPDATE run_steps SET status = ?, audit_seq = ?, "
                "bundle_digest = COALESCE(bundle_digest, ?), ts = ? "
                "WHERE run_id = ? AND step_index = ?",
                (resolution, audit_seq, digest, now, run_id, step_index),
            )
            conn.execute(
                "UPDATE runs SET status = 'halted', finished_at = ? "
                "WHERE id = ? AND status != 'completed'",
                (now, run_id),
            )


@dataclass(frozen=True)
class ResumePlan:
    run_id: str
    steps: tuple[StepRow, ...]

    @property
    def next_index(self) -> int:
        for row in self.steps:
            if row.status not in ("verified", "skipped"):
                return row.step_index
        return len(self.steps)


@dataclass
class RunSession:
    """A lock-holding run or resume session for a journey runner."""

    store: CheckpointStore
    run_id: str
    plan: ResumePlan
    _closed: bool = False

    def _ensure_open(self) -> None:
        if self._closed:
            raise CheckpointMismatch("run session is closed")

    def begin_step(self, step_index: int, name: str) -> None:
        self._ensure_open()
        self.store.begin_step(self.run_id, step_index, name)

    def complete_step(self, step_index: int, **kw: object) -> None:
        self._ensure_open()
        self.store.complete_step(self.run_id, step_index, **kw)  # type: ignore[arg-type]

    def finish_run(self, status: Literal["completed", "halted", "failed"]) -> None:
        self._ensure_open()
        self.store.finish_run(self.run_id, status)

    def resolve_step(self, step_index: int, **kw: object) -> None:
        self._ensure_open()
        self.store.resolve_step(self.run_id, step_index, _lock_held=True, **kw)  # type: ignore[arg-type]
