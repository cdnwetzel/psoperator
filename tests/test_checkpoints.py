"""A10 core CheckpointStore: crash-safe transitions, ordering, no evidence blobs."""

from __future__ import annotations

import sqlite3

import pytest

from psoperator.runtime.checkpoints import (
    CheckpointAmbiguous,
    CheckpointLocked,
    CheckpointMismatch,
    CheckpointStore,
)

JOURNEY = "d" * 64
INSPECTION = "e" * 64
STEPS = ["preflight", "fill-form", "submit-click", "verify-file"]


def _store(tmp_path, now=1000.0):
    return CheckpointStore(tmp_path / "checkpoints.db", clock=lambda: now)


def test_schema_has_no_evidence_blobs(tmp_path):
    _store(tmp_path)
    with sqlite3.connect(tmp_path / "checkpoints.db") as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(run_steps)")]
    assert cols == ["run_id", "step_index", "name", "status", "audit_seq", "bundle_digest", "ts"]
    assert "evidence_json" not in cols


def test_start_run_and_invalid_inputs(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    assert [s.status for s in store.steps(run_id)] == ["pending"] * 4
    for bad_hash in ("D" * 64, "short", None):
        with pytest.raises(ValueError):
            store.start_run(bad_hash, STEPS)
    for bad_steps in ([], "abc", ["dup", "dup"], ["  "], ["x" * 129]):
        with pytest.raises(ValueError):
            store.start_run(JOURNEY, bad_steps)


def test_crash_mid_step_leaves_running_row_and_blocks_next_step(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    for i in (0, 1):
        store.begin_step(run_id, i, STEPS[i])
        store.complete_step(run_id, i, status="verified", audit_seq=10 + i, bundle_digest="a" * 64)
    store.begin_step(run_id, 2, STEPS[2])
    # Simulated crash before complete_step: step 2 stays 'running' on disk.
    assert store.steps(run_id)[2].status == "running"
    for idx in (2, 3):
        with pytest.raises(CheckpointAmbiguous) as blocked:
            store.begin_step(run_id, idx, STEPS[idx])
        assert blocked.value.exit_code == 3
    store.finish_run(run_id, "halted")
    with pytest.raises(CheckpointMismatch):
        store.begin_step(run_id, 2, STEPS[2])
    with pytest.raises(CheckpointMismatch):
        store.complete_step(run_id, 2, status="verified", audit_seq=12)
    with pytest.raises(CheckpointMismatch):
        store.finish_run(run_id, "failed")
    with pytest.raises(CheckpointMismatch):
        store.finish_run(run_id, "completed")


def test_cannot_skip_unverified_steps_or_complete_open_run(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    with pytest.raises(CheckpointAmbiguous):
        store.begin_step(run_id, 1, STEPS[1])
    with pytest.raises(CheckpointMismatch):
        store.finish_run(run_id, "completed")
    store.begin_step(run_id, 0, STEPS[0])
    store.complete_step(run_id, 0, status="failed")
    store.begin_step(run_id, 0, STEPS[0])
    store.complete_step(run_id, 0, status="verified", audit_seq=1)
    assert store.steps(run_id)[0].audit_seq == 1


def test_complete_step_validates_audit_digest_and_running_state(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    with pytest.raises(CheckpointMismatch):
        store.complete_step(run_id, 0, status="verified", audit_seq=1)
    store.begin_step(run_id, 0, STEPS[0])
    for bad_seq in (0, -1, True, "1"):
        with pytest.raises(ValueError):
            store.complete_step(run_id, 0, status="verified", audit_seq=bad_seq)
    with pytest.raises(ValueError):
        store.complete_step(run_id, 0, status="verified", audit_seq=1, bundle_digest="bad")
    with pytest.raises(ValueError):
        store.complete_step(run_id, 0, status="verified", audit_seq=None)
    store.complete_step(run_id, 0, status="verified", audit_seq=1)
    assert store.steps(run_id)[0].status == "verified"


def test_get_run_tracks_completion_timestamp(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, ["only"])
    assert store.get_run(run_id).finished_at is None
    store.begin_step(run_id, 0, "only")
    store.complete_step(run_id, 0, status="verified", audit_seq=1)
    store.finish_run(run_id, "completed")
    run = store.get_run(run_id)
    assert run is not None and run.status == "completed" and run.finished_at == 1000.0
    assert store.get_run("missing") is None


def test_crash_mid_mutating_step_blocks_resume_until_human_resolves(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    for i in (0, 1):
        store.begin_step(run_id, i, STEPS[i])
        store.complete_step(run_id, i, status="verified", audit_seq=10 + i)
    store.begin_step(run_id, 2, STEPS[2])
    # Crash leaves status='running' and step 2 'running'; resume must refuse exit 3.
    with pytest.raises(CheckpointAmbiguous) as blocked:
        store.resume(run_id, JOURNEY)
    assert blocked.value.exit_code == 3 and store.steps(run_id)[2].status == "running"
    store.resolve_step(run_id, 2, resolution="verified", inspection_sha256=INSPECTION, audit_seq=12)
    with store.open_run(run_id, JOURNEY, resume=True) as session:
        assert session.plan.next_index == 3
        session.begin_step(3, STEPS[3])
        session.complete_step(3, status="verified", audit_seq=13)
        session.finish_run("completed")
    with pytest.raises(CheckpointMismatch):
        store.resume(run_id, JOURNEY)


def test_resume_refuses_hash_mismatch_and_live_writer(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    with pytest.raises(CheckpointMismatch) as mismatch:
        store.resume(run_id, "0" * 64)
    assert mismatch.value.exit_code == 2
    with pytest.raises(CheckpointMismatch):
        store.resume("missing-run", JOURNEY)
    with store.open_run(run_id, JOURNEY) as session:
        session.begin_step(0, STEPS[0])
        session.complete_step(0, status="verified", audit_seq=5)
        with pytest.raises(CheckpointLocked):
            store.resume(run_id, JOURNEY)
        with pytest.raises(CheckpointLocked):
            store.resolve_step(run_id, 0, resolution="failed", inspection_sha256=INSPECTION)


def test_resolve_failed_and_clean_failure_resume_without_rerunning_verified(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, STEPS)
    store.begin_step(run_id, 0, STEPS[0])
    store.complete_step(run_id, 0, status="verified", audit_seq=5)
    store.begin_step(run_id, 1, STEPS[1])
    store.complete_step(run_id, 1, status="failed")
    store.finish_run(run_id, "halted")
    with store.open_run(run_id, JOURNEY, resume=True) as session:
        assert session.plan.next_index == 1 and session.plan.steps[0].audit_seq == 5
        with pytest.raises(CheckpointMismatch):
            session.begin_step(0, STEPS[0])
        session.begin_step(1, STEPS[1])
        session.complete_step(1, status="outcome_unknown")
    with pytest.raises(CheckpointAmbiguous):
        store.resume(run_id, JOURNEY)
    for bad_seq in (True, 0, -1):
        with pytest.raises(ValueError):
            store.resolve_step(
                run_id, 1, resolution="verified", inspection_sha256=INSPECTION, audit_seq=bad_seq
            )
    store.resolve_step(run_id, 1, resolution="failed", inspection_sha256=INSPECTION)
    assert store.resume(run_id, JOURNEY).next_index == 1
    for bad_id in ("../evil", "a/b", "x" * 65):
        with pytest.raises(ValueError):
            with store.hold_lock(bad_id):
                pass


def test_resolve_final_step_and_closed_session_rejected(tmp_path):
    store = _store(tmp_path)
    run_id = store.start_run(JOURNEY, ["only"])
    with store.open_run(run_id, JOURNEY) as session:
        session.begin_step(0, "only")
        session.complete_step(0, status="outcome_unknown")
        stale = session
    with pytest.raises(CheckpointMismatch):
        stale.begin_step(0, "only")
    store.resolve_step(run_id, 0, resolution="verified", inspection_sha256=INSPECTION, audit_seq=7)
    with store.open_run(run_id, JOURNEY, resume=True) as session:
        assert session.plan.next_index == 1
        session.finish_run("completed")
    assert store.get_run(run_id).status == "completed"
