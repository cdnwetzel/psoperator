"""R-302 explicit postconditions checked against fresh attested snapshots.

An executed step or planner ``done`` is not success by itself: the caller names
the observable checks (text/element present/absent, frame hash changed/unchanged)
and the gatekeeper verifies them before recording success.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from psoperator.common.schema import PerceptionSnapshot

PostconditionKind = Literal[
    "text_present",
    "text_absent",
    "element_present",
    "element_absent",
    "frame_changed",
    "frame_unchanged",
]
_VALUE_KINDS = frozenset({"text_present", "text_absent", "element_present", "element_absent"})
MAX_POSTCONDITIONS = 16


class Postcondition(BaseModel):
    """One deterministic check over an after-action attested snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: PostconditionKind
    value: str = Field(default="", max_length=512)

    @model_validator(mode="after")
    def _value_required_for_state_checks(self) -> "Postcondition":
        if self.kind in _VALUE_KINDS and not self.value.strip():
            raise ValueError(f"{self.kind} requires a non-empty value")
        return self


def evaluate_postconditions(
    conditions: Sequence[Postcondition],
    before: PerceptionSnapshot,
    after: PerceptionSnapshot,
) -> tuple[str, ...]:
    """Return the unmet conditions in declaration order; empty means all passed."""
    if len(conditions) > MAX_POSTCONDITIONS:
        raise ValueError(f"at most {MAX_POSTCONDITIONS} postconditions per action")
    labels = tuple(e.label.casefold() for e in after.elements)
    element_ids = frozenset(e.element_id for e in after.elements)
    unmet: list[str] = []
    for cond in conditions:
        needle = cond.value.casefold()
        ok = True
        if cond.kind == "text_present":
            ok = any(needle in label for label in labels)
        elif cond.kind == "text_absent":
            ok = not any(needle in label for label in labels)
        elif cond.kind == "element_present":
            ok = cond.value in element_ids
        elif cond.kind == "element_absent":
            ok = cond.value not in element_ids
        elif cond.kind == "frame_changed":
            ok = after.frame_hash != before.frame_hash
        elif cond.kind == "frame_unchanged":
            ok = after.frame_hash == before.frame_hash
        if not ok:
            unmet.append(f"{cond.kind}:{cond.value}" if cond.value else cond.kind)
    return tuple(unmet)


__all__ = ["MAX_POSTCONDITIONS", "Postcondition", "evaluate_postconditions"]
