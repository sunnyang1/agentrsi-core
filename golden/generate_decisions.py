"""Export Python gate decisions as differential vectors for Rust conformance."""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
FIDES = next((p for p in (CORE / "FIDES", CORE.parent / "FIDES") if p.is_dir()), CORE.parent / "FIDES")
sys.path.insert(0, str(FIDES))

from adl_lite.maat.anchor import AnchorSpec  # noqa: E402
from adl_lite.maat.gates import GateKeeper, HandoffContext  # noqa: E402
from adl_lite.maat.locks import ResourceLockManager  # noqa: E402
from adl_lite.agents.task import TaskStatus  # noqa: E402
from adl_lite.models import EventType  # noqa: E402


def main() -> None:
    anchor = AnchorSpec()
    cases = [
        {
            "name": "create_ok",
            "event_type": EventType.TASK_CREATE,
            "actor": "planner",
            "payload": {
                "objective": "x",
                "required_capabilities": [],
                "priority": 0,
            },
            "current_status": TaskStatus.OPEN,
        },
        {
            "name": "claim_ok",
            "event_type": EventType.TASK_CLAIM,
            "actor": "did:key:zA",
            "payload": {"agent_did": "did:key:zA"},
            "current_status": TaskStatus.ASSIGNED,
        },
        {
            "name": "submit_ok",
            "event_type": EventType.TASK_SUBMIT,
            "actor": "did:key:zA",
            "payload": {"result_ref": "r1", "summary": "s", "confidence": 0.5},
            "current_status": TaskStatus.IN_PROGRESS,
        },
        {
            "name": "bad_transition_claim_on_closed",
            "event_type": EventType.TASK_CLAIM,
            "actor": "did:key:zA",
            "payload": {"agent_did": "did:key:zA"},
            "current_status": TaskStatus.CLOSED,
        },
        {
            "name": "missing_structure_submit",
            "event_type": EventType.TASK_SUBMIT,
            "actor": "did:key:zA",
            "payload": {"summary": "s"},
            "current_status": TaskStatus.IN_PROGRESS,
        },
    ]
    rows = []
    for case in cases:
        locks = ResourceLockManager()
        keeper = GateKeeper(anchor, locks, agents=None)
        ctx = HandoffContext(
            task_id="task:diff",
            event_type=case["event_type"],
            actor=case["actor"],
            payload=case["payload"],
            current_status=case["current_status"],
        )
        verdict = keeper.validate(ctx)
        rows.append(
            {
                "name": case["name"],
                "event_type": case["event_type"].value,
                "actor": case["actor"],
                "payload": case["payload"],
                "current_status": case["current_status"].value,
                "allowed": verdict.allowed,
                "gate": verdict.gate,
            }
        )
    (HERE / "decisions.json").write_text(
        json.dumps(rows, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"wrote {len(rows)} decision vectors")


if __name__ == "__main__":
    main()
