"""Generate a Python-vs-Rust shadow report from frozen golden data and
full lifecycle scenarios.

Run with the FIDES virtualenv and the PyO3 binding on PYTHONPATH:

    PYTHONPATH=C:\\ars\\pyimport FIDES/.venv/Scripts/python.exe golden/shadow_report.py

The report is evidence for RG3 / section 2.3 paragraphs 3 and 4:
- decision gate vectors (Python GateKeeper vs Rust decide_json),
- legacy event hash corpus (Python canonical hash vs Rust), and
- full task lifecycle scenarios executed on both sides (Python
  GovernedTaskRegistry oracle vs the Rust KernelSession authoritative
  commit path). Every step compares allowed/blocked and the first gate.

The script exits non-zero on any unexplained divergence.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
ROOT = CORE.parent
FIDES = next((p for p in (CORE / "FIDES", ROOT / "FIDES") if p.is_dir()), ROOT / "FIDES")
sys.path.insert(0, str(FIDES))
sys.path.insert(0, str(FIDES / "tests"))

import agentrsi_py as kernel  # noqa: E402
from adl_lite.agents.task import TaskStatus  # noqa: E402
from adl_lite.exceptions import ADLConsensusError, GateViolationError  # noqa: E402
from adl_lite.kernel_authority import _policy  # noqa: E402
from adl_lite.maat.anchor import AnchorSpec  # noqa: E402
from adl_lite.maat.gates import GateKeeper, HandoffContext  # noqa: E402
from adl_lite.maat.governed import GovernedTaskRegistry  # noqa: E402
from adl_lite.maat.locks import ResourceLockManager  # noqa: E402
from adl_lite.models import EventType, _round_floats  # noqa: E402
from test_rust_kernel_binding import FIXTURES, _command  # noqa: E402

RUST_GATE = {
    "InvalidStructure": "structure",
    "UnknownCapability": "vocabulary",
    "InvalidTransition": "state_machine",
    "IdentityNotActive": "identity",
    "IdentityMismatch": "identity",
    "ParentNotFound": "lineage",
    "ReworkThreshold": "circuit_breaker",
    "ResourceConflict": "resource",
}


def python_canonical_hash(event: dict) -> str:
    content = {
        "event_id": event["event_id"],
        "concept_id": event["concept_id"],
        "event_type": event["event_type"],
        "actor": event["actor"],
        "timestamp": event["timestamp"],
        "payload": _round_floats(event["payload"]),
        "previous_event_id": event.get("previous_event_id"),
        "prev_hash": event.get("prev_hash", ""),
        "canon_version": "1.0",
    }
    return hashlib.sha256(
        json.dumps(content, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def rust_decide(vector: dict) -> dict:
    context = dict(FIXTURES["context"])
    context["actor"] = vector["actor"]
    state = dict(FIXTURES["state"])
    state["status"] = vector["current_status"]
    snapshot = {
        "schema_version": kernel.DECISION_CONTEXT_SCHEMA_VERSION,
        "policy_revision": FIXTURES["policy"]["policy_ref"],
        "known_capabilities": [],
        "known_parents": [],
        "active_actors": [vector["actor"]],
    }
    return json.loads(kernel.decide_json(
        json.dumps(_command(vector)),
        json.dumps(state),
        json.dumps(context),
        json.dumps(FIXTURES["policy"]),
        json.dumps(snapshot),
    ))


def python_decide(vector: dict) -> bool:
    anchor = AnchorSpec()
    keeper = GateKeeper(anchor, ResourceLockManager(), agents=None)
    ctx = HandoffContext(
        task_id="task:diff",
        event_type=EventType(vector["event_type"]),
        actor=vector["actor"],
        payload=vector["payload"],
        current_status=TaskStatus(vector["current_status"]),
    )
    return keeper.validate(ctx).allowed


# ---------------------------------------------------------------------------
# Lifecycle scenarios executed on both sides
# ---------------------------------------------------------------------------

SCENARIOS = [
    {
        "name": "happy_path",
        "anchor": {"created_at": "2026-01-01T00:00:00Z"},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "happy"},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": "artifact:1"},
            {"op": "validate", "actor": "validator", "accepted": True},
            {"op": "close", "actor": "planner", "outcome": "accepted"},
        ],
    },
    {
        "name": "rework_accept",
        "anchor": {"created_at": "2026-01-01T00:00:00Z", "rework_threshold": 3},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "rework"},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": "artifact:1"},
            {"op": "validate", "actor": "validator", "accepted": False},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": "artifact:2"},
            {"op": "validate", "actor": "validator", "accepted": True},
            {"op": "close", "actor": "planner", "outcome": "accepted"},
        ],
    },
    {
        "name": "circuit_breaker_threshold",
        "anchor": {"created_at": "2026-01-01T00:00:00Z", "rework_threshold": 2},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "breaker"},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": "artifact:1"},
            {"op": "validate", "actor": "validator", "accepted": False},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": "artifact:2"},
            {"op": "validate", "actor": "validator", "accepted": False},
            {"op": "close", "actor": "planner", "outcome": "cancelled"},
        ],
    },
    {
        "name": "invalid_transition",
        "anchor": {"created_at": "2026-01-01T00:00:00Z"},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "invalid"},
            {"op": "validate", "actor": "validator", "accepted": True},
            {"op": "close", "actor": "planner", "outcome": "cancelled"},
        ],
    },
    {
        "name": "structure_missing_field",
        "anchor": {"created_at": "2026-01-01T00:00:00Z"},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "structure"},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": ""},
            {"op": "close", "actor": "planner", "outcome": "cancelled"},
        ],
    },
    {
        "name": "identity_non_holder_submit",
        "anchor": {"created_at": "2026-01-01T00:00:00Z"},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "identity"},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "intruder", "result_ref": "artifact:1"},
            {"op": "close", "actor": "planner", "outcome": "cancelled"},
        ],
    },
    {
        "name": "validator_is_submitter",
        "anchor": {"created_at": "2026-01-01T00:00:00Z"},
        "steps": [
            {"op": "create", "actor": "planner", "objective": "validator"},
            {"op": "claim", "actor": "worker"},
            {"op": "submit", "actor": "worker", "result_ref": "artifact:1"},
            {"op": "validate", "actor": "worker", "accepted": True},
            {"op": "close", "actor": "planner", "outcome": "cancelled"},
        ],
    },
]


def _rust_command(step: dict) -> dict:
    op = step["op"]
    if op == "create":
        return {"Create": {
            "objective": step.get("objective", ""),
            "required_capabilities": [],
            "parent_task_id": None,
            "priority": 0,
            "scope": "public",
            "tenant": None,
            "input_ref": None,
            "db_ref": None,
        }}
    if op == "claim":
        return {"Claim": {"agent_did": step["actor"], "resource": None}}
    if op == "submit":
        return {"Submit": {
            "result_ref": step.get("result_ref", ""),
            "summary": step.get("summary", ""),
            "confidence": int(step.get("confidence", 0.5) * 1_000_000),
        }}
    if op == "validate":
        return {"Validate": {
            "accepted": bool(step.get("accepted", False)),
            "confidence": int(step.get("confidence", 0.8) * 1_000_000),
            "critique": step.get("critique", ""),
        }}
    if op == "close":
        return {"Close": {"outcome": step["outcome"], "reason": step.get("reason", "")}}
    raise AssertionError(f"unknown op {op}")


def _python_step(registry: GovernedTaskRegistry, task_id: str | None, step: dict) -> str | None:
    op = step["op"]
    if op == "create":
        task = registry.create_task(step["objective"], created_by=step["actor"])
        return task.task_id
    if op == "claim":
        registry.claim(task_id, step["actor"])
    elif op == "submit":
        registry.submit(
            task_id,
            step["actor"],
            step["result_ref"],
            step.get("summary", ""),
            step.get("confidence", 0.5),
        )
    elif op == "validate":
        registry.validate_result(
            task_id,
            step["actor"],
            bool(step.get("accepted", False)),
            step.get("confidence", 0.8),
            step.get("critique", ""),
        )
    elif op == "close":
        registry.close(task_id, step["actor"], step["outcome"], step.get("reason", ""))
    else:
        raise AssertionError(f"unknown op {op}")
    return task_id


def run_scenario(index: int, scenario: dict) -> list[dict]:
    anchor = AnchorSpec(**scenario["anchor"])
    oracle = GovernedTaskRegistry(anchor=anchor, audit_gates=False)
    session = kernel.KernelSession()
    stream_id = f"task:shadow-{index}"
    version = 0
    py_task_id: str | None = None
    rows = []
    for step_index, step in enumerate(scenario["steps"]):
        # Python oracle
        try:
            py_task_id = _python_step(oracle, py_task_id, step)
            py_allowed, py_gate, py_detail = True, "allowed", ""
        except GateViolationError as exc:
            py_allowed, py_gate, py_detail = False, exc.gate, exc.reason if hasattr(exc, "reason") else str(exc)
        except ADLConsensusError as exc:
            py_allowed, py_gate, py_detail = False, "consensus", str(exc)

        # Rust authoritative commit
        context = {
            "command_id": f"cmd-shadow-{index}-{step_index}",
            "actor": step["actor"],
            "tenant": "research",
            "correlation_id": stream_id,
            "causation_id": None,
            "supplied_timestamp": f"2026-01-01T00:00:{step_index:02d}Z",
            "expected_version": version,
            "policy_ref": _policy(anchor)["policy_ref"],
            "request_hash": "0" * 64,
        }
        result = json.loads(session.commit(
            stream_id,
            json.dumps(_rust_command(step)),
            json.dumps(context),
            json.dumps(_policy(anchor)),
        ))
        if result["outcome"] == "accepted":
            version = result["receipt"]["version"]
            rust_allowed, rust_code, rust_gate = True, "", "allowed"
        else:
            code = result.get("code", "unknown")
            rust_allowed, rust_code, rust_gate = False, code, RUST_GATE.get(code, "other")

        match = py_allowed == rust_allowed and (py_allowed or py_gate == rust_gate)
        rows.append({
            "scenario": scenario["name"],
            "step": step_index,
            "op": step["op"],
            "python_allowed": py_allowed,
            "python_gate": py_gate,
            "rust_allowed": rust_allowed,
            "rust_code": rust_code,
            "rust_gate": rust_gate,
            "rust_detail": result.get("detail", ""),
            "match": match,
        })
    return rows


def main() -> None:
    decisions = json.loads((HERE / "decisions.json").read_text(encoding="utf-8"))
    corpus = [
        json.loads(line)
        for line in (HERE / "corpus.jsonl").read_text(encoding="utf-8").splitlines()
    ]

    decision_rows = []
    for vector in decisions:
        py_allowed = python_decide(vector)
        rust = rust_decide(vector)
        rust_allowed = rust["outcome"] == "accepted"
        decision_rows.append({
            "name": vector["name"],
            "python_allowed": py_allowed,
            "rust_allowed": rust_allowed,
            "python_gate": vector["gate"],
            "rust_code": rust.get("code"),
            "match": py_allowed == rust_allowed,
        })

    hash_rows = []
    for event in corpus:
        py_hash = python_canonical_hash(event)
        rust_hash = kernel.legacy_hash_json(json.dumps(event))
        hash_rows.append({
            "event_id": event["event_id"],
            "scenario": event["scenario"],
            "python_hash": py_hash,
            "rust_hash": rust_hash,
            "match": py_hash == rust_hash == event["hash"],
        })

    lifecycle_rows = []
    for index, scenario in enumerate(SCENARIOS):
        lifecycle_rows.extend(run_scenario(index, scenario))

    decision_divergence = [r for r in decision_rows if not r["match"]]
    hash_divergence = [r for r in hash_rows if not r["match"]]
    lifecycle_divergence = [r for r in lifecycle_rows if not r["match"]]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "FIDES Python oracle vs agentrsi_py Rust kernel (KernelSession commit)",
        "summary": {
            "decisions": len(decision_rows),
            "decision_divergences": len(decision_divergence),
            "events": len(hash_rows),
            "hash_divergences": len(hash_divergence),
            "lifecycle_scenarios": len(SCENARIOS),
            "lifecycle_steps": len(lifecycle_rows),
            "lifecycle_divergences": len(lifecycle_divergence),
            "zero_divergence": not decision_divergence
            and not hash_divergence
            and not lifecycle_divergence,
        },
        "decisions": decision_rows,
        "hashes": hash_rows,
        "lifecycle": lifecycle_rows,
    }
    target = HERE.parent / "evidence" / "shadow_report.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    if not report["summary"]["zero_divergence"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
