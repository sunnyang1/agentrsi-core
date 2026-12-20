"""Deterministic golden corpus exporter for the AgentRSI Rust kernel.

Runs against the FIDES Python implementation and writes:

  golden/corpus.jsonl     one legacy event per line, with recomputed hash
  golden/corpus_manifest.json  scenario counts, chain heads, Merkle roots

Every event id and timestamp is fixed, so repeated runs produce byte-identical
output. This is the authoritative v1 behaviour baseline for RG0/RG1.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
FIDES = next((p for p in (CORE / "FIDES", CORE.parent / "FIDES") if p.is_dir()), CORE.parent / "FIDES")
sys.path.insert(0, str(FIDES))

from adl_lite.merkle import MerkleTree  # noqa: E402
from adl_lite.models import Event, EventChain, EventType, _round_floats  # noqa: E402


def canon(event: Event, prev_hash: str) -> str:
    # Python Event._compute_hash applies _round_floats(6) before json.dumps.
    payload = _round_floats(event.payload)
    content = {
        "event_id": event.event_id,
        "concept_id": event.concept_id,
        "event_type": event.event_type.value
        if isinstance(event.event_type, EventType)
        else str(event.event_type),
        "actor": event.actor,
        "timestamp": event.timestamp,
        "payload": payload,
        "previous_event_id": event.previous_event_id,
        "prev_hash": prev_hash,
        "canon_version": "1.0",
    }
    return hashlib.sha256(
        json.dumps(content, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def build_chain(concept_id: str, specs: list[tuple], scenario: str) -> tuple[EventChain, list[dict]]:
    chain = EventChain(concept_id)
    rows: list[dict] = []
    for index, (event_type, actor, payload, timestamp) in enumerate(specs, start=1):
        event = Event(
            event_id=f"{scenario}-evt-{index:04d}",
            concept_id=concept_id,
            event_type=event_type,
            actor=actor,
            timestamp=timestamp,
            payload=payload,
        )
        prev_hash = chain.events[-1].hash if chain.events else ""
        chain.append(event)
        # EventChain.append may clamp timestamps; recompute on final fields.
        final_prev = chain.events[-2].hash if len(chain.events) > 1 else ""
        final_hash = canon(event, final_prev)
        assert final_hash == event.hash, (scenario, index, final_hash, event.hash)
        rows.append(
            {
                "scenario": scenario,
                "event_id": event.event_id,
                "concept_id": event.concept_id,
                "event_type": event.event_type.value,
                "actor": event.actor,
                "timestamp": event.timestamp,
                "payload": json.loads(json.dumps(payload, sort_keys=True, default=str)),
                "previous_event_id": event.previous_event_id,
                "prev_hash": final_prev,
                "hash": final_hash,
            }
        )
    return chain, rows


def task_specs(prefix: str, rounds: int) -> list[tuple]:
    specs: list[tuple] = [
        (
            EventType.TASK_CREATE,
            "planner",
            {"objective": f"{prefix} objective", "required_capabilities": ["related-to"], "priority": 0},
            "2026-01-01T00:00:00+00:00",
        )
    ]
    for i in range(rounds):
        specs.append(
            (
                EventType.TASK_CLAIM,
                f"did:key:zAgent{i % 3}",
                {"agent_did": f"did:key:zAgent{i % 3}"},
                f"2026-01-02T00:{i:02d}:00+00:00",
            )
        )
        specs.append(
            (
                EventType.TASK_SUBMIT,
                f"did:key:zAgent{i % 3}",
                {"result_ref": f"artifact://{prefix}/{i}", "summary": "done", "confidence": 0.5 + i / 100},
                f"2026-01-02T01:{i:02d}:00+00:00",
            )
        )
        specs.append(
            (
                EventType.TASK_VALIDATE,
                "did:key:zValidator",
                {"accepted": i % 2 == 0, "confidence": 0.8, "critique": "" if i % 2 == 0 else "rework"},
                f"2026-01-02T02:{i:02d}:00+00:00",
            )
        )
    specs.append(
        (
            EventType.TASK_CLOSE,
            "operator",
            {"outcome": "completed", "reason": "done"},
            "2026-01-03T00:00:00+00:00",
        )
    )
    return specs


def capability_specs(prefix: str, rounds: int) -> list[tuple]:
    specs: list[tuple] = [
        (EventType.REGISTER, "agent_0", {"seq": 0, "name": prefix}, "2026-02-01T00:00:00+00:00")
    ]
    for i in range(rounds):
        specs.append(
            (
                EventType.VALIDATE,
                f"agent_{i % 4}",
                {"confidence": 0.1 + i / 50, "validator": f"agent_{i % 4}"},
                f"2026-02-01T01:{i:02d}:00+00:00",
            )
        )
        if i % 3 == 0:
            specs.append(
                (
                    EventType.EVIDENCE,
                    f"agent_{i % 4}",
                    {"evidence": f"evidence://{prefix}/{i}"},
                    f"2026-02-01T02:{i:02d}:00+00:00",
                )
            )
    specs.append((EventType.ARCHIVE, "operator", {"reason": "eol"}, "2026-02-02T00:00:00+00:00"))
    return specs


def main() -> None:
    scenarios: list[tuple[str, str, list[tuple]]] = [
        ("normal", "task:normal", task_specs("normal", 3)),
        ("orphan", "task:orphan", task_specs("orphan", 2)[1:]),
        ("rework", "task:rework", task_specs("rework", 5)),
        ("resource_contention", "task:contention", task_specs("contention", 4)),
        ("rollback", "task:rollback", task_specs("rollback", 4)),
        ("multisig", "task:multisig", task_specs("multisig", 4)),
        ("capability_lifecycle", "cap:lifecycle", capability_specs("lifecycle", 14)),
        ("execution_attestation", "cap:exec", capability_specs("exec", 12)),
    ]

    all_rows: list[dict] = []
    manifest: dict = {"version": 1, "generator": "golden/generate_corpus.py", "scenarios": []}
    for name, concept_id, specs in scenarios:
        chain, rows = build_chain(concept_id, specs, name)
        all_rows.extend(rows)
        root = MerkleTree([e.hash for e in chain.events]).root_hex
        manifest["scenarios"].append(
            {
                "name": name,
                "concept_id": concept_id,
                "event_count": len(rows),
                "head_hash": chain.events[-1].hash,
                "merkle_root": root,
                "integrity_ok": chain.verify_integrity(),
            }
        )

    manifest["total_events"] = len(all_rows)
    (HERE / "corpus.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in all_rows), encoding="utf-8"
    )
    (HERE / "corpus_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"wrote {len(all_rows)} events in {len(scenarios)} scenarios")


if __name__ == "__main__":
    main()
