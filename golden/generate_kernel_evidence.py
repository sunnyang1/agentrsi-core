"""Generate deterministic Rust-authored V2 evidence used by RUNBOOKS.md.

Produces:
- evidence/kernel_stream_v2.jsonl  (full multi-event task stream)
- evidence/kernel_policy.json      (PolicySnapshot matching every policy_ref)
- evidence/kernel_snapshot.json    (head snapshot for audit diff)

The events come from the Rust KernelSession commit path, never from Python.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
FIDES = next((p for p in (CORE / "FIDES", CORE.parent / "FIDES") if p.is_dir()), CORE.parent / "FIDES")
sys.path.insert(0, str(FIDES))

import agentrsi_py as kernel  # noqa: E402
from adl_lite.kernel_authority import _policy  # noqa: E402
from adl_lite.maat.anchor import AnchorSpec  # noqa: E402

STREAM = "task:runbook-v2"
# Public, non-secret test-only writer key (must match sign_runbook_snapshot.rs
# which registers the matching public key in evidence/kernel_keyring.json).
WRITER_SIGNER = "did:key:runbook-writer"
WRITER_KEY_VERSION = 1
WRITER_SEED_HEX = "57" * 32

STEPS = [
    (
        {
            "Create": {
                "objective": "runbook evidence",
                "required_capabilities": [],
                "parent_task_id": None,
                "priority": 0,
                "scope": "public",
                "tenant": None,
                "input_ref": None,
                "db_ref": None,
            }
        },
        "planner",
    ),
    ({"Claim": {"agent_did": "worker", "resource": None}}, "worker"),
    (
        {
            "Submit": {
                "result_ref": "artifact:runbook-1",
                "summary": "evidence",
                "confidence": 500000,
            }
        },
        "worker",
    ),
    (
        {
            "Validate": {
                "accepted": True,
                "confidence": 800000,
                "critique": "",
            }
        },
        "validator",
    ),
    ({"Close": {"outcome": "accepted", "reason": ""}}, "planner"),
]


def main() -> None:
    anchor = AnchorSpec(created_at="2026-01-01T00:00:00Z")
    policy = _policy(anchor)
    signing_key = {
        "signer": WRITER_SIGNER,
        "key_version": WRITER_KEY_VERSION,
        "private_key_hex": WRITER_SEED_HEX,
    }
    fd, signing_key_path = tempfile.mkstemp(prefix="agentrsi-drill-signer-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(signing_key, handle)
        session = kernel.KernelSession(signing_key_path=signing_key_path)
    finally:
        os.unlink(signing_key_path)
    for index, (command, actor) in enumerate(STEPS):
        context = {
            "command_id": f"cmd-runbook-{index}",
            "actor": actor,
            "tenant": "research",
            "correlation_id": STREAM,
            "causation_id": None,
            "supplied_timestamp": f"2026-01-01T00:00:{index:02d}Z",
            "expected_version": index,
            "policy_ref": policy["policy_ref"],
            "request_hash": "0" * 64,
        }
        result = json.loads(session.commit(
            STREAM,
            json.dumps(command),
            json.dumps(context),
            json.dumps(policy),
        ))
        if result["outcome"] != "accepted":
            raise SystemExit(f"step {index} rejected: {result}")

    events = json.loads(session.stream_events_json(STREAM))
    head = json.loads(session.head_json(STREAM))
    for event in events:
        signatures = event.get("signatures") or []
        if len(signatures) != 1 or signatures[0].get("signer") != WRITER_SIGNER:
            raise SystemExit(f"unsigned/unexpected event signature: {event}")
    evidence = CORE / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "kernel_stream_v2.jsonl").write_text(
        "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (evidence / "kernel_policy.json").write_text(
        json.dumps(policy, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (evidence / "kernel_snapshot.json").write_text(
        json.dumps(
            {
                "stream_id": STREAM,
                "stream_version": head["version"],
                "head_hash": head["head_hash"],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({
        "stream": STREAM,
        "events": len(events),
        "head_hash": head["head_hash"],
        "policy_content_hash": policy["policy_ref"]["content_hash"],
    }, sort_keys=True))


if __name__ == "__main__":
    main()
