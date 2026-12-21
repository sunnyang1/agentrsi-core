"""Live PostgreSQL smoke test for the authoritative PyO3 kernel session.

CI runs this after installing the schema on the PostgreSQL service database.
Uses only the compiled binding and the standard library."""

from __future__ import annotations

import json
import os
import uuid

import agentrsi_py as kernel

ZERO = "0" * 64
POLICY = {
    "policy_ref": {
        "content_hash": "deb83806d07056b643cc80b67a2385b02f7ecfb46f8321be52fb8a32a2b719fb",
        "policy_id": "adl-task-governance",
        "ruleset_hash": ZERO,
        "version": 1,
    },
    "rules": {
        "anchor_id": "adl-task-governance",
        "cascade_cancel": True,
        "created_at": "2026-01-01T00:00:00Z",
        "enforce_circuit_breaker": False,
        "enforce_identity": False,
        "enforce_lineage": False,
        "required_payload_fields": {"task_submit": ["result_ref"], "task_validate": ["accepted"]},
        "rework_threshold": 20,
        "shared_resources": [],
        "validator_not_submitter": True,
        "version": 1,
    },
}


def context(command_id: str, tenant: str) -> dict:
    return {
        "command_id": command_id,
        "actor": "planner",
        "tenant": tenant,
        "correlation_id": "corr-1",
        "causation_id": None,
        "supplied_timestamp": "2030-01-01T00:00:00Z",
        "expected_version": 0,
        "policy_ref": POLICY["policy_ref"],
        "request_hash": ZERO,
    }


def command(objective: str) -> dict:
    return {
        "Create": {
            "objective": objective,
            "required_capabilities": [],
            "parent_task_id": None,
            "priority": 0,
            "scope": "public",
            "tenant": None,
            "input_ref": None,
            "db_ref": None,
        }
    }


def commit(session, stream: str, tenant: str, suffix: str) -> dict:
    result = json.loads(
        session.commit(
            stream,
            json.dumps(command(f"postgres session {tenant}")),
            json.dumps(context(f"cmd-{suffix}", tenant)),
            json.dumps(POLICY),
        )
    )
    assert result["outcome"] == "accepted", result
    assert result["receipt"]["version"] == 1, result
    return result


def main() -> None:
    url = os.environ.get("AGENTRSI_POSTGRES_SESSION_URL") or os.environ.get(
        "AGENTRSI_POSTGRES_TEST_URL"
    )
    assert url, "PostgreSQL session smoke test requires AGENTRSI_POSTGRES_TEST_URL"
    try:
        kernel.KernelSession(db_path=":memory:", postgres_url=url)
    except ValueError:
        pass
    else:
        raise AssertionError("db_path and postgres_url must be mutually exclusive")

    session = kernel.KernelSession(postgres_url=url)
    stream = f"task:pg-session-{uuid.uuid4().hex[:12]}"
    commit(session, stream, "tenant-a", f"a-{uuid.uuid4().hex}")
    commit(session, stream, "tenant-b", f"b-{uuid.uuid4().hex}")

    reopened = kernel.KernelSession(postgres_url=url)
    states = {}
    for tenant in ("tenant-a", "tenant-b"):
        head = json.loads(reopened.head_json(stream, tenant))
        assert head["version"] == 1, head
        events = json.loads(reopened.stream_events_json(stream, tenant))
        assert len(events) == 1, events
        assert events[0]["content"]["tenant"] == tenant, events
        states[tenant] = events[0]
    assert states["tenant-a"]["content"]["event_id"] == states["tenant-b"]["content"]["event_id"]
    assert states["tenant-a"]["hash"] != states["tenant-b"]["hash"]
    print(json.dumps({"status": "pass", "stream": stream, "tenants": 2}))


if __name__ == "__main__":
    main()
