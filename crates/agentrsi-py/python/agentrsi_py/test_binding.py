"""Python-side smoke / differential entry for the Rust binding (ADR-010)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agentrsi_py  # noqa: E402


def test_fold_json_updates_head() -> None:
    state = json.dumps({"version": 0, "head_hash": ""})
    event = json.dumps(
        {
            "content": {
                "schema_version": 2,
                "stream_id": "task:t1",
                "stream_version": 1,
                "event_id": "evt-1",
                "event_type": "task.created",
                "actor": "planner",
                "tenant": "research",
                "recorded_at": "2026-01-01T00:00:00Z",
                "correlation_id": "corr-1",
                "causation_id": None,
                "command_id": "cmd-1",
                "policy_ref": None,
                "previous_event_id": None,
                "previous_hash": None,
                "payload": {
                    "type": "task_created",
                    "objective": "x",
                    "required_capabilities": [],
                    "parent_task_id": None,
                    "priority": 0,
                    "scope": "public",
                    "tenant": None,
                    "input_ref": None,
                    "db_ref": None,
                },
            },
            "hash": "ab" * 32,
            "signatures": [],
        }
    )
    result = json.loads(agentrsi_py.fold_json(state, event))
    assert result["version"] == 1
    assert result["head_hash"] == "ab" * 32


def test_verify_jsonl_reports_unsupported() -> None:
    path = Path(__file__).resolve().parent / "malformed.jsonl"
    path.write_text("not-json\n", encoding="utf-8")
    reports = json.loads(agentrsi_py.verify_jsonl(str(path), "{}"))
    assert reports and reports[0]["status"] == "unsupported"
    path.unlink()


if __name__ == "__main__":
    test_fold_json_updates_head()
    test_verify_jsonl_reports_unsupported()
    print("agentrsi-py binding smoke tests passed")
