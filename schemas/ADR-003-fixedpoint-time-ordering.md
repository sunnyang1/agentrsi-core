# ADR-003: Fixed point, time and ordering

- `Confidence`/`Trust` are `u32` fixed-point in `0..=1_000_000`.
- Python float → fixed conversion: clamp to `[0,1]`, multiply by 1e6,
  round-half-to-even, clamp again. No float appears in governance decisions.
- `stream_version` is the only authoritative ordering key. `recorded_at`
  is externally supplied metadata, never used to order or clamp events.
- No cross-stream global clock is assumed. Checkpoints sort by stream ID.

Consequences: no float drift; no clock dependency in the kernel; replay is
stable across hosts and time zones.
