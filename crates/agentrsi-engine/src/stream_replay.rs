use crate::Aggregate;
use agentrsi_types::{ApplyError, EventEnvelope, EventPayload, StreamVersion};

/// Replay an event stream from an initial state using `fold`.
pub fn replay<A>(initial: A, events: &[A::Event]) -> Result<A, A::ApplyError>
where
    A: Aggregate,
{
    let mut state = initial;
    for event in events {
        state = state.fold(event)?;
    }
    Ok(state)
}

/// Replay envelopes into a projected state using a projection function.
pub fn replay_with<A, F>(
    initial: A,
    events: &[EventEnvelope],
    mut select: F,
) -> Result<A, ApplyError>
where
    A: Aggregate<Event = EventPayload, ApplyError = ApplyError>,
    F: FnMut(&EventEnvelope) -> Option<EventPayload>,
{
    let mut state = initial;
    for envelope in events {
        if let Some(payload) = select(envelope) {
            state = state.fold(&payload)?;
        }
    }
    Ok(state)
}

/// Validate that a sequence of payloads occupies consecutive stream versions.
pub fn check_stream_versions(
    events: &[EventEnvelope],
    from: StreamVersion,
) -> Result<(), ApplyError> {
    for (i, event) in events.iter().enumerate() {
        let expected = StreamVersion(from.0 + i as u64);
        if event.stream_version() != expected {
            return Err(ApplyError::WrongVersion {
                expected,
                actual: event.stream_version(),
            });
        }
    }
    Ok(())
}
