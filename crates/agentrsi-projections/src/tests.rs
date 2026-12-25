use super::*;
use agentrsi_types::StreamId;

#[test]
fn task_projection_rebuilds_from_empty() {
    let projection = TaskProjection::from_events(&[], &StreamId::task("t1")).unwrap();
    assert_eq!(projection.status, "");
    assert_eq!(projection.version, StreamVersion::ZERO);
}
