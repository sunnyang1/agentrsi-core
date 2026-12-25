use super::*;
use agentrsi_types::ApplyError;

#[test]
fn replay_empty_returns_initial() {
    #[derive(Clone)]
    struct Counter(u64);
    impl Aggregate for Counter {
        type Command = ();
        type Event = u64;
        type Rejection = Rejection;
        type ApplyError = ApplyError;
        fn decide(&self, _: (), _: &CommandContext, _: &PolicySnapshot) -> DecisionOutcome<u64> {
            rejected(
                Rejection::new(
                    agentrsi_types::RejectionCode::InvalidState,
                    "not implemented",
                ),
                None,
            )
        }
        fn fold(&self, event: &u64) -> Result<Self, ApplyError> {
            Ok(Counter(self.0 + *event))
        }
    }
    assert_eq!(replay(Counter(0), &[]).unwrap().0, 0);
    assert_eq!(replay(Counter(0), &[1, 2, 3]).unwrap().0, 6);
}
