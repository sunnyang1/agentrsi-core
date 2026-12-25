pub(super) fn transition_allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("open", "assigned" | "in_progress")
            | ("assigned", "in_progress")
            | ("in_progress", "in_progress" | "submitted")
            | ("submitted", "validated" | "rejected")
            | ("rejected", "in_progress")
    )
}

pub(super) fn close_outcome_allowed(from: &str, outcome: &str) -> bool {
    match outcome {
        "accepted" | "completed" => from == "validated",
        "rejected" => from == "rejected",
        "cancelled" => from != "closed",
        _ => false,
    }
}
