use serde::{Deserialize, Serialize};

/// Integer nano-USD cost unit (avoiding floating-point accounting drift).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NanoUsd(pub i64);

/// 5-state atomic budget reservation lifecycle (ADR-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReservationState {
    Reserved,
    InFlight,
    Settled,
    Unknown,
    Released,
}

impl ReservationState {
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Reserved, Self::Released)
                | (Self::Reserved, Self::InFlight)
                | (Self::InFlight, Self::Settled)
                | (Self::InFlight, Self::Unknown)
                | (Self::Unknown, Self::Settled)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_state_machine_transitions() {
        assert!(ReservationState::Reserved.can_transition_to(ReservationState::InFlight));
        assert!(ReservationState::Reserved.can_transition_to(ReservationState::Released));
        assert!(ReservationState::InFlight.can_transition_to(ReservationState::Settled));
        assert!(ReservationState::InFlight.can_transition_to(ReservationState::Unknown));
        assert!(ReservationState::Unknown.can_transition_to(ReservationState::Settled));
        assert!(!ReservationState::InFlight.can_transition_to(ReservationState::Released));
        assert!(!ReservationState::Settled.can_transition_to(ReservationState::Released));
    }
}
