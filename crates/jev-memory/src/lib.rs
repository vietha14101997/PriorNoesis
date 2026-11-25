use serde::{Deserialize, Serialize};

pub const VERIFIED_HALF_LIFE_DAYS: f64 = 90.0;
pub const TENTATIVE_HALF_LIFE_DAYS: f64 = 14.0;
pub const MAX_STATEMENT_CHARS: usize = 320;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShardKind {
    OwnerPreference,
    HiddenInvariant,
    CostlyDeadEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardScope {
    Repository,
    RevisionBound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustTier {
    Tentative,
    ReferenceConfirmed,
    OwnerConfirmed,
    EvidenceVerified,
}

impl TrustTier {
    pub fn authority_rank(self) -> u8 {
        match self {
            Self::OwnerConfirmed | Self::EvidenceVerified => 3,
            Self::ReferenceConfirmed => 2,
            Self::Tentative => 1,
        }
    }

    pub fn half_life_days(self) -> f64 {
        match self {
            Self::Tentative => TENTATIVE_HALF_LIFE_DAYS,
            Self::ReferenceConfirmed | Self::OwnerConfirmed | Self::EvidenceVerified => {
                VERIFIED_HALF_LIFE_DAYS
            }
        }
    }
}

/// Time-decay retrieval weight preserved from v1.3.3 (`memory.py:797-804`).
pub fn decay_weight(trust: TrustTier, age_days: f64, corroboration_count: u32) -> f64 {
    let age = age_days.max(0.0);
    let corr_steps = corroboration_count.saturating_sub(1) as f64;
    let corr_boost = (1.0 + 0.08 * corr_steps).min(1.35);
    (corr_boost * (0.5_f64).powf(age / trust.half_life_days())).min(1.2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decay_matches_v133_half_lives() {
        let strong_90 = decay_weight(TrustTier::ReferenceConfirmed, 90.0, 1);
        assert!((strong_90 - 0.5).abs() < 1e-9);
        let tent_14 = decay_weight(TrustTier::Tentative, 14.0, 1);
        assert!((tent_14 - 0.5).abs() < 1e-9);
        let capped = decay_weight(TrustTier::OwnerConfirmed, 0.0, 20);
        assert!((capped - 1.2).abs() < 1e-9);
    }
}
