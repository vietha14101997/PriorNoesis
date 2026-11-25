use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrimitiveKind {
    Noul,
    Choice,
    Score,
    Box,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoulBand {
    Yes,
    No,
    Unsure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    Strict,
    Warn,
    Off,
}

/// Fail-closed noul band classifier: `>= high` -> Yes, `<= low` -> No, middle/None/NaN -> Unsure.
pub fn noul_band(prob: Option<f64>, low: f64, high: f64) -> NoulBand {
    match prob {
        Some(p) if p.is_finite() && (0.0..=1.0).contains(&p) => {
            if p >= high {
                NoulBand::Yes
            } else if p <= low {
                NoulBand::No
            } else {
                NoulBand::Unsure
            }
        }
        _ => NoulBand::Unsure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noul_band_is_fail_closed() {
        assert_eq!(noul_band(Some(0.83), 0.30, 0.70), NoulBand::Yes);
        assert_eq!(noul_band(Some(0.51), 0.30, 0.70), NoulBand::Unsure);
        assert_eq!(noul_band(Some(0.20), 0.30, 0.70), NoulBand::No);
        assert_eq!(noul_band(None, 0.30, 0.70), NoulBand::Unsure);
        assert_eq!(noul_band(Some(f64::NAN), 0.30, 0.70), NoulBand::Unsure);
        assert_eq!(noul_band(Some(1.5), 0.30, 0.70), NoulBand::Unsure);
    }
}
