mod verifier;
use verifier::{StrictVerifier, Verifier};

pub fn check_payload(s: &str) -> bool {
    let v = StrictVerifier;
    v.verify(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_check_payload() {
        assert!(check_payload("ok"));
    }
}
