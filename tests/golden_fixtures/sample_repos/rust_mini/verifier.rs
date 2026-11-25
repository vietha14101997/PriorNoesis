pub trait Verifier {
    fn verify(&self, input: &str) -> bool;
}

pub struct StrictVerifier;

impl Verifier for StrictVerifier {
    fn verify(&self, input: &str) -> bool {
        !input.is_empty()
    }
}
