use crate::engine::{clamp, score, Engine};

pub struct FastEngine;

impl Engine for FastEngine {
    fn step(&self, x: i32) -> i32 {
        clamp(x) + score(x)
    }
}

pub fn run_engine(x: i32) -> i32 {
    let e = FastEngine;
    e.step(x) + clamp(x)
}
