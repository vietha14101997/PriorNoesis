mod engine;
use engine::{FastEngine, Runner};

pub fn execute(v: i32) -> i32 {
    let e = FastEngine;
    e.run(v)
}
