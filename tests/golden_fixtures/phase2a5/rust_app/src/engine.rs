pub trait Runner {
    fn run(&self, x: i32) -> i32;
}

pub struct FastEngine;

impl Runner for FastEngine {
    fn run(&self, x: i32) -> i32 {
        x + 1
    }
}
