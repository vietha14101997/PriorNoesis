pub mod runner;

pub trait Engine {
    fn step(&self, x: i32) -> i32;
}

pub fn clamp(x: i32) -> i32 {
    x
}

pub fn score(x: i32) -> i32 {
    clamp(x) * 2
}
