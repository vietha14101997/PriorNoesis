pub mod worker;

pub trait Job {
    fn run(&self, x: i32) -> i32;
}

pub fn scale(x: i32) -> i32 {
    x * 2
}
