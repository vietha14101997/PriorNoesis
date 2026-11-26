use crate::{scale, Job};

pub struct BatchJob;

impl Job for BatchJob {
    fn run(&self, x: i32) -> i32 {
        scale(x) + 1
    }
}

pub fn execute_job(x: i32) -> i32 {
    let j = BatchJob;
    j.run(x) + scale(x)
}
