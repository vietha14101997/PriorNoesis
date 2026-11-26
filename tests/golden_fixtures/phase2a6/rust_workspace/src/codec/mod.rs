pub mod json;

pub trait Codec {
    fn encode(&self, v: i32) -> i32;
}

pub fn checksum(v: i32) -> i32 {
    v + 1
}

pub fn tag_value(v: i32) -> i32 {
    checksum(v) + 1
}
