use crate::codec::{checksum, tag_value, Codec};

pub struct JsonCodec;

impl Codec for JsonCodec {
    fn encode(&self, v: i32) -> i32 {
        checksum(v) + tag_value(v)
    }
}

pub fn encode_json(v: i32) -> i32 {
    let c = JsonCodec;
    c.encode(v) + checksum(v)
}
