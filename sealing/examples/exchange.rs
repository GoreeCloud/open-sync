//! Lets `second.py` compare its own work with this library. One JSON object on
//! each line in, one answer on each line out. For made-up data only.
use open_sync_sealing::{Place, SyncCode};
use serde_json::{json, Value};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn bytes(value: &Value) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    let byte = |at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok();
    (0..text.len()).step_by(2).map(byte).collect()
}
fn answer(line: &str) -> Option<Value> {
    let ask: Value = serde_json::from_str(line).ok()?;
    if ask == "code" {
        return Some(json!(*SyncCode::generate().ok()?.to_text()));
    }
    let key = SyncCode::parse(ask["code"].as_str()?)?.app_key(ask["app"].as_str()?)?;
    let place = Place {
        profile: ask["profile"].as_str()?,
        collection: ask["collection"].as_str()?,
        record: ask["record"].as_str()?,
        revision: ask["revision"].as_u64()?,
        schema: ask["schema"].as_u64()?.try_into().ok()?,
    };
    Some(json!(hex(&match bytes(&ask["sealed"]) {
        Some(sealed) => key.open(&place, &sealed).ok()?.to_vec(),
        None => key.seal(&place, &bytes(&ask["content"])?).ok()?,
    })))
}
fn main() {
    for line in std::io::stdin().lines() {
        println!("{}", json!(answer(&line.expect("a line"))));
    }
}
