//! Lets programs in other languages use this library in tests. One JSON object
//! on each line in, one answer on each line out, null if it is refused. It takes
//! and gives out keys, so it is for made-up data only.
use open_sync_sealing::{Found, Held, KeyName, Keys, Place, SyncCode};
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
    let text = |name: &str| ask[name].as_str();
    let code = || SyncCode::parse(text("code")?);
    let what = text("ask")?;
    if what == "code" {
        return Some(json!(*SyncCode::generate().ok()?.to_text()));
    }
    let app = text("app")?;
    let mut keys = match bytes(&ask["keys"]) {
        Some(stored) => Keys::from_stored(app, &stored)?,
        None => Keys::new(&code()?, app)?,
    };
    match what {
        "keys" => return Some(json!(hex(&keys.to_stored()))),
        "join" => {
            keys.join(&code()?).ok()?;
            return Some(json!(hex(&keys.to_stored())));
        }
        "settle" => {
            let name = KeyName(bytes(&ask["name"])?.try_into().ok()?);
            return keys.settle(name).then(|| json!(hex(&keys.to_stored())));
        }
        _ => {}
    }

    // Every value of the app that this device knows of.
    let all: Option<Vec<_>> = match ask["all"].as_array() {
        Some(all) => all.iter().map(bytes).collect(),
        None => Some(Vec::new()),
    };
    let all = all?;
    let all = || all.iter().map(|value| &value[..]);
    if what == "start" {
        keys.start(&code()?, all()).ok()?;
        return Some(json!(hex(&keys.to_stored())));
    }

    let place = Place {
        profile: text("profile")?,
        collection: text("collection")?,
        record: text("record")?,
        revision: ask["revision"].as_u64()?,
        schema: ask["schema"].as_u64()?.try_into().ok()?,
    };
    if what == "open" {
        let value = bytes(&ask["value"])?;
        // What the device had before, always for the same record.
        let old = bytes(&ask["held"]["value"]);
        let held = old.as_ref().and_then(|value| {
            let revision = ask["held"]["revision"].as_u64()?;
            Some(Held { revision, value })
        });
        return Some(match keys.open(&place, &value, held) {
            Ok(Found::Current(content)) => json!({"current": hex(&content)}),
            Ok(Found::Before(content)) => json!({"before": hex(&content)}),
            Ok(Found::Waiting(content)) => json!({"waiting": hex(&content)}),
            Ok(Found::Late(content)) => json!({"late": hex(&content)}),
            Err(e) => json!({"error": format!("{e:?}")}),
        });
    }
    let sender = match keys.ready(all()) {
        Ok(sender) => sender,
        Err(names) => {
            let names: Vec<_> = names.iter().map(|name| hex(&name.0)).collect();
            return Some(json!({"unknown": names}));
        }
    };
    let value = match what {
        "seal" => sender.seal(&place, &bytes(&ask["content"])?).ok()?,
        "again" => {
            let to = ask["to"].as_u64()?;
            let again = sender.again(&place, &bytes(&ask["value"])?, to);
            again.ok()?.ok()?
        }
        _ => return None,
    };
    Some(json!({"value": hex(&value)}))
}
fn main() {
    for line in std::io::stdin().lines() {
        println!("{}", json!(answer(&line.expect("a line"))));
    }
}
