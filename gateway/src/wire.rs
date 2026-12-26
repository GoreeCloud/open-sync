//! What a request body may say. The answer is JSON as well.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use open_sync_core::{gateway, Collection, Mutation, Operation, MAX_BATCH, MAX_PAYLOAD};
use open_sync_identity::{Credentials, DeviceDigest, DeviceSecret, MAX_TOKEN_BYTES};
use serde::{de::Error as _, Deserialize, Deserializer};

/// The largest valid batch in base64, with room for names and the token.
pub const MAX_REQUEST: usize = MAX_BATCH * (MAX_PAYLOAD * 4 / 3 + 1024) + MAX_TOKEN_BYTES + 4096;

pub struct Request {
    pub credentials: Credentials,
    pub ask: Ask,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    token: String,
    device: String,
    secret: String,
    ask: Ask,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    Epoch,
    Begin {
        collection: Scope,
    },
    Pull {
        collection: Scope,
        from: Option<At>,
        limit: usize,
    },
    Acknowledge {
        collection: Scope,
        at: At,
    },
    Push {
        collection: Scope,
        epoch: u64,
        changes: Vec<Change>,
    },
    /// Everything of one application, on every device, for good.
    Forget {
        app: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    app: String,
    profile: String,
    name: String,
}
impl Scope {
    pub fn app(&self) -> &str {
        &self.app
    }
}
impl From<Scope> for Collection {
    fn from(s: Scope) -> Self {
        Self {
            app: s.app,
            profile: s.profile,
            name: s.name,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct At {
    epoch: u64,
    generation: u64,
    position: u64,
}
impl From<At> for gateway::Position {
    fn from(at: At) -> Self {
        Self {
            epoch: at.epoch,
            generation: at.generation,
            position: at.position,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    id: String,
    record: String,
    base: u64,
    schema: u32,
    op: Op,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    #[serde(deserialize_with = "base64")]
    Put(Vec<u8>),
    Delete,
}
fn base64<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(from)?;
    STANDARD
        .decode(text)
        .map_err(|_| D::Error::custom("base64"))
}
impl Change {
    /// Whether the content has the form of a locked value. A deletion has none.
    pub fn is_locked(&self) -> bool {
        match &self.op {
            Op::Put(body) => open_sync_sealing::is_sealed(body),
            Op::Delete => true,
        }
    }
}
impl From<Change> for Mutation {
    fn from(c: Change) -> Self {
        Self {
            id: c.id,
            record: c.record,
            base_revision: c.base,
            schema_version: c.schema,
            operation: match c.op {
                Op::Put(body) => Operation::Put(body),
                Op::Delete => Operation::Delete,
            },
        }
    }
}

/// Says nothing about what was wrong: the text may contain a token.
pub fn parse(line: &[u8]) -> Option<Request> {
    let line: Line = serde_json::from_slice(line).ok()?;
    let secret = DeviceDigest::from_hex(&line.secret)?;
    Some(Request {
        credentials: Credentials {
            access_token: line.token,
            device: line.device,
            device_secret: DeviceSecret::from_bytes(secret.0),
        },
        ask: line.ask,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn line(ask: Value) -> Value {
        json!({"token": "t", "device": "d", "secret": "0".repeat(64), "ask": ask})
    }
    fn good(v: &Value) -> bool {
        parse(v.to_string().as_bytes()).is_some()
    }

    #[test]
    fn accepts_exactly_the_documented_requests() {
        let scope = json!({"app": "a", "profile": "p", "name": "n"});
        let at = json!({"epoch": 1, "generation": 2, "position": 3});
        let change =
            |op: Value| json!({"id": "m", "record": "r", "base": 0, "schema": 1, "op": op});
        let push = |change: Value| {
            line(json!({"push": {"collection": scope, "epoch": 1, "changes": [change]}}))
        };
        for ask in [
            json!("epoch"),
            json!({"begin": {"collection": scope}}),
            json!({"pull": {"collection": scope, "limit": 1}}),
            json!({"pull": {"collection": scope, "from": at, "limit": 1}}),
            json!({"acknowledge": {"collection": scope, "at": at}}),
            json!({"forget": {"app": "a"}}),
        ] {
            assert!(good(&line(ask.clone())), "{ask}");
        }
        assert!(good(&push(change(json!("delete")))));
        let put = push(change(json!({"put": "AQI="})));
        let Some(Ask::Push { mut changes, .. }) = parse(put.to_string().as_bytes()).map(|r| r.ask)
        else {
            panic!()
        };
        let change_in: Mutation = changes.remove(0).into();
        assert_eq!(change_in.operation, Operation::Put(vec![1, 2]));

        for ask in [
            json!("open"),
            json!({"epoch": {"x": 1}}),
            json!({"pull": {"collection": scope}}),
            json!({"pull": {"collection": scope, "limit": -1}}),
            json!({"pull": {"collection": scope, "limit": 1, "account": "b"}}),
            json!({"pull": {"collection": {"app": "a", "profile": "p"}, "limit": 1}}),
            json!({"acknowledge": {"collection": scope}}),
            json!("forget"),
            json!({"forget": {}}),
            json!({"forget": {"app": "a", "profile": "p"}}),
            json!({"forget": {"app": "a", "account": "b"}}),
            json!({"begin": {"collection": scope}, "epoch": null}),
        ] {
            assert!(!good(&line(ask.clone())), "{ask}");
        }
        for op in [
            json!({"put": "AQI"}),
            json!({"put": 1}),
            json!("put"),
            json!({"put": "AQI=", "delete": 1}),
        ] {
            assert!(!good(&push(change(op.clone()))), "{op}");
        }
        for (name, value) in [
            ("secret", json!("0".repeat(63))),
            ("secret", json!("Z".repeat(64))),
            ("token", json!(1)),
            ("account", json!("b")),
        ] {
            let mut wrong = line(json!("epoch"));
            wrong[name] = value;
            assert!(!good(&wrong), "{name}");
        }
        for text in ["", "{}", "[]", "{\"token\":\"t\""] {
            assert!(parse(text.as_bytes()).is_none());
        }
        let twice = line(json!("epoch"))
            .to_string()
            .replacen('{', "{\"device\":\"x\",", 1);
        assert!(parse(twice.as_bytes()).is_none());
    }

    #[test]
    fn the_largest_valid_batch_fits() {
        let body = STANDARD.encode(vec![255; MAX_PAYLOAD]);
        let id = "x".repeat(96);
        let changes: Vec<_> = (0..MAX_BATCH)
            .map(|_| json!({"id": id, "record": id, "base": i64::MAX, "schema": 1, "op": {"put": body}}))
            .collect();
        let scope = json!({"app": id, "profile": id, "name": id});
        let mut full = line(json!({"push": {"collection": scope, "epoch": 1, "changes": changes}}));
        full["token"] = json!("t".repeat(MAX_TOKEN_BYTES));
        assert!(good(&full));
        assert!(full.to_string().len() < MAX_REQUEST);
    }
}
