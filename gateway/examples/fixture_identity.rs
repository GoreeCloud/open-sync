//! A stand-in Identity server and GoreeShield for tests: TLS on localhost,
//! throwaway keys.
//! Orders arrive on standard input, one per line. Never a real issuer.
#[path = "../../adapters/identity/tests/common/mod.rs"]
mod common;
use common::*;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Default)]
struct State {
    down: bool,
    /// Everything works except questions about a token.
    mute: bool,
    /// Before each answer about a token.
    delay: Duration,
    revoked: BTreeSet<String>,
    /// GoreeShield alone is gone.
    silent: bool,
    /// People who did not agree, or who withdrew.
    withdrawn: BTreeSet<String>,
    /// Since when, for programs that ask.
    since: BTreeMap<String, i64>,
    /// Who was asked about, in order.
    asked: Vec<String>,
    /// Who sits in front of the browser, and how long ago they signed in.
    browser: Option<(String, i64)>,
    /// One-time codes: the proof each one needs, and its token.
    codes: BTreeMap<String, (String, String)>,
    ended: Vec<String>,
}
fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(now.as_secs()).unwrap()
}
fn operator_token(issuer: &str, subject: &str, age: i64, id: &str) -> String {
    let claims = with(operator_claims(issuer, now()), "sub", json!(subject));
    let claims = with(claims, "auth_time", json!(now() - age));
    sign(0, &header(), &with(claims, "jti", json!(id)))
}
/// Identity's sign-in page, for someone who has already typed everything.
fn authorize(state: &mut State, issuer: &str, head: &str) -> Option<String> {
    let query = head.lines().next()?.split(' ').nth(1)?.split_once('?')?.1;
    let asked: BTreeMap<_, _> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    for (name, value) in [
        ("client_id", ADMIN_CLIENT),
        ("response_type", "code"),
        ("code_challenge_method", "S256"),
        ("prompt", "login"),
        ("scope", "openid%20opensync.devices.manage"),
    ] {
        assert_eq!(asked[name], value);
    }
    let back = asked["redirect_uri"]
        .replace("%3A", ":")
        .replace("%2F", "/");
    let from = issuer.replace(':', "%3A").replace('/', "%2F");
    let what = match &state.browser {
        None => "error=access_denied".into(),
        Some((subject, age)) => {
            let code = format!("code-{}", state.codes.len());
            let token = operator_token(issuer, subject, *age, &format!("browser-{code}"));
            let needs = asked["code_challenge"].to_string();
            state.codes.insert(code.clone(), (needs, token));
            format!("code={code}")
        }
    };
    Some(format!("{back}?state={}&iss={from}&{what}", asked["state"]))
}
fn serve(
    tcp: TcpStream,
    config: &Arc<ServerConfig>,
    state: &Mutex<State>,
    issuer: &str,
) -> Option<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).ok()?, tcp);
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        tls.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let length = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.parse().unwrap());
    let mut form = vec![0; length];
    tls.read_exact(&mut form).ok()?;
    let form = String::from_utf8(form).ok()?;
    let mut state = state.lock().unwrap();
    let mut location = String::new();
    let (mut delay, mut down) = (Duration::ZERO, state.down);
    let body = if head.contains("openid-configuration") {
        json!({"issuer": issuer, "jwks_uri": format!("{issuer}/certs"),
            "introspection_endpoint": format!("{issuer}/introspect"),
            "token_endpoint": format!("{issuer}/token"),
            "authorization_endpoint": format!("{issuer}/auth"),
            "revocation_endpoint": format!("{issuer}/revoke")})
    } else if head.contains("/certs") {
        json!({"keys": [jwk(0, "current")]})
    } else if head.starts_with("POST /service/v1/consent ") {
        down |= state.silent;
        let token = head.lines().find_map(|l| {
            let (name, value) = l.split_once(": ")?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.strip_prefix("Bearer "))?
        })?;
        let (claims, ask) = (payload(token), serde_json::from_str::<Value>(&form).ok()?);
        assert_eq!(
            (&claims["aud"], &claims["scope"]),
            (&json!(SHIELD), &json!(CONSENT))
        );
        assert_eq!(ask, json!({ "purpose": PURPOSE }));
        json!({"allowed": !state.withdrawn.contains(claims["sub"].as_str()?)})
    } else if head.starts_with("POST /service/v1/withdrawal ") {
        down |= state.silent;
        let token = head.lines().find_map(|l| {
            let (name, value) = l.split_once(": ")?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.strip_prefix("Bearer "))?
        })?;
        let (claims, ask) = (payload(token), serde_json::from_str::<Value>(&form).ok()?);
        assert_eq!(claims["client_id"], CLEANER);
        assert_eq!(
            (claims.get("auth_time"), &ask["purpose"]),
            (None, &json!(PURPOSE))
        );
        let person = ask["person"].as_str()?;
        state.asked.push(person.into());
        json!({"withdrawn_at": state.since.get(person)})
    } else if head.contains("/token ") && form.contains("grant_type=client_credentials") {
        assert!(form.contains(&format!("client_id={CLEANER}&")));
        assert!(form.ends_with(&format!("&scope={WITHDRAWALS}")));
        program_answer(&sign(0, &header(), &program_claims(issuer, now())))
    } else if head.contains("/auth?") {
        location = authorize(&mut state, issuer, &head)?;
        json!({})
    } else if head.contains("/revoke ") {
        let token = form.split('&').find_map(|p| p.strip_prefix("token="))?;
        state.ended.push(token.into());
        json!({})
    } else if head.contains("/token ") && form.contains("grant_type=authorization_code") {
        let given = |name: &str| form.split('&').find_map(|p| p.strip_prefix(name));
        let proof = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            given("code_verifier=")?.as_bytes(),
        );
        // A code works once, and only with the proof of who asked for it.
        let (needs, token) = state.codes.remove(given("code=")?)?;
        assert_eq!(b64(proof), needs);
        down |= state.mute;
        json!({"access_token": token, "token_type": "Bearer", "refresh_token": "refresh-1"})
    } else if head.contains("/token ") {
        let given = |name: &str| form.split('&').find_map(|p| p.strip_prefix(name));
        let token = given("subject_token=")?;
        assert_eq!(
            (given("audience="), given("scope=")),
            (Some(SHIELD), Some(CONSENT))
        );
        down |= state.revoked.contains(token);
        exchange_answer(&sign(0, &header(), &exchanged(&payload(token))))
    } else {
        delay = state.delay;
        down |= state.mute;
        let token = form.split('&').find_map(|p| p.strip_prefix("token="))?;
        if state.revoked.contains(token) {
            json!({"active": false})
        } else {
            live(&payload(token))
        }
    };
    let status = if down {
        "503 Service Unavailable"
    } else if !location.is_empty() {
        "302 Found"
    } else {
        "200 OK"
    };
    drop(state);
    std::thread::sleep(delay);
    let body = body.to_string();
    write!(tls, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nLocation: {location}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).ok()?;
    tls.conn.send_close_notify();
    tls.flush().ok()
}

fn main() {
    let folder = std::env::args().nth(1).expect("folder");
    let write = |name: &str, text: String| {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(format!("{folder}/{name}"))
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    };
    let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    write("roots.pem", ca.self_signed(&ca_key).unwrap().pem());
    let service_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    write("client.key", service_key.serialize_pem());
    let cleaner_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    write("cleaner.key", cleaner_key.serialize_pem());
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&key, &rcgen::Issuer::new(ca, ca_key))
        .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let (config, state) = (Arc::new(config), Arc::new(Mutex::new(State::default())));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!(
        "https://localhost:{}/a",
        listener.local_addr().unwrap().port()
    );
    println!("{issuer}");
    let (shared, name) = (state.clone(), issuer.clone());
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (config, state, name) = (config.clone(), shared.clone(), name.clone());
            std::thread::spawn(move || serve(tcp, &config, &state, &name));
        }
    });
    for (n, line) in std::io::stdin().lock().lines().enumerate() {
        let line = line.unwrap();
        let answer = match line.split(' ').collect::<Vec<_>>()[..] {
            ["token", subject] => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                let now = i64::try_from(now.as_secs()).unwrap();
                let claims = with(claims(&issuer, now), "sub", json!(subject));
                sign(
                    0,
                    &header(),
                    &with(claims, "jti", json!(format!("token-{n}"))),
                )
            }
            // An operator's token, signed in that many seconds ago.
            ["operator", subject, age] => {
                let age = age.parse().unwrap();
                operator_token(&issuer, subject, age, &format!("operator-{n}"))
            }
            ["browser", "nobody"] => {
                state.lock().unwrap().browser = None;
                "ok".into()
            }
            ["browser", subject, age] => {
                state.lock().unwrap().browser = Some((subject.into(), age.parse().unwrap()));
                "ok".into()
            }
            ["ended"] => format!("[{}]", state.lock().unwrap().ended.join(" ")),
            ["revoke", token] => {
                state.lock().unwrap().revoked.insert(token.into());
                "ok".into()
            }
            ["slow", milliseconds] => {
                let delay = Duration::from_millis(milliseconds.parse().unwrap());
                state.lock().unwrap().delay = delay;
                "ok".into()
            }
            ["mute", value] => {
                state.lock().unwrap().mute = value == "yes";
                "ok".into()
            }
            ["consent", subject, value] => {
                let mut state = state.lock().unwrap();
                if value == "yes" {
                    state.withdrawn.remove(subject);
                } else {
                    state.withdrawn.insert(subject.into());
                }
                "ok".into()
            }
            // Off since that many seconds ago, or at that moment, or not at all.
            ["since", subject, "no"] => {
                state.lock().unwrap().since.remove(subject);
                "ok".into()
            }
            ["since", subject, "at", moment] => {
                let moment = moment.parse().unwrap();
                state.lock().unwrap().since.insert(subject.into(), moment);
                "ok".into()
            }
            ["since", subject, seconds] => {
                let moment = now() - seconds.parse::<i64>().unwrap();
                state.lock().unwrap().since.insert(subject.into(), moment);
                "ok".into()
            }
            ["asked"] => {
                let asked = std::mem::take(&mut state.lock().unwrap().asked);
                format!("[{}]", asked.join(" "))
            }
            ["shield-down", value] => {
                state.lock().unwrap().silent = value == "yes";
                "ok".into()
            }
            ["down", value] => {
                state.lock().unwrap().down = value == "yes";
                "ok".into()
            }
            _ => panic!("unknown order"),
        };
        println!("{answer}");
    }
}
