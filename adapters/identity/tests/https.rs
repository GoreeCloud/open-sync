//! The HTTPS client against a local TLS server with throwaway certificates.
mod common;
use common::*;
use open_sync_core::auth::{Access, AuthError, Authenticator};
use open_sync_identity::*;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Request {
    line: String,
    authorization: String,
    form: BTreeMap<String, String>,
    body: String,
}
struct Reply {
    status: &'static str,
    headers: String,
    body: Vec<u8>,
    delay: Duration,
}
fn reply(body: &Value) -> Reply {
    Reply {
        status: "200 OK",
        headers: "Content-Type: application/json\r\n".into(),
        body: body.to_string().into_bytes(),
        delay: Duration::ZERO,
    }
}
type Handler = Box<dyn Fn(&Request, &str) -> Reply + Send + Sync>;

struct Server {
    issuer: String,
    dir: PathBuf,
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Mutex<Handler>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
impl Server {
    fn start(certificate_name: &str) -> Self {
        // An intercepting proxy in the environment must be ignored.
        static PROXY: Once = Once::new();
        PROXY.call_once(|| {
            for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
                std::env::set_var(name, "http://127.0.0.1:1");
            }
        });
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "open-sync-identity-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();

        let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        fs::write(
            dir.join("roots.pem"),
            ca.self_signed(&ca_key).unwrap().pem(),
        )
        .unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![certificate_name.into()])
            .unwrap()
            .signed_by(&leaf_key, &rcgen::Issuer::new(ca, ca_key))
            .unwrap();
        write_key(&dir.join("key"), &client_key(), 0o600);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let issuer = format!("https://localhost:{port}/realms/personal");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Mutex<Handler>> = Arc::new(Mutex::new(Box::new(normal)));
        let (log, answer, name) = (seen.clone(), handler.clone(), issuer.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = serve(stream, &config, &log, &answer, &name);
            }
        });
        Self {
            issuer,
            dir,
            seen,
            handler,
        }
    }
    fn answer(&self, f: impl Fn(&Request, &str) -> Reply + Send + Sync + 'static) {
        *self.handler.lock().unwrap() = Box::new(f);
    }
    fn connect(&self) -> Result<HttpsIdentity, ConnectError> {
        self.connect_with(&self.dir.join("key"), &self.dir.join("roots.pem"))
    }
    fn connect_with(&self, key: &Path, roots: &Path) -> Result<HttpsIdentity, ConnectError> {
        HttpsIdentity::connect(&self.issuer, AUDIENCE, key, roots)
    }
    fn lines(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|r| r.line.clone()).collect()
    }
}
fn serve(
    tcp: TcpStream,
    config: &Arc<ServerConfig>,
    log: &Mutex<Vec<Request>>,
    handler: &Mutex<Handler>,
    issuer: &str,
) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
    let (mut raw, mut byte) = (Vec::new(), [0; 1]);
    while !raw.ends_with(b"\r\n\r\n") {
        tls.read_exact(&mut byte)?;
        raw.push(byte[0]);
    }
    let head = String::from_utf8(raw).unwrap();
    let field = |name: &str| {
        head.lines()
            .filter_map(|l| l.split_once(": "))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v)
            .to_owned()
    };
    let mut body = vec![0; field("content-length").parse().unwrap_or(0)];
    tls.read_exact(&mut body)?;
    let body = String::from_utf8(body).unwrap();
    let request = Request {
        line: head.lines().next().unwrap().into(),
        authorization: field("authorization"),
        form: body
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.into(), v.replace("%3A", ":")))
            .collect(),
        body,
    };
    let r = handler.lock().unwrap()(&request, issuer);
    log.lock().unwrap().push(request);
    std::thread::sleep(r.delay);
    write!(
        tls,
        "HTTP/1.1 {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
        r.status,
        r.headers,
        r.body.len()
    )?;
    tls.write_all(&r.body)?;
    tls.conn.send_close_notify();
    tls.flush()
}
fn discovery(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/protocol/certs"),
        "introspection_endpoint": format!("{issuer}/protocol/introspect"),
        "token_endpoint": format!("{issuer}/protocol/token"),
        "authorization_endpoint": format!("{issuer}/protocol/auth"),
        "revocation_endpoint": format!("{issuer}/protocol/revoke"),
    })
}
fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs() as i64
}
fn normal(request: &Request, issuer: &str) -> Reply {
    if request.line.contains("openid-configuration") {
        reply(&discovery(issuer))
    } else if request.line.contains("certs") {
        reply(&json!({"keys": [jwk(0, "current")]}))
    } else {
        reply(&live(&claims(issuer, 0)))
    }
}
/// The same kind of file that Identity's client-key tool writes.
fn client_key() -> String {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .serialize_pem()
}
fn write_key(path: &Path, text: &str, mode: u32) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
fn configuration(result: Result<HttpsIdentity, ConnectError>) -> bool {
    matches!(result, Err(ConnectError::Configuration(_)))
}
fn unavailable(result: Result<HttpsIdentity, ConnectError>) -> bool {
    matches!(result, Err(ConnectError::Unavailable))
}

#[test]
fn a_real_token_is_checked_over_verified_https() {
    let server = Server::start("localhost");
    let policy = policy(&server.issuer);
    let consent = consent(&policy, Agreed);
    let mut auth = IdentityAuthenticator::new(
        policy,
        consent,
        server.connect().unwrap(),
        SystemClock::default(),
    );
    let one = enrollment("subject-1", "a", "d1", 1);
    auth.replace_enrollments(Enrollments::new(vec![one]).unwrap());
    let token = sign(0, &header(), &claims(&server.issuer, now()));
    let given = Credentials {
        access_token: token.clone(),
        device: "d1".into(),
        device_secret: secret(1),
    };
    for access in [Access::Read, Access::Write] {
        let caller = auth.authenticate(&given, access).unwrap();
        assert_eq!((&*caller.account, &*caller.device), ("a", "d1"));
    }
    assert_eq!(
        server.lines(),
        [
            "GET /realms/personal/.well-known/openid-configuration HTTP/1.1",
            "GET /realms/personal/protocol/certs HTTP/1.1",
            "POST /realms/personal/protocol/introspect HTTP/1.1",
            "POST /realms/personal/protocol/introspect HTTP/1.1",
        ]
    );
    check_proofs(&server, &token);
    server.answer(|_, _| reply(&json!({"active": false})));
    assert_eq!(
        auth.authenticate(&given, Access::Read),
        Err(AuthError::Rejected)
    );
}

/// Checks the proofs as Identity would, with the public half only.
fn check_proofs(server: &Server, token: &str) {
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
        ECDSA_P256_SHA256_FIXED_SIGNING,
    };
    let pem = fs::read(server.dir.join("key")).unwrap();
    let der = ureq::tls::PrivateKey::from_pem(&pem).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.der()).unwrap();
    let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key().as_ref());
    let point = pair.public_key().as_ref();
    let named =
        json!({"crv": "P-256", "kty": "EC", "x": b64(&point[1..33]), "y": b64(&point[33..])});
    let thumbprint =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, named.to_string().as_bytes());

    let seen = server.seen.lock().unwrap();
    // No shared secret is ever sent, and the first two requests say nothing.
    assert!(seen.iter().all(|r| r.authorization.is_empty()));
    assert!(seen[..2].iter().all(|r| r.form.is_empty()));
    let mut used = Vec::new();
    for request in &seen[2..] {
        let form = &request.form;
        assert_eq!(form.len(), 5);
        assert_eq!(form["client_id"], AUDIENCE);
        assert_eq!(
            form["client_assertion_type"],
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        );
        assert_eq!(form["token"], token);
        assert_eq!(form["token_type_hint"], "access_token");
        let proof = &form["client_assertion"];
        let (message, signature) = proof.rsplit_once('.').unwrap();
        public
            .verify(message.as_bytes(), &unb64(signature))
            .unwrap();
        let (header, claims) = message.split_once('.').unwrap();
        let read = |part| serde_json::from_slice::<Value>(&unb64(part)).unwrap();
        assert_eq!(
            read(header),
            json!({"typ": "JWT", "alg": "ES256", "kid": b64(thumbprint)})
        );
        let claims = read(claims);
        assert_eq!(claims.as_object().unwrap().len(), 6);
        assert_eq!(claims["iss"], AUDIENCE);
        assert_eq!(claims["sub"], AUDIENCE);
        assert_eq!(claims["aud"], json!(server.issuer));
        let issued = claims["iat"].as_i64().unwrap();
        assert!((now() - issued).abs() < 30);
        assert_eq!(claims["exp"].as_i64().unwrap(), issued + 60);
        assert_eq!(unb64(claims["jti"].as_str().unwrap()).len(), 24);
        used.push(claims["jti"].clone());
    }
    assert_eq!(used.len(), 2);
    assert_ne!(used[0], used[1], "each proof is used once");
}

#[test]
fn only_the_given_roots_and_the_right_host_name_are_trusted() {
    let server = Server::start("localhost");
    let stranger = Server::start("other.example.invalid");
    let wrong_root = server.connect_with(&server.dir.join("key"), &stranger.dir.join("roots.pem"));
    assert!(unavailable(wrong_root));
    assert!(unavailable(stranger.connect()));
    assert!(server.lines().is_empty() && stranger.lines().is_empty());
    assert!(server.connect().is_ok());
}

#[test]
fn unexpected_responses_are_outages_and_redirects_are_not_followed() {
    let server = Server::start("localhost");
    let mut identity = server.connect().unwrap();
    let base = || reply(&live(&claims("x", 0)));
    let html = "Content-Type: text/html\r\n".to_string();
    type Change = fn(Reply, &str) -> Reply;
    let cases: [(&str, Change); 5] = [
        ("server error", |r, _| Reply {
            status: "503 Service Unavailable",
            ..r
        }),
        ("refused client", |r, _| Reply {
            status: "401 Unauthorized",
            ..r
        }),
        ("redirect", |r, issuer| Reply {
            status: "307 Temporary Redirect",
            headers: format!("{}Location: {issuer}/elsewhere\r\n", r.headers),
            ..r
        }),
        ("no type", |r, _| Reply {
            headers: String::new(),
            ..r
        }),
        ("too large", |r, _| Reply {
            body: vec![b' '; 64 * 1024 + 1],
            ..r
        }),
    ];
    for (name, change) in cases {
        server.answer(move |_, issuer| change(base(), issuer));
        assert_eq!(identity.introspect("t"), Err(Outage), "{name}");
        assert_eq!(identity.fetch_keys(), Err(Outage), "{name}");
        assert!(unavailable(server.connect()), "{name}");
    }
    server.answer(move |_, _| Reply {
        headers: html.clone(),
        ..base()
    });
    assert_eq!(identity.introspect("t"), Err(Outage));
    assert!(!server.lines().iter().any(|l| l.contains("elsewhere")));
    server.answer(normal);
    assert!(identity.introspect("t").is_ok());
}

#[test]
fn a_silent_server_is_given_up_after_three_seconds() {
    let server = Server::start("localhost");
    let mut identity = server.connect().unwrap();
    server.answer(|_, _| Reply {
        delay: Duration::from_secs(7),
        ..reply(&json!({"active": true}))
    });
    let start = Instant::now();
    assert_eq!(identity.introspect("t"), Err(Outage));
    let waited = start.elapsed();
    assert!(
        waited >= Duration::from_secs(2) && waited < Duration::from_secs(6),
        "{waited:?}"
    );
}

#[test]
fn discovery_cannot_move_the_service_to_another_place() {
    let server = Server::start("localhost");
    let elsewhere = [
        "https://other.example.invalid/realms/personal/x".to_string(),
        server.issuer.clone(),
        format!("{}-other/x", server.issuer),
        format!("{}/../restricted/x", server.issuer),
        format!("{}/%2e%2e/restricted/x", server.issuer),
        format!("{}/x?next=1", server.issuer),
        server.issuer.replace("https:", "http:") + "/x",
    ];
    for name in ["jwks_uri", "introspection_endpoint", "token_endpoint"] {
        for url in &elsewhere {
            let url = url.clone();
            server.answer(move |_, issuer| reply(&with(discovery(issuer), name, json!(url))));
            assert!(configuration(server.connect()), "{name}");
        }
        server.answer(move |_, issuer| reply(&with(discovery(issuer), name, Value::Null)));
        assert!(configuration(server.connect()), "{name}");
    }
    for issuer in [json!("https://other.example.invalid"), Value::Null] {
        server.answer(move |_, i| reply(&with(discovery(i), "issuer", issuer.clone())));
        assert!(configuration(server.connect()));
    }
}

#[test]
fn unsafe_files_are_refused_before_any_network_use() {
    let server = Server::start("localhost");
    let (key, roots) = (server.dir.join("key"), server.dir.join("roots.pem"));
    let path = server.dir.join("candidate");
    let refused = |p: &Path| configuration(server.connect_with(p, &roots));
    assert!(refused(&path), "missing");
    let good = client_key();
    for mode in [0o640, 0o604, 0o660] {
        write_key(&path, &good, mode);
        assert!(refused(&path), "{mode:o}");
    }
    let other_curve = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let edwards = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    for text in [
        String::new(),
        "synthetic-shared-secret".into(),
        format!("{good}{good}"),
        fs::read_to_string(&roots).unwrap(),
        good.replace("PRIVATE KEY", "EC PRIVATE KEY"),
        good.replacen("MIG", "MIH", 1),
        other_curve.serialize_pem(),
        edwards.serialize_pem(),
        format!("{good}{}", " ".repeat(4096)),
    ] {
        write_key(&path, &text, 0o600);
        assert!(refused(&path), "{text:.60}");
    }
    fs::remove_file(&path).unwrap();
    symlink(&key, &path).unwrap();
    assert!(refused(&path), "link");
    assert!(refused(&server.dir), "directory");

    for text in ["", "not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA"] {
        let bad = server.dir.join("bad.pem");
        fs::write(&bad, text).unwrap();
        assert!(configuration(server.connect_with(&key, &bad)), "{text}");
    }
    assert!(configuration(server.connect_with(&key, &path.join("x"))));
    for issuer in [
        server.issuer.replace("https:", "http:"),
        format!("{}/", server.issuer),
    ] {
        let result = HttpsIdentity::connect(&issuer, AUDIENCE, &key, &roots);
        assert!(configuration(result));
    }
    assert!(server.lines().is_empty());
    write_key(&path.with_extension("ro"), &good, 0o400);
    assert!(server
        .connect_with(&path.with_extension("ro"), &roots)
        .is_ok());
}

#[test]
fn consent_is_asked_with_an_exchanged_token_and_nothing_else() {
    let server = Server::start("localhost");
    let mut identity = server.connect().unwrap();
    server.answer(|_, _| reply(&exchange_answer("theirs")));
    assert!(identity.exchange("mine", SHIELD, CONSENT).is_ok());
    {
        let seen = server.seen.lock().unwrap();
        let request = seen.last().unwrap();
        assert_eq!(
            request.line,
            "POST /realms/personal/protocol/token HTTP/1.1"
        );
        assert!(request.authorization.is_empty());
        let form = &request.form;
        assert_eq!(form.len(), 9);
        for (name, value) in [
            ("client_id", AUDIENCE),
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", "mine"),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", SHIELD),
            ("scope", CONSENT),
        ] {
            assert_eq!(form[name], value);
        }
        assert_eq!(form["client_assertion"].split('.').count(), 3);
    }

    let address = server.issuer.strip_suffix("/realms/personal").unwrap();
    let roots = server.dir.join("roots.pem");
    let mut shield = HttpsConsent::new(address, &roots).unwrap();
    server.answer(|_, _| reply(&json!({"allowed": true})));
    let answer = shield.ask("theirs", PURPOSE).unwrap();
    assert_eq!(answer, br#"{"allowed":true}"#);
    {
        let seen = server.seen.lock().unwrap();
        let request = seen.last().unwrap();
        assert_eq!(request.line, "POST /service/v1/consent HTTP/1.1");
        assert_eq!(request.authorization, "Bearer theirs");
        assert_eq!(request.body, format!(r#"{{"purpose":"{PURPOSE}"}}"#));
    }

    // Any other status is no answer, even with the right words in it.
    for status in [
        "401 Unauthorized",
        "403 Forbidden",
        "503 Unavailable",
        "201 Created",
    ] {
        server.answer(move |_, _| Reply {
            status,
            ..reply(&json!({"allowed": true}))
        });
        assert_eq!(shield.ask("theirs", PURPOSE), Err(Outage), "{status}");
        assert_eq!(identity.exchange("mine", SHIELD, CONSENT), Err(Outage));
    }
    server.answer(|_, issuer| Reply {
        status: "307 Temporary Redirect",
        headers: format!("Content-Type: application/json\r\nLocation: {issuer}/elsewhere\r\n"),
        ..reply(&json!({"allowed": true}))
    });
    assert_eq!(shield.ask("theirs", PURPOSE), Err(Outage));
    assert!(!server.lines().iter().any(|l| l.contains("elsewhere")));

    for wrong in [
        address.replace("https:", "http:"),
        format!("{address}/"),
        format!("{address}?x=1"),
        String::new(),
    ] {
        assert!(HttpsConsent::new(&wrong, &roots).is_err(), "{wrong}");
    }
    assert!(HttpsConsent::new(address, &server.dir.join("key")).is_err());
    // Trusting another server's certificates means trusting nobody here.
    let stranger = Server::start("localhost");
    let mut other = HttpsConsent::new(address, &stranger.dir.join("roots.pem")).unwrap();
    let before = server.lines().len();
    assert_eq!(other.ask("theirs", PURPOSE), Err(Outage));
    assert_eq!(server.lines().len(), before);
}

#[test]
fn a_program_asks_as_itself_with_its_own_key() {
    let server = Server::start("localhost");
    let (key, roots) = (server.dir.join("key"), server.dir.join("roots.pem"));
    let mut program = HttpsIdentity::connect(&server.issuer, CLEANER, &key, &roots).unwrap();
    server.answer(|_, _| reply(&program_answer("own")));
    assert!(program.own_token(WITHDRAWALS).is_ok());
    {
        let seen = server.seen.lock().unwrap();
        let request = seen.last().unwrap();
        assert_eq!(
            request.line,
            "POST /realms/personal/protocol/token HTTP/1.1"
        );
        assert!(request.authorization.is_empty());
        let form = &request.form;
        assert_eq!(form.len(), 5);
        assert_eq!(form["client_id"], CLEANER);
        assert_eq!(form["grant_type"], "client_credentials");
        assert_eq!(form["scope"], WITHDRAWALS);
        assert_eq!(form["client_assertion"].split('.').count(), 3);
    }
    let address = server.issuer.strip_suffix("/realms/personal").unwrap();
    let mut shield = HttpsConsent::new(address, &roots).unwrap();
    server.answer(|_, _| reply(&json!({"withdrawn_at": 1_798_000_000})));
    let answer = shield.since("own", PURPOSE, "subject-1").unwrap();
    assert_eq!(answer, br#"{"withdrawn_at":1798000000}"#);
    {
        let seen = server.seen.lock().unwrap();
        let request = seen.last().unwrap();
        assert_eq!(request.line, "POST /service/v1/withdrawal HTTP/1.1");
        assert_eq!(request.authorization, "Bearer own");
        let body: Value = serde_json::from_str(&request.body).unwrap();
        assert_eq!(body, json!({"purpose": PURPOSE, "person": "subject-1"}));
    }
    for status in ["401 Unauthorized", "404 Not Found", "503 Unavailable"] {
        server.answer(move |_, _| Reply {
            status,
            ..reply(&json!({"withdrawn_at": 1_798_000_000}))
        });
        let none = Err(Outage);
        assert_eq!(shield.since("own", PURPOSE, "subject-1"), none, "{status}");
        assert_eq!(program.own_token(WITHDRAWALS), none);
    }
}

#[test]
fn a_person_signs_in_with_the_browser_for_one_change() {
    let server = Server::start("localhost");
    let roots = server.dir.join("roots.pem");
    let connect = |port| SignIn::connect(&server.issuer, ADMIN_CLIENT, MANAGE, port, &roots);
    let app = connect(18776).unwrap();
    let attempt = app.begin().unwrap();
    let (address, state) = (attempt.address.clone(), attempt.state.clone());
    let (place, query) = address.split_once('?').unwrap();
    assert_eq!(place, format!("{}/protocol/auth", server.issuer));
    let asked: BTreeMap<_, _> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    assert_eq!(asked.len(), 9);
    for (name, value) in [
        ("client_id", ADMIN_CLIENT),
        ("response_type", "code"),
        ("redirect_uri", "http%3A%2F%2F127.0.0.1%3A18776%2Fcallback"),
        ("scope", "openid%20opensync.devices.manage"),
        ("state", &state),
        ("code_challenge_method", "S256"),
        ("prompt", "login"),
        ("max_age", "0"),
    ] {
        assert_eq!(asked[name], value);
    }
    let other = app.begin().unwrap();
    assert_ne!(other.state, state);
    assert_eq!(unb64(&state).len(), 32);

    let tokens = json!({"access_token": "a", "token_type": "Bearer", "refresh_token": "r"});
    let answer = tokens.clone();
    server.answer(move |_, _| reply(&answer));
    let session = app.finish(attempt, "one&code").ok().unwrap();
    assert_eq!(session.access_token, "a");
    {
        let seen = server.seen.lock().unwrap();
        let form = &seen.last().unwrap().form;
        assert_eq!(form.len(), 5);
        assert_eq!(form["client_id"], ADMIN_CLIENT);
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "one%26code");
        // Only the program that began can finish: RFC 7636.
        let hash =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, form["code_verifier"].as_bytes());
        assert_eq!(b64(hash), asked["code_challenge"]);
        assert!(!address.contains(&form["code_verifier"]));
    }
    // The session ends at Identity, with whatever it gave.
    assert!(app.end(session));
    let last = |name: &str| server.seen.lock().unwrap().last().unwrap().form[name].clone();
    assert_eq!(
        (last("token"), last("token_type_hint")),
        ("r".into(), "refresh_token".into())
    );
    let short = with(tokens.clone(), "refresh_token", Value::Null);
    server.answer(move |_, _| reply(&short));
    let session = app.finish(other, "c").ok().unwrap();
    server.answer(|_, _| Reply {
        status: "503 Service Unavailable",
        ..reply(&json!({}))
    });
    assert!(!app.end(session));
    assert_eq!(
        (last("token"), last("token_type_hint")),
        ("a".into(), "access_token".into())
    );

    let finish = || app.finish(app.begin().unwrap(), "c").err();
    for (status, why) in [
        ("400 Bad Request", SignInError::Refused),
        ("401 Unauthorized", SignInError::Unavailable),
        ("503 Service Unavailable", SignInError::Unavailable),
    ] {
        let answer = tokens.clone();
        server.answer(move |_, _| Reply {
            status,
            ..reply(&answer)
        });
        assert_eq!(finish(), Some(why), "{status}");
    }
    for (name, value) in [
        ("access_token", Value::Null),
        ("access_token", json!(1)),
        ("token_type", json!("DPoP")),
        ("token_type", Value::Null),
    ] {
        let answer = with(tokens.clone(), name, value);
        server.answer(move |_, _| reply(&answer));
        assert_eq!(finish(), Some(SignInError::Unavailable), "{name}");
    }

    server.answer(normal);
    let wrong = |result| matches!(result, Err(ConnectError::Configuration(_)));
    assert!(wrong(connect(80).map(drop)));
    let nameless = SignIn::connect(&server.issuer, " ", MANAGE, 18776, &roots);
    assert!(wrong(nameless.map(drop)));
    for name in [
        "authorization_endpoint",
        "token_endpoint",
        "revocation_endpoint",
    ] {
        server.answer(move |_, issuer| {
            reply(&with(
                discovery(issuer),
                name,
                json!("https://other.example.invalid/x"),
            ))
        });
        assert!(wrong(connect(18776).map(drop)), "{name}");
    }
}
