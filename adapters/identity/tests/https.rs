//! The HTTPS client against a local TLS server with throwaway certificates.
mod common;
use common::*;
use open_sync_core::auth::{Access, AuthError, Authenticator};
use open_sync_identity::*;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SECRET: &str = "synthetic-secret-value-01";

struct Request {
    line: String,
    authorization: String,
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
        write_secret(&dir.join("secret"), SECRET, 0o600);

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
        self.connect_with(&self.dir.join("secret"), &self.dir.join("roots.pem"))
    }
    fn connect_with(&self, secret: &Path, roots: &Path) -> Result<HttpsIdentity, ConnectError> {
        HttpsIdentity::connect(&self.issuer, AUDIENCE, secret, roots)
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
    let request = Request {
        line: head.lines().next().unwrap().into(),
        authorization: field("authorization"),
        body: String::from_utf8(body).unwrap(),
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
fn write_secret(path: &Path, text: &str, mode: u32) {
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
    let mut auth = IdentityAuthenticator::new(
        policy(&server.issuer),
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
    let expected = {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        format!("Basic {}", STANDARD.encode(format!("{AUDIENCE}:{SECRET}")))
    };
    {
        let seen = server.seen.lock().unwrap();
        assert_eq!((&*seen[0].authorization, &*seen[1].authorization), ("", ""));
        assert_eq!(seen[2].authorization, expected);
        assert_eq!(
            seen[2].body,
            format!("token={token}&token_type_hint=access_token")
        );
    }
    server.answer(|_, _| reply(&json!({"active": false})));
    assert_eq!(
        auth.authenticate(&given, Access::Read),
        Err(AuthError::Rejected)
    );
}

#[test]
fn only_the_given_roots_and_the_right_host_name_are_trusted() {
    let server = Server::start("localhost");
    let stranger = Server::start("other.example.invalid");
    let wrong_root =
        server.connect_with(&server.dir.join("secret"), &stranger.dir.join("roots.pem"));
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
fn a_silent_server_is_given_up_after_five_seconds() {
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
        waited >= Duration::from_secs(4) && waited < Duration::from_secs(7),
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
    for name in ["jwks_uri", "introspection_endpoint"] {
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
    let (secret, roots) = (server.dir.join("secret"), server.dir.join("roots.pem"));
    let path = server.dir.join("candidate");
    let refused = |p: &Path| configuration(server.connect_with(p, &roots));
    assert!(refused(&path), "missing");
    for mode in [0o640, 0o604, 0o660] {
        write_secret(&path, SECRET, mode);
        assert!(refused(&path), "{mode:o}");
    }
    for text in [
        "",
        "short",
        "has a space in the text",
        "colon:colon:colon",
        "two-lines-of-text\n\n",
    ] {
        write_secret(&path, text, 0o600);
        assert!(refused(&path), "{text:?}");
    }
    fs::remove_file(&path).unwrap();
    symlink(&secret, &path).unwrap();
    assert!(refused(&path), "link");
    assert!(refused(&server.dir), "directory");

    for text in ["", "not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA"] {
        let bad = server.dir.join("bad.pem");
        fs::write(&bad, text).unwrap();
        assert!(configuration(server.connect_with(&secret, &bad)), "{text}");
    }
    assert!(configuration(server.connect_with(&secret, &path.join("x"))));
    for issuer in [
        server.issuer.replace("https:", "http:"),
        format!("{}/", server.issuer),
    ] {
        let result = HttpsIdentity::connect(&issuer, AUDIENCE, &secret, &roots);
        assert!(configuration(result));
    }
    let result = HttpsIdentity::connect(&server.issuer, "a:b", &secret, &roots);
    assert!(configuration(result));
    assert!(server.lines().is_empty());
    write_secret(&secret, &format!("{SECRET}\n"), 0o400);
    assert!(server.connect().is_ok(), "one final line break is fine");
}
