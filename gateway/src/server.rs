//! The client side: HTTP/1.1 on a private Unix socket, with one short request
//! for each connection. An HTTPS proxy can stand in front of it.
use crate::wire::MAX_REQUEST;
use crate::Stop;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use std::convert::Infallible;
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Runtime;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout_at, Instant};

const PATH: &str = "/v1";
const MAX_CONNECTIONS: usize = 16;
/// Roughly: hyper checks it after each read.
const MAX_HEADERS: usize = 64 * 1024;
/// For a whole request, and again for a whole answer.
const TRANSFER: Duration = Duration::from_secs(10);

/// The socket and the lock that proves this program is its only server.
pub struct Endpoint {
    listener: UnixListener,
    runtime: Runtime,
    path: PathBuf,
    _lock: File,
}
impl Drop for Endpoint {
    /// Runs before the lock is released, so the path is still this program's.
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
impl Endpoint {
    /// Claims the path before anything else happens, so that a second program
    /// can never disturb a running one.
    pub fn claim(path: &Path) -> Result<Self, Stop> {
        let bad = Stop::Configuration("client socket needs a private directory of its owner");
        let parent = path.parent().filter(|_| path.is_absolute()).ok_or(bad)?;
        let folder = fs::symlink_metadata(parent).map_err(|_| bad)?;
        if !folder.is_dir() || folder.mode() & 0o077 != 0 {
            return Err(bad);
        }
        let mut name = path.file_name().ok_or(bad)?.to_owned();
        name.push(".lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(parent.join(name))
            .map_err(|_| bad)?;
        let held = lock.metadata().map_err(|_| bad)?;
        if !held.is_file() || held.uid() != folder.uid() {
            return Err(bad);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Stop::AlreadyRunning),
            Err(TryLockError::Error(_)) => return Err(bad),
        }
        // With the lock held, a socket left here belongs to a dead program.
        match fs::symlink_metadata(path) {
            Ok(old) if old.file_type().is_socket() => fs::remove_file(path).map_err(|_| bad)?,
            Ok(_) => return Err(bad),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(bad),
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Stop::Unavailable("cannot start serving"))?;
        let listener = {
            let _inside = runtime.enter();
            UnixListener::bind(path).map_err(|_| bad)?
        };
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|_| bad)?;
        Ok(Self {
            listener,
            runtime,
            path: path.into(),
            _lock: lock,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Never returns. `answer` gets a request body and may block; it returns
    /// nothing if the body makes no sense.
    pub fn serve<F>(self, answer: F) -> !
    where
        F: Fn(&[u8]) -> Option<Value> + Send + Sync + 'static,
    {
        self.runtime
            .block_on(accept(&self.listener, Arc::new(answer), TRANSFER))
    }
}

async fn accept<F>(listener: &UnixListener, answer: Arc<F>, within: Duration) -> !
where
    F: Fn(&[u8]) -> Option<Value> + Send + Sync + 'static,
{
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // Clients beyond the limit wait in line, where they cost nothing.
        let slot = slots.clone().acquire_owned().await;
        match (slot, listener.accept().await) {
            (Ok(slot), Ok((stream, _))) => {
                tokio::spawn(connection(stream, answer.clone(), slot, within));
            }
            _ => sleep(Duration::from_millis(100)).await,
        }
    }
}

async fn connection<F>(
    stream: UnixStream,
    answer: Arc<F>,
    slot: OwnedSemaphorePermit,
    within: Duration,
) where
    F: Fn(&[u8]) -> Option<Value> + Send + Sync + 'static,
{
    let (slot, until, answered) = (Arc::new(slot), Instant::now() + within, Notify::new());
    let service = service_fn(|request| {
        let (answer, slot, answered) = (answer.clone(), slot.clone(), &answered);
        async move {
            let response = respond(request, answer, slot, until).await;
            answered.notify_one();
            Ok::<_, Infallible>(response)
        }
    });
    let serving = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(within)
        .max_buf_size(MAX_HEADERS)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
    let too_slow = async {
        answered.notified().await;
        sleep(within).await;
    };
    tokio::select! {
        _ = serving => {}
        () = too_slow => {}
    }
}

/// Status 200 means that the gateway answered; its answer may be a refusal.
async fn respond<F>(
    request: Request<Incoming>,
    answer: Arc<F>,
    slot: Arc<OwnedSemaphorePermit>,
    until: Instant,
) -> Response<Full<Bytes>>
where
    F: Fn(&[u8]) -> Option<Value> + Send + Sync + 'static,
{
    let (head, body) = request.into_parts();
    // Read first, so that a client still sending gets to see a refusal.
    let body = match timeout_at(until, Limited::new(body, MAX_REQUEST).collect()).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(e)) if e.is::<LengthLimitError>() => {
            return malformed(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Ok(Err(_)) => return malformed(StatusCode::BAD_REQUEST),
        Err(_) => return malformed(StatusCode::REQUEST_TIMEOUT),
    };
    // Addresses end up in logs, so nothing may be passed in one.
    if head.uri.path() != PATH || head.uri.query().is_some() {
        return malformed(StatusCode::NOT_FOUND);
    }
    if head.method != Method::POST {
        let mut response = malformed(StatusCode::METHOD_NOT_ALLOWED);
        let allowed = HeaderValue::from_static("POST");
        response.headers_mut().insert(ALLOW, allowed);
        return response;
    }
    // Keeps web pages of other sites out: they cannot send this type unasked.
    let kind = head.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let kind = kind.and_then(|v| v.split(';').next()).map(str::trim);
    if !kind.is_some_and(|v| v.eq_ignore_ascii_case("application/json")) {
        return malformed(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    // A client that leaves early keeps its slot until its request is done.
    let done = tokio::task::spawn_blocking(move || {
        let text = answer(&body).map(|answer| answer.to_string());
        drop(slot);
        text
    });
    match done.await {
        Ok(Some(text)) => reply(StatusCode::OK, text),
        Ok(None) => malformed(StatusCode::BAD_REQUEST),
        // The state behind a half-done request is unknown.
        Err(_) => std::process::exit(70),
    }
}
fn malformed(status: StatusCode) -> Response<Full<Bytes>> {
    reply(status, r#"{"error":"malformed"}"#.into())
}
fn reply(status: StatusCode, text: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(text.into()));
    *response.status_mut() = status;
    for (name, value) in [
        (CONTENT_TYPE, "application/json"),
        (CACHE_CONTROL, "no-store"),
    ] {
        let value = HeaderValue::from_static(value);
        response.headers_mut().insert(name, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream as Client;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Instant;

    /// Generous, because test machines can be busy.
    const WITHIN: Duration = Duration::from_secs(2);

    /// Serves until the test process ends.
    fn start<F>(answer: F) -> PathBuf
    where
        F: Fn(&[u8]) -> Option<Value> + Send + Sync + 'static,
    {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::SeqCst);
        let folder = std::env::temp_dir().join(format!("osg-{}-{next}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        let path = folder.join("s");
        let endpoint = Endpoint::claim(&path).unwrap();
        std::thread::spawn(move || {
            let answer = Arc::new(answer);
            endpoint
                .runtime
                .block_on(accept(&endpoint.listener, answer, WITHIN))
        });
        path
    }
    struct Files(PathBuf);
    impl Drop for Files {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.parent().unwrap());
        }
    }
    fn post(body: &str) -> String {
        let n = body.len();
        format!("POST /v1 HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {n}\r\n\r\n{body}")
    }
    fn send(path: &Path, text: &str) -> Client {
        let mut client = Client::connect(path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        client.write_all(text.as_bytes()).unwrap();
        client
    }
    fn ask(path: &Path, text: &str) -> (u16, String) {
        // An early refusal may be followed by a reset, because the rest is unread.
        let mut got = Vec::new();
        let _ = send(path, text).read_to_end(&mut got);
        let got = String::from_utf8(got).unwrap();
        let status = got.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
        (status, got)
    }
    fn echo(body: &[u8]) -> Option<Value> {
        serde_json::from_slice(body).ok()
    }

    #[test]
    fn answers_only_the_documented_request() {
        let files = Files(start(echo));
        let good = post(r#"{"a": 1}"#);
        let (status, text) = ask(&files.0, &good);
        assert_eq!(status, 200);
        assert!(text.ends_with(r#"{"a":1}"#) && text.contains("cache-control: no-store\r\n"));
        assert!(text.contains("connection: close\r\n"));
        for (from, to, expected) in [
            ("application/json", "Application/JSON; charset=utf-8", 200),
            ("/v1 ", "/v2 ", 404),
            ("/v1 ", "/v1/ ", 404),
            ("/v1 ", "/v1?token=x ", 404),
            ("POST", "GET", 405),
            ("POST", "PUT", 405),
            ("application/json", "text/plain", 415),
            ("Content-Type", "X-Type", 415),
            (r#"{"a": 1}"#, r#"{"a": 1 "#, 400),
            ("HTTP/1.1", "HTTP/9", 400),
        ] {
            let (status, text) = ask(&files.0, &good.replace(from, to));
            assert_eq!(status, expected, "{to}");
            assert_eq!(status == 405, text.contains("allow: POST\r\n"));
        }
        // A client that is still sending sees the reason as well.
        let wrong = good.replace("/v1 ", "/v2 ");
        let (first, last) = wrong.split_at(wrong.len() - 3);
        let mut client = send(&files.0, first);
        std::thread::sleep(Duration::from_millis(200));
        client.write_all(last.as_bytes()).unwrap();
        let mut text = String::new();
        client.read_to_string(&mut text).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 "), "{text}");

        let many = format!("X-Fill: {}\r\nHost", "x".repeat(MAX_HEADERS * 2));
        assert_eq!(ask(&files.0, &good.replace("Host", &many)).0, 431);
    }

    #[test]
    fn a_request_is_bounded_in_size() {
        let files = Files(start(|body| Some(json!(body.len()))));
        let full = post(&"1".repeat(MAX_REQUEST));
        assert!(ask(&files.0, &full).1.ends_with(&MAX_REQUEST.to_string()));
        // One byte more, with its size announced or not.
        assert_eq!(ask(&files.0, &post(&"1".repeat(MAX_REQUEST + 1))).0, 413);
        let chunk = format!("{:x}\r\n{}\r\n", MAX_REQUEST, "1".repeat(MAX_REQUEST));
        let hidden = post("").replace("Content-Length: 0", "Transfer-Encoding: chunked");
        assert_eq!(ask(&files.0, &format!("{hidden}{chunk}1\r\n1")).0, 413);
    }

    #[test]
    fn slow_senders_and_readers_lose_their_place() {
        let files = Files(start(|body| {
            Some(json!("x".repeat(body.len() * 128 * 1024)))
        }));
        let quick = |limit: Duration| {
            let start = Instant::now();
            assert_eq!(ask(&files.0, &post("1")).0, 200);
            assert!(start.elapsed() < limit, "{:?}", start.elapsed());
        };
        let whole = post("12345678");
        // Nothing sent, half a header, half a body, and an answer nobody reads.
        for part in ["", &whole[..30], &whole[..whole.len() - 1], &whole] {
            let slow: Vec<_> = (0..MAX_CONNECTIONS).map(|_| send(&files.0, part)).collect();
            quick(WITHIN * 5);
            drop(slow);
        }
        let mut late = send(&files.0, &whole[..whole.len() - 1]);
        let mut text = String::new();
        late.read_to_string(&mut text).unwrap();
        assert!(text.starts_with("HTTP/1.1 408 "), "{text}");
    }

    #[test]
    fn a_client_that_leaves_cannot_pile_up_work() {
        let (began, begins) = mpsc::channel();
        let (finish, finishes) = mpsc::channel::<()>();
        let finishes = std::sync::Mutex::new(finishes);
        let files = Files(start(move |_| {
            let _ = began.send(());
            finishes.lock().unwrap().recv().ok()?;
            Some(json!({}))
        }));
        for _ in 0..MAX_CONNECTIONS * 2 {
            drop(send(&files.0, &post("1")));
        }
        for _ in 0..MAX_CONNECTIONS {
            begins.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        assert!(begins.recv_timeout(WITHIN * 2).is_err());
        finish.send(()).unwrap();
        assert!(begins.recv_timeout(Duration::from_secs(10)).is_ok());
        // Let the rest go, so that no thread outlives the test.
        drop(finish);
    }
}
