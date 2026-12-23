//! The page on this machine where an operator signs in, for one change.
//!
//! It listens on 127.0.0.1 only and for five minutes at most. Its address
//! holds a random part that only the terminal shows. The browser comes back
//! from Identity with a code; the check runs in this process, and the token
//! never leaves it.
use crate::page::{self, Change, Ending};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use open_sync_identity::Attempt;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};

/// Long enough to find a phone or a security key.
pub const PATIENCE: Duration = Duration::from_secs(300);
const MAX_CONNECTIONS: usize = 16;
const HEADERS: Duration = Duration::from_secs(10);
/// For the last page to arrive after the decision, and then for its style.
const GOODBYE: Duration = Duration::from_secs(5);
const LINGER: Duration = Duration::from_secs(1);

/// Who signed in, or why nobody did.
pub type Outcome<T> = Result<T, Ending>;
type Finish<T> = Box<dyn FnOnce(Attempt, String) -> Outcome<T> + Send>;

/// One sign-in, for one change.
pub struct Visit<'a, T> {
    pub issuer: &'a str,
    pub change: &'a Change,
    /// The random part of the page's address.
    pub key: &'a str,
    pub attempt: Attempt,
    /// Turns the code from Identity into whoever signed in.
    pub finish: Finish<T>,
}

struct Open<T> {
    attempt: Attempt,
    finish: Finish<T>,
    decided: oneshot::Sender<Outcome<T>>,
}
struct Waiting<T> {
    host: String,
    start: String,
    page: String,
    state: String,
    issuer: String,
    /// The page that says how it ended has been sent.
    delivered: Notify,
    /// Taken by the first answer that belongs to this sign-in.
    open: Mutex<Option<Open<T>>>,
}

/// Only this machine can connect. Refused if something else has the port.
pub fn listen(port: u16) -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Shows the change at the address that `tell` gets, and waits for one sign-in.
pub fn wait<T: Send + 'static>(
    listener: TcpListener,
    visit: Visit<T>,
    tell: impl FnOnce(&str),
    patience: Duration,
) -> Outcome<T> {
    let failed = |_| Ending::NotFinished;
    let at: SocketAddr = listener.local_addr().map_err(failed)?;
    let (send, mut decided) = oneshot::channel();
    let waiting = Arc::new(Waiting {
        host: at.to_string(),
        start: format!("/sign-in/{}", visit.key),
        page: page::ask(visit.change, &visit.attempt.address),
        state: visit.attempt.state.clone(),
        issuer: visit.issuer.into(),
        delivered: Notify::new(),
        open: Mutex::new(Some(Open {
            attempt: visit.attempt,
            finish: visit.finish,
            decided: send,
        })),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::from_std(listener).map_err(failed)?;
        tell(&format!("http://{}{}", waiting.host, waiting.start));
        let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let serve = async {
            loop {
                let Ok(place) = places.clone().acquire_owned().await else {
                    return;
                };
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(connection(waiting.clone(), stream, place));
            }
        };
        tokio::pin!(serve);
        let outcome = tokio::select! {
            decided = timeout(patience, &mut decided) => match decided {
                Ok(decided) => decided.unwrap_or(Err(Ending::NotFinished)),
                Err(_) => return Err(Ending::NotFinished),
            },
            () = &mut serve => return Err(Ending::NotFinished),
            () = abandoned() => return Err(Ending::NotFinished),
        };
        let goodbye = async {
            let _ = timeout(GOODBYE, waiting.delivered.notified()).await;
            sleep(LINGER).await;
        };
        tokio::select! {
            () = goodbye => {}
            () = &mut serve => {}
        }
        outcome
    })
}

/// Ends when the command that started this program is gone, however it ended:
/// nobody would hear the answer.
async fn abandoned() {
    let parent = std::os::unix::process::parent_id();
    while std::os::unix::process::parent_id() == parent {
        sleep(Duration::from_millis(500)).await;
    }
}

async fn connection<T: Send + 'static>(
    waiting: Arc<Waiting<T>>,
    stream: TcpStream,
    _place: OwnedSemaphorePermit,
) {
    let last = Arc::new(AtomicBool::new(false));
    let service = service_fn(|request| answer(waiting.clone(), last.clone(), request));
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADERS)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    if last.load(Ordering::Relaxed) {
        waiting.delivered.notify_one();
    }
}

async fn answer<T: Send + 'static>(
    waiting: Arc<Waiting<T>>,
    last: Arc<AtomicBool>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let host = request.headers().get(HOST).map(HeaderValue::as_bytes);
    if host != Some(waiting.host.as_bytes()) || request.method() != Method::GET {
        return Ok(reply(StatusCode::NOT_FOUND, HTML, page::end(Ending::Stale)));
    }
    Ok(match request.uri().path() {
        "/page.css" => reply(StatusCode::OK, "text/css; charset=utf-8", page::STYLE),
        "/art.svg" => reply(StatusCode::OK, SVG, page::ART),
        "/band.svg" => reply(StatusCode::OK, SVG, page::BAND),
        "/icon.svg" => reply(StatusCode::OK, SVG, page::ICON),
        "/callback" => {
            let ending = come_back(&waiting, request.uri().query().unwrap_or("")).await;
            last.store(ending != Ending::Stale, Ordering::Relaxed);
            let status = match ending {
                Ending::Stale => StatusCode::BAD_REQUEST,
                Ending::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                Ending::NotAnOperator => StatusCode::FORBIDDEN,
                _ => StatusCode::OK,
            };
            reply(status, HTML, page::end(ending))
        }
        path if path == waiting.start => reply(StatusCode::OK, HTML, waiting.page.clone()),
        _ => reply(StatusCode::NOT_FOUND, HTML, page::end(Ending::Stale)),
    })
}

/// The one answer that carries this sign-in's own state decides. Anything else
/// changes nothing, so nobody can end the sign-in by guessing.
async fn come_back<T: Send + 'static>(waiting: &Waiting<T>, query: &str) -> Ending {
    let Some(given) = parse(query) else {
        return Ending::Stale;
    };
    if given.state != waiting.state || given.issuer.is_some_and(|i| i != waiting.issuer) {
        return Ending::Stale;
    }
    let open = waiting
        .open
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some(open) = open else {
        return Ending::Stale;
    };
    let outcome = match given.code {
        // The questions to Identity block, so they get a thread of their own.
        Some(code) => tokio::task::spawn_blocking(move || (open.finish)(open.attempt, code))
            .await
            .unwrap_or(Err(Ending::NotFinished)),
        None => Err(Ending::NotFinished),
    };
    let ending = outcome.as_ref().err().copied().unwrap_or(Ending::Accepted);
    let _ = open.decided.send(outcome);
    ending
}

struct Return {
    state: String,
    issuer: Option<String>,
    /// `None` when Identity says that the person did not sign in.
    code: Option<String>,
}
fn parse(query: &str) -> Option<Return> {
    let (mut state, mut issuer, mut code, mut error) = (None, None, None, false);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        let value = decode(value)?;
        let field = match name {
            "state" => &mut state,
            "iss" => &mut issuer,
            "code" => &mut code,
            "error" => {
                error = true;
                continue;
            }
            _ => continue,
        };
        if field.replace(value).is_some() {
            return None;
        }
    }
    if code.is_some() == error {
        return None;
    }
    Some(Return {
        state: state?,
        issuer,
        code,
    })
}
fn decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::with_capacity(text.len());
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let digit = |b: u8| char::from(b).to_digit(16);
                let (high, low) = (digit(bytes.next()?)?, digit(bytes.next()?)?);
                u8::try_from(high * 16 + low).ok()?
            }
            b'+' => b' ',
            _ => b,
        });
    }
    String::from_utf8(out).ok()
}

const HTML: &str = "text/html; charset=utf-8";
const SVG: &str = "image/svg+xml";

fn reply(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (CONTENT_TYPE, kind),
        (
            CACHE_CONTROL,
            if kind == HTML {
                "no-store"
            } else {
                "private, max-age=600"
            },
        ),
        (
            HeaderName::from_static("content-security-policy"),
            "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        (HeaderName::from_static("referrer-policy"), "no-referrer"),
        (HeaderName::from_static("x-content-type-options"), "nosniff"),
        (HeaderName::from_static("cross-origin-opener-policy"), "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_answer_from_identity_is_read() {
        let good =
            parse("state=a%2Bb&session_state=x&iss=https%3A%2F%2Fi.invalid%2Fa&code=c.d").unwrap();
        assert_eq!((&*good.state, good.code.as_deref()), ("a+b", Some("c.d")));
        assert_eq!(good.issuer.as_deref(), Some("https://i.invalid/a"));
        let refused = parse("error=access_denied&state=s&error_description=no").unwrap();
        assert!(refused.code.is_none());
        for query in [
            "",
            "state=s",
            "code=c",
            "state=s&code=c&error=x",
            "state=s&code=c&code=d",
            "state=s&state=t&code=c",
            "state=s&code=%zz",
            "state=s&code=%4",
            "state=s&code=%ff",
            "state&code=c",
        ] {
            assert!(parse(query).is_none(), "{query}");
        }
    }
}
