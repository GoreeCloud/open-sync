//! The client side: a private Unix socket with bounded, short connections.
use crate::service::Service;
use crate::turns::Turns;
use crate::wire::{parse, MAX_REQUEST};
use crate::Stop;
use open_sync_core::gateway::StorageBackend;
use open_sync_identity::{Clock, IdentityProvider};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 8;
/// For a whole request, and again for a whole answer.
const TRANSFER: Duration = Duration::from_secs(10);

/// The socket and the lock that proves this program is its only server.
pub struct Endpoint {
    listener: UnixListener,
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
        let listener = UnixListener::bind(path).map_err(|_| bad)?;
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|_| bad)?;
        Ok(Self {
            listener,
            path: path.into(),
            _lock: lock,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Never returns. Requests are served one at a time; only reading and
    /// writing happen side by side, so a slow client cannot hold up others.
    pub fn serve<B, P, C>(self, service: Arc<Turns<Service<B, P, C>>>) -> !
    where
        B: StorageBackend + Send + 'static,
        P: IdentityProvider + Send + 'static,
        C: Clock + Send + 'static,
    {
        let open = Arc::new(AtomicUsize::new(0));
        loop {
            let Ok((mut stream, _)) = self.listener.accept() else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            if open.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                open.fetch_sub(1, Ordering::AcqRel);
                let _ = send(
                    &mut stream,
                    &json!({"error": "busy"}),
                    Duration::from_millis(100),
                );
                continue;
            }
            let (service, open) = (service.clone(), open.clone());
            std::thread::spawn(move || {
                let answer = match receive(&mut stream) {
                    Ok(line) => parse(&line).map(|request| {
                        let mut turn = service.client().unwrap_or_else(|_| std::process::exit(70));
                        turn.answer(request)
                    }),
                    Err(e) if e.kind() == ErrorKind::InvalidData => None,
                    Err(_) => {
                        open.fetch_sub(1, Ordering::AcqRel);
                        return;
                    }
                };
                let answer = answer.unwrap_or_else(|| json!({"error": "malformed"}));
                let _ = send(&mut stream, &answer, TRANSFER);
                open.fetch_sub(1, Ordering::AcqRel);
            });
        }
    }
}

fn left(until: Instant) -> std::io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| ErrorKind::TimedOut.into())
}
/// Exactly one line, within the size and time limits.
fn receive(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let until = Instant::now() + TRANSFER;
    let (mut line, mut chunk) = (Vec::new(), [0; 64 * 1024]);
    loop {
        stream.set_read_timeout(Some(left(until)?))?;
        let n = match stream.read(&mut chunk) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        line.extend_from_slice(&chunk[..n]);
        match chunk[..n].iter().position(|b| *b == b'\n') {
            Some(at) if at + 1 == n => return Ok(line),
            Some(_) => return Err(ErrorKind::InvalidData.into()),
            None if line.len() > MAX_REQUEST => return Err(ErrorKind::InvalidData.into()),
            None => {}
        }
    }
}
fn send(stream: &mut UnixStream, answer: &Value, within: Duration) -> std::io::Result<()> {
    let until = Instant::now() + within;
    let text = format!("{answer}\n");
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        stream.set_write_timeout(Some(left(until)?))?;
        match stream.write(rest) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
