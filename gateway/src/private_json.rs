//! A configuration file that only its owner can change.
use serde::de::DeserializeOwned;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const MAX_BYTES: u64 = 64 * 1024;

/// The errors are fixed texts and never repeat the file's content.
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T, &'static str> {
    let bad = |_| "cannot read the configuration file";
    let link = fs::symlink_metadata(path).map_err(bad)?;
    let file = File::open(path).map_err(bad)?;
    let meta = file.metadata().map_err(bad)?;
    if !link.is_file()
        || (meta.dev(), meta.ino()) != (link.dev(), link.ino())
        || meta.mode() & 0o022 != 0
    {
        return Err("configuration must be a regular file that only its owner can change");
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(bad)?;
    if text.len() as u64 > MAX_BYTES {
        return Err("configuration file is too large");
    }
    serde_json::from_str(&text).map_err(|_| "configuration has a missing or unknown setting")
}
