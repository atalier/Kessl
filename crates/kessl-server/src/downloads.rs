//! Files offered on the home page, the kessl app first of all: the files of a folder
//! (`KESSL_DOWNLOADS_DIR`), read once at startup. The server image of a release holds the app
//! of the same release there.
//!
//! Only signed-in users see the links, but a link works without signing in, so that a user can
//! pass it on. Its path holds part of the file's SHA-256: it cannot be guessed, and it changes
//! with the file.

use anyhow::{Context, Result};
use axum::body::Bytes;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Where the server image puts the app.
pub const DEFAULT_DIR: &str = "/usr/local/share/kessl/downloads";

/// Kept in memory: the app is a few MB, and what is served then always matches its hash.
const MAX_SIZE: u64 = 256 << 20;

/// Hex digits of the SHA-256 in a link (128 bits).
const KEY_LEN: usize = 32;

pub struct Download {
    pub name: String,
    /// SHA-256 of the content, hex.
    pub sha256: String,
    pub content: Bytes,
}

impl Download {
    pub fn url(&self) -> String {
        format!("/download/{}/{}", self.key(), self.name)
    }

    fn key(&self) -> &str {
        &self.sha256[..KEY_LEN]
    }

    pub fn content_type(&self) -> &'static str {
        match self.name.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase()).as_deref() {
            Some("zip") => "application/zip",
            Some("exe") => "application/vnd.microsoft.portable-executable",
            Some("msi") => "application/x-msi",
            _ => "application/octet-stream",
        }
    }
}

/// The download behind a link, if the link is current.
pub fn find<'a>(downloads: &'a [Download], key: &str, name: &str) -> Option<&'a Download> {
    downloads.iter().find(|d| d.name == name && crate::auth::constant_time_eq(d.key().as_bytes(), key.as_bytes()))
}

/// A file name that goes into a URL and a Content-Disposition header as is.
fn safe_name(name: &str) -> bool {
    !name.starts_with('.')
        && name.len() <= 200
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// The files of `dir`, by name. A missing folder offers nothing; `explicit` (the folder was
/// configured, not the default) says so in the log.
pub fn load(dir: &Path, explicit: bool) -> Result<Vec<Download>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if explicit {
                tracing::warn!("downloads: no folder {}, nothing to download", dir.display());
            }
            return Ok(Vec::new());
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read the downloads folder {}", dir.display())),
    };
    let mut downloads = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // metadata() follows links: files mounted or linked into the folder count
        let meta = std::fs::metadata(entry.path())?;
        if !meta.is_file() || name.starts_with('.') {
            continue;
        }
        if !safe_name(&name) {
            tracing::warn!("downloads: skipped {name:?}: name it with letters, digits, '.', '-', '_' or '+' only");
            continue;
        }
        if meta.len() > MAX_SIZE {
            tracing::warn!("downloads: skipped {name}: larger than {} MB", MAX_SIZE >> 20);
            continue;
        }
        let content = std::fs::read(entry.path()).with_context(|| format!("cannot read {}", entry.path().display()))?;
        let sha256 = hex::encode(Sha256::digest(&content));
        downloads.push(Download { name, sha256, content: content.into() });
    }
    downloads.sort_by(|a, b| a.name.cmp(&b.name));
    for d in &downloads {
        tracing::info!("download {} ({} bytes, SHA-256 {})", d.name, d.content.len(), d.sha256);
    }
    Ok(downloads)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(safe_name("kessl-0.4.2-windows-x64.zip"));
        assert!(safe_name("kessl_Setup+1.exe"));
        assert!(!safe_name(".hidden"));
        assert!(!safe_name("a b.zip"));
        assert!(!safe_name("a/b.zip"));
        assert!(!safe_name("a\"b.zip"));
        assert!(!safe_name("é.zip"));
    }

    #[test]
    fn folder() {
        let dir = std::env::temp_dir().join(format!("kessl-downloads-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("b.zip"), b"zip").unwrap();
        std::fs::write(dir.join("a.exe"), b"exe").unwrap();
        std::fs::write(dir.join(".hidden"), b"no").unwrap();
        std::fs::write(dir.join("bad name.zip"), b"no").unwrap();
        let downloads = load(&dir, true);
        std::fs::remove_dir_all(&dir).unwrap();
        let downloads = downloads.unwrap();

        let names: Vec<_> = downloads.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["a.exe", "b.zip"]);
        let zip = &downloads[1];
        assert_eq!(zip.sha256, hex::encode(Sha256::digest(b"zip")));
        assert_eq!(zip.url(), format!("/download/{}/b.zip", &zip.sha256[..KEY_LEN]));
        assert_eq!(zip.content_type(), "application/zip");
        assert_eq!(downloads[0].content_type(), "application/vnd.microsoft.portable-executable");

        let key = &zip.sha256[..KEY_LEN];
        assert!(find(&downloads, key, "b.zip").is_some());
        assert!(find(&downloads, key, "a.exe").is_none(), "the key of another file");
        assert!(find(&downloads, &zip.sha256, "b.zip").is_none(), "the whole hash is not the key");
        assert!(find(&downloads, "0", "b.zip").is_none());

        assert!(load(&dir, false).unwrap().is_empty(), "a missing folder offers nothing");
    }
}
