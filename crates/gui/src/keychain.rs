//! Passwords remembered in the system keychain, through `keyring` with pure-Rust stores only:
//! the Secret Service over zbus with `RustCrypto` on Linux and the BSDs, the Credential Manager
//! on Windows, Keychain Services on macOS. Every call may block (D-Bus, a keychain unlock
//! prompt), so callers run them on a worker thread. Passwords are never logged.
//!
//! An entry is keyed by the archive's path and size (plus the chain of nested archives), so
//! a different archive that reuses the name does not get the password offered.

use std::path::Path;

use crate::backend::Location;

const SERVICE: &str = "com.amazynk.Baler";

/// Whether this platform has a keychain store at all (the store itself may still be missing
/// at run time, e.g. no Secret Service daemon; [`store`] then fails).
#[must_use]
pub fn supported() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "windows",
        target_os = "macos"
    ))
}

/// The account name for `location` of an archive file that is `size` bytes long, e.g.
/// `/home/a/x.7z (1234 bytes)` or `/home/a/x.zip (99 bytes) › inner.7z`.
#[must_use]
pub fn account(archive: &Path, size: u64, nested: &[String]) -> String {
    let mut key = format!("{} ({size} bytes)", archive.display());
    for n in nested {
        key.push_str(" › ");
        key.push_str(n);
    }
    key
}

/// The account for `location`, from the archive file as it is now on disk.
#[must_use]
pub fn account_for(location: &Location) -> Option<String> {
    let archive = std::fs::canonicalize(&location.archive).ok()?;
    let size = std::fs::metadata(&archive).ok()?.len();
    Some(account(&archive, size, &location.nested))
}

fn entry(account: &str) -> Result<keyring::Entry, String> {
    if !supported() {
        return Err(crate::t!("no keychain on this system"));
    }
    keyring::Entry::new(SERVICE, account).map_err(|e| e.to_string())
}

/// How long a lookup may take before the prompt is shown anyway (a missing Secret Service
/// daemon can leave D-Bus waiting much longer).
const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The remembered password for `location`, if any. Blocks, for [`LOOKUP_TIMEOUT`] at most.
#[must_use]
pub fn lookup(location: &Location) -> Option<String> {
    let account = account_for(location)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let found = entry(&account).ok().and_then(|e| e.get_password().ok());
        let _ = tx.send(found);
    });
    rx.recv_timeout(LOOKUP_TIMEOUT).ok().flatten()
}

/// Remembers `password` for `location`. Blocks.
pub fn store(location: &Location, password: &str) -> Result<(), String> {
    let account = account_for(location).ok_or("the archive is gone")?;
    entry(&account)?
        .set_password(password)
        .map_err(|e| e.to_string())
}

/// Forgets the password for `location` (after it turned out wrong). Blocks.
pub fn forget(location: &Location) {
    if let Some(e) = account_for(location).and_then(|a| entry(&a).ok()) {
        let _ = e.delete_credential();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_name_path_size_and_nesting() {
        assert_eq!(
            account(
                Path::new("/a/x.zip"),
                99,
                &["in.7z".into(), "d/z.tar".into()]
            ),
            "/a/x.zip (99 bytes) › in.7z › d/z.tar"
        );
        assert_ne!(
            account(Path::new("/a/x.zip"), 99, &[]),
            account(Path::new("/a/x.zip"), 100, &[])
        );
    }
}
