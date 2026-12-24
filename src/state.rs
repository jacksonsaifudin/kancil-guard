//! The verify high-water mark (`verify --state <file>`).
//!
//! A signature alone cannot stop rollback: an old tree plus its old
//! signed lock still verify together. The state file remembers the
//! newest approval this machine has accepted — signer, generation, and
//! [`lock_digest`] — so presenting an older generation, or a different
//! lock at the same generation (a fork), alarms instead of passing.
//!
//! The mark is only as trustworthy as where the file lives. Keep it
//! outside the scanned tree, in a place whoever can roll back the tree
//! cannot also roll back or delete: deleting it resets the mark, and
//! the next successful verify starts a fresh one. Rotating the signing
//! key also means deleting it by hand — a different signer than the
//! recorded one is an alarm, never a silent re-anchor.

use crate::lockfile::{is_lower_hex64, write_atomic};
use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_STATE_BYTES: u64 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyState {
    /// Hex-encoded 32-byte Ed25519 public key of the recorded signer.
    pub public_key: String,
    /// Highest generation accepted so far.
    pub generation: u64,
    /// [`crate::lockfile::lock_digest`] of the accepted lock.
    pub digest: String,
}

impl VerifyState {
    fn validate(&self) -> Result<(), String> {
        if !is_lower_hex64(&self.public_key) {
            return Err("public_key is not 64 lowercase hex chars".into());
        }
        if self.generation == 0 {
            return Err("generation must be at least 1".into());
        }
        if !is_lower_hex64(&self.digest) {
            return Err("digest is not 64 lowercase hex chars".into());
        }
        Ok(())
    }
}

/// Read the recorded mark. `Ok(None)` means no state file yet — the
/// caller records one after the first fully successful verify. A file
/// that exists but cannot be trusted (unreadable, malformed, duplicate
/// JSON keys, implausible values) is an `Err`: the caller must alarm,
/// never silently reset the mark and start over.
pub fn read_state(path: &Path) -> Result<Option<VerifyState>, String> {
    match path.symlink_metadata() {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot inspect verify state {}: {e}",
                crate::report::display_path(path)
            ))
        }
    }
    let meta = std::fs::metadata(path).map_err(|e| {
        format!(
            "verify state {} is unreadable: {e}",
            crate::report::display_path(path)
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "verify state {} is not a regular file",
            crate::report::display_path(path)
        ));
    }
    if meta.len() > MAX_STATE_BYTES {
        return Err(format!(
            "verify state {} is implausibly large",
            crate::report::display_path(path)
        ));
    }
    let text = crate::read_bounded_text(path, MAX_STATE_BYTES).map_err(|e| {
        format!(
            "verify state {} is unreadable: {e}",
            crate::report::display_path(path)
        )
    })?;
    if crate::has_duplicate_keys(&text) {
        return Err(format!(
            "verify state {} has duplicate JSON keys",
            crate::report::display_path(path)
        ));
    }
    let state: VerifyState = serde_json::from_str(&text).map_err(|e| {
        format!(
            "verify state {} is malformed: {e}",
            crate::report::display_path(path)
        )
    })?;
    state.validate().map_err(|e| {
        format!(
            "verify state {} is malformed: {e}",
            crate::report::display_path(path)
        )
    })?;
    Ok(Some(state))
}

/// Record the mark atomically (temp file + rename, mode 0600 on Unix),
/// the same way the lock itself is written.
pub fn write_state(path: &Path, state: &VerifyState) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(state).expect("state serializes");
    write_atomic(
        path,
        format!("{json}\n").as_bytes(),
        ".kancil-guard-state.tmp",
    )
}

/// Exclusive guard for the state read-check-write section, so two
/// concurrent verifies cannot interleave into recording an older or
/// forked mark over a newer one. Implemented with an O_EXCL lock
/// file (`<state>.lock`) and a bounded spin — no extra dependency.
/// A process killed while holding it leaves the lock file behind;
/// after the timeout the error names it so it can be removed by hand
/// once no verify is running.
pub struct StateLockGuard {
    lock_path: std::path::PathBuf,
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

pub fn lock_state(path: &Path) -> std::io::Result<StateLockGuard> {
    lock_state_with_timeout(path, std::time::Duration::from_secs(10))
}

pub fn lock_state_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> std::io::Result<StateLockGuard> {
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_os);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&lock_path) {
            Ok(mut file) => {
                use std::io::Write;
                let _ = writeln!(file, "{}", std::process::id());
                return Ok(StateLockGuard { lock_path });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "verify state {} is locked by another process ({}); if no verify is running, remove the stale lock file by hand",
                            crate::report::display_path(path),
                            crate::report::display_path(&lock_path)
                        ),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}
