//! `skills.lock`: the approved state of a skill/MCP tree, pinned.

use crate::policy::Policy;
use crate::{Entry, ScanResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

pub const LOCK_VERSION: u32 = 1;
const MAX_LOCK_BYTES: u64 = 67_108_864;

/// Ed25519 signature over the canonical payload (see
/// [`Lockfile::canonical_payload`]). The public key travels with the lock
/// so anyone can check the signature; pin the expected key with
/// `verify --pubkey` to also check *who* signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBlock {
    pub algorithm: String,
    /// Hex-encoded 32-byte Ed25519 public key.
    pub public_key: String,
    /// Hex-encoded 64-byte Ed25519 signature.
    pub signature: String,
}

pub(crate) fn is_lower_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// SHA-256 (lowercase hex) identifying one exact lock, signature
/// included. The material hashed is precisely:
///
/// - the lock's [`Lockfile::canonical_payload`] bytes, then
/// - if a signature block is present: `"\n"`, the algorithm string,
///   `"\n"`, the public key lowercased, `"\n"`, and the signature
///   lowercased.
///
/// Reformatting the JSON file (whitespace, key order, hex case in the
/// signature block) does not change the digest; changing any pinned
/// value, the generation chain, or the signer does. Pin it with
/// `verify --expect-digest`, or let `verify --state` record it.
pub fn lock_digest(lock: &Lockfile) -> String {
    let mut material = lock.canonical_payload();
    if let Some(sig) = &lock.signature {
        material.push(b'\n');
        material.extend_from_slice(sig.algorithm.as_bytes());
        material.push(b'\n');
        material.extend_from_slice(sig.public_key.to_ascii_lowercase().as_bytes());
        material.push(b'\n');
        material.extend_from_slice(sig.signature.to_ascii_lowercase().as_bytes());
    }
    crate::sha256_hex(&material)
}

/// Atomic write shared by the lock and the verify state file:
/// O_EXCL temp file (mode 0600 on Unix) in the same directory with an
/// unpredictable name — a pre-planted symlink at a guessed path is
/// never followed or truncated — then fsync and rename. A symlinked
/// destination is replaced, never followed.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], tmp_prefix: &str) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = dir.join(tmp_prefix);
    let mut file = None;
    for attempt in 0..16u32 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ ((std::process::id() as u128) << 64)
            ^ (attempt as u128 * 0x9e3779b97f4a7c15);
        tmp = dir.join(format!("{tmp_prefix}-{nonce:x}"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let mut f =
        file.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp file"))?;
    let write_result = (|| -> std::io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path)?;
    // Best effort: make the rename itself durable. The file is already
    // in place, so a failure here is not reported as a failed write.
    #[cfg(unix)]
    if let Ok(dir_file) = std::fs::File::open(dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    pub version: u32,
    pub tool: String,
    pub roots: Vec<String>,
    pub entries: Vec<Entry>,
    /// Monotonic approval counter: `lock` sets it to the previous
    /// lock's generation + 1 (a fresh lock is generation 1). Covered by
    /// the signature, so it cannot be bumped by editing the file.
    /// Absent in locks written before generations existed; those still
    /// read fine, but anti-rollback checks refuse them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// [`lock_digest`] of the lock this one replaced, chaining each
    /// approval to the one before it. Absent on a fresh lock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_digest: Option<String>,
    /// Unix seconds when `lock` wrote this approval. Re-signing with
    /// `sign` does not refresh it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    /// Unix seconds after which `verify` refuses this lock as stale.
    /// Set with `lock --valid-days`; absent means no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// The policy bar this state was approved under, embedded so the
    /// signature covers it and `verify` re-applies it. Absent in locks
    /// written without a policy; those still read fine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// Absent in lockfiles written before signing existed; those still
    /// read fine, and `verify` warns that they are unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureBlock>,
}

impl Lockfile {
    pub fn from_scan(roots: &[String], scan: &ScanResult) -> Self {
        Self {
            version: LOCK_VERSION,
            tool: format!("kancil-guard {}", env!("CARGO_PKG_VERSION")),
            roots: roots.to_vec(),
            entries: scan.entries.clone(),
            generation: None,
            prev_digest: None,
            issued_at: None,
            expires_at: None,
            policy: None,
            signature: None,
        }
    }
    /// The exact bytes a signature covers: a domain-separation prefix plus
    /// the deterministic JSON of everything except the signature itself
    /// (struct field order is fixed, so reformatting the file — whitespace
    /// or key order — does not change the payload; changing any covered
    /// value, including entry order, does).
    pub fn canonical_payload(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Canonical<'a> {
            version: u32,
            tool: &'a str,
            roots: &'a [String],
            entries: &'a [Entry],
            // All optional fields are skipped when absent, so payloads
            // of locks written before they existed are byte-identical
            // and their signatures keep verifying.
            #[serde(skip_serializing_if = "Option::is_none")]
            generation: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            prev_digest: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            issued_at: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            expires_at: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            policy: Option<&'a Policy>,
        }
        let json = serde_json::to_string(&Canonical {
            version: self.version,
            tool: &self.tool,
            roots: &self.roots,
            entries: &self.entries,
            generation: self.generation,
            prev_digest: self.prev_digest.as_deref(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            policy: self.policy.as_ref(),
        })
        .expect("lockfile serializes");
        let mut payload = b"kancil-guard skills.lock v1\n".to_vec();
        payload.extend_from_slice(json.as_bytes());
        payload
    }
    /// Atomic write: temp file in the same directory, fsync, rename.
    /// A symlinked lock path is replaced, never followed.
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        // Never write a lock this same version would refuse to read
        // back (scan-error placeholder, unknown rule, broken policy).
        self.validate()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let json = serde_json::to_string_pretty(self).expect("lockfile serializes");
        write_atomic(path, format!("{json}\n").as_bytes(), ".skills.lock.tmp")
    }
    pub fn read(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot read {}: {e}", crate::report::display_path(path)))?;
        if meta.len() > MAX_LOCK_BYTES {
            return Err(format!(
                "{} is implausibly large for a skills.lock",
                crate::report::display_path(path)
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "cannot read {}: not a regular file",
                crate::report::display_path(path)
            ));
        }
        let text = crate::read_bounded_text(path, MAX_LOCK_BYTES)
            .map_err(|e| format!("cannot read {}: {e}", crate::report::display_path(path)))?;
        // Duplicate keys are ambiguous (parsers disagree on first vs last);
        // in a file whose whole job is pinning approved state, refuse them.
        if crate::has_duplicate_keys(&text) {
            return Err(format!(
                "{} has duplicate JSON keys; refusing to read it",
                crate::report::display_path(path)
            ));
        }
        let lock: Lockfile = serde_json::from_str(&text).map_err(|e| {
            format!(
                "{} is not a valid skills.lock: {e}",
                crate::report::display_path(path)
            )
        })?;
        lock.validate()?;
        Ok(lock)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.version != LOCK_VERSION {
            return Err(format!(
                "unsupported skills.lock version {} (expected {LOCK_VERSION})",
                self.version
            ));
        }
        for root in &self.roots {
            if root.trim().is_empty() {
                return Err("empty root in skills.lock".into());
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entries {
            if e.path.is_empty() || e.path.starts_with('/') || e.path.split('/').any(|p| p == "..")
            {
                return Err(format!("invalid entry path in skills.lock: {:?}", e.path));
            }
            if !seen.insert(&e.path) {
                return Err(format!("duplicate entry path in skills.lock: {:?}", e.path));
            }
            if e.sha256.len() != 64
                || !e
                    .sha256
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            {
                return Err(format!("invalid sha256 for {:?} in skills.lock", e.path));
            }
            // A scan-error placeholder pins nothing about the real
            // content (its hash is a constant), so a lock containing
            // one must never be trusted or signed. Binary entries and
            // dependency-tree manifests carry real hashes and pass.
            if e.is_scan_error_placeholder() {
                return Err(format!(
                    "entry {:?} in skills.lock is a scan-error placeholder that pins no content; re-scan a readable tree and re-lock",
                    e.path
                ));
            }
            // Unknown rule/permission ids fail closed: silently
            // ignoring one could hide exactly the finding a policy
            // was meant to refuse.
            for rule in &e.rules {
                if crate::rules::severity_of(rule).is_none() {
                    return Err(format!(
                        "unknown rule {rule:?} for {:?} in skills.lock",
                        e.path
                    ));
                }
            }
            for rule in &e.disabled_rules {
                if crate::rules::severity_of(rule).is_none() || !e.rules.contains(rule) {
                    return Err(format!(
                        "invalid disabled rule {rule:?} for {:?} in skills.lock",
                        e.path
                    ));
                }
            }
            if let Some(special) = &e.special {
                if !matches!(
                    special.as_str(),
                    "fifo" | "socket" | "char-device" | "block-device" | "special"
                ) {
                    return Err(format!(
                        "invalid special-file type {special:?} for {:?} in skills.lock",
                        e.path
                    ));
                }
            }
            for permission in &e.permissions {
                if !crate::rules::KNOWN_PERMISSIONS.contains(&permission.as_str()) {
                    return Err(format!(
                        "unknown permission {permission:?} for {:?} in skills.lock",
                        e.path
                    ));
                }
            }
        }
        if self.generation == Some(0) {
            return Err("invalid generation in skills.lock (must be at least 1)".into());
        }
        if let Some(prev) = &self.prev_digest {
            if !is_lower_hex64(prev) {
                return Err(
                    "invalid prev_digest in skills.lock (expected 64 lowercase hex chars)".into(),
                );
            }
        }
        if self.issued_at == Some(0) {
            return Err("invalid issued_at in skills.lock (must be a unix timestamp)".into());
        }
        if let (Some(issued), Some(expires)) = (self.issued_at, self.expires_at) {
            if expires <= issued {
                return Err("invalid expires_at in skills.lock (must be after issued_at)".into());
            }
        }
        if let Some(policy) = &self.policy {
            policy
                .validate()
                .map_err(|e| format!("invalid policy in skills.lock: {e}"))?;
        }
        if let Some(sig) = &self.signature {
            // A malformed signature block is a broken file (usage/IO class),
            // not a signature that merely fails to verify.
            if sig.algorithm != "ed25519" {
                return Err(format!(
                    "unsupported signature algorithm {:?} in skills.lock (expected \"ed25519\")",
                    sig.algorithm
                ));
            }
            if sig.public_key.len() != 64 || !sig.public_key.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(
                    "invalid signature public_key in skills.lock (expected 64 hex chars)".into(),
                );
            }
            if sig.signature.len() != 128 || !sig.signature.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("invalid signature in skills.lock (expected 128 hex chars)".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Drift {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl Drift {
    pub fn is_clean(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

pub fn diff(lock: &Lockfile, scan: &ScanResult) -> Drift {
    let old: BTreeMap<&str, &Entry> = lock.entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let new: BTreeMap<&str, &Entry> = scan.entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let mut drift = Drift::default();
    for path in new.keys() {
        if !old.contains_key(path) {
            drift.added.push((*path).to_string());
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            drift.removed.push((*path).to_string());
        }
    }
    for (path, before) in &old {
        let Some(after) = new.get(path) else { continue };
        if before.sha256 != after.sha256 {
            drift.changed.push(format!("{path}: content changed"));
        }
        if before.kind != after.kind {
            drift.changed.push(format!(
                "{path}: kind changed {:?} -> {:?}",
                before.kind, after.kind
            ));
        }
        if before.size != after.size {
            drift
                .changed
                .push(format!("{path}: size {} -> {}", before.size, after.size));
        }
        if before.mode != after.mode {
            drift.changed.push(format!(
                "{path}: mode {:o} -> {:o}",
                before.mode, after.mode
            ));
        }
        if before.description != after.description {
            drift.changed.push(format!(
                "{path}: description changed: {:?} -> {:?}",
                crate::rules::redact(before.description.as_deref().unwrap_or("")),
                crate::rules::redact(after.description.as_deref().unwrap_or(""))
            ));
        }
        if before.name != after.name {
            drift.changed.push(format!(
                "{path}: name changed: {:?} -> {:?}",
                crate::rules::redact(before.name.as_deref().unwrap_or("")),
                crate::rules::redact(after.name.as_deref().unwrap_or(""))
            ));
        }
        if before.unscanned != after.unscanned {
            drift.changed.push(format!(
                "{path}: scan coverage changed {:?} -> {:?}",
                before.unscanned, after.unscanned
            ));
        }
        let gained: Vec<&String> = after
            .permissions
            .iter()
            .filter(|p| !before.permissions.contains(p))
            .collect();
        if !gained.is_empty() {
            drift.changed.push(format!(
                "{path}: NEW permissions: {}",
                gained
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let lost: Vec<&String> = before
            .permissions
            .iter()
            .filter(|p| !after.permissions.contains(p))
            .collect();
        if !lost.is_empty() {
            drift.changed.push(format!(
                "{path}: permissions removed: {}",
                lost.iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let new_rules: Vec<&String> = after
            .rules
            .iter()
            .filter(|r| !before.rules.contains(r))
            .collect();
        if !new_rules.is_empty() {
            drift.changed.push(format!(
                "{path}: NEW findings: {}",
                new_rules
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        // A finding that disappears is drift too: the approved state
        // included it, and quietly losing it can mean the entry was
        // re-pinned or the content was swapped under the same hash
        // claim.
        let lost_rules: Vec<&String> = before
            .rules
            .iter()
            .filter(|r| !after.rules.contains(r))
            .collect();
        if !lost_rules.is_empty() {
            drift.changed.push(format!(
                "{path}: findings removed: {}",
                lost_rules
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if before.special != after.special {
            drift.changed.push(format!(
                "{path}: special-file type changed {:?} -> {:?}",
                before.special, after.special
            ));
        }
        if before.scan_error != after.scan_error {
            drift.changed.push(format!(
                "{path}: scan-error state changed {} -> {}",
                before.scan_error, after.scan_error
            ));
        }
        if before.disabled_rules != after.disabled_rules {
            drift.changed.push(format!(
                "{path}: disabled-server findings changed {:?} -> {:?}",
                before.disabled_rules, after.disabled_rules
            ));
        }
        if before.executable != after.executable {
            drift.changed.push(format!(
                "{path}: executable bit {} -> {}",
                before.executable, after.executable
            ));
        }
        let describe = |e: &Entry| -> Vec<String> {
            // Re-redact at print time: a hand-edited lock could carry
            // a raw secret in a command, URL, name or env key, and
            // the drift report must not echo it into a terminal or CI
            // log just because the lock claimed it was redacted.
            e.mcp_servers
                .iter()
                .map(|s| {
                    format!(
                        "{}={} url={:?} env={:?} disabled={}",
                        crate::rules::redact(&s.name),
                        crate::rules::redact(&s.command),
                        s.url.as_deref().map(crate::rules::redact),
                        s.env_keys
                            .iter()
                            .map(|k| crate::rules::redact(k))
                            .collect::<Vec<_>>(),
                        s.disabled
                    )
                })
                .collect()
        };
        let (before_mcp, after_mcp) = (describe(before), describe(after));
        if before_mcp != after_mcp {
            // Commands/URLs are stored redacted, so this cannot leak secrets.
            drift.changed.push(format!(
                "{path}: MCP server command changed (values redacted; a redacted value may have changed): {before_mcp:?} -> {after_mcp:?}"
            ));
        }
    }
    drift
}
