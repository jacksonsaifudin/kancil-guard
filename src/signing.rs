//! Ed25519 signing for `skills.lock`.
//!
//! Without a signature, anyone who can edit `skills.lock` can also edit
//! the pinned hashes to match a tampered tree, and `verify` would pass.
//! Signing closes that: the lock carries a signature over its canonical
//! payload, and `verify` refuses a lock whose signature does not check
//! out. Whoever holds the private key can still sign a new lock — a
//! signature proves who approved the pinned state, not that the state is
//! safe. Keep the private key out of the repository and out of the
//! scanned tree.

use crate::lockfile::{Lockfile, SignatureBlock};
pub use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

/// Short identifier for a public key: first 16 hex chars of its SHA-256.
pub fn fingerprint(public_key: &[u8]) -> String {
    crate::sha256_hex(public_key)[..16].to_string()
}

pub fn fingerprint_of_hex(public_key_hex: &str) -> Option<String> {
    hex_decode(public_key_hex).map(|bytes| fingerprint(&bytes))
}

fn random_seed() -> Result<[u8; 32], String> {
    #[cfg(unix)]
    {
        let mut seed = [0u8; 32];
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("cannot open /dev/urandom: {e}"))?;
        f.read_exact(&mut seed)
            .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
        Ok(seed)
    }
    #[cfg(not(unix))]
    {
        Err("keygen needs /dev/urandom, which this platform does not provide".into())
    }
}

pub struct GeneratedKey {
    pub public_key_hex: String,
    pub fingerprint: String,
    pub public_path: PathBuf,
}

/// Create a new signing key at `out` (mode 0600 on Unix) plus `out.pub`.
/// Refuses to overwrite either file: silently replacing a key would
/// orphan every lock signed with the old one.
pub fn generate_key(out: &Path) -> Result<GeneratedKey, String> {
    let mut public_os = out.as_os_str().to_os_string();
    public_os.push(".pub");
    let public_path = PathBuf::from(public_os);
    for path in [out, public_path.as_path()] {
        if path.symlink_metadata().is_ok() {
            return Err(format!(
                "{} already exists; refusing to overwrite a key file",
                crate::report::display_path(path)
            ));
        }
    }
    let mut seed = random_seed()?;
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let public_key_hex = hex_encode(&public_key);

    let mut contents = format!(
        "kancil-guard signing key (Ed25519)\n\
         # Keep this file private. Do not commit it, do not share it.\n\
         # Anyone holding it can sign a skills.lock as you.\n\
         seed: {}\n\
         public_key: {public_key_hex}\n",
        hex_encode(&seed)
    )
    .into_bytes();
    // The seed has done its job; wipe our copies.
    seed.fill(0);
    drop(signing_key);

    let write_private = |path: &Path, bytes: &[u8]| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options
            .open(path)
            .map_err(|e| format!("cannot create {}: {e}", crate::report::display_path(path)))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", crate::report::display_path(path)))
    };
    let result = write_private(out, &contents);
    contents.fill(0);
    result?;
    // The public half is also O_EXCL (create_new): a pre-planted
    // symlink at <key>.pub must never be followed, even if it appeared
    // after the existence check above.
    let write_public = |path: &Path| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut f = options
            .open(path)
            .map_err(|e| format!("cannot create {}: {e}", crate::report::display_path(path)))?;
        f.write_all(format!("{public_key_hex}\n").as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", crate::report::display_path(path)))
    };
    if let Err(e) = write_public(&public_path) {
        // Do not leave a private key whose public half failed to land.
        let _ = std::fs::remove_file(out);
        return Err(e);
    }
    Ok(GeneratedKey {
        fingerprint: fingerprint(&public_key),
        public_key_hex,
        public_path,
    })
}

/// Warn (stderr) when a private key file is group/world-readable.
pub fn warn_if_key_readable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                crate::report::write_stderr(&format!(
                    "warning: signing key {} is readable by group/other (mode {:o}); chmod 600 it\n",
                    crate::report::display_path(path),
                    mode & 0o777
                ));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Load a signing key written by `keygen` (a bare 64-hex seed also works).
pub fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    let text = crate::read_bounded_text(path, 65_536).map_err(|e| {
        format!(
            "cannot read signing key {}: {e}",
            crate::report::display_path(path)
        )
    })?;
    let mut seed_hex: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("seed:") {
            seed_hex = Some(rest.trim().to_string());
            break;
        }
    }
    let mut seed_hex = match seed_hex {
        Some(s) => s,
        None => {
            let trimmed = text.trim();
            if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                trimmed.to_string()
            } else {
                return Err(format!(
                    "{} is not a kancil-guard signing key (no seed line); create one with: kancil-guard keygen",
                    crate::report::display_path(path)
                ));
            }
        }
    };
    // Wipe the file copy now that the seed line is extracted.
    let mut text_bytes = text.into_bytes();
    text_bytes.fill(0);
    let decoded = hex_decode(&seed_hex);
    // Wipe the hex copy before it drops.
    let mut seed_hex_bytes = std::mem::take(&mut seed_hex).into_bytes();
    seed_hex_bytes.fill(0);
    let mut seed: [u8; 32] = decoded.and_then(|v| v.try_into().ok()).ok_or_else(|| {
        format!(
            "seed in {} is not 64 hex chars",
            crate::report::display_path(path)
        )
    })?;
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(key)
}

/// Sign `lock` in place, replacing any existing signature. Returns the
/// signer's fingerprint.
pub fn sign_lockfile(lock: &mut Lockfile, key: &SigningKey) -> String {
    let payload = lock.canonical_payload();
    let signature = key.sign(&payload);
    let public_key = key.verifying_key().to_bytes();
    lock.signature = Some(SignatureBlock {
        algorithm: "ed25519".into(),
        public_key: hex_encode(&public_key),
        signature: hex_encode(&signature.to_bytes()),
    });
    fingerprint(&public_key)
}

pub enum SignatureCheck {
    Unsigned,
    Valid { fingerprint: String },
    Invalid,
}

/// Check the embedded signature, if any. A block that is present but does
/// not verify — tampered content, transplanted signature, degenerate key
/// — is `Invalid`, never a soft pass. (Structurally malformed blocks are
/// rejected earlier, when the lock is read.)
pub fn check_signature(lock: &Lockfile) -> SignatureCheck {
    let Some(block) = &lock.signature else {
        return SignatureCheck::Unsigned;
    };
    let decoded = (|| {
        let public: [u8; 32] = hex_decode(&block.public_key)?.try_into().ok()?;
        let sig: [u8; 64] = hex_decode(&block.signature)?.try_into().ok()?;
        Some((public, sig))
    })();
    let Some((public, sig)) = decoded else {
        return SignatureCheck::Invalid;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&public) else {
        return SignatureCheck::Invalid;
    };
    // verify_strict rejects small-order / non-canonical points that the
    // plain verifier would accept.
    match verifying_key.verify_strict(&lock.canonical_payload(), &Signature::from_bytes(&sig)) {
        Ok(()) => SignatureCheck::Valid {
            fingerprint: fingerprint(&public),
        },
        Err(_) => SignatureCheck::Invalid,
    }
}

/// `--pubkey` accepts a 64-hex public key directly, or a file holding one
/// (the `.pub` file from `keygen`, or a `public_key:` line).
pub fn parse_pubkey_arg(value: &Path) -> Result<String, String> {
    if let Some(text) = value.to_str() {
        let trimmed = text.trim();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(trimmed.to_ascii_lowercase());
        }
    }
    let text = crate::read_bounded_text(value, 65_536).map_err(|e| {
        format!(
            "--pubkey is neither a 64-hex public key nor a readable file ({}: {e})",
            crate::report::display_path(value)
        )
    })?;
    for line in text.lines() {
        let line = line.trim();
        let candidate = line
            .strip_prefix("public_key:")
            .map(str::trim)
            .unwrap_or(line);
        if candidate.len() == 64 && candidate.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(candidate.to_ascii_lowercase());
        }
    }
    Err(format!(
        "no 64-hex public key found in {}",
        crate::report::display_path(value)
    ))
}
