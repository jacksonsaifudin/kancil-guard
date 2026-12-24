use kancil_guard::lockfile::{diff, lock_digest, Lockfile};
use kancil_guard::policy::{self, Policy};
use kancil_guard::report;
use kancil_guard::rules::Severity;
use kancil_guard::scan_roots_excluding;
use kancil_guard::signing::{self, SignatureCheck};
use kancil_guard::state::{self, VerifyState};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// Output goes through helpers that ignore write errors: a closed
// pipe (`scan ... | head`) must not panic with exit 101; the exit
// code still reports the command's own result.
macro_rules! print {
    ($($arg:tt)*) => {
        report::write_stdout(&format!($($arg)*))
    };
}
macro_rules! println {
    () => {
        report::write_stdout("\n")
    };
    ($($arg:tt)*) => {
        report::write_stdout(&format!("{}\n", format!($($arg)*)))
    };
}
macro_rules! eprintln {
    () => {
        report::write_stderr("\n")
    };
    ($($arg:tt)*) => {
        report::write_stderr(&format!("{}\n", format!($($arg)*)))
    };
}

const USAGE: &str = "\
kancil-guard — scan agent skills & MCP configs, pin them in skills.lock

USAGE:
  kancil-guard scan   [OPTIONS] <path>...
  kancil-guard lock   [OPTIONS] <path>...
  kancil-guard verify [OPTIONS] [<path>...]
  kancil-guard keygen [--out <file>]
  kancil-guard sign   --sign-key <file> [--lock <file>]

OPTIONS:
  --format <text|md|sarif>   scan report format (default: text)
  --fail-on <level|never>    scan exits 1 at/above this severity
                             (low|medium|high|critical, default: high)
  --out <file>               lock file to write (default: skills.lock);
                             for keygen, the private key file
                             (default: kancil-guard.key, plus <file>.pub)
  --lock <file>              lock file to verify or sign
                             (default: skills.lock)
  --sign-key <file>          Ed25519 private key from keygen: sign the
                             lock being written (lock) or an existing
                             lock in place (sign)
  --pubkey <hex|file>        verify only: the lock must be signed by
                             exactly this public key
  --require-signature        verify only: fail if the lock is unsigned
  --relocate                 verify only: explicit paths may differ
                             from the roots recorded in the lock
                             (moved tree / different machine)
  --valid-days <N>           lock only: the lock expires N days after
                             it is issued; verify then refuses it
  --min-generation <N>       verify only: refuse a signed lock whose
                             generation is below N (or absent)
  --expect-digest <64hex>    verify only: refuse unless the lock
                             digest is exactly this (works unsigned)
  --state <file>             verify only: high-water mark file; refuse
                             a generation older than the recorded one,
                             or a different lock at the same generation
  --preset <name>            policy preset for scan/lock/verify:
                             observe (report only), balanced (refuse
                             critical, secret access, exfiltration),
                             strict (refuse high+, unscanned, unpinned
                             MCP; lock must be signed)
  --policy <file>            custom policy JSON instead of a preset
  --                         treat remaining arguments as paths
  -h, --help                 show this help (as the only argument)
  -V, --version              show version (as the only argument)

SIGNING:
  A signed skills.lock cannot be quietly re-pinned by whoever edits it:
  verify checks the signature before it trusts the lock, and a tampered
  lock fails with exit 2 even if its hashes match the tree. In CI use:
    kancil-guard verify --require-signature --pubkey kancil-guard.key.pub
  Keep the private key out of the repository and out of the scanned
  tree; never commit it. Whoever holds it can sign a new lock, so a
  signature proves who approved the pinned state, not that it is safe.

ANTI-ROLLBACK:
  Every lock carries a signed generation (previous generation + 1), a
  digest of the lock it replaced, and its issue time. A signature alone
  cannot stop an old tree plus its old signed lock from verifying
  together; pin freshness from a protected source instead:
    kancil-guard verify --require-signature --pubkey kancil-guard.key.pub \\
      --min-generation 7
    kancil-guard verify --state ~/.local/state/kancil-guard/state.json
  --state records the newest accepted generation and lock digest after
  a fully successful verify, and alarms on anything older or forked;
  the immediate successor generation must chain to the recorded
  digest via prev_digest.
  Keep the state file outside the scanned tree where whoever can roll
  back the tree cannot delete it: deleting it resets the mark, and
  rotating the signing key means deleting it by hand. --min-generation
  and --state require a signed lock (an unsigned generation can be
  forged by anyone); --expect-digest pins one exact lock and also
  works unsigned. An expired lock (--valid-days) is refused, as is one
  issued implausibly far in the future; both depend on the verifying
  machine's clock. Whoever holds the signing key can still sign a
  higher generation.

POLICY:
  A policy is the approval bar on top of raw findings. scan exits 1 on
  a violation, lock refuses to pin a violating tree (and embeds the
  policy in skills.lock, covered by the signature), verify exits 2 if
  the tree violates the embedded policy or a different policy is passed
  than the one embedded. A policy whose only finding bar is fail_on
  has that bar enforced by lock, verify and sign as well. Custom
  policy JSON fields: name, fail_on,
  deny_at_or_above, deny_rules (rule ids or prefix.*), deny_permissions,
  deny_unscanned, require_signature, allow [{path, rule}] exceptions.

EXIT CODES:
  0  clean / verified
  1  scan findings at or above --fail-on, or a policy violation
     (lock refuses to write)
  2  verify found drift, a policy violation/mismatch, the lock
     signature is missing/invalid, or an anti-rollback check failed
     (rolled back, forked, expired, or below the pinned generation)
  3  usage or I/O error
A closed output pipe does not change the exit code. The lock file
is written mode 0600 on Unix (it is meant to be committed; a git
checkout normalises the mode).

Everything runs locally. Nothing is uploaded.
";

struct Args {
    cmd: String,
    paths: Vec<PathBuf>,
    format: String,
    format_explicit: bool,
    fail_on: Option<Severity>,
    fail_on_explicit: bool,
    out: Option<PathBuf>,
    lock: PathBuf,
    lock_explicit: bool,
    sign_key: Option<PathBuf>,
    pubkey: Option<PathBuf>,
    require_signature: bool,
    relocate: bool,
    preset: Option<String>,
    policy_file: Option<PathBuf>,
    valid_days: Option<u64>,
    min_generation: Option<u64>,
    expect_digest: Option<String>,
    state_file: Option<PathBuf>,
}

impl Args {
    fn blank(cmd: &str) -> Self {
        Self {
            cmd: cmd.into(),
            paths: vec![],
            format: "text".into(),
            format_explicit: false,
            fail_on: None,
            fail_on_explicit: false,
            out: None,
            lock: PathBuf::new(),
            lock_explicit: false,
            sign_key: None,
            pubkey: None,
            require_signature: false,
            relocate: false,
            preset: None,
            policy_file: None,
            valid_days: None,
            min_generation: None,
            expect_digest: None,
            state_file: None,
        }
    }
}

/// Parse argv as OsStrings: paths may be non-UTF8 and must reach the
/// filesystem intact, while option names and non-path values must be
/// UTF-8. A non-UTF8 argument is a clean usage error (exit 3), never
/// a panic. Every valued option may be given at most once — including
/// when the first value equals the default — so a duplicated flag in
/// a script cannot silently override an earlier one.
fn parse(argv: &[std::ffi::OsString]) -> Result<Args, String> {
    if argv.len() == 1 && (argv[0] == "-h" || argv[0] == "--help") {
        return Ok(Args::blank("help"));
    }
    if argv.len() == 1 && (argv[0] == "-V" || argv[0] == "--version") {
        return Ok(Args::blank("version"));
    }
    let mut args = Args {
        cmd: String::new(),
        paths: Vec::new(),
        format: "text".into(),
        format_explicit: false,
        fail_on: Some(Severity::High),
        fail_on_explicit: false,
        out: None,
        lock: PathBuf::from("skills.lock"),
        lock_explicit: false,
        sign_key: None,
        pubkey: None,
        require_signature: false,
        relocate: false,
        preset: None,
        policy_file: None,
        valid_days: None,
        min_generation: None,
        expect_digest: None,
        state_file: None,
    };
    let mut i = 0;
    let mut literal = false;
    while i < argv.len() {
        let a = &argv[i];
        if literal {
            args.paths.push(PathBuf::from(a));
            i += 1;
            continue;
        }
        let Some(a_str) = a.to_str() else {
            // Non-UTF8: only a positional path may look like this.
            if args.cmd.is_empty() {
                return Err("unknown command (not valid UTF-8)".into());
            }
            args.paths.push(PathBuf::from(a));
            i += 1;
            continue;
        };
        let a = a_str.to_string();
        let value = |i: &mut usize| -> Result<std::ffi::OsString, String> {
            *i += 1;
            argv.get(*i)
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        let value_str = |i: &mut usize| -> Result<String, String> {
            let raw = value(i)?;
            raw.into_string()
                .map_err(|_| format!("{a} value is not valid UTF-8"))
        };
        match a.as_str() {
            "--" => literal = true,
            "--format" => {
                if args.format_explicit {
                    return Err("--format given twice".into());
                }
                args.format_explicit = true;
                args.format = value_str(&mut i)?
            }
            "--fail-on" => {
                if args.fail_on_explicit {
                    return Err("--fail-on given twice".into());
                }
                let v = value_str(&mut i)?;
                args.fail_on_explicit = true;
                args.fail_on = if v == "never" {
                    None
                } else {
                    Some(Severity::parse(&v).ok_or(format!("unknown severity: {v}"))?)
                };
            }
            "--out" => {
                if args.out.is_some() {
                    return Err("--out given twice".into());
                }
                args.out = Some(PathBuf::from(value(&mut i)?))
            }
            "--lock" => {
                if args.lock_explicit {
                    return Err("--lock given twice".into());
                }
                args.lock_explicit = true;
                args.lock = PathBuf::from(value(&mut i)?)
            }
            "--sign-key" => {
                if args.sign_key.is_some() {
                    return Err("--sign-key given twice".into());
                }
                args.sign_key = Some(PathBuf::from(value(&mut i)?))
            }
            "--pubkey" => {
                if args.pubkey.is_some() {
                    return Err("--pubkey given twice".into());
                }
                args.pubkey = Some(PathBuf::from(value(&mut i)?))
            }
            "--require-signature" => {
                if args.require_signature {
                    return Err("--require-signature given twice".into());
                }
                args.require_signature = true
            }
            "--relocate" => {
                if args.relocate {
                    return Err("--relocate given twice".into());
                }
                args.relocate = true
            }
            "--preset" => {
                if args.preset.is_some() {
                    return Err("--preset given twice".into());
                }
                args.preset = Some(value_str(&mut i)?)
            }
            "--policy" => {
                if args.policy_file.is_some() {
                    return Err("--policy given twice".into());
                }
                args.policy_file = Some(PathBuf::from(value(&mut i)?))
            }
            "--valid-days" => {
                if args.valid_days.is_some() {
                    return Err("--valid-days given twice".into());
                }
                let v = value_str(&mut i)?;
                let days: u64 = v
                    .parse()
                    .map_err(|_| format!("--valid-days needs a whole number of days: {v}"))?;
                if days == 0 {
                    return Err("--valid-days must be at least 1".into());
                }
                args.valid_days = Some(days)
            }
            "--min-generation" => {
                if args.min_generation.is_some() {
                    return Err("--min-generation given twice".into());
                }
                let v = value_str(&mut i)?;
                args.min_generation = Some(
                    v.parse()
                        .map_err(|_| format!("--min-generation needs a whole number: {v}"))?,
                )
            }
            "--expect-digest" => {
                if args.expect_digest.is_some() {
                    return Err("--expect-digest given twice".into());
                }
                let v = value_str(&mut i)?;
                if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("--expect-digest needs a 64-hex lock digest".into());
                }
                args.expect_digest = Some(v.to_ascii_lowercase())
            }
            "--state" => {
                if args.state_file.is_some() {
                    return Err("--state given twice".into());
                }
                args.state_file = Some(PathBuf::from(value(&mut i)?))
            }
            "-h" | "--help" | "-V" | "--version" => {
                return Err(format!("{a} is only valid as the sole argument"))
            }
            // An unknown option is refused wherever it appears: after
            // a path it must not silently become another path. Paths
            // starting with - go after the -- separator.
            _ if a.starts_with('-') && a.len() > 1 => {
                return Err(format!(
                    "unknown option: {} (use -- before paths starting with -)",
                    report::sanitize(&a)
                ))
            }
            _ if args.cmd.is_empty() => args.cmd = a.clone(),
            _ => args.paths.push(PathBuf::from(&a)),
        }
        i += 1;
    }
    if !matches!(args.format.as_str(), "text" | "md" | "markdown" | "sarif") {
        return Err(format!("unknown format: {}", args.format));
    }
    Ok(args)
}

/// Print an alarm with every embedded string sanitized: roots, paths
/// and policy names come from the lockfile or the filesystem and must
/// not smuggle terminal escape sequences into a terminal or CI log.
fn alarm(message: &str) {
    eprintln!("ALARM: {}", report::sanitize(message));
}

/// A path rendered for a message, sanitized: a hostile file name must
/// not inject terminal escapes through an alarm or warning.
fn disp(path: &Path) -> String {
    report::sanitize(&path.display().to_string())
}

/// Roots are stored as given (relative stays portable). A non-UTF8
/// root cannot be stored raw in JSON, so it is hex-encoded behind a
/// marker; a UTF-8 root that itself starts with the marker is encoded
/// too, so decoding is unambiguous.
const ROOT_BYTES_PREFIX: &str = "kancil-guard:bytes:";

fn encode_root(path: &Path) -> String {
    if let Some(text) = path.to_str() {
        if !text.starts_with(ROOT_BYTES_PREFIX) {
            return text.to_string();
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        format!(
            "{ROOT_BYTES_PREFIX}{}",
            signing::hex_encode(path.as_os_str().as_bytes())
        )
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().into_owned()
    }
}

fn decode_root(stored: &str) -> PathBuf {
    if let Some(hex) = stored.strip_prefix(ROOT_BYTES_PREFIX) {
        if let Some(bytes) = signing::hex_decode(hex) {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                return PathBuf::from(std::ffi::OsString::from_vec(bytes));
            }
            #[cfg(not(unix))]
            {
                let _ = bytes;
            }
        }
    }
    PathBuf::from(stored)
}

/// Lexically absolutise and normalise a path (no symlink resolution,
/// so a symlinked root stays a symlink and retargeting it is drift).
fn lexical_absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Path of `target` relative to directory `base` (both absolute),
/// using `..` components as needed.
fn relative_from(base: &Path, target: &Path) -> PathBuf {
    let base_parts: Vec<std::ffi::OsString> = base
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let target_parts: Vec<std::ffi::OsString> = target
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let mut common = 0;
    while common < base_parts.len()
        && common < target_parts.len()
        && base_parts[common] == target_parts[common]
    {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..base_parts.len() {
        out.push("..");
    }
    for part in &target_parts[common..] {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Root strings for the lock, in canonical-path order so re-locking
/// with the roots typed in a different order produces the same lock
/// roots (and the same entry prefixes) instead of false drift.
///
/// A relative root is stored relative to the lock file's directory,
/// not to the caller's cwd at lock time: `lock --out sub/skills.lock
/// sub/tree` records `tree`, and verify — which resolves stored
/// roots against the lock's directory — scans the same tree from
/// any cwd. Storing it as typed would make verify scan
/// `sub/sub/tree`, a different tree an attacker could plant.
fn sorted_root_strings(paths: &[PathBuf], out: &Path) -> Result<Vec<String>, String> {
    let lock_parent = out
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let lock_dir = std::fs::canonicalize(lock_parent)
        .map_err(|e| format!("cannot access lock directory {}: {e}", disp(lock_parent)))?;
    let mut pairs: Vec<(PathBuf, String)> = Vec::with_capacity(paths.len());
    for p in paths {
        let canon =
            std::fs::canonicalize(p).map_err(|e| format!("cannot access {}: {e}", disp(p)))?;
        let stored = if p.is_absolute() {
            encode_root(p)
        } else {
            encode_root(&relative_from(&lock_dir, &lexical_absolute(p)))
        };
        pairs.push((canon, stored));
    }
    pairs.sort();
    Ok(pairs.into_iter().map(|(_, stored)| stored).collect())
}

/// The private key must never be part of what gets pinned: if it sat
/// inside a scanned root, its hash (and a scan finding) would land in the
/// lock, and anyone reading the tree could take the key itself.
fn refuse_key_inside_roots(key: &Path, roots: &[PathBuf]) -> Result<(), String> {
    let key_canon = std::fs::canonicalize(key)
        .map_err(|e| format!("cannot access signing key {}: {e}", disp(key)))?;
    for root in roots {
        let root_canon = std::fs::canonicalize(root)
            .map_err(|e| format!("cannot access {}: {e}", disp(root)))?;
        if key_canon == root_canon || key_canon.starts_with(&root_canon) {
            return Err(format!(
                "signing key {} is inside scanned root {}; move the private key outside the tree it signs",
                disp(key),
                disp(root)
            ));
        }
    }
    Ok(())
}

fn same_existing_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Same file by canonical path or, on Unix, by device+inode (so a
/// hard link to the lock is still recognised as the lock).
fn same_file(a: &Path, b: &Path) -> bool {
    if same_existing_file(a, b) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
    }
    false
}

fn now_unix() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock is before the unix epoch".to_string())
}

/// Absolute, symlink-resolved form of a path that may not exist yet
/// (the state file before its first write): resolve the parent
/// directory, then append the file name.
fn resolved_path(path: &Path) -> Result<PathBuf, String> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Ok(canon);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} does not name a file", disp(path)))?;
    let dir = std::fs::canonicalize(parent).map_err(|e| {
        format!(
            "cannot access directory {} for {}: {e}",
            disp(parent),
            disp(path)
        )
    })?;
    Ok(dir.join(name))
}

/// The high-water mark must live outside the tree it guards: a state
/// file inside a scanned root would be pinned as drift, and whoever
/// rolls back the tree could roll back the mark with it. It also must
/// not be the lock file itself. Returns the resolved state path.
fn refuse_state_location(
    state_path: &Path,
    lock_path: &Path,
    roots: &[PathBuf],
) -> Result<PathBuf, String> {
    let resolved = resolved_path(state_path)?;
    if same_file(state_path, lock_path)
        || resolved_path(lock_path).is_ok_and(|lock| lock == resolved)
    {
        return Err(format!(
            "verify state {} is the lock file itself; keep the state in a separate file outside the scanned tree",
            disp(state_path)
        ));
    }
    for root in roots {
        let Ok(root_canon) = std::fs::canonicalize(root) else {
            continue; // the scan itself reports an inaccessible root
        };
        let inside = resolved == root_canon
            || (root_canon.is_dir() && resolved.starts_with(&root_canon))
            || same_file(state_path, root);
        if inside {
            return Err(format!(
                "verify state {} is inside scanned root {}; keep the state outside the tree it guards",
                disp(state_path),
                disp(root)
            ));
        }
    }
    Ok(resolved)
}

/// Compare a lock against the recorded high-water mark. Any mismatch
/// is an alarm message: a different signer, an older generation
/// (rollback), or a different lock at the recorded generation (fork).
fn check_recorded_state(
    recorded: &VerifyState,
    signer_public_key: &str,
    generation: u64,
    digest: &str,
    prev_digest: Option<&str>,
    state_path: &Path,
) -> Result<(), String> {
    if recorded.public_key != signer_public_key {
        return Err(format!(
            "lock is signed by a different key than the one recorded in {} (recorded fingerprint {}, lock fingerprint {}); if the signing key was rotated on purpose, delete the state file by hand to re-anchor",
            disp(state_path),
            signing::fingerprint_of_hex(&recorded.public_key).unwrap_or_default(),
            signing::fingerprint_of_hex(signer_public_key).unwrap_or_default()
        ));
    }
    if generation < recorded.generation {
        return Err(format!(
            "rollback: lock generation {generation} is older than generation {} recorded in {}; refusing the older approval",
            recorded.generation,
            disp(state_path)
        ));
    }
    // The immediate successor must chain to the recorded lock: a
    // generation exactly one higher whose prev_digest points
    // elsewhere (or nowhere) is a fork that skipped the recorded
    // approval, however valid its signature is.
    if generation == recorded.generation + 1 && prev_digest != Some(recorded.digest.as_str()) {
        return Err(format!(
            "fork: lock generation {generation} does not chain to the lock recorded in {} at generation {} (recorded digest {}, lock prev_digest {}); the successor of a recorded approval must name it",
            disp(state_path),
            recorded.generation,
            recorded.digest,
            prev_digest.unwrap_or("none")
        ));
    }
    if generation == recorded.generation && digest != recorded.digest {
        return Err(format!(
            "fork: lock generation {generation} does not match the lock recorded in {} at the same generation (recorded digest {}, lock digest {digest}); two different approvals claim the same generation",
            disp(state_path),
            recorded.digest
        ));
    }
    Ok(())
}

fn resolve_policy(args: &Args) -> Result<Option<Policy>, String> {
    match (&args.preset, &args.policy_file) {
        (Some(_), Some(_)) => Err("--preset and --policy are mutually exclusive".into()),
        (Some(name), None) => Policy::preset(name).map(Some),
        (None, Some(path)) => Policy::load(path).map(Some),
        (None, None) => Ok(None),
    }
}

/// A policy file inside the scanned tree is pinned like everything
/// else (never excluded), but the tree under review supplying its own
/// bar deserves a loud warning.
fn warn_policy_inside_roots(args: &Args, roots: &[PathBuf]) {
    let Some(policy_path) = &args.policy_file else {
        return;
    };
    let Ok(policy_canon) = std::fs::canonicalize(policy_path) else {
        return;
    };
    for root in roots {
        if let Ok(root_canon) = std::fs::canonicalize(root) {
            if policy_canon.starts_with(&root_canon) {
                eprintln!(
                    "warning: policy file {} is inside scanned root {}; it will be pinned, but a tree supplying its own policy bar should be reviewed",
                    disp(policy_path),
                    disp(root)
                );
                return;
            }
        }
    }
}

fn load_key(path: &Path) -> Result<signing::SigningKey, String> {
    signing::warn_if_key_readable(path);
    signing::load_signing_key(path)
}

fn run(args: Args) -> Result<u8, String> {
    // Signature flags must never be silently ignored by a command that
    // does not honour them.
    if args.cmd != "verify" && (args.pubkey.is_some() || args.require_signature) {
        return Err("--pubkey/--require-signature only apply to verify".into());
    }
    if !matches!(args.cmd.as_str(), "lock" | "sign") && args.sign_key.is_some() {
        return Err("--sign-key only applies to lock and sign".into());
    }
    if !matches!(args.cmd.as_str(), "scan" | "lock" | "verify")
        && (args.preset.is_some() || args.policy_file.is_some())
    {
        return Err("--preset/--policy only apply to scan, lock and verify".into());
    }
    if args.cmd != "verify" && args.relocate {
        return Err("--relocate only applies to verify".into());
    }
    if args.cmd != "verify"
        && (args.min_generation.is_some()
            || args.expect_digest.is_some()
            || args.state_file.is_some())
    {
        return Err("--min-generation/--expect-digest/--state only apply to verify".into());
    }
    if args.cmd != "lock" && args.valid_days.is_some() {
        return Err("--valid-days only applies to lock".into());
    }
    if args.cmd != "scan" && (args.format_explicit || args.fail_on_explicit) {
        return Err("--format/--fail-on only apply to scan".into());
    }
    if !matches!(args.cmd.as_str(), "lock" | "keygen") && args.out.is_some() {
        return Err("--out only applies to lock and keygen".into());
    }
    if !matches!(args.cmd.as_str(), "verify" | "sign") && args.lock_explicit {
        return Err("--lock only applies to verify and sign".into());
    }
    // For verify, the explicit policy loads only after the signature
    // gate, so a missing policy file cannot mask a tamper alarm.
    let mut policy = if args.cmd == "verify" {
        None
    } else {
        resolve_policy(&args)?
    };
    match args.cmd.as_str() {
        "help" => {
            print!("{USAGE}");
            Ok(0)
        }
        "" => {
            print!("{USAGE}");
            Ok(3)
        }
        "version" => {
            println!("kancil-guard {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "scan" => {
            if args.paths.is_empty() {
                return Err("scan needs at least one path".into());
            }
            warn_policy_inside_roots(&args, &args.paths);
            if policy.as_ref().is_some_and(|p| p.require_signature) {
                eprintln!("warning: policy requires a signed lock; that part is enforced by lock/verify, not scan");
            }
            let scan = scan_roots_excluding(&args.paths, None).map_err(|e| e.to_string())?;
            let violations = policy
                .as_ref()
                .map(|p| p.evaluate(&scan))
                .unwrap_or_default();
            match args.format.as_str() {
                "text" => {
                    print!("{}", report::text(&scan));
                    if let Some(p) = &policy {
                        print!("{}", policy::violations_text(p, &violations));
                    }
                }
                "md" | "markdown" => {
                    print!("{}", report::markdown(&scan));
                    if let Some(p) = &policy {
                        print!("\n{}", policy::violations_text(p, &violations));
                    }
                }
                _ => print!("{}", report::sarif_with_policy(&scan, &violations)),
            }
            // An explicit --fail-on wins; otherwise the policy's bar
            // applies (observe = report only), else the high default.
            let fail_on = if args.fail_on_explicit {
                args.fail_on
            } else if let Some(p) = &policy {
                p.fail_on
            } else {
                args.fail_on
            };
            let failed = matches!((fail_on, scan.max_severity()),
                (Some(t), Some(m)) if m >= t);
            Ok(if failed || !violations.is_empty() {
                1
            } else {
                0
            })
        }
        "keygen" => {
            if !args.paths.is_empty() {
                return Err("keygen takes no paths (use --out <file>)".into());
            }
            let out = args
                .out
                .clone()
                .unwrap_or_else(|| PathBuf::from("kancil-guard.key"));
            let generated = signing::generate_key(&out)?;
            println!("wrote private key {} (keep it private)", disp(&out));
            println!("wrote public key {}", disp(&generated.public_path));
            println!("public_key: {}", generated.public_key_hex);
            println!("fingerprint: {}", generated.fingerprint);
            println!("warning: never commit the private key; anyone holding it can sign a skills.lock as you");
            Ok(0)
        }
        "lock" => {
            if args.paths.is_empty() {
                return Err("lock needs at least one path".into());
            }
            let out = args
                .out
                .clone()
                .unwrap_or_else(|| PathBuf::from("skills.lock"));
            // Load and vet the signing key before scanning anything.
            let signing_key = match &args.sign_key {
                Some(key_path) => {
                    refuse_key_inside_roots(key_path, &args.paths)?;
                    if same_existing_file(key_path, &out) {
                        return Err("signing key and lock output are the same file".into());
                    }
                    Some(load_key(key_path)?)
                }
                None => None,
            };
            if let Some(policy_path) = &args.policy_file {
                if same_existing_file(policy_path, &out) {
                    return Err("policy file and lock output are the same file".into());
                }
                if let Some(key_path) = &args.sign_key {
                    if same_existing_file(policy_path, key_path) {
                        return Err("policy file and signing key are the same file".into());
                    }
                }
            }
            warn_policy_inside_roots(&args, &args.paths);
            // Refuse to clobber a file that is not already a skills.lock.
            let mut replacing_signed = false;
            let mut previous_policy: Option<Option<Policy>> = None;
            let mut previous_lock: Option<Lockfile> = None;
            if out.exists() {
                match Lockfile::read(&out) {
                    Ok(previous) => {
                        replacing_signed = previous.signature.is_some();
                        previous_policy = Some(previous.policy.clone());
                        previous_lock = Some(previous);
                    }
                    Err(e) => {
                        return Err(format!(
                            "{} exists and is not a valid skills.lock ({e}); refusing to overwrite it (delete it by hand if replacing it is intended)",
                            disp(&out)
                        ));
                    }
                }
            }
            // Generation inheritance. A validly signed previous lock
            // chains forward: generation + 1, prev_digest naming it
            // (a legacy signed lock without a generation starts at 1,
            // chained to its digest). An unsigned or invalidly signed
            // previous lock proves nothing about its generation —
            // anyone could have planted a huge one — so a claimed
            // generation is never inherited: the chain restarts at 1
            // with a loud warning instead of laundering the claim
            // into a fresh approval. Overflow is refused, never
            // wrapped back to a small number.
            let (generation, prev_digest) = match &previous_lock {
                None => (1, None),
                Some(previous) => {
                    let signature_valid = matches!(
                        signing::check_signature(previous),
                        SignatureCheck::Valid { .. }
                    );
                    match (signature_valid, previous.generation) {
                        (true, Some(previous_generation)) => {
                            // A different signer than the new key is a
                            // key rotation or a foreign approval: the
                            // chain continues, but never silently.
                            if let (Some(key), Some(block)) = (&signing_key, &previous.signature) {
                                let new_public =
                                    signing::hex_encode(&key.verifying_key().to_bytes());
                                if block.public_key.to_ascii_lowercase() != new_public {
                                    eprintln!(
                                        "warning: {} was signed by a different key (fingerprint {}) than the new signing key (fingerprint {}); continuing its generation chain under the new signer",
                                        disp(&out),
                                        signing::fingerprint_of_hex(&block.public_key)
                                            .unwrap_or_default(),
                                        signing::fingerprint(&key.verifying_key().to_bytes())
                                    );
                                }
                            }
                            (
                                previous_generation.checked_add(1).ok_or_else(|| {
                                    format!(
                                        "{} is already at the maximum generation; refusing to wrap it",
                                        disp(&out)
                                    )
                                })?,
                                Some(lock_digest(previous)),
                            )
                        }
                        (true, None) => (1, Some(lock_digest(previous))),
                        (false, Some(claimed)) => {
                            eprintln!(
                                "warning: {} is unsigned or its signature is invalid, so its claimed generation {claimed} is not inherited; starting a new generation chain at 1",
                                disp(&out)
                            );
                            (1, None)
                        }
                        (false, None) => (1, Some(lock_digest(previous))),
                    }
                }
            };
            // Store roots bound to the lock's directory (relative
            // roots stay portable with the lock; a symlinked root
            // is re-resolved at verify time so retargeting it is
            // drift), in canonical order so the order they were
            // typed in cannot create false drift.
            let roots = sorted_root_strings(&args.paths, &out)?;
            let scan = scan_roots_excluding(&args.paths, Some(&out)).map_err(|e| e.to_string())?;
            // Show what is being approved before pinning it.
            print!("{}", report::text(&scan));
            // A scan-error placeholder pins no content: approving it
            // would let whatever sits behind the unreadable path
            // change freely while verify stays green. Refuse under
            // every policy, observe included. (Binary files and
            // dependency-tree manifests carry real hashes and are
            // governed by the policy's unscanned bar instead.)
            let placeholders: Vec<&str> = scan
                .entries
                .iter()
                .filter(|e| e.is_scan_error_placeholder())
                .map(|e| e.path.as_str())
                .collect();
            if !placeholders.is_empty() {
                eprintln!(
                    "refusing to lock: {} path(s) could not be scanned and pin no content ({}); fix the tree so it can be scanned, then re-lock",
                    placeholders.len(),
                    placeholders
                        .iter()
                        .map(|p| report::sanitize(p))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return Ok(1);
            }
            if let Some(p) = &policy {
                let violations = p.evaluate(&scan);
                print!("{}", policy::violations_text(p, &violations));
                if p.require_signature && signing_key.is_none() {
                    eprintln!(
                        "refusing to lock: policy {} requires a signed lock (pass --sign-key)",
                        p.name
                    );
                    return Ok(1);
                }
                if !violations.is_empty() {
                    eprintln!(
                        "refusing to lock: {} policy violation(s) above; fix them or choose a weaker policy explicitly",
                        violations.len()
                    );
                    return Ok(1);
                }
            }
            let mut lock = Lockfile::from_scan(&roots, &scan);
            lock.generation = Some(generation);
            lock.prev_digest = prev_digest;
            let issued_at = now_unix()?;
            lock.issued_at = Some(issued_at);
            if let Some(days) = args.valid_days {
                lock.expires_at = Some(
                    days.checked_mul(86_400)
                        .and_then(|span| issued_at.checked_add(span))
                        .ok_or("--valid-days is implausibly large")?,
                );
            }
            lock.policy = policy.clone();
            let fingerprint = signing_key
                .as_ref()
                .map(|key| signing::sign_lockfile(&mut lock, key));
            lock.write(&out)
                .map_err(|e| format!("cannot write {}: {e}", disp(&out)))?;
            println!(
                "wrote {} ({} entries pinned, generation {generation})",
                disp(&out),
                lock.entries.len()
            );
            println!("lock digest: {}", lock_digest(&lock));
            if let Some(expires_at) = lock.expires_at {
                println!("expires at unix {expires_at} (verify refuses it from then on)");
            }
            if let Some(p) = &policy {
                println!("policy {} embedded in the lock", p.name);
            }
            if let Some(fingerprint) = fingerprint {
                println!("signed with ed25519 key fingerprint {fingerprint}");
            } else if replacing_signed {
                eprintln!(
                    "warning: {} was signed before and is now unsigned; sign it again or verify will warn",
                    disp(&out)
                );
            }
            if let Some(previous) = &previous_policy {
                let changed = match (previous, &policy) {
                    (None, None) => false,
                    (Some(old), Some(new)) => !old.same_rules(new),
                    _ => true,
                };
                if changed {
                    eprintln!(
                        "warning: policy embedded in {} changed ({} -> {}); anti-downgrade only holds if CI pins --preset/--policy and --pubkey",
                        disp(&out),
                        previous.as_ref().map(|p| p.name.as_str()).unwrap_or("none"),
                        policy.as_ref().map(|p| p.name.as_str()).unwrap_or("none")
                    );
                }
            }
            if lock
                .entries
                .iter()
                .all(|e| e.kind == kancil_guard::EntryKind::Directory)
            {
                eprintln!("warning: no files pinned; the tree was empty");
            }
            if scan.max_severity().is_some_and(|s| s >= Severity::High) {
                println!("warning: high/critical findings above were pinned as approved; review them first");
            }
            Ok(0)
        }
        "sign" => {
            if !args.paths.is_empty() {
                return Err("sign takes no paths (use --lock <file>)".into());
            }
            let Some(key_path) = &args.sign_key else {
                return Err("sign needs --sign-key <file>".into());
            };
            if same_existing_file(key_path, &args.lock) {
                return Err("signing key and lock file are the same file".into());
            }
            let key = load_key(key_path)?;
            let mut lock = Lockfile::read(&args.lock)?;
            if let Some(embedded) = &lock.policy {
                let violations = embedded.evaluate_entries(&lock.entries);
                if !violations.is_empty() {
                    print!("{}", policy::violations_text(embedded, &violations));
                    eprintln!("refusing to sign: the lock violates its own embedded policy");
                    return Ok(1);
                }
            }
            // Replacing a signature is never silent: a different
            // signer is a key rotation or a foreign approval, and an
            // invalid existing signature means the lock was edited
            // after it was signed.
            if let Some(existing) = &lock.signature {
                let new_public = signing::hex_encode(&key.verifying_key().to_bytes());
                if existing.public_key.to_ascii_lowercase() != new_public {
                    eprintln!(
                        "warning: {} was signed by a different key (fingerprint {}) than the new signing key (fingerprint {}); replacing its signature",
                        disp(&args.lock),
                        signing::fingerprint_of_hex(&existing.public_key)
                            .unwrap_or_default(),
                        signing::fingerprint(&key.verifying_key().to_bytes())
                    );
                } else if matches!(signing::check_signature(&lock), SignatureCheck::Invalid) {
                    eprintln!(
                        "warning: the existing signature on {} does not verify (the lock was edited after signing); signing the current contents",
                        disp(&args.lock)
                    );
                }
            }
            let fingerprint = signing::sign_lockfile(&mut lock, &key);
            lock.write(&args.lock)
                .map_err(|e| format!("cannot write {}: {e}", disp(&args.lock)))?;
            // Signing never refreshes generation/issued_at/prev_digest:
            // re-signing an old lock does not make it a new approval.
            match lock.generation {
                Some(generation) => println!(
                    "signed {} (ed25519, fingerprint {fingerprint}, generation {generation})",
                    disp(&args.lock)
                ),
                None => println!(
                    "signed {} (ed25519, fingerprint {fingerprint})",
                    disp(&args.lock)
                ),
            }
            Ok(0)
        }
        "verify" => {
            let lock = match Lockfile::read(&args.lock) {
                Ok(lock) => lock,
                // A lock that exists but does not validate is tamper
                // evidence (alarm 2), not an infra error (3).
                Err(e) if !e.starts_with("cannot read") => {
                    alarm(&format!("{e}; refusing to trust it"));
                    return Ok(2);
                }
                Err(e) => return Err(e),
            };
            if let Some(policy_path) = &args.policy_file {
                if same_existing_file(policy_path, &args.lock) {
                    return Err("policy file and lock file are the same file".into());
                }
            }
            // Signature gate first, before any external policy or
            // pubkey file is loaded: a missing or malformed external
            // file is a usage error and must never mask a tamper
            // alarm. Until the gate passes, nothing in the lock
            // (roots included) is trusted enough to act on.
            let mut signer_public_key: Option<String> = None;
            match signing::check_signature(&lock) {
                SignatureCheck::Valid { fingerprint } => {
                    if let Some(value) = &args.pubkey {
                        let expected = signing::parse_pubkey_arg(value)?;
                        let embedded = lock
                            .signature
                            .as_ref()
                            .map(|s| s.public_key.to_ascii_lowercase())
                            .unwrap_or_default();
                        if embedded != expected {
                            alarm(&format!(
                                "signature INVALID for {}: signed by fingerprint {fingerprint}, which does not match --pubkey",
                                disp(&args.lock)
                            ));
                            return Ok(2);
                        }
                    }
                    signer_public_key = lock
                        .signature
                        .as_ref()
                        .map(|s| s.public_key.to_ascii_lowercase());
                    println!("signature OK (ed25519, fingerprint {fingerprint})");
                }
                SignatureCheck::Invalid => {
                    alarm(&format!(
                        "signature INVALID for {}: the lock was edited after signing, or signed by another key; refusing to trust it",
                        disp(&args.lock)
                    ));
                    return Ok(2);
                }
                SignatureCheck::Unsigned => {
                    // A generation in an unsigned lock can be forged by
                    // anyone who can edit the file, so it anchors
                    // nothing: anti-rollback checks refuse it outright.
                    // (--expect-digest pins exact bytes and needs no
                    // signature.)
                    if args.min_generation.is_some() || args.state_file.is_some() {
                        alarm(&format!(
                            "{} is unsigned, but --min-generation/--state need a signed generation to trust; refusing to trust it",
                            disp(&args.lock)
                        ));
                        return Ok(2);
                    }
                    // Require-signature from the command line, a
                    // pinned pubkey, or the embedded policy alarms
                    // before the external policy is even loaded.
                    let embedded_requires =
                        lock.policy.as_ref().is_some_and(|p| p.require_signature);
                    if args.require_signature || args.pubkey.is_some() || embedded_requires {
                        alarm(&format!(
                            "{} is unsigned, but a signature was required; refusing to trust it",
                            disp(&args.lock)
                        ));
                        return Ok(2);
                    }
                    policy = resolve_policy(&args)?;
                    if policy.as_ref().is_some_and(|p| p.require_signature) {
                        alarm(&format!(
                            "{} is unsigned, but a signature was required; refusing to trust it",
                            disp(&args.lock)
                        ));
                        return Ok(2);
                    }
                    eprintln!(
                        "warning: {} is unsigned; anyone who can edit it can re-pin a tampered tree (sign it, and verify with --require-signature --pubkey)",
                        disp(&args.lock)
                    );
                }
            }
            // Freshness checks, now that the signature (if any) has
            // vouched for the fields they read.
            let digest = lock_digest(&lock);
            if let Some(expected) = &args.expect_digest {
                if *expected != digest {
                    alarm(&format!(
                        "lock digest mismatch for {}: expected {expected}, lock digest is {digest}; refusing a lock other than the pinned one",
                        disp(&args.lock)
                    ));
                    return Ok(2);
                }
            }
            if let Some(minimum) = args.min_generation {
                match lock.generation {
                    None => {
                        alarm(&format!(
                            "{} has no generation (written before generations existed), but --min-generation {minimum} was pinned; re-lock to start the generation chain",
                            disp(&args.lock)
                        ));
                        return Ok(2);
                    }
                    Some(generation) if generation < minimum => {
                        alarm(&format!("rollback: lock generation {generation} is below the pinned --min-generation {minimum}; refusing the older approval"));
                        return Ok(2);
                    }
                    Some(_) => {}
                }
            }
            if args.state_file.is_some() && lock.generation.is_none() {
                alarm(&format!(
                    "{} has no generation (written before generations existed), so --state has nothing to record; re-lock to start the generation chain",
                    disp(&args.lock)
                ));
                return Ok(2);
            }
            // Expiry is always enforced when present, flag or not.
            // Both checks read this machine's clock; a lock issued
            // implausibly far in the future is as untrustworthy as an
            // expired one (300s of clock skew is allowed).
            let now = now_unix()?;
            if let Some(expires_at) = lock.expires_at {
                if now >= expires_at {
                    alarm(&format!(
                        "{} expired at unix {expires_at} (now {now}); re-lock to approve the tree afresh",
                        disp(&args.lock)
                    ));
                    return Ok(2);
                }
            }
            if let Some(issued_at) = lock.issued_at {
                if issued_at > now.saturating_add(300) {
                    alarm(&format!(
                        "{} claims to be issued at unix {issued_at}, implausibly far in the future (now {now}); refusing to trust its timestamps",
                        disp(&args.lock)
                    ));
                    return Ok(2);
                }
            }
            let roots: Vec<PathBuf> = if args.paths.is_empty() {
                // Stored roots are canonical; legacy relative roots resolve
                // against the lock file's directory, not the caller's cwd.
                let lock_dir = args
                    .lock
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                lock.roots
                    .iter()
                    .map(|r| {
                        let p = decode_root(r);
                        if p.is_absolute() {
                            p
                        } else {
                            lock_dir.join(p)
                        }
                    })
                    .collect()
            } else {
                args.paths.clone()
            };
            if roots.is_empty() {
                return Err("verify needs a path (lockfile records none)".into());
            }
            // Explicit paths must be the roots the lock recorded,
            // unless the tree legitimately moved (--relocate).
            if !args.paths.is_empty() && !args.relocate && !lock.roots.is_empty() {
                let lock_dir = args
                    .lock
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                let stored: Vec<PathBuf> = lock
                    .roots
                    .iter()
                    .map(|r| {
                        let p = decode_root(r);
                        if p.is_absolute() {
                            p
                        } else {
                            lock_dir.join(p)
                        }
                    })
                    .collect();
                let canon = |paths: &[PathBuf]| -> Vec<PathBuf> {
                    let mut v: Vec<PathBuf> = paths
                        .iter()
                        .filter_map(|p| std::fs::canonicalize(p).ok())
                        .collect();
                    v.sort();
                    v
                };
                if canon(&stored) != canon(&args.paths) {
                    alarm(&format!(
                        "verify paths do not match the roots recorded in {} ({}); pass --relocate if the tree moved",
                        disp(&args.lock),
                        report::sanitize(&lock.roots.join(", "))
                    ));
                    return Ok(2);
                }
            }
            // A recorded root that is gone is drift, not an infra
            // error: the approved tree no longer exists.
            for root in &roots {
                if root.symlink_metadata().is_err() {
                    alarm(&format!(
                        "recorded root {} no longer exists; the approved tree is gone",
                        disp(root)
                    ));
                    return Ok(2);
                }
            }
            // High-water mark: location first (a usage error), then
            // contents (a malformed mark is an alarm, never a reset),
            // then the rollback/fork/signer comparison — all before
            // the tree is scanned or anything is trusted.
            let mut recorded_state: Option<VerifyState> = None;
            if let Some(state_path) = &args.state_file {
                refuse_state_location(state_path, &args.lock, &roots)?;
                if let Some(policy_path) = &args.policy_file {
                    if same_file(state_path, policy_path) {
                        return Err("verify state and policy file are the same file".into());
                    }
                }
                if let Some(pubkey) = &args.pubkey {
                    if same_file(state_path, pubkey) {
                        return Err("verify state and --pubkey file are the same file".into());
                    }
                }
                match state::read_state(state_path) {
                    Ok(recorded) => recorded_state = recorded,
                    Err(e) => {
                        alarm(&format!(
                            "{e}; refusing to trust it (delete the state file by hand only if resetting the mark is intended)"
                        ));
                        return Ok(2);
                    }
                }
                if let Some(recorded) = &recorded_state {
                    // Signed with a generation is guaranteed above:
                    // unsigned locks and generation-less locks already
                    // alarmed when --state was passed.
                    let signer = signer_public_key.clone().unwrap_or_default();
                    let generation = lock.generation.unwrap_or(0);
                    if let Err(e) = check_recorded_state(
                        recorded,
                        &signer,
                        generation,
                        &digest,
                        lock.prev_digest.as_deref(),
                        state_path,
                    ) {
                        alarm(&e);
                        return Ok(2);
                    }
                }
            }
            if policy.is_none() {
                policy = resolve_policy(&args)?;
            }
            // The embedded policy is the bar that was approved. An
            // explicit policy must restate it exactly; silently
            // verifying against a weaker bar is refused.
            let effective_policy = match (&policy, &lock.policy) {
                (Some(explicit), Some(embedded)) => {
                    if !explicit.same_rules(embedded) {
                        alarm(&format!(
                            "policy mismatch for {}: lock was approved under policy {}, but {} was passed; refusing to verify against a different bar (re-lock under the new policy to migrate)",
                            disp(&args.lock),
                            report::sanitize(&embedded.name),
                            report::sanitize(&explicit.name)
                        ));
                        return Ok(2);
                    }
                    Some(embedded.clone())
                }
                (Some(explicit), None) => Some(explicit.clone()),
                (None, embedded) => embedded.clone(),
            };
            warn_policy_inside_roots(&args, &roots);
            // A tree that cannot be scanned cannot verify clean:
            // alarm, never a usage error that CI might retry past.
            let scan = match scan_roots_excluding(&roots, Some(&args.lock)) {
                Ok(scan) => scan,
                Err(e) => {
                    alarm(&format!("cannot scan the tree to verify it: {e}"));
                    return Ok(2);
                }
            };
            let drift = diff(&lock, &scan);
            print!("{}", report::drift_text(&drift));
            let violations = effective_policy
                .as_ref()
                .map(|p| p.evaluate(&scan))
                .unwrap_or_default();
            if let Some(p) = &effective_policy {
                print!("{}", policy::violations_text(p, &violations));
            }
            if !drift.is_clean() || !violations.is_empty() {
                // A failed verify never advances the high-water mark:
                // the recorded generation stays where it was, so the
                // corrected lock can still move it forward later.
                return Ok(2);
            }
            if let Some(state_path) = &args.state_file {
                let generation = lock.generation.unwrap_or(0);
                let signer = signer_public_key.clone().unwrap_or_default();
                let mut do_write = match &recorded_state {
                    None => true,
                    Some(recorded) => generation > recorded.generation,
                };
                // Hold the state lock across the re-read, check and
                // write so concurrent verifies cannot interleave
                // into recording an older or forked mark.
                let _state_guard = if do_write {
                    Some(state::lock_state(state_path).map_err(|e| {
                        format!(
                            "verified, but cannot lock verify state {}: {e}",
                            disp(state_path)
                        )
                    })?)
                } else {
                    None
                };
                if do_write {
                    // Re-read before writing so a mark recorded by a
                    // concurrent verify is never overwritten with an
                    // older or forked one.
                    match state::read_state(state_path) {
                        Ok(Some(current)) => {
                            if let Err(e) = check_recorded_state(
                                &current,
                                &signer,
                                generation,
                                &digest,
                                lock.prev_digest.as_deref(),
                                state_path,
                            ) {
                                alarm(&e);
                                return Ok(2);
                            }
                            if current.generation == generation {
                                do_write = false;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            alarm(&format!("{e}; refusing to overwrite it"));
                            return Ok(2);
                        }
                    }
                }
                if do_write {
                    let mark = VerifyState {
                        public_key: signer,
                        generation,
                        digest: digest.clone(),
                    };
                    state::write_state(state_path, &mark).map_err(|e| {
                        format!(
                            "verified, but cannot record verify state {}: {e}",
                            disp(state_path)
                        )
                    })?;
                    println!(
                        "recorded generation {generation} in state {}",
                        disp(state_path)
                    );
                }
            }
            if let Some(generation) = lock.generation {
                println!("generation {generation} verified (lock digest {digest})");
            }
            Ok(0)
        }
        other => Err(format!("unknown command: {other}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    match parse(&argv).and_then(run) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {}", report::sanitize_multiline(&e));
            ExitCode::from(3)
        }
    }
}
