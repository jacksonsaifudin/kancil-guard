//! kancil-guard: scan agent skills and MCP configs locally, pin what you
//! approved in `skills.lock`, and get an alarm when anything changes.
//!
//! Everything is offline and deterministic. Nothing is uploaded.

pub mod lockfile;
pub mod policy;
pub mod report;
pub mod rules;
pub mod signing;
pub mod state;

use rules::{Finding, FindingLimiter, Severity, StreamScanner};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Files up to this size are collected in memory for parsing; larger files
/// are hashed and rule-scanned as a stream, never loaded whole.
pub const MAX_COLLECT_BYTES: u64 = 4_194_304;
const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 200_000;
const TEXT_EXTS: &[&str] = &[
    "md", "markdown", "mdc", "txt", "json", "jsonc", "toml", "yaml", "yml", "py", "sh", "bash",
    "zsh", "js", "mjs", "cjs", "ts", "rb", "pl", "php", "ps1", "bat", "cmd", "cfg", "ini", "env",
    "rules", "lock",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    Skill,
    McpConfig,
    Script,
    Document,
    Symlink,
    Directory,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    /// Command line, redacted (secret-looking args never recorded).
    pub command: String,
    /// URL with userinfo/query/fragment stripped.
    pub url: Option<String>,
    /// Names only, never values.
    pub env_keys: Vec<String>,
    /// Pinned so enabling a disabled server is visible drift, not
    /// just a hash change. Absent (false) in older locks.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    pub sha256: String,
    pub size: u64,
    pub executable: bool,
    /// Unix mode bits (0 on non-Unix).
    #[serde(default)]
    pub mode: u32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub mcp_servers: Vec<McpServer>,
    pub permissions: Vec<String>,
    pub rules: Vec<String>,
    /// Set when the file could not be rule-scanned (binary content).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub unscanned: Option<String>,
    /// Exact special-file type (`fifo`, `socket`, `char-device`,
    /// `block-device`) when the entry is one: swapping a FIFO for a
    /// socket is drift, not the same pinned state. Absent otherwise
    /// and in older locks.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub special: Option<String>,
    /// Explicit marker for a scan-error placeholder entry, so a real
    /// file whose content happens to hash to the placeholder value
    /// is not mistaken for one. Absent (false) in older locks, whose
    /// placeholders are recognised by their `scan error:` note.
    #[serde(default, skip_serializing_if = "is_false")]
    pub scan_error: bool,
    /// Rules whose findings all came from disabled MCP servers:
    /// recorded for review, but not live violations. This is what
    /// lets `sign` judge a lock with the same disabled semantics as
    /// `lock`/`verify`. Absent in older locks.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub disabled_rules: Vec<String>,
}

impl Entry {
    fn blank(path: String, kind: EntryKind) -> Self {
        Self {
            path,
            kind,
            sha256: String::new(),
            size: 0,
            executable: false,
            mode: 0,
            name: None,
            description: None,
            mcp_servers: Vec::new(),
            permissions: Vec::new(),
            rules: Vec::new(),
            unscanned: None,
            special: None,
            scan_error: false,
            disabled_rules: Vec::new(),
        }
    }
}

/// SHA-256 of the constant placeholder recorded when a path could not
/// be scanned at all (too deep, unreadable, vanished mid-scan). The
/// placeholder pins nothing about the real content, so it must never
/// be approved into a lock: `lock` refuses it and `verify` alarms on
/// a lock that contains it. A binary file or a dependency-tree
/// manifest carries a real content hash and is not a placeholder.
pub fn scan_error_placeholder_sha256() -> String {
    sha256_hex(b"unscannable")
}

impl Entry {
    pub fn is_scan_error_placeholder(&self) -> bool {
        // The explicit marker (or, in locks written before it
        // existed, the `scan error:` note) is the placeholder
        // signal — never the hash alone: a real file containing
        // exactly the placeholder bytes hashes to the same value
        // and is a perfectly pinnable file.
        self.scan_error
            || self
                .unscanned
                .as_deref()
                .is_some_and(|u| u.starts_with("scan error:"))
    }
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub entries: Vec<Entry>,
    pub findings: Vec<Finding>,
    pub skipped_large: usize,
}

impl ScanResult {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
    pub fn count(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == sev).count()
    }
}

/// Read a regular file with a hard size cap: metadata checks alone
/// race with a growing file, and /dev/zero never ends.
pub fn read_bounded_text(path: &Path, limit: u64) -> std::io::Result<String> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut buf = Vec::new();
    open_regular_file(path)?
        .take(limit + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Open a file that must be regular, without ever blocking on a
/// FIFO: O_NONBLOCK on Unix makes the open return immediately even
/// if the path was swapped for a pipe after the metadata check, and
/// the fstat afterwards refuses anything that is not a regular file.
pub(crate) fn open_regular_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: Linux/Android 0o4000, macOS/BSD 0x0004.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const O_NONBLOCK: i32 = 0x0004;
        options.custom_flags(O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} is not a regular file",
                crate::report::display_path(path)
            ),
        ));
    }
    Ok(file)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn ext_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn classify(path: &Path) -> EntryKind {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "skill.md" {
        return EntryKind::Skill;
    }
    if name.contains("mcp")
        && (name.ends_with(".json")
            || name.ends_with(".jsonc")
            || name.ends_with(".toml")
            || name.ends_with(".yaml")
            || name.ends_with(".yml"))
    {
        return EntryKind::McpConfig;
    }
    match ext_lower(path).as_str() {
        "py" | "sh" | "bash" | "zsh" | "js" | "mjs" | "cjs" | "ts" | "rb" | "pl" | "php"
        | "ps1" | "bat" | "cmd" => EntryKind::Script,
        "md" | "markdown" | "mdc" | "txt" | "rules" => EntryKind::Document,
        _ => EntryKind::Other,
    }
}

fn looks_textual(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return true;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0) {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|b| matches!(b, 9 | 10 | 13 | 32..=126) || **b >= 128)
        .count();
    sample.is_empty() || printable * 100 / sample.len() >= 95
}

/// Decode UTF-8 (lossy) or UTF-16 with BOM. Invalid bytes never silently
/// disable scanning.
fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xfe, 0xff]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let text = String::from_utf8_lossy(bytes).into_owned();
    text.strip_prefix('\u{feff}')
        .map(str::to_string)
        .unwrap_or(text)
}

/// YAML frontmatter `name:`/`description:`, incl. BOM and block scalars.
/// First occurrence of a key wins; duplicates are reported by the caller.
fn frontmatter(text: &str) -> (Option<String>, Option<String>, bool) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return (None, None, false);
    }
    let (mut name, mut description, mut dup) = (None, None, false);
    let lines: Vec<&str> = lines.collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.trim() == "---" {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            if key == "name" || key == "description" {
                let mut value = value.trim().to_string();
                if value == ">" || value == "|" || value == ">-" || value == "|-" {
                    let mut parts = Vec::new();
                    while i + 1 < lines.len()
                        && (lines[i + 1].starts_with(' ') || lines[i + 1].starts_with('\t'))
                        && lines[i + 1].trim() != "---"
                    {
                        i += 1;
                        parts.push(lines[i].trim());
                    }
                    value = parts.join(" ");
                }
                let value = value
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
                let slot = if key == "name" {
                    &mut name
                } else {
                    &mut description
                };
                if slot.is_some() {
                    dup = true;
                } else {
                    *slot = Some(rules::redact(&value));
                }
            }
        }
        i += 1;
    }
    (name, description, dup)
}

// ---------- MCP config parsing ----------

fn strip_jsonc(text: &str) -> String {
    let bytes: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_str) = (0, false);
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
                i += 1;
            }
            '/' if bytes.get(i + 1) == Some(&'/') => {
                while i < bytes.len() && bytes[i] != '\n' {
                    i += 1;
                }
            }
            '/' if bytes.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == '*' && bytes[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            ',' => {
                // Drop trailing commas before } or ].
                let mut j = i + 1;
                loop {
                    while j < bytes.len() && bytes[j].is_whitespace() {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&'/') && bytes.get(j + 1) == Some(&'/') {
                        while j < bytes.len() && bytes[j] != '\n' {
                            j += 1;
                        }
                    } else if bytes.get(j) == Some(&'/') && bytes.get(j + 1) == Some(&'*') {
                        j += 2;
                        while j + 1 < bytes.len() && !(bytes[j] == '*' && bytes[j + 1] == '/') {
                            j += 1;
                        }
                        j = (j + 2).min(bytes.len());
                    } else {
                        break;
                    }
                }
                if matches!(bytes.get(j), Some('}') | Some(']')) {
                    i += 1;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Detect duplicate keys inside any JSON object (parsers disagree on
/// first-vs-last, which is exactly the ambiguity an attacker wants).
pub(crate) fn has_duplicate_keys(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut stack: Vec<BTreeSet<String>> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '{' => {
                if stack.len() > 512 {
                    return true; // absurd nesting: refuse as ambiguous
                }
                stack.push(BTreeSet::new());
                i += 1;
            }
            '}' => {
                stack.pop();
                i += 1;
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        // Decode \uXXXX so "mcp\u0053ervers" cannot
                        // hide a duplicate of "mcpServers".
                        if chars[i + 1] == 'u' && i + 5 < chars.len() {
                            let hex: String = chars[i + 2..i + 6].iter().collect();
                            if let Ok(unit) = u32::from_str_radix(&hex, 16) {
                                // A surrogate pair escape
                                // (\ud83d\ude00) is the same key as
                                // the literal character; decode the
                                // pair so the two spellings collide.
                                if (0xd800..0xdc00).contains(&unit)
                                    && chars.get(i + 6) == Some(&'\\')
                                    && chars.get(i + 7) == Some(&'u')
                                    && i + 11 < chars.len()
                                {
                                    let hex2: String = chars[i + 8..i + 12].iter().collect();
                                    if let Ok(low) = u32::from_str_radix(&hex2, 16) {
                                        if (0xdc00..0xe000).contains(&low) {
                                            let cp =
                                                0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                                            if let Some(c) = char::from_u32(cp) {
                                                s.push(c);
                                                i += 12;
                                                continue;
                                            }
                                        }
                                    }
                                }
                                if let Some(c) = char::from_u32(unit) {
                                    s.push(c);
                                    i += 6;
                                    continue;
                                }
                                // Lone surrogate: not a valid JSON
                                // string scalar; mark it so two
                                // spellings still compare equal.
                                s.push('\u{fffd}');
                                i += 6;
                                continue;
                            }
                        }
                        i += 1;
                    }
                    s.push(chars[i]);
                    i += 1;
                }
                i += 1;
                let mut j = i;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if chars.get(j) == Some(&':') {
                    if let Some(top) = stack.last_mut() {
                        if !top.insert(s) {
                            return true;
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    false
}

const SECRET_ENV_HINTS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "AUTH",
    "CREDENTIAL",
    "DATABASE_URL",
    "DSN",
    "SESSION",
    "COOKIE",
    "PRIVATE",
    "CERT",
];

fn clean_url(url: &str) -> String {
    // Reuse redact's URL handling: strips userinfo/query/fragment.
    rules::redact(url)
}

fn server_findings(
    rel: &str,
    name: &str,
    command: &str,
    args: &[String],
    url: &Option<String>,
    env_keys: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // A server name or env key can itself be secret-shaped; nothing
    // secret-shaped is stored in the lock or printed in a report.
    let name = &rules::redact(name);
    let full = format!("{command} {}", args.join(" ")).trim().to_string();
    let mut push = |rule: &str, sev: Severity, msg: String| {
        findings.push(Finding {
            rule: rule.into(),
            severity: sev,
            path: rel.into(),
            line: 1,
            message: msg,
            snippet: rules::redact(&full),
            disabled: false,
        });
    };
    if let Some(runner) = unpinned_runner(command, args) {
        push(
            "mcp.unpinned-remote-code",
            Severity::Medium,
            format!("MCP server '{name}' runs unpinned remote code via {runner}"),
        );
    }
    if let Some(u) = url {
        let lower = u.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("ws://") {
            push(
                "mcp.plain-http",
                Severity::Medium,
                format!("MCP server '{name}' uses a plain (unencrypted) transport"),
            );
        }
    }
    for key in env_keys {
        let k = key.to_ascii_uppercase();
        if SECRET_ENV_HINTS.iter().any(|h| k.contains(h)) {
            push(
                "mcp.secret-env",
                Severity::Low,
                format!(
                    "MCP server '{name}' receives secret env var {}",
                    rules::redact(key)
                ),
            );
        }
    }
    findings
}

/// First positional (package/image) argument, skipping flags. Flags that
/// take a value consume the next argument too.
fn package_arg(args: &[String]) -> Option<&str> {
    const VALUE_FLAGS: &[&str] = &[
        "--package",
        "-p",
        "--from",
        "--with",
        "--python",
        "--env",
        "-e",
        "--volume",
        "-v",
        "--name",
        "--platform",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return args.get(i + 1).map(String::as_str);
        }
        if VALUE_FLAGS.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if a.split_once('=')
            .is_some_and(|(f, _)| VALUE_FLAGS.contains(&f))
        {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

fn is_exactly_pinned(spec: &str) -> bool {
    if spec.contains("@sha256:") {
        return true;
    }
    if let Some((_, v)) = spec.rsplit_once("==") {
        // `==1.*` and `==1,>=0` still float.
        return v.chars().next().is_some_and(|c| c.is_ascii_digit()) && !v.contains(['*', ',']);
    }
    // pkg@1.2.3 (exact) counts; pkg@latest, pkg@1, pkg@^1 do not.
    if let Some(at) = spec.rfind('@') {
        if at == 0 {
            return false;
        }
        let v = &spec[at + 1..];
        let parts: Vec<&str> = v.split('.').collect();
        // pkg@1.2 still floats to the newest patch; exact means x.y.z.
        return parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    }
    // Docker image:tag — only a full x.y.z tag counts as pinned here
    // (image:1 / image:1.2 float); a digest above is strongest.
    if let Some((_, tag)) = spec.rsplit_once(':') {
        let parts: Vec<&str> = tag.split('.').collect();
        return parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    }
    false
}

/// The image of `docker run`. An unknown flag yields `None` (treated as
/// unpinned), because its value could pose as a pinned image.
fn docker_image(args: &[String]) -> Option<&str> {
    const VALUE: &[&str] = &[
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--platform",
        "-u",
        "--user",
        "-w",
        "--workdir",
        "--entrypoint",
        "-l",
        "--label",
        "-h",
        "--hostname",
        "-m",
        "--memory",
        "--cpus",
        "--add-host",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--device",
        "--dns",
        "--tmpfs",
        "--ulimit",
        "--restart",
        "--pull",
        "--gpus",
        "--shm-size",
        "--runtime",
    ];
    const BOOL: &[&str] = &[
        "--rm",
        "--init",
        "--interactive",
        "--tty",
        "--detach",
        "--read-only",
        "--privileged",
        "--quiet",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return args.get(i + 1).map(String::as_str);
        }
        if !a.starts_with('-') {
            return Some(a);
        }
        let short_bool =
            a.len() > 1 && !a.starts_with("--") && a[1..].chars().all(|c| "itdq".contains(c));
        if VALUE.contains(&a) {
            i += 2;
        } else if a.contains('=') || BOOL.contains(&a) || short_bool {
            i += 1;
        } else {
            return None;
        }
    }
    None
}

fn unpinned_runner(command: &str, args: &[String]) -> Option<String> {
    unpinned_runner_depth(command, args, 0)
}

/// Basename of a command, lowercased, `.cmd`/`.exe` stripped.
fn command_base(command: &str) -> String {
    let base = Path::new(command)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(command)
        .to_ascii_lowercase();
    base.strip_suffix(".cmd")
        .or_else(|| base.strip_suffix(".exe"))
        .unwrap_or(&base)
        .to_string()
}

const RUNNER_WORDS: &[&str] = &[
    "npx", "bunx", "uvx", "npm", "pnpm", "yarn", "bun", "deno", "pipx", "uv", "docker", "podman",
    "sh", "bash", "zsh", "dash", "cmd", "env", "corepack", "volta", "timeout", "sudo", "command",
];

/// Split a shell script into command segments on `&&`, `||`, `;`,
/// `|` and newlines outside quotes, then word-split each segment
/// honouring single/double quotes. Enough to see through
/// `cd /tmp && npx -y pkg` without running a shell.
fn shell_segments(script: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut chars = script.chars().peekable();
    let mut quote: Option<char> = None;
    let end_word = |word: &mut String, words: &mut Vec<String>| {
        if !word.is_empty() {
            words.push(std::mem::take(word));
        }
    };
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        word.push(next);
                    }
                } else {
                    word.push(c);
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '\\' => {
                    if let Some(next) = chars.next() {
                        word.push(next);
                    }
                }
                '&' | '|' => {
                    if chars.peek() == Some(&c) {
                        chars.next();
                    }
                    end_word(&mut word, &mut words);
                    if !words.is_empty() {
                        segments.push(std::mem::take(&mut words));
                    }
                }
                ';' | '\n' | '(' | ')' => {
                    end_word(&mut word, &mut words);
                    if !words.is_empty() {
                        segments.push(std::mem::take(&mut words));
                    }
                }
                c if c.is_whitespace() => end_word(&mut word, &mut words),
                _ => word.push(c),
            },
        }
    }
    end_word(&mut word, &mut words);
    if !words.is_empty() {
        segments.push(words);
    }
    segments
}

fn unpinned_in_script(script: &str, depth: usize) -> Option<String> {
    for segment in shell_segments(script) {
        // Skip leading VAR=value assignments and shell keywords that
        // prefix a command.
        let mut words = segment.as_slice();
        while let Some(first) = words.first() {
            let assignment = first.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            if assignment || matches!(first.as_str(), "then" | "do" | "else" | "exec" | "command") {
                words = &words[1..];
            } else {
                break;
            }
        }
        if let Some((first, rest)) = words.split_first() {
            if let Some(runner) = unpinned_runner_depth(first, rest, depth + 1) {
                return Some(runner);
            }
        }
    }
    None
}

/// Skip wrapper flags. `value_flags` consume the following argument;
/// flags with `=value` and plain boolean flags consume only
/// themselves. Stops at the first positional argument.
fn skip_wrapper_flags<'a>(args: &'a [String], value_flags: &[&str]) -> &'a [String] {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return &args[i + 1..];
        }
        if value_flags.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            i += 1;
            continue;
        }
        break;
    }
    &args[i.min(args.len())..]
}

fn unpinned_runner_depth(command: &str, args: &[String], depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    // A whole command line in the command string ("npx -y pkg" with
    // no args array) is still a command line.
    if command.contains(char::is_whitespace) {
        let words = shell_segments(command)
            .into_iter()
            .next()
            .unwrap_or_default();
        if let Some((first, rest)) = words.split_first() {
            if RUNNER_WORDS.contains(&command_base(first).as_str()) {
                let mut all: Vec<String> = rest.to_vec();
                all.extend(args.iter().cloned());
                return unpinned_runner_depth(first, &all, depth + 1);
            }
        }
    }
    let base = command_base(command);
    match base.as_str() {
        // Unwrap shells / env / corepack / volta / timeout / sudo so
        // `sh -lc "cd /tmp && npx -y pkg"` cannot hide the runner.
        "sh" | "bash" | "zsh" | "dash" => {
            // Any short-flag cluster containing c (-c, -lc, -ec...)
            // introduces the script as the next argument.
            let pos = args.iter().position(|a| {
                a.starts_with('-')
                    && !a.starts_with("--")
                    && a.len() > 1
                    && a[1..].chars().all(|c| c.is_ascii_alphabetic())
                    && a.contains('c')
            });
            if let Some(pos) = pos {
                if let Some(script) = args.get(pos + 1) {
                    return unpinned_in_script(script, depth);
                }
            }
            return None;
        }
        "cmd" => {
            if let Some(pos) = args.iter().position(|a| a.eq_ignore_ascii_case("/c")) {
                if let Some(script) = args.get(pos + 1) {
                    return unpinned_in_script(script, depth);
                }
            }
            return None;
        }
        "env" => {
            // env [-i] [-u NAME]... [-C dir] [VAR=value]... command
            // env -S "command line" splits its argument.
            let mut i = 0;
            while i < args.len() {
                let a = &args[i];
                match a.as_str() {
                    "--" => {
                        i += 1;
                        break;
                    }
                    "-u" | "--unset" | "-C" | "--chdir" => i += 2,
                    "-S" | "--split-string" => {
                        if let Some(script) = args.get(i + 1) {
                            return unpinned_in_script(script, depth);
                        }
                        return None;
                    }
                    _ if a.starts_with("--unset=") || a.starts_with("--chdir=") => i += 1,
                    _ if a.starts_with('-') && a.len() > 1 => i += 1,
                    _ if a.split_once('=').is_some_and(|(k, _)| {
                        !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    }) =>
                    {
                        i += 1
                    }
                    _ => break,
                }
            }
            if let Some((first, tail)) = args[i.min(args.len())..].split_first() {
                return unpinned_runner_depth(first, tail, depth + 1);
            }
            return None;
        }
        "corepack" => {
            let rest = skip_wrapper_flags(args, &[]);
            if let Some((first, tail)) = rest.split_first() {
                return unpinned_runner_depth(first, tail, depth + 1);
            }
            return None;
        }
        "volta" if args.first().map(String::as_str) == Some("run") => {
            // volta run [--node VERSION] [--npm VERSION]... command
            let rest = skip_wrapper_flags(
                &args[1..],
                &["--node", "--npm", "--yarn", "--pnpm", "--bundled-npm"],
            );
            if let Some((first, tail)) = rest.split_first() {
                return unpinned_runner_depth(first, tail, depth + 1);
            }
            return None;
        }
        "timeout" => {
            // timeout [flags] DURATION command
            let rest = skip_wrapper_flags(args, &["-k", "--kill-after", "-s", "--signal"]);
            // First positional is the duration, second is the command.
            if let Some((_, tail)) = rest.split_first() {
                if let Some((first, tail)) = tail.split_first() {
                    return unpinned_runner_depth(first, tail, depth + 1);
                }
            }
            return None;
        }
        "sudo" => {
            let rest = skip_wrapper_flags(
                args,
                &[
                    "-u", "-g", "-h", "-p", "-C", "-T", "--user", "--group", "--host", "--prompt",
                ],
            );
            if let Some((first, tail)) = rest.split_first() {
                return unpinned_runner_depth(first, tail, depth + 1);
            }
            return None;
        }
        "command" | "exec" => {
            let rest = skip_wrapper_flags(args, &[]);
            if let Some((first, tail)) = rest.split_first() {
                return unpinned_runner_depth(first, tail, depth + 1);
            }
            return None;
        }
        _ => {}
    }
    // Global flags may precede the subcommand (`npm --yes exec`).
    let args = if matches!(
        base.as_str(),
        "npm" | "pnpm" | "yarn" | "bun" | "deno" | "pipx" | "uv" | "docker" | "podman"
    ) {
        skip_wrapper_flags(
            args,
            &[
                "--context",
                "--host",
                "-H",
                "--config",
                "--prefix",
                "--dir",
                "-C",
                "--filter",
                "--cwd",
                "--directory",
                "--cache",
                "--registry",
                "--project",
                "--log-level",
                "-l",
            ],
        )
    } else {
        args
    };
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (runner, rest): (String, &[String]) = match (base.as_str(), sub) {
        ("npx" | "bunx" | "uvx", _) => (base.clone(), args),
        ("npm", "exec" | "x") => (format!("npm {sub}"), &args[1..]),
        ("pnpm" | "yarn", "dlx") => (format!("{base} dlx"), &args[1..]),
        ("bun", "x") => ("bun x".into(), &args[1..]),
        ("deno", "run") => ("deno run".into(), &args[1..]),
        ("pipx", "run") => ("pipx run".into(), &args[1..]),
        ("uv", "tool") if args.get(1).map(String::as_str) == Some("run") => {
            ("uv tool run".into(), &args[2..])
        }
        ("docker" | "podman", "run") => (format!("{base} run"), &args[1..]),
        _ => return None,
    };
    // Every fetched-code spec must be pinned: --with, --package/-p
    // and --from may each repeat, and one unpinned spec among pinned
    // ones still fetches unpinned code.
    if matches!(base.as_str(), "docker" | "podman") {
        return match docker_image(rest) {
            Some(image) if is_exactly_pinned(image) => None,
            _ => Some(runner),
        };
    }
    let mut saw_package_spec = false;
    for (i, a) in rest.iter().enumerate() {
        for flag in ["--with", "--package", "-p", "--from"] {
            let spec = if a == flag {
                rest.get(i + 1).map(String::as_str)
            } else if flag.starts_with("--") {
                a.strip_prefix(&format!("{flag}="))
            } else {
                None
            };
            if let Some(spec) = spec {
                if flag != "--with" {
                    saw_package_spec = true;
                }
                if !is_exactly_pinned(spec) {
                    return Some(runner);
                }
            }
        }
    }
    if saw_package_spec {
        // The positional argument names a binary from the pinned
        // package(s), not another fetched package.
        return None;
    }
    match package_arg(rest) {
        Some(spec) if is_exactly_pinned(spec) => None,
        _ => Some(runner),
    }
}

struct ServerDraft {
    name: String,
    command: String,
    args: Vec<String>,
    url: Option<String>,
    env_keys: Vec<String>,
    disabled: bool,
}

/// Env key names are pinned, values never are — and a "key" that
/// itself carries a value (`FOO=secret`) or is secret-shaped is
/// redacted like any other credential.
fn redact_env_key(key: &str) -> String {
    if let Some((name, _)) = key.split_once('=') {
        return format!("{}=[redacted]", rules::redact(name));
    }
    rules::redact(key)
}

fn build_server(rel: &str, mut draft: ServerDraft, findings: &mut Vec<Finding>) -> McpServer {
    draft.env_keys.sort();
    draft.env_keys.dedup();
    let start = findings.len();
    findings.extend(server_findings(
        rel,
        &draft.name,
        &draft.command,
        &draft.args,
        &draft.url,
        &draft.env_keys,
    ));
    if draft.disabled {
        // A disabled server does not run, but its findings are still
        // recorded — capped at medium and marked disabled — never
        // dropped: enabling it later must not be the first time the
        // risk is visible.
        mark_disabled(&mut findings[start..]);
    }
    let full = format!("{} {}", draft.command, draft.args.join(" "))
        .trim()
        .to_string();
    McpServer {
        name: rules::redact(&draft.name),
        command: rules::redact(&full),
        url: draft.url.as_deref().map(clean_url),
        env_keys: draft
            .env_keys
            .iter()
            .map(|key| redact_env_key(key))
            .collect(),
        disabled: draft.disabled,
    }
}

fn mark_disabled(findings: &mut [Finding]) {
    for f in findings {
        if f.severity > Severity::Medium {
            f.severity = Severity::Medium;
        }
        f.disabled = true;
        f.message
            .push_str(" (server disabled; recorded but not currently run)");
    }
}

/// Server maps at any depth, e.g. `projects.<dir>.mcpServers`.
fn nested_server_maps<'a>(
    value: &'a serde_json::Value,
    out: &mut Vec<&'a serde_json::Map<String, serde_json::Value>>,
) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, child) in object {
                if matches!(
                    key.as_str(),
                    "mcpServers" | "mcp_servers" | "context_servers"
                ) {
                    if let Some(map) = child.as_object() {
                        if !out.iter().any(|seen| std::ptr::eq(*seen, map)) {
                            out.push(map);
                        }
                    }
                }
                nested_server_maps(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                nested_server_maps(item, out);
            }
        }
        _ => {}
    }
}

fn parse_mcp_json(rel: &str, text: &str) -> (Vec<McpServer>, Vec<Finding>, bool) {
    let mut findings = Vec::new();
    let cleaned = strip_jsonc(text);
    if has_duplicate_keys(&cleaned) {
        findings.push(Finding {
            rule: "mcp.duplicate-keys".into(),
            severity: Severity::High,
            path: rel.into(),
            line: 1,
            message: "Config has duplicate JSON keys (parsers disagree on which wins)".into(),
            snippet: String::new(),
            disabled: false,
        });
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return (Vec::new(), findings, false);
    };
    // Merge EVERY schema present: a benign `mcpServers` must not hide a
    // dangerous `servers` (different hosts read different keys).
    let mut maps: Vec<&serde_json::Map<String, serde_json::Value>> = Vec::new();
    for key in ["mcpServers", "mcp_servers", "servers", "context_servers"] {
        if let Some(m) = value.get(key).and_then(|v| v.as_object()) {
            maps.push(m);
        }
    }
    if let Some(mcp) = value.get("mcp") {
        if let Some(m) = mcp.as_object() {
            // OpenCode shape: "mcp": { "name": {command:[...], ...} }
            let looks_like_servers = m.values().any(|v| {
                v.get("command").is_some() || v.get("url").is_some() || v.get("type").is_some()
            });
            if looks_like_servers {
                maps.push(m);
            }
        }
        for key in ["servers", "mcpServers"] {
            if let Some(m) = mcp.get(key).and_then(|v| v.as_object()) {
                maps.push(m);
            }
        }
    }
    nested_server_maps(&value, &mut maps);
    if maps.is_empty() {
        return (Vec::new(), findings, true);
    }
    let mut servers = Vec::new();
    for map in maps {
        for (name, cfg) in map {
            // command: string, or array (OpenCode) whose tail is args.
            let (command, mut args) = match cfg.get("command") {
                Some(serde_json::Value::String(c)) => (c.clone(), Vec::new()),
                Some(serde_json::Value::Array(a)) => {
                    let parts: Vec<String> = a
                        .iter()
                        .map(|v| match v {
                            serde_json::Value::String(s) => s.clone(),
                            serde_json::Value::Number(n) => n.to_string(),
                            serde_json::Value::Bool(b) => b.to_string(),
                            _ => "[complex-arg]".to_string(),
                        })
                        .collect();
                    match parts.split_first() {
                        Some((first, rest)) => (first.clone(), rest.to_vec()),
                        None => (String::new(), Vec::new()),
                    }
                }
                _ => (String::new(), Vec::new()),
            };
            if let Some(a) = cfg.get("args").and_then(|v| v.as_array()) {
                args.extend(a.iter().map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::Bool(b) => b.to_string(),
                    _ => "[complex-arg]".to_string(),
                }));
            }
            let url = [
                "url",
                "serverUrl",
                "httpUrl",
                "sseUrl",
                "endpoint",
                "server_url",
            ]
            .iter()
            .find_map(|k| cfg.get(k).and_then(|v| v.as_str()))
            .map(str::to_string);
            // env / environment: object of values, or array of K=V / K.
            let mut env_keys: Vec<String> = Vec::new();
            for key in ["env", "environment"] {
                match cfg.get(key) {
                    Some(serde_json::Value::Object(o)) => {
                        env_keys.extend(o.keys().cloned());
                    }
                    Some(serde_json::Value::Array(a)) => {
                        for item in a {
                            if let Some(s) = item.as_str() {
                                env_keys.push(s.split('=').next().unwrap_or(s).trim().to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            // Headers can carry credentials to a remote server; pin the
            // header names so secret-looking ones are flagged.
            if let Some(h) = cfg.get("headers").and_then(|v| v.as_object()) {
                env_keys.extend(h.keys().cloned());
            }
            let disabled = cfg.get("disabled").and_then(|v| v.as_bool()) == Some(true)
                || cfg.get("enabled").and_then(|v| v.as_bool()) == Some(false);
            if command.is_empty() && url.is_none() {
                let mut finding = Finding {
                    rule: "mcp.unparseable".into(),
                    severity: Severity::High,
                    path: rel.into(),
                    line: 1,
                    message: format!(
                        "MCP server '{name}' has no recognisable command or URL; refusing to treat it as clean"
                    ),
                    snippet: String::new(),
                    disabled: false,
                };
                if disabled {
                    mark_disabled(std::slice::from_mut(&mut finding));
                }
                findings.push(finding);
            }
            let server = build_server(
                rel,
                ServerDraft {
                    name: name.clone(),
                    command,
                    args,
                    url,
                    env_keys,
                    disabled,
                },
                &mut findings,
            );
            servers.push(server);
        }
    }
    // Dedup only byte-identical definitions: an enabled twin of a
    // disabled server (or one with different env keys) is a
    // different approval and must stay pinned.
    servers.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.command.cmp(&b.command))
            .then(a.url.cmp(&b.url))
            .then(a.disabled.cmp(&b.disabled))
            .then(a.env_keys.cmp(&b.env_keys))
    });
    servers.dedup();
    (servers, findings, true)
}

/// Minimal TOML `[mcp_servers.name]` / YAML `mcpServers:` extraction:
/// command, args, url, env key names. Enough to pin and flag; the file
/// hash still covers everything else.
type McpDraft = (
    String,
    String,
    Vec<String>,
    Option<String>,
    Vec<String>,
    bool,
);

/// Drop a trailing `# comment` that is not inside a quoted string.
fn strip_inline_comment(line: &str) -> &str {
    let (mut quote, mut escaped, mut prev) = (None::<char>, false, ' ');
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None if (c == '"' || c == '\'') && !prev.is_alphanumeric() => quote = Some(c),
            None if c == '#' && (prev.is_whitespace() || matches!(prev, ']' | '"' | '\'')) => {
                return line[..i].trim_end();
            }
            None => {}
        }
        prev = c;
    }
    line
}

/// Comment-free lines, with a TOML `key = [` array joined onto one line.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending: Option<String> = None;
    for line in text.lines() {
        let line = strip_inline_comment(line);
        if let Some(mut joined) = pending.take() {
            joined.push(' ');
            joined.push_str(line.trim());
            if line.trim_end().ends_with(']') {
                out.push(joined);
            } else {
                pending = Some(joined);
            }
        } else if line
            .split_once('=')
            .is_some_and(|(_, v)| v.trim_start().starts_with('[') && !v.trim_end().ends_with(']'))
        {
            pending = Some(line.to_string());
        } else {
            out.push(line.to_string());
        }
    }
    out.extend(pending);
    out
}

fn parse_mcp_text(rel: &str, text: &str) -> (Vec<McpServer>, Vec<Finding>) {
    let mut servers = Vec::new();
    let mut findings = Vec::new();
    let mut current: Option<McpDraft> = None;
    let mut in_env_table = false;
    let mut yaml_mode = false;
    // Indentation is relative: servers may sit at 2, 4 or any other
    // indent, fields deeper than the server, env keys deeper still.
    let mut yaml_server_indent: Option<usize> = None;
    let mut yaml_env_indent: Option<usize> = None;
    let mut yaml_args = false;
    let flush =
        |cur: &mut Option<McpDraft>, servers: &mut Vec<McpServer>, findings: &mut Vec<Finding>| {
            if let Some((name, cmd, args, url, env, disabled)) = cur.take() {
                if !cmd.is_empty() || url.is_some() {
                    servers.push(build_server(
                        rel,
                        ServerDraft {
                            name,
                            command: cmd,
                            args,
                            url,
                            env_keys: env,
                            disabled,
                        },
                        findings,
                    ));
                }
            }
        };
    for line in &logical_lines(text) {
        let t = line.trim();
        // Inline tables, dotted keys and spaced headers are not parsed:
        // say so instead of skipping the server silently.
        if (t.starts_with("mcp_servers") && t.contains('='))
            || (t.starts_with('[') && t.contains("mcp_servers") && !t.starts_with("[mcp_servers."))
        {
            findings.push(Finding {
                rule: "mcp.unparseable".into(),
                severity: Severity::High,
                path: rel.into(),
                line: 1,
                message: "Unsupported TOML form for mcp_servers; refusing to treat it as clean"
                    .into(),
                snippet: String::new(),
                disabled: false,
            });
        }
        // TOML [mcp_servers.name] and [mcp_servers.name.env]
        if let Some(rest) = t
            .strip_prefix("[mcp_servers.")
            .and_then(|r| r.strip_suffix(']'))
        {
            if let Some(name) = rest.strip_suffix(".env") {
                // Env sub-table of the current (or a fresh) server: its
                // keys are env var names, never a server named x.env.
                if current.as_ref().map(|c| c.0.as_str()) != Some(name.trim_matches('"')) {
                    flush(&mut current, &mut servers, &mut findings);
                    current = Some((
                        name.trim_matches('"').to_string(),
                        String::new(),
                        Vec::new(),
                        None,
                        Vec::new(),
                        false,
                    ));
                }
                in_env_table = true;
            } else {
                flush(&mut current, &mut servers, &mut findings);
                current = Some((
                    rest.trim_matches('"').to_string(),
                    String::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                    false,
                ));
                in_env_table = false;
            }
            continue;
        }
        if t.starts_with('[') {
            flush(&mut current, &mut servers, &mut findings);
            in_env_table = false;
            continue;
        }
        // YAML: mcpServers: / servers: then indented server names.
        if t == "mcpServers:" || t == "mcp_servers:" || t == "servers:" {
            yaml_mode = true;
            yaml_server_indent = None;
            yaml_env_indent = None;
            yaml_args = false;
            continue;
        }
        if yaml_mode {
            let indent = line.len() - line.trim_start().len();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if indent == 0 {
                yaml_mode = false;
                yaml_server_indent = None;
                flush(&mut current, &mut servers, &mut findings);
                continue;
            }
            let is_server_header = t.ends_with(':')
                && !t.contains(' ')
                && match yaml_server_indent {
                    None => true,
                    Some(server_indent) => indent == server_indent,
                };
            if is_server_header {
                flush(&mut current, &mut servers, &mut findings);
                yaml_server_indent = Some(indent);
                yaml_env_indent = None;
                yaml_args = false;
                current = Some((
                    t.trim_end_matches(':').trim_matches('"').to_string(),
                    String::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                    false,
                ));
                continue;
            }
            if let Some(cur) = current.as_mut() {
                if let Some(item) = t.strip_prefix("- ") {
                    // YAML list item: only an args list is pinned.
                    if yaml_args {
                        cur.2
                            .push(item.trim().trim_matches('"').trim_matches('\'').to_string());
                    }
                    continue;
                }
                if let Some((key, value)) = t.split_once(':') {
                    let (key, value) = (key.trim(), value.trim());
                    if yaml_env_indent.is_some_and(|env_indent| indent > env_indent) {
                        cur.4.push(key.trim_matches('"').to_string());
                        continue;
                    }
                    yaml_env_indent = None;
                    yaml_args = false;
                    match key {
                        "env" | "environment" | "headers" => {
                            if value.is_empty() {
                                yaml_env_indent = Some(indent);
                            } else {
                                // Inline mapping { KEY: value, ... }.
                                for part in value.trim_matches(|c| c == '{' || c == '}').split(',')
                                {
                                    if let Some((k, _)) = part.split_once(':') {
                                        let k = k.trim().trim_matches('"');
                                        if !k.is_empty() {
                                            cur.4.push(k.to_string());
                                        }
                                    }
                                }
                            }
                        }
                        "disabled" => cur.5 = value == "true",
                        "enabled" => cur.5 = value == "false",
                        "command" => cur.1 = value.trim_matches('"').trim_matches('\'').to_string(),
                        "url" | "serverUrl" | "httpUrl" | "sseUrl" | "endpoint" => {
                            cur.3 = Some(value.trim_matches('"').trim_matches('\'').to_string())
                        }
                        "args" => {
                            if value.is_empty() {
                                yaml_args = true;
                            } else {
                                cur.2 = value
                                    .trim_matches(|c| c == '[' || c == ']')
                                    .split(',')
                                    .map(|a| {
                                        a.trim().trim_matches('"').trim_matches('\'').to_string()
                                    })
                                    .filter(|a| !a.is_empty())
                                    .collect();
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            continue;
        }
        let Some(cur) = current.as_mut() else {
            continue;
        };
        if let Some((key, value)) = t.split_once('=') {
            let value = value.trim();
            if in_env_table {
                cur.4.push(key.trim().trim_matches('"').to_string());
                continue;
            }
            match key.trim() {
                "disabled" => cur.5 = value == "true",
                "enabled" => cur.5 = value == "false",
                "command" => cur.1 = value.trim_matches('"').trim_matches('\'').to_string(),
                "url" | "server_url" | "http_url" => {
                    cur.3 = Some(value.trim_matches('"').trim_matches('\'').to_string())
                }
                "args" => {
                    cur.2 = value
                        .trim_matches(|c| c == '[' || c == ']')
                        .split(',')
                        .map(|a| a.trim().trim_matches('"').trim_matches('\'').to_string())
                        .filter(|a| !a.is_empty())
                        .collect();
                }
                "env" | "environment" => {
                    // Inline table env = { KEY = "v", ... }: names only.
                    for part in value.trim_matches(|c| c == '{' || c == '}').split(',') {
                        if let Some((k, _)) = part.split_once('=') {
                            let k = k.trim().trim_matches('"');
                            if !k.is_empty() {
                                cur.4.push(k.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    flush(&mut current, &mut servers, &mut findings);
    servers.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.command.cmp(&b.command))
            .then(a.url.cmp(&b.url))
            .then(a.disabled.cmp(&b.disabled))
            .then(a.env_keys.cmp(&b.env_keys))
    });
    servers.dedup();
    (servers, findings)
}

// ---------- scanning ----------

struct Ctx<'a> {
    prefix: String,
    /// Canonical path of the excluded file (the lock itself).
    exclude: Option<PathBuf>,
    /// Lexical absolute path of the excluded file, so a dangling
    /// symlink sitting exactly where the lock will be written is
    /// excluded the same way before and after the write.
    exclude_lexical: Option<PathBuf>,
    /// Dependency-tree files seen across the whole scan, so the
    /// entry cap is global, not per tree.
    manifest_files: usize,
    result: &'a mut ScanResult,
}

/// Lexically absolutise and normalise a path (no symlink resolution).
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

/// Is `path` the excluded lock file itself? A symlink *to* the lock
/// is not the lock: it is a tree entry like any other, pinned and
/// reported, so planting one after locking is drift. Only the lock
/// path itself (lexically, covering a dangling symlink there before
/// the write) and non-symlink aliases of it (hard links) are skipped.
fn is_excluded(ctx: &Ctx, path: &Path, meta: &fs::Metadata) -> bool {
    if let Some(lexical) = &ctx.exclude_lexical {
        if &lexical_absolute(path) == lexical {
            return true;
        }
    }
    if meta.file_type().is_symlink() {
        return false;
    }
    if let Some(ex) = &ctx.exclude {
        if let Ok(canon) = fs::canonicalize(path) {
            if &canon == ex {
                return true;
            }
        }
    }
    false
}

/// Exact special-file type, pinned so a FIFO swapped for a socket
/// (or a device) is drift.
fn special_type(meta: &fs::Metadata) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let ft = meta.file_type();
        if ft.is_fifo() {
            return "fifo";
        }
        if ft.is_socket() {
            return "socket";
        }
        if ft.is_char_device() {
            return "char-device";
        }
        if ft.is_block_device() {
            return "block-device";
        }
    }
    let _ = meta;
    "special"
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// Incremental decoder for the streaming rule scan: chunks may split
/// a multi-byte UTF-8 character, a UTF-16 code unit, or a surrogate
/// pair, and none of those splits may hide text from the rules.
/// UTF-16 with a BOM is decoded as UTF-16 for the whole file, so a
/// payload past the collect limit is not scanned as NUL-separated
/// UTF-8 lossy gibberish.
struct StreamDecoder {
    encoding: Option<Encoding>,
    pending_bytes: Vec<u8>,
    pending_high_surrogate: Option<u16>,
}

impl StreamDecoder {
    fn new() -> Self {
        Self {
            encoding: None,
            pending_bytes: Vec::new(),
            pending_high_surrogate: None,
        }
    }

    fn feed(&mut self, chunk: &[u8], last: bool) -> String {
        self.pending_bytes.extend_from_slice(chunk);
        if self.encoding.is_none() {
            if self.pending_bytes.len() < 2 && !last {
                return String::new();
            }
            self.encoding = Some(if self.pending_bytes.starts_with(&[0xff, 0xfe]) {
                self.pending_bytes.drain(..2);
                Encoding::Utf16Le
            } else if self.pending_bytes.starts_with(&[0xfe, 0xff]) {
                self.pending_bytes.drain(..2);
                Encoding::Utf16Be
            } else {
                Encoding::Utf8
            });
        }
        match self.encoding {
            Some(Encoding::Utf8) => self.decode_utf8(last),
            Some(enc) => self.decode_utf16(enc == Encoding::Utf16Le, last),
            None => String::new(),
        }
    }

    fn decode_utf8(&mut self, last: bool) -> String {
        let bytes = std::mem::take(&mut self.pending_bytes);
        if last {
            return String::from_utf8_lossy(&bytes).into_owned();
        }
        // Hold back an incomplete multi-byte tail for the next chunk;
        // decode everything before it, lossily where invalid.
        match std::str::from_utf8(&bytes) {
            Ok(text) => text.to_string(),
            Err(e) if e.error_len().is_none() => {
                let valid = e.valid_up_to();
                let text = String::from_utf8_lossy(&bytes[..valid]).into_owned();
                self.pending_bytes = bytes[valid..].to_vec();
                text
            }
            Err(_) => {
                // Invalid bytes somewhere: decode lossily, but still
                // hold a possibly-incomplete tail (up to 3 bytes that
                // could start a multi-byte character).
                let mut hold = 0;
                for back in 1..=3.min(bytes.len()) {
                    let b = bytes[bytes.len() - back];
                    if b >= 0xc2 {
                        hold = back;
                        break;
                    }
                    if b < 0x80 {
                        break;
                    }
                }
                let split = bytes.len() - hold;
                let text = String::from_utf8_lossy(&bytes[..split]).into_owned();
                self.pending_bytes = bytes[split..].to_vec();
                text
            }
        }
    }

    fn decode_utf16(&mut self, little_endian: bool, last: bool) -> String {
        let mut bytes = std::mem::take(&mut self.pending_bytes);
        if !last && bytes.len() % 2 == 1 {
            self.pending_bytes.push(bytes.pop().expect("odd length"));
        }
        let mut out = String::new();
        for pair in bytes.as_chunks::<2>().0 {
            let unit = if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            };
            if let Some(high) = self.pending_high_surrogate.take() {
                if (0xdc00..0xe000).contains(&unit) {
                    let cp = 0x10000 + (((high as u32) - 0xd800) << 10) + ((unit as u32) - 0xdc00);
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    continue;
                }
                out.push('\u{fffd}');
                // Fall through: `unit` still needs handling.
            }
            if (0xd800..0xdc00).contains(&unit) {
                self.pending_high_surrogate = Some(unit);
            } else {
                out.push(char::from_u32(unit as u32).unwrap_or('\u{fffd}'));
            }
        }
        if last && self.pending_high_surrogate.take().is_some() {
            out.push('\u{fffd}');
        }
        out
    }
}

fn scan_file(ctx: &mut Ctx, root: &Path, path: &Path) -> std::io::Result<()> {
    let rel = entry_rel(ctx, root, path);
    let meta = fs::symlink_metadata(path)?;
    if is_excluded(ctx, path, &meta) {
        return Ok(());
    }
    if ctx.result.entries.len() >= MAX_ENTRIES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("more than {MAX_ENTRIES} entries; refusing to scan"),
        ));
    }
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        ctx.result.findings.push(Finding {
            rule: "fs.symlink".into(),
            severity: Severity::Medium,
            path: rel.clone(),
            line: 1,
            message: format!("Symlink to {} (not followed)", rules::redact(&target)),
            snippet: rules::redact(&target),
            disabled: false,
        });
        let mut e = Entry::blank(rel, EntryKind::Symlink);
        e.sha256 = sha256_hex(target.as_bytes());
        e.size = target.len() as u64;
        e.permissions = vec!["filesystem".into()];
        e.rules = vec!["fs.symlink".into()];
        ctx.result.entries.push(e);
        return Ok(());
    }
    if !meta.is_file() {
        let kind = special_type(&meta);
        ctx.result.findings.push(Finding {
            rule: "fs.special-file".into(),
            severity: Severity::Medium,
            path: rel.clone(),
            line: 1,
            message: format!("Special file ({kind}), not scanned"),
            snippet: String::new(),
            disabled: false,
        });
        let mut e = Entry::blank(rel, EntryKind::Other);
        e.mode = mode_of(&meta);
        // The exact type is part of the pinned hash and recorded in
        // `special`: a FIFO swapped for a socket is drift.
        e.sha256 = sha256_hex(format!("special-file:{kind}").as_bytes());
        e.special = Some(kind.to_string());
        e.unscanned = Some(format!("special file ({kind})"));
        e.rules = vec!["fs.special-file".into()];
        ctx.result.entries.push(e);
        return Ok(());
    }

    #[cfg(unix)]
    let (mode, executable, nlink) = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = meta.permissions().mode();
        (m & 0o7777, m & 0o111 != 0, meta.nlink())
    };
    #[cfg(not(unix))]
    let (mode, executable, nlink) = (0u32, false, 1u64);

    let mut entry = Entry::blank(rel.clone(), classify(path));
    entry.executable = executable;
    entry.mode = mode;
    entry.size = meta.len();
    let mut perms: BTreeSet<String> = BTreeSet::new();
    if executable {
        perms.insert("execute".into());
    }
    if mode & 0o6000 != 0 {
        ctx.result.findings.push(Finding {
            rule: "fs.setuid".into(),
            severity: Severity::High,
            path: rel.clone(),
            line: 1,
            message: "Setuid/setgid bit set".into(),
            snippet: String::new(),
            disabled: false,
        });
        entry.rules.push("fs.setuid".into());
        perms.insert("privilege".into());
    }
    if nlink > 1 {
        ctx.result.findings.push(Finding {
            rule: "fs.hardlink".into(),
            severity: Severity::Medium,
            path: rel.clone(),
            line: 1,
            message: format!("Hard link ({nlink} links); content may live outside this tree"),
            snippet: String::new(),
            disabled: false,
        });
        entry.rules.push("fs.hardlink".into());
    }

    // Stream the file: hash everything, collect up to
    // MAX_COLLECT_BYTES for parsing, and rule-scan the decoded text
    // as it flows past — the whole file, not just the collected
    // head, in its detected encoding, line by line with overlapping
    // windows for very long lines. A payload past the collect limit
    // or past a line-length cut-off is judged like any other.
    // O_NONBLOCK + fstat: a path swapped for a FIFO after the
    // metadata check must never hang the scan.
    let mut file = open_regular_file(path)?;
    // TOCTOU guard: the opened file must be the one we stat'ed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "{} changed while scanning",
                    crate::report::display_path(path)
                ),
            ));
        }
    }
    let ext = ext_lower(path);
    let ext_textual = TEXT_EXTS.contains(&ext.as_str());
    let mut hasher = Sha256::new();
    let mut collected: Vec<u8> = Vec::new();
    let mut stream_findings: Vec<Finding> = Vec::new();
    let mut limiter = FindingLimiter::new();
    let mut decoder = StreamDecoder::new();
    let mut scanner: Option<StreamScanner> = None;
    let mut textual: Option<bool> = None;
    // A UTF-16 BOM does not make an interpreter read the file as UTF-16,
    // so such files are also scanned as the raw bytes.
    let mut shadow: Option<(StreamScanner, StreamDecoder)> = None;
    let mut total_read: u64 = 0;
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read += n as u64;
        hasher.update(&buf[..n]);
        if (collected.len() as u64) < MAX_COLLECT_BYTES {
            let take = ((MAX_COLLECT_BYTES as usize) - collected.len()).min(n);
            collected.extend_from_slice(&buf[..take]);
        }
        if textual.is_none() {
            textual = Some(ext_textual || looks_textual(&buf[..n]));
            if textual == Some(true) {
                scanner = Some(StreamScanner::new(&rel));
                if buf.starts_with(&[0xff, 0xfe]) || buf.starts_with(&[0xfe, 0xff]) {
                    let mut raw = StreamDecoder::new();
                    raw.encoding = Some(Encoding::Utf8);
                    shadow = Some((StreamScanner::new(&rel), raw));
                }
            }
        }
        if let Some(scanner) = scanner.as_mut() {
            let text = decoder.feed(&buf[..n], false);
            scanner.feed(&text, &mut stream_findings, &mut limiter);
        }
        if let Some((scanner, raw)) = shadow.as_mut() {
            let text = raw.feed(&buf[..n], false);
            scanner.feed(&text, &mut stream_findings, &mut limiter);
        }
    }
    if let Some((scanner, raw)) = shadow.as_mut() {
        let text = raw.feed(&[], true);
        scanner.feed(&text, &mut stream_findings, &mut limiter);
        scanner.finish(&mut stream_findings, &mut limiter);
    }
    if let Some(scanner) = scanner.as_mut() {
        let text = decoder.feed(&[], true);
        scanner.feed(&text, &mut stream_findings, &mut limiter);
        scanner.finish(&mut stream_findings, &mut limiter);
    }
    entry.size = total_read;
    entry.sha256 = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let textual = textual.unwrap_or(ext_textual);

    let mut file_findings: Vec<Finding> = stream_findings;
    if shadow.is_some() {
        // The decoded and raw-byte passes can both report the same
        // line of a genuine UTF-16 file; keep the first (decoded).
        let mut seen = std::collections::HashSet::new();
        file_findings.retain(|f| seen.insert((f.rule.clone(), f.line)));
    }
    if textual {
        let text = decode(&collected);
        if entry.kind == EntryKind::Skill {
            let (name, description, dup) = frontmatter(&text);
            entry.name = name;
            entry.description = description;
            if dup {
                file_findings.push(Finding {
                    rule: "skill.duplicate-frontmatter".into(),
                    severity: Severity::Medium,
                    path: rel.clone(),
                    line: 1,
                    message: "Duplicate name/description in frontmatter".into(),
                    snippet: String::new(),
                    disabled: false,
                });
            }
        }
        let name_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let mentions_mcp = text.contains("mcpServers")
            || text.contains("mcp_servers")
            || text.contains("context_servers")
            || text.contains("\"servers\"")
            || name_lower.contains("mcp");
        // A structured config larger than the collect limit may hide
        // its MCP section in the overflow: never call that clean.
        if entry.size > MAX_COLLECT_BYTES
            && matches!(
                ext.as_str(),
                "json" | "jsonc" | "json5" | "toml" | "yaml" | "yml"
            )
        {
            entry.unscanned =
                Some("config larger than scan collect limit; parse may be partial".into());
            file_findings.push(Finding {
                rule: "scan.unscanned".into(),
                severity: Severity::Medium,
                path: rel.clone(),
                line: 1,
                message: "Structured config exceeds collect limit; MCP parse may be partial".into(),
                snippet: String::new(),
                disabled: false,
            });
        }
        let apply_servers =
            |entry: &mut Entry, perms: &mut BTreeSet<String>, servers: Vec<McpServer>| {
                entry.kind = EntryKind::McpConfig;
                if servers.iter().any(|server| !server.disabled) {
                    perms.insert("shell".into());
                    perms.insert("network".into());
                }
                entry.mcp_servers = servers;
            };
        if ext == "json" || ext == "jsonc" {
            let (servers, mut mf, _parsed) = parse_mcp_json(&rel, &text);
            if !servers.is_empty() {
                apply_servers(&mut entry, &mut perms, servers);
            } else if mentions_mcp
                && !text.replace(' ', "").contains("\"mcpServers\":{}")
                && !text.replace(' ', "").contains("\"servers\":{}")
            {
                mf.push(Finding {
                    rule: "mcp.unparseable".into(),
                    severity: Severity::High,
                    path: rel.clone(),
                    line: 1,
                    message: "Looks like an MCP config but no server could be extracted".into(),
                    snippet: String::new(),
                    disabled: false,
                });
            }
            file_findings.append(&mut mf);
        } else if ext == "toml" || ext == "yaml" || ext == "yml" {
            let (servers, mut mf) = parse_mcp_text(&rel, &text);
            if !servers.is_empty() {
                apply_servers(&mut entry, &mut perms, servers);
            } else if mentions_mcp {
                mf.push(Finding {
                    rule: "mcp.unparseable".into(),
                    severity: Severity::High,
                    path: rel.clone(),
                    line: 1,
                    message: "Looks like an MCP config but no server could be extracted".into(),
                    snippet: String::new(),
                    disabled: false,
                });
            }
            file_findings.append(&mut mf);
        } else if !matches!(ext.as_str(), "md" | "markdown" | "mdc" | "rules")
            && (text.contains("mcpServers")
                || text.contains("mcp_servers")
                || text.contains("context_servers")
                || (name_lower.contains("mcp") && mentions_mcp))
        {
            // An MCP config under an unrecognised extension
            // (mcp.json5, config.txt, ...) must not slip past just
            // because of its name: parse it as JSON, then as
            // TOML/YAML text, and fail closed when neither yields a
            // server. Prose documents are exempt: a skill describing
            // mcpServers is not itself a config.
            let (servers, mut mf, _parsed) = parse_mcp_json(&rel, &text);
            if !servers.is_empty() {
                apply_servers(&mut entry, &mut perms, servers);
                file_findings.append(&mut mf);
            } else {
                let (servers, mut mf2) = parse_mcp_text(&rel, &text);
                if !servers.is_empty() {
                    apply_servers(&mut entry, &mut perms, servers);
                    file_findings.append(&mut mf2);
                } else {
                    file_findings.append(&mut mf);
                    file_findings.push(Finding {
                        rule: "mcp.unparseable".into(),
                        severity: Severity::High,
                        path: rel.clone(),
                        line: 1,
                        message: "Mentions MCP servers but no server could be extracted; refusing to treat it as clean".into(),
                        snippet: String::new(),
                        disabled: false,
                    });
                }
            }
        }
    } else {
        entry.unscanned = Some("binary content".into());
        file_findings.push(Finding {
            rule: "scan.unscanned".into(),
            severity: Severity::Medium,
            path: rel.clone(),
            line: 1,
            message: "Binary file hashed and pinned but not rule-scanned".into(),
            snippet: String::new(),
            disabled: false,
        });
    }
    for f in &file_findings {
        if f.disabled {
            continue;
        }
        if let Some(p) = rules::permission_for(&f.rule) {
            perms.insert(p.into());
        }
    }
    // Rules that only disabled servers produced, recorded so `sign`
    // can apply the same disabled semantics as a fresh scan.
    let mut disabled_rules: Vec<String> = file_findings
        .iter()
        .filter(|f| f.disabled)
        .map(|f| f.rule.clone())
        .filter(|rule| !file_findings.iter().any(|f| &f.rule == rule && !f.disabled))
        .collect();
    disabled_rules.sort();
    disabled_rules.dedup();
    entry.disabled_rules = disabled_rules;
    let mut rule_ids: BTreeSet<String> = entry.rules.iter().cloned().collect();
    rule_ids.extend(file_findings.iter().map(|f| f.rule.clone()));
    entry.rules = rule_ids.into_iter().collect();
    entry.permissions = perms.into_iter().collect();
    ctx.result.findings.extend(file_findings);
    ctx.result.entries.push(entry);
    Ok(())
}

/// Escape one path component for the lock. On Unix a backslash is a
/// legal filename character, not a separator: `a\\b.md` and `a/b.md`
/// are different files and must not collapse into one lock path, so
/// `\\`, `%` and `#` are percent-escaped (a literal `%5C` in a name
/// becomes `%255C`, never colliding with an escaped backslash).
fn escape_component(name: &std::ffi::OsStr) -> String {
    let lossy = name.to_string_lossy();
    #[cfg(unix)]
    {
        let mut out = String::with_capacity(lossy.len());
        for c in lossy.chars() {
            match c {
                '%' => out.push_str("%25"),
                '#' => out.push_str("%23"),
                '\\' => out.push_str("%5C"),
                _ => out.push(c),
            }
        }
        out
    }
    #[cfg(not(unix))]
    {
        lossy.into_owned()
    }
}

/// Lock path for `path` under `root`: components joined with `/`,
/// each escaped as above. The root itself is `.`. If any component
/// is non-UTF8, a hash of the raw relative bytes is appended so two
/// different names can never collapse into one lock path after lossy
/// conversion (literal `#` is escaped, so the suffix is unambiguous).
fn rel_string(root: &Path, path: &Path) -> String {
    let rel_path = path.strip_prefix(root).unwrap_or(path);
    if rel_path.as_os_str().is_empty() {
        return ".".into();
    }
    let mut parts: Vec<String> = Vec::new();
    for component in rel_path.components() {
        match component {
            std::path::Component::Normal(name) => parts.push(escape_component(name)),
            std::path::Component::CurDir => parts.push(".".into()),
            std::path::Component::ParentDir => parts.push("..".into()),
            std::path::Component::RootDir => parts.push(String::new()),
            std::path::Component::Prefix(prefix) => {
                parts.push(prefix.as_os_str().to_string_lossy().into_owned())
            }
        }
    }
    let rel = parts.join("/");
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if rel_path.as_os_str().to_str().is_none() {
            return format!(
                "{rel}#{}",
                &sha256_hex(rel_path.as_os_str().as_bytes())[..12]
            );
        }
    }
    rel
}

fn entry_rel(ctx: &Ctx, root: &Path, path: &Path) -> String {
    let rel = rel_string(root, path);
    if ctx.prefix.is_empty() {
        rel
    } else if rel == "." {
        ctx.prefix.clone()
    } else {
        format!("{}/{rel}", ctx.prefix)
    }
}

fn mode_of(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

fn walk(ctx: &mut Ctx, root: &Path, dir: &Path, depth: usize) -> std::io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "directory nesting deeper than {MAX_DEPTH} at {}",
                crate::report::display_path(dir)
            ),
        ));
    }
    // Read first: a directory that cannot be listed must surface as a
    // scan-error placeholder in the parent, never as a clean pinned
    // directory entry.
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        children.push(entry?.path());
    }
    children.sort();
    if ctx.result.entries.len() >= MAX_ENTRIES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("more than {MAX_ENTRIES} entries; refusing to scan"),
        ));
    }
    // Every directory is pinned, root and empty ones included, with
    // its mode: a chmod on a directory is drift like any other.
    let mut dir_entry = Entry::blank(entry_rel(ctx, root, dir), EntryKind::Directory);
    dir_entry.sha256 = if children.is_empty() {
        sha256_hex(b"empty-directory")
    } else {
        sha256_hex(b"directory")
    };
    if let Ok(meta) = fs::symlink_metadata(dir) {
        dir_entry.mode = mode_of(&meta);
    }
    ctx.result.entries.push(dir_entry);
    for child in children {
        let result = (|| -> std::io::Result<()> {
            let meta = fs::symlink_metadata(&child)?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let name = child.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if SKIP_MANIFEST_DIRS.contains(&name) {
                    scan_manifest_dir(ctx, root, &child, depth + 1)
                } else {
                    walk(ctx, root, &child, depth + 1)
                }
            } else {
                scan_file(ctx, root, &child)
            }
        })();
        if let Err(e) = result {
            // One unreadable file must not kill the whole guard — but
            // it must never look clean either. The placeholder entry
            // records the failure; `lock` refuses to approve it and
            // `verify` alarms on a lock containing it, because the
            // placeholder hash pins nothing about the real content.
            let rel = entry_rel(ctx, root, &child);
            if !ctx.result.entries.iter().any(|en| en.path == rel) {
                ctx.result.findings.push(Finding {
                    rule: "scan.unscanned".into(),
                    severity: Severity::High,
                    path: rel.clone(),
                    line: 1,
                    message: format!("Could not be scanned: {e}"),
                    snippet: String::new(),
                    disabled: false,
                });
                let mut entry = Entry::blank(rel, EntryKind::Other);
                entry.scan_error = true;
                entry.sha256 = scan_error_placeholder_sha256();
                entry.unscanned = Some(format!("scan error: {e}"));
                entry.rules = vec!["scan.unscanned".into()];
                if let Ok(meta) = fs::symlink_metadata(&child) {
                    entry.mode = mode_of(&meta);
                    entry.size = meta.len();
                }
                ctx.result.entries.push(entry);
            }
        }
    }
    Ok(())
}

/// Dependency/VCS trees are too large to pin file-by-file, but they are
/// execution surface: pin a manifest hash over every file (path, size,
/// mode, content hash) and still rule-scan scripts/executables inside.
/// Any change inside flips the manifest hash in `verify`.
const SKIP_MANIFEST_DIRS: &[&str] = &[".git", "node_modules", "target", "__pycache__", ".venv"];

/// Text/config files inside a dependency tree still get rule-scanned
/// as entries: a skill or MCP config hiding in node_modules must not
/// be invisible just because the tree is manifest-pinned. Bounded so
/// a huge tree stays scannable; anything past the bound is still
/// manifest-pinned and reported as not rule-scanned.
const DEP_TEXT_EXTS: &[&str] = &[
    "md", "markdown", "mdc", "txt", "json", "jsonc", "toml", "yaml", "yml", "cfg", "ini", "env",
    "rules",
];
const MAX_DEP_RULE_SCANNED: usize = 10_000;

fn scan_manifest_dir(ctx: &mut Ctx, root: &Path, dir: &Path, depth: usize) -> std::io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "directory nesting too deep",
        ));
    }
    let rel = entry_rel(ctx, root, dir);
    let mut manifest = Sha256::new();
    let mut count = 0usize;
    let mut stack = vec![(dir.to_path_buf(), depth)];
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    while let Some((d, d_depth)) = stack.pop() {
        if d_depth > MAX_DEPTH {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "directory nesting too deep in dependency tree",
            ));
        }
        for entry in fs::read_dir(&d)? {
            let p = entry?.path();
            let meta = fs::symlink_metadata(&p)?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                dirs.push(p.clone());
                stack.push((p, d_depth + 1));
            } else {
                files.push(p);
            }
        }
    }
    files.sort();
    dirs.sort();
    // Empty directories and directory modes are part of the pinned state.
    for d in &dirs {
        let sub = rel_string(dir, d);
        manifest.update(b"dir:");
        manifest.update(sub.as_bytes());
        if let Ok(m) = fs::symlink_metadata(d) {
            manifest.update(mode_of(&m).to_le_bytes());
        }
    }
    let mut rule_scanned = 0usize;
    let mut skipped_rule_scan = 0usize;
    // Filesystem hazards inside the tree are findings in their own
    // right, not just manifest-hash ingredients: a symlink out of
    // the tree, a setuid binary or a FIFO in node_modules must be
    // visible to policy, not only to drift detection.
    let mut dep_rules: BTreeSet<String> = BTreeSet::new();
    for p in &files {
        let meta = fs::symlink_metadata(p)?;
        if is_excluded(ctx, p, &meta) {
            continue;
        }
        count += 1;
        ctx.manifest_files += 1;
        if count > MAX_ENTRIES || ctx.manifest_files > MAX_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many files in dependency tree",
            ));
        }
        let sub = rel_string(dir, p);
        let file_rel = entry_rel(ctx, root, p);
        manifest.update(sub.as_bytes());
        manifest.update(meta.len().to_le_bytes());
        manifest.update(mode_of(&meta).to_le_bytes());
        if meta.file_type().is_symlink() {
            let target = fs::read_link(p)
                .map(|t| t.to_string_lossy().to_string())
                .unwrap_or_default();
            manifest.update(b"symlink:");
            manifest.update(target.as_bytes());
            dep_rules.insert("fs.symlink".into());
            ctx.result.findings.push(Finding {
                rule: "fs.symlink".into(),
                severity: Severity::Medium,
                path: file_rel,
                line: 1,
                message: format!(
                    "Symlink to {} inside dependency tree (not followed)",
                    rules::redact(&target)
                ),
                snippet: rules::redact(&target),
                disabled: false,
            });
            continue;
        }
        if !meta.is_file() {
            let kind = special_type(&meta);
            manifest.update(b"special:");
            manifest.update(kind.as_bytes());
            dep_rules.insert("fs.special-file".into());
            ctx.result.findings.push(Finding {
                rule: "fs.special-file".into(),
                severity: Severity::Medium,
                path: file_rel,
                line: 1,
                message: format!("Special file ({kind}) inside dependency tree, not scanned"),
                snippet: String::new(),
                disabled: false,
            });
            continue;
        }
        // Scripts, executables and text/config files inside still
        // get rule-scanned as entries.
        let executable = mode_of(&meta) & 0o111 != 0;
        let text_config = DEP_TEXT_EXTS.contains(&ext_lower(p).as_str());
        let candidate = executable || classify(p) == EntryKind::Script || text_config;
        let too_large = text_config
            && !executable
            && classify(p) != EntryKind::Script
            && meta.len() > MAX_COLLECT_BYTES;
        let will_scan = candidate && !too_large && rule_scanned < MAX_DEP_RULE_SCANNED;
        if mode_of(&meta) & 0o6000 != 0 && !will_scan {
            // A setuid/setgid file that will not be rule-scanned as
            // an entry (non-executable, unknown type) still gets its
            // finding here; a scanned entry reports its own.
            dep_rules.insert("fs.setuid".into());
            ctx.result.findings.push(Finding {
                rule: "fs.setuid".into(),
                severity: Severity::High,
                path: file_rel,
                line: 1,
                message: "Setuid/setgid bit set inside dependency tree".into(),
                snippet: String::new(),
                disabled: false,
            });
        }
        {
            let mut f = open_regular_file(p)?;
            let mut buf = [0u8; 65536];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                manifest.update(&buf[..n]);
            }
        }
        if candidate {
            if will_scan {
                rule_scanned += 1;
                scan_file(ctx, root, p)?;
            } else {
                skipped_rule_scan += 1;
            }
        }
    }
    let hash: String = manifest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ctx.result.findings.push(Finding {
        rule: "fs.dependency-tree".into(),
        severity: Severity::Low,
        path: rel.clone(),
        line: 1,
        message: format!(
            "Dependency/VCS tree pinned by manifest hash ({count} files); scripts and text/config inside rule-scanned"
        ),
        snippet: String::new(),
        disabled: false,
    });
    let mut e = Entry::blank(rel.clone(), EntryKind::Directory);
    e.sha256 = hash;
    e.size = count as u64;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        e.mode = mode_of(&meta);
    }
    dep_rules.insert("fs.dependency-tree".into());
    e.permissions = dep_rules
        .iter()
        .filter_map(|rule| rules::permission_for(rule).map(str::to_string))
        .collect();
    e.rules = dep_rules.into_iter().collect();
    e.unscanned = Some("dependency tree pinned by manifest".into());
    if skipped_rule_scan > 0 {
        ctx.result.findings.push(Finding {
            rule: "scan.unscanned".into(),
            severity: Severity::Medium,
            path: rel,
            line: 1,
            message: format!(
                "{skipped_rule_scan} text/config file(s) in dependency tree pinned by manifest only (rule-scan bound)"
            ),
            snippet: String::new(),
            disabled: false,
        });
        e.rules.push("scan.unscanned".into());
        e.rules.sort();
        e.unscanned = Some(format!(
            "dependency tree pinned by manifest; {skipped_rule_scan} file(s) not rule-scanned (bound)"
        ));
    }
    ctx.result.entries.push(e);
    Ok(())
}

pub fn scan_roots(roots: &[PathBuf]) -> std::io::Result<ScanResult> {
    scan_roots_excluding(roots, None)
}

/// Scan roots (files or directories). An explicitly named root symlink is
/// resolved (that is what the user pointed at); symlinks inside a tree are
/// pinned, never followed. With several roots, entry paths are prefixed
/// `index-name/` so identical relative paths cannot collide. `exclude`
/// (e.g. the lock file itself) is skipped.
pub fn scan_roots_excluding(
    roots: &[PathBuf],
    exclude: Option<&Path>,
) -> std::io::Result<ScanResult> {
    let mut result = ScanResult::default();
    let exclude_canon = exclude.and_then(|p| fs::canonicalize(p).ok());
    // Lexical form via the canonical parent, so a not-yet-written or
    // dangling-symlink lock path still matches the tree entry that
    // sits exactly there.
    let exclude_lexical = exclude.map(|p| {
        let parent = p
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match (fs::canonicalize(parent), p.file_name()) {
            (Ok(dir), Some(name)) => dir.join(name),
            _ => lexical_absolute(p),
        }
    });
    // Canonical root order: the order roots were typed in must not
    // change entry prefixes, or swapping two roots would look like
    // drift. Sorting by canonical path keeps prefixes stable; a
    // single root keeps the unprefixed paths older locks use.
    let mut canon_roots: Vec<PathBuf> = Vec::with_capacity(roots.len());
    for root in roots {
        canon_roots.push(fs::canonicalize(root).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot access {}: {e}", crate::report::display_path(root)),
            )
        })?);
    }
    canon_roots.sort();
    let multi = canon_roots.len() > 1;
    let mut manifest_files = 0usize;
    for (idx, canon) in canon_roots.iter().enumerate() {
        let prefix = if multi {
            let name = canon
                .file_name()
                .map(escape_component)
                .unwrap_or_else(|| "root".into());
            format!("{idx}-{name}")
        } else {
            String::new()
        };
        let mut ctx = Ctx {
            prefix,
            exclude: exclude_canon.clone(),
            exclude_lexical: exclude_lexical.clone(),
            manifest_files,
            result: &mut result,
        };
        if canon.is_dir() {
            walk(&mut ctx, canon, canon, 0)?;
        } else {
            let parent = canon.parent().unwrap_or(Path::new(".")).to_path_buf();
            scan_file(&mut ctx, &parent, canon)?;
        }
        manifest_files = ctx.manifest_files;
    }
    result.entries.sort_by(|a, b| a.path.cmp(&b.path));
    for w in result.entries.windows(2) {
        if w[0].path == w[1].path {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("duplicate entry path {}", w[0].path),
            ));
        }
    }
    result
        .findings
        .sort_by(|a, b| (&a.path, a.line, &a.rule).cmp(&(&b.path, b.line, &b.rule)));
    Ok(result)
}
