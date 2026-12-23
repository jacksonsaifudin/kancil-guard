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

use rules::{scan_line_limited, scan_text, Finding, FindingLimiter, Severity};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        self.sha256 == scan_error_placeholder_sha256()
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
            format!("{} is not a regular file", path.display()),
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
                            if let Some(c) =
                                u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                            {
                                s.push(c);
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
        if u.to_ascii_lowercase().starts_with("http://") {
            push(
                "mcp.plain-http",
                Severity::Medium,
                format!("MCP server '{name}' uses plain HTTP"),
            );
        }
    }
    for key in env_keys {
        let k = key.to_ascii_uppercase();
        if SECRET_ENV_HINTS.iter().any(|h| k.contains(h)) {
            push(
                "mcp.secret-env",
                Severity::Low,
                format!("MCP server '{name}' receives secret env var {key}"),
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
        return v.chars().next().is_some_and(|c| c.is_ascii_digit());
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

fn unpinned_runner(command: &str, args: &[String]) -> Option<String> {
    // Unwrap shells / env / corepack / volta so
    // `sh -c "npx -y pkg"` cannot hide the runner.
    let cmd_base = Path::new(command)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(command)
        .to_ascii_lowercase();
    let cmd_base = cmd_base
        .strip_suffix(".cmd")
        .or_else(|| cmd_base.strip_suffix(".exe"))
        .unwrap_or(&cmd_base)
        .to_string();
    match cmd_base.as_str() {
        "sh" | "bash" | "zsh" | "dash" => {
            if let Some(pos) = args.iter().position(|a| a == "-c") {
                if let Some(script) = args.get(pos + 1) {
                    let words: Vec<String> =
                        script.split_whitespace().map(str::to_string).collect();
                    if let Some((first, rest)) = words.split_first() {
                        return unpinned_runner(first, rest);
                    }
                }
            }
            return None;
        }
        "cmd" => {
            if let Some(pos) = args.iter().position(|a| a.eq_ignore_ascii_case("/c")) {
                if let Some(script) = args.get(pos + 1) {
                    let words: Vec<String> =
                        script.split_whitespace().map(str::to_string).collect();
                    if let Some((first, rest)) = words.split_first() {
                        return unpinned_runner(first, rest);
                    }
                }
            }
            return None;
        }
        "env" => {
            let rest: Vec<String> = args
                .iter()
                .skip_while(|a| a.starts_with('-') || a.contains('='))
                .cloned()
                .collect();
            if let Some((first, tail)) = rest.split_first() {
                return unpinned_runner(first, tail);
            }
            return None;
        }
        "corepack" => {
            if let Some((first, tail)) = args.split_first() {
                return unpinned_runner(first, tail);
            }
            return None;
        }
        "volta" if args.first().map(String::as_str) == Some("run") => {
            if let Some((first, tail)) = args[1..].split_first() {
                return unpinned_runner(first, tail);
            }
            return None;
        }
        _ => {}
    }
    let base = Path::new(command)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(command)
        .to_ascii_lowercase();
    let base = base
        .strip_suffix(".cmd")
        .or_else(|| base.strip_suffix(".exe"))
        .unwrap_or(&base)
        .to_string();
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (runner, rest): (String, &[String]) = match (base.as_str(), sub) {
        ("npx" | "bunx" | "uvx", _) => (base.clone(), args),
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
    // Extra fetched code (--with) must be pinned too.
    for (i, a) in rest.iter().enumerate() {
        let spec = if a == "--with" {
            rest.get(i + 1).map(String::as_str)
        } else {
            a.strip_prefix("--with=")
        };
        if let Some(spec) = spec {
            if !is_exactly_pinned(spec) {
                return Some(runner);
            }
        }
    }
    // --package/--from specs pin the fetched code too.
    for a in rest {
        for prefix in ["--package=", "--from="] {
            if let Some(spec) = a.strip_prefix(prefix) {
                return if is_exactly_pinned(spec) {
                    None
                } else {
                    Some(runner)
                };
            }
        }
    }
    for flag in ["--package", "-p", "--from"] {
        if let Some(pos) = rest.iter().position(|a| a == flag) {
            if let Some(spec) = rest.get(pos + 1) {
                return if is_exactly_pinned(spec) {
                    None
                } else {
                    Some(runner)
                };
            }
        }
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
        name: draft.name,
        command: rules::redact(&full),
        url: draft.url.as_deref().map(clean_url),
        env_keys: draft.env_keys,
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
    servers.sort_by(|a, b| a.name.cmp(&b.name).then(a.command.cmp(&b.command)));
    servers.dedup_by(|a, b| a.name == b.name && a.command == b.command && a.url == b.url);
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

fn parse_mcp_text(rel: &str, text: &str) -> (Vec<McpServer>, Vec<Finding>) {
    let mut servers = Vec::new();
    let mut findings = Vec::new();
    let mut current: Option<McpDraft> = None;
    let mut in_env_table = false;
    let mut yaml_mode = false;
    let mut yaml_env = false;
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
    for line in text.lines() {
        let t = line.trim();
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
            continue;
        }
        if yaml_mode {
            let indent = line.len() - line.trim_start().len();
            if indent == 0 && !t.is_empty() && !t.starts_with('#') {
                yaml_mode = false;
                flush(&mut current, &mut servers, &mut findings);
            } else if indent <= 2 && t.ends_with(':') && !t.contains(' ') {
                flush(&mut current, &mut servers, &mut findings);
                current = Some((
                    t.trim_end_matches(':').trim_matches('"').to_string(),
                    String::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                    false,
                ));
                yaml_env = false;
                continue;
            } else if let Some(cur) = current.as_mut() {
                if t == "env:" || t == "environment:" || t == "headers:" {
                    yaml_env = true;
                    continue;
                }
                if let Some((key, value)) = t.split_once(':') {
                    let (key, value) = (key.trim(), value.trim());
                    if yaml_env && indent >= 6 {
                        cur.4.push(key.trim_matches('"').to_string());
                        continue;
                    }
                    yaml_env = false;
                    match key {
                        "disabled" => cur.5 = value == "true",
                        "enabled" => cur.5 = value == "false",
                        "command" => cur.1 = value.trim_matches('"').trim_matches('\'').to_string(),
                        "url" | "serverUrl" | "httpUrl" | "sseUrl" | "endpoint" => {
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
                        _ => {}
                    }
                } else if let Some(item) = t.strip_prefix("- ") {
                    // YAML args list item.
                    cur.2
                        .push(item.trim().trim_matches('"').trim_matches('\'').to_string());
                }
                continue;
            }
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
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    (servers, findings)
}

// ---------- scanning ----------

struct Ctx<'a> {
    prefix: String,
    exclude: Option<PathBuf>,
    result: &'a mut ScanResult,
}

fn scan_file(ctx: &mut Ctx, root: &Path, path: &Path) -> std::io::Result<()> {
    let rel = entry_rel(ctx, root, path);
    if let Some(ex) = &ctx.exclude {
        if let Ok(canon) = fs::canonicalize(path) {
            if &canon == ex {
                return Ok(());
            }
        }
    }
    if ctx.result.entries.len() >= MAX_ENTRIES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("more than {MAX_ENTRIES} entries; refusing to scan"),
        ));
    }
    let meta = fs::symlink_metadata(path)?;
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
        ctx.result.findings.push(Finding {
            rule: "fs.special-file".into(),
            severity: Severity::Medium,
            path: rel.clone(),
            line: 1,
            message: "Special file (fifo/device/socket), not scanned".into(),
            snippet: String::new(),
            disabled: false,
        });
        let mut e = Entry::blank(rel, EntryKind::Other);
        e.mode = mode_of(&meta);
        e.sha256 = sha256_hex(b"special-file");
        e.unscanned = Some("special file".into());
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
    if mode & 0o4000 != 0 {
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

    // Stream the file: hash everything, collect up to MAX_COLLECT_BYTES.
    // O_NONBLOCK + fstat: a path swapped for a FIFO after the metadata
    // check must never hang the scan.
    let mut file = open_regular_file(path)?;
    // TOCTOU guard: the opened file must be the one we stat'ed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} changed while scanning", path.display()),
            ));
        }
    }
    let mut hasher = Sha256::new();
    let mut collected: Vec<u8> = Vec::new();
    let mut overflow_findings: Vec<Finding> = Vec::new();
    let mut overflow_limiter = FindingLimiter::new();
    // Line offset of the overflow region, counted once when the
    // collect buffer fills — recounting it per overflow line made
    // large files quadratic.
    let mut collected_lines: Option<usize> = None;
    let mut overflow_line_no = 0usize;
    let mut pending: Vec<u8> = Vec::new();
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
            if take < n {
                pending.extend_from_slice(&buf[take..n]);
            }
        } else {
            pending.extend_from_slice(&buf[..n]);
        }
        if pending.is_empty() {
            continue;
        }
        let base_line = *collected_lines.get_or_insert_with(|| count_lines(&collected));
        // Rule-scan the overflow region line by line. Every line is
        // judged; the limiter only caps reported findings per rule,
        // so padding cannot hide a later critical line.
        let mut start = 0usize;
        while let Some(pos) = pending[start..].iter().position(|b| *b == b'\n') {
            let end = start + pos + 1;
            overflow_line_no += 1;
            let line = &pending[start..end.min(start + 262_144)];
            let text = String::from_utf8_lossy(line);
            scan_line_limited(
                &rel,
                base_line + overflow_line_no,
                &text,
                &mut overflow_findings,
                &mut overflow_limiter,
            );
            start = end;
        }
        pending.drain(..start);
        if pending.len() > 262_144 {
            overflow_line_no += 1;
            let text = String::from_utf8_lossy(&pending);
            scan_line_limited(
                &rel,
                base_line + overflow_line_no,
                &text,
                &mut overflow_findings,
                &mut overflow_limiter,
            );
            pending.clear();
        }
    }
    if !pending.is_empty() {
        let base_line = *collected_lines.get_or_insert_with(|| count_lines(&collected));
        overflow_line_no += 1;
        let text = String::from_utf8_lossy(&pending);
        scan_line_limited(
            &rel,
            base_line + overflow_line_no,
            &text,
            &mut overflow_findings,
            &mut overflow_limiter,
        );
    }
    entry.size = total_read;
    entry.sha256 = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let ext = ext_lower(path);
    let textual = TEXT_EXTS.contains(&ext.as_str()) || looks_textual(&collected);
    let mut file_findings: Vec<Finding> = Vec::new();
    if textual {
        let text = decode(&collected);
        file_findings = scan_text(&rel, &text);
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
            && matches!(ext.as_str(), "json" | "jsonc" | "toml" | "yaml" | "yml")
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
        if ext == "json" || ext == "jsonc" {
            let (servers, mut mf, _parsed) = parse_mcp_json(&rel, &text);
            if !servers.is_empty() {
                entry.kind = EntryKind::McpConfig;
                if servers.iter().any(|server| !server.disabled) {
                    perms.insert("shell".into());
                    perms.insert("network".into());
                }
                entry.mcp_servers = servers;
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
                entry.kind = EntryKind::McpConfig;
                if servers.iter().any(|server| !server.disabled) {
                    perms.insert("shell".into());
                    perms.insert("network".into());
                }
                entry.mcp_servers = servers;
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
    file_findings.extend(overflow_findings);
    for f in &file_findings {
        if f.disabled {
            continue;
        }
        if let Some(p) = rules::permission_for(&f.rule) {
            perms.insert(p.into());
        }
    }
    let mut rule_ids: BTreeSet<String> = entry.rules.iter().cloned().collect();
    rule_ids.extend(file_findings.iter().map(|f| f.rule.clone()));
    entry.rules = rule_ids.into_iter().collect();
    entry.permissions = perms.into_iter().collect();
    ctx.result.findings.extend(file_findings);
    ctx.result.entries.push(entry);
    Ok(())
}

fn count_lines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|b| **b == b'\n').count()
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
                dir.display()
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
    for p in &files {
        count += 1;
        if count > MAX_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many files in dependency tree",
            ));
        }
        let meta = fs::symlink_metadata(p)?;
        let sub = rel_string(dir, p);
        manifest.update(sub.as_bytes());
        manifest.update(meta.len().to_le_bytes());
        manifest.update(mode_of(&meta).to_le_bytes());
        if !meta.is_file() && !meta.file_type().is_symlink() {
            manifest.update(b"special:");
        }
        if meta.file_type().is_symlink() {
            let target = fs::read_link(p)
                .map(|t| t.to_string_lossy().to_string())
                .unwrap_or_default();
            manifest.update(b"symlink:");
            manifest.update(target.as_bytes());
            continue;
        }
        if meta.is_file() {
            let mut f = open_regular_file(p)?;
            let mut buf = [0u8; 65536];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                manifest.update(&buf[..n]);
            }
            // Scripts, executables and text/config files inside still
            // get rule-scanned as entries.
            let executable = mode_of(&meta) & 0o111 != 0;
            let text_config = DEP_TEXT_EXTS.contains(&ext_lower(p).as_str());
            let candidate = executable || classify(p) == EntryKind::Script || text_config;
            if candidate {
                let too_large = text_config
                    && !executable
                    && classify(p) != EntryKind::Script
                    && meta.len() > MAX_COLLECT_BYTES;
                if too_large || rule_scanned >= MAX_DEP_RULE_SCANNED {
                    skipped_rule_scan += 1;
                } else {
                    rule_scanned += 1;
                    scan_file(ctx, root, p)?;
                }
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
    e.rules = vec!["fs.dependency-tree".into()];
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
    let exclude = exclude.and_then(|p| fs::canonicalize(p).ok());
    // Canonical root order: the order roots were typed in must not
    // change entry prefixes, or swapping two roots would look like
    // drift. Sorting by canonical path keeps prefixes stable; a
    // single root keeps the unprefixed paths older locks use.
    let mut canon_roots: Vec<PathBuf> = Vec::with_capacity(roots.len());
    for root in roots {
        canon_roots.push(fs::canonicalize(root)?);
    }
    canon_roots.sort();
    let multi = canon_roots.len() > 1;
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
            exclude: exclude.clone(),
            result: &mut result,
        };
        if canon.is_dir() {
            walk(&mut ctx, canon, canon, 0)?;
        } else {
            let parent = canon.parent().unwrap_or(Path::new(".")).to_path_buf();
            scan_file(&mut ctx, &parent, canon)?;
        }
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
