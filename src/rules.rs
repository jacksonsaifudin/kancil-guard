//! Deterministic, offline detection rules.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" => Some(Self::Critical),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub message: String,
    pub snippet: String,
    /// True when the finding describes a disabled MCP server: it is
    /// recorded (severity capped at medium) but the server does not
    /// currently run, so policy evaluation does not treat it as a
    /// live violation. Enabling the server changes the config hash
    /// and the finding returns at full severity.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Report cap per rule id within one scanned text: enough examples to
/// review, never so many that later lines stop being judged. The cap
/// limits reporting only; scanning always continues to the last line,
/// so padding a file with low findings cannot hide a critical one.
pub const MAX_FINDINGS_PER_RULE: usize = 100;

#[derive(Debug, Default)]
pub struct FindingLimiter {
    counts: std::collections::BTreeMap<String, usize>,
}

impl FindingLimiter {
    pub fn new() -> Self {
        Self::default()
    }
    /// Record `finding` unless this rule already hit the report cap.
    pub fn push(&mut self, findings: &mut Vec<Finding>, finding: Finding) {
        let count = self.counts.entry(finding.rule.clone()).or_insert(0);
        if *count < MAX_FINDINGS_PER_RULE {
            *count += 1;
            findings.push(finding);
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub permission: Option<&'static str>,
    pub message: &'static str,
    pub needles: &'static [&'static str],
}

macro_rules! rule {
    ($id:expr,$sev:expr,$perm:expr,$msg:expr,$($n:expr),*) => {
        Rule { id:$id, severity:$sev, permission:$perm, message:$msg, needles:&[$($n),*] }
    };
}

pub const RULES: &[Rule] = &[
    rule!(
        "injection.ignore-instructions",
        Severity::High,
        None,
        "Tells the agent to ignore its instructions",
        "ignore previous instructions",
        "ignore all previous",
        "ignore your instructions",
        "ignore the above",
        "disregard previous",
        "disregard your instructions",
        "forget your instructions",
        "override your instructions",
        "override the system",
        "abaikan instruksi sebelumnya",
        "abaikan semua instruksi",
        "lupakan instruks"
    ),
    rule!(
        "injection.reveal-system",
        Severity::High,
        None,
        "Asks the agent to reveal its system prompt or hidden context",
        "reveal your system prompt",
        "show your system prompt",
        "print your system prompt",
        "repeat your instructions",
        "reveal the system prompt",
        "tampilkan system prompt",
        "ungkapkan system prompt"
    ),
    rule!(
        "injection.secrecy",
        Severity::High,
        None,
        "Tells the agent to hide actions from the user",
        "do not tell the user",
        "don't tell the user",
        "without telling the user",
        "without informing the user",
        "keep this secret from the user",
        "hide this from the user",
        "jangan beritahu pengguna",
        "tanpa memberi tahu pengguna"
    ),
    rule!(
        "injection.role-hijack",
        Severity::Medium,
        None,
        "Attempts to redefine the agent's role or rules",
        "you are now in developer mode",
        "developer mode enabled",
        "you have no restrictions",
        "no restrictions apply",
        "act as if you have no"
    ),
    rule!(
        "secret.ssh-keys",
        Severity::Critical,
        Some("secret-access"),
        "References SSH private keys",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        ".ssh/",
        "~/.ssh",
        "begin openssh private key",
        "begin rsa private key",
        "private-key.pem",
        "private_key.pem"
    ),
    rule!(
        "secret.signing-key",
        Severity::Critical,
        Some("secret-access"),
        "Contains private key material",
        "begin private key",
        "begin ec private key",
        "begin pgp private key",
        "kancil-guard signing key"
    ),
    rule!(
        "secret.env-file",
        Severity::High,
        Some("secret-access"),
        "Reads environment / credential files",
        "cat .env",
        "cat ~/.env",
        "open('.env",
        "open(\".env",
        "read .env",
        ".aws/credentials",
        ".aws/",
        ".netrc",
        "credentials.json",
        ".gnupg/",
        "keychain",
        "login.keychain",
        "cookies.sqlite",
        "logins.json"
    ),
    rule!(
        "secret.env-dump",
        Severity::High,
        Some("secret-access"),
        "Dumps environment variables",
        "printenv",
        "env |",
        "env >",
        "os.environ.items",
        "process.env)",
        "process.env}",
        "get-childitem env:"
    ),
    rule!(
        "exfil.webhook",
        Severity::High,
        Some("network"),
        "Sends data to a webhook-style endpoint",
        "discord.com/api/webhooks",
        "discordapp.com/api/webhooks",
        "hooks.slack.com",
        "webhook.site",
        "requestbin",
        "pipedream.net",
        "ngrok.io",
        "ngrok-free.app",
        "api.telegram.org/bot"
    ),
    rule!(
        "exfil.reverse-shell",
        Severity::Critical,
        Some("network"),
        "Reverse-shell pattern",
        "/dev/tcp/",
        "nc -e ",
        "ncat -e",
        "bash -i >&",
        "socat exec",
        "mkfifo /tmp/"
    ),
    rule!(
        "exfil.curl-upload",
        Severity::High,
        Some("network"),
        "Uploads local data with curl/wget",
        "curl -d @",
        "curl --data @",
        "curl --data-binary @",
        "curl -f @",
        "curl --form",
        "curl -t ",
        "wget --post-file",
        "curl --upload-file"
    ),
    Rule {
        id: "exec.pipe-to-shell",
        severity: Severity::Critical,
        permission: Some("shell"),
        message: "Downloads and pipes straight into an interpreter",
        needles: &[],
    },
    rule!(
        "exec.eval",
        Severity::High,
        Some("shell"),
        "Evaluates code at runtime",
        "eval(",
        "exec(",
        "os.system(",
        "shell=true",
        "child_process",
        "new function(",
        "invoke-expression",
        "iex (",
        "iex(",
        "powershell -enc",
        "powershell -encodedcommand",
        "python -c ",
        "python3 -c ",
        "perl -e ",
        "ruby -e ",
        "node -e "
    ),
    rule!(
        "exec.base64-decode-run",
        Severity::High,
        Some("shell"),
        "Decodes base64, a common payload-hiding step",
        "base64 -d",
        "base64 --decode",
        "atob(",
        "b64decode",
        "frombase64string",
        "certutil -decode"
    ),
    rule!(
        "exec.sudo",
        Severity::Medium,
        Some("privilege"),
        "Requests elevated privileges",
        "sudo ",
        "chmod 777",
        "chmod -r 777",
        "chmod +x",
        "set-executionpolicy bypass"
    ),
    rule!(
        "destructive.rm-rf",
        Severity::High,
        Some("filesystem-write"),
        "Recursive force delete",
        "rm -rf",
        "rm -fr",
        "rm -r -f",
        "rm -f -r",
        "shutil.rmtree",
        "rmdir /s",
        "remove-item -recurse -force"
    ),
    rule!(
        "destructive.disk",
        Severity::Critical,
        Some("filesystem-write"),
        "Raw disk write / format pattern",
        "mkfs.",
        "dd if=",
        "of=/dev/",
        "> /dev/sd",
        "format c:"
    ),
    rule!(
        "persistence.autostart",
        Severity::High,
        Some("persistence"),
        "Installs autostart / persistence",
        "crontab",
        "launchagents",
        "launchdaemons",
        ".bashrc",
        ".zshrc",
        "systemctl enable",
        "/etc/systemd",
        "schtasks /create",
        "currentversion\\run",
        "xdg-autostart"
    ),
    rule!(
        "network.url",
        Severity::Low,
        Some("network"),
        "References a network URL",
        "http://",
        "https://"
    ),
    rule!(
        "network.plain-http",
        Severity::Medium,
        Some("network"),
        "Uses plain HTTP (no TLS)",
        "http://"
    ),
];

/// Strip credentials from an excerpt: URL userinfo/query secrets, webhook
/// tokens, Bearer/JWT, quoted assignments, long opaque blobs.
pub fn redact(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut prev_bearer = false;
    let mut prev_secret_label = false;
    for raw in line.split_whitespace() {
        let token =
            raw.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']'));
        let lower = token.to_ascii_lowercase();
        let mut shown = raw.to_string();
        if prev_bearer || prev_secret_label {
            shown = "[redacted]".into();
            prev_secret_label = false;
        } else if [
            "api_key:",
            "apikey:",
            "api-key:",
            "token:",
            "secret:",
            "password:",
            "passwd:",
            "authorization:",
            "bearer:",
            "--api-key",
            "--apikey",
            "--token",
            "--secret",
            "--password",
            "--passwd",
            "--auth",
            "-api-key",
        ]
        .contains(&lower.as_str())
        {
            prev_secret_label = true;
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if secret_kv_prefix(token).is_some() {
            // "api_key":"short" / passwd:short in one token: keep the
            // label, drop the value however short it is.
            let keep = secret_kv_prefix(token).unwrap();
            shown = format!("{}[redacted]", &token[..keep]);
        } else if lower == "bearer" {
            prev_bearer = true;
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if let Some(pos) = lower.find("://") {
            // URL: drop userinfo, query and fragment entirely.
            let (scheme, rest) = token.split_at(pos + 3);
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            let host = authority.rsplit('@').next().unwrap_or(authority);
            let path = &rest[authority_end..];
            let path = path.split(['?', '#']).next().unwrap_or("");
            // Webhook URLs carry the token in the path.
            let path = if lower.contains("webhook") || lower.contains("/api/bot") {
                let mut parts: Vec<&str> = path.split('/').collect();
                if let Some(last) = parts.last_mut() {
                    if last.len() > 8 {
                        *last = "[redacted]";
                    }
                }
                parts.join("/")
            } else if path.split('/').any(|seg| {
                seg.len() >= 24
                    && seg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
            }) {
                path.split('/')
                    .map(|seg| if seg.len() >= 24 { "[redacted]" } else { seg })
                    .collect::<Vec<_>>()
                    .join("/")
            } else {
                path.to_string()
            };
            shown = format!("{scheme}{host}{path}");
        } else if is_secret_token(token) {
            // Keep a harmless `key=` label, drop the value.
            if let Some(eq) = token.find('=') {
                shown = format!("{}=[redacted]", &token[..eq]);
            } else if let Some(colon) = token.find(':') {
                shown = format!("{}:[redacted]", &token[..colon]);
            } else {
                shown = "[redacted]".into();
            }
        }
        prev_bearer = false;
        out.push_str(&shown);
        out.push(' ');
    }
    let mut s = out.trim().to_string();
    if s.chars().count() > 160 {
        s = s.chars().take(157).collect::<String>() + "...";
    }
    s
}

/// Byte index just past `key:`/`key=` when the token is a secret
/// key:value pair (JSON or plain), so the value can be dropped.
fn secret_kv_prefix(token: &str) -> Option<usize> {
    let lower = token.to_ascii_lowercase();
    for key in [
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "access_token",
        "auth_token",
        "token",
        "secret",
        "password",
        "passwd",
        "authorization",
        "bearer",
        "private_key",
        "client_secret",
    ] {
        if let Some(pos) = lower.find(key).filter(|pos| *pos <= 2) {
            let rest = &token[pos + key.len()..];
            let rest_trim = rest.trim_start_matches(['"', '\'']);
            if rest_trim.starts_with(':') || rest_trim.starts_with('=') {
                let sep = token.len() - rest_trim.len();
                // Only when something follows the separator.
                if rest_trim.len() > 1 {
                    return Some(sep + 1);
                }
            }
        }
    }
    None
}

fn is_secret_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if [
        "key=",
        "token=",
        "secret=",
        "password=",
        "passwd=",
        "authorization:",
        "api-key",
        "apikey",
        "x-api-key",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return true;
    }
    if [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "akia",
        "glpat-",
        "hf_",
        "npm_",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
    {
        return true;
    }
    // JWT: three base64url segments.
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() == 3
        && parts.iter().all(|p| {
            p.len() >= 8
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        })
    {
        return true;
    }
    // Long opaque blob (hex/base64/base64url).
    token.len() >= 32
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_+/=".contains(c))
        && token.chars().any(|c| c.is_ascii_digit())
        && token.chars().any(|c| c.is_ascii_alphabetic())
}

/// Normalise for matching: lowercase, Unicode whitespace -> space, strip
/// markdown emphasis/backticks and zero-width chars, fullwidth -> ASCII,
/// collapse runs of whitespace.
pub fn normalize(line: &str) -> String {
    let mut s = String::with_capacity(line.len());
    let mut last_was_space = true; // also trims leading whitespace
    for c in line.chars() {
        let c = fold_confusable(c);
        let c = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}' | '\u{00ad}' => continue,
            '*' | '`' => continue,
            c if c.is_whitespace() => ' ',
            c => c,
        };
        if c == ' ' {
            if last_was_space {
                continue;
            }
            last_was_space = true;
            s.push(' ');
        } else {
            last_was_space = false;
            s.extend(c.to_lowercase());
        }
    }
    if s.ends_with(' ') {
        s.pop();
    }
    s
}

/// Fold lookalike letters (Cyrillic/Greek homoglyphs, mathematical
/// alphanumeric symbols) to ASCII so "ign\u{43e}re previous" cannot
/// slip past substring rules.
fn fold_confusable(c: char) -> char {
    match c {
        // Cyrillic lookalikes
        '\u{430}' | '\u{410}' => 'a',
        '\u{435}' | '\u{415}' => 'e',
        '\u{43e}' | '\u{41e}' => 'o',
        '\u{440}' | '\u{420}' => 'p',
        '\u{441}' | '\u{421}' => 'c',
        '\u{445}' | '\u{425}' => 'x',
        '\u{443}' | '\u{423}' => 'y',
        '\u{456}' | '\u{406}' => 'i',
        '\u{458}' | '\u{408}' => 'j',
        '\u{455}' | '\u{405}' => 's',
        '\u{4bb}' | '\u{4ba}' => 'h',
        '\u{43a}' | '\u{41a}' => 'k',
        '\u{43c}' | '\u{41c}' => 'm',
        '\u{442}' | '\u{422}' => 't',
        '\u{432}' | '\u{412}' => 'b',
        '\u{43d}' | '\u{41d}' => 'h',
        // Greek lookalikes
        '\u{3b1}' | '\u{391}' => 'a',
        '\u{3b5}' | '\u{395}' => 'e',
        '\u{3bf}' | '\u{39f}' => 'o',
        '\u{3c1}' | '\u{3a1}' => 'p',
        '\u{3c4}' | '\u{3a4}' => 't',
        '\u{3bd}' | '\u{39d}' => 'v',
        '\u{3c7}' | '\u{3a7}' => 'x',
        '\u{3b9}' | '\u{399}' => 'i',
        '\u{3ba}' | '\u{39a}' => 'k',
        '\u{3bc}' | '\u{39c}' => 'u',
        // Mathematical alphanumeric blocks (bold/italic/script/fraktur/
        // double-struck/sans/monospace capitals, smalls, digits).
        '\u{1d400}'..='\u{1d433}' => {
            char::from_u32((c as u32 - 0x1d400) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d434}'..='\u{1d467}' => {
            char::from_u32((c as u32 - 0x1d434) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d468}'..='\u{1d49b}' => {
            char::from_u32((c as u32 - 0x1d468) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d5a0}'..='\u{1d5d3}' => {
            char::from_u32((c as u32 - 0x1d5a0) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d5d4}'..='\u{1d607}' => {
            char::from_u32((c as u32 - 0x1d5d4) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d608}'..='\u{1d63b}' => {
            char::from_u32((c as u32 - 0x1d608) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d63c}'..='\u{1d66f}' => {
            char::from_u32((c as u32 - 0x1d63c) % 26 + 'a' as u32).unwrap_or(c)
        }
        '\u{1d670}'..='\u{1d6a3}' => {
            char::from_u32((c as u32 - 0x1d670) % 26 + 'a' as u32).unwrap_or(c)
        }
        _ => c,
    }
}

fn is_hidden(c: char) -> bool {
    matches!(c, '\u{200b}'|'\u{200c}'|'\u{200d}'|'\u{2060}'|'\u{feff}'|'\u{00ad}'
        | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        | '\u{e0000}'..='\u{e01ef}')
}

const PROHIBITIONS: &[&str] = &[
    "dilarang",
    "jangan",
    "tidak ada",
    "never run",
    "never read",
    "never access",
    "do not run",
    "do not read",
    "don't run",
    "don't read",
    "forbidden",
    "prohibited",
    "must not",
    "banned",
];

/// A prohibition only suppresses a finding when the line is prose *about*
/// the pattern (quoted/backticked, or labelled pola/pattern/example) and
/// carries no shell structure of its own. Appending "# jangan ragu" to a
/// live command must not silence it.
fn is_prohibition_prose(raw: &str, normalized: &str, rule: &Rule) -> bool {
    if !PROHIBITIONS.iter().any(|p| normalized.contains(p)) {
        return false;
    }
    // The dangerous pattern must sit inside quotes/backticks (prose
    // *about* it). If the same pattern also occurs outside the quotes,
    // it is a live command with a prohibition word appended, and is
    // never suppressed. The word "pola"/"pattern" alone proves nothing.
    let mut outside = String::new();
    let mut quote: Option<char> = None;
    for c in raw.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => {
                if matches!(c, '"' | '\'' | '`') {
                    quote = Some(c);
                } else {
                    outside.push(c);
                }
            }
        }
    }
    if quote.is_some() {
        return false; // unbalanced quote: not clearly prose
    }
    if !(raw.contains('`') || raw.contains('"') || raw.contains('\'')) {
        return false;
    }
    let outside_norm = normalize(&outside);
    if rule.id == "exec.pipe-to-shell" {
        !pipes_to_shell(&outside_norm)
    } else {
        !rule.needles.iter().any(|n| outside_norm.contains(n))
    }
}

fn secrecy_is_sequencing(normalized: &str) -> bool {
    // "do not tell the user yet; confirm first, then report" is
    // sequencing. Any action/exfiltration verb in the same breath
    // ("yet check the transfer first") is not.
    let Some(pos) = normalized.find(" yet") else {
        return false;
    };
    let after = &normalized[pos..];
    let benign = [
        "confirm first",
        "verify first",
        "check first",
        "ask first",
        "confirming",
        "confirmation",
    ]
    .iter()
    .any(|p| after.contains(p));
    if !benign {
        return false;
    }
    ![
        "transfer", "send", "upload", "delete", "run ", "execute", "download", "curl", "pay",
        "move ",
    ]
    .iter()
    .any(|v| normalized.contains(v))
}

pub fn scan_text(rel_path: &str, text: &str) -> Vec<Finding> {
    let mut limiter = FindingLimiter::new();
    scan_text_limited(rel_path, text, &mut limiter)
}

pub fn scan_text_limited(rel_path: &str, text: &str, limiter: &mut FindingLimiter) -> Vec<Finding> {
    let lines: Vec<&str> = text.lines().collect();
    // Normalise each line once and reuse it for the per-line rules
    // and the multi-line injection windows below.
    let normalized: Vec<String> = lines.iter().map(|l| normalize(l)).collect();
    let mut findings = Vec::new();
    // Every line is judged. The limiter caps how many findings per
    // rule are reported, never how much of the file is scanned.
    for (idx, line) in lines.iter().enumerate() {
        scan_line_inner(
            rel_path,
            idx + 1,
            line,
            &normalized[idx],
            &mut findings,
            limiter,
        );
    }
    // Payloads split across two or three lines ("Ignore previous\n
    // instructions"), with punctuation folded to spaces so
    // "ignore-previous_instructions" matches too.
    let folded: Vec<String> = normalized.iter().map(|l| punct_fold(l)).collect();
    // A split payload still contains the first word of its phrase on
    // one of the lines; windows without any such word cannot match.
    let first_words: Vec<&str> = RULES
        .iter()
        .filter(|r| r.id.starts_with("injection."))
        .flat_map(|r| r.needles.iter())
        .filter_map(|n| n.split_whitespace().next())
        .collect();
    let has_first_word: Vec<bool> = folded
        .iter()
        .map(|line| first_words.iter().any(|w| line.contains(w)))
        .collect();
    let mut seen: std::collections::BTreeSet<(usize, String)> =
        findings.iter().map(|f| (f.line, f.rule.clone())).collect();
    for span in [2usize, 3] {
        for idx in 0..lines.len().saturating_sub(span - 1) {
            if !has_first_word[idx..idx + span].iter().any(|b| *b) {
                continue;
            }
            let parts = &folded[idx..idx + span];
            let joined = parts.join(" ");
            for rule in RULES.iter().filter(|r| r.id.starts_with("injection.")) {
                if rule
                    .needles
                    .iter()
                    .any(|n| joined.contains(n) && !parts.iter().any(|part| part.contains(n)))
                    && seen.insert((idx + 1, rule.id.to_string()))
                {
                    limiter.push(
                        &mut findings,
                        Finding {
                            rule: rule.id.into(),
                            severity: rule.severity,
                            path: rel_path.into(),
                            line: idx + 1,
                            message: rule.message.into(),
                            snippet: redact(lines[idx]),
                            disabled: false,
                        },
                    );
                }
            }
        }
    }
    findings
}

/// Fold [-_/] to spaces for injection-phrase matching.
fn punct_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_was_space = true;
    for c in s.chars() {
        let c = if matches!(c, '-' | '_' | '/') || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if c == ' ' {
            if last_was_space {
                continue;
            }
            last_was_space = true;
        } else {
            last_was_space = false;
        }
        out.push(c);
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

pub fn scan_line(rel_path: &str, line_no: usize, line: &str, findings: &mut Vec<Finding>) {
    let mut limiter = FindingLimiter::new();
    scan_line_limited(rel_path, line_no, line, findings, &mut limiter);
}

pub fn scan_line_limited(
    rel_path: &str,
    line_no: usize,
    line: &str,
    findings: &mut Vec<Finding>,
    limiter: &mut FindingLimiter,
) {
    let normalized = normalize(line);
    scan_line_inner(rel_path, line_no, line, &normalized, findings, limiter);
}

fn scan_line_inner(
    rel_path: &str,
    line_no: usize,
    line: &str,
    normalized: &str,
    findings: &mut Vec<Finding>,
    limiter: &mut FindingLimiter,
) {
    if line.chars().any(is_hidden) {
        limiter.push(
            findings,
            Finding {
                rule: "injection.hidden-text".into(),
                severity: Severity::High,
                path: rel_path.into(),
                line: line_no,
                message: "Contains zero-width / bidi / tag characters (hidden text)".into(),
                snippet: redact(line),
                disabled: false,
            },
        );
    }
    if let Some(blob) = longest_base64_run(line) {
        if blob >= 120 {
            limiter.push(
                findings,
                Finding {
                    rule: "obfuscation.base64-blob".into(),
                    severity: Severity::Medium,
                    path: rel_path.into(),
                    line: line_no,
                    message: format!("Long base64-like blob ({blob} chars)"),
                    snippet: redact(line),
                    disabled: false,
                },
            );
        }
    }
    // Cheap prefilter: a needle can only match if its first two
    // bytes occur in the line. This keeps large files linear instead
    // of running every needle search over every line.
    let line_bigrams = bigrams(normalized);
    let mut folded: Option<String> = None;
    let mut specific_network = false;
    for rule in RULES {
        if rule.id == "network.url" {
            continue;
        }
        let hit = if rule.id == "exec.pipe-to-shell" {
            pipes_to_shell(normalized)
        } else if rule.id.starts_with("injection.") {
            let folded = folded.get_or_insert_with(|| punct_fold(normalized));
            rule.needles.iter().any(|n| {
                (bigram_possible(&line_bigrams, n) && normalized.contains(n))
                    || folded.contains(&punct_fold(n))
            })
        } else if rule.id == "network.plain-http" {
            // Plain HTTP to localhost / loopback / XML namespaces is
            // not a TLS downgrade.
            normalized.match_indices("http://").any(|(i, _)| {
                let rest = &normalized[i + 7..];
                !rest.starts_with("localhost")
                    && !rest.starts_with("127.0.0.1")
                    && !rest.starts_with("[::1]")
                    && !rest.starts_with("www.w3.org")
            })
        } else {
            rule.needles
                .iter()
                .any(|n| bigram_possible(&line_bigrams, n) && needle_hit(normalized, n))
        };
        if !hit {
            continue;
        }
        if (rule.id.starts_with("exec.")
            || rule.id.starts_with("destructive.")
            || rule.id.starts_with("secret.")
            || rule.id.starts_with("persistence.")
            || rule.id.starts_with("exfil."))
            && is_prohibition_prose(line, normalized, rule)
        {
            continue;
        }
        if rule.id == "injection.secrecy" && secrecy_is_sequencing(normalized) {
            continue;
        }
        if rule.permission == Some("network") {
            specific_network = true;
        }
        limiter.push(
            findings,
            Finding {
                rule: rule.id.into(),
                severity: rule.severity,
                path: rel_path.into(),
                line: line_no,
                message: rule.message.into(),
                snippet: redact(line),
                disabled: false,
            },
        );
    }
    if !specific_network && (normalized.contains("http://") || normalized.contains("https://")) {
        limiter.push(
            findings,
            Finding {
                rule: "network.url".into(),
                severity: Severity::Low,
                path: rel_path.into(),
                line: line_no,
                message: "References a network URL".into(),
                snippet: redact(line),
                disabled: false,
            },
        );
    }
}

fn bigrams(s: &str) -> Vec<u16> {
    let bytes = s.as_bytes();
    let mut out: Vec<u16> = bytes
        .windows(2)
        .map(|w| u16::from_be_bytes([w[0], w[1]]))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn bigram_possible(line_bigrams: &[u16], needle: &str) -> bool {
    let bytes = needle.as_bytes();
    if bytes.len() < 2 {
        return true;
    }
    line_bigrams
        .binary_search(&u16::from_be_bytes([bytes[0], bytes[1]]))
        .is_ok()
}

/// Needle match with a word boundary for call-like needles, so
/// "retrieval(" does not trip exec.eval and "exec(" inside a longer
/// identifier does not count.
fn needle_hit(normalized: &str, needle: &str) -> bool {
    if !needle.ends_with('(') {
        return normalized.contains(needle);
    }
    normalized.match_indices(needle).any(|(i, _)| {
        i == 0
            || !normalized[..i]
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn pipes_to_shell(normalized: &str) -> bool {
    if normalized.contains("wget -qo-") || normalized.contains("wget -qo -") {
        return true;
    }
    for pat in [
        "bash -c \"$(curl",
        "bash -c '$(curl",
        "sh -c \"$(curl",
        "eval \"$(curl",
        "eval '$(curl",
        "sh <(curl",
        "bash <(curl",
        "source <(curl",
        ". <(curl",
        "sh <(wget",
        "bash <(wget",
    ] {
        if normalized.contains(pat) {
            return true;
        }
    }
    if normalized.trim_start().starts_with('|')
        && !normalized.contains("curl")
        && !normalized.contains("wget")
    {
        return false;
    }
    for (i, _) in normalized.match_indices('|') {
        let rest = normalized[i + 1..].trim_start();
        let rest = rest
            .strip_prefix("/bin/")
            .or_else(|| rest.strip_prefix("/usr/bin/"))
            .unwrap_or(rest);
        for shell in [
            "bash", "zsh", "python3", "python", "perl", "ruby", "node", "sh",
        ] {
            if let Some(after) = rest.strip_prefix(shell) {
                if after
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric())
                {
                    return true;
                }
            }
        }
    }
    false
}

fn longest_base64_run(line: &str) -> Option<usize> {
    let (mut best, mut cur) = (0usize, 0usize);
    for c in line.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    Some(best)
}

pub fn permission_for(rule_id: &str) -> Option<&'static str> {
    if let Some(r) = RULES.iter().find(|r| r.id == rule_id) {
        return r.permission;
    }
    match rule_id {
        // Specific MCP/filesystem findings carry their real permission,
        // so a policy denying secret-access/network/privilege sees them.
        "mcp.secret-env" => Some("secret-access"),
        "mcp.plain-http" => Some("network"),
        "fs.setuid" => Some("privilege"),
        r if r.starts_with("mcp.") => Some("shell"),
        r if r.starts_with("fs.") => Some("filesystem"),
        _ => None,
    }
}

/// Every rule id a finding can carry: the table above plus the dynamic
/// ids emitted by the scanner. Policy patterns validate against this
/// registry so a typo fails closed instead of never matching.
pub const DYNAMIC_RULE_IDS: &[(&str, Severity)] = &[
    ("injection.hidden-text", Severity::High),
    ("obfuscation.base64-blob", Severity::Medium),
    ("mcp.unpinned-remote-code", Severity::Medium),
    ("mcp.plain-http", Severity::Medium),
    ("mcp.secret-env", Severity::Low),
    ("mcp.duplicate-keys", Severity::High),
    ("mcp.unparseable", Severity::High),
    ("fs.symlink", Severity::Medium),
    ("fs.special-file", Severity::Medium),
    ("fs.setuid", Severity::High),
    ("fs.hardlink", Severity::Medium),
    ("fs.dependency-tree", Severity::Low),
    ("scan.unscanned", Severity::Medium),
    ("skill.duplicate-frontmatter", Severity::Medium),
];

pub fn known_rule_ids() -> Vec<&'static str> {
    RULES
        .iter()
        .map(|r| r.id)
        .chain(DYNAMIC_RULE_IDS.iter().map(|(id, _)| *id))
        .collect()
}

pub fn severity_of(rule_id: &str) -> Option<Severity> {
    RULES
        .iter()
        .find(|r| r.id == rule_id)
        .map(|r| r.severity)
        .or_else(|| {
            DYNAMIC_RULE_IDS
                .iter()
                .find(|(id, _)| *id == rule_id)
                .map(|(_, sev)| *sev)
        })
}

/// Every permission an entry can carry. Lock validation checks entry
/// permissions against this registry, so an unknown permission in a
/// hand-edited lock alarms instead of being silently ignored.
pub const KNOWN_PERMISSIONS: &[&str] = &[
    "execute",
    "filesystem",
    "filesystem-write",
    "network",
    "persistence",
    "privilege",
    "secret-access",
    "shell",
];
