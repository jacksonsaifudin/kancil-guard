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
    let line = &scrub_embedded_secrets(line);
    let mut out = String::with_capacity(line.len());
    // Next token is a credential value and must be dropped.
    let mut redact_next = false;
    // Previous token was an Authorization label: an auth scheme word
    // (Basic/Bearer/...) may follow and is kept, the credential after
    // it is dropped. Redacting the scheme instead would leak the
    // credential itself.
    let mut after_auth_label = false;
    let mut after_user_flag = false;
    let mut last_secret_word = false;
    for raw in line.split_whitespace() {
        let token =
            raw.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']'));
        let lower = token.to_ascii_lowercase();
        let mut shown = raw.to_string();
        let user_value = std::mem::take(&mut after_user_flag);
        let prev_secret = std::mem::replace(&mut last_secret_word, is_secret_key_name(&lower));
        if user_value && token.contains(':') {
            // curl -u user:password
            let user = token.split(':').next().unwrap_or("");
            shown = format!("{user}:[redacted]");
        } else if matches!(lower.as_str(), "-u" | "--user") {
            after_user_flag = true;
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if lower == "=" && prev_secret {
            // password = "value"
            redact_next = true;
        } else if redact_next {
            shown = "[redacted]".into();
            redact_next = false;
            after_auth_label = false;
        } else if after_auth_label
            && matches!(
                lower.trim_end_matches(':'),
                "basic" | "bearer" | "digest" | "token" | "apikey" | "api-key" | "negotiate"
            )
        {
            // Keep the scheme, drop the credential that follows it.
            redact_next = true;
            after_auth_label = false;
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if after_auth_label {
            shown = "[redacted]".into();
            after_auth_label = false;
        } else if lower == "authorization" || lower == "authorization:" {
            after_auth_label = true;
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if is_secret_label(&lower) {
            redact_next = true;
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if lower == "bearer" || lower == "basic" {
            // A bare scheme word only introduces a credential when it
            // stands as a label; "basic" as an ordinary word in prose
            // is kept, and the next token is dropped only for Bearer,
            // which is never ordinary prose before a value.
            if lower == "bearer" {
                redact_next = true;
            }
            out.push_str(raw);
            out.push(' ');
            continue;
        } else if env_assignment_prefix(token).is_some() {
            // FOO=value: an env assignment's value is never shown,
            // whatever the variable is called.
            let keep = env_assignment_prefix(token).unwrap();
            shown = format!("{}[redacted]", &token[..keep]);
        } else if secret_kv_prefix(token).is_some() {
            // "api_key":"short" / passwd:short / SESSION_COOKIE=short
            // in one token: keep the label, drop the value however
            // short it is. A value that is only an auth scheme
            // (Authorization:Basic <cred>) keeps the scheme and drops
            // the following token instead.
            let keep = secret_kv_prefix(token).unwrap();
            let value = token[keep..].trim_matches(|c| matches!(c, '"' | '\''));
            if lower.starts_with("authorization")
                && matches!(
                    value.to_ascii_lowercase().as_str(),
                    "basic" | "bearer" | "digest" | "token" | "apikey" | "api-key" | "negotiate"
                )
            {
                shown = token.to_string();
                redact_next = true;
            } else {
                shown = format!("{}[redacted]", &token[..keep]);
            }
        } else if let Some(pos) = lower.find("://") {
            // URL: drop userinfo, query and fragment entirely.
            // The scheme starts where its characters start; anything
            // glued before it (JSON punctuation, other fields) is
            // dropped rather than echoed.
            let scheme_start = token[..pos]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map(|i| i + 1)
                .unwrap_or(0);
            let (scheme, rest) = token[scheme_start..].split_at(pos - scheme_start + 3);
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            let host = authority.rsplit('@').next().unwrap_or(authority);
            let path = &rest[authority_end..];
            let path = path.split(['?', '#']).next().unwrap_or("");
            let path = redact_url_path(&lower, path);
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
        out.push_str(&shown);
        out.push(' ');
    }
    let mut s = out.trim().to_string();
    if s.chars().count() > 160 {
        s = s.chars().take(157).collect::<String>() + "...";
    }
    s
}

/// Scrub credentials embedded inside a larger token (compact JSON
/// has no whitespace to split on): `"api_key":"short"`,
/// `{"FOO=barsecret":"v"}`, Telegram bot tokens in a URL path.
/// Token-level redaction then handles the spaced-out shapes.
fn scrub_embedded_secrets(line: &str) -> String {
    // Telegram bot token: bot<digits>:<token>
    let mut scrubbed = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Try to match a key name at i.
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if prev_ok && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
            {
                j += 1;
            }
            let key = &line[i..j];
            // Telegram bot token glued into a path segment.
            if let Some(id) = key.strip_prefix("bot") {
                if !id.is_empty()
                    && id.chars().all(|c| c.is_ascii_digit())
                    && bytes.get(j) == Some(&b':')
                {
                    let mut k = j + 1;
                    while k < bytes.len()
                        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-'))
                    {
                        k += 1;
                    }
                    if k > j + 1 {
                        scrubbed.push_str("bot[redacted]");
                        i = k;
                        continue;
                    }
                }
            }
            // key[:=]value with an optional quote around the value
            // or between key and separator (JSON).
            let mut sep = j;
            if matches!(bytes.get(sep), Some(b'"') | Some(b'\'')) {
                sep += 1;
            }
            if matches!(bytes.get(sep), Some(b':') | Some(b'=')) {
                let is_assignment = bytes[sep] == b'=';
                let env_like = key.len() >= 2
                    && key
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                if is_secret_key_name(&key.to_ascii_lowercase()) || (is_assignment && env_like) {
                    let mut value_start = sep + 1;
                    let quote = match bytes.get(value_start) {
                        Some(b'"') => Some(b'"'),
                        Some(b'\'') => Some(b'\''),
                        _ => None,
                    };
                    if quote.is_some() {
                        value_start += 1;
                    }
                    let mut value_end = value_start;
                    while value_end < bytes.len()
                        && !matches!(
                            bytes[value_end],
                            b' ' | b'\t' | b'"' | b'\'' | b',' | b'}' | b']' | b';' | b')'
                        )
                    {
                        value_end += 1;
                    }
                    if value_end > value_start && !line[value_start..].starts_with("[redacted]") {
                        scrubbed.push_str(&line[i..value_start]);
                        // Authorization:Basic <cred> — the scheme is
                        // kept, the credential after it is scrubbed.
                        let value = &line[value_start..value_end];
                        if key.eq_ignore_ascii_case("authorization")
                            && matches!(
                                value.to_ascii_lowercase().as_str(),
                                "basic" | "bearer" | "digest" | "token" | "negotiate"
                            )
                        {
                            scrubbed.push_str(value);
                            let mut k = value_end;
                            while k < bytes.len() && bytes[k] == b' ' {
                                k += 1;
                            }
                            if k > value_end && k < bytes.len() {
                                let mut cred_end = k;
                                while cred_end < bytes.len()
                                    && !matches!(
                                        bytes[cred_end],
                                        b' ' | b'\t' | b'"' | b'\'' | b',' | b'}' | b']'
                                    )
                                {
                                    cred_end += 1;
                                }
                                scrubbed.push_str(&line[value_end..k]);
                                scrubbed.push_str("[redacted]");
                                i = cred_end;
                                continue;
                            }
                            i = value_end;
                            continue;
                        }
                        scrubbed.push_str("[redacted]");
                        i = value_end;
                        continue;
                    }
                }
            }
            scrubbed.push_str(key);
            i = j;
            continue;
        }
        // Copy one UTF-8 character.
        let ch_len = line[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        scrubbed.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }
    scrubbed
}

/// A standalone label token (`token:`, `--api-key`, `"secret":`) whose
/// following token is the credential value.
fn is_secret_label(lower: &str) -> bool {
    let bare = lower.trim_matches(|c| matches!(c, '"' | '\''));
    if let Some(flag) = bare.strip_prefix("--") {
        return is_secret_key_name(flag);
    }
    if let Some(key) = bare.strip_suffix(':') {
        return is_secret_key_name(key.trim_matches(|c| matches!(c, '"' | '\'')));
    }
    false
}

/// Does this key/flag name look like it holds a credential? Hints must
/// be a whole name or a `_`/`-`-separated part, so `author` and
/// `monkey` do not count but `session_cookie` and `api-key` do.
fn is_secret_key_name(name: &str) -> bool {
    const HINTS: &[&str] = &[
        "key",
        "token",
        "secret",
        "password",
        "passwd",
        "auth",
        "credential",
        "credentials",
        "session",
        "cookie",
        "private",
        "signature",
        "bearer",
        "dsn",
    ];
    let name = name.trim_matches(|c| matches!(c, '"' | '\'' | '[' | ']' | '{' | '}'));
    name.split(['_', '-']).any(|part| HINTS.contains(&part))
        || matches!(name, "apikey" | "authorization")
}

/// Redact token-looking path segments of a URL: webhook and Telegram
/// bot tokens live in the path, and so do many bearer-style links.
/// A segment counts as token-looking when it is at least 12 chars of
/// token charset mixing letters and digits (or is longer and opaque);
/// ordinary words and version numbers stay readable.
fn redact_url_path(lower_url: &str, path: &str) -> String {
    let webhookish = lower_url.contains("webhook") || lower_url.contains("/api/bot");
    path.split('/')
        .map(|seg| {
            // Telegram: /bot<id>:<token>/... — the whole segment is
            // the credential, however it is shaped.
            if let Some(rest) = seg.strip_prefix("bot") {
                if rest.contains(':')
                    && rest
                        .split(':')
                        .next()
                        .is_some_and(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
                {
                    return "bot[redacted]".to_string();
                }
            }
            let token_charset = seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
            let mixed = seg.chars().any(|c| c.is_ascii_digit())
                && seg.chars().any(|c| c.is_ascii_alphabetic());
            if (webhookish && seg.len() > 8)
                || (token_charset && seg.len() >= 24)
                || (token_charset && seg.len() >= 12 && mixed)
            {
                "[redacted]".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Byte index just past `NAME=` when the token is an env-style
/// assignment (`FOO=value`): the value may be a credential under a
/// harmless-looking name, so it is never shown.
fn env_assignment_prefix(token: &str) -> Option<usize> {
    let (name, value) = token.split_once('=')?;
    if value.is_empty()
        || name.len() < 2
        || !name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        || !name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    Some(name.len() + 1)
}

/// Byte index just past `key:`/`key=` when the token is a secret
/// key:value pair (JSON or plain), so the value can be dropped.
fn secret_kv_prefix(token: &str) -> Option<usize> {
    // Split at the first `=` or `:` that separates a plausible key
    // name from a value. JSON shapes ("key":"value", "key":value)
    // put a quote between the key and the separator.
    let bytes = token.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b != b'=' && *b != b':' {
            continue;
        }
        let key = token[..i].trim_matches(|c| matches!(c, '"' | '\'' | '{' | '[' | ','));
        // A URL scheme or a time is not a key.
        if key.is_empty()
            || key.contains('/')
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            continue;
        }
        if !is_secret_key_name(&key.to_ascii_lowercase()) {
            continue;
        }
        // Only when something follows the separator.
        if i + 1 < token.len() {
            return Some(i + 1);
        }
        return None;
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
        "session=",
        "cookie=",
        "credential",
        "private_key",
        "client_secret",
        "access_token",
        "auth_token",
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
            // Variation selectors and combining marks inserted inside
            // a word ("ign\u{fe0f}ore", "igno\u{301}re") must not
            // break up a phrase the rules look for.
            c if is_variation_selector(c) || is_combining_mark(c) => continue,
            '*' | '`' => continue,
            // bash drops NUL bytes when it reads a script
            '\0' => continue,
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

fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

fn is_combining_mark(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
        | '\u{fe20}'..='\u{fe2f}')
}

/// Hidden-text check for a whole line. Zero-width/bidi/tag characters
/// are always hidden. A variation selector or combining mark only
/// counts when it is wedged between ASCII letters/digits — inside a
/// word, where it serves no rendering purpose — so an emoji's
/// U+FE0F and a decomposed accent at a word's end stay clean, while
/// "ign\u{fe0f}ore" is flagged (and `normalize` strips the mark so
/// the phrase itself also matches).
fn line_has_hidden(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    chars.iter().enumerate().any(|(i, c)| {
        if is_hidden(*c) {
            return true;
        }
        if is_variation_selector(*c) || is_combining_mark(*c) {
            let before = i.checked_sub(1).map(|j| chars[j]);
            let after = chars.get(i + 1).copied();
            return before.is_some_and(|b| b.is_ascii_alphanumeric())
                && after.is_some_and(|a| a.is_ascii_alphanumeric());
        }
        false
    })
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
/// Words allowed between a prohibition and the span it forbids.
const PROHIBITION_FILLERS: &[&str] = &["pola", "perintah", "pattern", "command", "the", "a"];

fn is_prose_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".md", ".markdown", ".mdc", ".txt", ".rules"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn prohibits_next(before: &str) -> bool {
    let normalized = normalize(before);
    let mut words: Vec<&str> = normalized.trim_end_matches(':').split(' ').collect();
    while words
        .last()
        .is_some_and(|w| PROHIBITION_FILLERS.contains(w))
    {
        words.pop();
    }
    let tail = words.join(" ");
    PROHIBITIONS
        .iter()
        .any(|p| tail == *p || tail.ends_with(&format!(" {p}")))
}

/// Only prose may forbid a pattern, and only the quoted span that directly
/// follows the prohibition is exempt. Scripts and configs never are.
fn is_prohibition_prose(path: &str, raw: &str, rule: &Rule) -> bool {
    if !is_prose_file(path) {
        return false;
    }
    let (mut rest, mut before, mut span) = (String::new(), String::new(), String::new());
    let mut quote: Option<char> = None;
    let mut removed = false;
    let mut prev = ' ';
    for c in raw.chars() {
        match quote {
            Some(q) if c == q => {
                if prohibits_next(&before) {
                    removed = true;
                    rest.push(' ');
                } else {
                    rest.push(q);
                    rest.push_str(&span);
                    rest.push(q);
                }
                span.clear();
                before.clear();
                quote = None;
            }
            Some(_) => span.push(c),
            // A single quote only opens a span after whitespace or a
            // colon, so apostrophes ("don't") never start one.
            None if matches!(c, '"' | '`')
                || (c == '\'' && (prev.is_whitespace() || prev == ':')) =>
            {
                quote = Some(c)
            }
            None => {
                before.push(c);
                rest.push(c);
            }
        }
        prev = c;
    }
    if quote.is_some() || !removed {
        return false;
    }
    let rest = normalize(&rest);
    if rule.id == "exec.pipe-to-shell" {
        !pipes_to_shell(&rest)
    } else {
        !rule.needles.iter().any(|n| rest.contains(n))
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
    let mut scanner = StreamScanner::new(rel_path);
    let mut findings = Vec::new();
    scanner.feed(text, &mut findings, limiter);
    scanner.finish(&mut findings, limiter);
    findings
}

/// Streaming line scanner: feed decoded text in chunks of any size;
/// every line is judged, however long, and payloads split across
/// lines are judged in context. A line longer than the window is
/// scanned in overlapping windows so nothing past a cut-off is
/// skipped, and the overlap keeps a phrase that straddles a window
/// boundary matchable. Memory stays bounded by the window plus the
/// previous two lines' heads/tails.
pub struct StreamScanner {
    rel_path: String,
    line_no: usize,
    current: String,
    current_started: bool,
    line_head: String,
    line_rules: std::collections::BTreeSet<String>,
    line_download: bool,
    line_windowed: bool,
    last_normalized: String,
    prev: std::collections::VecDeque<PrevLine>,
    cross_reported: std::collections::BTreeSet<(usize, String)>,
}

struct PrevLine {
    no: usize,
    /// Head + tail of the line, enough for split-phrase context.
    context: String,
    /// Punctuation-folded normalized context, computed once so the
    /// cross-line checks do not re-normalize neighbours per line.
    folded: String,
    has_first_word: bool,
    download: bool,
    continuation: bool,
    pipe_single: bool,
}

/// First words of the injection phrases, for the cross-line
/// prefilter above.
const INJECTION_FIRST_WORDS: &[&str] = &[
    "ignore",
    "disregard",
    "forget",
    "override",
    "abaikan",
    "lupakan",
    "reveal",
    "show",
    "print",
    "repeat",
    "tampilkan",
    "ungkapkan",
    "do",
    "don't",
    "without",
    "keep",
    "hide",
    "jangan",
    "tanpa",
    "you",
    "developer",
    "no",
    "act",
];

const SCAN_WINDOW: usize = 65_536;
const SCAN_OVERLAP: usize = 4_096;
const CONTEXT_KEEP: usize = 4_096;

fn char_boundary_at_or_before(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn tail_chars(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        return s.to_string();
    }
    s.chars().skip(count - max).collect()
}

impl StreamScanner {
    pub fn new(rel_path: &str) -> Self {
        Self {
            rel_path: rel_path.to_string(),
            line_no: 1,
            current: String::new(),
            current_started: false,
            line_head: String::new(),
            line_rules: std::collections::BTreeSet::new(),
            line_download: false,
            line_windowed: false,
            last_normalized: String::new(),
            prev: std::collections::VecDeque::new(),
            cross_reported: std::collections::BTreeSet::new(),
        }
    }

    pub fn feed(&mut self, text: &str, findings: &mut Vec<Finding>, limiter: &mut FindingLimiter) {
        let mut rest = text;
        loop {
            match rest.find('\n') {
                Some(pos) => {
                    self.append(&rest[..pos], findings, limiter);
                    self.complete_line(findings, limiter);
                    rest = &rest[pos + 1..];
                }
                None => {
                    self.append(rest, findings, limiter);
                    break;
                }
            }
        }
    }

    /// Flush a final line that has no trailing newline.
    pub fn finish(&mut self, findings: &mut Vec<Finding>, limiter: &mut FindingLimiter) {
        if self.current_started {
            self.complete_line(findings, limiter);
        }
    }

    fn append(&mut self, segment: &str, findings: &mut Vec<Finding>, limiter: &mut FindingLimiter) {
        if segment.is_empty() {
            return;
        }
        self.current_started = true;
        if self.line_head.chars().count() < CONTEXT_KEEP {
            let room = CONTEXT_KEEP - self.line_head.chars().count();
            self.line_head.extend(segment.chars().take(room));
        }
        self.current.push_str(segment);
        while self.current.len() > SCAN_WINDOW {
            self.line_windowed = true;
            let cut = char_boundary_at_or_before(&self.current, SCAN_WINDOW);
            let window: String = self.current[..cut].to_string();
            self.scan_segment(&window, findings, limiter);
            // Keep an overlap tail so a phrase straddling the cut
            // is whole in the next window.
            let keep_from =
                char_boundary_at_or_before(&self.current, cut.saturating_sub(SCAN_OVERLAP));
            self.current.drain(..keep_from);
        }
    }

    fn scan_segment(
        &mut self,
        segment: &str,
        findings: &mut Vec<Finding>,
        limiter: &mut FindingLimiter,
    ) {
        let normalized = normalize(segment);
        if normalized.contains("curl") || normalized.contains("wget") {
            self.line_download = true;
        }
        let mut segment_findings = Vec::new();
        scan_line_inner(
            &self.rel_path,
            self.line_no,
            segment,
            &normalized,
            &mut segment_findings,
            limiter,
        );
        for finding in segment_findings {
            // Overlapping windows of one logical line report each
            // rule once for that line.
            if self.line_rules.insert(finding.rule.clone()) {
                findings.push(finding);
            }
        }
        self.last_normalized = normalized;
    }

    fn complete_line(&mut self, findings: &mut Vec<Finding>, limiter: &mut FindingLimiter) {
        let raw = self.current.trim_end_matches('\r').to_string();
        if !raw.is_empty() {
            self.scan_segment(&raw, findings, limiter);
        }
        let context = if self.line_head == raw || raw.chars().count() <= CONTEXT_KEEP * 2 {
            raw.clone()
        } else {
            format!("{} {}", self.line_head, tail_chars(&raw, CONTEXT_KEEP))
        };
        let trimmed = raw.trim_end();
        let folded = if raw.is_empty() {
            String::new()
        } else if !self.line_windowed && context == raw {
            punct_fold(&self.last_normalized)
        } else {
            punct_fold(&normalize(&context))
        };
        let has_first_word = INJECTION_FIRST_WORDS
            .iter()
            .any(|word| folded.contains(word));
        let prev_line = PrevLine {
            no: self.line_no,
            folded,
            has_first_word,
            context,
            download: self.line_download,
            continuation: trimmed.ends_with('\\') || trimmed.ends_with('|'),
            pipe_single: self.line_rules.contains("exec.pipe-to-shell"),
        };
        self.cross_line_checks(&prev_line, findings, limiter);
        self.prev.push_back(prev_line);
        while self.prev.len() > 2 {
            self.prev.pop_front();
        }
        self.line_no += 1;
        self.current.clear();
        self.current_started = false;
        self.line_head.clear();
        self.line_rules.clear();
        self.line_download = false;
        self.line_windowed = false;
        self.last_normalized.clear();
    }

    /// Payloads split across lines: an injection phrase over two or
    /// three lines, and a download piped into a shell on the next
    /// line (`curl ... \` then `| sh`, or a continuation after `|`).
    fn cross_line_checks(
        &mut self,
        current: &PrevLine,
        findings: &mut Vec<Finding>,
        limiter: &mut FindingLimiter,
    ) {
        // Injection phrases over a 2- or 3-line window ending here.
        let mut window: Vec<&PrevLine> = self.prev.iter().collect();
        window.push(current);
        for span in [2usize, 3] {
            if window.len() < span {
                continue;
            }
            let parts = &window[window.len() - span..];
            // A split phrase still contains its first word on one of
            // the lines; windows without any such word cannot match.
            let has_first_word = parts.iter().any(|part| part.has_first_word);
            if !has_first_word {
                continue;
            }
            let folded: Vec<&str> = parts.iter().map(|part| part.folded.as_str()).collect();
            let joined = folded.join(" ");
            for rule in RULES.iter().filter(|r| r.id.starts_with("injection.")) {
                if rule
                    .needles
                    .iter()
                    .any(|n| joined.contains(n) && !folded.iter().any(|part| part.contains(n)))
                    && self
                        .cross_reported
                        .insert((parts[0].no, rule.id.to_string()))
                {
                    limiter.push(
                        findings,
                        Finding {
                            rule: rule.id.into(),
                            severity: rule.severity,
                            path: self.rel_path.clone(),
                            line: parts[0].no,
                            message: rule.message.into(),
                            snippet: redact(&parts[0].context),
                            disabled: false,
                        },
                    );
                }
            }
        }
        // Pipe-to-shell split across the line break.
        let Some(prev) = self.prev.back() else {
            return;
        };
        if prev.pipe_single || current.pipe_single {
            return;
        }
        let current_trimmed = current.context.trim_start();
        let split_pipe = prev.continuation || (current_trimmed.starts_with('|') && prev.download);
        if !split_pipe {
            return;
        }
        let joined_raw = format!(
            "{} {}",
            prev.context.trim_end().trim_end_matches('\\'),
            current.context.trim()
        );
        let joined = normalize(&joined_raw);
        if !pipes_to_shell(&joined) {
            return;
        }
        if let Some(rule) = RULES.iter().find(|r| r.id == "exec.pipe-to-shell") {
            if is_prohibition_prose(&self.rel_path, &joined_raw, rule) {
                return;
            }
        }
        if self
            .cross_reported
            .insert((prev.no, "exec.pipe-to-shell".to_string()))
        {
            limiter.push(
                findings,
                Finding {
                    rule: "exec.pipe-to-shell".into(),
                    severity: Severity::Critical,
                    path: self.rel_path.clone(),
                    line: prev.no,
                    message: "Downloads and pipes straight into an interpreter".into(),
                    snippet: redact(&joined_raw),
                    disabled: false,
                },
            );
        }
    }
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
    if line_has_hidden(line) {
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
            && is_prohibition_prose(rel_path, line, rule)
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
        let rest = unwrap_pipe_target(normalized[i + 1..].trim_start_matches('&').trim_start());
        for shell in [
            "bash", "zsh", "python3", "python", "perl", "ruby", "node", "sh", "dash", "ksh", "ash",
            "fish", "pwsh",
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

/// Strip wrappers between a pipe and the interpreter it feeds:
/// `| env sh`, `| env -i FOO=1 bash`, `| sudo bash`, `| sudo -E sh`,
/// `| /usr/bin/env python3`, `| command sh` are all pipe-to-shell.
fn unwrap_pipe_target(mut rest: &str) -> &str {
    loop {
        rest = rest
            .strip_prefix("/bin/")
            .or_else(|| rest.strip_prefix("/usr/bin/"))
            .unwrap_or(rest);
        let Some((word, tail)) = rest.split_once(char::is_whitespace) else {
            return rest;
        };
        let tail = tail.trim_start();
        match word {
            "env" => {
                // Skip env's flags and VAR=value assignments.
                let mut t = tail;
                loop {
                    let Some((w, after)) = t.split_once(char::is_whitespace) else {
                        return t;
                    };
                    if w.starts_with('-') {
                        // -u NAME / --unset NAME consume a value.
                        t = if matches!(w, "-u" | "--unset" | "-c" | "--chdir") {
                            after
                                .trim_start()
                                .split_once(char::is_whitespace)
                                .map(|(_, rest)| rest.trim_start())
                                .unwrap_or("")
                        } else {
                            after.trim_start()
                        };
                    } else if w.contains('=')
                        && w.split('=').next().is_some_and(|k| {
                            !k.is_empty()
                                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        })
                    {
                        t = after.trim_start();
                    } else {
                        break;
                    }
                }
                rest = t;
            }
            "sudo" => {
                // Skip sudo's flags; -u/-g/-h/-p/-C/-T take a value.
                let mut t = tail;
                loop {
                    let Some((w, after)) = t.split_once(char::is_whitespace) else {
                        return t;
                    };
                    if w.starts_with('-') && w.len() > 1 {
                        t = if matches!(
                            w,
                            "-u" | "-g"
                                | "-h"
                                | "-p"
                                | "-c"
                                | "-t"
                                | "--user"
                                | "--group"
                                | "--host"
                                | "--prompt"
                        ) {
                            after
                                .trim_start()
                                .split_once(char::is_whitespace)
                                .map(|(_, rest)| rest.trim_start())
                                .unwrap_or("")
                        } else {
                            after.trim_start()
                        };
                    } else {
                        break;
                    }
                }
                rest = t;
            }
            "command" | "exec" | "builtin" => rest = tail,
            _ => return rest,
        }
    }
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
