//! Policy presets and custom policy files.
//!
//! A policy is the approval bar a scan is judged against, on top of the
//! raw findings: which severities, rules and permissions are refused
//! outright, whether unscanned entries are tolerated, and whether the
//! lock must be signed. The effective policy is embedded in
//! `skills.lock` when pinning, so it is covered by the lock signature
//! and `verify` re-applies exactly the bar that was approved — a weaker
//! policy passed on the command line cannot quietly replace it.

use crate::rules::Severity;
use crate::ScanResult;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const PRESETS: &[&str] = &["observe", "balanced", "strict"];

use crate::rules::KNOWN_PERMISSIONS;

const MAX_POLICY_BYTES: u64 = 1_048_576;

/// A path-scoped exception: this rule (exact id or `prefix.*`) is
/// tolerated in exactly this entry path, nowhere else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allow {
    pub path: String,
    pub rule: String,
    /// Why this exception exists (reviewed, not permanent by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// `YYYY-MM-DD`; after this date the exception stops applying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Content hash the exception was approved for; if the file
    /// changes, the exception stops applying until re-approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Preset name, or the `name` from a custom policy file.
    pub name: String,
    /// Scan exits 1 at/above this severity; `null` means report only.
    /// An explicit `--fail-on` on the command line overrides this.
    #[serde(default, deserialize_with = "de_severity")]
    pub fail_on: Option<Severity>,
    /// Findings at/above this severity are policy violations.
    #[serde(default, deserialize_with = "de_severity")]
    pub deny_at_or_above: Option<Severity>,
    /// Rule ids or `prefix.*` patterns that are violations at any severity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_rules: Vec<String>,
    /// Inferred permissions that are violations when an entry gains them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_permissions: Vec<String>,
    /// Entries that could not be rule-scanned (binary, dependency tree,
    /// special file) are violations.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deny_unscanned: bool,
    /// The lock must be signed: `lock` refuses without `--sign-key`,
    /// `verify` refuses an unsigned lock.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_signature: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<Allow>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Same spellings as `--fail-on`: case-insensitive, `med`/`crit` aliases.
fn de_severity<'de, D>(deserializer: D) -> Result<Option<Severity>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    match raw {
        None => Ok(None),
        Some(s) => Severity::parse(&s)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown severity: {s}"))),
    }
}

impl Policy {
    pub fn preset(name: &str) -> Result<Self, String> {
        let policy = match name {
            // Report only: findings are printed, nothing is refused.
            "observe" => Self {
                name: name.into(),
                fail_on: None,
                deny_at_or_above: None,
                deny_rules: vec![],
                deny_permissions: vec![],
                deny_unscanned: false,
                require_signature: false,
                allow: vec![],
            },
            // The default bar for approving a tree: critical findings,
            // secret access and exfiltration patterns are refused;
            // high findings fail a scan but can still be pinned after
            // a human looks at them.
            "balanced" => Self {
                name: name.into(),
                fail_on: Some(Severity::High),
                deny_at_or_above: Some(Severity::Critical),
                deny_rules: vec!["exfil.*".into()],
                deny_permissions: vec!["secret-access".into()],
                deny_unscanned: false,
                require_signature: false,
                allow: vec![],
            },
            // For trees you did not write: high findings, injection,
            // unpinned/plain-HTTP MCP servers and anything unscanned
            // are refused, and the lock must be signed.
            "strict" => Self {
                name: name.into(),
                fail_on: Some(Severity::Medium),
                deny_at_or_above: Some(Severity::High),
                deny_rules: vec![
                    "destructive.*".into(),
                    "exfil.*".into(),
                    "fs.setuid".into(),
                    "fs.symlink".into(),
                    "injection.*".into(),
                    "mcp.plain-http".into(),
                    "mcp.unpinned-remote-code".into(),
                    "network.plain-http".into(),
                    "persistence.*".into(),
                    "scan.unscanned".into(),
                    "secret.*".into(),
                ],
                deny_permissions: vec![
                    "filesystem-write".into(),
                    "persistence".into(),
                    "privilege".into(),
                    "secret-access".into(),
                ],
                deny_unscanned: true,
                require_signature: true,
                allow: vec![],
            },
            other => {
                return Err(format!(
                    "unknown preset: {other} (expected {})",
                    PRESETS.join("|")
                ))
            }
        };
        policy.normalized_inner(false)
    }

    /// Load a custom policy from a JSON file. Unknown fields, unknown
    /// permissions, malformed rule patterns and duplicate JSON keys are
    /// all refused: a typo must fail closed, not silently weaken the bar.
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|e| {
            format!(
                "cannot read policy {}: {e}",
                crate::report::display_path(path)
            )
        })?;
        if meta.len() > MAX_POLICY_BYTES {
            return Err(format!(
                "policy {} is implausibly large",
                crate::report::display_path(path)
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "policy {} is not a regular file",
                crate::report::display_path(path)
            ));
        }
        let text = crate::read_bounded_text(path, MAX_POLICY_BYTES).map_err(|e| {
            format!(
                "cannot read policy {}: {e}",
                crate::report::display_path(path)
            )
        })?;
        if crate::has_duplicate_keys(&text) {
            return Err(format!(
                "policy {} has duplicate JSON keys; refusing to read it",
                crate::report::display_path(path)
            ));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(default)]
            name: Option<String>,
            #[serde(default, deserialize_with = "de_severity")]
            fail_on: Option<Severity>,
            #[serde(default, deserialize_with = "de_severity")]
            deny_at_or_above: Option<Severity>,
            #[serde(default)]
            deny_rules: Vec<String>,
            #[serde(default)]
            deny_permissions: Vec<String>,
            #[serde(default)]
            deny_unscanned: bool,
            #[serde(default)]
            require_signature: bool,
            #[serde(default)]
            allow: Vec<Allow>,
        }
        let raw: Raw = serde_json::from_str(&text).map_err(|e| {
            format!(
                "{} is not a valid policy: {e}",
                crate::report::display_path(path)
            )
        })?;
        Self {
            name: raw.name.unwrap_or_else(|| "custom".into()),
            fail_on: raw.fail_on,
            deny_at_or_above: raw.deny_at_or_above,
            deny_rules: raw.deny_rules,
            deny_permissions: raw.deny_permissions,
            deny_unscanned: raw.deny_unscanned,
            require_signature: raw.require_signature,
            allow: raw.allow,
        }
        .normalized_inner(true)
        .and_then(|policy| {
            policy.check_refuses_something().map_err(|e| {
                format!(
                    "policy {} {e}; use --preset observe for report-only",
                    crate::report::display_path(path)
                )
            })?;
            Ok(policy)
        })
    }

    fn normalized_inner(mut self, check_preset_name: bool) -> Result<Self, String> {
        if self.name.trim().is_empty()
            || self.name.chars().count() > 64
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        {
            return Err("policy name must be 1-64 chars of letters, digits, space, - _ .".into());
        }
        for pattern in &self.deny_rules {
            validate_rule_pattern(pattern)?;
        }
        for permission in &self.deny_permissions {
            if !KNOWN_PERMISSIONS.contains(&permission.as_str()) {
                return Err(format!(
                    "unknown permission in policy: {permission:?} (expected one of {})",
                    KNOWN_PERMISSIONS.join(", ")
                ));
            }
        }
        for allow in &self.allow {
            if allow.path.is_empty()
                || allow.path.starts_with('/')
                || allow.path.split('/').any(|p| p == "..")
            {
                return Err(format!("invalid allow path in policy: {:?}", allow.path));
            }
            validate_rule_pattern_inner(&allow.rule, false)?;
            if let Some(exp) = &allow.expires {
                if !valid_date(exp) {
                    return Err(format!(
                        "invalid allow expires in policy: {exp:?} (expected YYYY-MM-DD)"
                    ));
                }
            }
            if let Some(sha) = &allow.sha256 {
                if sha.len() != 64
                    || !sha
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                {
                    return Err("invalid allow sha256 in policy (expected 64 lower hex)".into());
                }
            }
            for text in [&allow.reason, &allow.owner].into_iter().flatten() {
                if text.chars().count() > 200 || text.chars().any(|c| c.is_control()) {
                    return Err("allow reason/owner must be <=200 chars, no controls".into());
                }
            }
        }
        self.deny_rules.sort();
        self.deny_rules.dedup();
        self.deny_permissions.sort();
        self.deny_permissions.dedup();
        self.allow
            .sort_by(|a, b| (&a.path, &a.rule).cmp(&(&b.path, &b.rule)));
        self.allow.dedup();
        // A custom policy may not borrow a preset's name unless it
        // restates that preset's rules exactly.
        if check_preset_name && PRESETS.contains(&self.name.as_str()) {
            let preset = Self::preset(&self.name)?;
            if !self.same_rules(&preset) {
                return Err(format!(
                    "policy named {:?} does not match the {} preset; rename it or restate the preset",
                    self.name, self.name
                ));
            }
        }
        Ok(self)
    }

    /// Validate a policy read back from a lockfile: exactly the same
    /// rules as loading a policy file. A hand-edited lock must not be
    /// able to smuggle in a policy that merely borrows a preset name
    /// ("strict" with no rules) or refuses nothing at all; only an
    /// exact restatement of the observe preset may refuse nothing.
    pub fn validate(&self) -> Result<(), String> {
        let normalized = self.clone().normalized_inner(true)?;
        normalized.check_refuses_something()
    }

    fn refuses_nothing(&self) -> bool {
        self.fail_on.is_none()
            && self.deny_at_or_above.is_none()
            && self.deny_rules.is_empty()
            && self.deny_permissions.is_empty()
            && !self.deny_unscanned
            && !self.require_signature
    }

    fn check_refuses_something(&self) -> Result<(), String> {
        if self.refuses_nothing()
            && !(self.name == "observe"
                && Self::preset("observe").is_ok_and(|preset| self.same_rules(&preset)))
        {
            return Err("refuses nothing".into());
        }
        Ok(())
    }

    /// The severity ceiling violations are judged against. When
    /// `fail_on` is the only finding bar a policy sets (no
    /// deny_at_or_above, deny_rules, deny_permissions or
    /// deny_unscanned), it is enforced as the deny ceiling too, so a
    /// fail_on-only policy cannot be pinned or verified past. When a
    /// real deny bar exists (balanced, strict), fail_on stays what it
    /// always was: the scan exit threshold.
    fn effective_deny_ceiling(&self) -> Option<Severity> {
        if self.deny_at_or_above.is_some() {
            return self.deny_at_or_above;
        }
        // Permission and coverage bars are not finding bars: adding one
        // must not switch `fail_on` off.
        if self.deny_rules.is_empty() {
            return self.fail_on;
        }
        None
    }

    /// This policy with lists sorted/deduped, for comparison.
    pub fn normalized_clone(&self) -> Self {
        self.clone()
            .normalized_inner(false)
            .unwrap_or_else(|_| self.clone())
    }

    /// Same effective bar, ignoring the display name: a custom file that
    /// restates a preset's rules is the same policy.
    pub fn same_rules(&self, other: &Self) -> bool {
        let (mut a, mut b) = (self.normalized_clone(), other.normalized_clone());
        a.name.clear();
        b.name.clear();
        a == b
    }

    fn allowed_for(&self, path: &str, rule: &str, sha256: Option<&str>) -> bool {
        self.allow.iter().any(|a| {
            a.path == path
                && rule_matches(&a.rule, rule)
                && a.expires
                    .as_deref()
                    .is_none_or(|exp| exp >= today_utc().as_str())
                && match (&a.sha256, sha256) {
                    (None, _) => true,
                    (Some(want), Some(got)) => want == got,
                    (Some(_), None) => false,
                }
        })
    }

    /// Judge a scan against this policy. One violation per offending
    /// finding/entry, in scan order.
    pub fn evaluate(&self, scan: &ScanResult) -> Vec<String> {
        let mut violations = Vec::new();
        for f in &scan.findings {
            if f.disabled {
                // Recorded for review, but a disabled MCP server does
                // not run; enabling it changes the config hash and
                // the finding returns at full severity.
                continue;
            }
            let sha = scan
                .entries
                .iter()
                .find(|e| e.path == f.path)
                .map(|e| e.sha256.as_str());
            if self.allowed_for(&f.path, &f.rule, sha) {
                continue;
            }
            let denied_rule = self.deny_rules.iter().find(|p| rule_matches(p, &f.rule));
            if let Some(pattern) = denied_rule {
                violations.push(format!(
                    "{}:{} rule {} denied by policy {} (pattern {})",
                    f.path, f.line, f.rule, self.name, pattern
                ));
            } else if self
                .effective_deny_ceiling()
                .is_some_and(|ceiling| f.severity >= ceiling)
            {
                violations.push(format!(
                    "{}:{} {} finding {} denied by policy {} (deny_at_or_above {})",
                    f.path,
                    f.line,
                    f.severity.label(),
                    f.rule,
                    self.name,
                    self.effective_deny_ceiling()
                        .expect("checked above")
                        .label()
                ));
            }
        }
        for entry in &scan.entries {
            for permission in &entry.permissions {
                if self.deny_permissions.contains(permission)
                    && !self.allowed_for(
                        &entry.path,
                        &format!("permission:{permission}"),
                        Some(&entry.sha256),
                    )
                {
                    violations.push(format!(
                        "{}: permission {} denied by policy {}",
                        entry.path, permission, self.name
                    ));
                }
            }
            if self.deny_unscanned && entry.unscanned.is_some() {
                violations.push(format!(
                    "{}: not rule-scanned ({}) denied by policy {}",
                    entry.path,
                    entry.unscanned.as_deref().unwrap_or("unscanned"),
                    self.name
                ));
            }
        }
        violations
    }

    /// Judge pinned entries alone (no fresh scan): used by `sign`, so
    /// signing cannot bless a lock that violates its own embedded
    /// policy. Entry rules/permissions/unscanned carry enough data.
    pub fn evaluate_entries(&self, entries: &[crate::Entry]) -> Vec<String> {
        let mut violations = Vec::new();
        for entry in entries {
            // Mirror evaluate()'s per-finding disabled semantics: a
            // rule recorded in `disabled_rules` came only from
            // disabled servers, so it is not a live violation even
            // when an enabled benign server shares the config.
            // Older locks carry no `disabled_rules`; for those, fall
            // back to the all-servers-disabled approximation.
            let all_mcp_disabled = !entry.mcp_servers.is_empty()
                && entry.mcp_servers.iter().all(|server| server.disabled);
            for rule in &entry.rules {
                if entry.disabled_rules.contains(rule) {
                    continue;
                }
                if entry.disabled_rules.is_empty() && all_mcp_disabled && rule.starts_with("mcp.") {
                    continue;
                }
                if self.allowed_for(&entry.path, rule, Some(&entry.sha256)) {
                    continue;
                }
                if let Some(pattern) = self.deny_rules.iter().find(|p| rule_matches(p, rule)) {
                    violations.push(format!(
                        "{}: rule {} denied by policy {} (pattern {})",
                        entry.path, rule, self.name, pattern
                    ));
                } else if let (Some(ceiling), Some(severity)) = (
                    self.effective_deny_ceiling(),
                    crate::rules::severity_of(rule),
                ) {
                    if severity >= ceiling {
                        violations.push(format!(
                            "{}: {} finding {} denied by policy {} (deny_at_or_above {})",
                            entry.path,
                            severity.label(),
                            rule,
                            self.name,
                            ceiling.label()
                        ));
                    }
                }
            }
            for permission in &entry.permissions {
                if self.deny_permissions.contains(permission)
                    && !self.allowed_for(
                        &entry.path,
                        &format!("permission:{permission}"),
                        Some(&entry.sha256),
                    )
                {
                    violations.push(format!(
                        "{}: permission {} denied by policy {}",
                        entry.path, permission, self.name
                    ));
                }
            }
            if self.deny_unscanned && entry.unscanned.is_some() {
                violations.push(format!(
                    "{}: not rule-scanned ({}) denied by policy {}",
                    entry.path,
                    entry.unscanned.as_deref().unwrap_or("unscanned"),
                    self.name
                ));
            }
        }
        violations
    }
}

/// Exact rule id, `prefix.*`, or `*` for everything.
pub fn rule_matches(pattern: &str, rule: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return rule.len() > prefix.len()
            && rule.starts_with(prefix)
            && rule.as_bytes()[prefix.len()] == b'.';
    }
    pattern == rule
}

fn validate_rule_pattern(pattern: &str) -> Result<(), String> {
    if pattern.starts_with("permission:") {
        return Err(format!(
            "invalid rule pattern in policy: {pattern:?} (permission: patterns belong in allow)"
        ));
    }
    validate_rule_pattern_inner(pattern, true)
}

fn validate_rule_pattern_inner(pattern: &str, allow_star: bool) -> Result<(), String> {
    // `permission:<name>` is only meaningful in allow exceptions.
    if let Some(permission) = pattern.strip_prefix("permission:") {
        return if KNOWN_PERMISSIONS.contains(&permission) {
            Ok(())
        } else {
            Err(format!("unknown permission in policy pattern: {pattern:?}"))
        };
    }
    let body = pattern.strip_suffix(".*").unwrap_or(pattern);
    let shaped = !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
        && !body.starts_with('.')
        && !body.ends_with('.')
        && !body.contains("..");
    // A pattern must name a real rule (or a prefix of one): a typo like
    // `exfil.webook` would otherwise fail open, never matching anything.
    let known = crate::rules::known_rule_ids();
    let matches_known = pattern == "*" || known.iter().any(|id| rule_matches(pattern, id));
    if shaped && matches_known && (allow_star || pattern != "*") {
        Ok(())
    } else {
        Err(format!(
            "invalid rule pattern in policy: {pattern:?} (expected a known rule id or prefix.*)"
        ))
    }
}

pub fn violations_text(policy: &Policy, violations: &[String]) -> String {
    if violations.is_empty() {
        return format!("policy {}: OK\n", policy.name);
    }
    let mut out = format!(
        "POLICY VIOLATIONS ({}): {} violation(s)\n",
        policy.name,
        violations.len()
    );
    for v in violations {
        out.push_str(&format!("  {}\n", crate::report::sanitize(v)));
    }
    out
}

fn valid_date(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (
        parts[0].parse::<i64>(),
        parts[1].parse::<u32>(),
        parts[2].parse::<u32>(),
    ) else {
        return false;
    };
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    // Real calendar dates only: 2026-02-31 is not a date, and
    // February has 29 days only in leap years.
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    d <= days_in_month
}

/// Today in UTC as YYYY-MM-DD (civil-from-days, no date dependency).
fn today_utc() -> String {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}
