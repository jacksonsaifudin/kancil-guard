//! Text, Markdown and SARIF reports. Snippets arrive pre-redacted;
//! control characters are stripped so a hostile file name cannot spoof
//! a terminal or CI log.

use crate::lockfile::Drift;
use crate::rules::Severity;
use crate::ScanResult;
use serde_json::json;

pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e01ef}')
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Sanitize while keeping line breaks, for multi-line messages that
/// embed strings from a lockfile or the filesystem.
pub fn sanitize_multiline(s: &str) -> String {
    s.lines().map(sanitize).collect::<Vec<_>>().join("\n")
}

fn md_escape(s: &str) -> String {
    // Escape HTML as well as Markdown: a file named
    // `<img src=x onerror=...>` must stay inert text in a rendered
    // report, not become markup.
    sanitize(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

/// A filesystem path rendered for a message, sanitized: a hostile
/// file name (escape sequences, newlines) must not inject terminal
/// escapes or fake log lines through a warning or error.
pub fn display_path(path: &std::path::Path) -> String {
    sanitize(&path.display().to_string())
}

/// Write to stdout/stderr ignoring write errors. A closed pipe
/// (`kancil-guard scan ... | head`) is not a crash: the command's
/// exit code still reports its result, and no panic (exit 101)
/// escapes. Other write errors are likewise not allowed to mask
/// the result code.
pub fn write_stdout(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

pub fn write_stderr(text: &str) {
    use std::io::Write;
    let mut out = std::io::stderr().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

pub fn summary_line(scan: &ScanResult) -> String {
    format!(
        "{} entries, {} findings ({} critical, {} high, {} medium, {} low)",
        scan.entries.len(),
        scan.findings.len(),
        scan.count(Severity::Critical),
        scan.count(Severity::High),
        scan.count(Severity::Medium),
        scan.count(Severity::Low)
    )
}

pub fn text(scan: &ScanResult) -> String {
    let mut out = String::new();
    for f in &scan.findings {
        out.push_str(&format!(
            "{}:{} [{}] {} — {}\n    {}\n",
            sanitize(&f.path),
            f.line,
            f.severity.label(),
            f.rule,
            sanitize(&f.message),
            sanitize(&f.snippet)
        ));
    }
    out.push_str(&summary_line(scan));
    out.push('\n');
    let unscanned = scan
        .entries
        .iter()
        .filter(|e| e.unscanned.is_some())
        .count();
    if unscanned > 0 {
        out.push_str(&format!("({unscanned} entries pinned but not fully rule-scanned; see scan.unscanned / fs.dependency-tree)\n"));
    }
    out
}

pub fn markdown(scan: &ScanResult) -> String {
    let mut out = String::from("# kancil-guard report\n\n");
    out.push_str(&format!("{}\n\n", summary_line(scan)));
    if scan.findings.is_empty() {
        out.push_str("No findings.\n");
        return out;
    }
    out.push_str("| Severity | Rule | Location | Finding |\n|---|---|---|---|\n");
    for f in &scan.findings {
        out.push_str(&format!(
            "| {} | `{}` | `{}:{}` | {} |\n",
            f.severity.label(),
            md_escape(&f.rule),
            md_escape(&f.path),
            f.line,
            md_escape(&f.message)
        ));
    }
    out.push_str("\nFindings flag patterns for human review; they are not proof of malice.\n");
    out
}

pub fn sarif(scan: &ScanResult) -> String {
    sarif_with_policy(scan, &[])
}

/// SARIF stays valid JSON with a policy applied: violations ride along
/// as `policy.violation` results instead of trailing text.
pub fn sarif_with_policy(scan: &ScanResult, violations: &[String]) -> String {
    let mut rule_ids: Vec<&str> = scan.findings.iter().map(|f| f.rule.as_str()).collect();
    if !violations.is_empty() {
        rule_ids.push("policy.violation");
    }
    rule_ids.sort();
    rule_ids.dedup();
    let rules: Vec<_> = rule_ids
        .iter()
        .map(|id| json!({ "id": id, "name": id.replace('.', "_") }))
        .collect();
    let mut results: Vec<_> = scan
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule,
                "level": f.severity.sarif_level(),
                "message": { "text": sanitize(&f.message) },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": sanitize(&f.path) },
                    "region": { "startLine": f.line, "snippet": { "text": sanitize(&f.snippet) } }
                }}]
            })
        })
        .collect();
    for v in violations {
        results.push(json!({
            "ruleId": "policy.violation",
            "level": "error",
            "message": { "text": sanitize(v) }
        }));
    }
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{ "tool": { "driver": {
            "name": "kancil-guard", "version": env!("CARGO_PKG_VERSION"), "rules": rules
        }}, "results": results }]
    });
    serde_json::to_string_pretty(&doc).expect("sarif serializes") + "\n"
}

pub fn drift_text(drift: &Drift) -> String {
    if drift.is_clean() {
        return "OK: everything matches skills.lock\n".into();
    }
    let mut out = String::from("DRIFT from skills.lock:\n");
    for p in &drift.added {
        out.push_str(&format!("  added:   {}\n", sanitize(p)));
    }
    for p in &drift.removed {
        out.push_str(&format!("  removed: {}\n", sanitize(p)));
    }
    for line in &drift.changed {
        out.push_str(&format!("  changed: {}\n", sanitize(line)));
    }
    out.push_str("Review the changes, then re-run `kancil-guard lock` to approve them.\n");
    out
}
