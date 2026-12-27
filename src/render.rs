//! Human-readable text output.

use std::fmt::Write as _;

use crate::check::{Report, Severity};
use crate::policy::LineEndings;
use crate::smtp::SmtpResult;

fn label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "[INFO]",
        Severity::Warning => "[WARN]",
        Severity::Error => "[FAIL]",
    }
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("{n} {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// Formats seconds as a short duration, such as `7d` or `1d 2h`.
fn duration(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (hours, rest) = (rest / 3_600, rest % 3_600);
    let minutes = rest / 60;
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 && days == 0 {
        parts.push(format!("{minutes}m"));
    }
    if parts.is_empty() {
        format!("{seconds}s")
    } else {
        parts.join(" ")
    }
}

/// Renders a report as plain text (no colours, no Unicode decoration).
pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    let errors = report.count(Severity::Error);
    let warnings = report.count(Severity::Warning);
    let _ = writeln!(
        out,
        "MTA-STS check for {}: {} ({}, {})",
        report.domain,
        report.status.to_ascii_uppercase(),
        plural(errors, "error"),
        plural(warnings, "warning")
    );

    let _ = writeln!(out, "\nTXT {}", report.sts_record.name);
    if report.sts_record.records.is_empty() {
        let _ = writeln!(out, "  (no TXT records)");
    }
    for record in &report.sts_record.records {
        let _ = writeln!(out, "  {record}");
    }
    if let Some(parsed) = &report.sts_record.parsed {
        let _ = writeln!(out, "  id: {}", parsed.id);
    }

    let policy = &report.policy;
    let _ = writeln!(out, "\nPolicy {}", policy.url);
    if let Some(status) = policy.status {
        let mut details = vec![format!("HTTP {status}")];
        if let Some(content_type) = &policy.content_type {
            details.push(content_type.clone());
        }
        if let Some(size) = policy.size {
            details.push(plural(size, "byte"));
        }
        match policy.line_endings {
            Some(LineEndings::Crlf) => details.push("CRLF line endings".to_string()),
            Some(LineEndings::Lf) => details.push("LF line endings".to_string()),
            Some(LineEndings::Mixed) => details.push("mixed line endings".to_string()),
            Some(LineEndings::None) | None => {}
        }
        let _ = writeln!(out, "  {}", details.join(", "));
    } else {
        let _ = writeln!(out, "  (not fetched)");
    }
    if let Some(p) = &policy.policy {
        let _ = writeln!(
            out,
            "  mode: {}, max_age: {} ({})",
            p.mode,
            p.max_age,
            duration(p.max_age)
        );
        if !p.mx.is_empty() {
            let patterns: Vec<String> = p.mx.iter().map(ToString::to_string).collect();
            let _ = writeln!(out, "  mx: {}", patterns.join(", "));
        }
    }

    let _ = writeln!(out, "\nMX hosts");
    if report.mx.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for mx in &report.mx {
        let preference = mx
            .preference
            .map_or_else(|| "-".to_string(), |p| p.to_string());
        let mut line = format!("  {preference:>5} {}", mx.host);
        if policy.policy.is_some() {
            match &mx.matched_by {
                Some(pattern) => {
                    let _ = write!(line, "  matched by {pattern}");
                }
                None => line.push_str("  NOT MATCHED"),
            }
        }
        if !mx.tlsa.is_empty() {
            let _ = write!(line, "  TLSA: {}", mx.tlsa.len());
        }
        match &mx.smtp {
            Some(SmtpResult::Ok {
                tls_version,
                cipher_suite,
            }) => {
                let _ = write!(line, "  STARTTLS ok ({tls_version}, {cipher_suite})");
            }
            Some(SmtpResult::Failed { stage, .. }) => {
                let _ = write!(line, "  STARTTLS failed ({stage:?})");
            }
            None => {}
        }
        let _ = writeln!(out, "{line}");
    }

    let _ = writeln!(out, "\nTXT {}", report.tlsrpt.name);
    if report.tlsrpt.records.is_empty() {
        let _ = writeln!(out, "  (no TXT records)");
    }
    for record in &report.tlsrpt.records {
        let _ = writeln!(out, "  {record}");
    }

    let _ = writeln!(out, "\nFindings");
    if report.findings.is_empty() {
        let _ = writeln!(out, "  none: everything checked is in order");
    }
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "  {} {}: {}",
            label(finding.severity),
            finding.code,
            finding.message
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration(0), "0s");
        assert_eq!(duration(59), "59s");
        assert_eq!(duration(300), "5m");
        assert_eq!(duration(86_400), "1d");
        assert_eq!(duration(604_800), "7d");
        assert_eq!(duration(90_000), "1d 1h");
        assert_eq!(duration(3_660), "1h 1m");
    }

    #[test]
    fn plurals() {
        assert_eq!(plural(1, "error"), "1 error");
        assert_eq!(plural(0, "error"), "0 errors");
    }
}
