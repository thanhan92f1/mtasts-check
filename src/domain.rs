//! Domain names: normalisation and MTA-STS `mx` pattern matching.

use std::fmt;

use serde::{Serialize, Serializer};

/// Normalises a domain name typed by a user: surrounding whitespace and one
/// trailing dot are removed and ASCII letters are lowercased.
///
/// Internationalised names must be given in their A-label (punycode) form,
/// as RFC 8461 section 3.2 also requires for `mx` patterns.
///
/// # Errors
///
/// Returns a human-readable message when the name is not a syntactically
/// valid host name.
pub fn normalize_domain(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if name.is_empty() {
        return Err("the domain name is empty".to_string());
    }
    if !name.is_ascii() {
        return Err(format!(
            "{trimmed:?} is not ASCII; use the A-label (punycode) form, for example xn--bcher-kva.example"
        ));
    }
    if name.len() > 253 {
        return Err(format!("{trimmed:?} is longer than 253 characters"));
    }
    let lower = name.to_ascii_lowercase();
    for label in lower.split('.') {
        check_label(label).map_err(|e| format!("invalid domain name {trimmed:?}: {e}"))?;
    }
    Ok(lower)
}

/// Normalises a host name received from DNS for comparisons: lowercase and
/// without the trailing root dot. Unlike [`normalize_domain`] it never fails.
pub(crate) fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Checks one label against the LDH rule (letters, digits, hyphen; no
/// leading or trailing hyphen; 1 to 63 octets).
fn check_label(label: &str) -> Result<(), String> {
    if label.is_empty() {
        return Err("empty label".to_string());
    }
    if label.len() > 63 {
        return Err(format!("label {label:?} is longer than 63 characters"));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "label {label:?} may only contain letters, digits and '-'"
        ));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(format!("label {label:?} starts or ends with '-'"));
    }
    Ok(())
}

/// One `mx` pattern from an MTA-STS policy, such as `mail.example.com` or
/// `*.example.net`.
///
/// Matching follows RFC 8461 section 4.1: comparisons are case-insensitive
/// and a wildcard replaces exactly one, left-most label, so `*.example.com`
/// matches `mx1.example.com` but neither `example.com` nor
/// `a.b.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MxPattern {
    wildcard: bool,
    base: String,
}

impl MxPattern {
    /// Parses a pattern (the value of one `mx:` line).
    ///
    /// # Errors
    ///
    /// Returns a message when the pattern does not match the grammar
    /// `["*."] Domain` of RFC 8461 section 3.2, for example `*`,
    /// `mx*.example.com`, `*.*.example.com` or a name with a trailing dot.
    pub fn parse(pattern: &str) -> Result<Self, String> {
        if pattern.is_empty() {
            return Err("empty mx pattern".to_string());
        }
        let (wildcard, base) = match pattern.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        if base.contains('*') || base.is_empty() {
            return Err(format!(
                "invalid mx pattern {pattern:?}: a wildcard may only replace the whole left-most label, as in \"*.example.com\""
            ));
        }
        if base.ends_with('.') {
            return Err(format!(
                "invalid mx pattern {pattern:?}: remove the trailing dot (policy names are written without it)"
            ));
        }
        if !base.is_ascii() {
            return Err(format!(
                "invalid mx pattern {pattern:?}: internationalised names must use the A-label (punycode) form"
            ));
        }
        for label in base.split('.') {
            check_label(label).map_err(|e| format!("invalid mx pattern {pattern:?}: {e}"))?;
        }
        Ok(Self {
            wildcard,
            base: base.to_ascii_lowercase(),
        })
    }

    /// Whether the pattern starts with `*.`.
    pub fn is_wildcard(&self) -> bool {
        self.wildcard
    }

    /// Returns true when `host` (an MX exchange name, with or without the
    /// trailing dot) is covered by this pattern.
    pub fn matches(&self, host: &str) -> bool {
        let host = normalize_host(host);
        if self.wildcard {
            match host.split_once('.') {
                Some((first, rest)) => !first.is_empty() && rest == self.base,
                None => false,
            }
        } else {
            host == self.base
        }
    }
}

impl fmt::Display for MxPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.wildcard {
            write!(f, "*.{}", self.base)
        } else {
            f.write_str(&self.base)
        }
    }
}

impl Serialize for MxPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_trailing_dot() {
        assert_eq!(normalize_domain(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(
            normalize_domain("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn rejects_bad_domains() {
        for bad in [
            "",
            ".",
            "exa mple.com",
            "-a.example",
            "a..example",
            "bücher.example",
            "a_b.example",
        ] {
            assert!(normalize_domain(bad).is_err(), "{bad:?} should be rejected");
        }
        let long_label = format!("{}.example", "a".repeat(64));
        assert!(normalize_domain(&long_label).is_err());
        let long_name = format!("{}example", "abcdefghi.".repeat(25));
        assert!(normalize_domain(&long_name).is_err());
    }

    #[test]
    fn exact_pattern_matches_case_insensitively() {
        let p = MxPattern::parse("Mail.Example.com").unwrap();
        assert!(p.matches("mail.example.com"));
        assert!(p.matches("MAIL.EXAMPLE.COM."));
        assert!(!p.matches("mail2.example.com"));
        assert!(!p.matches("example.com"));
        assert!(!p.is_wildcard());
        assert_eq!(p.to_string(), "mail.example.com");
    }

    #[test]
    fn wildcard_covers_exactly_one_label() {
        // The examples of RFC 8461 section 4.1.
        let p = MxPattern::parse("*.example.com").unwrap();
        assert!(p.is_wildcard());
        assert!(p.matches("mail.example.com"));
        assert!(p.matches("MX1.example.com."));
        assert!(!p.matches("example.com"));
        assert!(!p.matches("foo.bar.example.com"));
        assert!(!p.matches(".example.com"));
        assert!(!p.matches("mail.example.net"));
        assert!(!p.matches("mailexample.com"));
        assert_eq!(p.to_string(), "*.example.com");
    }

    #[test]
    fn rejects_invalid_patterns() {
        for bad in [
            "",
            "*",
            "*.",
            "mx*.example.com",
            "*.*.example.com",
            "mail.*.example.com",
            "mail.example.com.",
            "mail..example.com",
            "mail_1.example.com",
            "mail example.com",
            "post.bücher.example",
        ] {
            assert!(MxPattern::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn serializes_as_string() {
        let p = MxPattern::parse("*.example.net").unwrap();
        assert_eq!(serde_json::to_string(&p).unwrap(), "\"*.example.net\"");
    }
}
