//! Strict parser for the MTA-STS policy file (RFC 8461 section 3.2).
//!
//! The grammar is:
//!
//! ```text
//! sts-policy-record = sts-policy-field *WSP
//!                     *(sts-policy-term sts-policy-field *WSP)
//!                     [sts-policy-term]
//! sts-policy-term   = LF / CRLF
//! sts-policy-field-delim = ":" *WSP
//! ```
//!
//! Both CRLF and bare LF line endings are therefore valid, and so is a file
//! that mixes them or lacks a final line ending. A bare CR is not a line
//! ending and is rejected.
//!
//! Deviations from the grammar that real senders are known to tolerate are
//! reported as warnings rather than errors: blank lines and whitespace-only
//! lines. Everything else that breaks the grammar (leading whitespace,
//! whitespace before the colon, non-ASCII bytes, invalid values) is an
//! error, because at least some senders will then treat the domain as
//! having no valid policy.

use serde::Serialize;

use crate::domain::MxPattern;

/// The largest `max_age` allowed by RFC 8461 section 3.2 (one year).
pub const MAX_AGE_LIMIT: u64 = 31_557_600;

/// The policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Senders must not deliver to MX hosts that fail validation.
    Enforce,
    /// Senders deliver anyway but report failures through TLS-RPT.
    Testing,
    /// The policy is being withdrawn.
    None,
}

impl Mode {
    fn parse(value: &str) -> Option<Self> {
        // The grammar uses %s"..." strings: the values are case-sensitive.
        match value {
            "enforce" => Some(Self::Enforce),
            "testing" => Some(Self::Testing),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    /// The value as written in a policy file.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Testing => "testing",
            Self::None => "none",
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A syntactically valid policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Policy {
    /// The `mode` field.
    pub mode: Mode,
    /// The `max_age` field in seconds.
    pub max_age: u64,
    /// All `mx` patterns, in file order, without duplicates.
    pub mx: Vec<MxPattern>,
    /// Fields this parser does not know, as `(name, value)` pairs.
    pub extensions: Vec<(String, String)>,
}

/// One problem found while parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyIssue {
    /// 1-based line number, or 0 for problems with the file as a whole.
    pub line: usize,
    /// Human-readable description.
    pub message: String,
}

impl std::fmt::Display for PolicyIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

/// The line endings used by a policy file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LineEndings {
    /// Every line ends with CRLF.
    Crlf,
    /// Every line ends with LF.
    Lf,
    /// Both CRLF and LF are used (valid, but unusual).
    Mixed,
    /// The file is a single line without a line ending.
    None,
}

/// The result of [`parse_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParsedPolicy {
    /// The policy, present exactly when `errors` is empty.
    pub policy: Option<Policy>,
    /// Violations that make the policy invalid.
    pub errors: Vec<PolicyIssue>,
    /// Problems that most senders tolerate.
    pub warnings: Vec<PolicyIssue>,
    /// The line endings found in the file.
    pub line_endings: LineEndings,
}

/// Splits a document into lines on LF and CRLF, counting each kind.
fn split_lines(text: &str) -> (Vec<&str>, LineEndings) {
    let mut lines = Vec::new();
    let (mut crlf, mut lf) = (0usize, 0usize);
    let mut rest = text;
    while let Some(pos) = rest.find('\n') {
        let line = &rest[..pos];
        if let Some(stripped) = line.strip_suffix('\r') {
            crlf += 1;
            lines.push(stripped);
        } else {
            lf += 1;
            lines.push(line);
        }
        rest = &rest[pos + 1..];
    }
    if !rest.is_empty() {
        lines.push(rest);
    }
    let endings = match (crlf, lf) {
        (0, 0) => LineEndings::None,
        (_, 0) => LineEndings::Crlf,
        (0, _) => LineEndings::Lf,
        _ => LineEndings::Mixed,
    };
    (lines, endings)
}

fn is_wsp(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// `(ALPHA / DIGIT) *31(ALPHA / DIGIT / "_" / "-" / ".")`
pub(crate) fn is_valid_field_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `1*(%x21-3A / %x3C / %x3E-7E)`: visible ASCII except ';' and '='.
pub(crate) fn is_valid_extension_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b';' && b != b'=')
}

/// Field names people write by mistake, with the name they meant.
fn suggest_field(name: &str) -> Option<&'static str> {
    let folded: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match folded.as_str() {
        "version" | "v" => Some("version"),
        "mode" => Some("mode"),
        "maxage" => Some("max_age"),
        "mx" => Some("mx"),
        _ => None,
    }
}

struct Seen {
    line: usize,
}

/// Parses a policy file.
///
/// The returned [`ParsedPolicy`] carries the policy when the file is valid,
/// plus every error and warning found (the parser does not stop at the
/// first problem).
///
/// ```
/// use mtasts_check::{parse_policy, Mode};
///
/// let parsed = parse_policy("version: STSv1\r\nmode: enforce\r\nmx: *.example.com\r\nmax_age: 604800\r\n");
/// let policy = parsed.policy.expect("valid policy");
/// assert_eq!(policy.mode, Mode::Enforce);
/// assert!(policy.mx[0].matches("mx1.example.com"));
/// ```
pub fn parse_policy(text: &str) -> ParsedPolicy {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let issue = |line: usize, message: String| PolicyIssue { line, message };

    let (lines, line_endings) = split_lines(text);
    if text.starts_with('\u{feff}') {
        errors.push(issue(
            1,
            "the file starts with a UTF-8 byte order mark; save it without BOM".to_string(),
        ));
    }

    let mut version: Option<Seen> = None;
    let mut mode: Option<(Seen, Option<Mode>)> = None;
    let mut max_age: Option<(Seen, Option<u64>)> = None;
    let mut mx: Vec<MxPattern> = Vec::new();
    let mut extensions = Vec::new();

    for (index, raw) in lines.iter().enumerate() {
        let n = index + 1;
        let line = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        if line.is_empty() {
            warnings.push(issue(
                n,
                "blank line; the RFC 8461 grammar does not allow empty lines, although most senders skip them".to_string(),
            ));
            continue;
        }
        if line.chars().all(is_wsp) {
            warnings.push(issue(
                n,
                "line contains only whitespace; most senders skip it, but the RFC 8461 grammar does not allow it".to_string(),
            ));
            continue;
        }
        if line.contains('\r') {
            errors.push(issue(
                n,
                "contains a bare CR; lines must end with LF or CRLF".to_string(),
            ));
            continue;
        }
        if !line.is_ascii() || line.chars().any(|c| c.is_ascii_control() && c != '\t') {
            errors.push(issue(
                n,
                "contains non-ASCII or control characters".to_string(),
            ));
            continue;
        }
        if line.starts_with(is_wsp) {
            errors.push(issue(
                n,
                "starts with whitespace; field names must begin at the start of the line"
                    .to_string(),
            ));
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            errors.push(issue(n, format!("{line:?} is not a \"name: value\" field")));
            continue;
        };
        if name.ends_with(is_wsp) {
            errors.push(issue(
                n,
                format!(
                    "whitespace between {:?} and ':' is not allowed",
                    name.trim_end()
                ),
            ));
            continue;
        }
        if !is_valid_field_name(name) {
            errors.push(issue(n, format!("invalid field name {name:?}")));
            continue;
        }
        let value = value.trim_matches(is_wsp);

        match name {
            "version" | "mode" | "max_age" => {
                let first = match name {
                    "version" => version.as_ref().map(|s| s.line),
                    "mode" => mode.as_ref().map(|(s, _)| s.line),
                    _ => max_age.as_ref().map(|(s, _)| s.line),
                };
                if let Some(first) = first {
                    warnings.push(issue(
                        n,
                        format!("duplicate {name} field ignored; senders use the first one (line {first})"),
                    ));
                    continue;
                }
            }
            _ => {}
        }

        match name {
            "version" => {
                version = Some(Seen { line: n });
                if value != "STSv1" {
                    errors.push(issue(
                        n,
                        format!("version must be \"STSv1\" (case-sensitive), found {value:?}"),
                    ));
                }
            }
            "mode" => {
                let parsed = Mode::parse(value);
                if parsed.is_none() {
                    errors.push(issue(
                        n,
                        format!("invalid mode {value:?}; expected \"enforce\", \"testing\" or \"none\" (case-sensitive)"),
                    ));
                }
                mode = Some((Seen { line: n }, parsed));
            }
            "max_age" => {
                let parsed = parse_max_age(value);
                if let Err(message) = &parsed {
                    errors.push(issue(n, message.clone()));
                }
                max_age = Some((Seen { line: n }, parsed.ok()));
            }
            "mx" => match MxPattern::parse(value) {
                Ok(pattern) => {
                    if mx.contains(&pattern) {
                        warnings.push(issue(n, format!("duplicate mx pattern {pattern}")));
                    } else {
                        mx.push(pattern);
                    }
                }
                Err(message) => errors.push(issue(n, message)),
            },
            other => {
                if let Some(meant) = suggest_field(other) {
                    warnings.push(issue(
                        n,
                        format!("unknown field {other:?} is ignored; field names are case-sensitive, did you mean {meant:?}?"),
                    ));
                } else if !is_valid_extension_value(value) {
                    warnings.push(issue(
                        n,
                        format!("extension field {other:?} has an invalid value {value:?}"),
                    ));
                }
                extensions.push((other.to_string(), value.to_string()));
            }
        }
    }

    if lines.is_empty() || lines.iter().all(|l| l.trim_matches(is_wsp).is_empty()) {
        errors.push(issue(0, "the policy is empty".to_string()));
    } else {
        if version.is_none() {
            errors.push(issue(
                0,
                "missing required field \"version: STSv1\"".to_string(),
            ));
        }
        if mode.is_none() {
            errors.push(issue(0, "missing required field \"mode\"".to_string()));
        }
        if max_age.is_none() {
            errors.push(issue(0, "missing required field \"max_age\"".to_string()));
        }
    }

    let mode = mode.and_then(|(_, m)| m);
    if matches!(mode, Some(Mode::Enforce | Mode::Testing)) && mx.is_empty() {
        errors.push(issue(
            0,
            "at least one \"mx\" field is required unless the mode is \"none\"".to_string(),
        ));
    }

    let policy = match (errors.is_empty(), mode, max_age.and_then(|(_, a)| a)) {
        (true, Some(mode), Some(max_age)) => Some(Policy {
            mode,
            max_age,
            mx,
            extensions,
        }),
        _ => None,
    };

    ParsedPolicy {
        policy,
        errors,
        warnings,
        line_endings,
    }
}

/// `max_age`: `1*10(DIGIT)`, at most [`MAX_AGE_LIMIT`].
fn parse_max_age(value: &str) -> Result<u64, String> {
    if value.is_empty() {
        return Err("max_age is empty".to_string());
    }
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "max_age must be a plain number of seconds, found {value:?}"
        ));
    }
    if value.len() > 10 {
        return Err(format!("max_age {value} has more than 10 digits"));
    }
    let seconds: u64 = value
        .parse()
        .map_err(|_| format!("max_age {value} is not a number"))?;
    if seconds > MAX_AGE_LIMIT {
        return Err(format!(
            "max_age {seconds} exceeds the maximum of {MAX_AGE_LIMIT} seconds (one year)"
        ));
    }
    Ok(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errors(text: &str) -> Vec<String> {
        parse_policy(text)
            .errors
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn warnings(text: &str) -> Vec<String> {
        parse_policy(text)
            .warnings
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn parses_the_rfc_example() {
        // RFC 8461 section 3.2.
        let text = "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmx: backupmx.example.com\r\nmax_age: 604800\r\n";
        let parsed = parse_policy(text);
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        assert_eq!(parsed.line_endings, LineEndings::Crlf);
        let policy = parsed.policy.unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        assert_eq!(policy.max_age, 604_800);
        let mx: Vec<String> = policy.mx.iter().map(ToString::to_string).collect();
        assert_eq!(
            mx,
            ["mail.example.com", "*.example.net", "backupmx.example.com"]
        );
        assert!(policy.extensions.is_empty());
    }

    #[test]
    fn accepts_lf_mixed_and_missing_final_newline() {
        let lf =
            parse_policy("version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 86400\n");
        assert!(lf.policy.is_some());
        assert_eq!(lf.line_endings, LineEndings::Lf);

        let mixed =
            parse_policy("version: STSv1\r\nmode: testing\nmx: mx.example.com\r\nmax_age: 86400");
        assert!(mixed.policy.is_some(), "{:?}", mixed.errors);
        assert_eq!(mixed.line_endings, LineEndings::Mixed);

        let single = parse_policy("version: STSv1");
        assert_eq!(single.line_endings, LineEndings::None);
    }

    #[test]
    fn whitespace_after_colon_and_at_end_is_allowed() {
        let parsed = parse_policy(
            "version:STSv1\nmode:\tenforce \nmx:   mx.example.com\t\nmax_age: 604800  \n",
        );
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        assert!(parsed.warnings.is_empty());
    }

    #[test]
    fn mode_none_needs_no_mx() {
        let parsed = parse_policy("version: STSv1\nmode: none\nmax_age: 86400\n");
        let policy = parsed.policy.expect("valid");
        assert_eq!(policy.mode, Mode::None);
        assert!(policy.mx.is_empty());
    }

    #[test]
    fn enforce_and_testing_need_mx() {
        for mode in ["enforce", "testing"] {
            let text = format!("version: STSv1\nmode: {mode}\nmax_age: 86400\n");
            assert_eq!(
                errors(&text),
                ["at least one \"mx\" field is required unless the mode is \"none\""]
            );
        }
    }

    #[test]
    fn reports_missing_required_fields() {
        assert_eq!(
            errors("mx: mx.example.com\n"),
            [
                "missing required field \"version: STSv1\"",
                "missing required field \"mode\"",
                "missing required field \"max_age\""
            ]
        );
        assert_eq!(errors(""), ["the policy is empty"]);
        assert_eq!(errors("\r\n\r\n"), ["the policy is empty"]);
    }

    #[test]
    fn values_are_case_sensitive() {
        let e = errors("version: stsv1\nmode: Enforce\nmx: mx.example.com\nmax_age: 86400\n");
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].starts_with("line 1: version must be \"STSv1\""));
        assert!(e[1].starts_with("line 2: invalid mode \"Enforce\""));
    }

    #[test]
    fn field_names_are_case_sensitive() {
        let text = "Version: STSv1\nversion: STSv1\nmode: enforce\nMX: mx.example.com\nmx: mx.example.com\nmax-age: 1\nmax_age: 604800\n";
        let parsed = parse_policy(text);
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        let w: Vec<String> = parsed.warnings.iter().map(ToString::to_string).collect();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w[0].contains("did you mean \"version\""));
        assert!(w[1].contains("did you mean \"mx\""));
        assert!(w[2].contains("did you mean \"max_age\""));
        assert_eq!(parsed.policy.unwrap().extensions.len(), 3);
    }

    #[test]
    fn max_age_rules() {
        let with = |age: &str| errors(&format!("version: STSv1\nmode: none\nmax_age: {age}\n"));
        assert!(with("0").is_empty());
        assert!(with("31557600").is_empty());
        assert!(with("31557601")[0].contains("exceeds the maximum"));
        assert!(with("99999999999")[0].contains("more than 10 digits"));
        assert!(with("-1")[0].contains("plain number"));
        assert!(with("1w")[0].contains("plain number"));
        assert!(with("86400.0")[0].contains("plain number"));
        assert!(with("")[0].contains("empty"));
    }

    #[test]
    fn duplicate_fields_use_the_first() {
        let text = "version: STSv1\nmode: testing\nmode: enforce\nmx: mx.example.com\nmx: MX.example.com\nmax_age: 86400\nmax_age: 604800\n";
        let parsed = parse_policy(text);
        let policy = parsed.policy.clone().expect("valid");
        assert_eq!(policy.mode, Mode::Testing);
        assert_eq!(policy.max_age, 86_400);
        assert_eq!(policy.mx.len(), 1);
        let w: Vec<String> = parsed.warnings.iter().map(ToString::to_string).collect();
        assert_eq!(
            w,
            [
                "line 3: duplicate mode field ignored; senders use the first one (line 2)",
                "line 5: duplicate mx pattern mx.example.com",
                "line 7: duplicate max_age field ignored; senders use the first one (line 6)"
            ]
        );
    }

    #[test]
    fn invalid_first_duplicate_still_wins() {
        let e = errors(
            "version: STSv1\nmode: strict\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n",
        );
        assert_eq!(e.len(), 1);
        assert!(e[0].starts_with("line 2: invalid mode"));
    }

    #[test]
    fn blank_lines_are_warnings() {
        let text = "version: STSv1\n\nmode: enforce\nmx: mx.example.com\n \nmax_age: 86400\n\n";
        let parsed = parse_policy(text);
        assert!(parsed.policy.is_some());
        let lines: Vec<usize> = parsed.warnings.iter().map(|w| w.line).collect();
        assert_eq!(lines, [2, 5, 7]);
    }

    #[test]
    fn grammar_violations_are_errors() {
        let base = "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n";
        let cases = [
            (" extra: 1\n", "starts with whitespace"),
            ("mode : enforce\n", "whitespace between \"mode\" and ':'"),
            ("just text\n", "is not a \"name: value\" field"),
            ("_x: 1\n", "invalid field name \"_x\""),
            ("x\ry: 1\n", "bare CR"),
            ("note: caf\u{e9}\n", "non-ASCII"),
            ("mx: mail.example.com.\n", "trailing dot"),
            ("mx: *\n", "wildcard"),
        ];
        for (line, expected) in cases {
            let e = errors(&format!("{base}{line}"));
            assert_eq!(e.len(), 1, "{line:?}: {e:?}");
            assert!(e[0].starts_with("line 5: "), "{e:?}");
            assert!(e[0].contains(expected), "{line:?}: {e:?}");
        }
    }

    #[test]
    fn byte_order_mark_is_an_error() {
        let e = errors("\u{feff}version: STSv1\nmode: none\nmax_age: 1\n");
        assert_eq!(
            e,
            ["line 1: the file starts with a UTF-8 byte order mark; save it without BOM"]
        );
    }

    #[test]
    fn keeps_extensions() {
        let parsed =
            parse_policy("version: STSv1\nmode: none\nmax_age: 1\nfoo.bar-1: baz\nbad: a=b\n");
        let policy = parsed
            .policy
            .expect("extensions do not invalidate the policy");
        assert_eq!(
            policy.extensions,
            [
                ("foo.bar-1".to_string(), "baz".to_string()),
                ("bad".to_string(), "a=b".to_string())
            ]
        );
        assert_eq!(
            warnings("version: STSv1\nmode: none\nmax_age: 1\nbad: a=b\n"),
            ["line 4: extension field \"bad\" has an invalid value \"a=b\""]
        );
    }

    #[test]
    fn html_error_page_is_rejected() {
        let e = errors("<!DOCTYPE html>\n<html><body>Not Found</body></html>\n");
        assert!(e.iter().any(|m| m.contains("not a \"name: value\" field")));
        assert!(e
            .iter()
            .any(|m| m.contains("missing required field \"mode\"")));
    }
}
