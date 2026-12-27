//! Parsers for the `_mta-sts` (RFC 8461 section 3.1) and `_smtp._tls`
//! (RFC 8460 section 3) TXT records.
//!
//! Both use the same tag-list syntax:
//!
//! ```text
//! record    = version 1*(sep field) [sep]
//! sep       = *WSP ";" *WSP
//! field     = name "=" value
//! name      = (ALPHA / DIGIT) *31(ALPHA / DIGIT / "_" / "-" / ".")
//! ```

use serde::Serialize;

use crate::policy::{is_valid_extension_value, is_valid_field_name};

/// Version tag of an MTA-STS TXT record.
pub const STS_VERSION: &str = "v=STSv1";
/// Version tag of a TLS-RPT TXT record.
pub const TLSRPT_VERSION: &str = "v=TLSRPTv1";

/// A parsed `_mta-sts` TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StsRecord {
    /// The policy `id` (1 to 32 letters and digits).
    pub id: String,
    /// Other fields, as `(name, value)` pairs.
    pub extensions: Vec<(String, String)>,
}

/// A parsed `_smtp._tls` TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsRptRecord {
    /// Report destinations (`mailto:` and `https:` URIs) from `rua`.
    pub rua: Vec<String>,
    /// Other fields, as `(name, value)` pairs.
    pub extensions: Vec<(String, String)>,
}

/// Whether a TXT string claims to be a record of the given version, that
/// is, starts with the case-sensitive version tag followed by a separator.
///
/// RFC 8461 section 3.1 and RFC 8460 section 3 tell senders to discard
/// records that do not begin with the version tag.
pub fn has_version(txt: &str, version: &str) -> bool {
    match txt.strip_prefix(version) {
        Some(rest) => rest.is_empty() || rest.starts_with([';', ' ', '\t']),
        None => false,
    }
}

/// Whether a TXT string looks like a record of the given version with the
/// wrong letter case (for example `v=stsv1`), which senders ignore.
pub fn has_version_wrong_case(txt: &str, version: &str) -> bool {
    !has_version(txt, version)
        && txt.len() >= version.len()
        && txt.is_char_boundary(version.len())
        && txt[..version.len()].eq_ignore_ascii_case(version)
        && has_version(&format!("{version}{}", &txt[version.len()..]), version)
}

/// Splits a tag-list record after the version tag into `(name, value)`
/// pairs, enforcing the shared grammar.
fn split_fields<'a>(txt: &'a str, version: &str) -> Result<Vec<(&'a str, &'a str)>, String> {
    let rest = txt
        .strip_prefix(version)
        .ok_or_else(|| format!("the record must start with {version:?}"))?;
    if !txt.is_ascii() {
        return Err("the record contains non-ASCII characters".to_string());
    }
    let mut parts = rest.split(';');
    let head = parts.next().unwrap_or_default();
    if !head.trim_matches([' ', '\t']).is_empty() {
        return Err(format!("expected ';' after {version:?}"));
    }
    let parts: Vec<&str> = parts.collect();
    let mut fields = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let part = part.trim_matches([' ', '\t']);
        if part.is_empty() {
            if index + 1 == parts.len() {
                // A single trailing separator is allowed.
                break;
            }
            return Err("empty field between two ';'".to_string());
        }
        let Some((name, value)) = part.split_once('=') else {
            return Err(format!("field {part:?} has no '='"));
        };
        if !is_valid_field_name(name) {
            return Err(format!("invalid field name {name:?}"));
        }
        fields.push((name, value));
    }
    Ok(fields)
}

/// Parses an `_mta-sts` TXT record such as `v=STSv1; id=20240101T000000;`.
///
/// Multiple character strings of one TXT record must be concatenated
/// before calling this function (DNS resolvers in this crate do so).
///
/// # Errors
///
/// Returns a message describing the first grammar violation, including a
/// missing or malformed `id`.
pub fn parse_sts_record(txt: &str) -> Result<StsRecord, String> {
    let mut id: Option<&str> = None;
    let mut extensions = Vec::new();
    for (name, value) in split_fields(txt, STS_VERSION)? {
        if name == "id" {
            if id.is_some() {
                return Err("the id field appears more than once".to_string());
            }
            check_id(value)?;
            id = Some(value);
        } else {
            if !is_valid_extension_value(value) {
                return Err(format!("field {name:?} has an invalid value {value:?}"));
            }
            extensions.push((name.to_string(), value.to_string()));
        }
    }
    let id = id.ok_or("missing required field \"id\"")?;
    Ok(StsRecord {
        id: id.to_string(),
        extensions,
    })
}

/// `sts-id-value = 1*32(ALPHA / DIGIT)`
fn check_id(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("the id is empty".to_string());
    }
    if let Some(bad) = value.chars().find(|c| !c.is_ascii_alphanumeric()) {
        return Err(format!(
            "the id {value:?} contains {bad:?}; only letters and digits are allowed (no '-', '.', ':' or spaces)"
        ));
    }
    if value.len() > 32 {
        return Err(format!(
            "the id {value:?} has {} characters; at most 32 are allowed",
            value.len()
        ));
    }
    Ok(())
}

/// Parses an `_smtp._tls` TXT record such as
/// `v=TLSRPTv1; rua=mailto:tlsrpt@example.com`.
///
/// # Errors
///
/// Returns a message for grammar violations, a missing `rua` field, or a
/// report URI that is neither a usable `mailto:` nor `https:` URI.
pub fn parse_tlsrpt_record(txt: &str) -> Result<TlsRptRecord, String> {
    let mut rua: Option<Vec<String>> = None;
    let mut extensions = Vec::new();
    for (name, value) in split_fields(txt, TLSRPT_VERSION)? {
        if name == "rua" {
            if rua.is_some() {
                return Err("the rua field appears more than once".to_string());
            }
            let mut uris = Vec::new();
            for uri in value.split(',') {
                let uri = uri.trim_matches([' ', '\t']);
                check_report_uri(uri)?;
                uris.push(uri.to_string());
            }
            rua = Some(uris);
        } else {
            if !is_valid_extension_value(value) {
                return Err(format!("field {name:?} has an invalid value {value:?}"));
            }
            extensions.push((name.to_string(), value.to_string()));
        }
    }
    let rua = rua.ok_or("missing required field \"rua\"")?;
    Ok(TlsRptRecord { rua, extensions })
}

/// Checks one `rua` destination (RFC 8460 section 3).
fn check_report_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty() {
        return Err("empty report URI in rua".to_string());
    }
    if uri.contains([' ', '\t', '!']) {
        return Err(format!(
            "report URI {uri:?} contains whitespace or '!'; size limits are not part of RFC 8460"
        ));
    }
    let lower = uri.to_ascii_lowercase();
    if let Some(address) = lower.strip_prefix("mailto:") {
        let address = address.split('?').next().unwrap_or_default();
        match address.rsplit_once('@') {
            Some((local, domain))
                if !local.is_empty() && domain.contains('.') && !domain.ends_with('.') =>
            {
                Ok(())
            }
            _ => Err(format!("report URI {uri:?} is not a valid mailto: address")),
        }
    } else if let Some(rest) = lower.strip_prefix("https://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if host.is_empty() || host.starts_with(':') {
            Err(format!("report URI {uri:?} has no host"))
        } else {
            Ok(())
        }
    } else if lower.starts_with("http://") {
        Err(format!(
            "report URI {uri:?} uses http:; RFC 8460 only allows https: for web delivery"
        ))
    } else {
        Err(format!(
            "report URI {uri:?} must start with mailto: or https:"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc_sts_example() {
        // RFC 8461 section 3.1.
        let r = parse_sts_record("v=STSv1; id=20160831085700Z;").unwrap();
        assert_eq!(r.id, "20160831085700Z");
        assert!(r.extensions.is_empty());
    }

    #[test]
    fn sts_separators_and_extensions() {
        let r = parse_sts_record("v=STSv1 ;\tid=abc ; ext=1").unwrap();
        assert_eq!(r.id, "abc");
        assert_eq!(r.extensions, [("ext".to_string(), "1".to_string())]);
        assert!(parse_sts_record("v=STSv1;id=abc").is_ok());
    }

    #[test]
    fn sts_id_rules() {
        let long = format!("v=STSv1; id={}", "a".repeat(33));
        assert!(parse_sts_record(&long).unwrap_err().contains("at most 32"));
        let max = format!("v=STSv1; id={}", "a".repeat(32));
        assert!(parse_sts_record(&max).is_ok());
        for bad in ["2024-01-01", "2024.1", "a b", "id:1"] {
            let err = parse_sts_record(&format!("v=STSv1; id={bad}")).unwrap_err();
            assert!(err.contains("only letters and digits"), "{bad}: {err}");
        }
        assert!(parse_sts_record("v=STSv1; id=")
            .unwrap_err()
            .contains("empty"));
        assert!(parse_sts_record("v=STSv1;")
            .unwrap_err()
            .contains("missing required field \"id\""));
        assert!(parse_sts_record("v=STSv1; id=a; id=b")
            .unwrap_err()
            .contains("more than once"));
    }

    #[test]
    fn sts_grammar_errors() {
        assert!(parse_sts_record("v=STSv1 id=abc")
            .unwrap_err()
            .contains("expected ';'"));
        assert!(parse_sts_record("v=STSv1;; id=abc")
            .unwrap_err()
            .contains("empty field"));
        assert!(parse_sts_record("v=STSv1; id")
            .unwrap_err()
            .contains("no '='"));
        assert!(parse_sts_record("v=STSv2; id=abc").is_err());
        assert!(parse_sts_record("id=abc; v=STSv1").is_err());
        assert!(parse_sts_record("v=STSv1; id=abc; x=a b").is_err());
    }

    #[test]
    fn version_detection() {
        assert!(has_version("v=STSv1; id=1", STS_VERSION));
        assert!(has_version("v=STSv1 ;id=1", STS_VERSION));
        assert!(has_version("v=STSv1", STS_VERSION));
        assert!(!has_version("v=STSv10; id=1", STS_VERSION));
        assert!(!has_version("v=spf1 -all", STS_VERSION));
        assert!(!has_version("v=stsv1; id=1", STS_VERSION));
        assert!(has_version_wrong_case("v=stsv1; id=1", STS_VERSION));
        assert!(has_version_wrong_case("V=STSV1", STS_VERSION));
        assert!(!has_version_wrong_case("v=STSv1; id=1", STS_VERSION));
        assert!(!has_version_wrong_case("v=stsv10", STS_VERSION));
        assert!(!has_version_wrong_case("v=st", STS_VERSION));
    }

    #[test]
    fn parses_rfc_tlsrpt_examples() {
        // RFC 8460 section 3.
        let r = parse_tlsrpt_record("v=TLSRPTv1;rua=mailto:reports@example.com").unwrap();
        assert_eq!(r.rua, ["mailto:reports@example.com"]);
        let r =
            parse_tlsrpt_record("v=TLSRPTv1; rua=https://reporting.example.com/v1/tlsrpt").unwrap();
        assert_eq!(r.rua, ["https://reporting.example.com/v1/tlsrpt"]);
        let r =
            parse_tlsrpt_record("v=TLSRPTv1; rua=mailto:a@example.com, https://example.net/r ;")
                .unwrap();
        assert_eq!(r.rua.len(), 2);
    }

    #[test]
    fn tlsrpt_errors() {
        let cases = [
            ("v=TLSRPTv1;", "missing required field \"rua\""),
            ("v=TLSRPTv1; rua=", "empty report URI"),
            (
                "v=TLSRPTv1; rua=reports@example.com",
                "must start with mailto: or https:",
            ),
            ("v=TLSRPTv1; rua=http://example.com/r", "only allows https:"),
            ("v=TLSRPTv1; rua=mailto:example.com", "not a valid mailto:"),
            ("v=TLSRPTv1; rua=mailto:@example.com", "not a valid mailto:"),
            ("v=TLSRPTv1; rua=https:///path", "has no host"),
            (
                "v=TLSRPTv1; rua=mailto:a@example.com!10m",
                "contains whitespace or '!'",
            ),
            (
                "v=TLSRPTv1; rua=mailto:a@example.com; rua=mailto:b@example.com",
                "more than once",
            ),
            ("v=TLSRPTv1 rua=mailto:a@example.com", "expected ';'"),
        ];
        for (txt, expected) in cases {
            let err = parse_tlsrpt_record(txt).unwrap_err();
            assert!(err.contains(expected), "{txt}: {err}");
        }
    }

    #[test]
    fn non_ascii_is_rejected() {
        assert!(parse_sts_record("v=STSv1; id=abc; x=\u{e9}")
            .unwrap_err()
            .contains("non-ASCII"));
    }
}
