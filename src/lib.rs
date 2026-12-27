//! Check MTA-STS (RFC 8461) and SMTP TLS Reporting (RFC 8460) deployments.
//!
//! This crate contains strict parsers for the MTA-STS policy file and the
//! `_mta-sts` / `_smtp._tls` TXT records, and MTA-STS `mx` pattern
//! matching.
//!
//! ```
//! use mtasts_check::{parse_sts_record, MxPattern};
//!
//! let record = parse_sts_record("v=STSv1; id=20240101;").unwrap();
//! assert_eq!(record.id, "20240101");
//!
//! let pattern = MxPattern::parse("*.example.com").unwrap();
//! assert!(pattern.matches("mx1.example.com."));
//! assert!(!pattern.matches("example.com"));
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod domain;
mod policy;
mod record;

pub use domain::{normalize_domain, MxPattern};
pub use policy::{
    parse_policy, LineEndings, Mode, ParsedPolicy, Policy, PolicyIssue, MAX_AGE_LIMIT,
};
pub use record::{
    has_version, has_version_wrong_case, parse_sts_record, parse_tlsrpt_record, StsRecord,
    TlsRptRecord, STS_VERSION, TLSRPT_VERSION,
};
