//! Check MTA-STS (RFC 8461) and SMTP TLS Reporting (RFC 8460) deployments.
//!
//! The crate has two layers:
//!
//! 1. Offline parsers: [`parse_policy`] for the policy file,
//!    [`parse_sts_record`] and [`parse_tlsrpt_record`] for the TXT records,
//!    [`MxPattern`] for `mx` matching and [`lint_policy`] for a complete
//!    offline review of a policy file.
//! 2. The evaluator [`check`], which reaches DNS, HTTPS and SMTP only
//!    through the [`Dns`], [`PolicyFetcher`] and [`SmtpProber`] traits. The
//!    `net` feature (on by default) provides real implementations:
//!    `HickoryDns`, `ReqwestFetcher` and `RustlsSmtpProber`.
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

mod check;
mod dns;
mod domain;
mod http;
mod policy;
mod record;
mod render;
mod smtp;

pub use check::{
    check, lint_policy, Backends, Finding, LintReport, MxSection, PolicySection, Report, Severity,
    StsTxtSection, TlsRptSection, MIN_RECOMMENDED_MAX_AGE,
};
#[cfg(feature = "net")]
pub use dns::HickoryDns;
pub use dns::{Dns, DnsError, MxRecord};
pub use domain::{normalize_domain, MxPattern};
#[cfg(feature = "net")]
pub use http::ReqwestFetcher;
pub use http::{FetchError, FetchErrorKind, HttpResponse, PolicyFetcher, MAX_POLICY_SIZE};
pub use policy::{
    parse_policy, LineEndings, Mode, ParsedPolicy, Policy, PolicyIssue, MAX_AGE_LIMIT,
};
pub use record::{
    has_version, has_version_wrong_case, parse_sts_record, parse_tlsrpt_record, StsRecord,
    TlsRptRecord, STS_VERSION, TLSRPT_VERSION,
};
pub use render::render_text;
#[cfg(feature = "net")]
pub use smtp::RustlsSmtpProber;
pub use smtp::{SmtpProber, SmtpResult, SmtpStage};
