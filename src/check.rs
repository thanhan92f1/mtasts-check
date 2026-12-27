//! The evaluator: runs every check for one domain and collects findings.

use serde::Serialize;

use crate::dns::{Dns, DnsError, MxRecord};
use crate::domain::{normalize_domain, normalize_host};
use crate::http::{FetchErrorKind, PolicyFetcher};
use crate::policy::{parse_policy, LineEndings, Mode, Policy};
use crate::record::{
    has_version, has_version_wrong_case, parse_sts_record, parse_tlsrpt_record, StsRecord,
    TlsRptRecord, STS_VERSION, TLSRPT_VERSION,
};
use crate::smtp::{SmtpProber, SmtpResult, SmtpStage};

/// `max_age` below this (one week) draws a warning: RFC 8461 section 3.2
/// expects values "in the range of weeks or greater".
pub const MIN_RECOMMENDED_MAX_AGE: u64 = 7 * 24 * 3600;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing, nothing to fix.
    Info,
    /// Works, but weakens protection or breaks with some senders.
    Warning,
    /// MTA-STS does not work as intended.
    Error,
}

impl Severity {
    /// Lowercase name, as used in JSON.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// One result of a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// Stable identifier, such as `mx-not-covered`; see the README.
    pub code: &'static str,
    /// Explanation.
    pub message: String,
}

/// The `_mta-sts` lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StsTxtSection {
    /// The name that was queried.
    pub name: String,
    /// All TXT strings found at the name.
    pub records: Vec<String>,
    /// The parsed record when exactly one valid `v=STSv1` record exists.
    pub parsed: Option<StsRecord>,
}

/// The policy fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySection {
    /// The URL that was fetched.
    pub url: String,
    /// HTTP status, when a response was received.
    pub status: Option<u16>,
    /// The `Content-Type` header.
    pub content_type: Option<String>,
    /// Body size in bytes.
    pub size: Option<usize>,
    /// Line endings of the body.
    pub line_endings: Option<LineEndings>,
    /// The body, when it is valid UTF-8.
    pub body: Option<String>,
    /// The policy, when the body is valid.
    pub policy: Option<Policy>,
}

/// One MX host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxSection {
    /// MX preference (`None` for the implicit MX of a domain without MX
    /// records).
    pub preference: Option<u16>,
    /// Host name.
    pub host: String,
    /// The first policy pattern that matches the host.
    pub matched_by: Option<String>,
    /// TLSA records at `_25._tcp.<host>`.
    pub tlsa: Vec<String>,
    /// The STARTTLS probe, when `--smtp` was requested.
    pub smtp: Option<SmtpResult>,
}

/// The `_smtp._tls` lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsRptSection {
    /// The name that was queried.
    pub name: String,
    /// All TXT strings found at the name.
    pub records: Vec<String>,
    /// The parsed record when exactly one valid `v=TLSRPTv1` record exists.
    pub parsed: Option<TlsRptRecord>,
}

/// Everything found for one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The normalised policy domain.
    pub domain: String,
    /// `ok`, `warning` or `error`: the worst finding severity (infos
    /// count as `ok`).
    pub status: &'static str,
    /// The `_mta-sts` TXT record.
    pub sts_record: StsTxtSection,
    /// The HTTPS policy.
    pub policy: PolicySection,
    /// MX hosts, in preference order.
    pub mx: Vec<MxSection>,
    /// The TLS-RPT record.
    pub tlsrpt: TlsRptSection,
    /// All findings, in the order the checks ran.
    pub findings: Vec<Finding>,
}

impl Report {
    /// The most severe finding, if any.
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Number of findings with the given severity.
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }
}

/// The network back-ends used by [`check`].
pub struct Backends<'a> {
    /// DNS queries.
    pub dns: &'a dyn Dns,
    /// HTTPS policy fetches.
    pub http: &'a dyn PolicyFetcher,
    /// STARTTLS probes; `None` skips the SMTP checks.
    pub smtp: Option<&'a dyn SmtpProber>,
}

struct Findings(Vec<Finding>);

impl Findings {
    fn add(&mut self, severity: Severity, code: &'static str, message: impl Into<String>) {
        self.0.push(Finding {
            severity,
            code,
            message: message.into(),
        });
    }
}

/// Runs all checks for `domain`.
///
/// # Errors
///
/// Fails only when `domain` is not a valid domain name; every problem with
/// the deployment itself is reported as a [`Finding`].
pub fn check(domain: &str, backends: &Backends<'_>) -> Result<Report, String> {
    let domain = normalize_domain(domain)?;
    let mut findings = Findings(Vec::new());

    let sts_record = check_sts_txt(&domain, backends.dns, &mut findings);
    let policy = check_policy(
        &domain,
        backends.http,
        sts_record.parsed.is_some(),
        &mut findings,
    );
    let parsed_policy = policy.policy.as_ref();
    if let Some(p) = parsed_policy {
        check_policy_values(p, &mut findings);
    }
    let tlsrpt = check_tlsrpt(&domain, backends.dns, &mut findings);
    if parsed_policy.is_some_and(|p| p.mode == Mode::Testing) && tlsrpt.parsed.is_none() {
        findings.add(
            Severity::Warning,
            "testing-without-tlsrpt",
            "the policy is in testing mode but there is no valid TLS-RPT record, so nobody receives the failure reports that testing mode exists for",
        );
    }
    let mut mx = check_mx(&domain, backends.dns, parsed_policy, &mut findings);
    if findings.0.iter().any(|f| f.code == "null-mx") {
        // A domain that accepts no mail has nothing for MTA-STS to protect.
        for finding in &mut findings.0 {
            if matches!(finding.code, "sts-txt-missing" | "tlsrpt-missing") {
                finding.severity = Severity::Info;
            }
        }
    }
    check_dane(backends.dns, &mut mx, &mut findings);
    if let Some(prober) = backends.smtp {
        let mode = parsed_policy.map(|p| p.mode);
        check_smtp(prober, &mut mx, mode, &mut findings);
    }

    let findings = findings.0;
    let status = status_of(&findings);
    Ok(Report {
        domain,
        status,
        sts_record,
        policy,
        mx,
        tlsrpt,
        findings,
    })
}

fn check_sts_txt(domain: &str, dns: &dyn Dns, findings: &mut Findings) -> StsTxtSection {
    let name = format!("_mta-sts.{domain}");
    let mut section = StsTxtSection {
        name: name.clone(),
        records: Vec::new(),
        parsed: None,
    };
    match dns.txt(&name) {
        Ok(records) => section.records = records,
        Err(DnsError::NxDomain) => {}
        Err(DnsError::Failure(e)) => {
            findings.add(
                Severity::Error,
                "sts-txt-lookup-failed",
                format!("cannot look up TXT {name}: {e}"),
            );
            return section;
        }
    }
    for record in &section.records {
        if has_version_wrong_case(record, STS_VERSION) {
            findings.add(
                Severity::Error,
                "sts-txt-version-case",
                format!("TXT {record:?} is ignored by senders: the version tag must be exactly \"v=STSv1\" (case-sensitive)"),
            );
        }
    }
    let candidates: Vec<&String> = section
        .records
        .iter()
        .filter(|r| has_version(r, STS_VERSION))
        .collect();
    match candidates.as_slice() {
        [] => findings.add(
            Severity::Error,
            "sts-txt-missing",
            format!("no \"v=STSv1\" TXT record at {name}: senders will not use MTA-STS for this domain"),
        ),
        [record] => match parse_sts_record(record) {
            Ok(parsed) => section.parsed = Some(parsed),
            Err(e) => findings.add(
                Severity::Error,
                "sts-txt-invalid",
                format!("TXT {name} {record:?} is invalid, so senders assume there is no policy: {e}"),
            ),
        },
        many => findings.add(
            Severity::Error,
            "sts-txt-multiple",
            format!(
                "{} \"v=STSv1\" TXT records at {name}; RFC 8461 section 3.1 says senders then assume there is no policy (usually an old record left behind after changing the id)",
                many.len()
            ),
        ),
    }
    section
}

fn check_policy(
    domain: &str,
    http: &dyn PolicyFetcher,
    txt_valid: bool,
    findings: &mut Findings,
) -> PolicySection {
    let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
    let mut section = PolicySection {
        url: url.clone(),
        status: None,
        content_type: None,
        size: None,
        line_endings: None,
        body: None,
        policy: None,
    };
    // Without a TXT record a missing policy is the expected state of a
    // domain that does not use MTA-STS, not a second error.
    let failure = if txt_valid {
        Severity::Error
    } else {
        Severity::Info
    };

    let response = match http.fetch(&url) {
        Ok(response) => response,
        Err(error) => {
            let (code, what) = match error.kind {
                FetchErrorKind::Tls => (
                    "policy-tls-invalid",
                    format!("the HTTPS certificate of mta-sts.{domain} is not accepted (it must be valid for that name, unexpired and chain to a public root)"),
                ),
                FetchErrorKind::Dns => ("policy-fetch-failed", format!("mta-sts.{domain} does not resolve")),
                FetchErrorKind::Timeout => ("policy-fetch-failed", "the request timed out".to_string()),
                FetchErrorKind::TooLarge => ("policy-too-large", "the policy is larger than 64 KiB".to_string()),
                FetchErrorKind::Connect | FetchErrorKind::Other => ("policy-fetch-failed", "the request failed".to_string()),
            };
            findings.add(
                failure,
                code,
                format!("cannot fetch {url}: {what}: {error}"),
            );
            return section;
        }
    };
    section.status = Some(response.status);
    section.content_type.clone_from(&response.content_type);
    section.size = Some(response.body.len());

    if (300..400).contains(&response.status) {
        let target = response
            .location
            .as_deref()
            .unwrap_or("(no Location header)");
        findings.add(
            failure,
            "policy-redirect",
            format!("{url} answers with a redirect ({} to {target}); RFC 8461 section 3.3 forbids following redirects, so senders see no policy", response.status),
        );
        return section;
    }
    if response.status != 200 {
        findings.add(
            failure,
            "policy-http-status",
            format!(
                "{url} answers with HTTP {}; only 200 is accepted",
                response.status
            ),
        );
        return section;
    }

    check_content_type(response.content_type.as_deref(), findings);

    let body = match String::from_utf8(response.body) {
        Ok(body) => body,
        Err(_) => {
            findings.add(
                Severity::Error,
                "policy-not-text",
                "the policy body is not valid UTF-8 text",
            );
            return section;
        }
    };
    let parsed = parse_policy(&body);
    section.line_endings = Some(parsed.line_endings);
    for issue in &parsed.errors {
        findings.add(Severity::Error, "policy-syntax", format!("policy {issue}"));
    }
    for issue in &parsed.warnings {
        findings.add(
            Severity::Warning,
            "policy-syntax-warning",
            format!("policy {issue}"),
        );
    }
    if parsed.line_endings == LineEndings::Mixed {
        findings.add(
            Severity::Info,
            "policy-mixed-line-endings",
            "the policy mixes CRLF and LF line endings; valid, but usually a sign of hand editing",
        );
    }
    if !txt_valid && parsed.policy.is_some() {
        findings.add(
            Severity::Info,
            "policy-without-txt",
            "a policy is published but senders never fetch it without a valid _mta-sts TXT record",
        );
    }
    section.policy = parsed.policy;
    section.body = Some(body);
    section
}

fn check_content_type(content_type: Option<&str>, findings: &mut Findings) {
    let Some(value) = content_type else {
        findings.add(
            Severity::Error,
            "policy-content-type",
            "the policy is served without a Content-Type header; RFC 8461 section 3.2 says senders should require text/plain",
        );
        return;
    };
    let mut parts = value.split(';');
    let media_type = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    if media_type != "text/plain" {
        findings.add(
            Severity::Error,
            "policy-content-type",
            format!("the policy is served as {value:?}; RFC 8461 section 3.2 says senders should require text/plain, and some reject anything else"),
        );
        return;
    }
    for parameter in parts {
        if let Some((name, charset)) = parameter.split_once('=') {
            if name.trim().eq_ignore_ascii_case("charset") {
                let charset = charset.trim().trim_matches('"').to_ascii_lowercase();
                if charset != "utf-8" && charset != "us-ascii" {
                    findings.add(
                        Severity::Warning,
                        "policy-charset",
                        format!(
                            "charset {charset:?} in the Content-Type is neither utf-8 nor us-ascii"
                        ),
                    );
                }
            }
        }
    }
}

fn check_policy_values(policy: &Policy, findings: &mut Findings) {
    match policy.mode {
        Mode::Enforce => {}
        Mode::Testing => findings.add(
            Severity::Warning,
            "mode-testing",
            "mode is testing: TLS failures are reported but mail is still delivered without protection; switch to enforce once TLS-RPT reports are clean",
        ),
        Mode::None => findings.add(
            Severity::Info,
            "mode-none",
            "mode is none: the policy is being withdrawn and senders treat the domain as having no active policy",
        ),
    }
    if policy.mode != Mode::None && policy.max_age < MIN_RECOMMENDED_MAX_AGE {
        findings.add(
            Severity::Warning,
            "max-age-small",
            format!(
                "max_age is {} seconds; RFC 8461 section 3.2 expects weeks or more (for example 604800 or 1209600) so that cached policies survive a downgrade attack at refresh time",
                policy.max_age
            ),
        );
    }
    for (name, value) in &policy.extensions {
        findings.add(
            Severity::Info,
            "policy-extension",
            format!("unknown policy field {name}: {value} is ignored by senders"),
        );
    }
}

fn check_tlsrpt(domain: &str, dns: &dyn Dns, findings: &mut Findings) -> TlsRptSection {
    let name = format!("_smtp._tls.{domain}");
    let mut section = TlsRptSection {
        name: name.clone(),
        records: Vec::new(),
        parsed: None,
    };
    match dns.txt(&name) {
        Ok(records) => section.records = records,
        Err(DnsError::NxDomain) => {}
        Err(DnsError::Failure(e)) => {
            findings.add(
                Severity::Warning,
                "tlsrpt-lookup-failed",
                format!("cannot look up TXT {name}: {e}"),
            );
            return section;
        }
    }
    for record in &section.records {
        if has_version_wrong_case(record, TLSRPT_VERSION) {
            findings.add(
                Severity::Error,
                "tlsrpt-version-case",
                format!("TXT {record:?} is ignored: the version tag must be exactly \"v=TLSRPTv1\" (case-sensitive)"),
            );
        }
    }
    let candidates: Vec<&String> = section
        .records
        .iter()
        .filter(|r| has_version(r, TLSRPT_VERSION))
        .collect();
    match candidates.as_slice() {
        [] => findings.add(
            Severity::Warning,
            "tlsrpt-missing",
            format!("no \"v=TLSRPTv1\" TXT record at {name}: you will not receive reports about TLS failures (RFC 8460)"),
        ),
        [record] => match parse_tlsrpt_record(record) {
            Ok(parsed) => section.parsed = Some(parsed),
            Err(e) => findings.add(
                Severity::Error,
                "tlsrpt-invalid",
                format!("TXT {name} {record:?} is invalid: {e}"),
            ),
        },
        many => findings.add(
            Severity::Error,
            "tlsrpt-multiple",
            format!(
                "{} \"v=TLSRPTv1\" TXT records at {name}; RFC 8460 section 3 says senders then assume TLS-RPT is not implemented",
                many.len()
            ),
        ),
    }
    section
}

fn check_mx(
    domain: &str,
    dns: &dyn Dns,
    policy: Option<&Policy>,
    findings: &mut Findings,
) -> Vec<MxSection> {
    let records: Vec<MxRecord> = match dns.mx(domain) {
        Ok(records) => records,
        Err(DnsError::NxDomain) => {
            findings.add(
                Severity::Error,
                "domain-not-found",
                format!("{domain} does not exist (NXDOMAIN)"),
            );
            return Vec::new();
        }
        Err(DnsError::Failure(e)) => {
            findings.add(
                Severity::Error,
                "mx-lookup-failed",
                format!("cannot look up MX {domain}: {e}"),
            );
            return Vec::new();
        }
    };

    if records.len() == 1 && records[0].exchange.trim_end_matches('.').is_empty() {
        findings.add(
            Severity::Info,
            "null-mx",
            format!("{domain} publishes a null MX (RFC 7505) and accepts no mail; MTA-STS is not needed"),
        );
        return Vec::new();
    }

    let mut hosts: Vec<(Option<u16>, String)> = records
        .iter()
        .map(|r| (Some(r.preference), normalize_host(&r.exchange)))
        .filter(|(_, host)| !host.is_empty())
        .collect();
    hosts.sort();
    let mut seen = std::collections::HashSet::new();
    hosts.retain(|(_, host)| seen.insert(host.clone()));
    if hosts.is_empty() {
        findings.add(
            Severity::Warning,
            "mx-missing",
            format!("{domain} has no MX records; senders fall back to its address records (implicit MX), so the host {domain} must be covered by the policy"),
        );
        hosts.push((None, domain.to_string()));
    }
    cover(policy, hosts, findings)
}

/// Matches MX hosts against the policy patterns and reports gaps.
fn cover(
    policy: Option<&Policy>,
    hosts: Vec<(Option<u16>, String)>,
    findings: &mut Findings,
) -> Vec<MxSection> {
    let mut sections: Vec<MxSection> = hosts
        .into_iter()
        .map(|(preference, host)| MxSection {
            preference,
            matched_by: policy.and_then(|p| {
                p.mx.iter()
                    .find(|pattern| pattern.matches(&host))
                    .map(ToString::to_string)
            }),
            host,
            tlsa: Vec::new(),
            smtp: None,
        })
        .collect();

    let Some(policy) = policy else {
        return sections;
    };
    if policy.mode == Mode::None {
        return sections;
    }
    for section in &mut sections {
        if section.matched_by.is_none() {
            let (severity, effect) = if policy.mode == Mode::Enforce {
                (
                    Severity::Error,
                    "enforcing senders will refuse to deliver to it",
                )
            } else {
                (
                    Severity::Warning,
                    "senders will report every delivery to it as a failure",
                )
            };
            findings.add(
                severity,
                "mx-not-covered",
                format!(
                    "MX {} is not matched by any mx pattern in the policy: {effect}",
                    section.host
                ),
            );
        }
    }
    if sections.iter().all(|s| s.matched_by.is_none()) {
        findings.add(
            Severity::Error,
            "mx-none-covered",
            "no MX host is covered by the policy",
        );
    }
    for pattern in &policy.mx {
        if !sections.iter().any(|s| pattern.matches(&s.host)) {
            findings.add(
                Severity::Info,
                "mx-pattern-unused",
                format!("mx pattern {pattern} matches none of the current MX hosts (fine for a planned migration, otherwise remove it)"),
            );
        }
    }
    sections
}

fn check_dane(dns: &dyn Dns, mx: &mut [MxSection], findings: &mut Findings) {
    let mut with_tlsa = Vec::new();
    for section in mx.iter_mut() {
        if let Ok(records) = dns.tlsa(&format!("_25._tcp.{}", section.host)) {
            if !records.is_empty() {
                with_tlsa.push(section.host.clone());
            }
            section.tlsa = records;
        }
    }
    if !with_tlsa.is_empty() {
        findings.add(
            Severity::Info,
            "dane-tlsa",
            format!(
                "DANE TLSA records exist for {}; senders that validate DNSSEC use DANE (RFC 7672) instead of MTA-STS for these hosts",
                with_tlsa.join(", ")
            ),
        );
    }
}

fn check_smtp(
    prober: &dyn SmtpProber,
    mx: &mut [MxSection],
    mode: Option<Mode>,
    findings: &mut Findings,
) {
    let tls_severity = if mode == Some(Mode::Enforce) {
        Severity::Error
    } else {
        Severity::Warning
    };
    for section in mx.iter_mut() {
        let result = prober.probe(&section.host);
        if let SmtpResult::Failed { stage, message } = &result {
            let host = &section.host;
            match stage {
                SmtpStage::Connect | SmtpStage::Greeting | SmtpStage::Ehlo => findings.add(
                    Severity::Warning,
                    "smtp-unreachable",
                    format!("cannot test STARTTLS on {host}:25 ({message}); outbound port 25 is often blocked on home and cloud networks"),
                ),
                SmtpStage::StarttlsNotOffered | SmtpStage::Starttls => findings.add(
                    tls_severity,
                    "smtp-starttls-missing",
                    format!("{host} does not offer working STARTTLS: {message}"),
                ),
                SmtpStage::Certificate => findings.add(
                    tls_severity,
                    "smtp-certificate-invalid",
                    format!("the certificate of {host} is not valid for that name or not trusted: {message}"),
                ),
                SmtpStage::Handshake => findings.add(
                    tls_severity,
                    "smtp-tls-failed",
                    format!("TLS handshake with {host} failed: {message}"),
                ),
            }
        }
        section.smtp = Some(result);
    }
}

/// The result of [`lint_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LintReport {
    /// `ok`, `warning` or `error`, as in [`Report::status`].
    pub status: &'static str,
    /// Line endings of the file.
    pub line_endings: LineEndings,
    /// The policy, when the file is valid.
    pub policy: Option<Policy>,
    /// Coverage of the MX hosts given to [`lint_policy`].
    pub mx: Vec<MxSection>,
    /// All findings.
    pub findings: Vec<Finding>,
}

/// Checks a policy file offline, for example before deploying it, and
/// optionally verifies that it covers the given MX host names.
///
/// ```
/// use mtasts_check::{lint_policy, Severity};
///
/// let report = lint_policy(
///     "version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 1209600\n",
///     &["mx1.example.com", "mail.example.net"],
/// );
/// assert_eq!(report.status, "error");
/// assert_eq!(report.findings[0].code, "mx-not-covered");
/// assert!(report.findings.iter().all(|f| f.severity != Severity::Warning));
/// ```
pub fn lint_policy(text: &str, mx_hosts: &[&str]) -> LintReport {
    let mut findings = Findings(Vec::new());
    let parsed = parse_policy(text);
    for issue in &parsed.errors {
        findings.add(Severity::Error, "policy-syntax", format!("policy {issue}"));
    }
    for issue in &parsed.warnings {
        findings.add(
            Severity::Warning,
            "policy-syntax-warning",
            format!("policy {issue}"),
        );
    }
    let mut mx = Vec::new();
    if let Some(policy) = &parsed.policy {
        check_policy_values(policy, &mut findings);
        if !mx_hosts.is_empty() {
            let hosts = mx_hosts
                .iter()
                .map(|host| (None, normalize_host(host)))
                .collect();
            mx = cover(Some(policy), hosts, &mut findings);
        }
    }
    let findings = findings.0;
    LintReport {
        status: status_of(&findings),
        line_endings: parsed.line_endings,
        policy: parsed.policy,
        mx,
        findings,
    }
}

fn status_of(findings: &[Finding]) -> &'static str {
    match findings.iter().map(|f| f.severity).max() {
        Some(Severity::Error) => "error",
        Some(Severity::Warning) => "warning",
        _ => "ok",
    }
}
