//! Evaluator tests with in-memory DNS, HTTP and SMTP back-ends.

use std::collections::HashMap;

use mtasts_check::{
    check, lint_policy, render_text, Backends, Dns, DnsError, FetchError, FetchErrorKind,
    HttpResponse, MxRecord, PolicyFetcher, Report, Severity, SmtpProber, SmtpResult, SmtpStage,
};

const POLICY_URL: &str = "https://mta-sts.example.com/.well-known/mta-sts.txt";
const GOOD_POLICY: &str =
    "version: STSv1\r\nmode: enforce\r\nmx: *.example.com\r\nmax_age: 1209600\r\n";

#[derive(Default)]
struct MockDns {
    txt: HashMap<String, Result<Vec<String>, DnsError>>,
    mx: HashMap<String, Result<Vec<MxRecord>, DnsError>>,
    tlsa: HashMap<String, Vec<String>>,
}

impl MockDns {
    /// A domain with a valid TXT record, two MX hosts and TLS-RPT.
    fn healthy() -> Self {
        let mut dns = Self::default();
        dns.set_txt("_mta-sts.example.com", &["v=STSv1; id=20240101T000000"]);
        dns.set_txt(
            "_smtp._tls.example.com",
            &["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
        );
        dns.set_mx(
            "example.com",
            &[(10, "mx1.example.com."), (20, "MX2.example.com")],
        );
        dns
    }

    fn set_txt(&mut self, name: &str, records: &[&str]) {
        self.txt.insert(
            name.to_string(),
            Ok(records.iter().map(ToString::to_string).collect()),
        );
    }

    fn set_mx(&mut self, name: &str, records: &[(u16, &str)]) {
        self.mx.insert(
            name.to_string(),
            Ok(records
                .iter()
                .map(|(preference, exchange)| MxRecord {
                    preference: *preference,
                    exchange: exchange.to_string(),
                })
                .collect()),
        );
    }
}

impl Dns for MockDns {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.txt
            .get(name)
            .cloned()
            .unwrap_or(Err(DnsError::NxDomain))
    }

    fn mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        self.mx
            .get(name)
            .cloned()
            .unwrap_or(Err(DnsError::NxDomain))
    }

    fn tlsa(&self, name: &str) -> Result<Vec<String>, DnsError> {
        Ok(self.tlsa.get(name).cloned().unwrap_or_default())
    }
}

struct MockHttp {
    result: Result<HttpResponse, FetchError>,
}

impl MockHttp {
    fn ok(content_type: Option<&str>, body: &str) -> Self {
        Self::status(200, content_type, body)
    }

    fn status(status: u16, content_type: Option<&str>, body: &str) -> Self {
        Self {
            result: Ok(HttpResponse {
                status,
                content_type: content_type.map(ToString::to_string),
                location: None,
                body: body.as_bytes().to_vec(),
            }),
        }
    }

    fn error(kind: FetchErrorKind, message: &str) -> Self {
        Self {
            result: Err(FetchError {
                kind,
                message: message.to_string(),
            }),
        }
    }
}

impl PolicyFetcher for MockHttp {
    fn fetch(&self, url: &str) -> Result<HttpResponse, FetchError> {
        assert_eq!(url, POLICY_URL, "unexpected URL");
        self.result.clone()
    }
}

#[derive(Default)]
struct MockSmtp {
    results: HashMap<String, SmtpResult>,
}

impl SmtpProber for MockSmtp {
    fn probe(&self, host: &str) -> SmtpResult {
        self.results.get(host).cloned().unwrap_or(SmtpResult::Ok {
            tls_version: "TLSv1_3".to_string(),
            cipher_suite: "TLS13_AES_128_GCM_SHA256".to_string(),
        })
    }
}

fn run(dns: &MockDns, http: &MockHttp) -> Report {
    run_with_smtp(dns, http, None)
}

fn run_with_smtp(dns: &MockDns, http: &MockHttp, smtp: Option<&MockSmtp>) -> Report {
    let backends = Backends {
        dns,
        http,
        smtp: smtp.map(|s| s as &dyn SmtpProber),
    };
    check("Example.COM.", &backends).expect("valid domain")
}

fn codes(report: &Report) -> Vec<&'static str> {
    report.findings.iter().map(|f| f.code).collect()
}

fn finding<'a>(report: &'a Report, code: &str) -> &'a mtasts_check::Finding {
    report
        .findings
        .iter()
        .find(|f| f.code == code)
        .unwrap_or_else(|| panic!("no {code} finding in {:#?}", report.findings))
}

fn good_http() -> MockHttp {
    MockHttp::ok(Some("text/plain; charset=utf-8"), GOOD_POLICY)
}

#[test]
fn healthy_domain_has_no_findings() {
    let report = run(&MockDns::healthy(), &good_http());
    assert_eq!(report.domain, "example.com");
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.status, "ok");
    assert_eq!(report.worst(), None);
    assert_eq!(
        report.sts_record.parsed.as_ref().unwrap().id,
        "20240101T000000"
    );
    assert_eq!(report.mx.len(), 2);
    assert_eq!(report.mx[0].host, "mx1.example.com");
    assert_eq!(report.mx[1].host, "mx2.example.com");
    assert_eq!(report.mx[0].matched_by.as_deref(), Some("*.example.com"));
    assert_eq!(
        report.tlsrpt.parsed.as_ref().unwrap().rua,
        ["mailto:tlsrpt@example.com"]
    );
    assert!(report.mx.iter().all(|m| m.smtp.is_none()));
}

#[test]
fn uncovered_mx_is_an_error_in_enforce_mode() {
    let mut dns = MockDns::healthy();
    dns.set_mx(
        "example.com",
        &[(10, "mx1.example.com"), (20, "backup.example.net")],
    );
    let report = run(&dns, &good_http());
    let f = finding(&report, "mx-not-covered");
    assert_eq!(f.severity, Severity::Error);
    assert!(f.message.contains("backup.example.net"));
    assert!(!codes(&report).contains(&"mx-none-covered"));
    assert_eq!(report.status, "error");
    assert_eq!(report.mx[1].matched_by, None);
}

#[test]
fn uncovered_mx_is_a_warning_in_testing_mode() {
    let mut dns = MockDns::healthy();
    dns.set_mx("example.com", &[(10, "mail.example.org")]);
    let policy = "version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 604800\n";
    let report = run(&dns, &MockHttp::ok(Some("text/plain"), policy));
    assert_eq!(
        finding(&report, "mx-not-covered").severity,
        Severity::Warning
    );
    assert_eq!(finding(&report, "mode-testing").severity, Severity::Warning);
    // Nothing is covered at all: always an error.
    assert_eq!(
        finding(&report, "mx-none-covered").severity,
        Severity::Error
    );
    assert_eq!(
        finding(&report, "mx-pattern-unused").severity,
        Severity::Info
    );
}

#[test]
fn wildcard_does_not_cover_deeper_names_or_the_apex() {
    let mut dns = MockDns::healthy();
    dns.set_mx(
        "example.com",
        &[(10, "a.b.example.com"), (20, "example.com")],
    );
    let report = run(&dns, &good_http());
    let uncovered: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.code == "mx-not-covered")
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(uncovered.len(), 2, "{uncovered:?}");
}

#[test]
fn multiple_sts_records_mean_no_policy() {
    let mut dns = MockDns::healthy();
    dns.set_txt(
        "_mta-sts.example.com",
        &[
            "v=STSv1; id=old",
            "v=STSv1; id=new",
            "google-site-verification=abc",
        ],
    );
    let report = run(&dns, &good_http());
    let f = finding(&report, "sts-txt-multiple");
    assert_eq!(f.severity, Severity::Error);
    assert!(f.message.starts_with("2 "));
    assert!(report.sts_record.parsed.is_none());
    // The policy itself is still fetched and reviewed.
    assert!(report.policy.policy.is_some());
    assert!(codes(&report).contains(&"policy-without-txt"));
}

#[test]
fn unrelated_txt_records_are_ignored() {
    let mut dns = MockDns::healthy();
    dns.set_txt("_mta-sts.example.com", &["hello", "v=STSv1; id=abc"]);
    let report = run(&dns, &good_http());
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn invalid_and_wrong_case_sts_records() {
    let mut dns = MockDns::healthy();
    dns.set_txt("_mta-sts.example.com", &["v=STSv1; id=2024-01-01"]);
    let report = run(&dns, &good_http());
    assert!(finding(&report, "sts-txt-invalid")
        .message
        .contains("only letters and digits"));

    dns.set_txt("_mta-sts.example.com", &["v=stsv1; id=1"]);
    let report = run(&dns, &good_http());
    let found = codes(&report);
    assert!(found.contains(&"sts-txt-version-case"));
    assert!(found.contains(&"sts-txt-missing"));
}

#[test]
fn domain_without_mta_sts() {
    let mut dns = MockDns::default();
    dns.set_mx("example.com", &[(10, "mx.example.com")]);
    let http = MockHttp::error(FetchErrorKind::Dns, "dns error: no record found");
    let report = run(&dns, &http);
    assert_eq!(
        finding(&report, "sts-txt-missing").severity,
        Severity::Error
    );
    // Without a TXT record the failed fetch is expected, not a second error.
    assert_eq!(
        finding(&report, "policy-fetch-failed").severity,
        Severity::Info
    );
    assert_eq!(
        finding(&report, "tlsrpt-missing").severity,
        Severity::Warning
    );
    assert_eq!(report.count(Severity::Error), 1);
    assert_eq!(report.mx[0].matched_by, None);
}

#[test]
fn lookup_failures_are_reported() {
    let mut dns = MockDns::healthy();
    dns.txt.insert(
        "_mta-sts.example.com".to_string(),
        Err(DnsError::Failure("SERVFAIL".to_string())),
    );
    dns.mx.insert(
        "example.com".to_string(),
        Err(DnsError::Failure("timeout".to_string())),
    );
    let report = run(&dns, &good_http());
    assert!(finding(&report, "sts-txt-lookup-failed")
        .message
        .contains("SERVFAIL"));
    assert!(finding(&report, "mx-lookup-failed")
        .message
        .contains("timeout"));
    assert!(report.mx.is_empty());
}

#[test]
fn certificate_problem_on_policy_host() {
    let http = MockHttp::error(
        FetchErrorKind::Tls,
        "invalid peer certificate: NotValidForName",
    );
    let report = run(&MockDns::healthy(), &http);
    let f = finding(&report, "policy-tls-invalid");
    assert_eq!(f.severity, Severity::Error);
    assert!(f.message.contains("NotValidForName"));
    assert!(report.policy.status.is_none());
}

#[test]
fn other_fetch_failures() {
    for (kind, code) in [
        (FetchErrorKind::Timeout, "policy-fetch-failed"),
        (FetchErrorKind::Connect, "policy-fetch-failed"),
        (FetchErrorKind::TooLarge, "policy-too-large"),
    ] {
        let report = run(&MockDns::healthy(), &MockHttp::error(kind, "boom"));
        assert_eq!(finding(&report, code).severity, Severity::Error);
    }
}

#[test]
fn redirects_are_not_followed() {
    let mut http = MockHttp::status(301, Some("text/html"), "");
    if let Ok(response) = &mut http.result {
        response.location = Some("https://www.example.com/mta-sts.txt".to_string());
    }
    let report = run(&MockDns::healthy(), &http);
    let f = finding(&report, "policy-redirect");
    assert_eq!(f.severity, Severity::Error);
    assert!(f.message.contains("https://www.example.com/mta-sts.txt"));
    assert!(report.policy.policy.is_none());
    assert!(!codes(&report).contains(&"policy-content-type"));
}

#[test]
fn non_200_status() {
    let report = run(
        &MockDns::healthy(),
        &MockHttp::status(404, Some("text/html"), "not found"),
    );
    assert!(finding(&report, "policy-http-status")
        .message
        .contains("HTTP 404"));
    assert_eq!(report.policy.status, Some(404));
}

#[test]
fn content_type_checks() {
    let cases = [
        (Some("text/html; charset=utf-8"), Some(Severity::Error)),
        (None, Some(Severity::Error)),
        (Some("application/octet-stream"), Some(Severity::Error)),
        (Some("TEXT/PLAIN"), None),
        (Some("text/plain;charset=\"US-ASCII\""), None),
        (
            Some("text/plain; charset=iso-8859-1"),
            Some(Severity::Warning),
        ),
    ];
    for (content_type, expected) in cases {
        let report = run(
            &MockDns::healthy(),
            &MockHttp::ok(content_type, GOOD_POLICY),
        );
        let got = report
            .findings
            .iter()
            .find(|f| f.code == "policy-content-type" || f.code == "policy-charset")
            .map(|f| f.severity);
        assert_eq!(got, expected, "{content_type:?}");
        // The body is parsed either way.
        assert!(report.policy.policy.is_some());
    }
}

#[test]
fn policy_syntax_problems_carry_line_numbers() {
    let body = "version: STSv1\nmode: Enforce\nmx: *.example.com\n\nmax_age: 1209600\n";
    let report = run(&MockDns::healthy(), &MockHttp::ok(Some("text/plain"), body));
    let error = finding(&report, "policy-syntax");
    assert!(
        error.message.starts_with("policy line 2: invalid mode"),
        "{}",
        error.message
    );
    let warning = finding(&report, "policy-syntax-warning");
    assert!(warning.message.starts_with("policy line 4: blank line"));
    assert!(report.policy.policy.is_none());
    assert!(report.policy.body.is_some());
}

#[test]
fn binary_body_is_rejected() {
    let mut http = good_http();
    if let Ok(response) = &mut http.result {
        response.body = vec![0xff, 0xfe, 0x00];
    }
    let report = run(&MockDns::healthy(), &http);
    assert_eq!(
        finding(&report, "policy-not-text").severity,
        Severity::Error
    );
}

#[test]
fn small_max_age_and_extensions() {
    let body = "version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 86400\nnote: hi\n";
    let report = run(&MockDns::healthy(), &MockHttp::ok(Some("text/plain"), body));
    assert_eq!(
        finding(&report, "max-age-small").severity,
        Severity::Warning
    );
    assert_eq!(
        finding(&report, "policy-extension").severity,
        Severity::Info
    );
    assert_eq!(report.status, "warning");
}

#[test]
fn mode_none_skips_coverage_and_max_age() {
    let mut dns = MockDns::healthy();
    dns.set_mx("example.com", &[(10, "mail.example.org")]);
    let body = "version: STSv1\nmode: none\nmax_age: 86400\n";
    let report = run(&dns, &MockHttp::ok(Some("text/plain"), body));
    assert_eq!(codes(&report), ["mode-none"]);
    assert_eq!(report.status, "ok");
}

#[test]
fn testing_mode_without_tlsrpt() {
    let mut dns = MockDns::healthy();
    dns.txt.remove("_smtp._tls.example.com");
    let body = "version: STSv1\nmode: testing\nmx: *.example.com\nmax_age: 1209600\n";
    let report = run(&dns, &MockHttp::ok(Some("text/plain"), body));
    let found = codes(&report);
    assert!(found.contains(&"tlsrpt-missing"));
    assert!(found.contains(&"testing-without-tlsrpt"));
}

#[test]
fn tlsrpt_problems() {
    let mut dns = MockDns::healthy();
    dns.set_txt(
        "_smtp._tls.example.com",
        &["v=TLSRPTv1; rua=tlsrpt@example.com"],
    );
    let report = run(&dns, &good_http());
    assert_eq!(finding(&report, "tlsrpt-invalid").severity, Severity::Error);

    dns.set_txt(
        "_smtp._tls.example.com",
        &[
            "v=TLSRPTv1; rua=mailto:a@example.com",
            "v=TLSRPTv1; rua=mailto:b@example.com",
        ],
    );
    let report = run(&dns, &good_http());
    assert_eq!(
        finding(&report, "tlsrpt-multiple").severity,
        Severity::Error
    );
}

#[test]
fn null_mx() {
    let mut dns = MockDns::healthy();
    dns.set_mx("example.com", &[(0, ".")]);
    let report = run(&dns, &good_http());
    assert_eq!(finding(&report, "null-mx").severity, Severity::Info);
    assert!(report.mx.is_empty());
}

#[test]
fn null_mx_domain_without_mta_sts_is_fine() {
    let mut dns = MockDns::default();
    dns.set_mx("example.com", &[(0, ".")]);
    let http = MockHttp::error(FetchErrorKind::Dns, "dns error");
    let report = run(&dns, &http);
    assert_eq!(report.status, "ok", "{:#?}", report.findings);
    assert_eq!(finding(&report, "sts-txt-missing").severity, Severity::Info);
    assert_eq!(finding(&report, "tlsrpt-missing").severity, Severity::Info);
}

#[test]
fn implicit_mx() {
    let mut dns = MockDns::healthy();
    dns.set_mx("example.com", &[]);
    let report = run(&dns, &good_http());
    assert_eq!(finding(&report, "mx-missing").severity, Severity::Warning);
    assert_eq!(report.mx.len(), 1);
    assert_eq!(report.mx[0].host, "example.com");
    assert_eq!(report.mx[0].preference, None);
    // *.example.com does not cover the apex.
    assert!(codes(&report).contains(&"mx-not-covered"));
}

#[test]
fn duplicate_mx_hosts_are_listed_once() {
    let mut dns = MockDns::healthy();
    dns.set_mx(
        "example.com",
        &[
            (20, "mx1.example.com"),
            (10, "mx1.example.com."),
            (30, "mx2.example.com"),
        ],
    );
    let report = run(&dns, &good_http());
    let hosts: Vec<(Option<u16>, &str)> = report
        .mx
        .iter()
        .map(|m| (m.preference, m.host.as_str()))
        .collect();
    assert_eq!(
        hosts,
        [(Some(10), "mx1.example.com"), (Some(30), "mx2.example.com")]
    );
}

#[test]
fn dane_records_are_noted() {
    let mut dns = MockDns::healthy();
    dns.tlsa.insert(
        "_25._tcp.mx2.example.com".to_string(),
        vec!["3 1 1 0123456789abcdef".to_string()],
    );
    let report = run(&dns, &good_http());
    let f = finding(&report, "dane-tlsa");
    assert_eq!(f.severity, Severity::Info);
    assert!(f.message.contains("mx2.example.com"));
    assert!(report.mx[0].tlsa.is_empty());
    assert_eq!(report.mx[1].tlsa.len(), 1);
}

#[test]
fn smtp_probe_results() {
    let mut smtp = MockSmtp::default();
    smtp.results.insert(
        "mx2.example.com".to_string(),
        SmtpResult::Failed {
            stage: SmtpStage::Certificate,
            message: "invalid peer certificate: NotValidForName".to_string(),
        },
    );
    let report = run_with_smtp(&MockDns::healthy(), &good_http(), Some(&smtp));
    let f = finding(&report, "smtp-certificate-invalid");
    assert_eq!(f.severity, Severity::Error);
    assert!(f.message.contains("mx2.example.com"));
    assert!(matches!(report.mx[0].smtp, Some(SmtpResult::Ok { .. })));
}

#[test]
fn smtp_failures_by_stage() {
    let body = "version: STSv1\nmode: testing\nmx: *.example.com\nmax_age: 1209600\n";
    let cases = [
        (SmtpStage::Connect, "smtp-unreachable", Severity::Warning),
        (
            SmtpStage::StarttlsNotOffered,
            "smtp-starttls-missing",
            Severity::Warning,
        ),
        (SmtpStage::Handshake, "smtp-tls-failed", Severity::Warning),
    ];
    for (stage, code, severity) in cases {
        let mut smtp = MockSmtp::default();
        smtp.results.insert(
            "mx1.example.com".to_string(),
            SmtpResult::Failed {
                stage,
                message: "x".to_string(),
            },
        );
        let report = run_with_smtp(
            &MockDns::healthy(),
            &MockHttp::ok(Some("text/plain"), body),
            Some(&smtp),
        );
        assert_eq!(finding(&report, code).severity, severity, "{stage:?}");
    }
}

#[test]
fn invalid_domain_is_rejected() {
    let dns = MockDns::healthy();
    let http = good_http();
    let backends = Backends {
        dns: &dns,
        http: &http,
        smtp: None,
    };
    assert!(check("not a domain", &backends).is_err());
    assert!(check("", &backends).is_err());
}

#[test]
fn json_and_text_output() {
    let mut dns = MockDns::healthy();
    dns.set_mx(
        "example.com",
        &[(10, "mx1.example.com"), (20, "other.example.net")],
    );
    let report = run(&dns, &good_http());

    let json: serde_json::Value = serde_json::to_value(&report).unwrap();
    assert_eq!(json["domain"], "example.com");
    assert_eq!(json["status"], "error");
    assert_eq!(json["policy"]["policy"]["mode"], "enforce");
    assert_eq!(json["policy"]["policy"]["mx"][0], "*.example.com");
    assert_eq!(json["policy"]["line_endings"], "crlf");
    assert_eq!(json["mx"][1]["matched_by"], serde_json::Value::Null);
    assert_eq!(json["findings"][0]["severity"], "error");
    assert_eq!(json["findings"][0]["code"], "mx-not-covered");

    let text = render_text(&report);
    assert!(text.starts_with("MTA-STS check for example.com: ERROR (1 error, 0 warnings)"));
    assert!(text.contains("mode: enforce, max_age: 1209600 (14d)"));
    assert!(text.contains("mx1.example.com  matched by *.example.com"));
    assert!(text.contains("other.example.net  NOT MATCHED"));
    assert!(text.contains("[FAIL] mx-not-covered:"));
}

#[test]
fn smtp_result_json_shape() {
    let failed = SmtpResult::Failed {
        stage: SmtpStage::StarttlsNotOffered,
        message: "no".to_string(),
    };
    let json = serde_json::to_value(&failed).unwrap();
    assert_eq!(json["result"], "failed");
    assert_eq!(json["stage"], "starttls-not-offered");
}

#[test]
fn lint_policy_offline() {
    let report = lint_policy(GOOD_POLICY, &[]);
    assert_eq!(report.status, "ok");
    assert!(report.findings.is_empty());
    assert!(report.mx.is_empty());

    let report = lint_policy(GOOD_POLICY, &["mx1.example.com.", "example.com"]);
    assert_eq!(report.status, "error");
    assert_eq!(report.mx.len(), 2);
    assert!(report.mx[0].matched_by.is_some());

    let report = lint_policy(
        "version: STSv1\nmode: testing\nmax_age: 60\n",
        &["mx.example.com"],
    );
    assert_eq!(report.status, "error");
    assert!(report.policy.is_none());
}
