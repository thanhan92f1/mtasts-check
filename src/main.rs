use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use mtasts_check::{
    check, lint_policy, normalize_domain, render_text, Backends, HickoryDns, ReqwestFetcher,
    RustlsSmtpProber, Severity, SmtpProber,
};

/// Exit status when findings fail the check.
const EXIT_FINDINGS: u8 = 1;
/// Exit status for operational failures (cannot read a file, cannot set up
/// the resolver). Usage errors exit with 2, the clap convention.
const EXIT_FAILURE: u8 = 3;

/// Check MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) for a mail domain.
///
/// Exit status: 0 when no errors were found (warnings allowed unless
/// --strict), 1 when errors (or, with --strict, warnings) were found,
/// 2 for usage errors, 3 when the check could not run.
#[derive(Debug, Parser)]
#[command(version, about, long_about)]
struct Cli {
    /// The policy domain, for example example.com.
    #[arg(
        required_unless_present = "lint_policy",
        conflicts_with = "lint_policy"
    )]
    domain: Option<String>,

    /// Print the report as JSON.
    #[arg(long)]
    json: bool,

    /// Also connect to every MX on port 25, run STARTTLS and validate the
    /// certificate against the MX host name. Off by default because many
    /// networks block outbound port 25.
    #[arg(long)]
    smtp: bool,

    /// Host name sent in EHLO with --smtp.
    #[arg(long, value_name = "NAME", default_value = "localhost")]
    ehlo_name: String,

    /// Timeout in seconds for each DNS query, HTTPS request and SMTP step.
    #[arg(long, value_name = "SECONDS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout: u64,

    /// DNS server to use instead of the system configuration (repeatable).
    #[arg(long, value_name = "IP")]
    resolver: Vec<IpAddr>,

    /// Exit with status 1 on warnings too.
    #[arg(long)]
    strict: bool,

    /// Lint a local policy file instead of checking a live domain ("-"
    /// reads standard input).
    #[arg(long, value_name = "FILE")]
    lint_policy: Option<PathBuf>,

    /// With --lint-policy: MX host that the policy must cover (repeatable).
    #[arg(long, value_name = "HOST", requires = "lint_policy")]
    mx: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(worst) => {
            let fail = match worst {
                Some(Severity::Error) => true,
                Some(Severity::Warning) => cli.strict,
                _ => false,
            };
            if fail {
                ExitCode::from(EXIT_FINDINGS)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err((code, message)) => {
            eprintln!("mtasts-check: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(cli: &Cli) -> Result<Option<Severity>, (u8, String)> {
    if let Some(path) = &cli.lint_policy {
        return lint(cli, path);
    }
    let domain = normalize_domain(cli.domain.as_deref().unwrap_or_default()).map_err(|e| (2, e))?;
    let timeout = Duration::from_secs(cli.timeout);
    let fail = |message: String| (EXIT_FAILURE, message);
    let dns = HickoryDns::new(&cli.resolver, timeout).map_err(fail)?;
    let http = ReqwestFetcher::new(timeout).map_err(fail)?;
    let prober = if cli.smtp {
        Some(RustlsSmtpProber::new(timeout, &cli.ehlo_name).map_err(fail)?)
    } else {
        None
    };
    let backends = Backends {
        dns: &dns,
        http: &http,
        smtp: prober.as_ref().map(|p| p as &dyn SmtpProber),
    };
    let report = check(&domain, &backends).map_err(|e| (2, e))?;
    if cli.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| fail(format!("cannot encode JSON: {e}")))?;
        println!("{json}");
    } else {
        print!("{}", render_text(&report));
    }
    Ok(report.worst())
}

fn lint(cli: &Cli, path: &Path) -> Result<Option<Severity>, (u8, String)> {
    let mut bytes = Vec::new();
    let read = if path.as_os_str() == "-" {
        std::io::stdin().read_to_end(&mut bytes).map(|_| ())
    } else {
        std::fs::read(path).map(|content| bytes = content)
    };
    read.map_err(|e| (EXIT_FAILURE, format!("cannot read {}: {e}", path.display())))?;
    let text = String::from_utf8(bytes).map_err(|_| {
        (
            EXIT_FINDINGS,
            format!("{} is not valid UTF-8 text", path.display()),
        )
    })?;
    let hosts: Vec<&str> = cli.mx.iter().map(String::as_str).collect();
    let report = lint_policy(&text, &hosts);
    if cli.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| (EXIT_FAILURE, format!("cannot encode JSON: {e}")))?;
        println!("{json}");
    } else {
        println!(
            "Policy file {}: {}",
            path.display(),
            report.status.to_ascii_uppercase()
        );
        if let Some(policy) = &report.policy {
            let patterns: Vec<String> = policy.mx.iter().map(ToString::to_string).collect();
            println!(
                "  mode: {}, max_age: {}, mx: {}",
                policy.mode,
                policy.max_age,
                if patterns.is_empty() {
                    "(none)".to_string()
                } else {
                    patterns.join(", ")
                }
            );
        }
        for finding in &report.findings {
            println!(
                "  [{}] {}: {}",
                finding.severity.as_str(),
                finding.code,
                finding.message
            );
        }
    }
    Ok(report.findings.iter().map(|f| f.severity).max())
}
