# mtasts-check

A command-line tool and Rust library that checks an MTA-STS
([RFC 8461](https://www.rfc-editor.org/rfc/rfc8461)) and SMTP TLS Reporting
([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460)) deployment end to end.

```text
$ mtasts-check example.com
MTA-STS check for example.com: ERROR (1 error, 1 warning)

TXT _mta-sts.example.com
  v=STSv1; id=20240101T000000
  id: 20240101T000000

Policy https://mta-sts.example.com/.well-known/mta-sts.txt
  HTTP 200, text/plain; charset=utf-8, 85 bytes, CRLF line endings
  mode: enforce, max_age: 86400 (1d)
  mx: *.mail.example.com

MX hosts
     10 mx1.mail.example.com  matched by *.mail.example.com
     20 backup.example.net  NOT MATCHED

TXT _smtp._tls.example.com
  v=TLSRPTv1; rua=mailto:tlsrpt@example.com

Findings
  [WARN] max-age-small: max_age is 86400 seconds; RFC 8461 section 3.2 expects weeks or more ...
  [FAIL] mx-not-covered: MX backup.example.net is not matched by any mx pattern in the policy: enforcing senders will refuse to deliver to it
```

What it does:

1. Looks up the `_mta-sts` TXT record and validates it (exactly one
   `v=STSv1` record, `id` of 1 to 32 letters and digits).
2. Fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt` the way a
   sending MTA does: certificate validated against the Mozilla root store,
   **no redirects**, 64 KiB size limit, HTTP 200 only, `Content-Type`
   checked.
3. Parses the policy strictly against the RFC 8461 section 3.2 grammar and
   reports every problem with its line number.
4. Compares the `mx` patterns with the domain's real MX records using the
   section 4.1 wildcard rule (`*.example.com` covers `mx1.example.com`, but
   neither `example.com` nor `a.b.example.com`).
5. Checks the `_smtp._tls` TLS-RPT record (`v=TLSRPTv1`, `rua` with
   `mailto:` or `https:` URIs).
6. Notes DANE TLSA records at `_25._tcp.<mx>` (informational).
7. With `--smtp`, connects to every MX on port 25, runs STARTTLS and
   validates the certificate against the MX host name.

## Why

MTA-STS is now part of the deliverability guidance of large mailbox
providers, but it fails silently: a broken policy simply means mail is sent
without TLS protection, or, in `enforce` mode, is not delivered at all.
Typical mistakes:

1. An MX host that is not matched by any `mx` line. Microsoft's MTA-STS
   documentation names a destination policy that does not contain the MX
   host as the usual cause of validation failures, and MXToolbox has a
   dedicated "MX host validation" problem page for it.
2. The policy served with the wrong `Content-Type`, through a redirect, or
   from a host whose certificate does not cover `mta-sts.<domain>`.
3. Two `v=STSv1` TXT records left behind after changing the `id`, which per
   RFC 8461 section 3.1 means "no policy".
4. `mode: testing` left in place forever, or without a TLS-RPT record so
   nobody ever sees the reports (the UK NCSC guidance recommends watching
   TLS-RPT for at least two weeks before switching to `enforce`).
5. A `max_age` far below the "weeks or greater" range the RFC expects.

Online checkers exist, but they cannot be scripted in CI or monitoring and
rarely explain *which* RFC rule failed. `mtasts-check` is a single static
binary with text and JSON output and meaningful exit codes, plus an offline
`--lint-policy` mode to review a policy file before deploying it.

## Install

Download a binary for Linux (static musl, x86_64 and aarch64), macOS
(x86_64 and arm64) or Windows (x86_64) from the
[releases page](https://github.com/thanhan92f1/mtasts-check/releases) and
verify it against `SHA256SUMS`, or build from source with a recent stable
Rust (MSRV 1.83):

```sh
cargo install --git https://github.com/thanhan92f1/mtasts-check
```

## Usage

```text
mtasts-check [OPTIONS] <DOMAIN>
mtasts-check --lint-policy <FILE> [--mx <HOST>]...

  --json                 print the report as JSON
  --smtp                 also test STARTTLS on every MX (port 25)
  --ehlo-name <NAME>     name sent in EHLO with --smtp [default: localhost]
  --timeout <SECONDS>    per DNS query / HTTPS request / SMTP step [default: 10]
  --resolver <IP>        use this DNS server instead of the system one (repeatable)
  --strict               exit with status 1 on warnings too
  --lint-policy <FILE>   lint a local policy file ("-" for stdin)
  --mx <HOST>            with --lint-policy: MX host the policy must cover (repeatable)
```

Examples:

```sh
# Check a live domain
mtasts-check example.com

# Include the STARTTLS test (needs outbound port 25)
mtasts-check --smtp example.com

# Machine-readable output for monitoring
mtasts-check --json example.com | jq '.findings[] | select(.severity == "error")'

# Review a policy before uploading it
mtasts-check --lint-policy mta-sts.txt --mx mx1.example.com --mx mx2.example.com
```

### Monitoring

The exit status makes it easy to run the check from cron or a scheduled CI
job and alert on failures, for example in GitHub Actions:

```yaml
on:
  schedule:
    - cron: "17 6 * * *"
jobs:
  mta-sts:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -sSfL -o m.tar.gz https://github.com/thanhan92f1/mtasts-check/releases/download/v0.1.0/mtasts-check-v0.1.0-x86_64-unknown-linux-musl.tar.gz
          tar -xzf m.tar.gz --strip-components=1
          ./mtasts-check example.com
```

Verify the download against the release's `SHA256SUMS` if you pin it in a
long-lived workflow.

### Exit status

| Status | Meaning |
| ------ | ------- |
| 0 | No errors (warnings allowed unless `--strict`) |
| 1 | Errors found (or warnings with `--strict`) |
| 2 | Usage error, including an invalid domain name |
| 3 | The check could not run (unreadable file, resolver setup failed) |

### Findings

Every finding has a stable `code` and a severity (`error`, `warning`,
`info`).

| Code | Severity | Meaning |
| ---- | -------- | ------- |
| `sts-txt-missing` | error | No `v=STSv1` TXT record |
| `sts-txt-multiple` | error | More than one `v=STSv1` record: senders assume no policy |
| `sts-txt-invalid` | error | Record syntax or `id` invalid |
| `sts-txt-version-case` | error | `v=stsv1` and similar: the tag is case-sensitive |
| `sts-txt-lookup-failed` | error | DNS failure (SERVFAIL, timeout) |
| `policy-fetch-failed` | error | Policy host unreachable (info when there is no TXT record either) |
| `policy-tls-invalid` | error | Certificate of `mta-sts.<domain>` not accepted |
| `policy-redirect` | error | 3xx response; senders must not follow redirects |
| `policy-http-status` | error | Any status other than 200 |
| `policy-too-large` | error | Body over 64 KiB |
| `policy-content-type` | error | Not `text/plain` |
| `policy-charset` | warning | Charset other than utf-8 / us-ascii |
| `policy-not-text` | error | Body is not UTF-8 |
| `policy-syntax` | error | Grammar violation, with line number |
| `policy-syntax-warning` | warning | Blank lines, duplicate fields, misspelt field names |
| `policy-mixed-line-endings` | info | CRLF and LF mixed (valid) |
| `policy-without-txt` | info | Policy published but no valid TXT record points to it |
| `policy-extension` | info | Unknown field, ignored by senders |
| `mode-testing` | warning | Failures are reported, not enforced |
| `mode-none` | info | Policy being withdrawn |
| `max-age-small` | warning | `max_age` below one week |
| `mx-not-covered` | error / warning | MX host matched by no pattern (warning in testing mode) |
| `mx-none-covered` | error | No MX host is covered at all |
| `mx-pattern-unused` | info | Pattern matches no current MX |
| `mx-missing` | warning | No MX records: implicit MX on the domain itself |
| `null-mx` | info | RFC 7505 null MX: no mail accepted (missing MTA-STS and TLS-RPT records are then only infos) |
| `mx-lookup-failed`, `domain-not-found` | error | MX lookup failed / NXDOMAIN |
| `tlsrpt-missing` | warning | No `v=TLSRPTv1` record |
| `tlsrpt-invalid`, `tlsrpt-multiple`, `tlsrpt-version-case` | error | Broken TLS-RPT record |
| `tlsrpt-lookup-failed` | warning | DNS failure |
| `testing-without-tlsrpt` | warning | Testing mode with nobody receiving reports |
| `dane-tlsa` | info | TLSA records exist; DANE takes precedence for DNSSEC-validating senders |
| `smtp-unreachable` | warning | Port 25 not reachable (often blocked locally) |
| `smtp-starttls-missing` | error / warning | STARTTLS not offered or rejected |
| `smtp-certificate-invalid` | error / warning | Certificate not valid for the MX name or untrusted |
| `smtp-tls-failed` | error / warning | Other handshake failure |

SMTP failures are errors when the policy is in `enforce` mode and warnings
otherwise.

### Policy parsing rules

The RFC 8461 grammar separates fields with `LF` or `CRLF`, so both line
endings are accepted, as are files that mix them or have no final line
ending. A bare `CR` is an error. Blank and whitespace-only lines are not
allowed by the grammar but tolerated by most senders, so they are reported
as warnings. Leading whitespace, whitespace before the colon, a UTF-8 byte
order mark, non-ASCII characters, wrong letter case in `version`/`mode`
values and `mx` patterns with a trailing dot or a misplaced `*` are errors.
For repeated `version`, `mode` and `max_age` fields the first one wins, as
the RFC specifies.

## Library

```rust
use mtasts_check::{parse_policy, Mode};

let parsed = parse_policy("version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 604800\n");
let policy = parsed.policy.expect("valid");
assert_eq!(policy.mode, Mode::Enforce);
assert!(policy.mx[0].matches("mx1.example.com"));
```

`check()` takes its DNS, HTTPS and SMTP back-ends as trait objects
(`Dns`, `PolicyFetcher`, `SmtpProber`), so you can plug in your own
resolver or test with in-memory fakes. Build with
`default-features = false` for the parsers and evaluator without any
network dependencies; the `net` feature adds `HickoryDns`,
`ReqwestFetcher` and `RustlsSmtpProber`.

## Limitations

1. A single run cannot tell whether you changed the policy without bumping
   the TXT `id`; senders would keep the cached copy until `max_age`
   expires. Track `.sts_record.parsed.id` together with `.policy.body` in
   your monitoring to catch that.
2. Whether `mode: testing` has been in place "too long" cannot be seen from
   DNS; the tool flags testing mode as a warning every time.
3. Internationalised domain names must be given in A-label (punycode)
   form.
4. TLSA records are only reported. DANE validation (DNSSEC chain, matching
   the certificate against the TLSA data) is out of scope.
5. HTTPS and SMTP certificates are checked against the bundled Mozilla
   root store (`webpki-roots`), not the operating system's store, so
   private CAs are reported as untrusted, which is also what public
   senders will do.
6. The `--smtp` probe resolves MX names with the system resolver, not with
   `--resolver`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## License

Licensed under either of

1. Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
2. MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
