# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Strict MTA-STS policy parser (RFC 8461 section 3.2) that reports every
  error and warning with its line number, accepts LF and CRLF line endings
  and treats blank lines as warnings.
- Parsers for the `_mta-sts` and `_smtp._tls` (TLS-RPT, RFC 8460) TXT
  records, including `id` and `rua` URI validation.
- `MxPattern` with RFC 8461 section 4.1 wildcard semantics.
- Evaluator `check()` with DNS, HTTPS and SMTP back-ends behind the `Dns`,
  `PolicyFetcher` and `SmtpProber` traits, and real implementations based
  on hickory-resolver, reqwest (rustls, no redirects, 64 KiB limit) and
  rustls STARTTLS (feature `net`).
- Checks for MX coverage, content type, redirects, HTTP status, testing
  mode, small `max_age`, TLS-RPT, DANE TLSA presence and STARTTLS
  certificates, each with a stable finding code.
- `mtasts-check` command with text and JSON output, `--smtp`, `--strict`,
  `--resolver` and an offline `--lint-policy` mode (`lint_policy()` in the
  library).
- CI: rustfmt, clippy, tests on Linux/macOS/Windows, MSRV 1.83, gitleaks,
  a build without network back-ends and a live smoke test.
- Release workflow building static binaries for Linux (x86_64 and aarch64
  musl), macOS (x86_64 and arm64) and Windows (x86_64) with `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/mtasts-check/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/mtasts-check/releases/tag/v0.1.0
