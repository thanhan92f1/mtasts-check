# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Strict MTA-STS policy parser (RFC 8461 section 3.2) that reports every
  error and warning with its line number, accepts LF and CRLF line endings
  and treats blank lines as warnings.
- Parsers for the `_mta-sts` and `_smtp._tls` (TLS-RPT, RFC 8460) TXT
  records, including `id` and `rua` URI validation.
- `MxPattern` with RFC 8461 section 4.1 wildcard semantics.
- CI: rustfmt, clippy, tests on Linux/macOS/Windows, MSRV 1.83, gitleaks.
