# Contributing

Thanks for helping! Bug reports with a domain (or an anonymised policy file)
that is evaluated wrongly are especially welcome.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

The unit and integration tests never touch the network: DNS, HTTPS and SMTP
are reached through the `Dns`, `PolicyFetcher` and `SmtpProber` traits, and
the tests use in-memory implementations. Please keep it that way and add a
test for every behaviour change.

When a check follows a specific sentence of RFC 8461 or RFC 8460, cite the
section in a comment or in the finding message.

## Pull requests

1. Keep changes focused; one topic per pull request.
2. Add an entry under `## [Unreleased]` in `CHANGELOG.md`.
3. CI (rustfmt, clippy, tests on Linux/macOS/Windows, MSRV, gitleaks) must
   pass before merging.

By contributing you agree that your work is dual-licensed under MIT OR
Apache-2.0, like the rest of the project.
