# mtasts-check

A command-line tool and Rust library that checks an MTA-STS
([RFC 8461](https://www.rfc-editor.org/rfc/rfc8461)) and SMTP TLS Reporting
([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460)) deployment end to end:

```text
$ mtasts-check example.com
```

It looks up the `_mta-sts` TXT record, fetches the policy from
`https://mta-sts.<domain>/.well-known/mta-sts.txt` the way a sending MTA
does (no redirects, size limit, certificate validation), parses it strictly
against the RFC grammar, compares the `mx` patterns with the domain's real
MX records, checks the `_smtp._tls` TLS-RPT record, notes DANE TLSA records
and, on request, connects to every MX on port 25 to validate STARTTLS and the
certificate against the MX host name.

## Why

MTA-STS is now part of the deliverability guidance of large mailbox
providers, but it fails silently: a broken policy simply means mail is sent
without TLS protection, or, in `enforce` mode, is not delivered at all.
Typical mistakes:

1. An MX host that is not matched by any `mx` line (the most common cause of
   validation failures according to Microsoft's and MXToolbox's guidance).
2. The policy served with the wrong `Content-Type`, through a redirect, or
   from a host whose certificate does not cover `mta-sts.<domain>`.
3. Two `v=STSv1` TXT records left behind after changing the `id`, which per
   RFC 8461 section 3.1 means "no policy".
4. `mode: testing` left in place forever, or without a TLS-RPT record so
   nobody ever sees the reports.
5. A `max_age` far below the "weeks or greater" range the RFC expects.

Online checkers exist, but they cannot be scripted in CI or monitoring and
rarely explain *which* RFC rule failed. `mtasts-check` is a single static
binary with text and JSON output and meaningful exit codes.

## Status

Work in progress; see `CHANGELOG.md`.

## License

Licensed under either of

1. Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
2. MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
