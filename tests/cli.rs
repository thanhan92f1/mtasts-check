//! Tests of the command-line interface that do not need the network.

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mtasts-check"))
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn help_and_version() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("--smtp"));
    assert!(text.contains("--lint-policy"));
    assert!(text.contains("Exit status"));

    let output = run(&["--version"]);
    assert!(output.status.success());
    assert!(stdout(&output).starts_with(concat!("mtasts-check ", env!("CARGO_PKG_VERSION"))));
}

#[test]
fn usage_errors_exit_with_2() {
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["--mx", "mx.example.com"]).status.code(), Some(2));
    assert_eq!(
        run(&["example.com", "--timeout", "0"]).status.code(),
        Some(2)
    );
    let output = run(&["not a domain"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid domain name"));
}

#[test]
fn lint_valid_policy() {
    let output = run(&["--lint-policy", &fixture("good.txt")]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let text = stdout(&output);
    assert!(text.contains(": OK"));
    assert!(text.contains("mode: enforce, max_age: 1209600, mx: mail.example.com, *.example.net"));
}

#[test]
fn lint_invalid_policy() {
    let output = run(&["--lint-policy", &fixture("bad.txt")]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains(": ERROR"));
    assert!(text.contains("line 2: invalid mode"));
    assert!(text.contains("line 3: invalid mx pattern"));
    assert!(text.contains("line 4: max_age 31557601 exceeds the maximum"));
}

#[test]
fn warnings_fail_only_with_strict() {
    let path = fixture("warn.txt");
    let output = run(&["--lint-policy", &path]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("max-age-small"));
    let output = run(&["--lint-policy", &path, "--strict"]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn lint_checks_mx_coverage() {
    let path = fixture("good.txt");
    let output = run(&[
        "--lint-policy",
        &path,
        "--mx",
        "mail.example.com",
        "--mx",
        "mx1.example.net",
    ]);
    assert_eq!(output.status.code(), Some(0));

    let output = run(&["--lint-policy", &path, "--mx", "mx.example.org", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let json = stdout(&output);
    assert!(json.contains("\"status\": \"error\""), "{json}");
    assert!(json.contains("\"code\": \"mx-not-covered\""));
    assert!(json.contains("\"matched_by\": null"));
}

#[test]
fn lint_from_stdin() {
    let mut child = bin()
        .args(["--lint-policy", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("binary runs");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"version: STSv1\r\nmode: none\r\nmax_age: 86400\r\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let json = stdout(&output);
    assert!(json.contains("\"line_endings\": \"crlf\""), "{json}");
    assert!(json.contains("\"mode\": \"none\""));
}

#[test]
fn missing_file_exits_with_3() {
    let output = run(&["--lint-policy", &fixture("does-not-exist.txt")]);
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot read"));
}
