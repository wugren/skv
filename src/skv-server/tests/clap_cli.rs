use std::fs;
use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_skv-server")
}

fn run(args: &[&str]) -> Output {
    Command::new(binary()).args(args).output().unwrap()
}

#[test]
fn t005_help_and_version_descriptions() {
    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    let out = String::from_utf8_lossy(&help.stdout);
    for needle in [
        "Local signing service and management console for SKV",
        "--config <yaml-or-json-file>",
        "Standalone YAML or JSON configuration. Omit only in a BuckyOS App instance",
        "--version",
    ] {
        assert!(out.contains(needle), "server help missing {needle}: {out}");
    }

    let version = run(&["--version"]);
    assert!(version.status.success());
    assert!(version.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&version.stdout);
    assert!(
        stdout.starts_with(&format!("skv-server {}", env!("CARGO_PKG_VERSION"))),
        "version stdout: {stdout}"
    );
}

#[test]
fn t006_argument_errors_report_usage_and_config_errors_fail() {
    let output = run(&[]);
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("standalone mode requires --config"),
        "empty args stderr: {err}"
    );
    for args in [
        vec!["--bad"],
        vec!["extra"],
        vec!["--config"],
    ] {
        let output = run(&args);
        assert!(!output.status.success(), "args accepted: {args:?}");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("error:"), "args {args:?}: {err}");
        assert!(err.contains("Usage: skv-server"), "args {args:?}: {err}");
        if args.as_slice() == ["--config"] {
            assert!(err.contains("--config"), "args {args:?}: {err}");
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.yaml");
    let missing_arg = missing.to_str().unwrap();
    let output = run(&["--config", missing_arg]);
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("could not read server configuration"),
        "missing config stderr: {err}"
    );

    let invalid = dir.path().join("invalid.yaml");
    fs::write(&invalid, "not: valid: [yaml").unwrap();
    let invalid_arg = invalid.to_str().unwrap();
    let output = run(&["--config", invalid_arg]);
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("invalid server configuration"),
        "invalid config stderr: {err}"
    );
}
