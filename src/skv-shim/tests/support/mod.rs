#![allow(dead_code, unused_imports)]

use std::io::Write;
use std::process::{Command, Stdio};

use clap::Parser;

#[path = "../../src/config.rs"]
pub(crate) mod config;
#[path = "../../src/connection.rs"]
pub(crate) mod connection;
#[path = "../../src/endpoint.rs"]
pub(crate) mod endpoint;
#[cfg(windows)]
#[path = "../../src/win.rs"]
pub(crate) mod win;

#[derive(Parser)]
struct Input {
    #[command(flatten)]
    args: connection::ConnectArgs,
}

pub(crate) fn parse(args: &[&str]) -> Result<config::ShimConfig, String> {
    let input = Input::try_parse_from(std::iter::once("connect").chain(args.iter().copied()))
        .map_err(|_| "invalid arguments")?;
    connection::parse_args(input.args)
}

pub(crate) fn token() -> String {
    format!("skv_ak_{}_{}", "a".repeat(32), "A".repeat(52))
}

// Supply real stdin and an isolated environment without mutating the test runner's
// process-global variables. The marker also guards against a stale --exact filter.
pub(crate) fn isolated(test_name: &str, body: impl FnOnce()) {
    const MARKER: &str = "SKV_068_ISOLATED_TEST";
    if std::env::var(MARKER).as_deref() == Ok(test_name) {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        for name in ["HOME", "APPDATA", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"] {
            assert_eq!(std::fs::canonicalize(std::env::var_os(name).unwrap()).unwrap(), root);
        }
        body();
        println!("completed {test_name}");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .current_dir(root.path())
        .args(["--exact", test_name, "--nocapture"])
        .env(MARKER, test_name)
        .env("HOME", root.path())
        .env("APPDATA", root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env("XDG_RUNTIME_DIR", root.path())
        .env("SKV_TEST_068_TOKEN", token())
        .env_remove("SKV_TEST_068_MISSING")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn().unwrap();
    write!(child.stdin.take().unwrap(), "{}\r\n", token()).unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(&token()) && !stderr.contains(&token()), "token leaked");
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains(&format!("completed {test_name}")));
}
