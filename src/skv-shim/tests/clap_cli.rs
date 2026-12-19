use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_skv-shim")
}

fn run_in(home: &Path, args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap()
}

fn write_valid_config(dir: &Path) -> PathBuf {
    let path = dir.join("config.yaml");
    let socket = if cfg!(windows) {
        r"\\.\pipe\skv-agent-test-043".to_owned()
    } else {
        dir.join("agent.sock").to_str().unwrap().to_owned()
    };
    let token = format!("skv_ak_{}_{}", "a".repeat(32), "A".repeat(52));
    fs::write(
        &path,
        format!(
            "server_url: 'https://skv.example.invalid'\nauth_key: '{token}'\nsocket_path: '{socket}'\nconnect_timeout_ms: 5000\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[test]
fn t001_root_help_lists_commands_and_descriptions() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let output = run_in(&home, &["--help"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let out = String::from_utf8_lossy(&output.stdout);
    for needle in [
        "Local OpenSSH Agent that forwards signing requests to skv-server",
        "add",
        "Add or update a host block and include the managed config in ~/.ssh/config",
        "remove",
        "Remove a host block and clean up the managed Include from ~/.ssh/config",
        "refresh",
        "Refresh IdentityAgent in all managed host blocks",
        "--config <path>",
        "--version",
    ] {
        assert!(out.contains(needle), "root help missing {needle}: {out}");
    }
}

#[test]
fn t002_subcommand_help_shows_descriptions() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();

    let cases: [(&str, &[&str]); 3] = [
        (
            "add",
            &[
                "Add or update a host block and include the managed config in ~/.ssh/config",
                "Host pattern to add or update in the managed SSH config",
            ],
        ),
        (
            "remove",
            &[
                "Remove a host block and clean up the managed Include from ~/.ssh/config",
                "Host pattern to remove from the managed SSH config",
            ],
        ),
        (
            "refresh",
            &["Refresh IdentityAgent in all managed host blocks"],
        ),
    ];
    for (command, specific) in cases {
        let output = run_in(&home, &[command, "--help"]);
        assert!(output.status.success(), "{command} --help failed");
        assert!(output.stderr.is_empty(), "{command} --help wrote stderr");
        let out = String::from_utf8_lossy(&output.stdout);
        assert!(out.contains("Usage: skv-shim"), "{command}: {out}");
        for needle in specific {
            assert!(out.contains(needle), "{command} help missing {needle}: {out}");
        }
        assert!(out.contains("--config <path>"), "{command}: {out}");
        assert!(
            out.contains("Path to the skv-shim configuration file"),
            "{command}: {out}"
        );
        if command != "refresh" {
            assert!(out.contains("<host>"), "{command}: {out}");
        }
    }
}

#[test]
fn t004_invalid_args_are_rejected_with_clap_usage() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let config = write_valid_config(dir.path());
    let config = config.to_str().unwrap();
    let managed = home
        .join(".ssh")
        .join("config.d")
        .join("skv-shim.conf");

    let cases: Vec<Vec<&str>> = vec![
        vec!["unknown"],
        vec!["--unsupported"],
        vec!["add"],
        vec!["remove"],
        vec!["add", "a.example", "b.example", "--config", config],
        vec!["remove", "a.example", "b.example", "--config", config],
        vec!["refresh", "extra"],
        vec!["--config"],
        vec!["add", "a.example", "--config"],
        vec!["--config", config, "add", "a.example"],
    ];
    for args in cases {
        let output = run_in(&home, &args);
        assert!(!output.status.success(), "args accepted: {args:?}");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("error:"), "args {args:?}: {err}");
        assert!(err.contains("Usage: skv-shim"), "args {args:?}: {err}");
        assert!(!managed.exists(), "args {args:?} wrote managed file");
    }
}

#[test]
fn t004_invalid_hosts_are_rejected_without_file_changes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let config = write_valid_config(dir.path());
    let config_arg = config.to_str().unwrap();
    let managed = home
        .join(".ssh")
        .join("config.d")
        .join("skv-shim.conf");
    let config_before = fs::read(&config).unwrap();

    for host in [
        "",
        "bad host",
        "bad\nhost",
        "bad\rhost",
        "bad\thost",
        "bad#host",
        "user@host",
    ] {
        let output = run_in(&home, &["add", host, "--config", config_arg]);
        assert!(!output.status.success(), "host accepted: {host:?}");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("skv-shim:"), "host {host:?}: {err}");
        assert!(!managed.exists(), "host {host:?} wrote managed file");
        assert_eq!(fs::read(&config).unwrap(), config_before);
    }
}
