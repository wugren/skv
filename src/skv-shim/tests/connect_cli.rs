use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn command(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_skv-shim"));
    cmd.env("HOME", root)
        .env("USERPROFILE", root)
        .env("APPDATA", root)
        .env("XDG_CONFIG_HOME", root)
        .env_remove("XDG_RUNTIME_DIR");
    cmd
}

fn profile(root: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        root.join("Library/Application Support/skv-shim")
    } else {
        root.join("skv-shim")
    }
}

#[test]
fn dv_t002_connect_examples() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    for args in [vec!["--help"], vec!["connect", "--help"]] {
        let out = command(root).args(&args).output().unwrap();
        assert!(out.status.success());
        let help = String::from_utf8(out.stdout).unwrap();
        assert!(help.contains("connect"));
        if args.len() == 2 {
            for s in ["--server-url", "--auth-key", "--auth-key-env", "--auth-key-stdin",
                      "history", "5000", "15000"] {
                assert!(help.contains(s), "missing help for {s}");
            }
        }
    }
    let example = include_str!("../../../docs/modules/ssh-agent.md").lines()
        .find(|line| line.starts_with("skv-shim connect --server-url ")).unwrap();
    let args: Vec<_> = example.split_whitespace().skip(1).collect();
    // The placeholder must reach token validation, never a real service.
    let result = command(root).args(args).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("auth_key"));

    let url = "https://skv.example.invalid";
    let token = "synthetic-private-value";
    for args in [
        vec!["--auth-key", token],
        vec!["--server-url", url],
        vec!["--server-url", url, "--auth-key", token, "--auth-key", token],
        vec!["--server-url", url, "--auth-key", token, "--auth-key-stdin"],
        vec!["--server-url", url, "--auth-key", token, "--auth-key-env", "DEMO"],
        vec!["--server-url", url, "--auth-key", token, "--config", "file"],
        vec!["--server-url", url, "--auth-key", token, "--request-timeout-ms", "0"],
    ] {
        let result = command(root).arg("connect").args(args).output().unwrap();
        assert!(!result.status.success());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(token));
        assert!(!String::from_utf8_lossy(&result.stdout).contains(token));
    }
    assert!(!profile(root).join("connection.yaml").exists());
}

struct Background(Child);

impl Drop for Background {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn launch(root: &Path) -> Background {
    Background(command(root)
        .stderr(fs::File::create(root.join("messages")).unwrap())
        .stdin(Stdio::null()).spawn().unwrap())
}

fn wait_for(child: &mut Background, root: &Path, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let log = fs::read_to_string(root.join("messages")).unwrap();
        assert!(child.0.try_wait().unwrap().is_none(), "unexpected exit: {log}");
        if log.contains(needle) {
            return;
        }
        assert!(Instant::now() < deadline, "waiting for {needle}: {log}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn write(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn dv_t004_wait_until_valid_then_stop_polling() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let dir = profile(root);
    let legacy = dir.join("config.yaml");
    let generated = dir.join("connection.yaml");
    let mut bg = launch(root);
    wait_for(&mut bg, root, "waiting for valid configuration");
    let socket = if cfg!(windows) {
        format!(r"\\.\pipe\skv-wait-{}", std::process::id())
    } else {
        root.join("wait.sock").display().to_string()
    };
    let valid = format!(
        "server_url: http://127.0.0.1:1\nauth_key: skv_ak_{}_{}\nsocket_path: '{}'\n",
        "a".repeat(32), "A".repeat(52), socket
    );
    for partial in ["", "server_url: [", "server_url: https://example.invalid\n"] {
        write(&generated, partial);
        write(&legacy, &valid.replace("wait", "old"));
        std::thread::sleep(Duration::from_millis(2150));
        assert!(bg.0.try_wait().unwrap().is_none());
        let log = fs::read_to_string(root.join("messages")).unwrap();
        assert_eq!(log.matches("waiting").count(), 1);
        assert!(!log.contains("listening"));
    }
    write(&generated, &valid);
    wait_for(&mut bg, root, &socket);
    let state = dir.join("instance.state");
    let ready = fs::read(&state).unwrap();
    let result = command(root).args(["add", "test.invalid"]).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let managed = root.join(".ssh/config.d/skv-shim.conf");
    assert!(fs::read_to_string(&managed).unwrap().contains("wait"));
    let explicit = command(root).args(["refresh", "--config"]).arg(&legacy).output().unwrap();
    assert!(explicit.status.success());
    assert!(fs::read_to_string(managed).unwrap().contains("old"));

    write(&generated, &valid.replace("wait", "other"));
    std::thread::sleep(Duration::from_millis(2200));
    fs::remove_file(&generated).unwrap();
    std::thread::sleep(Duration::from_millis(2200));
    assert_eq!(fs::read(state).unwrap(), ready);
    assert!(bg.0.try_wait().unwrap().is_none());
    assert_eq!(fs::read_to_string(root.join("messages")).unwrap().matches("listening").count(), 1);
    drop(bg);
    let mut restarted = launch(root);
    wait_for(&mut restarted, root, &socket.replace("wait", "old"));
}
