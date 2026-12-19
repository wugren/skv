use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_skv-shim")
}

fn valid_token() -> String {
    format!("skv_ak_{}_{}", "a".repeat(32), "A".repeat(52))
}

struct TestEnv {
    dir: TempDir,
    home: PathBuf,
    config: PathBuf,
    socket: String,
    token: String,
}

impl TestEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let socket = initial_socket_path(dir.path());
        let config = dir.path().join("config.yaml");
        let token = valid_token();
        write_config(&config, &socket, &token, Some("# user comment\n"));
        Self {
            dir,
            home,
            config,
            socket,
            token,
        }
    }

    fn managed_path(&self) -> PathBuf {
        self.home
            .join(".ssh")
            .join("config.d")
            .join("skv-shim.conf")
    }

    fn main_config_path(&self) -> PathBuf {
        self.home.join(".ssh").join("config")
    }

    fn config_arg(&self) -> String {
        self.config.to_str().unwrap().to_owned()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(binary())
            .args(args)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap()
    }

    fn add(&self, host: &str) -> Output {
        let config = self.config_arg();
        self.run(&["add", host, "--config", config.as_str()])
    }

    fn remove(&self, host: &str) -> Output {
        let config = self.config_arg();
        self.run(&["remove", host, "--config", config.as_str()])
    }

    fn refresh(&self) -> Output {
        let config = self.config_arg();
        self.run(&["refresh", "--config", config.as_str()])
    }

    fn set_socket(&self, socket: &str) {
        write_config(&self.config, socket, &self.token, Some("# user comment\n"));
    }
}

fn initial_socket_path(root: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = root;
        r"\\.\pipe\skv-agent-test-042".to_owned()
    }
    #[cfg(unix)]
    {
        let run = root.join("run");
        fs::create_dir(&run).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
        run.join("agent.sock").to_str().unwrap().to_owned()
    }
}

fn changed_socket_path(root: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = root;
        r"\\.\pipe\skv-agent-test-042-changed".to_owned()
    }
    #[cfg(unix)]
    {
        root.join("run")
            .join("other-agent.sock")
            .to_str()
            .unwrap()
            .to_owned()
    }
}

fn write_config(path: &Path, socket: &str, token: &str, comment: Option<&str>) {
    let mut content = String::new();
    if let Some(comment) = comment {
        content.push_str(comment);
    }
    content.push_str(&format!(
        "server_url: 'https://skv.example.invalid'\nauth_key: '{token}'\nsocket_path: '{socket}'\nconnect_timeout_ms: 5000\n"
    ));
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn expected_ssh_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    if escaped.chars().any(|ch| ch.is_whitespace() || ch == '#') {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn combined(output: &Output) -> String {
    format!("{}{}", stdout(output), stderr(output))
}

fn assert_ok(output: &Output) {
    assert!(
        output.status.success(),
        "status: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        stdout(output),
        stderr(output)
    );
}

fn assert_failed(output: &Output) {
    assert!(
        !output.status.success(),
        "expected failure\nstdout: {}\nstderr: {}",
        stdout(output),
        stderr(output)
    );
}

#[test]
fn t001_add_writes_and_appends_managed_blocks() {
    let env = TestEnv::new();
    let first = env.add("example.com");
    assert_ok(&first);
    let path = env.managed_path();
    let content = fs::read_to_string(&path).unwrap();
    assert!(content.starts_with("# managed by skv-shim - do not edit\n"));
    assert!(content.contains("Host example.com\n"));
    assert!(content.contains(&format!(
        "  IdentityAgent {}\n",
        expected_ssh_value(&env.socket)
    )));
    assert!(content.contains("  IdentityFile none\n"));
    let out = stdout(&first);
    assert!(out.contains("wrote host example.com"), "{out}");
    assert!(out.contains("Include ~/.ssh/config.d/skv-shim.conf"), "{out}");
    assert!(!combined(&first).contains(&env.token));

    let second = env.add("other.example");
    assert_ok(&second);
    let content = fs::read_to_string(&path).unwrap();
    let first_index = content.find("Host example.com").unwrap();
    let second_index = content.find("Host other.example").unwrap();
    assert!(first_index < second_index);
    assert_eq!(content.matches("Host ").count(), 2);

    #[cfg(windows)]
    {
        let default_endpoint_env = TestEnv::new_without_socket();
        let output = default_endpoint_env.add("example.com");
        assert_ok(&output);
        let content = fs::read_to_string(default_endpoint_env.managed_path()).unwrap();
        let expected = expected_ssh_value(r"\\.\pipe\skv-agent-");
        let line = content
            .lines()
            .find(|line| line.starts_with("  IdentityAgent "))
            .unwrap();
        assert!(
            line.starts_with(&format!("  IdentityAgent {expected}")),
            "expected {expected:?} len {} line {line:?} len {}",
            expected.len(),
            line.len()
        );
    }
}

impl TestEnv {
    fn new_without_socket() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let config = dir.path().join("config.yaml");
        let token = valid_token();
        let content = format!(
            "server_url: 'https://skv.example.invalid'\nauth_key: '{token}'\n"
        );
        fs::write(&config, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self {
            dir,
            home,
            config,
            socket: String::new(),
            token,
        }
    }
}


#[test]
fn t001_unix_default_endpoint_uses_xdg_without_creating_it() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let env = TestEnv::new_without_socket();
        let xdg = env.dir.path().join("xdg");
        fs::create_dir(&xdg).unwrap();
        fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
        let config = env.config_arg();
        let output = Command::new(binary())
            .args(["add", "example.com", "--config", config.as_str()])
            .env("HOME", &env.home)
            .env("XDG_RUNTIME_DIR", &xdg)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert_ok(&output);
        let expected = xdg.join("skv-shim").join("agent.sock");
        let content = fs::read_to_string(env.managed_path()).unwrap();
        assert!(
            content.contains(&format!("  IdentityAgent {}\n", expected.display())),
            "{content}"
        );
        assert!(!xdg.join("skv-shim").exists());
    }
}

#[test]
fn t002_add_is_idempotent_updates_endpoint_and_validates_host() {
    let env = TestEnv::new();
    assert_ok(&env.add("example.com"));
    let path = env.managed_path();
    let before = fs::read(&path).unwrap();
    assert_ok(&env.add("example.com"));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read_to_string(&path).unwrap().matches("Host example.com").count(), 1);

    let changed = changed_socket_path(env.dir.path());
    env.set_socket(&changed);
    assert_ok(&env.add("example.com"));
    let content = fs::read_to_string(&path).unwrap();
    assert!(content.contains(&format!(
        "  IdentityAgent {}\n",
        expected_ssh_value(&changed)
    )));
    assert!(!content.contains(&format!(
        "  IdentityAgent {}\n",
        expected_ssh_value(&env.socket)
    )));
    assert_eq!(content.matches("Host example.com").count(), 1);

    let snapshot_env = TestEnv::new();
    for host in [
        "",
        "bad host",
        "bad\nhost",
        "bad\rhost",
        "bad\thost",
        "bad#host",
        "user@host",
        "--config",
    ] {
        let output = snapshot_env.add(host);
        assert_failed(&output);
        assert!(!snapshot_env.managed_path().exists(), "host {host:?} wrote a file");
    }
    let config = snapshot_env.config_arg();
    let config = config.as_str();
    assert_failed(&snapshot_env.run(&["add", "--config", config]));
    assert_failed(&snapshot_env.run(&["add", "a.example", "b.example", "--config", config]));
    assert_failed(&snapshot_env.run(&["add", "a.example", "--bogus", "--config", config]));
    assert_failed(&snapshot_env.run(&["add", "a.example", "--config"]));
    assert_failed(&snapshot_env.run(&["add", "a.example", "--config", config, "--config", config]));
    assert!(!snapshot_env.managed_path().exists());
}

#[test]
fn t003_managed_file_rejects_unsafe_targets_and_writes_privately() {
    let env = TestEnv::new();
    let path = env.managed_path();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "Host handwritten\n  HostName example.com\n").unwrap();
    let original = fs::read(&path).unwrap();
    assert_failed(&env.add("example.com"));
    assert_failed(&env.remove("handwritten"));
    assert_failed(&env.refresh());
    assert_eq!(fs::read(&path).unwrap(), original);

    let corrupt_env = TestEnv::new();
    assert_ok(&corrupt_env.add("example.com"));
    let corrupt_path = corrupt_env.managed_path();
    let mut text = fs::read_to_string(&corrupt_path).unwrap();
    text.push_str("# user edit\n");
    fs::write(&corrupt_path, &text).unwrap();
    let edited = fs::read(&corrupt_path).unwrap();
    assert_failed(&corrupt_env.add("other.example"));
    assert_failed(&corrupt_env.remove("example.com"));
    assert_failed(&corrupt_env.refresh());
    assert_eq!(fs::read(&corrupt_path).unwrap(), edited);

    let dir_env = TestEnv::new();
    let dir_path = dir_env.managed_path();
    fs::create_dir_all(&dir_path).unwrap();
    assert_failed(&dir_env.add("example.com"));
    assert!(dir_path.is_dir());

    let fresh = TestEnv::new();
    assert_ok(&fresh.add("example.com"));
    let fresh_path = fresh.managed_path();
    let entries: Vec<_> = fs::read_dir(fresh_path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], "skv-shim.conf");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&fresh_path).unwrap().permissions().mode() & 0o777, 0o600);
        let config_dir = fresh.home.join(".ssh").join("config.d");
        let ssh_dir = fresh.home.join(".ssh");
        assert_eq!(fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&ssh_dir).unwrap().permissions().mode() & 0o777, 0o700);
    }
    #[cfg(unix)]
    {
        let link_env = TestEnv::new();
        let link_path = link_env.managed_path();
        fs::create_dir_all(link_path.parent().unwrap()).unwrap();
        let target = link_env.dir.path().join("target.conf");
        fs::write(&target, "original target\n").unwrap();
        std::os::unix::fs::symlink(&target, &link_path).unwrap();
        assert_failed(&link_env.add("example.com"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "original target\n");
    }
}

#[test]
fn t004_remove_deletes_only_target_host_and_file_when_empty() {
    let env = TestEnv::new();
    assert_ok(&env.add("a.example"));
    assert_ok(&env.add("b.example"));
    let path = env.managed_path();
    let output = env.remove("a.example");
    assert_ok(&output);
    assert!(stdout(&output).contains("removed host a.example"));
    let content = fs::read_to_string(&path).unwrap();
    assert!(!content.contains("Host a.example"));
    assert!(content.contains("Host b.example"));
    assert_eq!(content.matches("Host ").count(), 1);

    let before = fs::read(&path).unwrap();
    assert_failed(&env.remove("a.example"));
    assert_eq!(fs::read(&path).unwrap(), before);

    assert_ok(&env.remove("b.example"));
    assert!(!path.exists());

    let non_managed = TestEnv::new();
    let nm_path = non_managed.managed_path();
    fs::create_dir_all(nm_path.parent().unwrap()).unwrap();
    fs::write(&nm_path, "# custom\nHost x\n").unwrap();
    assert_failed(&non_managed.remove("x"));
    assert_eq!(fs::read_to_string(&nm_path).unwrap(), "# custom\nHost x\n");
}

#[test]
fn t005_config_validation_no_secret_and_include_detection() {
    let missing = TestEnv::new();
    let missing_config = missing.dir.path().join("missing.yaml");
    let missing_config = missing_config.to_str().unwrap();
    assert_failed(&missing.run(&["add", "example.com", "--config", missing_config]));
    assert!(!missing.managed_path().exists());

    let invalid = TestEnv::new();
    let bad_token = format!("Bearer {}", invalid.token);
    fs::write(
        &invalid.config,
        format!(
            "server_url: 'https://skv.example.invalid'\nauth_key: '{bad_token}'\nsocket_path: '{}'\n",
            invalid.socket
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&invalid.config, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let output = invalid.add("example.com");
    assert_failed(&output);
    assert!(!combined(&output).contains(&invalid.token));
    assert!(!invalid.managed_path().exists());

    #[cfg(unix)]
    {
        let unsafe_env = TestEnv::new();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&unsafe_env.config, fs::Permissions::from_mode(0o644)).unwrap();
        assert_failed(&unsafe_env.add("example.com"));
        assert!(!unsafe_env.managed_path().exists());
    }

    let ok = TestEnv::new();
    let output = ok.add("example.com");
    assert_ok(&output);
    assert!(!combined(&output).contains(&ok.token));
    let managed = fs::read_to_string(ok.managed_path()).unwrap();
    assert!(!managed.contains(&ok.token));

    let include_env = TestEnv::new();
    fs::create_dir_all(include_env.home.join(".ssh")).unwrap();
    fs::write(
        include_env.main_config_path(),
        "Include ~/.ssh/config.d/skv-shim.conf\nHost *\n",
    )
    .unwrap();
    let output = include_env.add("example.com");
    assert_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("already includes"), "{out}");
    assert!(!out.contains("add 'Include"), "{out}");

    fs::write(
        include_env.main_config_path(),
        "Include config.d/*.conf\n",
    )
    .unwrap();
    let output = include_env.add("other.example");
    assert_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("already includes"), "{out}");

    fs::write(
        include_env.main_config_path(),
        "Host foo\n  Include ~/.ssh/config.d/skv-shim.conf\n",
    )
    .unwrap();
    let output = include_env.add("third.example");
    assert_ok(&output);
    let out = stdout(&output);
    assert!(out.contains("added 'Include"), "{out}");
    assert!(!out.contains("already includes"), "{out}");
    assert_eq!(
        fs::read_to_string(include_env.main_config_path()).unwrap(),
        "Include ~/.ssh/config.d/skv-shim.conf\nHost foo\n  Include ~/.ssh/config.d/skv-shim.conf\n"
    );

    assert!(!Path::new(&ok.socket).exists());
}

#[test]
fn t006_existing_cli_compatibility_and_help() {
    let env = TestEnv::new();
    let version = env.run(&["--version"]);
    assert_ok(&version);
    assert!(stdout(&version).starts_with("skv-shim "));
    assert!(stderr(&version).is_empty());

    let help = env.run(&["--help"]);
    assert_ok(&help);
    let out = stdout(&help);
    for needle in ["add", "remove", "refresh", "--config <path>", "--version"] {
        assert!(out.contains(needle), "help missing {needle}: {out}");
    }

    for bad in [
        vec!["unknown"],
        vec!["add"],
        vec!["refresh", "extra"],
        vec!["--unsupported"],
    ] {
        let output = env.run(&bad);
        assert_failed(&output);
        let err = stderr(&output);
        assert!(err.contains("error:"), "{err}");
        assert!(err.contains("Usage: skv-shim"), "{err}");
    }

    let missing = env.dir.path().join("no-config.yaml");
    let missing_text = missing.to_str().unwrap().to_owned();
    let output = env.run(&["--config", missing_text.as_str()]);
    assert_failed(&output);
    assert!(stderr(&output).contains(&missing_text));
}

#[test]
fn t007_refresh_updates_all_blocks_without_touching_config() {
    let env = TestEnv::new();
    assert_ok(&env.add("a.example"));
    assert_ok(&env.add("b.example"));
    let managed_path = env.managed_path();
    let changed = changed_socket_path(env.dir.path());
    env.set_socket(&changed);
    let config_before = fs::read(&env.config).unwrap();

    let first = env.refresh();
    assert_ok(&first);
    assert!(stdout(&first).contains("refreshed 2 of 2 host block(s)"), "{}", stdout(&first));
    let content = fs::read_to_string(&managed_path).unwrap();
    assert_eq!(
        content.matches(&format!("  IdentityAgent {}\n", expected_ssh_value(&changed))).count(),
        2
    );
    assert!(!content.contains(&format!(
        "  IdentityAgent {}\n",
        expected_ssh_value(&env.socket)
    )));
    assert!(content.contains("Host a.example\n"));
    assert!(content.contains("Host b.example\n"));
    assert!(content.find("Host a.example").unwrap() < content.find("Host b.example").unwrap());
    assert_eq!(content.matches("  IdentityFile none\n").count(), 2);
    assert_eq!(fs::read(&env.config).unwrap(), config_before);
    assert!(!combined(&first).contains(&env.token));

    let before = fs::read(&managed_path).unwrap();
    let second = env.refresh();
    assert_ok(&second);
    assert!(stdout(&second).contains("refreshed 0 of 2 host block(s)"), "{}", stdout(&second));
    assert_eq!(fs::read(&managed_path).unwrap(), before);

    fs::create_dir_all(env.home.join(".ssh")).unwrap();
    fs::write(
        env.main_config_path(),
        "Include ~/.ssh/config.d/skv-shim.conf\n",
    )
    .unwrap();
    let included = env.refresh();
    assert_ok(&included);
    assert!(stdout(&included).contains("already includes"));
    fs::write(env.main_config_path(), "Host *\n").unwrap();
    let missing_include = env.refresh();
    assert_ok(&missing_include);
    assert!(stdout(&missing_include).contains("add 'Include"));
}

#[test]
fn t008_refresh_rejects_missing_and_invalid_targets() {
    let env = TestEnv::new();
    let path = env.managed_path();
    let output = env.refresh();
    assert_failed(&output);
    assert!(!path.exists());

    let unmanaged = TestEnv::new();
    let unmanaged_path = unmanaged.managed_path();
    fs::create_dir_all(unmanaged_path.parent().unwrap()).unwrap();
    fs::write(&unmanaged_path, "# user file\n").unwrap();
    assert_failed(&unmanaged.refresh());
    assert_eq!(fs::read_to_string(&unmanaged_path).unwrap(), "# user file\n");

    assert_ok(&env.add("example.com"));
    let managed_before = fs::read(&path).unwrap();
    let mut text = String::from_utf8(managed_before.clone()).unwrap();
    text.push_str("unexpected\n");
    fs::write(&path, &text).unwrap();
    let edited = fs::read(&path).unwrap();
    assert_failed(&env.refresh());
    assert_eq!(fs::read(&path).unwrap(), edited);

    let invalid = TestEnv::new();
    assert_ok(&invalid.add("example.com"));
    let invalid_managed = invalid.managed_path();
    let invalid_before = fs::read(&invalid_managed).unwrap();
    fs::write(&invalid.config, "not: valid: [yaml").unwrap();
    let output = invalid.refresh();
    assert_failed(&output);
    assert_eq!(fs::read(&invalid_managed).unwrap(), invalid_before);
    assert!(!combined(&output).contains(&invalid.token));

    #[cfg(unix)]
    {
        let link = TestEnv::new();
        let link_path = link.managed_path();
        fs::create_dir_all(link_path.parent().unwrap()).unwrap();
        let target = link.dir.path().join("target.conf");
        fs::write(&target, "# managed by skv-shim - do not edit\n").unwrap();
        std::os::unix::fs::symlink(&target, &link_path).unwrap();
        assert_failed(&link.refresh());
        assert_eq!(fs::read_to_string(&target).unwrap(), "# managed by skv-shim - do not edit\n");

        let parent_link = TestEnv::new();
        assert_ok(&parent_link.add("example.com"));
        let managed_before = fs::read(parent_link.managed_path()).unwrap();
        let ssh_dir = parent_link.home.join(".ssh");
        let real_ssh = parent_link.home.join(".ssh-real");
        fs::rename(&ssh_dir, &real_ssh).unwrap();
        std::os::unix::fs::symlink(&real_ssh, &ssh_dir).unwrap();
        let changed = changed_socket_path(parent_link.dir.path());
        parent_link.set_socket(&changed);
        assert_failed(&parent_link.refresh());
        assert_failed(&parent_link.remove("example.com"));
        assert_eq!(fs::read(parent_link.managed_path()).unwrap(), managed_before);
    }
}
