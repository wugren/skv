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

fn write_valid_config(path: &Path, socket: &str, token: &str) {
    fs::write(
        path,
        format!(
            "server_url: 'https://skv.example.invalid'\nauth_key: '{token}'\nsocket_path: '{socket}'\nconnect_timeout_ms: 5000\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn initial_socket(root: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = root;
        r"\\.\pipe\skv-agent-test-044".to_owned()
    }
    #[cfg(unix)]
    {
        let run = root.join("run");
        fs::create_dir_all(&run).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
        run.join("agent.sock").to_str().unwrap().to_owned()
    }
}

fn changed_socket(root: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = root;
        r"\\.\pipe\skv-agent-test-044-changed".to_owned()
    }
    #[cfg(unix)]
    {
        root.join("run").join("other-agent.sock").to_str().unwrap().to_owned()
    }
}

struct TestEnv {
    dir: TempDir,
    home: PathBuf,
    config: PathBuf,
    token: String,
}

impl TestEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let socket = initial_socket(dir.path());
        let config = dir.path().join("config.yaml");
        let token = valid_token();
        write_valid_config(&config, &socket, &token);
        Self {
            dir,
            home,
            config,
            token,
        }
    }

    fn managed_path(&self) -> PathBuf {
        self.home.join(".ssh").join("config.d").join("skv-shim.conf")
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
        write_valid_config(&self.config, socket, &self.token);
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn combined(output: &Output) -> String {
    format!("{}{}", stdout(output), stderr(output))
}

fn assert_ok(output: &Output) {
    assert!(
        output.status.success(),
        "expected success\nstdout: {}\nstderr: {}",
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

fn assert_no_temp_files(path: &Path) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().starts_with(".skv-shim.tmp-"),
                "stale temp file {name:?}"
            );
        }
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

const INCLUDE: &str = "Include ~/.ssh/config.d/skv-shim.conf";

#[test]
fn t001_add_creates_and_prepends_main_include() {
    let missing = TestEnv::new();
    let output = missing.add("example.com");
    assert_ok(&output);
    let main = missing.main_config_path();
    assert_eq!(fs::read_to_string(&main).unwrap(), format!("{INCLUDE}\n"));
    let managed = fs::read_to_string(missing.managed_path()).unwrap();
    assert!(managed.contains("Host example.com\n"));
    let out = stdout(&output);
    assert!(out.contains("added 'Include ~/.ssh/config.d/skv-shim.conf'"), "{out}");
    assert!(!combined(&output).contains(&missing.token));

    let empty = TestEnv::new();
    fs::create_dir_all(empty.home.join(".ssh")).unwrap();
    fs::write(empty.main_config_path(), "").unwrap();
    let output = empty.add("example.com");
    assert_ok(&output);
    assert_eq!(
        fs::read_to_string(empty.main_config_path()).unwrap(),
        format!("{INCLUDE}\n")
    );
    assert!(!combined(&output).contains(&empty.token));
}

#[test]
fn t002_add_preserves_main_bytes_permissions_and_is_idempotent() {
    let env = TestEnv::new();
    fs::create_dir_all(env.home.join(".ssh")).unwrap();
    let main = env.main_config_path();
    let original = b"# keep comment\r\n\r\nHost *\r\n  ServerAliveInterval 30";
    fs::write(&main, original).unwrap();
    #[cfg(unix)]
    let original_mode = {
        set_mode(&main, 0o640);
        0o640
    };

    let output = env.add("example.com");
    assert_ok(&output);
    let expected = [format!("{INCLUDE}\r\n").into_bytes(), original.to_vec()].concat();
    assert_eq!(fs::read(&main).unwrap(), expected);
    #[cfg(unix)]
    assert_eq!(mode_of(&main), original_mode);
    let out = stdout(&output);
    assert!(out.contains("added 'Include"), "{out}");
    assert!(!combined(&output).contains(&env.token));

    let before = fs::read(&main).unwrap();
    let managed_before = fs::read(env.managed_path()).unwrap();
    let second = env.add("example.com");
    assert_ok(&second);
    assert_eq!(fs::read(&main).unwrap(), before);
    assert_eq!(fs::read(env.managed_path()).unwrap(), managed_before);
    let out = stdout(&second);
    assert!(out.contains("already includes"), "{out}");
    assert!(!out.contains("added 'Include"), "{out}");

    #[cfg(unix)]
    {
        let fresh = TestEnv::new();
        assert_ok(&fresh.add("example.com"));
        let ssh = fresh.home.join(".ssh");
        assert_eq!(mode_of(&ssh), 0o700);
        assert_eq!(mode_of(&fresh.main_config_path()), 0o600);
    }
}

#[test]
fn t003_add_equivalent_and_conditional_include_detection() {
    for main_content in [
        format!("{INCLUDE}\nHost *\n"),
        format!("include ~/.ssh/config.d/skv-shim.conf\n"),
        "Include config.d/skv-shim.conf\n".to_owned(),
        "Include config.d/*.conf\n".to_owned(),
    ] {
        let env = TestEnv::new();
        fs::create_dir_all(env.home.join(".ssh")).unwrap();
        let main = env.main_config_path();
        fs::write(&main, main_content.as_bytes()).unwrap();
        let before = fs::read(&main).unwrap();
        let output = env.add("example.com");
        assert_ok(&output);
        assert_eq!(fs::read(&main).unwrap(), before, "main mutated for {main_content:?}");
        let out = stdout(&output);
        assert!(out.contains("already includes"), "{out}");
        assert!(!out.contains("added 'Include"), "{out}");
    }

    for conditional in [
        "Host foo\n  Include ~/.ssh/config.d/skv-shim.conf\n",
        "Match host foo\n  Include ~/.ssh/config.d/skv-shim.conf\n",
    ] {
        let env = TestEnv::new();
        fs::create_dir_all(env.home.join(".ssh")).unwrap();
        let main = env.main_config_path();
        fs::write(&main, conditional).unwrap();
        let output = env.add("example.com");
        assert_ok(&output);
        let content = fs::read_to_string(&main).unwrap();
        assert_eq!(content, format!("{INCLUDE}\n{conditional}"));
        let out = stdout(&output);
        assert!(out.contains("added 'Include"), "{out}");
        assert!(!out.contains("already includes"), "{out}");
    }
}

#[test]
fn t004_add_rejects_unsafe_main_config_without_changes() {
    let dir_env = TestEnv::new();
    fs::create_dir_all(dir_env.home.join(".ssh").join("config")).unwrap();
    let output = dir_env.add("example.com");
    assert_failed(&output);
    assert!(dir_env.home.join(".ssh").join("config").is_dir());
    assert!(!dir_env.managed_path().exists());
    assert!(!combined(&output).contains(&dir_env.token));
    assert_no_temp_files(&dir_env.home.join(".ssh"));

    let large = TestEnv::new();
    let large_main = large.main_config_path();
    fs::create_dir_all(large_main.parent().unwrap()).unwrap();
    let large_bytes = vec![b'a'; 1024 * 1024 + 1];
    fs::write(&large_main, &large_bytes).unwrap();
    let output = large.add("example.com");
    assert_failed(&output);
    assert_eq!(fs::read(&large_main).unwrap().len(), large_bytes.len());
    assert!(!large.managed_path().exists());

    let line_len = format!("{INCLUDE}\n").len();
    let boundary = TestEnv::new();
    let boundary_main = boundary.main_config_path();
    fs::create_dir_all(boundary_main.parent().unwrap()).unwrap();
    let fits = vec![b'a'; 1024 * 1024 - line_len];
    fs::write(&boundary_main, &fits).unwrap();
    let output = boundary.add("example.com");
    assert_ok(&output);
    let content = fs::read(&boundary_main).unwrap();
    assert_eq!(content.len(), 1024 * 1024);
    assert!(content.starts_with(format!("{INCLUDE}\n").as_bytes()));

    let overflow = TestEnv::new();
    let overflow_main = overflow.main_config_path();
    fs::create_dir_all(overflow_main.parent().unwrap()).unwrap();
    let too_large_for_include = vec![b'a'; 1024 * 1024 - line_len + 1];
    fs::write(&overflow_main, &too_large_for_include).unwrap();
    let before = fs::read(&overflow_main).unwrap();
    let output = overflow.add("example.com");
    assert_failed(&output);
    assert_eq!(fs::read(&overflow_main).unwrap(), before);
    assert!(!overflow.managed_path().exists());
    assert_no_temp_files(&overflow.home.join(".ssh"));
    assert!(!combined(&output).contains(&overflow.token));

    let invalid_utf8 = TestEnv::new();
    let utf8_main = invalid_utf8.main_config_path();
    fs::create_dir_all(utf8_main.parent().unwrap()).unwrap();
    fs::write(&utf8_main, [0xff, 0xfe, 0x00]).unwrap();
    let before = fs::read(&utf8_main).unwrap();
    let output = invalid_utf8.add("example.com");
    assert_failed(&output);
    assert_eq!(fs::read(&utf8_main).unwrap(), before);
    assert!(!invalid_utf8.managed_path().exists());

    let rollback = TestEnv::new();
    assert_ok(&rollback.add("example.com"));
    let managed_before = fs::read(rollback.managed_path()).unwrap();
    let main = rollback.main_config_path();
    fs::remove_file(&main).unwrap();
    fs::create_dir(&main).unwrap();
    rollback.set_socket(&changed_socket(rollback.dir.path()));
    let output = rollback.add("example.com");
    assert_failed(&output);
    assert!(main.is_dir());
    assert_eq!(fs::read(rollback.managed_path()).unwrap(), managed_before);
    assert_no_temp_files(&rollback.home.join(".ssh"));
    assert_no_temp_files(rollback.managed_path().parent().unwrap());
    assert!(!combined(&output).contains(&rollback.token));

    #[cfg(unix)]
    {
        let unsafe_perm = TestEnv::new();
        let perm_main = unsafe_perm.main_config_path();
        fs::create_dir_all(perm_main.parent().unwrap()).unwrap();
        fs::write(&perm_main, "Host *\n").unwrap();
        set_mode(&perm_main, 0o666);
        let before = fs::read(&perm_main).unwrap();
        let output = unsafe_perm.add("example.com");
        assert_failed(&output);
        assert_eq!(fs::read(&perm_main).unwrap(), before);
        assert_eq!(mode_of(&perm_main), 0o666);
        assert!(!unsafe_perm.managed_path().exists());

        let link = TestEnv::new();
        fs::create_dir_all(link.home.join(".ssh")).unwrap();
        let target = link.dir.path().join("target.conf");
        fs::write(&target, "Host *\n").unwrap();
        std::os::unix::fs::symlink(&target, link.main_config_path()).unwrap();
        let before_target = fs::read(&target).unwrap();
        let output = link.add("example.com");
        assert_failed(&output);
        assert_eq!(fs::read(&target).unwrap(), before_target);
        assert!(!link.managed_path().exists());

        let readonly = TestEnv::new();
        assert_ok(&readonly.add("first.example"));
        let managed_before = fs::read(readonly.managed_path()).unwrap();
        readonly.set_socket(&changed_socket(readonly.dir.path()));
        fs::remove_file(readonly.main_config_path()).unwrap();
        let ssh = readonly.home.join(".ssh");
        set_mode(&ssh, 0o500);
        let output = readonly.add("first.example");
        set_mode(&ssh, 0o700);
        assert_failed(&output);
        assert!(!readonly.main_config_path().exists());
        assert_eq!(fs::read(readonly.managed_path()).unwrap(), managed_before);
        assert_no_temp_files(&readonly.managed_path().parent().unwrap());
        assert_no_temp_files(&ssh);
    }
}

#[test]
fn t005_remove_last_host_cleans_only_dedicated_include() {
    let env = TestEnv::new();
    fs::create_dir_all(env.home.join(".ssh")).unwrap();
    let main = env.main_config_path();
    let original = b"# my config\r\nHost *\r\n  ServerAliveInterval 30\r\nInclude config.d/*.conf";
    fs::write(&main, original).unwrap();
    assert_ok(&env.add("a.example"));
    assert_ok(&env.add("b.example"));
    assert!(fs::read_to_string(&main).unwrap().starts_with(&format!("{INCLUDE}\r\n")));
    let before_remove_first = fs::read(&main).unwrap();
    let first = env.remove("a.example");
    assert_ok(&first);
    assert_eq!(fs::read(&main).unwrap(), before_remove_first);
    let second = env.remove("b.example");
    assert_ok(&second);
    assert!(!env.managed_path().exists());
    assert_eq!(fs::read(&main).unwrap(), original.to_vec());
    let out = stdout(&second);
    assert!(out.contains("removed host b.example and deleted"), "{out}");
    assert!(out.contains("removed 'Include ~/.ssh/config.d/skv-shim.conf'"), "{out}");

    let only = TestEnv::new();
    assert_ok(&only.add("a.example"));
    assert_ok(&only.remove("a.example"));
    assert!(!only.managed_path().exists());
    assert!(only.main_config_path().exists());
    assert_eq!(fs::read(only.main_config_path()).unwrap(), Vec::<u8>::new());

    let varied = TestEnv::new();
    fs::create_dir_all(varied.home.join(".ssh")).unwrap();
    fs::write(
        varied.main_config_path(),
        "  include   ~/.ssh/config.d/skv-shim.conf  \nHost *\n",
    )
    .unwrap();
    assert_ok(&varied.add("a.example"));
    let output = varied.remove("a.example");
    assert_ok(&output);
    assert_eq!(
        fs::read_to_string(varied.main_config_path()).unwrap(),
        "Host *\n"
    );

    let glob = TestEnv::new();
    fs::create_dir_all(glob.home.join(".ssh")).unwrap();
    fs::write(glob.main_config_path(), "Include config.d/*.conf\n").unwrap();
    assert_ok(&glob.add("a.example"));
    let before = fs::read(glob.main_config_path()).unwrap();
    assert_ok(&glob.remove("a.example"));
    assert!(!glob.managed_path().exists());
    assert_eq!(fs::read(glob.main_config_path()).unwrap(), before);
}

#[test]
fn t006_remove_non_cleanup_and_existing_rejections() {
    let missing_main = TestEnv::new();
    assert_ok(&missing_main.add("a.example"));
    fs::remove_file(missing_main.main_config_path()).unwrap();
    assert_ok(&missing_main.remove("a.example"));
    assert!(!missing_main.managed_path().exists());
    assert!(!missing_main.main_config_path().exists());

    let relative = TestEnv::new();
    fs::create_dir_all(relative.home.join(".ssh")).unwrap();
    fs::write(
        relative.main_config_path(),
        "Include config.d/skv-shim.conf\n",
    )
    .unwrap();
    assert_ok(&relative.add("a.example"));
    assert_ok(&relative.remove("a.example"));
    assert_eq!(
        fs::read_to_string(relative.main_config_path()).unwrap(),
        "Include config.d/skv-shim.conf\n"
    );

    let env = TestEnv::new();
    assert_ok(&env.add("a.example"));
    assert_ok(&env.add("b.example"));
    let managed_before = fs::read(env.managed_path()).unwrap();
    let main_before = fs::read(env.main_config_path()).unwrap();
    let output = env.remove("c.example");
    assert_failed(&output);
    assert_eq!(fs::read(env.managed_path()).unwrap(), managed_before);
    assert_eq!(fs::read(env.main_config_path()).unwrap(), main_before);

    let corrupt = TestEnv::new();
    assert_ok(&corrupt.add("a.example"));
    let managed = corrupt.managed_path();
    let mut text = fs::read_to_string(&managed).unwrap();
    text.push_str("# user edit\n");
    fs::write(&managed, text).unwrap();
    let managed_before = fs::read(&managed).unwrap();
    let main_before = fs::read(corrupt.main_config_path()).unwrap();
    let output = corrupt.remove("a.example");
    assert_failed(&output);
    assert_eq!(fs::read(&managed).unwrap(), managed_before);
    assert_eq!(fs::read(corrupt.main_config_path()).unwrap(), main_before);
}

#[test]
fn t007_remove_rejects_unsafe_main_config_without_changes() {
    let dir_env = TestEnv::new();
    assert_ok(&dir_env.add("a.example"));
    let managed_before = fs::read(dir_env.managed_path()).unwrap();
    let main = dir_env.main_config_path();
    fs::remove_file(&main).unwrap();
    fs::create_dir(&main).unwrap();
    let output = dir_env.remove("a.example");
    assert_failed(&output);
    assert!(main.is_dir());
    assert_eq!(fs::read(dir_env.managed_path()).unwrap(), managed_before);
    assert_no_temp_files(&dir_env.home.join(".ssh"));
    assert!(!combined(&output).contains(&dir_env.token));

    let large = TestEnv::new();
    assert_ok(&large.add("a.example"));
    let managed_before = fs::read(large.managed_path()).unwrap();
    let large_bytes = vec![b'a'; 1024 * 1024 + 1];
    fs::write(large.main_config_path(), &large_bytes).unwrap();
    let output = large.remove("a.example");
    assert_failed(&output);
    assert_eq!(fs::read(large.main_config_path()).unwrap().len(), large_bytes.len());
    assert_eq!(fs::read(large.managed_path()).unwrap(), managed_before);
    assert_no_temp_files(large.managed_path().parent().unwrap());

    let invalid_utf8 = TestEnv::new();
    assert_ok(&invalid_utf8.add("a.example"));
    let managed_before = fs::read(invalid_utf8.managed_path()).unwrap();
    fs::write(invalid_utf8.main_config_path(), [0xff, 0xfe]).unwrap();
    let before = fs::read(invalid_utf8.main_config_path()).unwrap();
    let output = invalid_utf8.remove("a.example");
    assert_failed(&output);
    assert_eq!(fs::read(invalid_utf8.main_config_path()).unwrap(), before);
    assert_eq!(fs::read(invalid_utf8.managed_path()).unwrap(), managed_before);

    #[cfg(unix)]
    {
        let unsafe_perm = TestEnv::new();
        assert_ok(&unsafe_perm.add("a.example"));
        let managed_before = fs::read(unsafe_perm.managed_path()).unwrap();
        let main = unsafe_perm.main_config_path();
        let before = fs::read(&main).unwrap();
        set_mode(&main, 0o666);
        let output = unsafe_perm.remove("a.example");
        assert_failed(&output);
        assert_eq!(fs::read(&main).unwrap(), before);
        assert_eq!(mode_of(&main), 0o666);
        assert_eq!(fs::read(unsafe_perm.managed_path()).unwrap(), managed_before);

        let link = TestEnv::new();
        assert_ok(&link.add("a.example"));
        let managed_before = fs::read(link.managed_path()).unwrap();
        let target = link.dir.path().join("target.conf");
        fs::write(&target, "Host *\n").unwrap();
        fs::remove_file(link.main_config_path()).unwrap();
        std::os::unix::fs::symlink(&target, link.main_config_path()).unwrap();
        let output = link.remove("a.example");
        assert_failed(&output);
        assert_eq!(fs::read_to_string(&target).unwrap(), "Host *\n");
        assert_eq!(fs::read(link.managed_path()).unwrap(), managed_before);

        let delete_failure = TestEnv::new();
        assert_ok(&delete_failure.add("a.example"));
        let managed_before = fs::read(delete_failure.managed_path()).unwrap();
        let main_before = fs::read(delete_failure.main_config_path()).unwrap();
        let config_dir = delete_failure.managed_path().parent().unwrap().to_path_buf();
        set_mode(&config_dir, 0o500);
        let output = delete_failure.remove("a.example");
        set_mode(&config_dir, 0o700);
        assert_failed(&output);
        assert_eq!(fs::read(delete_failure.main_config_path()).unwrap(), main_before);
        assert_eq!(fs::read(delete_failure.managed_path()).unwrap(), managed_before);
        assert_no_temp_files(&delete_failure.home.join(".ssh"));
    }
}

#[test]
fn t008_refresh_and_existing_cli_behavior() {
    let env = TestEnv::new();
    assert_ok(&env.add("a.example"));
    let main = env.main_config_path();
    fs::write(&main, "Host *\n").unwrap();
    let before = fs::read(&main).unwrap();
    let managed_before = fs::read(env.managed_path()).unwrap();
    let output = env.refresh();
    assert_ok(&output);
    assert_eq!(fs::read(&main).unwrap(), before);
    assert_eq!(fs::read(env.managed_path()).unwrap(), managed_before);
    let out = stdout(&output);
    assert!(out.contains("add 'Include"), "{out}");
    assert!(!out.contains("already includes"), "{out}");

    let help = env.run(&["add", "--help"]);
    assert_ok(&help);
    let out = stdout(&help);
    assert!(
        out.contains("Add or update a host block and include the managed config in ~/.ssh/config"),
        "{out}"
    );
    let help = env.run(&["remove", "--help"]);
    assert_ok(&help);
    let out = stdout(&help);
    assert!(
        out.contains("Remove a host block and clean up the managed Include from ~/.ssh/config"),
        "{out}"
    );
}
