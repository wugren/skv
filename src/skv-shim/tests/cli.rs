use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_skv-shim")
}

#[test]
fn integration_t014_version_entry_does_not_require_config() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(binary())
        .arg("--version")
        .env("APPDATA", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("skv-shim "), "stdout: {stdout}");
    assert!(output.stderr.is_empty());

    let output = Command::new(binary()).arg("--unsupported").output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Usage: skv-shim"), "stderr: {stderr}");
}

#[cfg(windows)]
#[test]
fn dv_t016_windows_default_and_explicit_config_paths() {
    let dir = tempfile::tempdir().unwrap();
    let expected = dir.path().join("skv-shim").join("config.yaml");
    let output = Command::new(binary())
        .arg("refresh")
        .env("APPDATA", dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&expected.display().to_string()),
        "stderr: {stderr}"
    );

    let explicit = dir.path().join("explicit.yaml");
    let output = Command::new(binary())
        .args(["--config"])
        .arg(&explicit)
        .env("APPDATA", dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&explicit.display().to_string()),
        "stderr: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn dv_t016_linux_xdg_and_home_fallback_paths() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = dir.path().join("xdg");
    let expected = xdg.join("skv-shim").join("config.yaml");
    let output = Command::new(binary())
        .arg("refresh")
        .env("XDG_CONFIG_HOME", &xdg)
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&expected.display().to_string()),
        "stderr: {stderr}"
    );

    for xdg_value in ["", "relative/path"] {
        let home = dir.path().join("home");
        let expected = home.join(".config").join("skv-shim").join("config.yaml");
        let output = Command::new(binary())
            .arg("refresh")
            .env("XDG_CONFIG_HOME", xdg_value)
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&expected.display().to_string()),
            "stderr: {stderr}"
        );
    }

    let output = Command::new(binary())
        .arg("refresh")
        .env_remove("HOME")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[cfg(target_os = "macos")]
#[test]
fn dv_t016_macos_default_config_path() {
    let dir = tempfile::tempdir().unwrap();
    let expected = dir
        .path()
        .join("Library")
        .join("Application Support")
        .join("skv-shim")
        .join("config.yaml");
    let output = Command::new(binary())
        .arg("refresh")
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&expected.display().to_string()),
        "stderr: {stderr}"
    );
}
