use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::ShimConfig;
use crate::endpoint;

const MANAGED_HEADER: &str = "# managed by skv-shim - do not edit";
const BLOCK_START_PREFIX: &str = "# >>> skv-shim: ";
const BLOCK_END_PREFIX: &str = "# <<< skv-shim: ";
const IDENTITY_AGENT_PREFIX: &str = "  IdentityAgent ";
const IDENTITY_FILE_LINE: &str = "  IdentityFile none";
const MANAGED_INCLUDE_LINE: &str = "Include ~/.ssh/config.d/skv-shim.conf";
const MAX_SSH_CONFIG_BYTES: usize = 1024 * 1024;

struct ManagedBlock {
    host: String,
    endpoint: String,
}

struct MainConfigSnapshot {
    content: String,
    mode: Option<u32>,
}

enum MainConfigEdit {
    Unchanged,
    Replace {
        original: Option<String>,
        updated: String,
        mode: Option<u32>,
    },
}

pub(crate) fn add(config: &ShimConfig, host: &str) -> Result<(), String> {
    let host = validate_host(host)?;
    let endpoint = write_endpoint(config)?;
    let home = home_dir()?;
    let path = managed_path(&home);
    let existing = read_managed(&path)?;
    let existed = existing.is_some();
    let mut blocks = match existing.as_deref() {
        Some(text) => parse_managed(text)?,
        None => Vec::new(),
    };
    let mut changed = !existed;
    match blocks.iter_mut().find(|block| block.host == host) {
        Some(block) => {
            if block.endpoint != endpoint {
                block.endpoint = endpoint;
                changed = true;
            }
        }
        None => {
            blocks.push(ManagedBlock {
                host: host.to_owned(),
                endpoint,
            });
            changed = true;
        }
    }
    let main_edit = prepare_main_include_add(&home, &path)?;
    let main_replaced = matches!(main_edit, MainConfigEdit::Replace { .. });
    if changed || main_replaced {
        ensure_ssh_dir(&home)?;
    }
    let rendered = changed.then(|| render(&blocks));
    commit_add(&home, &path, existing.as_deref(), rendered.as_deref(), main_edit)?;
    println!("skv-shim: wrote host {host} to {}", path.display());
    let main = main_config_path(&home);
    if main_replaced {
        println!(
            "skv-shim: added '{}' to {}",
            MANAGED_INCLUDE_LINE,
            main.display()
        );
    } else {
        println!(
            "skv-shim: {} already includes {}",
            main.display(),
            path.display()
        );
    }
    Ok(())
}

pub(crate) fn remove(config: &ShimConfig, host: &str) -> Result<(), String> {
    let _ = config;
    let host = validate_host(host)?;
    let home = home_dir()?;
    let path = managed_path(&home);
    let text = read_managed(&path)?
        .ok_or_else(|| format!("managed ssh config file not found: {}", path.display()))?;
    let mut blocks = parse_managed(&text)?;
    let index = blocks
        .iter()
        .position(|block| block.host == host)
        .ok_or_else(|| format!("host {host} is not present in {}", path.display()))?;
    blocks.remove(index);
    ensure_ssh_dir(&home)?;
    if blocks.is_empty() {
        let main_edit = prepare_main_include_remove(&home, &path)?;
        let removed_include = matches!(main_edit, MainConfigEdit::Replace { .. });
        commit_remove_last(&home, &path, main_edit)?;
        println!("skv-shim: removed host {host} and deleted {}", path.display());
        if removed_include {
            println!(
                "skv-shim: removed '{}' from {}",
                MANAGED_INCLUDE_LINE,
                main_config_path(&home).display()
            );
        }
    } else {
        atomic_write(&path, &render(&blocks))?;
        println!("skv-shim: removed host {host} from {}", path.display());
    }
    Ok(())
}

pub(crate) fn refresh(config: &ShimConfig) -> Result<(), String> {
    let endpoint = write_endpoint(config)?;
    let home = home_dir()?;
    let path = managed_path(&home);
    let text = read_managed(&path)?
        .ok_or_else(|| format!("managed ssh config file not found: {}", path.display()))?;
    let mut blocks = parse_managed(&text)?;
    let total = blocks.len();
    let mut changed = 0;
    for block in &mut blocks {
        if block.endpoint != endpoint {
            block.endpoint = endpoint.clone();
            changed += 1;
        }
    }
    if changed > 0 {
        ensure_ssh_dir(&home)?;
        atomic_write(&path, &render(&blocks))?;
    }
    println!(
        "skv-shim: refreshed {changed} of {total} host block(s) in {}",
        path.display()
    );
    print_include_status(&home, &path);
    Ok(())
}

fn write_endpoint(config: &ShimConfig) -> Result<String, String> {
    let endpoint = endpoint::name(config).map_err(|error| error.to_string())?;
    Ok(escape_ssh_value(&endpoint))
}

fn validate_host(host: &str) -> Result<String, String> {
    if host.is_empty() {
        return Err("host must not be empty".to_owned());
    }
    if host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("host must not contain whitespace or control characters".to_owned());
    }
    if host.contains('#') || host.contains('@') {
        return Err("host must be a single Host pattern without user or comment".to_owned());
    }
    if !host
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ".-_:*?![]%/".contains(ch))
    {
        return Err("host contains unsupported characters".to_owned());
    }
    Ok(host.to_owned())
}

fn escape_ssh_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            _ => escaped.push(ch),
        }
    }
    if escaped
        .chars()
        .any(|ch| ch.is_whitespace() || ch == '#')
    {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

fn home_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let value = env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let value = env::var_os("HOME");
    value
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "home directory is not set".to_owned())
}

fn managed_path(home: &Path) -> PathBuf {
    home.join(".ssh").join("config.d").join("skv-shim.conf")
}

fn main_config_path(home: &Path) -> PathBuf {
    home.join(".ssh").join("config")
}

fn render(blocks: &[ManagedBlock]) -> String {
    let mut out = String::from(MANAGED_HEADER);
    out.push('\n');
    for block in blocks {
        out.push('\n');
        out.push_str(BLOCK_START_PREFIX);
        out.push_str(&block.host);
        out.push('\n');
        out.push_str("Host ");
        out.push_str(&block.host);
        out.push('\n');
        out.push_str(IDENTITY_AGENT_PREFIX);
        out.push_str(&block.endpoint);
        out.push('\n');
        out.push_str(IDENTITY_FILE_LINE);
        out.push('\n');
        out.push_str(BLOCK_END_PREFIX);
        out.push_str(&block.host);
        out.push('\n');
    }
    out
}

fn parse_managed(text: &str) -> Result<Vec<ManagedBlock>, String> {
    let invalid = || "managed ssh config file is not managed by skv-shim or was modified".to_owned();
    let mut lines = text.lines();
    if lines.next() != Some(MANAGED_HEADER) {
        return Err(invalid());
    }
    let mut blocks = Vec::new();
    let mut seen = HashSet::new();
    loop {
        match lines.next() {
            None => break,
            Some("") => continue,
            Some(line) => {
                let host = line
                    .strip_prefix(BLOCK_START_PREFIX)
                    .ok_or_else(invalid)?
                    .to_owned();
                if validate_host(&host).is_err() || !seen.insert(host.clone()) {
                    return Err(invalid());
                }
                if lines.next() != Some(format!("Host {host}").as_str()) {
                    return Err(invalid());
                }
                let endpoint = lines
                    .next()
                    .and_then(|line| line.strip_prefix(IDENTITY_AGENT_PREFIX))
                    .filter(|value| !value.is_empty())
                    .ok_or_else(invalid)?
                    .to_owned();
                if lines.next() != Some(IDENTITY_FILE_LINE) {
                    return Err(invalid());
                }
                if lines.next() != Some(format!("{BLOCK_END_PREFIX}{host}").as_str()) {
                    return Err(invalid());
                }
                blocks.push(ManagedBlock { host, endpoint });
            }
        }
    }
    Ok(blocks)
}

fn read_managed(path: &Path) -> Result<Option<String>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("managed ssh config file could not be inspected".to_owned()),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err("managed ssh config path must be a regular file".to_owned());
    }
    if metadata.len() > MAX_SSH_CONFIG_BYTES as u64 {
        return Err("managed ssh config file is too large".to_owned());
    }
    let bytes =
        fs::read(path).map_err(|_| "managed ssh config file could not be read".to_owned())?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "managed ssh config file is not valid UTF-8".to_owned())
}

fn ensure_ssh_dir(home: &Path) -> Result<(), String> {
    let ssh = home.join(".ssh");
    ensure_dir(&ssh)?;
    ensure_dir(&ssh.join("config.d"))
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                return Err("ssh config directory must be a real directory".to_owned());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let uid = unsafe { libc::geteuid() };
                if metadata.uid() != uid {
                    return Err("ssh config directory must be owned by the current user".to_owned());
                }
                if metadata.mode() & 0o022 != 0 {
                    return Err("ssh config directory has unsafe permissions".to_owned());
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path)
                .map_err(|_| "could not create ssh config directory".to_owned())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "could not secure ssh config directory".to_owned())?;
            }
            Ok(())
        }
        Err(_) => Err("ssh config directory could not be inspected".to_owned()),
    }
}

fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    atomic_write_with_mode(path, content, Some(0o600))
        .map_err(|_| "could not write managed ssh config file".to_owned())
}

fn atomic_write_with_mode(
    path: &Path,
    content: &str,
    mode: Option<u32>,
) -> Result<(), String> {
    let temporary = write_unique_temp(path, content, mode)?;
    fs::rename(&temporary, path).map_err(|_| {
        let _ = fs::remove_file(&temporary);
        "could not replace ssh config file".to_owned()
    })
}

fn write_unique_temp(path: &Path, content: &str, mode: Option<u32>) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "ssh config path has no parent directory".to_owned())?;
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random)
        .map_err(|_| "could not prepare ssh config file".to_owned())?;
    let mut suffix = String::new();
    for byte in random {
        suffix.push_str(&format!("{byte:02x}"));
    }
    let temporary = parent.join(format!(".skv-shim.tmp-{suffix}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode.unwrap_or(0o600));
    }
    #[cfg(not(unix))]
    let _ = mode;
    let write_result = (|| -> std::io::Result<()> {
        let mut file = options.open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                &temporary,
                fs::Permissions::from_mode(mode.unwrap_or(0o600)),
            )?;
        }
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err("could not write ssh config file".to_owned());
    }
    Ok(temporary)
}

fn prepare_main_include_add(home: &Path, managed: &Path) -> Result<MainConfigEdit, String> {
    let path = main_config_path(home);
    let Some(snapshot) = load_main_config(&path)? else {
        return Ok(MainConfigEdit::Replace {
            original: None,
            updated: format!("{MANAGED_INCLUDE_LINE}\n"),
            mode: None,
        });
    };
    if main_config_has_include(&snapshot.content, home, managed) {
        return Ok(MainConfigEdit::Unchanged);
    }
    let line_ending = if snapshot.content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let updated = format!("{MANAGED_INCLUDE_LINE}{line_ending}{}", snapshot.content);
    if updated.len() > MAX_SSH_CONFIG_BYTES {
        return Err("main ssh config file is too large".to_owned());
    }
    Ok(MainConfigEdit::Replace {
        original: Some(snapshot.content),
        updated,
        mode: snapshot.mode,
    })
}

fn prepare_main_include_remove(home: &Path, _managed: &Path) -> Result<MainConfigEdit, String> {
    let path = main_config_path(home);
    let Some(snapshot) = load_main_config(&path)? else {
        return Ok(MainConfigEdit::Unchanged);
    };
    let Some(updated) = strip_top_level_managed_include(&snapshot.content) else {
        return Ok(MainConfigEdit::Unchanged);
    };
    Ok(MainConfigEdit::Replace {
        original: Some(snapshot.content),
        updated,
        mode: snapshot.mode,
    })
}

fn load_main_config(path: &Path) -> Result<Option<MainConfigSnapshot>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("main ssh config could not be inspected".to_owned()),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err("main ssh config must be a regular file".to_owned());
    }
    if metadata.len() > MAX_SSH_CONFIG_BYTES as u64 {
        return Err("main ssh config file is too large".to_owned());
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid {
            return Err("main ssh config must be owned by the current user".to_owned());
        }
        if metadata.mode() & 0o022 != 0 {
            return Err("main ssh config has unsafe permissions".to_owned());
        }
        Some(metadata.mode() & 0o777)
    };
    #[cfg(not(unix))]
    let mode = None;
    let bytes = fs::read(path).map_err(|_| "main ssh config could not be read".to_owned())?;
    let content = String::from_utf8(bytes)
        .map_err(|_| "main ssh config is not valid UTF-8".to_owned())?;
    Ok(Some(MainConfigSnapshot { content, mode }))
}

fn commit_add(
    home: &Path,
    path: &Path,
    managed_original: Option<&str>,
    rendered: Option<&str>,
    main_edit: MainConfigEdit,
) -> Result<(), String> {
    let main_path = main_config_path(home);
    let (main_updated, main_mode) = match main_edit {
        MainConfigEdit::Unchanged => (None, None),
        MainConfigEdit::Replace { updated, mode, .. } => (Some(updated), mode),
    };
    let managed_temp = match rendered {
        Some(content) => Some(
            write_unique_temp(path, content, Some(0o600))
                .map_err(|_| "could not write managed ssh config file".to_owned())?,
        ),
        None => None,
    };
    let main_temp = match main_updated.as_deref() {
        Some(content) => match write_unique_temp(&main_path, content, main_mode) {
            Ok(temp) => Some(temp),
            Err(_) => {
                if let Some(temp) = &managed_temp {
                    let _ = fs::remove_file(temp);
                }
                return Err("could not update main ssh config".to_owned());
            }
        },
        None => None,
    };
    if let Some(temp) = &managed_temp {
        if fs::rename(temp, path).is_err() {
            let _ = fs::remove_file(temp);
            if let Some(main_temp) = &main_temp {
                let _ = fs::remove_file(main_temp);
            }
            return Err("could not write managed ssh config file".to_owned());
        }
    }
    if let Some(temp) = &main_temp {
        if fs::rename(temp, &main_path).is_err() {
            let _ = fs::remove_file(temp);
            if rendered.is_some() {
                match managed_original {
                    Some(original) => {
                        let _ = atomic_write(path, original);
                    }
                    None => {
                        let _ = fs::remove_file(path);
                    }
                }
            }
            return Err("could not update main ssh config".to_owned());
        }
    }
    Ok(())
}

fn commit_remove_last(
    home: &Path,
    path: &Path,
    main_edit: MainConfigEdit,
) -> Result<(), String> {
    let main_path = main_config_path(home);
    match main_edit {
        MainConfigEdit::Unchanged => fs::remove_file(path)
            .map_err(|_| "could not delete managed ssh config file".to_owned()),
        MainConfigEdit::Replace {
            original,
            updated,
            mode,
        } => {
            let temp = write_unique_temp(&main_path, &updated, mode)
                .map_err(|_| "could not update main ssh config".to_owned())?;
            if fs::rename(&temp, &main_path).is_err() {
                let _ = fs::remove_file(&temp);
                return Err("could not update main ssh config".to_owned());
            }
            if fs::remove_file(path).is_err() {
                match original {
                    Some(original) => {
                        let _ = atomic_write_with_mode(&main_path, &original, mode);
                    }
                    None => {
                        let _ = fs::remove_file(&main_path);
                    }
                }
                return Err("could not delete managed ssh config file".to_owned());
            }
            Ok(())
        }
    }
}

fn strip_top_level_managed_include(content: &str) -> Option<String> {
    let mut in_conditional_block = false;
    let mut removed = false;
    let mut out = String::with_capacity(content.len());
    for raw_line in content.split_inclusive('\n') {
        let without_newline = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let without_cr = without_newline.strip_suffix('\r').unwrap_or(without_newline);
        let trimmed = without_cr.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let tokens = ssh_tokens(trimmed);
            if !tokens.is_empty() {
                if tokens[0].eq_ignore_ascii_case("host")
                    || tokens[0].eq_ignore_ascii_case("match")
                {
                    in_conditional_block = true;
                } else if !in_conditional_block && is_dedicated_include(&tokens) {
                    removed = true;
                    continue;
                }
            }
        }
        out.push_str(raw_line);
    }
    if removed {
        Some(out)
    } else {
        None
    }
}

fn is_dedicated_include(tokens: &[String]) -> bool {
    tokens.len() == 2
        && tokens[0].eq_ignore_ascii_case("include")
        && tokens[1] == "~/.ssh/config.d/skv-shim.conf"
}

fn print_include_status(home: &Path, managed: &Path) {
    let main = main_config_path(home);
    if main_config_includes(&main, home, managed) {
        println!(
            "skv-shim: {} already includes {}",
            main.display(),
            managed.display()
        );
    } else {
        println!(
            "skv-shim: add 'Include ~/.ssh/config.d/skv-shim.conf' at the top of {}",
            main.display()
        );
    }
}

fn main_config_includes(main: &Path, home: &Path, managed: &Path) -> bool {
    let bytes = match fs::read(main) {
        Ok(bytes) if bytes.len() <= MAX_SSH_CONFIG_BYTES => bytes,
        _ => return false,
    };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return false,
    };
    main_config_has_include(&text, home, managed)
}

fn main_config_has_include(text: &str, home: &Path, managed: &Path) -> bool {
    let managed = normalize_path_text(&managed.to_string_lossy());
    let mut in_conditional_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = ssh_tokens(trimmed);
        if tokens.is_empty() {
            continue;
        }
        if tokens[0].eq_ignore_ascii_case("host") || tokens[0].eq_ignore_ascii_case("match") {
            in_conditional_block = true;
            continue;
        }
        if in_conditional_block
            || tokens.len() < 2
            || !tokens[0].eq_ignore_ascii_case("include")
        {
            continue;
        }
        for pattern in &tokens[1..] {
            let resolved = resolve_include_pattern(pattern, home);
            if ssh_paths_match(&resolved, &managed) {
                return true;
            }
        }
    }
    false
}

fn ssh_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => quoted = !quoted,
            ch if ch.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn normalize_path_text(text: &str) -> String {
    text.replace('\\', "/")
}

fn resolve_include_pattern(pattern: &str, home: &Path) -> String {
    let forward = pattern.replace('\\', "/");
    let home_text = normalize_path_text(&home.to_string_lossy());
    if forward == "~" {
        return home_text;
    }
    if let Some(rest) = forward.strip_prefix("~/") {
        return format!("{home_text}/{rest}");
    }
    if forward.starts_with('/') || looks_like_windows_absolute(pattern) {
        return forward;
    }
    format!("{home_text}/.ssh/{forward}")
}

fn looks_like_windows_absolute(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
        || pattern.starts_with("\\\\")
}

fn ssh_paths_match(pattern: &str, managed: &str) -> bool {
    let (pattern, managed) = if cfg!(windows) {
        (pattern.to_ascii_lowercase(), managed.to_ascii_lowercase())
    } else {
        (pattern.to_owned(), managed.to_owned())
    };
    if pattern.contains('*') || pattern.contains('?') {
        glob_match(&pattern, &managed)
    } else {
        pattern == managed
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut dp = vec![false; text.len() + 1];
    dp[0] = true;
    for &pc in &pattern {
        let mut next = vec![false; text.len() + 1];
        if pc == '*' {
            let mut seen = false;
            for index in 0..=text.len() {
                seen = seen || dp[index];
                next[index] = seen;
            }
        } else {
            for index in 1..=text.len() {
                next[index] = dp[index - 1] && (pc == '?' || pc == text[index - 1]);
            }
        }
        dp = next;
    }
    dp[text.len()]
}
