use std::fs;
use std::path::Path;

mod support;

#[cfg(windows)]
use support::win;
use support::{config, connection, endpoint, parse, token};

#[test]
fn dv_t005_private_connection() {
    support::isolated("dv_t005_private_connection", || {
        let key = token();
        let legacy = config::default_config_path().unwrap();
        assert_eq!(connection::selected_path().unwrap(), legacy);
        assert!(!legacy.parent().unwrap().exists());
        let dir = connection::directory().unwrap();
        let path = dir.join("connection.yaml");
        fs::write(&legacy, b"unchanged manual configuration").unwrap();
        assert!(connection::snapshot(&dir).unwrap().is_none());
        for (index, source) in [
            &["--auth-key", key.as_str()][..],
            &["--auth-key-env", "SKV_TEST_068_TOKEN"],
            &["--auth-key-stdin"],
        ].into_iter().enumerate() {
            let url = format!("https://skv.example.invalid/{index}");
            let args = [&["--server-url", url.as_str()][..], source].concat();
            let cfg = parse(&args).unwrap();
            let bytes = connection::encode(&cfg).unwrap();
            let previous = path.exists().then(|| file_id(&path));
            connection::save(&dir, Some(&bytes)).unwrap();
            if let Some(old) = previous {
                // Replacing a staged file must change the underlying file identity.
                assert_ne!(old, file_id(&path));
            }
            assert_private(&path);
            assert_eq!(connection::selected_path().unwrap(), path);
            let loaded = connection::load_selected().unwrap();
            assert_eq!(loaded.server_url.as_str(), url);
            assert!(loaded.auth_key.as_str() == key);
            assert!(fs::read(&path).unwrap() == *bytes);
        }

        let original = connection::snapshot(&dir).unwrap().unwrap();
        let candidate = connection::encode(&parse(&[
            "--server-url", "https://other.example.invalid", "--auth-key", &key,
        ]).unwrap()).unwrap();
        let failure = fail_save(&dir, &candidate).unwrap_err();
        assert!(!failure.contains(&key));
        assert!(fs::read(&path).unwrap() == *original);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "temporary file left behind");

        let alias = dir.join("linked.yaml");
        fs::hard_link(&path, &alias).unwrap();
        assert_rejected(&dir, &candidate);
        assert!(fs::read(&alias).unwrap() == *original);
        fs::remove_file(alias).unwrap();
        make_insecure(&path);
        assert_rejected(&dir, &candidate);
        assert!(fs::read(&path).unwrap() == *original);
        fs::remove_file(&path).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&legacy, &path).unwrap();
            assert_rejected(&dir, &candidate);
            fs::remove_file(&path).unwrap();
        }
        connection::save(&dir, Some(&original)).unwrap();
        connection::save(&dir, None).unwrap();
        assert_eq!(connection::selected_path().unwrap(), legacy);
        assert_eq!(fs::read(&legacy).unwrap(), b"unchanged manual configuration");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    });
}

fn assert_rejected(dir: &Path, candidate: &[u8]) {
    assert_eq!(connection::selected_path().unwrap(), dir.join("connection.yaml"));
    assert!(connection::snapshot(dir).is_err());
    assert!(connection::load_selected().is_err());
    let error = connection::save(dir, Some(candidate)).unwrap_err();
    assert!(!error.contains(&token()));
    assert!(connection::save(dir, None).is_err());
}

#[cfg(unix)]
fn file_id(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).unwrap().ino()
}

#[cfg(unix)]
fn assert_private(path: &Path) {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o600);
}

#[cfg(unix)]
fn make_insecure(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

#[cfg(unix)]
fn fail_save(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    // In this disposable child only, force a short write even when running as root.
    unsafe {
        let mut saved = std::mem::zeroed::<libc::rlimit>();
        assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut saved), 0);
        let limit = libc::rlimit { rlim_cur: 32, rlim_max: saved.rlim_max };
        let previous = libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        assert_ne!(previous, libc::SIG_ERR);
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        let result = connection::save(dir, Some(bytes));
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &saved), 0);
        libc::signal(libc::SIGXFSZ, previous);
        result
    }
}

#[cfg(windows)]
fn file_id(path: &Path) -> u64 {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = fs::File::open(path).unwrap();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    assert_ne!(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) }, 0);
    (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)
}

#[cfg(windows)]
fn assert_private(path: &Path) {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::*, *},
        System::SystemServices::ACCESS_ALLOWED_ACE_TYPE,
    };

    win::verify_private_file(path).unwrap();
    let file = fs::File::open(path).unwrap();
    unsafe {
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut sd = null_mut();
        assert_eq!(GetSecurityInfo(
            file.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner, null_mut(), &mut acl, null_mut(), &mut sd,
        ), 0);
        assert!(!owner.is_null() && !acl.is_null());
        let (mut control, mut revision) = (0, 0);
        assert_ne!(GetSecurityDescriptorControl(sd, &mut control, &mut revision), 0);
        assert_ne!(control & SE_DACL_PROTECTED, 0);
        assert_eq!((*acl).AceCount, 1);
        let mut raw = null_mut();
        assert_ne!(GetAce(acl, 0, &mut raw), 0);
        let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
        assert_eq!((*ace).Header.AceType as u32, ACCESS_ALLOWED_ACE_TYPE);
        assert_ne!(EqualSid(owner, (&raw mut (*ace).SidStart).cast()), 0);
        LocalFree(sd);
    }
}

#[cfg(windows)]
fn make_insecure(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::{Foundation::LocalFree, Security::{Authorization::*, *}};

    let file: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let sid = win::current_user_sid().unwrap();
    let sddl = format!("D:P(A;;FA;;;{})(A;;FR;;;WD)\0", sid.text);
    let descriptor: Vec<_> = sddl.encode_utf16().collect();
    unsafe {
        let mut sd = null_mut();
        assert_ne!(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut(),
        ), 0);
        assert_ne!(SetFileSecurityW(file.as_ptr(), DACL_SECURITY_INFORMATION, sd), 0);
        LocalFree(sd);
    }
}

#[cfg(windows)]
fn fail_save(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    // Permit validation reads but block the final replacement.
    let _reader = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .open(dir.join("connection.yaml")).unwrap();
    connection::save(dir, Some(bytes))
}
