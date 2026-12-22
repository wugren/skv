use std::fs;

mod support;

pub(crate) use support::connection;
#[cfg(windows)]
pub(crate) use support::win;
pub(crate) use support::{config, endpoint};

#[allow(dead_code)]
#[path = "../src/logging.rs"]
mod logging;

#[test]
fn dv_t004_log_rotation_keeps_bounded_files() {
    support::isolated("dv_t004_log_rotation_keeps_bounded_files", || {
        let directory = logging::init().unwrap();
        let padding = "x".repeat(1024 * 1024);
        for index in 0..130 {
            sfo_log::info!(target: "skv_shim", "rotation-marker={index} {padding}");
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let mut names: Vec<String> = fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert!(
                names.contains(&"skv-shim_rCURRENT.log".to_owned()),
                "missing current log: {names:?}"
            );
            let rotated = names
                .iter()
                .filter(|name| {
                    name.starts_with("skv-shim_r") && name.as_str() != "skv-shim_rCURRENT.log"
                })
                .count();
            if rotated >= 1 && rotated <= 10 {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "rotation cleanup did not settle: {names:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    });
}
