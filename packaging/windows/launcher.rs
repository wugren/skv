#![windows_subsystem = "windows"]

use std::env;
use std::io;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn main() -> io::Result<()> {
    let shim = env::current_exe()?.with_file_name("skv-shim.exe");
    Command::new(shim)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}
