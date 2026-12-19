//! Console sink for sfo-log events. Never enable arbitrary dependency output
//! through RUST_LOG or wait for a slow terminal on the HTTP runtime.
use std::{
    io::{self, Write},
    sync::mpsc::{self, SyncSender},
    thread,
    time::Duration,
};

use chrono::{DateTime, Utc};
use log::{Level, Log, Metadata, Record};

const HTTP_TARGET: &str = "sfo_http::hyper_server::hyper_server";

enum Message {
    Line(DateTime<Utc>, Level, String),
    Flush(SyncSender<()>),
}

struct Console(SyncSender<Message>);

impl Log for Console {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        match meta.target() {
            "skv_server" => meta.level() <= Level::Info,
            HTTP_TARGET => meta.level() == Level::Info,
            _ => false,
        }
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let mut text = record.args().to_string();
        if record.target() == HTTP_TARGET {
            // sfo-http 0.9.0 binds inside run() and enters the accept loop
            // without returning. Only its post-bind notification is safe here.
            let Some(port) = text
                .strip_prefix("Listening on http://127.0.0.1:")
                .and_then(|p| p.parse::<u16>().ok())
            else {
                return;
            };
            text = format!("Listening on http://127.0.0.1:{port}");
        }
        let _ = self.0.try_send(Message::Line(Utc::now(), record.level(), text));
    }

    fn flush(&self) {
        // Called only on process exit, never from the request path.
        let (send, ack) = mpsc::sync_channel(1);
        if self.0.try_send(Message::Flush(send)).is_ok() {
            let _ = ack.recv_timeout(Duration::from_millis(250));
        }
    }
}

pub(crate) fn init() -> Result<(), &'static str> {
    let (sender, receiver) = mpsc::sync_channel(256);
    thread::Builder::new()
        .name("server-log".into())
        .spawn(move || {
            let mut stderr = io::stderr();
            for message in receiver {
                match message {
                    Message::Line(time, level, text) => {
                        let time = time.format("%Y-%m-%dT%H:%M:%S%.3fZ");
                        let _ = writeln!(stderr, "{time} [{level}] skv-server: {text}");
                    }
                    Message::Flush(ack) => {
                        let _ = stderr.flush();
                        let _ = ack.send(());
                    }
                }
            }
        })
        .map_err(|_| "could not start log writer")?;
    log::set_boxed_logger(Box::new(Console(sender)))
        .map_err(|_| "could not install server logger")?;
    log::set_max_level(log::LevelFilter::Info);
    Ok(())
}
