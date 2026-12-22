mod support;

#[cfg(windows)]
use support::win;
use support::{config, endpoint, parse, token};

#[test]
fn unit_t001_connect_parameters() {
    support::isolated("unit_t001_connect_parameters", || {
        let key = token();
        let url = "https://skv.example.invalid";
        let base = ["--server-url", url, "--auth-key", key.as_str()];
        for args in [
            &base[..],
            &["--server-url", url, "--auth-key-env", "SKV_TEST_068_TOKEN"],
            &["--server-url", url, "--auth-key-stdin"],
        ] {
            let cfg = parse(args).unwrap();
            assert_eq!(cfg.server_url.as_str(), "https://skv.example.invalid/");
            assert!(cfg.auth_key.as_str() == key);
            assert_eq!((cfg.connect_timeout_ms, cfg.request_timeout_ms), (5_000, 15_000));
            assert!(cfg.socket_path.is_none());
            let default = endpoint::name(&cfg).unwrap();
            #[cfg(unix)]
            assert_eq!(std::path::Path::new(&default),
                std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap())
                    .join("skv-shim/agent.sock"));
            #[cfg(windows)]
            assert!(default == format!(r"\\.\pipe\skv-agent-{}", win::current_user_sid().unwrap().text));
        }
        for url in ["http://127.0.0.1:8080", "http://localhost", "http://[::1]"] {
            assert!(parse(&["--server-url", url, "--auth-key", &key]).is_ok());
        }
        for url in ["", "http://skv.example.invalid", "ftp://localhost", "https://user:x@localhost",
                    "https://localhost/?query", "https://localhost/#fragment"] {
            assert!(parse(&["--server-url", url, "--auth-key", &key]).is_err());
        }
        for option in ["--connect-timeout-ms", "--request-timeout-ms"] {
            for limit in ["1", "3600000"] {
                let cfg = parse(&[&base[..], &[option, limit]].concat()).unwrap();
                let actual = if option == "--connect-timeout-ms" {
                    cfg.connect_timeout_ms
                } else {
                    cfg.request_timeout_ms
                };
                assert_eq!(actual, limit.parse::<u64>().unwrap());
            }
            for invalid in ["0", "3600001", "-1", "1.5"] {
                assert!(parse(&[&base[..], &[option, invalid]].concat()).is_err());
            }
        }
        assert!(parse(&["--server-url", url]).is_err());
        assert!(parse(&["--auth-key", &key]).is_err());
        assert!(parse(&["--server-url", url, "--auth-key-env", "SKV_TEST_068_MISSING"]).is_err());
        assert!(parse(&[&base[..], &["--auth-key-stdin"]].concat()).is_err());
        assert!(parse(&[&base[..], &["--socket-path", "relative.sock"]].concat()).is_err());
        for invalid in ["", "bad", &format!("Bearer {key}"), &format!("{key} ")] {
            let error = parse(&["--server-url", url, "--auth-key", invalid]).unwrap_err();
            assert!(!error.contains(&key));
        }
    });
}
