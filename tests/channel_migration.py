"""Exercise migrated callers with login/refresh interoperability preserved."""
import subprocess

for args in (["--test", "protocol_vectors"],
             ["--test", "vault_kdf_http", "t004_default_dev_initialize_within_console_timeout"]):
    subprocess.run(["cargo", "test", "--manifest-path", "src/Cargo.toml", "--locked",
                    "-p", "skv-server", *args], check=True)
subprocess.run(["node", "tests/agent_native_e2e.mjs", "--vault-only"], check=True)
