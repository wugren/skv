import subprocess
import sys

commands = [
    ["cargo", "test", "--manifest-path", "src/Cargo.toml", "-p", "skv-server", "--bin", "skv-server", "--locked", "integration_t016_signing_log_mode_api_csv_and_console"],
    ["cargo", "test", "--manifest-path", "src/Cargo.toml", "-p", "skv-server", "--test", "logging", "--locked"],
]
for command in commands:
    result = subprocess.run(command)
    if result.returncode != 0:
        sys.exit(result.returncode)
