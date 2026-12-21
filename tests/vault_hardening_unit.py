"""Check the same password boundary in the console and service, plus memory cleanup."""
import subprocess

if __name__ == "__main__":
    subprocess.run(["node", "tests/vault_hardening_ui.cjs", "--unit"], check=True)
    subprocess.run([
        "cargo", "test", "--manifest-path", "src/Cargo.toml", "--locked",
        "-p", "skv-server", "--bin", "skv-server", "--", "--test-threads=1", "t058_unit_",
    ], check=True)
