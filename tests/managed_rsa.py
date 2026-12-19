"""Run the multi-process parts of the managed RSA test plan."""
from argparse import ArgumentParser
import subprocess


def main():
    parser = ArgumentParser()
    parser.add_argument("case", choices=["management", "native"])
    case = parser.parse_args().case
    manifest = ["--manifest-path", "src/Cargo.toml", "--locked"]
    if case == "management":
        subprocess.run([
            "cargo", "test", *manifest, "-p", "skv-server", "--bin", "skv-server",
            "--", "--test-threads=1", "t055_rsa_management", "t049_import_persistence_audit_and_conflict",
            "t049_locked_and_uninitialized", "t001_create_query_restart",
        ], check=True)
        subprocess.run(["node", "tests/managed_rsa_ui.cjs"], check=True)
    else:
        subprocess.run([
            "cargo", "build", *manifest, "-p", "skv-server", "-p", "skv-shim", "--bins",
        ], check=True)
        subprocess.run(["node", "tests/agent_native_e2e.mjs", "--managed-rsa"], check=True)


if __name__ == "__main__":
    main()
