"""Exercise transfer isolation with the native and packaged browser clients."""
from subprocess import run


def check(*args):
    run(["cargo", "test", "--manifest-path", "src/Cargo.toml", "--locked", "-p", *args], check=True)


if __name__ == "__main__":
    check("tls-server", "--test", "transfers", "t002")
    check("skv-server", "--test", "channel_reuse")
    check("skv-server", "--bin", "skv-server", "vault_unlock::t004_locked_unlock_wrong_and_corrupt")
    check("skv-server", "--bin", "skv-server", "vault_unlock::t004_operation_binding_and_concurrent_initialize")
