"""Exercise the key transfers and the shared TLS channel limits they rely on."""
from subprocess import run

cargo = ["cargo", "test", "--manifest-path", "src/Cargo.toml", "--locked", "-p"]
run([*cargo, "tls-server", "--test", "channel_limits", "--test", "transfers",
     "--", "maximum_valid_frame_and_id_work_once", "auth_and_grants_are_bound_to_one_live_session",
     "shared_limits_and_disconnect_do_not_cancel_or_replay_accepted_work",
     "t001_bad_headers_lengths_and_interruption_never_dispatch",
     "t002_session_loss_before_dispatch_or_during_delivery",
     "t002_parallel_sessions_and_ordinary_calls_under_saturation"], check=True)
run([*cargo, "skv-server", "--test", "channel_reuse"], check=True)
run([*cargo, "skv-server", "--bin", "skv-server", "t049_dv_channel_transfer_guards"], check=True)
