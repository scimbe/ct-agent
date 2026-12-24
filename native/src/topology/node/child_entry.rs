//! The channel process itself: `ct-agent node run --channel-child`, started only by the node.
//!
//! In order, before any network I/O: end with the node ([`super::lifeline::watch`]), take the
//! lock of the channel (a second process for the same channel ends with [`EXIT_LOCKED`]), read
//! the secrets from their pipe and remove every trace of the node's plumbing from the
//! environment. Then the same steps `ct-agent channel` takes for the brokered flow, with the
//! same exit statuses (77: the process's own grant ended; 75: a `mesh-pq` session reached its
//! limit).

#[cfg(unix)]
pub async fn run_channel_child() -> i32 {
    use super::child::EXIT_LOCKED;
    use super::lifeline::{self, ENV_LIFELINE, ENV_SECRETS};
    use std::io::Write;

    let fd_of = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<i32>().ok());
    let (Some(lifeline_fd), Some(secrets_fd)) = (fd_of(ENV_LIFELINE), fd_of(ENV_SECRETS)) else {
        eprintln!("ct-agent node run --channel-child: this mode is for the node's own use");
        return crate::topology::EXIT_USAGE;
    };
    if !lifeline::watch(lifeline_fd) {
        eprintln!("ct-agent node: no lifeline to the node; ending");
        return lifeline::EXIT_PARENT_GONE;
    }
    // The lock: one process per channel, held until this one ends.
    let Some(lock_path) = std::env::var_os("CT_NODE_CHANNEL_LOCK") else {
        eprintln!("ct-agent node: no lock path given");
        return crate::topology::EXIT_USAGE;
    };
    let lock = match super::orphans::try_lock_file(std::path::Path::new(&lock_path)) {
        Ok(Some(f)) => f,
        Ok(None) => {
            eprintln!("ct-agent node: another process already serves this channel");
            return EXIT_LOCKED;
        }
        Err(e) => {
            eprintln!("ct-agent node: the channel lock cannot be taken: {e}");
            return EXIT_LOCKED;
        }
    };
    {
        let mut f = &lock;
        let _ = f.set_len(0);
        let _ = write!(f, "{}", std::process::id());
        let _ = f.sync_all();
    }
    let secrets = match lifeline::read_secrets(secrets_fd) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ct-agent node: the secrets pipe is not usable: {e}");
            return crate::topology::EXIT_USAGE;
        }
    };
    // The node's plumbing is not for whatever this process starts later.
    for name in [ENV_LIFELINE, ENV_SECRETS, "CT_NODE_CHANNEL_LOCK"] {
        std::env::remove_var(name);
    }
    for (name, value) in &secrets {
        // The secrets of this process live in its own environment from here on, as `ct-agent
        // channel` expects them; they were never in the environment it was started with.
        std::env::set_var(name, value.as_str());
    }
    drop(secrets);
    let code = run_brokered().await;
    drop(lock);
    code
}

#[cfg(unix)]
async fn run_brokered() -> i32 {
    use crate::channel_run as cr;
    if let Err(e) = cr::check_revocation_config() {
        eprintln!("ct-agent channel: {e}");
        return 1;
    }
    cr::warn_peer_grant_check_off();
    cr::warn_unauthenticated_broker();
    if let Err(e) = cr::start_channel_lifecycle().await {
        eprintln!("ct-agent channel: {e}");
        return 1;
    }
    let cfg = match cr::ChannelJoinCliConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ct-agent channel: {e}");
            return 1;
        }
    };
    match cr::run_channel_join_command(cfg).await {
        Ok(()) => 0,
        Err(e) => {
            if cr::is_own_grant_end(e.as_ref()) {
                eprintln!("ct-agent channel: {e} -- this member's own channel grant ended; exiting with status {}", cr::OWN_GRANT_ENDED_EXIT);
                return cr::OWN_GRANT_ENDED_EXIT;
            }
            if crate::mesh_pq::is_rekey_end(e.as_ref()) {
                eprintln!("ct-agent channel: {e} -- exiting with status {}; start again for the next session", crate::mesh_pq::REKEY_EXIT);
                return crate::mesh_pq::REKEY_EXIT;
            }
            eprintln!("ct-agent channel: {e}");
            1
        }
    }
}
