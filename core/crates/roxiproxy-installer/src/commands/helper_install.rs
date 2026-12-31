use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Operator CLI for transactional root-owned roxiproxy-network-helper packaging")]
pub struct HelperInstallArgs {
    #[command(subcommand)]
    pub command: HelperInstallCommand,
}

#[derive(Subcommand)]
pub enum HelperInstallCommand {
    /// Read-only inspection of host network-helper packaging and systemd status.
    Inspect,
    /// Install a separately signed network-helper package under /usr/lib and /etc/systemd/system.
    Install {
        #[arg(long)]
        directory: PathBuf,
        #[arg(long)]
        trusted_public_key: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = 1)]
        helper_ipc_version: u16,
        #[arg(long)]
        allowed_uid: u32,
        #[arg(long)]
        socket_gid: u32,
        #[arg(long)]
        consent: bool,
    },
    /// Upgrade the active network helper to a newer signed package.
    Upgrade {
        #[arg(long)]
        directory: PathBuf,
        #[arg(long)]
        trusted_public_key: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = 1)]
        helper_ipc_version: u16,
        #[arg(long)]
        allowed_uid: u32,
        #[arg(long)]
        socket_gid: u32,
        #[arg(long)]
        consent: bool,
    },
    /// Roll back to a previously staged signed network-helper version.
    Rollback {
        #[arg(long)]
        trusted_public_key: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = 1)]
        helper_ipc_version: u16,
        #[arg(long)]
        allowed_uid: u32,
        #[arg(long)]
        socket_gid: u32,
        #[arg(long)]
        consent: bool,
    },
    /// Recover an interrupted helper packaging transaction.
    Recover {
        #[arg(long)]
        consent: bool,
    },
    /// Stop, unmount, and remove the managed network-helper package.
    Uninstall {
        #[arg(long)]
        remove_empty_state_dir: bool,
        #[arg(long)]
        consent: bool,
    },
    /// Install the opt-in RP-06B.07 capability drop-in override (10-mutation.conf).
    EnableMutation {
        #[arg(long)]
        allowed_uid: u32,
        #[arg(long)]
        socket_gid: u32,
        #[arg(long)]
        consent: bool,
    },
    /// Remove the opt-in RP-06B.07 drop-in override and restore capability-free v1 status mode.
    DisableMutation {
        #[arg(long)]
        allowed_uid: u32,
        #[arg(long)]
        socket_gid: u32,
        #[arg(long)]
        consent: bool,
    },
    /// Internal readiness probe executed as the configured desktop peer via setpriv.
    #[command(hide = true)]
    ProbePeer {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        expected_service_uid: u32,
        #[arg(long)]
        expected_pid: u32,
    },
}
