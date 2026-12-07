use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "RoxiProxy Core bootstrap; trust policy is pinned at build time")]
pub struct BootstrapArgs {
    #[command(subcommand)]
    pub command: BootstrapCommand,
}
#[derive(Subcommand)]
pub enum BootstrapCommand {
    Status {
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
    Uninstall {
        #[arg(long)]
        consent: bool,
    },
    Recover {
        #[arg(long)]
        consent: bool,
    },
    Update {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        consent: bool,
    },
    Repair {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        consent: bool,
    },
    Rollback {
        #[arg(long)]
        version: String,
        #[arg(long)]
        consent: bool,
    },
    Service {
        #[arg(value_enum)]
        operation: ServiceAction,
        #[arg(long)]
        consent: bool,
    },
    Install {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        consent: bool,
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}
