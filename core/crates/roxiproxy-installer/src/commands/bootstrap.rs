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
    Status,
    Install {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        consent: bool,
        #[arg(long)]
        offline: bool,
    },
}
