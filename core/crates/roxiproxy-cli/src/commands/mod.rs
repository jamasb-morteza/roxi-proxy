use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "roxiproxy", version = roxiproxy_core::CORE_VERSION)]
#[command(about = "RoxiProxy Core")]
pub struct Cli {
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Resolve storage paths without creating files.
    Paths,
    /// Inspect or initialize local configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Check configuration and environment; daemon check is not implemented yet.
    Doctor,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    Show,
    Validate,
    Init,
}
