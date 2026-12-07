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
    /// Check configuration, installation candidates and actual daemon IPC.
    Doctor,
    /// Inspect installed binary candidates without executing them.
    #[cfg(target_os = "linux")]
    Discover,
    /// Report daemon status, using actual IPC when available.
    #[cfg(target_os = "linux")]
    Status,
    /// Require a compatible daemon handshake and ping.
    #[cfg(target_os = "linux")]
    Ping,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    Show,
    Validate,
    Init,
}
