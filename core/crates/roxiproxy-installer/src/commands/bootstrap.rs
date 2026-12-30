use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "RoxiProxy Core bootstrap; trust policy is pinned at build time")]
pub struct BootstrapArgs {
    /// Render branded human-readable output instead of JSON envelopes.
    #[arg(long, global = true)]
    pub human: bool,
    /// Show sanitized timestamped diagnostic logs in --human mode.
    #[arg(long, visible_alias = "verbose", global = true)]
    pub logs: bool,
    /// Disable ANSI color sequences in --human mode.
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Use ASCII symbols and rules instead of Unicode in --human mode.
    #[arg(long, global = true)]
    pub ascii: bool,
    /// Override detected terminal width (clamped to 40..=200) in --human mode.
    #[arg(long, global = true)]
    pub width: Option<u16>,
    #[command(subcommand)]
    pub command: BootstrapCommand,
}
#[derive(Subcommand)]
pub enum BootstrapCommand {
    EngineProbeVersion {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        consent: bool,
    },
    EngineVersions {
        #[arg(value_enum)]
        engine: EngineChoice,
    },
    EngineSelect {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        consent: bool,
    },
    EngineUnselect {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        consent: bool,
    },
    EngineUninstall {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        consent: bool,
    },
    EngineRepair {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        consent: bool,
    },
    EngineDownload {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        consent: bool,
    },
    EngineCatalog {
        #[arg(long)]
        bundle: PathBuf,
    },
    EnginePlan {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        bundle: PathBuf,
    },
    EngineStatus {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
    },
    EngineInstall {
        #[arg(value_enum)]
        engine: EngineChoice,
        #[arg(long)]
        version: String,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        consent: bool,
    },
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

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum EngineChoice {
    SingBox,
    Xray,
}
impl From<EngineChoice> for roxiproxy_release::models::EngineKind {
    fn from(value: EngineChoice) -> Self {
        match value {
            EngineChoice::SingBox => Self::SingBox,
            EngineChoice::Xray => Self::Xray,
        }
    }
}
