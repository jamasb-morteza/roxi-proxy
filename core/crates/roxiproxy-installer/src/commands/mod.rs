use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    about = "Development Core installer; explicit independent trust key and consent required"
)]
pub struct InstallArgs {
    #[arg(long)]
    pub directory: PathBuf,
    #[arg(long)]
    pub trusted_public_key: PathBuf,
    #[arg(long)]
    pub version: String,
    #[arg(long, required = true)]
    pub consent: bool,
    /// Render branded human-readable output instead of JSON envelopes.
    #[arg(long)]
    pub human: bool,
    /// Show sanitized timestamped diagnostic logs in --human mode.
    #[arg(long, visible_alias = "verbose")]
    pub logs: bool,
    /// Disable ANSI color sequences in --human mode.
    #[arg(long)]
    pub no_color: bool,
    /// Use ASCII symbols and rules instead of Unicode in --human mode.
    #[arg(long)]
    pub ascii: bool,
    /// Override detected terminal width (clamped to 40..=200) in --human mode.
    #[arg(long)]
    pub width: Option<u16>,
}
