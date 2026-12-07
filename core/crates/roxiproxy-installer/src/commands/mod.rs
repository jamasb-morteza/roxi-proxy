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
}
