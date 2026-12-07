use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Development release verifier; trust key must be supplied independently")]
pub struct VerifyArgs {
    #[arg(long)]
    pub directory: PathBuf,
    #[arg(long)]
    pub trusted_public_key: PathBuf,
    #[arg(long)]
    pub version: String,
}
