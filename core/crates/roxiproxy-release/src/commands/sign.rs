use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Sign RoxiProxy Core and Network Helper release bundles with Ed25519")]
pub struct SignArgs {
    #[command(subcommand)]
    pub command: SignCommand,
}

#[derive(Subcommand)]
pub enum SignCommand {
    /// Generate a new Ed25519 PKCS#8 signing keypair (private key written 0600).
    Keygen {
        #[arg(long)]
        private_key_out: PathBuf,
        #[arg(long)]
        public_key_out: PathBuf,
    },
    /// Build, sign, checksum, and self-verify a Core release bundle.
    Core {
        #[arg(long)]
        cli_bin: PathBuf,
        #[arg(long)]
        daemon_bin: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        version: String,
    },
    /// Build, sign, checksum, and self-verify a Network Helper release bundle.
    NetworkHelper {
        #[arg(long)]
        helper_bin: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = 1)]
        helper_ipc_version: u16,
    },
    /// Build, sign, checksum, and self-verify an Engine release bundle (sing-box or xray).
    Engine {
        #[arg(long)]
        engine: String,
        #[arg(long)]
        engine_bin: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        version: String,
    },
}
