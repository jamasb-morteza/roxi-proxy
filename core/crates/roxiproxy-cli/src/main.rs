use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "roxiproxy", version = roxiproxy_core::CORE_VERSION)]
#[command(about = "RoxiProxy Core (development foundation)")]
struct Cli {}

fn main() {
    Cli::parse();
}
