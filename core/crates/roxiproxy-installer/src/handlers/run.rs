use crate::commands::InstallArgs;
use clap::Parser;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::install_core, dto::InstallReport, errors::InstallError, models::InstallPaths,
};
use roxiproxy_release::{
    actions::verify_release, adapters::read_bounded, errors::ReleaseError, models::TrustPolicy,
};
use std::process::ExitCode;

pub fn run() -> ExitCode {
    let args = InstallArgs::parse();
    match install(args) {
        Ok(report) => {
            println!("{}", serde_json::json!({"ok":true,"data":report}));
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!(
                "{}",
                serde_json::json!({"ok":false,"error":{"code":error.code(),"message":error.to_string()}})
            );
            ExitCode::FAILURE
        }
    }
}

fn install(args: InstallArgs) -> Result<InstallReport, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(ReleaseError::TargetMismatch.into());
    }
    let key = read_bounded(&args.trusted_public_key, 64)?;
    let public_key = hex::decode(key)
        .map_err(|_| ReleaseError::InvalidEncoding)?
        .try_into()
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    let expected_version =
        semver::Version::parse(&args.version).map_err(|_| ReleaseError::VersionMismatch)?;
    let policy = TrustPolicy {
        public_key,
        expected_version,
        expected_target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
    };
    let release = verify_release(&args.directory, &policy)?;
    install_core(&InstallPaths::discover(&AppPaths::discover()?), &release)
}
