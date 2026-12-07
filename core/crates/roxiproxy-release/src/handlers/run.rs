use crate::commands::VerifyArgs;
use clap::Parser;
use roxiproxy_release::{
    actions::verify_release, adapters::read_bounded, errors::ReleaseError, models::TrustPolicy,
};
use std::process::ExitCode;

pub fn run() -> ExitCode {
    let args = VerifyArgs::parse();
    match verify(args) {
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

fn verify(args: VerifyArgs) -> Result<roxiproxy_release::dto::VerificationReport, ReleaseError> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(ReleaseError::TargetMismatch);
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
    Ok(verify_release(&args.directory, &policy)?.report())
}
