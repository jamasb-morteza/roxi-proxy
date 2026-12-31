use crate::commands::helper_install::{HelperInstallArgs, HelperInstallCommand};
use clap::Parser;
use roxiproxy_installer::{
    errors::InstallError,
    network_helper::{
        actions::{
            disable_mutation_dropin, enable_mutation_dropin, inspect_network_helper_host,
            install_network_helper, recover_network_helper, rollback_network_helper,
            uninstall_network_helper, upgrade_network_helper,
        },
        dto::{
            HelperInstallRequest, HelperMutationDropinRequest, HelperRecoverRequest,
            HelperRollbackRequest, HelperUninstallRequest, HelperUpgradeRequest,
        },
    },
};
use roxiproxy_release::{
    adapters::read_bounded, errors::ReleaseError, models::NetworkHelperTrustPolicy,
};
use std::{path::Path, process::ExitCode};

pub async fn run() -> ExitCode {
    let args = HelperInstallArgs::parse();
    match execute(args.command).await {
        Ok(data) => {
            println!("{}", serde_json::json!({ "ok": true, "data": data }));
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": error.code(),
                        "message": error.to_string(),
                    }
                })
            );
            ExitCode::FAILURE
        }
    }
}

fn load_policy(
    trusted_public_key: &Path,
    version: &str,
    helper_ipc_version: u16,
) -> Result<NetworkHelperTrustPolicy, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(ReleaseError::TargetMismatch.into());
    }
    let key = read_bounded(trusted_public_key, 64)?;
    let public_key = hex::decode(key)
        .map_err(|_| ReleaseError::InvalidEncoding)?
        .try_into()
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    let expected_version =
        semver::Version::parse(version).map_err(|_| ReleaseError::VersionMismatch)?;
    Ok(NetworkHelperTrustPolicy {
        public_key,
        expected_version,
        expected_target: "linux-x86_64".into(),
        expected_helper_ipc_version: helper_ipc_version,
    })
}

async fn execute(command: HelperInstallCommand) -> Result<serde_json::Value, InstallError> {
    match command {
        HelperInstallCommand::Inspect => {
            Ok(serde_json::json!(inspect_network_helper_host().await?))
        }
        HelperInstallCommand::Install {
            directory,
            trusted_public_key,
            version,
            helper_ipc_version,
            allowed_uid,
            socket_gid,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = load_policy(&trusted_public_key, &version, helper_ipc_version)?;
            Ok(serde_json::json!(
                install_network_helper(
                    &directory,
                    &policy,
                    &HelperInstallRequest {
                        allowed_uid,
                        socket_gid,
                        consent_confirmed: consent,
                    },
                )
                .await?
            ))
        }
        HelperInstallCommand::Upgrade {
            directory,
            trusted_public_key,
            version,
            helper_ipc_version,
            allowed_uid,
            socket_gid,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = load_policy(&trusted_public_key, &version, helper_ipc_version)?;
            Ok(serde_json::json!(
                upgrade_network_helper(
                    &directory,
                    &policy,
                    &HelperUpgradeRequest {
                        allowed_uid,
                        socket_gid,
                        consent_confirmed: consent,
                    },
                )
                .await?
            ))
        }
        HelperInstallCommand::Rollback {
            trusted_public_key,
            version,
            helper_ipc_version,
            allowed_uid,
            socket_gid,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = load_policy(&trusted_public_key, &version, helper_ipc_version)?;
            Ok(serde_json::json!(
                rollback_network_helper(
                    &policy,
                    &HelperRollbackRequest {
                        target_version: version,
                        allowed_uid,
                        socket_gid,
                        consent_confirmed: consent,
                    },
                )
                .await?
            ))
        }
        HelperInstallCommand::Recover { consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            Ok(serde_json::json!(
                recover_network_helper(&HelperRecoverRequest {
                    consent_confirmed: consent,
                })
                .await?
            ))
        }
        HelperInstallCommand::Uninstall {
            remove_empty_state_dir,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            Ok(serde_json::json!(
                uninstall_network_helper(&HelperUninstallRequest {
                    consent_confirmed: consent,
                    remove_empty_state_dir,
                })
                .await?
            ))
        }
        HelperInstallCommand::EnableMutation {
            allowed_uid,
            socket_gid,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            Ok(serde_json::json!(
                enable_mutation_dropin(&HelperMutationDropinRequest {
                    allowed_uid,
                    socket_gid,
                    consent_confirmed: consent,
                })
                .await?
            ))
        }
        HelperInstallCommand::DisableMutation {
            allowed_uid,
            socket_gid,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            Ok(serde_json::json!(
                disable_mutation_dropin(&HelperMutationDropinRequest {
                    allowed_uid,
                    socket_gid,
                    consent_confirmed: consent,
                })
                .await?
            ))
        }
        HelperInstallCommand::ProbePeer {
            socket,
            expected_service_uid,
            expected_pid,
        } => {
            use roxiproxy_ipc::{
                adapters::{
                    network_helper_confirm_mutation_disabled_for_peer,
                    network_helper_status_for_peer,
                },
                dto::NetworkHelperReply,
            };
            use std::time::Duration;
            let status = network_helper_status_for_peer(
                &socket,
                expected_service_uid,
                Some(expected_pid),
                Duration::from_secs(2),
            )
            .await
            .map_err(|_| InstallError::ServiceNotReady)?;
            network_helper_confirm_mutation_disabled_for_peer(
                &socket,
                expected_service_uid,
                Some(expected_pid),
                Duration::from_secs(2),
            )
            .await
            .map_err(|_| InstallError::ServiceNotReady)?;
            match status {
                NetworkHelperReply::Status {
                    routing_enabled: false,
                    mutation_supported: false,
                } => Ok(serde_json::json!({
                    "routing_enabled": false,
                    "mutation_supported": false,
                    "mutation_disabled_confirmed": true,
                })),
                _ => Err(InstallError::ServiceNotReady),
            }
        }
    }
}
