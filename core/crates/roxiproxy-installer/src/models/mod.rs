mod install_paths;
pub use install_paths::InstallPaths;
mod bootstrap_policy;
pub use bootstrap_policy::BootstrapPolicy;
mod managed_release;
pub use managed_release::{
    active_version, verify_entrypoints, verify_managed_version, version_target,
};

pub use managed_release::check_entrypoints;
mod activation_intent;
pub use activation_intent::{ActivationIntent, ActivationKind};
