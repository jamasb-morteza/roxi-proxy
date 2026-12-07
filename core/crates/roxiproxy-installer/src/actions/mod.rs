mod install_core;
pub use install_core::install_core;
mod bootstrap_install;
mod discover_bootstrap;
pub use bootstrap_install::{
    InstallEvent, bootstrap_install, bootstrap_install_with_events, bootstrap_install_with_progress,
};
pub use discover_bootstrap::discover_bootstrap;
mod manage_service;
pub use manage_service::manage_service;
mod activate_version;
pub use activate_version::{ActivationOperation, activate_version};

mod lifecycle_service;
mod recover_activation;
pub use recover_activation::recover_activation;

#[cfg(test)]
mod lifecycle_acceptance;
mod uninstall_core;
pub use uninstall_core::uninstall_core;
mod plan_installation;
pub use plan_installation::plan_installation;
mod inspect_managed_service;
pub use inspect_managed_service::inspect_managed_service;
mod plan_maintenance;
pub use plan_maintenance::plan_maintenance;
