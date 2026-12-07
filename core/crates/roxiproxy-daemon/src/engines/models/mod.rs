mod instance;
pub use super::adapters::external::ExternalLaunch;
pub use super::adapters::ssh::SshLaunch;
pub use instance::{InstanceId, InstanceSnapshot, InstanceState, LaunchSpec};
