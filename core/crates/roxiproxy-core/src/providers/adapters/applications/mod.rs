mod discovery;
mod process_tree;
pub use discovery::{
    discover_application_for_paths, discover_application_paths_for_review, discover_applications,
    discover_applications_fast, discover_from_directories,
};
pub use process_tree::{application_processes, process_start_time};

mod process_identity;
pub use process_identity::ProcessIdentity;

pub(crate) mod launcher_resolution;
pub(crate) mod managed_launcher;
pub(crate) mod scope_attribution;
pub(crate) mod traffic;
