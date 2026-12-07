mod binary_discovery;
mod runtime_inspection;
pub use binary_discovery::find_binaries;
pub use runtime_inspection::{RuntimeInspection, inspect_runtime};
