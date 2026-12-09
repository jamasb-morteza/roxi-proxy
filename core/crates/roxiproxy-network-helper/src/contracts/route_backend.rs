use crate::models::RouteSpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("route backend operation failed")]
pub struct BackendError;

/// Internal transactional boundary. Implementations must verify exact resource
/// ownership and make block/remove idempotent. A failed operation may have
/// partially succeeded. No host backend is implemented in this milestone.
pub trait RouteBackend {
    fn block(&mut self, spec: &RouteSpec) -> Result<(), BackendError>;
    fn install(&mut self, spec: &RouteSpec) -> Result<(), BackendError>;
    fn activate(&mut self, spec: &RouteSpec) -> Result<(), BackendError>;
    fn remove_route(&mut self, spec: &RouteSpec) -> Result<(), BackendError>;
    /// Must verify containment is empty, not trust a caller-supplied boolean.
    fn release_block_if_empty(&mut self, spec: &RouteSpec) -> Result<(), BackendError>;
}
