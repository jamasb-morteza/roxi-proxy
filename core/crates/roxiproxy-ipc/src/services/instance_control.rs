use crate::dto::{InstanceInfo, RemoteErrorCode};
use std::{future::Future, pin::Pin};
/// The daemon owns the runtime; IPC never accepts executable paths or arguments.
pub trait InstanceControl: Send + Sync {
    fn list(&self) -> Pin<Box<dyn Future<Output = Vec<InstanceInfo>> + Send + '_>>;
    fn stop<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>>;
}
