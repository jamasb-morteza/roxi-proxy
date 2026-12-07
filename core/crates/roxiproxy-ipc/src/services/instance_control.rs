use crate::dto::{InstanceInfo, ProfilePage, RemoteErrorCode};
use std::{future::Future, pin::Pin};
/// The daemon owns the runtime; IPC never accepts executable paths or arguments.
pub trait InstanceControl: Send + Sync {
    fn profile_inventory_supported(&self) -> bool {
        false
    }
    fn profiles<'a>(
        &'a self,
        _limit: u16,
        _after: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<ProfilePage, RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(RemoteErrorCode::InvalidRequest) })
    }
    fn list(&self) -> Pin<Box<dyn Future<Output = Vec<InstanceInfo>> + Send + '_>>;
    fn stop<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>>;
}
