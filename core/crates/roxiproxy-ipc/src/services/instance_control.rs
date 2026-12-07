use crate::dto::{InstanceInfo, ProfilePage, RemoteErrorCode};
use std::{future::Future, pin::Pin};
/// The daemon owns the runtime; IPC never accepts executable paths or arguments.
pub trait InstanceControl: Send + Sync {
    fn native_diagnostics_supported(&self) -> bool {
        false
    }
    fn native_diagnostics(
        &self,
    ) -> Pin<Box<dyn Future<Output = Vec<crate::dto::NativeDiagnosticInfo>> + Send + '_>> {
        Box::pin(async { vec![] })
    }
    fn start_native_diagnostic<'a>(
        &'a self,
        _request: &'a crate::dto::StartNativeDiagnostic,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<crate::dto::NativeDiagnosticInfo, RemoteErrorCode>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(RemoteErrorCode::InvalidRequest) })
    }
    fn probe_native_diagnostic<'a>(
        &'a self,
        _identity: &'a crate::dto::ConnectionIdentity,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(RemoteErrorCode::InvalidRequest) })
    }
    fn stop_native_diagnostic<'a>(
        &'a self,
        _identity: &'a crate::dto::ConnectionIdentity,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(RemoteErrorCode::InvalidRequest) })
    }
    fn connection_lifecycle_supported(&self) -> bool {
        false
    }
    fn connections(
        &self,
    ) -> Pin<Box<dyn Future<Output = Vec<crate::dto::ConnectionInfo>> + Send + '_>> {
        Box::pin(async { vec![] })
    }
    fn stop_connection<'a>(
        &'a self,
        _identity: &'a crate::dto::ConnectionIdentity,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async { Err(RemoteErrorCode::InvalidRequest) })
    }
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
