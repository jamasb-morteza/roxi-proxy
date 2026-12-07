use roxiproxy_ipc::dto::DaemonEvent;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct EventsResponse {
    pub events: Vec<DaemonEvent>,
    pub cancelled: bool,
}
