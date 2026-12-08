use crate::models::Owner;
use roxiproxy_ipc::dto::{
    NETWORK_HELPER_VERSION, NetworkHelperMethod, NetworkHelperReply, NetworkHelperRequest,
    NetworkHelperResponse,
};

/// No network mutation backend exists in this milestone. Even valid
/// consent and ownership cannot turn a request into a route grant.
pub fn dispatch(_owner: Owner, request: NetworkHelperRequest) -> NetworkHelperResponse {
    let reply = if request.version != NETWORK_HELPER_VERSION {
        NetworkHelperReply::VersionMismatch
    } else if request.id == 0 {
        NetworkHelperReply::InvalidRequest
    } else {
        match request.body {
            NetworkHelperMethod::Status {} => NetworkHelperReply::Status {
                routing_enabled: false,
                mutation_supported: false,
            },
            NetworkHelperMethod::Apply { .. } | NetworkHelperMethod::Revoke { .. } => {
                NetworkHelperReply::MutationDisabled
            }
        }
    };
    NetworkHelperResponse {
        id: request.id,
        version: NETWORK_HELPER_VERSION,
        reply,
    }
}
