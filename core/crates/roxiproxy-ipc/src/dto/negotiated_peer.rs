use super::Capability;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedPeer {
    pub version: u16,
    pub product: String,
    pub core_version: String,
    pub capabilities: Vec<Capability>,
}
