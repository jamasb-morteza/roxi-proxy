use roxiproxy_core::providers::dto::{
    ManualConnectionPreview, ManualConnectionReceipt, MetadataImportReceipt, MetadataPreview,
    MetadataReimportPreview, MetadataReimportReceipt, ProbeHistory, ProfileMetadata,
    SessionProbeHistory, SshHostKeyDiscovery, SubscriptionImportPreview, SubscriptionImportReceipt,
};
use serde::Serialize;

#[derive(Serialize)]
#[serde(untagged)]
pub enum ProfileAdminResponse {
    Profile(ProfileMetadata),
    ManualPreview(Box<ManualConnectionPreview>),
    ManualCreated(Box<ManualConnectionReceipt>),
    LinkPreview(SubscriptionImportPreview),
    LinkImported(SubscriptionImportReceipt),
    SshHostKey(SshHostKeyDiscovery),
    Initialized {
        schema_version: u32,
    },
    ProbeHistory(Box<ProbeHistory>),
    SessionHistory(Box<SessionProbeHistory>),
    Preview(MetadataPreview),
    Imported(MetadataImportReceipt),
    ReimportPreview(MetadataReimportPreview),
    Reimported(MetadataReimportReceipt),
    Deleted {
        id: String,
        revision: u64,
        state: &'static str,
    },
}
