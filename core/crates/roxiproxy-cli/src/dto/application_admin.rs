use roxiproxy_core::providers::dto::{
    ApplicationGroupInfo, ApplicationInventory, ApplicationLaunchPlan, ApplicationMutation,
};
use serde::Serialize;
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApplicationAdminResponse {
    Initialized { schema_version: u32 },
    Inventory(Box<ApplicationInventory>),
    Group(ApplicationGroupInfo),
    Mutation(ApplicationMutation),
    Plan(ApplicationLaunchPlan),
}
