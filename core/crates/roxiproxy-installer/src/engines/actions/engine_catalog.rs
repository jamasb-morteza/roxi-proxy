use super::{inspect_engine, plan_engine};
use crate::engines::{
    dto::{EngineCatalog, EngineTile},
    models::{compiled_engine_url, engine_policy},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{actions::inspect_engines, models::EngineId},
};
use roxiproxy_release::models::EngineKind;
use std::path::Path;

pub async fn engine_catalog(paths: &AppPaths, bundle: &Path) -> EngineCatalog {
    let inventory = inspect_engines(paths).await;
    let mut engines = vec![];
    for (definition, observation) in inventory
        .catalog
        .engines
        .into_iter()
        .zip(inventory.observations)
    {
        let candidate = observation.candidates.iter().find(|c| c.package.is_some());
        // The plugin package can only advertise independently pinned versions.
        let pin = match definition.id {
            EngineId::SingBox => Some((
                EngineKind::SingBox,
                option_env!("ROXIPROXY_SING_BOX_VERSION"),
            )),
            EngineId::Xray => Some((EngineKind::Xray, option_env!("ROXIPROXY_XRAY_VERSION"))),
            _ => None,
        };
        let (plan, detail) = match pin {
            Some((kind, Some(version))) => match engine_policy(kind, version) {
                Ok(trust) => match inspect_engine(&paths.providers_dir(), &trust) {
                    Ok(status) if status.state == "installed_verified" => (Some(status), None),
                    Ok(mut status) => {
                        let local = bundle.join("engines").join(kind.name());
                        match std::fs::symlink_metadata(&local) {
                            Err(e)
                                if e.kind() == std::io::ErrorKind::NotFound
                                    && compiled_engine_url(&trust).is_ok() =>
                            {
                                status.state = "available_online";
                                (Some(status), None)
                            }
                            _ => match plan_engine(&paths.providers_dir(), &local, &trust) {
                                Ok(plan) => (Some(plan), None),
                                Err(error) => (None, Some(error.code())),
                            },
                        }
                    }
                    Err(error) => (None, Some(error.code())),
                },
                Err(error) => (None, Some(error.code())),
            },
            Some((_, None)) => (None, Some("ENGINE_RELEASE_NOT_CONFIGURED")),
            None => (None, Some("ENGINE_MANAGEMENT_PENDING")),
        };
        engines.push(EngineTile {
            id: definition.id,
            name: definition.name,
            delivery: definition.delivery,
            priority: definition.priority,
            protocols: inventory
                .catalog
                .providers
                .iter()
                .filter(|p| p.engine == definition.id)
                .map(|p| p.protocol)
                .collect(),
            discovery: observation.state,
            package_version: candidate.and_then(|c| c.package_version.clone()),
            package: candidate.and_then(|c| c.package.clone()),
            candidate_count: observation.candidates.len(),
            plan,
            detail,
        });
    }
    EngineCatalog {
        schema_version: 1,
        engines,
    }
}
