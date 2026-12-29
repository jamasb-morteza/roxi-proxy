use crate::{
    commands::MigrateCommand,
    dto::{ErrorResponse, MigrateResponse},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::actions::{apply_legacy_migration, default_legacy_dir, preview_legacy_migration},
};

pub fn run(paths: &AppPaths, command: MigrateCommand) -> Result<MigrateResponse, ErrorResponse> {
    match command {
        MigrateCommand::PreviewLegacy { legacy_dir } => {
            let dir = match legacy_dir {
                Some(path) => path,
                None => default_legacy_dir()?,
            };
            Ok(MigrateResponse::Preview(Box::new(
                preview_legacy_migration(paths, &dir)?,
            )))
        }
        MigrateCommand::ApplyLegacy {
            legacy_dir,
            review_token,
            consent,
        } => {
            let dir = match legacy_dir {
                Some(path) => path,
                None => default_legacy_dir()?,
            };
            Ok(MigrateResponse::Applied(Box::new(apply_legacy_migration(
                paths,
                &dir,
                &review_token,
                consent,
            )?)))
        }
    }
}
