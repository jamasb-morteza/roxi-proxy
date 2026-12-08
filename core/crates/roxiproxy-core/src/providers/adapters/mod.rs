pub mod applications;
mod credential_vault;
mod private_files;
pub(crate) use credential_vault::{decrypt, encrypt, load_key};
pub(crate) use private_files::{
    check_file, create_private, existing_directory, secure_directory, sync_dir,
};
mod metadata_source;
pub mod native;
pub(crate) use metadata_source::read_metadata_source;
