use super::private_files::{check_file, read_private, sync_dir};
use crate::providers::{
    errors::ProviderError,
    models::{
        ApplicationId, Credential, EnvVarName, MAX_ENV_VALUE_BYTES, ProfileId, ProfileSpec,
        validate_env_value,
    },
};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const KEY_NAME: &str = "credential.key";
const FORMAT: u8 = 1;

pub(crate) fn load_key(dir: &Path, may_create: bool) -> Result<Zeroizing<[u8; 32]>, ProviderError> {
    let path = dir.join(KEY_NAME);
    let mut key = Zeroizing::new([0u8; 32]);
    if check_file(&path).map_err(|_| ProviderError::Credential)? {
        let mut file = read_private(&path).map_err(|_| ProviderError::Credential)?;
        file.read_exact(&mut *key)
            .map_err(|_| ProviderError::Credential)?;
        let mut extra = [0u8; 1];
        if file
            .read(&mut extra)
            .map_err(|_| ProviderError::Credential)?
            != 0
        {
            return Err(ProviderError::Credential);
        }
    } else {
        if !may_create {
            return Err(ProviderError::Credential);
        }
        SystemRandom::new()
            .fill(&mut *key)
            .map_err(|_| ProviderError::Credential)?;
        // The repository holds its SQLite write transaction during first-key creation.
        let mut tmp =
            tempfile::NamedTempFile::new_in(dir).map_err(|_| ProviderError::Credential)?;
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| ProviderError::Credential)?;
        tmp.write_all(&*key)
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| ProviderError::Credential)?;
        tmp.persist_noclobber(path)
            .map_err(|_| ProviderError::Credential)?;
        sync_dir(dir).map_err(|_| ProviderError::Credential)?;
    }
    Ok(key)
}
fn associated_data(id: &ProfileId, spec: &ProfileSpec) -> Result<Vec<u8>, ProviderError> {
    serde_json::to_vec(&(
        "RoxiProxy credential v1",
        id.as_str(),
        spec.engine,
        spec.protocol,
        &spec.host,
        spec.port,
        spec.transport,
        spec.security,
    ))
    .map_err(|_| ProviderError::Credential)
}
fn cipher(key: &[u8; 32]) -> Result<aead::LessSafeKey, ProviderError> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| ProviderError::Credential)?,
    ))
}
pub(crate) fn encrypt(
    key: &[u8; 32],
    id: &ProfileId,
    spec: &ProfileSpec,
    secret: &Credential,
) -> Result<Vec<u8>, ProviderError> {
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ProviderError::Credential)?;
    let mut data = Zeroizing::new(secret.expose().to_vec());
    cipher(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(associated_data(id, spec)?),
            &mut *data,
        )
        .map_err(|_| ProviderError::Credential)?;
    let mut output = vec![FORMAT];
    output.extend(nonce);
    output.extend_from_slice(&data);
    Ok(output)
}
pub(crate) fn decrypt(
    key: &[u8; 32],
    id: &ProfileId,
    spec: &ProfileSpec,
    data: &[u8],
) -> Result<Credential, ProviderError> {
    if data.len() < 30 || data.len() > Credential::MAX_BYTES + 29 || data[0] != FORMAT {
        return Err(ProviderError::Credential);
    }
    let nonce: [u8; 12] = data[1..13]
        .try_into()
        .map_err(|_| ProviderError::Credential)?;
    let mut bytes = Zeroizing::new(data[13..].to_vec());
    let plain = cipher(key)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(associated_data(id, spec)?),
            &mut bytes,
        )
        .map_err(|_| ProviderError::Credential)?;
    Credential::new(plain.to_vec()).map_err(|_| ProviderError::Credential)
}

fn env_associated_data(
    app_id: &ApplicationId,
    variable: &EnvVarName,
) -> Result<Vec<u8>, ProviderError> {
    serde_json::to_vec(&("RoxiProxy app env v1", app_id.as_str(), variable.as_str()))
        .map_err(|_| ProviderError::Credential)
}

pub(crate) fn encrypt_env_value(
    key: &[u8; 32],
    app_id: &ApplicationId,
    variable: &EnvVarName,
    value: &str,
) -> Result<Vec<u8>, ProviderError> {
    validate_env_value(value)?;
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ProviderError::Credential)?;
    let mut data = Zeroizing::new(value.as_bytes().to_vec());
    cipher(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(env_associated_data(app_id, variable)?),
            &mut *data,
        )
        .map_err(|_| ProviderError::Credential)?;
    let mut output = vec![FORMAT];
    output.extend(nonce);
    output.extend_from_slice(&data);
    Ok(output)
}

pub(crate) fn decrypt_env_value(
    key: &[u8; 32],
    app_id: &ApplicationId,
    variable: &EnvVarName,
    data: &[u8],
) -> Result<Zeroizing<String>, ProviderError> {
    if data.len() < 29 || data.len() > MAX_ENV_VALUE_BYTES + 29 || data[0] != FORMAT {
        return Err(ProviderError::Credential);
    }
    let nonce: [u8; 12] = data[1..13]
        .try_into()
        .map_err(|_| ProviderError::Credential)?;
    let mut bytes = Zeroizing::new(data[13..].to_vec());
    let plain = cipher(key)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(env_associated_data(app_id, variable)?),
            &mut bytes,
        )
        .map_err(|_| ProviderError::Credential)?;
    let text = String::from_utf8(plain.to_vec()).map_err(|_| ProviderError::Credential)?;
    let value = Zeroizing::new(text);
    validate_env_value(&value)?;
    Ok(value)
}
