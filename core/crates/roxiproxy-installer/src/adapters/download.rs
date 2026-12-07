use crate::errors::InstallError;
use roxiproxy_release::{MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    time::Duration,
};
use url::Url;

pub fn fetch_payload(base: &Url, directory: &Path) -> Result<(), InstallError> {
    // HTTPS only, bounded redirects (GitHub-style asset redirects), no HTTP downgrade.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(3)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into();
    for (name, cap) in [
        ("release.json", MAX_MANIFEST_BYTES),
        ("release.sig", 128),
        ("roxiproxy", MAX_ARTIFACT_BYTES),
        ("roxiproxy-daemon", MAX_ARTIFACT_BYTES),
    ] {
        let url = base.join(name).map_err(|_| InstallError::InvalidPolicy)?;
        let mut response = agent
            .get(url.as_str())
            .call()
            .map_err(|_| InstallError::DownloadFailed)?;
        if response.status().as_u16() != 200 {
            return Err(InstallError::DownloadFailed);
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(name))?;
        let n = std::io::copy(
            &mut response.body_mut().as_reader().take(cap + 1),
            &mut file,
        )
        .map_err(|_| InstallError::DownloadFailed)?;
        if n == 0 || n > cap {
            return Err(InstallError::DownloadFailed);
        }
        file.flush()?;
    }
    Ok(())
}
