use crate::providers::{dto::MAX_SUBSCRIPTION_IMPORT_BYTES, errors::ProviderError};
use std::{io::Read, ops::Deref, time::Duration};
use url::{Host, Url};
use zeroize::Zeroizing;

/// Reads either an explicitly supplied HTTPS subscription URL or inline share
/// links/base64. URL credentials are rejected and URL text is never included
/// in errors or logs.
pub(crate) fn read_subscription_source(source: &str) -> Result<Vec<u8>, ProviderError> {
    let trimmed = source.trim();
    if source.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("subscription_size"));
    }
    if trimmed.starts_with("http://") {
        return Err(ProviderError::InvalidField("subscription_url"));
    }
    if trimmed.starts_with("https://") {
        return download_subscription(trimmed);
    }
    if source.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("subscription_size"));
    }
    Ok(source.as_bytes().to_vec())
}

fn download_subscription(source: &str) -> Result<Vec<u8>, ProviderError> {
    let url = SensitiveUrl(
        Url::parse(source).map_err(|_| ProviderError::InvalidField("subscription_url"))?,
    );
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host().is_some_and(is_private_literal)
    {
        return Err(ProviderError::InvalidField("subscription_url"));
    }

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        // Do not let a user-supplied URL redirect the Core to a local service.
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into();
    let mut response = agent
        .get(url.as_str())
        .call()
        .map_err(|_| ProviderError::InvalidField("subscription_fetch"))?;
    if response.status().as_u16() != 200
        || response
            .body()
            .content_length()
            .is_some_and(|length| length == 0 || length > MAX_SUBSCRIPTION_IMPORT_BYTES as u64)
    {
        return Err(ProviderError::InvalidField("subscription_fetch"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    response
        .body_mut()
        .as_reader()
        .take(MAX_SUBSCRIPTION_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ProviderError::InvalidField("subscription_fetch"))?;
    if bytes.is_empty() || bytes.len() > MAX_SUBSCRIPTION_IMPORT_BYTES {
        return Err(ProviderError::InvalidField("subscription_size"));
    }
    Ok(std::mem::take(&mut *bytes))
}

struct SensitiveUrl(Url);
impl Deref for SensitiveUrl {
    type Target = Url;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for SensitiveUrl {
    fn drop(&mut self) {
        let _ = self.0.set_username("");
        let _ = self.0.set_password(None);
        self.0.set_path("/");
        self.0.set_query(None);
        self.0.set_fragment(None);
        // Best-effort removal of URL token copies before the parsed URL is dropped.
    }
}

fn is_private_literal(host: Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.');
            domain == "localhost"
                || domain.ends_with(".localhost")
                || domain.ends_with(".local")
                || domain.ends_with(".internal")
        }
        Host::Ipv4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_broadcast()
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_documentation()
                || address.octets()[0] == 0
                || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1]))
                || (address.octets()[0] == 198 && matches!(address.octets()[1], 18 | 19 | 51))
                || (address.octets()[0] == 203 && address.octets()[1] == 0)
        }
        Host::Ipv6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || matches!(address.to_ipv4_mapped(), Some(v4) if is_private_literal(Host::Ipv4(v4)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_url_policy_rejects_plaintext_auth_and_private_literals() {
        for value in [
            "http://example.test/sub",
            "https://user:pass@example.test/sub",
            "https://127.0.0.1/sub",
            "https://[::1]/sub",
            "https://localhost/sub",
            "https://service.localhost/sub",
        ] {
            assert!(download_subscription(value).is_err());
        }
        assert!(download_subscription("https://example.test/sub#fragment").is_err());
    }
}
