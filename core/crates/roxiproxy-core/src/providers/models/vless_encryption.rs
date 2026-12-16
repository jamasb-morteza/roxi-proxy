use crate::providers::errors::ProviderError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

/// Validate the Xray client-side VLESS Encryption value before it reaches
/// Xray's configuration parser. Xray versions have panicked on missing keys.
pub fn validate_vless_encryption(value: &str) -> Result<(), ProviderError> {
    if value.is_empty() || value.len() > 16 * 1024 || !value.is_ascii() {
        return Err(ProviderError::InvalidField("vless_encryption"));
    }
    let parts: Vec<_> = value.split('.').collect();
    if parts.len() < 4
        || parts[0] != "mlkem768x25519plus"
        || !matches!(parts[1], "native" | "xorpub" | "random")
        || !matches!(parts[2], "0rtt" | "1rtt")
    {
        return Err(ProviderError::InvalidField("vless_encryption"));
    }

    let first_key = parts[3..].iter().position(|part| part.len() >= 20);
    let Some(first_key) = first_key else {
        return Err(ProviderError::InvalidField("vless_encryption"));
    };
    let padding = &parts[3..3 + first_key];
    if !padding.is_empty() {
        if padding.len() % 2 == 0 {
            return Err(ProviderError::InvalidField("vless_encryption"));
        }
        for (index, block) in padding.iter().enumerate() {
            let mut numbers = block.split('-').map(str::parse::<u32>);
            let (Some(Ok(probability)), Some(Ok(minimum)), Some(Ok(maximum)), None) = (
                numbers.next(),
                numbers.next(),
                numbers.next(),
                numbers.next(),
            ) else {
                return Err(ProviderError::InvalidField("vless_encryption"));
            };
            if probability > 100
                || minimum > maximum
                || maximum > 65_535
                || (index == 0 && (probability != 100 || minimum == 0))
            {
                return Err(ProviderError::InvalidField("vless_encryption"));
            }
        }
    }

    for key in &parts[3 + first_key..] {
        let decoded = URL_SAFE_NO_PAD
            .decode(key)
            .map_err(|_| ProviderError::InvalidField("vless_encryption"))?;
        if !matches!(decoded.len(), 32 | 1184) {
            return Err(ProviderError::InvalidField("vless_encryption"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_key_and_padding_shape_without_accepting_missing_key_segments() {
        let key = URL_SAFE_NO_PAD.encode([7u8; 1184]);
        assert!(
            validate_vless_encryption(&format!("mlkem768x25519plus.native.1rtt.{key}")).is_ok()
        );
        assert!(
            validate_vless_encryption(&format!(
                "mlkem768x25519plus.xorpub.0rtt.100-111-1111.75-0-111.50-0-3333.{key}"
            ))
            .is_ok()
        );
        for value in [
            "mlkem768x25519plus.native.0rtt.",
            "mlkem768x25519plus.native.0rtt.%%%",
            "mlkem768x25519plus.native.1rtt.50-111-1111.QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI",
        ] {
            assert!(validate_vless_encryption(value).is_err());
        }
    }
}
