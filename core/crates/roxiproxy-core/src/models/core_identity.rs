use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreIdentity {
    pub product: String,
    pub version: String,
}

impl CoreIdentity {
    pub fn current() -> Self {
        Self {
            product: crate::PRODUCT_NAME.into(),
            version: crate::CORE_VERSION.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_uses_workspace_version() {
        let identity = CoreIdentity::current();
        assert_eq!(identity.product, "RoxiProxy");
        assert_eq!(identity.version, env!("CARGO_PKG_VERSION"));
    }
}
