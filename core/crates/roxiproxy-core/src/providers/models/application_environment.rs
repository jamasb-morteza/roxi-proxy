use crate::providers::errors::ProviderError;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};
use zeroize::Zeroizing;

pub const MAX_ENV_VAR_NAME: usize = 128;
pub const MAX_ENV_VALUE_BYTES: usize = 16_384;
pub const MAX_APP_ENV_OVERRIDES: usize = 64;
pub const MAX_NO_PROXY_BYTES: usize = 2048;

pub const WATCHED_RUNTIME_VARS: &[&str] = &[
    "CODEX_CLI_PATH",
    "NODE_OPTIONS",
    "ELECTRON_RUN_AS_NODE",
    "LD_PRELOAD",
    "QT_PLUGIN_PATH",
    "PYTHONPATH",
];

pub const PROXY_ADAPTER_VARS: &[&str] = &[
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "SOCKS_PROXY",
];

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnvVarName(String);

impl EnvVarName {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        let bytes = value.as_bytes();
        let Some((&first, rest)) = bytes.split_first() else {
            return Err(ProviderError::InvalidField("env_var_name"));
        };
        if value.len() > MAX_ENV_VAR_NAME
            || !(first.is_ascii_alphabetic() || first == b'_')
            || rest
                .iter()
                .any(|&b| !(b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err(ProviderError::InvalidField("env_var_name"));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_proxy_adapter_var(&self) -> bool {
        let upper = self.0.to_ascii_uppercase();
        PROXY_ADAPTER_VARS.contains(&upper.as_str())
    }

    pub fn is_watched_runtime_var(&self) -> bool {
        WATCHED_RUNTIME_VARS.contains(&self.0.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvOperationKind {
    Inherit,
    Set,
    Unset,
}

impl EnvOperationKind {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        match value {
            "inherit" => Ok(Self::Inherit),
            "set" => Ok(Self::Set),
            "unset" => Ok(Self::Unset),
            _ => Err(ProviderError::InvalidField("env_operation")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Set => "set",
            Self::Unset => "unset",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum EnvOperation {
    Inherit,
    Set(Zeroizing<String>),
    Unset,
}

impl fmt::Debug for EnvOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inherit => f.write_str("Inherit"),
            Self::Set(_) => f.write_str("Set([REDACTED])"),
            Self::Unset => f.write_str("Unset"),
        }
    }
}

pub fn validate_env_value(value: &str) -> Result<(), ProviderError> {
    if value.len() > MAX_ENV_VALUE_BYTES || value.as_bytes().contains(&0) {
        return Err(ProviderError::InvalidField("env_var_value"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedAppEnvOverride {
    pub variable: EnvVarName,
    pub operation: EnvOperationKind,
    pub has_value: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedAppEnvOverride {
    pub variable: EnvVarName,
    pub operation: EnvOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyOverlayScheme {
    Http,
    Socks5h,
    Direct,
}

impl ProxyOverlayScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5h => "socks5h",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyOverlaySpec {
    pub scheme: ProxyOverlayScheme,
    pub loopback_port: Option<u16>,
    pub no_proxy: Option<String>,
    pub apply_chromium_flags: bool,
    pub disable_quic: bool,
    pub explicit_direct_flag: bool,
}

impl ProxyOverlaySpec {
    pub fn validate(&self) -> Result<(), ProviderError> {
        match self.scheme {
            ProxyOverlayScheme::Http | ProxyOverlayScheme::Socks5h => {
                if self.loopback_port.is_none_or(|p| p == 0)
                    || self.explicit_direct_flag
                    || (self.disable_quic && !self.apply_chromium_flags)
                {
                    return Err(ProviderError::InvalidField("proxy_overlay"));
                }
            }
            ProxyOverlayScheme::Direct => {
                if self.loopback_port.is_some()
                    || self.no_proxy.is_some()
                    || self.disable_quic
                    || (self.explicit_direct_flag && !self.apply_chromium_flags)
                {
                    return Err(ProviderError::InvalidField("proxy_overlay"));
                }
            }
        }
        if let Some(no_proxy) = &self.no_proxy
            && (no_proxy.is_empty()
                || no_proxy.len() > MAX_NO_PROXY_BYTES
                || no_proxy
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '@' || c == '\0'))
        {
            return Err(ProviderError::InvalidField("no_proxy"));
        }
        Ok(())
    }
}

/// In-memory assembled launch environment for a single isolated child execution.
/// Never serialized or printed with raw variable values.
#[derive(Clone, PartialEq, Eq)]
pub struct AssembledLaunchEnvironment {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
    pub(crate) env: BTreeMap<String, String>,
}

impl AssembledLaunchEnvironment {
    pub fn program(&self) -> &str {
        &self.program
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }
}

impl fmt::Debug for AssembledLaunchEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssembledLaunchEnvironment")
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("env_len", &self.env.len())
            .finish()
    }
}
