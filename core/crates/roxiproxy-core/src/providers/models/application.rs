use super::ProfileId;
use crate::providers::errors::ProviderError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApplicationId(String);
impl ApplicationId {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        if value.is_empty()
            || value.len() > 512
            || value.chars().any(|c| {
                !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | ':' | '/'))
            })
            || value.contains("..")
            || value.starts_with('/')
        {
            return Err(ProviderError::InvalidField("application_id"));
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApplicationGroupId(String);
impl ApplicationGroupId {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProviderError::InvalidField("application_group_id"));
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationMode {
    Direct,
    Automatic,
    ApplicationProxy,
    NetworkProxy,
    WholeDevice,
}
impl ApplicationMode {
    pub fn parse(v: &str) -> Result<Self, ProviderError> {
        match v {
            "direct" => Ok(Self::Direct),
            "automatic" => Ok(Self::Automatic),
            "application_proxy" => Ok(Self::ApplicationProxy),
            "network_proxy" => Ok(Self::NetworkProxy),
            "whole_device" => Ok(Self::WholeDevice),
            _ => Err(ProviderError::InvalidField("application_mode")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Automatic => "automatic",
            Self::ApplicationProxy => "application_proxy",
            Self::NetworkProxy => "network_proxy",
            Self::WholeDevice => "whole_device",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationCompatibility {
    Auto,
    Standard,
    Electron,
}
impl ApplicationCompatibility {
    pub fn parse(v: &str) -> Result<Self, ProviderError> {
        match v {
            "auto" => Ok(Self::Auto),
            "standard" => Ok(Self::Standard),
            "electron" => Ok(Self::Electron),
            _ => Err(ProviderError::InvalidField("application_compatibility")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Standard => "standard",
            Self::Electron => "electron",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationRuntime {
    Electron,
    Tauri,
    Wails,
    Neutralinojs,
    Nwjs,
    Cef,
    WebView,
    Pwa,
    Native,
    Unknown,
}
impl ApplicationRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Electron => "electron",
            Self::Tauri => "tauri",
            Self::Wails => "wails",
            Self::Neutralinojs => "neutralinojs",
            Self::Nwjs => "nwjs",
            Self::Cef => "cef",
            Self::WebView => "webview",
            Self::Pwa => "pwa",
            Self::Native => "native",
            Self::Unknown => "unknown",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeConfidence {
    High,
    Medium,
    Low,
    Unknown,
}
impl RuntimeConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationGroup {
    pub id: ApplicationGroupId,
    pub revision: u64,
    pub label: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationPolicy {
    pub profile_id: Option<ProfileId>,
    pub profile_revision: Option<u64>,
    pub mode: ApplicationMode,
    pub compatibility: ApplicationCompatibility,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedApplication {
    pub id: ApplicationId,
    pub revision: u64,
    pub label_override: Option<String>,
    pub group_id: Option<ApplicationGroupId>,
    pub policy: Option<ApplicationPolicy>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedApplicationGroupPolicy {
    pub group_id: ApplicationGroupId,
    pub revision: u64,
    pub policy: ApplicationPolicy,
}
pub const MAX_APPLICATIONS: usize = 4096;
pub const MAX_APPLICATION_GROUPS: u32 = 1024;
pub const MAX_APPLICATION_GROUP_LABEL: usize = 160;
