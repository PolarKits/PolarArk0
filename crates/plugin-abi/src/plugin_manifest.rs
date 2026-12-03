use serde::{Deserialize, Serialize};

use crate::error::AbiError;

pub const DRAFT_PLUGIN_WORLD: &str = "polarark:plugin/polarark-plugin@0.0.1-draft";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginPermission {
    ReadPluginMetadata,
    TransformBytes,
}

/// Minimal host-side view of `plugin.manifest.toml`. Unknown fields are
/// rejected, and the permission list is empty by default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PluginManifest {
    pub schema_version: u32,
    pub plugin_id: String,
    pub version: String,
    pub world: String,
    pub entrypoint: String,
    #[serde(default)]
    pub permissions: Vec<PluginPermission>,
    pub resources: PluginResources,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PluginResources {
    pub max_memory_mib: u32,
    pub max_fuel: u64,
    pub max_input_bytes: u32,
    pub max_output_bytes: u32,
    pub timeout_ms: u64,
}

impl PluginManifest {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn from_toml(input: &str) -> Result<Self, AbiError> {
        toml::from_str(input)
            .map_err(|error| AbiError::invalid("plugin-manifest", error.to_string()))
    }

    pub fn validate(&self) -> Result<(), AbiError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(AbiError::invalid(
                "schema-version",
                "unsupported plugin manifest version",
            ));
        }
        if self.plugin_id.is_empty()
            || self.plugin_id.len() > 128
            || !self
                .plugin_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AbiError::invalid(
                "plugin-id",
                "expected 1-128 ASCII letters, digits, `-`, `_` or `.`",
            ));
        }
        if !valid_dotted_version(&self.version) {
            return Err(AbiError::invalid(
                "version",
                "expected a numeric dotted version such as 0.1.0",
            ));
        }
        if self.world != DRAFT_PLUGIN_WORLD {
            return Err(AbiError::invalid(
                "world",
                "only the M0 draft world is accepted",
            ));
        }
        if !valid_wasm_entrypoint(&self.entrypoint) {
            return Err(AbiError::invalid(
                "entrypoint",
                "expected a safe ASCII `.wasm` file name without traversal or reserved names",
            ));
        }
        self.resources.validate()?;
        Ok(())
    }
}

impl PluginResources {
    pub fn validate(self) -> Result<(), AbiError> {
        if self.max_memory_mib == 0 || self.max_memory_mib > 256 {
            return Err(AbiError::invalid(
                "max-memory-mib",
                "must be between 1 and 256",
            ));
        }
        if self.max_fuel == 0 || self.max_fuel > 100_000_000 {
            return Err(AbiError::invalid(
                "max-fuel",
                "must be between 1 and 100000000",
            ));
        }
        if self.max_input_bytes == 0
            || self.max_input_bytes > 16 * 1024 * 1024
            || self.max_output_bytes == 0
            || self.max_output_bytes > 16 * 1024 * 1024
        {
            return Err(AbiError::invalid(
                "max-input-output-bytes",
                "must be between 1 byte and 16 MiB",
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > 30_000 {
            return Err(AbiError::invalid(
                "timeout-ms",
                "must be between 1 and 30000",
            ));
        }
        Ok(())
    }
}

fn valid_wasm_entrypoint(entrypoint: &str) -> bool {
    if entrypoint.len() > 128
        || !entrypoint.ends_with(".wasm")
        || entrypoint.starts_with('.')
        || !entrypoint
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return false;
    }
    let stem = &entrypoint[..entrypoint.len() - ".wasm".len()];
    if stem.is_empty() || stem.starts_with('.') || stem.ends_with('.') || stem.contains("..") {
        return false;
    }
    let base = stem
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let reserved_device = matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    !reserved_device
}

fn valid_dotted_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}
