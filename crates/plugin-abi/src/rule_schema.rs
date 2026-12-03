use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::abi_traits::Capability;
use crate::bridge_dto::BuildProfile;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("rule schema version {0} is not supported")]
    UnsupportedSchemaVersion(u32),
    #[error("invalid rule package: {0}")]
    InvalidManifest(String),
    #[error("invalid rule package JSON: {0}")]
    InvalidJson(String),
    #[error("unknown checker ID `{0}`")]
    UnknownChecker(String),
    #[error("unknown action ID `{0}`")]
    UnknownAction(String),
    #[error("unknown parameter `{parameter}` for rule `{rule}`")]
    UnknownParameter { rule: String, parameter: String },
    #[error("parameter `{parameter}` for rule `{rule}` has the wrong type")]
    ParameterTypeMismatch { rule: String, parameter: String },
    #[error("required parameter `{parameter}` is missing for rule `{rule}`")]
    MissingParameter { rule: String, parameter: String },
    #[error("parameter `{parameter}` for rule `{rule}` is outside its allowed range")]
    ParameterOutOfRange { rule: String, parameter: String },
    #[error("rule `{0}` requires capability `{1:?}`, which is excluded from this profile")]
    CapabilityExcluded(String, Capability),
    #[error("rule `{0}` is not allowed for profile `{1:?}`")]
    ProfileExcluded(String, BuildProfile),
    #[error("rule package content SHA-256 does not match")]
    HashMismatch,
    #[error("rule package version must be greater than {previous}")]
    RollbackVersion { previous: u64 },
    #[error("rule package update changed protected identity field `{field}`")]
    UpdateIdentityMismatch { field: &'static str },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(64);
        for byte in bytes {
            output.push(HEX[usize::from(byte >> 4)] as char);
            output.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        Self(output)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_bytes(&self) -> Result<[u8; 32], RuleError> {
        if self.0.len() != 64 || !self.0.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RuleError::InvalidManifest(
                "content-sha256 must contain exactly 64 hexadecimal characters".into(),
            ));
        }
        let mut output = [0_u8; 32];
        for (index, byte) in output.iter_mut().enumerate() {
            let offset = index * 2;
            let high = hex_digit(self.0.as_bytes()[offset]);
            let low = hex_digit(self.0.as_bytes()[offset + 1]);
            *byte = (high << 4) | low;
        }
        Ok(output)
    }
}

fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ClientVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ClientVersionRange {
    pub minimum: ClientVersion,
    pub maximum: ClientVersion,
}

impl ClientVersionRange {
    pub fn validate(&self) -> Result<(), RuleError> {
        if self.minimum > self.maximum {
            return Err(RuleError::InvalidManifest(
                "client-versions minimum exceeds maximum".into(),
            ));
        }
        Ok(())
    }

    pub fn supports(&self, version: ClientVersion) -> bool {
        version >= self.minimum && version <= self.maximum
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ResourceQuota {
    pub timeout_ms: u64,
    pub max_return_bytes: u64,
    pub regex_steps_limit: u64,
}

impl ResourceQuota {
    pub const MAX_TIMEOUT_MS: u64 = 300_000;
    pub const MAX_RETURN_BYTES: u64 = 64 * 1024 * 1024;
    pub const MAX_REGEX_STEPS: u64 = 1_000_000;

    pub fn validate(&self) -> Result<(), RuleError> {
        if self.timeout_ms == 0 || self.timeout_ms > Self::MAX_TIMEOUT_MS {
            return Err(RuleError::InvalidManifest(
                "timeout-ms is outside the supported safety range".into(),
            ));
        }
        if self.max_return_bytes == 0 || self.max_return_bytes > Self::MAX_RETURN_BYTES {
            return Err(RuleError::InvalidManifest(
                "max-return-bytes is outside the supported safety range".into(),
            ));
        }
        if self.regex_steps_limit == 0 || self.regex_steps_limit > Self::MAX_REGEX_STEPS {
            return Err(RuleError::InvalidManifest(
                "regex-steps-limit is outside the supported safety range".into(),
            ));
        }
        Ok(())
    }
}

pub const MAX_TEXT_LIST_ITEMS: usize = 1024;
pub const MAX_TEXT_LIST_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleParameterType {
    Boolean,
    Integer,
    Text,
    TextList,
}

/// Closed parameter value set. Values are data for a registered checker or
/// action; the ABI has no executable parameter variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    deny_unknown_fields,
    rename_all = "kebab-case"
)]
pub enum RuleParameter {
    Boolean(bool),
    Integer(i64),
    Text(String),
    TextList(Vec<String>),
}

impl RuleParameter {
    pub fn parameter_type(&self) -> RuleParameterType {
        match self {
            Self::Boolean(_) => RuleParameterType::Boolean,
            Self::Integer(_) => RuleParameterType::Integer,
            Self::Text(_) => RuleParameterType::Text,
            Self::TextList(_) => RuleParameterType::TextList,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ParameterSpec {
    pub value_type: RuleParameterType,
    pub minimum: Option<i64>,
    pub maximum: Option<i64>,
    pub max_text_bytes: Option<u32>,
    pub allowed_values: Option<BTreeSet<String>>,
}

impl ParameterSpec {
    pub fn boolean() -> Self {
        Self {
            value_type: RuleParameterType::Boolean,
            minimum: None,
            maximum: None,
            max_text_bytes: None,
            allowed_values: None,
        }
    }

    pub fn integer(minimum: i64, maximum: i64) -> Self {
        Self {
            value_type: RuleParameterType::Integer,
            minimum: Some(minimum),
            maximum: Some(maximum),
            max_text_bytes: None,
            allowed_values: None,
        }
    }

    pub fn text(max_text_bytes: u32) -> Self {
        Self {
            value_type: RuleParameterType::Text,
            minimum: None,
            maximum: None,
            max_text_bytes: Some(max_text_bytes),
            allowed_values: None,
        }
    }

    pub fn text_list(max_text_bytes: u32) -> Self {
        Self {
            value_type: RuleParameterType::TextList,
            minimum: None,
            maximum: None,
            max_text_bytes: Some(max_text_bytes),
            allowed_values: None,
        }
    }

    pub fn with_allowed_values(mut self, values: impl IntoIterator<Item = String>) -> Self {
        self.allowed_values = Some(values.into_iter().collect());
        self
    }

    pub fn validate(&self) -> Result<(), RuleError> {
        if let (Some(minimum), Some(maximum)) = (self.minimum, self.maximum)
            && minimum > maximum
        {
            return Err(RuleError::InvalidManifest(
                "parameter minimum exceeds maximum".into(),
            ));
        }
        if self.value_type != RuleParameterType::Text
            && self.value_type != RuleParameterType::TextList
            && (self.max_text_bytes.is_some() || self.allowed_values.is_some())
        {
            return Err(RuleError::InvalidManifest(
                "text constraints used for a non-text parameter".into(),
            ));
        }
        Ok(())
    }

    pub fn accepts(&self, value: &RuleParameter) -> bool {
        if value.parameter_type() != self.value_type {
            return false;
        }
        match value {
            RuleParameter::Integer(value) => {
                self.minimum.is_none_or(|minimum| *value >= minimum)
                    && self.maximum.is_none_or(|maximum| *value <= maximum)
            }
            RuleParameter::Text(value) => {
                self.max_text_bytes
                    .is_none_or(|maximum| value.len() <= maximum as usize)
                    && self
                        .allowed_values
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(value))
            }
            RuleParameter::TextList(values) => {
                let total_bytes = values
                    .iter()
                    .try_fold(0_usize, |total, value| total.checked_add(value.len()));
                if values.len() > MAX_TEXT_LIST_ITEMS
                    || !total_bytes.is_some_and(|total| total <= MAX_TEXT_LIST_BYTES)
                {
                    return false;
                }
                values.iter().all(|value| {
                    self.max_text_bytes
                        .is_none_or(|maximum| value.len() <= maximum as usize)
                        && self
                            .allowed_values
                            .as_ref()
                            .is_none_or(|allowed| allowed.contains(value))
                })
            }
            RuleParameter::Boolean(_) => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct CheckerSpec {
    pub id: String,
    pub parameters: BTreeMap<String, ParameterSpec>,
    pub required_capabilities: BTreeSet<Capability>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ActionSpec {
    pub id: String,
    pub parameters: BTreeMap<String, ParameterSpec>,
    pub required_capabilities: BTreeSet<Capability>,
    pub allowed_profiles: BTreeSet<BuildProfile>,
    pub requires_confirmation: bool,
}

/// Trusted client-side registry. Rule packages can only reference these IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleRegistry {
    checkers: BTreeMap<String, CheckerSpec>,
    actions: BTreeMap<String, ActionSpec>,
}

impl RuleRegistry {
    pub fn m0() -> Self {
        Self {
            checkers: BTreeMap::from([
                (
                    "ssh.password-authentication".into(),
                    CheckerSpec {
                        id: "ssh.password-authentication".into(),
                        parameters: BTreeMap::from([
                            ("port".into(), ParameterSpec::integer(1, 65_535)),
                            ("require-disabled".into(), ParameterSpec::boolean()),
                        ]),
                        required_capabilities: BTreeSet::from([Capability::Remote]),
                    },
                ),
                (
                    "service.exposed-port".into(),
                    CheckerSpec {
                        id: "service.exposed-port".into(),
                        parameters: BTreeMap::from([
                            ("port".into(), ParameterSpec::integer(1, 65_535)),
                            (
                                "protocol".into(),
                                ParameterSpec::text(8)
                                    .with_allowed_values(["tcp".into(), "udp".into()]),
                            ),
                            (
                                "expected".into(),
                                ParameterSpec::text(8)
                                    .with_allowed_values(["open".into(), "closed".into()]),
                            ),
                        ]),
                        required_capabilities: BTreeSet::from([Capability::Remote]),
                    },
                ),
                (
                    "file.permissions".into(),
                    CheckerSpec {
                        id: "file.permissions".into(),
                        parameters: BTreeMap::from([
                            ("path".into(), ParameterSpec::text(4096)),
                            ("maximum-mode".into(), ParameterSpec::text(8)),
                            ("follow-symlinks".into(), ParameterSpec::boolean()),
                        ]),
                        required_capabilities: BTreeSet::from([Capability::Vfs]),
                    },
                ),
            ]),
            actions: BTreeMap::from([
                (
                    "config.set".into(),
                    ActionSpec {
                        id: "config.set".into(),
                        parameters: BTreeMap::from([
                            ("path".into(), ParameterSpec::text(4096)),
                            ("value".into(), ParameterSpec::text(65_536)),
                            ("restart-required".into(), ParameterSpec::boolean()),
                        ]),
                        required_capabilities: BTreeSet::from([Capability::ConfirmedRemediation]),
                        allowed_profiles: BTreeSet::from([
                            BuildProfile::DesktopDirect,
                            BuildProfile::DesktopStore,
                            BuildProfile::MobileStore,
                        ]),
                        requires_confirmation: true,
                    },
                ),
                (
                    "config.restore-backup".into(),
                    ActionSpec {
                        id: "config.restore-backup".into(),
                        parameters: BTreeMap::from([(
                            "backup-id".into(),
                            ParameterSpec::text(128),
                        )]),
                        required_capabilities: BTreeSet::from([Capability::ConfirmedRemediation]),
                        allowed_profiles: BTreeSet::from([
                            BuildProfile::DesktopDirect,
                            BuildProfile::DesktopStore,
                            BuildProfile::MobileStore,
                        ]),
                        requires_confirmation: true,
                    },
                ),
            ]),
        }
    }

    pub fn register_checker(&mut self, spec: CheckerSpec) -> Result<(), RuleError> {
        validate_rule_id(&spec.id)?;
        for parameter in spec.parameters.values() {
            parameter.validate()?;
        }
        if self.checkers.contains_key(&spec.id) {
            return Err(RuleError::InvalidManifest(format!(
                "duplicate checker ID `{}`",
                spec.id
            )));
        }
        self.checkers.insert(spec.id.clone(), spec);
        Ok(())
    }

    pub fn register_action(&mut self, spec: ActionSpec) -> Result<(), RuleError> {
        validate_rule_id(&spec.id)?;
        for parameter in spec.parameters.values() {
            parameter.validate()?;
        }
        if !spec.requires_confirmation {
            return Err(RuleError::InvalidManifest(
                "remediation actions must require explicit confirmation".into(),
            ));
        }
        if spec.allowed_profiles.is_empty() {
            return Err(RuleError::InvalidManifest(
                "action allowed-profiles must not be empty".into(),
            ));
        }
        if self.actions.contains_key(&spec.id) {
            return Err(RuleError::InvalidManifest(format!(
                "duplicate action ID `{}`",
                spec.id
            )));
        }
        self.actions.insert(spec.id.clone(), spec);
        Ok(())
    }

    pub fn checker(&self, id: &str) -> Option<&CheckerSpec> {
        self.checkers.get(id)
    }

    pub fn action(&self, id: &str) -> Option<&ActionSpec> {
        self.actions.get(id)
    }
}

fn validate_rule_id(id: &str) -> Result<(), RuleError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(RuleError::InvalidManifest(
            "rule IDs must be 1-128 ASCII letters, digits, `-`, `_` or `.`".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RuleDefinition {
    pub id: String,
    #[serde(default)]
    pub parameters: BTreeMap<String, RuleParameter>,
}

/// Versioned, closed declaration format for `.pkp` rule packages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RulePackageManifest {
    pub schema_version: u32,
    pub package_id: String,
    pub version: u64,
    pub key_id: String,
    pub client_versions: ClientVersionRange,
    pub content_sha256: Sha256Hex,
    pub profiles: BTreeSet<BuildProfile>,
    pub resource_quota: ResourceQuota,
    pub checkers: Vec<RuleDefinition>,
    pub actions: Vec<RuleDefinition>,
}

impl RulePackageManifest {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn from_json(input: &[u8]) -> Result<Self, RuleError> {
        serde_json::from_slice(input).map_err(|error| RuleError::InvalidJson(error.to_string()))
    }

    pub fn to_json(&self) -> Result<Vec<u8>, RuleError> {
        serde_json::to_vec(self).map_err(|error| RuleError::InvalidJson(error.to_string()))
    }

    /// Hash canonical JSON content with the hash field cleared, avoiding a
    /// self-referential digest. Signature verification remains a host concern.
    pub fn compute_content_sha256(&self) -> Result<Sha256Hex, RuleError> {
        let mut content = self.clone();
        content.content_sha256 = Sha256Hex::default();
        let bytes = content.to_json()?;
        Ok(Sha256Hex::from_bytes(Sha256::digest(bytes).into()))
    }

    pub fn seal_content(&mut self) -> Result<(), RuleError> {
        self.content_sha256 = self.compute_content_sha256()?;
        Ok(())
    }

    pub fn verify_content_hash(&self) -> Result<(), RuleError> {
        self.content_sha256.as_bytes()?;
        if self.content_sha256 != self.compute_content_sha256()? {
            return Err(RuleError::HashMismatch);
        }
        Ok(())
    }

    pub fn validate_schema(&self, registry: &RuleRegistry) -> Result<(), RuleError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(RuleError::UnsupportedSchemaVersion(self.schema_version));
        }
        validate_rule_id(&self.package_id)?;
        if self.version == 0 {
            return Err(RuleError::InvalidManifest(
                "package version must be greater than zero".into(),
            ));
        }
        if self.key_id.is_empty() || self.key_id.len() > 128 {
            return Err(RuleError::InvalidManifest(
                "key-id must contain 1-128 bytes".into(),
            ));
        }
        self.client_versions.validate()?;
        self.resource_quota.validate()?;
        if self.profiles.is_empty() {
            return Err(RuleError::InvalidManifest(
                "at least one target profile is required".into(),
            ));
        }
        validate_unique_definitions(&self.checkers, "checker")?;
        validate_unique_definitions(&self.actions, "action")?;
        for checker in &self.checkers {
            let spec = registry
                .checker(&checker.id)
                .ok_or_else(|| RuleError::UnknownChecker(checker.id.clone()))?;
            validate_parameters(checker, &spec.parameters)?;
        }
        for action in &self.actions {
            let spec = registry
                .action(&action.id)
                .ok_or_else(|| RuleError::UnknownAction(action.id.clone()))?;
            validate_parameters(action, &spec.parameters)?;
        }
        self.verify_content_hash()
    }

    pub fn validate_for_profile(
        &self,
        registry: &RuleRegistry,
        profile: BuildProfile,
    ) -> Result<(), RuleError> {
        self.validate_schema(registry)?;
        if !self.profiles.contains(&profile) {
            return Err(RuleError::ProfileExcluded(self.package_id.clone(), profile));
        }
        for checker in &self.checkers {
            let spec = registry
                .checker(&checker.id)
                .ok_or_else(|| RuleError::UnknownChecker(checker.id.clone()))?;
            validate_capabilities(&checker.id, &spec.required_capabilities, profile)?;
        }
        for action in &self.actions {
            let spec = registry
                .action(&action.id)
                .ok_or_else(|| RuleError::UnknownAction(action.id.clone()))?;
            if !spec.allowed_profiles.contains(&profile) {
                return Err(RuleError::ProfileExcluded(action.id.clone(), profile));
            }
            validate_capabilities(&action.id, &spec.required_capabilities, profile)?;
        }
        Ok(())
    }

    pub fn validate_update(&self, previous: &Self) -> Result<(), RuleError> {
        if self.package_id != previous.package_id {
            return Err(RuleError::UpdateIdentityMismatch {
                field: "package-id",
            });
        }
        if self.key_id != previous.key_id {
            return Err(RuleError::UpdateIdentityMismatch { field: "key-id" });
        }
        if self.schema_version != previous.schema_version {
            return Err(RuleError::UpdateIdentityMismatch {
                field: "schema-version",
            });
        }
        self.verify_content_hash()?;
        previous.verify_content_hash()?;
        if self.version <= previous.version {
            return Err(RuleError::RollbackVersion {
                previous: previous.version,
            });
        }
        Ok(())
    }
}

fn validate_unique_definitions(
    definitions: &[RuleDefinition],
    kind: &str,
) -> Result<(), RuleError> {
    let mut ids = BTreeSet::new();
    for definition in definitions {
        validate_rule_id(&definition.id)?;
        if !ids.insert(definition.id.clone()) {
            return Err(RuleError::InvalidManifest(format!(
                "duplicate {kind} ID `{}`",
                definition.id
            )));
        }
    }
    Ok(())
}

fn validate_parameters(
    definition: &RuleDefinition,
    specs: &BTreeMap<String, ParameterSpec>,
) -> Result<(), RuleError> {
    for (name, value) in &definition.parameters {
        let spec = specs.get(name).ok_or_else(|| RuleError::UnknownParameter {
            rule: definition.id.clone(),
            parameter: name.clone(),
        })?;
        if value.parameter_type() != spec.value_type {
            return Err(RuleError::ParameterTypeMismatch {
                rule: definition.id.clone(),
                parameter: name.clone(),
            });
        }
        if !spec.accepts(value) {
            return Err(RuleError::ParameterOutOfRange {
                rule: definition.id.clone(),
                parameter: name.clone(),
            });
        }
    }
    for required in specs.keys() {
        if !definition.parameters.contains_key(required) {
            return Err(RuleError::MissingParameter {
                rule: definition.id.clone(),
                parameter: required.clone(),
            });
        }
    }
    Ok(())
}

fn validate_capabilities(
    rule_id: &str,
    required: &BTreeSet<Capability>,
    profile: BuildProfile,
) -> Result<(), RuleError> {
    for capability in required {
        if !crate::bridge_dto::ProfileCapabilityMatrix::allows(profile, *capability) {
            return Err(RuleError::CapabilityExcluded(
                rule_id.to_owned(),
                *capability,
            ));
        }
    }
    Ok(())
}
