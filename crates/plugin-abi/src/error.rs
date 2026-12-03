use thiserror::Error;

/// Structured errors shared by the host-side ABI contracts.
///
/// The ABI deliberately has no credential-bearing error variant. Drivers must
/// redact provider messages before converting them into this type.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AbiError {
    #[error("invalid argument `{field}`: {message}")]
    InvalidArgument {
        field: &'static str,
        message: String,
    },
    #[error("capability `{0}` is not available")]
    UnsupportedCapability(String),
    #[error("resource limit `{limit}` exceeded (observed {observed})")]
    ResourceLimit { limit: &'static str, observed: u64 },
    #[error("operation cancelled")]
    Cancelled,
    #[error("remote outcome is unknown; reconciliation is required before retry")]
    UnknownOutcome,
    #[error("raw credentials are outside this ABI")]
    CredentialAccessDenied,
    #[error("permission denied for profile `{0}`")]
    PermissionDenied(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("transport failure: {0}")]
    Transport(String),
    #[error("protocol failure: {0}")]
    Protocol(String),
}

impl AbiError {
    pub fn invalid(field: &'static str, message: impl Into<String>) -> Self {
        Self::InvalidArgument {
            field,
            message: message.into(),
        }
    }
}
