//! One error type with stable, machine-readable codes.

use std::borrow::Cow;
use std::fmt;

pub type Result<T, E = Error> = std::result::Result<T, E>;

macro_rules! error_codes {
    ($($(#[$doc:meta])* $variant:ident => $code:literal,)+) => {
        /// Why an operation failed. New codes can be added in minor releases.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ErrorCode {
            $($(#[$doc])* $variant,)+
        }

        impl ErrorCode {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The stable lowercase spelling.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code,)+ }
            }
        }
    };
}

error_codes! {
    // Parsing
    InvalidJson => "invalid_json",
    DuplicateJsonKey => "duplicate_json_key",
    IntegerOutOfRange => "integer_out_of_range",
    SchemaUnknown => "schema_unknown",
    SchemaInvalid => "schema_invalid",
    // Values
    InvalidHash => "invalid_hash",
    InvalidKey => "invalid_key",
    InvalidSignature => "invalid_signature",
    UnsupportedAlgorithm => "unsupported_algorithm",
    CompromisedAlgorithm => "compromised_algorithm",
    AlgorithmNotActive => "algorithm_not_active",
    // URIs and URLs
    InvalidScheme => "invalid_scheme",
    InvalidDomain => "invalid_domain",
    InvalidPath => "invalid_path",
    MissingHash => "missing_hash",
    UriKindMismatch => "uri_kind_mismatch",
    InvalidUrl => "invalid_url",
    InsecureUrl => "insecure_url",
    PrivateAddress => "private_address",
    // Signed documents
    SignatureInvalid => "signature_invalid",
    SigningFailed => "signing_failed",
    UriMismatch => "uri_mismatch",
    UriHashMismatch => "uri_hash_mismatch",
    DomainMismatch => "domain_mismatch",
    KeyUntrusted => "key_untrusted",
    KeyHistoryInvalid => "key_history_invalid",
    DuplicateSporeHash => "duplicate_spore_hash",
    TimestampInFuture => "timestamp_in_future",
    // Domain state
    DomainStateRollback => "domain_state_rollback",
    DomainStateEquivocation => "domain_state_equivocation",
    DomainStateJump => "domain_state_jump",
    DomainKeyRotationUnproven => "domain_key_rotation_unproven",
    // Endpoints
    EndpointMissing => "endpoint_missing",
    // Content
    FilenameInvalid => "filename_invalid",
    FilenameUnassigned => "filename_unassigned",
    FilenameNotNfc => "filename_not_nfc",
    FilenameNfcConflict => "filename_nfc_conflict",
    FilenamePortableConflict => "filename_portable_conflict",
    TreeListingUnsorted => "tree_listing_unsorted",
    TreeHashMismatch => "tree_hash_mismatch",
    TreeEntryMissing => "tree_entry_missing",
    SizeMismatch => "size_mismatch",
    BlobHashMismatch => "blob_hash_mismatch",
    // Archives
    ArchiveInvalid => "archive_invalid",
    ArchiveEntryForbidden => "archive_entry_forbidden",
    ArchiveLimitExceeded => "archive_limit_exceeded",
    Io => "io_error",
    // Transport
    HttpNetworkUnavailable => "http_network_unavailable",
    HttpRequestFailed => "http_request_failed",
    HttpNotFound => "http_not_found",
    HttpAuthenticationRequired => "http_authentication_required",
    HttpPaymentRequired => "http_payment_required",
    HttpForbidden => "http_forbidden",
    HttpRateLimited => "http_rate_limited",
    HttpStatus => "http_status",
    ResponseTooLarge => "response_too_large",
    CredentialInvalid => "credential_invalid",
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed operation: a stable [`ErrorCode`] and a message for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    code: ErrorCode,
    message: Cow<'static, str>,
    http_status: Option<u16>,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            message: message.into(),
            http_status: None,
        }
    }

    #[cfg(feature = "client")]
    pub(crate) fn with_http_status(mut self, status: u16) -> Self {
        self.http_status = Some(status);
        self
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// The HTTP status behind a transport error, if a response was received.
    pub fn http_status(&self) -> Option<u16> {
        self.http_status
    }

    /// Whether the same request may succeed later without a change.
    pub fn is_retryable(&self) -> bool {
        match self.code {
            ErrorCode::HttpRequestFailed | ErrorCode::HttpRateLimited => true,
            ErrorCode::HttpStatus => self.http_status.is_some_and(|status| status >= 500),
            _ => false,
        }
    }

    /// Prefix the message with what was being done.
    pub fn context(mut self, context: impl fmt::Display) -> Self {
        self.message = format!("{context}: {}", self.message).into();
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::new(ErrorCode::Io, error.to_string())
    }
}

/// Return early with an [`Error`] built from a code and a format string.
macro_rules! fail {
    ($code:ident, $($message:tt)+) => {
        return Err($crate::error::Error::new($crate::error::ErrorCode::$code, format!($($message)+)))
    };
}
/// Build an [`Error`] from a code and a format string.
macro_rules! error {
    ($code:ident, $($message:tt)+) => {
        $crate::error::Error::new($crate::error::ErrorCode::$code, format!($($message)+))
    };
}
pub(crate) use {error, fail};
