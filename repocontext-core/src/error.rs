use std::path::PathBuf;

/// Stable error codes for programmatic handling across CLI and MCP.
/// These codes must not change between versions without a major version bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidPath,
    PathOutsideRoot,
    SymlinkNotAllowed,
    InvalidArgument,
    InvalidRemote,
    GitError,
    IoError,
    ConfigError,
    LimitExceeded,
    ProcessingError,
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath => write!(f, "E001"),
            Self::PathOutsideRoot => write!(f, "E002"),
            Self::SymlinkNotAllowed => write!(f, "E003"),
            Self::InvalidArgument => write!(f, "E004"),
            Self::InvalidRemote => write!(f, "E005"),
            Self::GitError => write!(f, "E006"),
            Self::IoError => write!(f, "E007"),
            Self::ConfigError => write!(f, "E008"),
            Self::LimitExceeded => write!(f, "E009"),
            Self::ProcessingError => write!(f, "E010"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid path: {0}")]
    InvalidPath(PathBuf),
    #[error("path is outside allowed roots: {0}")]
    PathOutsideRoot(PathBuf),
    #[error("following symlinks is not allowed: {0}")]
    SymlinkNotAllowed(PathBuf),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("remote origin not allowed: {0}")]
    InvalidRemote(String),
    #[error("git failed: {0}")]
    Git(String),
    #[error("failed to read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("failed to process content: {0}")]
    Processing(String),
}

impl Error {
    /// Returns the stable error code for this error variant.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidPath(_) => ErrorCode::InvalidPath,
            Self::PathOutsideRoot(_) => ErrorCode::PathOutsideRoot,
            Self::SymlinkNotAllowed(_) => ErrorCode::SymlinkNotAllowed,
            Self::InvalidArgument(_) => ErrorCode::InvalidArgument,
            Self::InvalidRemote(_) => ErrorCode::InvalidRemote,
            Self::Git(_) => ErrorCode::GitError,
            Self::Io { .. } => ErrorCode::IoError,
            Self::Config(_) => ErrorCode::ConfigError,
            Self::LimitExceeded(_) => ErrorCode::LimitExceeded,
            Self::Processing(_) => ErrorCode::ProcessingError,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io_error(path: impl Into<PathBuf>, source: std::io::Error) -> Error {
    Error::Io {
        path: path.into(),
        source,
    }
}

impl From<ort::Error> for Error {
    fn from(e: ort::Error) -> Self {
        Error::Processing(format!("ONNX Runtime error: {e}"))
    }
}
