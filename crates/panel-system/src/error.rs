use std::path::PathBuf;

/// Errors from the privileged system adapters.
#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error("i/o error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("configuration error: {0}")]
    Config(String),

    #[error("nginx binary `{0}` is not executable")]
    NginxMissing(String),

    #[error("nginx configuration test failed: {0}")]
    NginxTest(String),

    #[error("nginx reload failed: {0}")]
    NginxReload(String),

    #[error("command `{cmd}` failed: {stderr}")]
    Command { cmd: String, stderr: String },

    #[error("validation failed: {0}")]
    Validation(#[from] panel_core::ValidationError),

    /// A user-supplied value that is not acceptable, with a message meant for
    /// the person who typed it (German, actionable). Mapped to the `validation`
    /// error code, like [`SystemError::Validation`].
    #[error("{0}")]
    Invalid(String),

    #[error("{0}")]
    Other(String),
}

impl SystemError {
    /// Attach the failing path to an io error, so logs point at the file.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, SystemError>;
