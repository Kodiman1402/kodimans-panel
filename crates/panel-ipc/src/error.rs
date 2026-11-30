use std::io;

/// Errors that can occur while reading or writing a single frame.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("transport i/o error: {0}")]
    Io(#[from] io::Error),

    #[error("frame exceeds the maximum size of 1048576 bytes")]
    TooLarge,

    #[error("invalid JSON frame: {0}")]
    Json(#[from] serde_json::Error),
}
