//! Base64 transport for binary payloads.
//!
//! A ZIP archive is far larger than [`crate::MAX_FRAME_LEN`], so it travels in
//! chunks: the web layer reads the multipart body, encodes each chunk and the
//! daemon decodes it while writing to its staging file. Base64 costs 33 % more
//! bytes on the wire but keeps the protocol plain UTF-8 JSON with no additional
//! framing.
//!
//! The same encoding carries a binary file out of the daemon
//! ([`crate::Request::SiteFileChunk`]): a downloaded image is not text, and JSON has
//! no byte strings.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::protocol::RpcError;

/// Encode arbitrary bytes as one base64 string.
pub fn encode_bytes(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decode base64 that a client sent.
///
/// A malformed value is a client bug or an attempt to smuggle bytes past the
/// JSON layer; both become a structured error instead of a panic.
pub fn decode_bytes(data: &str) -> Result<Vec<u8>, RpcError> {
    STANDARD
        .decode(data)
        .map_err(|err| RpcError::invalid(format!("payload is not valid base64: {err}")))
}

/// Encode one chunk for [`crate::Request::DeployChunk`].
pub fn encode_upload_chunk(bytes: &[u8]) -> String {
    encode_bytes(bytes)
}

/// Decode one chunk of [`crate::Request::DeployChunk`].
pub fn decode_upload_chunk(data: &str) -> Result<Vec<u8>, RpcError> {
    decode_bytes(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_binary_data() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        let encoded = encode_upload_chunk(&bytes);
        assert!(encoded.is_ascii());
        assert_eq!(decode_upload_chunk(&encoded).unwrap(), bytes);
    }

    #[test]
    fn empty_chunks_are_allowed() {
        assert_eq!(decode_upload_chunk("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn rejects_malformed_base64() {
        let err = decode_upload_chunk("nicht base64!").unwrap_err();
        assert_eq!(err.code, "invalid_request");
    }
}
