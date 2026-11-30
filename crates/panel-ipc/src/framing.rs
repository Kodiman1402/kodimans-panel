use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::FrameError;
use crate::MAX_FRAME_LEN;

/// Write one JSON document followed by `\n`.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut buf = serde_json::to_vec(value)?;
    if buf.len() >= MAX_FRAME_LEN {
        return Err(FrameError::TooLarge);
    }
    buf.push(b'\n');
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one JSON document. `Ok(None)` means the peer closed the connection.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
where
    R: AsyncBufRead + Unpin,
    T: DeserializeOwned,
{
    let mut buf = Vec::new();
    let read = reader.read_until(b'\n', &mut buf).await?;
    if read == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge);
    }

    while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        buf.pop();
    }

    Ok(Some(serde_json::from_slice(&buf)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Request, Response};
    use tokio::io::BufReader;

    #[tokio::test]
    async fn roundtrip_over_duplex() {
        let (mut a, b) = tokio::io::duplex(4096);
        let mut reader = BufReader::new(b);

        write_frame(&mut a, &Request::Ping).await.unwrap();
        let frame: Request = read_frame(&mut reader).await.unwrap().unwrap();
        assert_eq!(frame, Request::Ping);
    }

    #[tokio::test]
    async fn frames_are_newline_delimited() {
        let (mut a, b) = tokio::io::duplex(4096);
        let mut reader = BufReader::new(b);

        write_frame(&mut a, &Request::Ping).await.unwrap();
        write_frame(&mut a, &Request::NginxTest).await.unwrap();
        drop(a);

        let first: Request = read_frame(&mut reader).await.unwrap().unwrap();
        let second: Request = read_frame(&mut reader).await.unwrap().unwrap();
        let eof: Option<Request> = read_frame(&mut reader).await.unwrap();

        assert_eq!(first, Request::Ping);
        assert_eq!(second, Request::NginxTest);
        assert!(eof.is_none());
    }

    #[tokio::test]
    async fn rejects_oversized_frames() {
        let payload = serde_json::json!({ "method": "ping", "pad": "x".repeat(MAX_FRAME_LEN) });
        let (mut a, _b) = tokio::io::duplex(MAX_FRAME_LEN * 2 + 64);

        let err = write_frame(&mut a, &payload).await.unwrap_err();
        assert!(matches!(err, FrameError::TooLarge));
    }

    #[tokio::test]
    async fn rejects_malformed_json() {
        let (mut a, b) = tokio::io::duplex(256);
        a.write_all(b"{not json}\n").await.unwrap();
        drop(a);
        let mut reader = BufReader::new(b);

        let err = read_frame::<_, Request>(&mut reader).await.unwrap_err();
        assert!(matches!(err, FrameError::Json(_)));
    }

    #[tokio::test]
    async fn tolerates_crlf_line_endings() {
        let (mut a, b) = tokio::io::duplex(256);
        a.write_all(b"{\"status\":\"ok\"}\r\n").await.unwrap();
        drop(a);
        let mut reader = BufReader::new(b);

        let resp: Response = read_frame(&mut reader).await.unwrap().unwrap();
        assert_eq!(resp, Response::Ok);
    }
}
