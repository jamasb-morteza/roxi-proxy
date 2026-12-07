use super::credentials::{Password, basic};
use crate::providers::{errors::ProviderError, models::Destination};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub(crate) const MAX_HEADER: usize = 8192;
/// Read exactly one bounded header, preserving any following tunneled bytes.
pub(crate) async fn read_status(
    stream: &mut (impl AsyncRead + Unpin + ?Sized),
) -> Result<u16, ProviderError> {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_HEADER {
        bytes.push(
            stream
                .read_u8()
                .await
                .map_err(|_| ProviderError::ProxyResponse)?,
        );
        if bytes.ends_with(b"\r\n\r\n") {
            let text = std::str::from_utf8(&bytes).map_err(|_| ProviderError::ProxyResponse)?;
            let first = text
                .split("\r\n")
                .next()
                .ok_or(ProviderError::ProxyResponse)?;
            let mut fields = first.splitn(3, ' ');
            if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
                return Err(ProviderError::ProxyResponse);
            }
            let status = fields.next().ok_or(ProviderError::ProxyResponse)?;
            if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ProviderError::ProxyResponse);
            }
            let code = status
                .parse::<u16>()
                .map_err(|_| ProviderError::ProxyResponse)?;
            if !(100..=599).contains(&code) {
                return Err(ProviderError::ProxyResponse);
            }
            // Reject malformed field lines, control characters and obsolete
            // folding instead of interpreting them as a valid tunnel.
            for line in text
                .split("\r\n")
                .skip(1)
                .take_while(|line| !line.is_empty())
            {
                let (name, value) = line.split_once(':').ok_or(ProviderError::ProxyResponse)?;
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                    || value.bytes().any(|b| b < 32 && b != 9 || b == 127)
                {
                    return Err(ProviderError::ProxyResponse);
                }
            }
            if first.bytes().any(|b| b < 32 || b == 127) {
                return Err(ProviderError::ProxyResponse);
            }
            return Ok(code);
        }
    }
    Err(ProviderError::ProxyResponse)
}
pub(super) async fn negotiate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    dest: &Destination,
    auth: Option<&Password>,
) -> Result<(), ProviderError> {
    let authority = dest.authority();
    let mut request = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if let Some(auth) = auth {
        let encoded = basic(auth)?;
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| ProviderError::ProxyConnect)?;
    match read_status(stream).await? {
        200..=299 => Ok(()),
        407 => Err(ProviderError::ProxyAuthentication),
        _ => Err(ProviderError::ProxyRejected),
    }
}
