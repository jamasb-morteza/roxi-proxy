use super::credentials::Password;
use crate::providers::{errors::ProviderError, models::Destination};
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub(super) async fn negotiate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    dest: &Destination,
    auth: Option<&Password>,
) -> Result<(), ProviderError> {
    let method = if auth.is_some() { 2 } else { 0 };
    stream
        .write_all(&[5, 1, method])
        .await
        .map_err(|_| ProviderError::ProxyConnect)?;
    let mut response = [0; 2];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|_| ProviderError::ProxyResponse)?;
    // Offer exactly one method; never allow auth downgrade.
    if response != [5, method] {
        return Err(ProviderError::ProxyAuthentication);
    }
    if let Some(auth) = auth {
        let mut bytes = Zeroizing::new(vec![1, auth.username.len() as u8]);
        bytes.extend_from_slice(auth.username.as_bytes());
        bytes.push(auth.password.len() as u8);
        bytes.extend_from_slice(auth.password.as_bytes());
        stream
            .write_all(&bytes)
            .await
            .map_err(|_| ProviderError::ProxyConnect)?;
        stream
            .read_exact(&mut response)
            .await
            .map_err(|_| ProviderError::ProxyResponse)?;
        if response != [1, 0] {
            return Err(ProviderError::ProxyAuthentication);
        }
    }
    let mut request = vec![5, 1, 0];
    match dest.host().parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets());
        }
        Err(_) => {
            request.extend([3, dest.host().len() as u8]);
            request.extend(dest.host().as_bytes());
        }
    }
    request.extend(dest.port().to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|_| ProviderError::ProxyConnect)?;
    let mut header = [0; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| ProviderError::ProxyResponse)?;
    if header[0] != 5 || header[2] != 0 {
        return Err(ProviderError::ProxyResponse);
    }
    if header[1] != 0 {
        return Err(ProviderError::ProxyRejected);
    }
    let length = match header[3] {
        1 => 4,
        4 => 16,
        3 => {
            let n = stream
                .read_u8()
                .await
                .map_err(|_| ProviderError::ProxyResponse)?;
            if n == 0 {
                return Err(ProviderError::ProxyResponse);
            }
            n as usize
        }
        _ => return Err(ProviderError::ProxyResponse),
    };
    let mut bound = [0; 257];
    stream
        .read_exact(&mut bound[..length + 2])
        .await
        .map_err(|_| ProviderError::ProxyResponse)?;
    Ok(())
}
