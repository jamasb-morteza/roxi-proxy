use ring::hmac;
use roxiproxy_core::providers::models::Destination;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use zeroize::Zeroizing;

pub const LOCAL_USERNAME: &str = "roxiproxy";
pub struct LocalAuthentication {
    key: hmac::Key,
    tag: hmac::Tag,
}
impl LocalAuthentication {
    pub fn new(password: &[u8]) -> Self {
        let key = hmac::Key::new(hmac::HMAC_SHA256, password);
        let tag = hmac::sign(&key, password);
        Self { key, tag }
    }
    fn matches(&self, password: &[u8]) -> bool {
        hmac::verify(&self.key, password, self.tag.as_ref()).is_ok()
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "local diagnostic request rejected",
    )
}

pub async fn reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// RFC1928 CONNECT and RFC1929 username/password only. Scope is one exact
/// destination selected by the trusted diagnostic caller. No direct dialing,
/// DNS lookup, UDP, BIND, or unauthenticated method.
pub async fn authenticate_and_check(
    stream: &mut TcpStream,
    auth: &LocalAuthentication,
    allowed: &Destination,
) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 || greeting[1] == 0 {
        return Err(invalid());
    }
    let mut methods = [0u8; 255];
    stream
        .read_exact(&mut methods[..greeting[1] as usize])
        .await?;
    if !methods[..greeting[1] as usize].contains(&2) {
        stream.write_all(&[5, 255]).await?;
        return Err(invalid());
    }
    stream.write_all(&[5, 2]).await?;
    if stream.read_u8().await? != 1 {
        return Err(invalid());
    }
    let n = stream.read_u8().await? as usize;
    let mut username = [0u8; 255];
    stream.read_exact(&mut username[..n]).await?;
    let n_password = stream.read_u8().await? as usize;
    let mut password = Zeroizing::new([0u8; 255]);
    stream.read_exact(&mut password[..n_password]).await?;
    let accepted =
        &username[..n] == LOCAL_USERNAME.as_bytes() && auth.matches(&password[..n_password]);
    stream.write_all(&[1, if accepted { 0 } else { 1 }]).await?;
    if !accepted {
        return Err(invalid());
    }
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        return Err(invalid());
    }
    if header[1] != 1 {
        reply(stream, 7).await?;
        return Err(invalid());
    }
    let host = match header[3] {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let n = stream.read_u8().await? as usize;
            let mut b = [0u8; 255];
            stream.read_exact(&mut b[..n]).await?;
            std::str::from_utf8(&b[..n])
                .map_err(|_| invalid())?
                .to_owned()
        }
        _ => {
            reply(stream, 8).await?;
            return Err(invalid());
        }
    };
    let port = stream.read_u16().await?;
    let requested = Destination::new(&host, port).map_err(|_| invalid())?;
    if &requested != allowed {
        reply(stream, 2).await?;
        return Err(invalid());
    }
    Ok(())
}
