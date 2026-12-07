use crate::engines::errors::SupervisorError;
use std::{
    fs,
    io::Read,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
};

pub fn reserve_endpoint() -> Result<(TcpListener, SocketAddr), SupervisorError> {
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| SupervisorError::NotReady)?;
    let address = listener
        .local_addr()
        .map_err(|_| SupervisorError::NotReady)?;
    Ok((listener, address))
}
fn table(path: &Path) -> Option<String> {
    let mut data = String::new();
    fs::File::open(path)
        .ok()?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut data)
        .ok()?;
    (data.len() <= 1024 * 1024).then_some(data)
}
fn listeners(text: &str, port: u16) -> Vec<(&str, &str)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let columns = line.split_whitespace().collect::<Vec<_>>();
            if columns.len() > 9
                && columns[3] == "0A"
                && columns[1]
                    .rsplit_once(':')
                    .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
                    == Some(port)
            {
                Some((columns[1], columns[9]))
            } else {
                None
            }
        })
        .collect()
}
/// Exact IPv4 loopback listener must be uniquely owned by the direct child.
/// Ambiguous port ownership (including another IPv6 listener) fails closed.
pub fn owns_listener(pid: u32, address: SocketAddr) -> bool {
    if address.ip() != std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return false;
    }
    let base = PathBuf::from(format!("/proc/{pid}"));
    let Some(tcp) = table(&base.join("net/tcp")) else {
        return false;
    };
    let Some(tcp6) = table(&base.join("net/tcp6")) else {
        return false;
    };
    let rows = listeners(&tcp, address.port());
    let expected = format!("0100007F:{:04X}", address.port());
    if rows.len() != 1
        || rows[0].0 != expected
        || rows[0].1 == "0"
        || !listeners(&tcp6, address.port()).is_empty()
    {
        return false;
    }
    let inode = format!("socket:[{}]", rows[0].1);
    let Ok(entries) = fs::read_dir(base.join("fd")) else {
        return false;
    };
    entries
        .take(4096)
        .filter_map(Result::ok)
        .filter_map(|e| fs::read_link(e.path()).ok())
        .any(|target| target.as_os_str() == std::ffi::OsStr::new(&inode))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn foreign_listener_is_not_owned_by_other_process() {
        let (_listener, addr) = reserve_endpoint().unwrap();
        assert!(owns_listener(std::process::id(), addr));
        assert!(!owns_listener(0, addr));
        let mut foreign = std::process::Command::new("/usr/bin/sleep")
            .arg("3")
            .spawn()
            .unwrap();
        assert!(!owns_listener(foreign.id(), addr));
        foreign.kill().unwrap();
        foreign.wait().unwrap();
    }
}
