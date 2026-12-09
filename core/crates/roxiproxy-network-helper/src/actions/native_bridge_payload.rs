//! Fixed Rust acceptance client. Confinement is established by the trusted
//! fixture bootstrap before exec; arbitrary desktop executables are not admitted.
use crate::contracts::BackendError;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};
use zeroize::Zeroizing;

pub fn native_bridge_payload() -> Result<(), BackendError> {
    let status = fs::read_to_string("/proc/self/status").map_err(|_| BackendError)?;
    let field = |key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map(str::trim)
            .ok_or(BackendError)
    };
    if std::process::id() != 1 || field("NoNewPrivs:")? != "1" || field("Seccomp:")? != "2" {
        return Err(BackendError);
    }
    for name in ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"] {
        if u64::from_str_radix(field(name)?, 16).map_err(|_| BackendError)? != 0 {
            return Err(BackendError);
        }
    }
    let devices = fs::read_to_string("/proc/net/dev").map_err(|_| BackendError)?;
    if devices
        .lines()
        .skip(2)
        .map(|l| l.split_once(':').map(|(n, _)| n.trim()))
        .collect::<Vec<_>>()
        != [Some("lo")]
    {
        return Err(BackendError);
    }
    // Actual syscall denial: even an otherwise usable socket family
    // must not be available in this confined client.
    if std::net::UdpSocket::bind("127.0.0.1:0")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(1)
        || UnixStream::pair().err().and_then(|e| e.raw_os_error()) != Some(1)
    {
        return Err(BackendError);
    }
    if std::os::unix::net::UnixDatagram::unbound()
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(1)
    {
        return Err(BackendError);
    }
    let exe = std::env::current_exe().map_err(|_| BackendError)?;
    let mut child = std::process::Command::new(exe)
        .arg("--native-bridge-descendant")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|_| BackendError)?;
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().ok_or(BackendError)?)
        .read_line(&mut ready)
        .map_err(|_| BackendError)?;
    if ready.trim() != "DETACHED" {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BackendError);
    }
    println!("CONFINED");
    io::stdout().flush().map_err(|_| BackendError)?;
    let mut input = io::stdin().lock();
    let path = read_line(&mut input, 100)?;
    let secret = Zeroizing::new(read_line(&mut input, 64)?);
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(secret.as_bytes(), &mut *key_bytes).map_err(|_| BackendError)?;
    if !path.starts_with('/') || path.contains(['\r', '\0']) {
        return Err(BackendError);
    }
    let mut conn = UnixStream::connect(path).map_err(|_| BackendError)?;
    // Verify the kernel refuses ancillary-data transfer on the real
    // connected socket, without sending any unexpected payload bytes.
    use rustix::net::{
        RecvAncillaryBuffer, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
        recvmsg, sendmsg,
    };
    use std::{
        io::{IoSlice, IoSliceMut},
        mem::MaybeUninit,
        os::fd::AsFd,
    };
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut send = SendAncillaryBuffer::new(&mut storage);
    let fds = [conn.as_fd()];
    if !send.push(SendAncillaryMessage::ScmRights(&fds))
        || sendmsg(&conn, &[IoSlice::new(b"x")], &mut send, SendFlags::empty()).err()
            != Some(rustix::io::Errno::PERM)
    {
        return Err(BackendError);
    }
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut recv = RecvAncillaryBuffer::new(&mut storage);
    let mut data = [0u8; 1];
    if recvmsg(
        &conn,
        &mut [IoSliceMut::new(&mut data)],
        &mut recv,
        RecvFlags::DONTWAIT,
    )
    .err()
        != Some(rustix::io::Errno::PERM)
    {
        return Err(BackendError);
    }
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| BackendError)?;
    conn.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| BackendError)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &*key_bytes);
    let mut client = [0u8; 32];
    let mut server = [0u8; 32];
    let mut proof = [0u8; 32];
    SystemRandom::new()
        .fill(&mut client)
        .map_err(|_| BackendError)?;
    conn.write_all(&client).map_err(|_| BackendError)?;
    conn.read_exact(&mut server).map_err(|_| BackendError)?;
    let transcript = [client, server].concat();
    let tag = hmac::sign(&key, &[b"owned-client:".as_slice(), &transcript].concat());
    conn.write_all(tag.as_ref()).map_err(|_| BackendError)?;
    conn.read_exact(&mut proof).map_err(|_| BackendError)?;
    hmac::verify(
        &key,
        &[b"owned-server:".as_slice(), &transcript].concat(),
        &proof,
    )
    .map_err(|_| BackendError)?;
    conn.write_all(b"hello").map_err(|_| BackendError)?;
    let mut echo = [0; 5];
    conn.read_exact(&mut echo).map_err(|_| BackendError)?;
    if &echo != b"hello" {
        return Err(BackendError);
    }
    conn.write_all(b"ack!!").map_err(|_| BackendError)?;
    let mut end = [0; 1];
    if conn.read(&mut end).map_err(|_| BackendError)? != 0 {
        return Err(BackendError);
    }
    child.kill().map_err(|_| BackendError)?;
    child.wait().map_err(|_| BackendError)?;
    Ok(())
}
fn read_line(input: &mut impl BufRead, max: usize) -> Result<String, BackendError> {
    let mut bytes = Vec::new();
    loop {
        let mut b = [0; 1];
        input.read_exact(&mut b).map_err(|_| BackendError)?;
        if b[0] == b'\n' {
            break;
        }
        if bytes.len() >= max {
            return Err(BackendError);
        }
        bytes.push(b[0]);
    }
    String::from_utf8(bytes).map_err(|_| BackendError)
}

pub fn native_bridge_descendant() -> Result<(), BackendError> {
    rustix::process::setsid().map_err(|_| BackendError)?;
    if UnixStream::pair().err().and_then(|e| e.raw_os_error()) != Some(1) {
        return Err(BackendError);
    }
    println!("DETACHED");
    io::stdout().flush().map_err(|_| BackendError)?;
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}
