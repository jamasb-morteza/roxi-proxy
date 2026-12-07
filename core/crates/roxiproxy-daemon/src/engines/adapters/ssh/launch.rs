use super::credentials::{Authentication, SshCredential};
use crate::engines::{errors::SupervisorError, models::LaunchSpec};
use roxiproxy_core::providers::models::{Credential, EngineId, Profile, Protocol};
use std::{
    ffi::OsString, fs::OpenOptions, io::Write, net::SocketAddr, os::unix::fs::OpenOptionsExt,
    path::Path, time::Duration,
};

/// Construct only from a validated internal profile and its matching vault
/// credential. No user-supplied ssh flags or command strings.
pub struct SshLaunch {
    profile: crate::engines::models::ProfileBinding,
    host: String,
    port: u16,
    credential: SshCredential,
    retries: u8,
}
impl SshLaunch {
    pub fn new(
        profile: &Profile,
        credential: &Credential,
        retries: u8,
    ) -> Result<Self, SupervisorError> {
        profile
            .spec
            .validate()
            .map_err(|_| SupervisorError::Invalid)?;
        if profile.spec.engine != EngineId::OpenSsh
            || profile.spec.protocol != Protocol::Ssh
            || !profile.has_credential
            || retries > 3
        {
            return Err(SupervisorError::Invalid);
        }
        if profile.revision == 0 {
            return Err(SupervisorError::Invalid);
        }
        Ok(Self {
            profile: crate::engines::models::ProfileBinding::from_profile(profile),
            host: profile.spec.host.clone(),
            port: profile.spec.port,
            credential: SshCredential::parse(credential)?,
            retries,
        })
    }
}
fn private_file(path: &Path, bytes: &[u8]) -> Result<(), SupervisorError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| SupervisorError::Runtime)?;
    file.write_all(bytes).map_err(|_| SupervisorError::Runtime)
}
impl LaunchSpec for SshLaunch {
    fn profile_binding(&self) -> Option<crate::engines::models::ProfileBinding> {
        Some(self.profile.clone())
    }
    fn args(&self, endpoint: SocketAddr, dir: &Path) -> Result<Vec<OsString>, SupervisorError> {
        self.credential.validate_auth()?;
        if endpoint.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
            return Err(SupervisorError::Invalid);
        }
        let known = dir.join("known_hosts");
        private_file(
            &known,
            format!("roxiproxy-pinned {}\n", self.credential.host_key).as_bytes(),
        )?;
        // Use the private current working directory for generated files.
        // No config from user/system, shell command, jump proxy or multiplexing.
        if !dir
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
        {
            return Err(SupervisorError::Runtime);
        }
        let mut args: Vec<OsString> = ["-F", "/dev/null", "-N", "-T"]
            .into_iter()
            .map(Into::into)
            .collect();
        args.push(format!("-oUserKnownHostsFile={}", known.display()).into());
        for option in [
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "HostKeyAlias=roxiproxy-pinned",
            "HostKeyAlgorithms=ssh-ed25519",
            "CheckHostIP=no",
            "UpdateHostKeys=no",
            "VerifyHostKeyDNS=no",
            "CanonicalizeHostname=no",
            "ProxyCommand=none",
            "ProxyJump=none",
            "ControlMaster=no",
            "ControlPath=none",
            "ControlPersist=no",
            "ForwardAgent=no",
            "ForwardX11=no",
            "PermitLocalCommand=no",
            "ClearAllForwardings=no",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "PreferredAuthentications=publickey",
            "IdentitiesOnly=yes",
            "CertificateFile=none",
            "ExitOnForwardFailure=yes",
            "ConnectTimeout=5",
            "ConnectionAttempts=1",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=2",
            "RequestTTY=no",
            "LogLevel=ERROR",
        ] {
            // Use one argv per option to stay within the wrapper's bounded argv.
            args.push(format!("-o{option}").into());
        }
        match &self.credential.authentication {
            Authentication::PrivateKey { path } => {
                args.push("-oIdentityAgent=none".into());
                args.push("-i".into());
                args.push(path.as_os_str().into());
            }
            Authentication::Agent { socket, identity } => {
                private_file(
                    &dir.join("identity.pub"),
                    format!("{identity}\n").as_bytes(),
                )?;
                args.push(format!("-oIdentityAgent={}", socket.display()).into());
                args.push("-i".into());
                args.push(dir.join("identity.pub").into_os_string());
            }
        }
        args.extend([
            OsString::from("-D"),
            endpoint.to_string().into(),
            "-p".into(),
            self.port.to_string().into(),
            "-l".into(),
            self.credential.username.clone().into(),
            "--".into(),
            self.host.clone().into(),
        ]);
        Ok(args)
    }
    fn startup_timeout(&self) -> Duration {
        Duration::from_secs(8)
    }
    fn restart_limit(&self) -> u8 {
        self.retries
    }
}
