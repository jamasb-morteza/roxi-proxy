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
    private_file_mode(path, bytes, 0o600)
}
fn private_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SupervisorError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| SupervisorError::Runtime)?;
    file.write_all(bytes).map_err(|_| SupervisorError::Runtime)
}
fn safe_exec_path(path: &Path) -> bool {
    path.is_absolute()
        && path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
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
        if !safe_exec_path(dir) {
            return Err(SupervisorError::Runtime);
        }
        let mut args: Vec<OsString> = ["-F", "/dev/null", "-N", "-T"]
            .into_iter()
            .map(Into::into)
            .collect();
        args.push(format!("-oUserKnownHostsFile={}", known.display()).into());
        let host_key_alg = self.credential.host_key_algorithm()?;
        args.push(
            format!(
                "-oHostKeyAlgorithms={}",
                host_key_alg.openssh_algorithms_option()
            )
            .into(),
        );
        for option in [
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "HostKeyAlias=roxiproxy-pinned",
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
                for option in [
                    "BatchMode=yes",
                    "PasswordAuthentication=no",
                    "KbdInteractiveAuthentication=no",
                    "PreferredAuthentications=publickey",
                    "IdentityAgent=none",
                ] {
                    args.push(format!("-o{option}").into());
                }
                args.push("-i".into());
                args.push(path.as_os_str().into());
            }
            Authentication::Agent { socket, identity } => {
                private_file(
                    &dir.join("identity.pub"),
                    format!("{identity}\n").as_bytes(),
                )?;
                for option in [
                    "BatchMode=yes",
                    "PasswordAuthentication=no",
                    "KbdInteractiveAuthentication=no",
                    "PreferredAuthentications=publickey",
                ] {
                    args.push(format!("-o{option}").into());
                }
                args.push(format!("-oIdentityAgent={}", socket.display()).into());
                args.push("-i".into());
                args.push(dir.join("identity.pub").into_os_string());
            }
            Authentication::Password { .. } => {
                for option in [
                    "BatchMode=no",
                    "PubkeyAuthentication=no",
                    "IdentityAgent=none",
                    "PasswordAuthentication=yes",
                    "KbdInteractiveAuthentication=yes",
                    "PreferredAuthentications=password,keyboard-interactive",
                    "NumberOfPasswordPrompts=1",
                ] {
                    args.push(format!("-o{option}").into());
                }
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
    fn child_env(
        &self,
        wrapper: &Path,
        dir: &Path,
    ) -> Result<Vec<(OsString, OsString)>, SupervisorError> {
        let Authentication::Password { password } = &self.credential.authentication else {
            return Ok(Vec::new());
        };
        if !safe_exec_path(wrapper) || !safe_exec_path(dir) {
            return Err(SupervisorError::Runtime);
        }
        let secret_path = dir.join("askpass.secret");
        let askpass_path = dir.join("askpass");
        private_file(&secret_path, password.as_bytes())?;
        // Neither script nor environment carries the plaintext password.
        let script = format!(
            "#!/bin/sh\nexec {} --ssh-askpass {}\n",
            wrapper.display(),
            secret_path.display()
        );
        if let Err(err) = private_file_mode(&askpass_path, script.as_bytes(), 0o700) {
            let _ = std::fs::remove_file(&secret_path);
            return Err(err);
        }
        Ok(vec![
            (OsString::from("SSH_ASKPASS"), askpass_path.into_os_string()),
            (
                OsString::from("SSH_ASKPASS_REQUIRE"),
                OsString::from("force"),
            ),
            (OsString::from("DISPLAY"), OsString::from("roxiproxy:0")),
        ])
    }
    fn endpoint_verified(&self, dir: &Path) -> Result<(), SupervisorError> {
        if matches!(
            self.credential.authentication,
            Authentication::Password { .. }
        ) {
            for name in ["askpass.secret", "askpass"] {
                match std::fs::remove_file(dir.join(name)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(SupervisorError::Runtime),
                }
            }
        }
        Ok(())
    }
    fn startup_timeout(&self) -> Duration {
        Duration::from_secs(8)
    }
    fn restart_limit(&self) -> u8 {
        self.retries
    }
}
