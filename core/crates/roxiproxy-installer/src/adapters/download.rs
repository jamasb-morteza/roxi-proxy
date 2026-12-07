use crate::{
    dto::{ReleaseFile, TransferProgress},
    errors::InstallError,
};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    time::{Duration, Instant},
};
use url::Url;

pub fn fetch_payload(base: &Url, directory: &Path) -> Result<(), InstallError> {
    fetch_payload_with_progress(base, directory, |_| {})
}

pub fn fetch_payload_with_progress(
    base: &Url,
    directory: &Path,
    progress: impl FnMut(TransferProgress),
) -> Result<(), InstallError> {
    // HTTPS only, bounded redirects, no HTTP downgrade.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(3)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into();
    fetch_with_agent(&agent, base, directory, progress)
}

fn fetch_with_agent(
    agent: &ureq::Agent,
    base: &Url,
    directory: &Path,
    mut progress: impl FnMut(TransferProgress),
) -> Result<(), InstallError> {
    for artifact in ReleaseFile::ALL {
        let url = base
            .join(artifact.name())
            .map_err(|_| InstallError::InvalidPolicy)?;
        let mut response = agent
            .get(url.as_str())
            .call()
            .map_err(|_| InstallError::DownloadFailed)?;
        if response.status().as_u16() != 200 {
            return Err(InstallError::DownloadFailed);
        }
        let total = response.body().content_length();
        if total.is_some_and(|n| n == 0 || n > artifact.limit()) {
            return Err(InstallError::DownloadFailed);
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(artifact.name()))?;
        copy_artifact(
            &mut response.body_mut().as_reader(),
            &mut file,
            artifact,
            total,
            &mut progress,
        )?;
    }
    Ok(())
}

pub(crate) fn copy_artifact(
    reader: &mut impl Read,
    writer: &mut impl Write,
    file: ReleaseFile,
    total: Option<u64>,
    progress: &mut impl FnMut(TransferProgress),
) -> Result<(), InstallError> {
    let cap = file.limit();
    if total.is_some_and(|n| n == 0 || n > cap) {
        return Err(InstallError::DownloadFailed);
    }
    let started = Instant::now();
    let mut last = started;
    let mut received = 0u64;
    let sample = |received: u64, complete: bool| {
        let seconds = started.elapsed().as_secs_f64();
        // Measured average payload throughput, not a wire-speed or overall install estimate.
        let rate = if seconds >= 0.25 && received > 0 {
            let rate = (received as f64 / seconds).floor() as u64;
            (rate > 0 && rate <= 1_000_000_000).then_some(rate)
        } else {
            None
        };
        let eta_seconds = total
            .zip(rate)
            .map(|(n, r)| n.saturating_sub(received).div_ceil(r));
        TransferProgress {
            file,
            received,
            total,
            bytes_per_second: rate,
            eta_seconds,
            complete,
        }
    };
    progress(sample(0, false));
    let mut buffer = [0u8; 32 * 1024];
    loop {
        let allowance = (cap + 1 - received).min(buffer.len() as u64) as usize;
        let n = reader
            .read(&mut buffer[..allowance])
            .map_err(|_| InstallError::DownloadFailed)?;
        if n == 0 {
            break;
        }
        let next = received + n as u64;
        if next > cap || total.is_some_and(|size| next > size) {
            return Err(InstallError::DownloadFailed);
        }
        writer
            .write_all(&buffer[..n])
            .map_err(|_| InstallError::DownloadFailed)?;
        received = next;
        if last.elapsed() >= Duration::from_millis(250) {
            progress(sample(received, false));
            last = Instant::now();
        }
    }
    if received == 0 || total.is_some_and(|n| n != received) {
        return Err(InstallError::DownloadFailed);
    }
    writer.flush()?;
    progress(sample(received, true));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_known_and_unknown_lengths() {
        for total in [Some(4096), None] {
            let mut output = Vec::new();
            let mut events = Vec::new();
            let bytes = vec![42; 4096];
            copy_artifact(
                &mut bytes.as_slice(),
                &mut output,
                ReleaseFile::Manifest,
                total,
                &mut |event| events.push(event),
            )
            .unwrap();
            assert_eq!(output, bytes);
            assert_eq!(events[0].received, 0);
            let final_event = events.last().unwrap();
            assert!(final_event.complete && final_event.valid());
            assert_eq!(final_event.received, 4096);
            assert_eq!(final_event.total, total);
            assert!(events.iter().all(TransferProgress::valid));
            if total.is_none() {
                assert!(events.iter().all(|e| e.eta_seconds.is_none()));
            }
        }
    }
    #[test]
    fn invalid_lengths_never_emit_completion() {
        for (total, size) in [
            (Some(4), 3),
            (Some(3), 4),
            (None, 129),
            (Some(129), 10),
            (None, 0),
        ] {
            let mut events = Vec::new();
            let mut output = Vec::new();
            assert!(
                copy_artifact(
                    &mut vec![1; size].as_slice(),
                    &mut output,
                    ReleaseFile::Signature,
                    total,
                    &mut |event| events.push(event)
                )
                .is_err()
            );
            assert!(events.iter().all(|e| !e.complete && e.valid()));
            assert!(output.len() <= 128);
        }
    }
    #[test]
    fn measured_rate_and_eta_after_actual_delayed_read() {
        struct Slow {
            step: u8,
        }
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.step >= 2 {
                    return Ok(0);
                }
                std::thread::sleep(Duration::from_millis(270));
                self.step += 1;
                buf[..1024].fill(7);
                Ok(1024)
            }
        }
        let mut events = Vec::new();
        copy_artifact(
            &mut Slow { step: 0 },
            &mut Vec::new(),
            ReleaseFile::Manifest,
            Some(2048),
            &mut |e| events.push(e),
        )
        .unwrap();
        assert!(events.iter().any(|e| e.received == 1024
            && e.bytes_per_second.is_some_and(|n| n > 0)
            && e.eta_seconds.is_some_and(|n| n > 0)));
        assert_eq!(events.last().unwrap().eta_seconds, Some(0));
        assert!(
            events
                .windows(2)
                .all(|pair| pair[0].received <= pair[1].received)
        );
    }
}

#[cfg(test)]
mod https_acceptance {
    use super::*;
    #[test]
    #[ignore = "requires isolated local HTTPS fixture and disposable test CA"]
    fn real_https_transfer_samples() {
        use ureq::tls::{Certificate, RootCerts, TlsConfig};
        let pem = fs::read(std::env::var("ROXI_TEST_TLS_CA").unwrap()).unwrap();
        let base = Url::parse(&std::env::var("ROXI_TEST_TLS_URL").unwrap()).unwrap();
        assert_eq!(base.scheme(), "https");
        assert_eq!(base.host_str(), Some("127.0.0.1"));
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(8)))
            .tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::from([Certificate::from_pem(&pem).unwrap()]))
                    .build(),
            )
            .build()
            .into();
        let dir = tempfile::tempdir().unwrap();
        let mut events = vec![];
        fetch_with_agent(&agent, &base, dir.path(), |e| events.push(e)).unwrap();
        for (file, size, known) in [
            (ReleaseFile::Manifest, 1024, true),
            (ReleaseFile::Signature, 128, true),
            (ReleaseFile::Cli, 8192, true),
            (ReleaseFile::Daemon, 4096, false),
        ] {
            let samples = events.iter().filter(|e| e.file == file).collect::<Vec<_>>();
            assert_eq!(samples.first().unwrap().received, 0);
            let final_event = samples.last().unwrap();
            assert!(final_event.complete);
            assert_eq!(final_event.received, size);
            assert_eq!(final_event.total, known.then_some(size));
            assert_eq!(
                fs::read(dir.path().join(file.name())).unwrap(),
                vec![65; size as usize]
            );
            assert!(samples.iter().all(|e| e.valid()));
            assert!(samples.windows(2).all(|p| p[0].received <= p[1].received));
            if file == ReleaseFile::Cli {
                assert!(samples.iter().any(|e| e.received > 0
                    && e.received < size
                    && e.bytes_per_second.is_some()
                    && e.eta_seconds.is_some()));
            }
            if !known {
                assert!(samples.iter().all(|e| e.eta_seconds.is_none()));
            }
            println!(
                "Actual HTTPS {}: {} bytes, total {:?}, rate {:?}, ETA {:?}, complete {}",
                file.name(),
                final_event.received,
                final_event.total,
                final_event.bytes_per_second,
                final_event.eta_seconds,
                final_event.complete
            );
        }
    }
}
