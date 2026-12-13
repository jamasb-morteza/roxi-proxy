//! Bounded unauthenticated MTProto transport challenge, not server authentication.
use crate::providers::errors::ProviderError;
use ring::rand::{SecureRandom, SystemRandom};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const REQ_PQ_MULTI: u32 = 0xbe7e8ef1;
const RES_PQ: u32 = 0x05162463;
const VECTOR: u32 = 0x1cb5c415;

fn validate(packet: &[u8], nonce: &[u8; 16]) -> bool {
    if packet.len() < 68 || packet[..8] != [0; 8] {
        return false;
    }
    let id = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    let len = u32::from_le_bytes(packet[16..20].try_into().unwrap()) as usize;
    if id & 1 == 0
        || len != packet.len() - 20
        || !len.is_multiple_of(4)
        || packet[20..24] != RES_PQ.to_le_bytes()
        || packet[24..40] != nonce[..]
    {
        return false;
    }
    // resPQ: nonce, server_nonce, TL bytes pq, vector<long> fingerprints.
    let pq_len = packet[56] as usize;
    if !(1..=8).contains(&pq_len) {
        return false;
    }
    let vector_offset = 56 + (1 + pq_len).div_ceil(4) * 4;
    let Some(header) = packet.get(vector_offset..vector_offset + 8) else {
        return false;
    };
    if header[..4] != VECTOR.to_le_bytes() {
        return false;
    }
    let count = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    (1..=64).contains(&count) && packet.len() == vector_offset + 8 + count * 8
}

pub(crate) async fn challenge(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<(), ProviderError> {
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ProviderError::ProbeResponse)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProviderError::ProbeResponse)?;
    let id = (now.as_secs() << 32) | (((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000) & !3);
    let mut request = vec![0xef, 10];
    request.extend([0; 8]);
    request.extend(id.to_le_bytes());
    request.extend(20u32.to_le_bytes());
    request.extend(REQ_PQ_MULTI.to_le_bytes());
    request.extend(nonce);
    stream
        .write_all(&request)
        .await
        .map_err(|_| ProviderError::ProbeResponse)?;
    let size = stream
        .read_u8()
        .await
        .map_err(|_| ProviderError::ProbeResponse)?;
    let words = match size {
        1..=126 => usize::from(size),
        127 => {
            let mut raw = [0; 4];
            stream
                .read_exact(&mut raw[..3])
                .await
                .map_err(|_| ProviderError::ProbeResponse)?;
            u32::from_le_bytes(raw) as usize
        }
        _ => return Err(ProviderError::ProbeResponse),
    };
    if !(17..=1024).contains(&words) {
        return Err(ProviderError::ProbeResponse);
    }
    let mut packet = vec![0; words * 4];
    stream
        .read_exact(&mut packet)
        .await
        .map_err(|_| ProviderError::ProbeResponse)?;
    if !validate(&packet, &nonce) {
        return Err(ProviderError::ProbeResponse);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(nonce: &[u8], wrong: bool) -> Vec<u8> {
        let mut body = RES_PQ.to_le_bytes().to_vec();
        body.extend(nonce);
        if wrong {
            body[4] ^= 1;
        }
        body.extend([7; 16]);
        body.extend([1, 15, 0, 0]);
        body.extend(VECTOR.to_le_bytes());
        body.extend(1u32.to_le_bytes());
        body.extend(123u64.to_le_bytes());
        let mut packet = vec![0; 8];
        packet.extend(1u64.to_le_bytes());
        packet.extend((body.len() as u32).to_le_bytes());
        packet.extend(body);
        packet
    }
    #[tokio::test]
    async fn challenge_validates_nonce_and_framing() {
        for wrong in [false, true] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move {
                let mut request = [0; 42];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..2], &[0xef, 10]);
                assert_eq!(&request[22..26], &REQ_PQ_MULTI.to_le_bytes());
                let packet = response(&request[26..42], wrong);
                server.write_u8((packet.len() / 4) as u8).await.unwrap();
                server.write_all(&packet).await.unwrap();
            });
            assert_eq!(challenge(&mut client).await.is_ok(), !wrong);
            task.await.unwrap();
        }
    }
    #[test]
    fn rejects_bad_lengths_and_fingerprint_vector() {
        let nonce = [2; 16];
        let packet = response(&nonce, false);
        assert!(validate(&packet, &nonce));
        assert!(!validate(&packet[..packet.len() - 1], &nonce));
        let mut bad = packet;
        bad[64] = 0;
        assert!(!validate(&bad, &nonce));
    }
}
