//! Strict metadata-only classic pcap/SLL2 parser. Not a general packet decoder.
use crate::{
    contracts::BackendError,
    dto::{FlowProtocol, InterfaceKind},
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub(super) const PACKET_LIMIT: usize = 64;
pub(super) const MAX_CAPTURE: usize = 24 + PACKET_LIMIT * (16 + 64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowTuple {
    pub protocol: FlowProtocol,
    pub local: SocketAddr,
    pub peer: SocketAddr,
}

impl FlowTuple {
    pub fn filter(self) -> Result<String, BackendError> {
        if self.local.port() == 0
            || self.peer.port() == 0
            || self.local.ip().is_unspecified()
            || self.peer.ip().is_unspecified()
            || self.local.is_ipv4() != self.peer.is_ipv4()
            || [self.local,self.peer].iter().any(|a|matches!(a, SocketAddr::V6(v6) if v6.scope_id()!=0 || v6.flowinfo()!=0 || v6.ip().to_ipv4_mapped().is_some()))
            || self.local == self.peer
        {
            return Err(BackendError);
        }
        let family = if self.local.is_ipv4() { "ip" } else { "ip6" };
        let proto = match self.protocol {
            FlowProtocol::Tcp => "tcp",
            FlowProtocol::Udp => "udp",
        };
        Ok(format!(
            "{family} and {proto} and src host {} and src port {} and dst host {} and dst port {}",
            self.local.ip(),
            self.local.port(),
            self.peer.ip(),
            self.peer.port()
        ))
    }
    pub fn snaplen(self) -> &'static str {
        if self.local.is_ipv4() { "44" } else { "64" }
    }
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}
impl Endian {
    fn u16(self, b: &[u8]) -> Result<u16, BackendError> {
        let v = b.try_into().map_err(|_| BackendError)?;
        Ok(match self {
            Self::Little => u16::from_le_bytes(v),
            Self::Big => u16::from_be_bytes(v),
        })
    }
    fn u32(self, b: &[u8]) -> Result<u32, BackendError> {
        let v = b.try_into().map_err(|_| BackendError)?;
        Ok(match self {
            Self::Little => u32::from_le_bytes(v),
            Self::Big => u32::from_be_bytes(v),
        })
    }
}

fn packet(
    data: &[u8],
    original: u32,
    flow: FlowTuple,
    interfaces: &BTreeMap<u32, InterfaceKind>,
) -> Result<Option<(u32, u64)>, BackendError> {
    if data.len() < 20 || data[2..4] != [0; 2] {
        return Err(BackendError);
    }
    let eth = u16::from_be_bytes(data[0..2].try_into().map_err(|_| BackendError)?);
    let index = u32::from_be_bytes(data[4..8].try_into().map_err(|_| BackendError)?);
    let kind = interfaces.get(&index).ok_or(BackendError)?;
    // Linux any captures one host-side copy for loopback; other interfaces
    // require PACKET_OUTGOING, never count a received frame as egress.
    match (kind, data[10]) {
        (InterfaceKind::Loopback, 0) => {}
        (InterfaceKind::Loopback, 4) => return Ok(None),
        (_, 4) => {}
        (_, 0..=3) => return Ok(None),
        _ => return Err(BackendError),
    }
    let ip = &data[20..];
    let (src, dst, proto, offset, ip_len) = match eth {
        0x0800 if ip.len() >= 24 && ip[0] == 0x45 => {
            let fragment = u16::from_be_bytes([ip[6], ip[7]]);
            if fragment & 0x3fff != 0 {
                return Err(BackendError);
            }
            (
                IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15])),
                IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19])),
                ip[9],
                20,
                u16::from_be_bytes([ip[2], ip[3]]) as u32,
            )
        }
        0x86dd if ip.len() >= 44 && ip[0] >> 4 == 6 => {
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).map_err(|_| BackendError)?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).map_err(|_| BackendError)?);
            (
                IpAddr::V6(src),
                IpAddr::V6(dst),
                ip[6],
                40,
                40 + u16::from_be_bytes([ip[4], ip[5]]) as u32,
            )
        }
        _ => return Err(BackendError),
    };
    let expected = match flow.protocol {
        FlowProtocol::Tcp => 6,
        FlowProtocol::Udp => 17,
    };
    let minimum = offset + if expected == 6 { 20 } else { 8 };
    if proto != expected || ip_len < minimum as u32 || ip_len > original.saturating_sub(20) {
        return Err(BackendError);
    }
    let sport = u16::from_be_bytes([ip[offset], ip[offset + 1]]);
    let dport = u16::from_be_bytes([ip[offset + 2], ip[offset + 3]]);
    if SocketAddr::new(src, sport) != flow.local || SocketAddr::new(dst, dport) != flow.peer {
        return Err(BackendError);
    }
    Ok(Some((index, u64::from(ip_len))))
}

pub(crate) struct ParsedCapture {
    pub records: usize,
    pub counters: BTreeMap<u32, (u64, u64)>,
}

pub(crate) fn parse(
    bytes: &[u8],
    flow: FlowTuple,
    interfaces: &BTreeMap<u32, InterfaceKind>,
) -> Result<ParsedCapture, BackendError> {
    if bytes.len() < 24 || bytes.len() > MAX_CAPTURE {
        return Err(BackendError);
    }
    let endian = match &bytes[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => Endian::Little,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => Endian::Big,
        _ => return Err(BackendError),
    };
    if endian.u16(&bytes[4..6])? != 2
        || endian.u16(&bytes[6..8])? != 4
        || endian.u32(&bytes[20..24])? != 276
        || endian.u32(&bytes[16..20])? != flow.snaplen().parse::<u32>().map_err(|_| BackendError)?
    {
        return Err(BackendError);
    }
    let snaplen = endian.u32(&bytes[16..20])? as usize;
    let mut remaining = &bytes[24..];
    let mut records = 0;
    let mut counters = BTreeMap::<u32, (u64, u64)>::new();
    while !remaining.is_empty() {
        let header = remaining.get(..16).ok_or(BackendError)?;
        let cap = endian.u32(&header[8..12])? as usize;
        let original = endian.u32(&header[12..16])?;
        if cap > snaplen || cap > original as usize {
            return Err(BackendError);
        }
        let data = remaining.get(16..16 + cap).ok_or(BackendError)?;
        records += 1;
        if records > PACKET_LIMIT {
            return Err(BackendError);
        }
        if let Some((index, len)) = packet(data, original, flow, interfaces)? {
            let c = counters.entry(index).or_default();
            c.0 += 1;
            c.1 += len;
        }
        remaining = &remaining[16 + cap..];
    }
    Ok(ParsedCapture { records, counters })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_tuple_and_outbound_direction_only() {
        let flow = FlowTuple {
            protocol: FlowProtocol::Udp,
            local: "192.0.2.1:1234".parse().unwrap(),
            peer: "192.0.2.2:443".parse().unwrap(),
        };
        let mut data = [0u8; 44];
        data[..2].copy_from_slice(&0x0800u16.to_be_bytes());
        data[4..8].copy_from_slice(&2u32.to_be_bytes());
        data[10] = 4;
        data[20] = 0x45;
        data[22..24].copy_from_slice(&28u16.to_be_bytes());
        data[29] = 17;
        data[32..36].copy_from_slice(&[192, 0, 2, 1]);
        data[36..40].copy_from_slice(&[192, 0, 2, 2]);
        data[40..42].copy_from_slice(&1234u16.to_be_bytes());
        data[42..44].copy_from_slice(&443u16.to_be_bytes());
        let interfaces = BTreeMap::from([(2, InterfaceKind::Veth)]);
        assert_eq!(packet(&data, 48, flow, &interfaces).unwrap(), Some((2, 28)));
        data[10] = 0;
        assert_eq!(packet(&data, 48, flow, &interfaces).unwrap(), None);
        data[10] = 4;
        data[43] ^= 1;
        assert!(packet(&data, 48, flow, &interfaces).is_err());
        assert!(packet(&data[..30], 48, flow, &interfaces).is_err());
    }
    #[test]
    fn rejects_truncated_record_and_wrong_link_type() {
        let flow = FlowTuple {
            protocol: FlowProtocol::Udp,
            local: "192.0.2.1:1234".parse().unwrap(),
            peer: "192.0.2.2:443".parse().unwrap(),
        };
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0, 20, 1, 0, 0,
        ];
        let interfaces = BTreeMap::new();
        assert_eq!(parse(&bytes, flow, &interfaces).unwrap().records, 0);
        bytes.push(0);
        assert!(parse(&bytes, flow, &interfaces).is_err());
        bytes.pop();
        bytes[20] = 1;
        assert!(parse(&bytes, flow, &interfaces).is_err());
    }
    #[test]
    fn refuses_wildcards_and_mixed_families() {
        let flow = FlowTuple {
            protocol: FlowProtocol::Tcp,
            local: "0.0.0.0:1234".parse().unwrap(),
            peer: "192.0.2.2:443".parse().unwrap(),
        };
        assert!(flow.filter().is_err());
    }
}
