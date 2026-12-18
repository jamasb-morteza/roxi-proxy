use super::RouteSpec;
use crate::contracts::BackendError;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4RouteTarget {
    pub destination: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub source: Option<Ipv4Addr>,
}

impl Ipv4RouteTarget {
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.prefix_len > 32 {
            return Err(BackendError);
        }
        let mask = if self.prefix_len == 0 {
            0u32
        } else {
            u32::MAX << (32 - self.prefix_len)
        };
        if (u32::from(self.destination) & !mask) != 0 {
            return Err(BackendError);
        }
        if let Some(gw) = self.gateway
            && (gw.is_unspecified() || gw.is_loopback() || gw.is_multicast())
        {
            return Err(BackendError);
        }
        if let Some(src) = self.source
            && (src.is_unspecified() || src.is_loopback() || src.is_multicast())
        {
            return Err(BackendError);
        }
        Ok(())
    }

    pub fn ip_dst_arg(&self) -> String {
        if self.prefix_len == 0 {
            "default".to_owned()
        } else {
            format!("{}/{}", self.destination, self.prefix_len)
        }
    }

    pub fn json_dst(&self) -> String {
        if self.prefix_len == 0 {
            "default".to_owned()
        } else if self.prefix_len == 32 {
            self.destination.to_string()
        } else {
            format!("{}/{}", self.destination, self.prefix_len)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6RouteTarget {
    pub destination: Ipv6Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv6Addr>,
    pub source: Option<Ipv6Addr>,
}

impl Ipv6RouteTarget {
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.prefix_len > 128 {
            return Err(BackendError);
        }
        let mask = if self.prefix_len == 0 {
            0u128
        } else {
            u128::MAX << (128 - self.prefix_len)
        };
        if (u128::from(self.destination) & !mask) != 0 {
            return Err(BackendError);
        }
        if let Some(gw) = self.gateway
            && (gw.is_unspecified() || gw.is_loopback() || gw.is_multicast())
        {
            return Err(BackendError);
        }
        if let Some(src) = self.source
            && (src.is_unspecified() || src.is_loopback() || src.is_multicast())
        {
            return Err(BackendError);
        }
        Ok(())
    }

    pub fn ip_dst_arg(&self) -> String {
        if self.prefix_len == 0 {
            "default".to_owned()
        } else {
            format!("{}/{}", self.destination, self.prefix_len)
        }
    }

    pub fn json_dst(&self) -> String {
        if self.prefix_len == 0 {
            "default".to_owned()
        } else if self.prefix_len == 128 {
            self.destination.to_string()
        } else {
            format!("{}/{}", self.destination, self.prefix_len)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedProviderPlan {
    pub egress_ifname: String,
    pub ipv4: Option<Ipv4RouteTarget>,
    pub ipv6: Option<Ipv6RouteTarget>,
}

impl SelectedProviderPlan {
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.egress_ifname.is_empty()
            || self.egress_ifname.len() > 15
            || self.egress_ifname == "lo"
            || !self
                .egress_ifname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(BackendError);
        }
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(BackendError);
        }
        if let Some(v4) = &self.ipv4 {
            v4.validate()?;
        }
        if let Some(v6) = &self.ipv6 {
            v6.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchoredRouteIdentity {
    pub marker: String,
    pub table_name: String,
    pub table_id: u32,
    pub priority: u32,
    pub fwmark: u32,
    pub protocol: u8,
}

impl AnchoredRouteIdentity {
    pub fn derive(spec: &RouteSpec) -> Self {
        let marker = spec.ownership_marker();
        let suffix = marker.strip_prefix("rp1-").unwrap_or(&marker);
        let table_name = format!("rp_route_{suffix}");
        let seed = format!("roxiproxy-anchored-route-id-v1:{marker}");
        let hash = digest(&SHA256, seed.as_bytes());
        let d = hash.as_ref();

        let table_id = 40_000 + (u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 20_000);
        let priority = 15_000 + (u32::from_be_bytes([d[4], d[5], d[6], d[7]]) % 15_000);
        let fwmark = 0x1000_0000 | (u32::from_be_bytes([d[8], d[9], d[10], d[11]]) & 0x0FFF_FFFF);
        let protocol = 160 + (d[12] % 64);

        Self {
            marker,
            table_name,
            table_id,
            priority,
            fwmark,
            protocol,
        }
    }

    pub fn fwmark_hex(&self) -> String {
        format!("0x{:x}", self.fwmark)
    }

    pub fn table_id_str(&self) -> String {
        self.table_id.to_string()
    }

    pub fn protocol_str(&self) -> String {
        self.protocol.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Owner, RevisionFence, RouteKey, RouteOwner};

    fn sample_spec(slot: u64, generation: u64, boot_byte: u8, profile: u64) -> RouteSpec {
        RouteSpec {
            key: RouteKey { slot, generation },
            owner: RouteOwner {
                peer: Owner {
                    uid: 1000,
                    pid: 4242,
                },
                start_ticks: 9001,
                scope_device: 10,
                scope_inode: 20,
                net_device: 30,
                net_inode: 40,
                user_device: 50,
                user_inode: 60,
                boot_id: [boot_byte; 16],
            },
            revisions: RevisionFence {
                application: 1,
                group: Some(2),
                profile,
            },
        }
    }

    #[test]
    fn identity_derivation_is_deterministic_unique_and_bounded() {
        let base = sample_spec(61, 1, 0xaa, 1);
        let a = AnchoredRouteIdentity::derive(&base);
        assert_eq!(a, AnchoredRouteIdentity::derive(&base));
        assert!(a.marker.starts_with("rp1-"));
        assert_eq!(a.marker.len(), 36);
        assert_eq!(a.table_name, format!("rp_route_{}", &a.marker[4..]));
        assert!((40_000..=59_999).contains(&a.table_id));
        assert!((15_000..=29_999).contains(&a.priority));
        assert!((0x1000_0000..=0x1FFF_FFFF).contains(&a.fwmark));
        assert!((160..=223).contains(&a.protocol));
        assert_eq!(a.fwmark_hex().len(), 10);
        assert_eq!(a.table_id_str(), a.table_id.to_string());
        assert_eq!(a.protocol_str(), a.protocol.to_string());

        let diff_boot = AnchoredRouteIdentity::derive(&sample_spec(61, 1, 0xab, 1));
        let diff_slot = AnchoredRouteIdentity::derive(&sample_spec(62, 1, 0xaa, 1));
        let diff_gen = AnchoredRouteIdentity::derive(&sample_spec(61, 2, 0xaa, 1));
        let diff_rev = AnchoredRouteIdentity::derive(&sample_spec(61, 1, 0xaa, 2));
        for other in [diff_boot, diff_slot, diff_gen, diff_rev] {
            assert_ne!(a.marker, other.marker);
            assert_ne!(a.table_name, other.table_name);
            assert_ne!(a, other);
        }
    }

    #[test]
    fn route_targets_normalize_and_reject_invalid_cidr_and_addresses() {
        let v4_default = Ipv4RouteTarget {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
            source: Some(Ipv4Addr::new(198, 18, 11, 1)),
        };
        v4_default.validate().unwrap();
        assert_eq!(v4_default.ip_dst_arg(), "default");
        assert_eq!(v4_default.json_dst(), "default");

        let v4_host = Ipv4RouteTarget {
            destination: Ipv4Addr::new(198, 18, 100, 2),
            prefix_len: 32,
            gateway: None,
            source: None,
        };
        v4_host.validate().unwrap();
        assert_eq!(v4_host.ip_dst_arg(), "198.18.100.2/32");
        assert_eq!(v4_host.json_dst(), "198.18.100.2");

        let v4_net = Ipv4RouteTarget {
            destination: Ipv4Addr::new(198, 18, 100, 0),
            prefix_len: 24,
            gateway: None,
            source: None,
        };
        v4_net.validate().unwrap();
        assert_eq!(v4_net.ip_dst_arg(), "198.18.100.0/24");
        assert_eq!(v4_net.json_dst(), "198.18.100.0/24");

        // Non-zero host bits for /24 or /0 must be rejected.
        assert!(
            Ipv4RouteTarget {
                destination: Ipv4Addr::new(198, 18, 100, 1),
                prefix_len: 24,
                gateway: None,
                source: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            Ipv4RouteTarget {
                destination: Ipv4Addr::new(198, 18, 100, 1),
                prefix_len: 0,
                gateway: None,
                source: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            Ipv4RouteTarget {
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 33,
                gateway: None,
                source: None,
            }
            .validate()
            .is_err()
        );
        for bad in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(
                Ipv4RouteTarget {
                    destination: Ipv4Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: Some(bad),
                    source: None,
                }
                .validate()
                .is_err()
            );
            assert!(
                Ipv4RouteTarget {
                    destination: Ipv4Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: None,
                    source: Some(bad),
                }
                .validate()
                .is_err()
            );
        }

        let v6_host = Ipv6RouteTarget {
            destination: "fd00:100::2".parse().unwrap(),
            prefix_len: 128,
            gateway: Some("fd00:11::2".parse().unwrap()),
            source: Some("fd00:11::1".parse().unwrap()),
        };
        v6_host.validate().unwrap();
        assert_eq!(v6_host.ip_dst_arg(), "fd00:100::2/128");
        assert_eq!(v6_host.json_dst(), "fd00:100::2");

        let v6_default = Ipv6RouteTarget {
            destination: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
            gateway: None,
            source: None,
        };
        v6_default.validate().unwrap();
        assert_eq!(v6_default.ip_dst_arg(), "default");
        assert_eq!(v6_default.json_dst(), "default");

        assert!(
            Ipv6RouteTarget {
                destination: "fd00:100::1".parse().unwrap(),
                prefix_len: 64,
                gateway: None,
                source: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            Ipv6RouteTarget {
                destination: Ipv6Addr::UNSPECIFIED,
                prefix_len: 129,
                gateway: None,
                source: None,
            }
            .validate()
            .is_err()
        );
        for bad in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert!(
                Ipv6RouteTarget {
                    destination: Ipv6Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: Some(bad),
                    source: None,
                }
                .validate()
                .is_err()
            );
            assert!(
                Ipv6RouteTarget {
                    destination: Ipv6Addr::UNSPECIFIED,
                    prefix_len: 0,
                    gateway: None,
                    source: Some(bad),
                }
                .validate()
                .is_err()
            );
        }

        // Plan checks: reject lo, empty, overlong, bad chars, and no-family plans.
        for bad_if in [
            "",
            "lo",
            "very_long_ifname_16",
            "rp sel",
            "rp/sel",
            "rp\nsel",
        ] {
            assert!(
                SelectedProviderPlan {
                    egress_ifname: bad_if.to_owned(),
                    ipv4: Some(v4_host),
                    ipv6: None,
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            SelectedProviderPlan {
                egress_ifname: "rp_sel".to_owned(),
                ipv4: None,
                ipv6: None,
            }
            .validate()
            .is_err()
        );
        SelectedProviderPlan {
            egress_ifname: "rp_sel-1".to_owned(),
            ipv4: Some(v4_host),
            ipv6: Some(v6_host),
        }
        .validate()
        .unwrap();
    }
}
