use crate::crypto::larper_channel::{self, Channel};
use crate::Result;

pub const HANDSHAKE_VERSION: u32 = 1;

const KIND_KEEPALIVE: u8 = 0;
const KIND_S1: u8 = 1;
const KIND_S2: u8 = 2;
const KIND_S3: u8 = 3;

const S1_SIZE: usize = 19;
const S2_SIZE: usize = 15;
const S3_SIZE: usize = 9;
const KEEPALIVE_SIZE: usize = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1 {
    pub version: u32,
    pub mac: [u8; 6],
    pub rid: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S2 {
    pub status: u32,
    pub version: u32,
    pub mac_peer: [u8; 6],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3 {
    pub status: u32,
    pub version: u32,
}

pub struct Handshake {
    next_sequence: u64,
}

impl Default for Handshake {
    fn default() -> Self {
        Self::new()
    }
}

impl Handshake {
    pub fn new() -> Self {
        Self { next_sequence: 0 }
    }

    pub fn next_sequence(&mut self) -> u64 {
        let seq = self.next_sequence;
        self.next_sequence = seq.wrapping_add(1);
        seq
    }

    pub fn build_s1(&self, version: u32, mac: [u8; 6], rid: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(S1_SIZE);
        buf.push(KIND_S1);
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&mac);
        buf.extend_from_slice(&rid.to_le_bytes());
        buf
    }

    pub fn parse_s1(buf: &[u8]) -> Result<S1> {
        if buf.len() != S1_SIZE {
            return Err(anyhow::anyhow!(
                "truncated S1: expected {} bytes, got {}",
                S1_SIZE,
                buf.len()
            ));
        }
        if buf[0] != KIND_S1 {
            return Err(anyhow::anyhow!("unknown handshake kind {}", buf[0]));
        }
        let mut version_bytes = [0u8; 4];
        version_bytes.copy_from_slice(&buf[1..5]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&buf[5..11]);
        let mut rid_bytes = [0u8; 8];
        rid_bytes.copy_from_slice(&buf[11..19]);
        Ok(S1 {
            version: u32::from_le_bytes(version_bytes),
            mac,
            rid: u64::from_le_bytes(rid_bytes),
        })
    }

    pub fn build_s2(&self, version: u32, mac_peer: [u8; 6]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(S2_SIZE);
        buf.push(KIND_S2);
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&mac_peer);
        buf
    }

    pub fn parse_s2(buf: &[u8]) -> Result<S2> {
        if buf.len() != S2_SIZE {
            return Err(anyhow::anyhow!(
                "truncated S2: expected {} bytes, got {}",
                S2_SIZE,
                buf.len()
            ));
        }
        if buf[0] != KIND_S2 {
            return Err(anyhow::anyhow!("unknown handshake kind {}", buf[0]));
        }
        let mut status_bytes = [0u8; 4];
        status_bytes.copy_from_slice(&buf[1..5]);
        let mut version_bytes = [0u8; 4];
        version_bytes.copy_from_slice(&buf[5..9]);
        let mut mac_peer = [0u8; 6];
        mac_peer.copy_from_slice(&buf[9..15]);
        Ok(S2 {
            status: u32::from_le_bytes(status_bytes),
            version: u32::from_le_bytes(version_bytes),
            mac_peer,
        })
    }

    pub fn build_s3(&self, version: u32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(S3_SIZE);
        buf.push(KIND_S3);
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&version.to_le_bytes());
        buf
    }

    pub fn parse_s3(buf: &[u8]) -> Result<S3> {
        if buf.len() != S3_SIZE {
            return Err(anyhow::anyhow!(
                "truncated S3: expected {} bytes, got {}",
                S3_SIZE,
                buf.len()
            ));
        }
        if buf[0] != KIND_S3 {
            return Err(anyhow::anyhow!("unknown handshake kind {}", buf[0]));
        }
        let mut status_bytes = [0u8; 4];
        status_bytes.copy_from_slice(&buf[1..5]);
        let mut version_bytes = [0u8; 4];
        version_bytes.copy_from_slice(&buf[5..9]);
        Ok(S3 {
            status: u32::from_le_bytes(status_bytes),
            version: u32::from_le_bytes(version_bytes),
        })
    }

    pub fn build_keepalive(&mut self) -> Vec<u8> {
        let seq = self.next_sequence();
        let mut buf = Vec::with_capacity(KEEPALIVE_SIZE);
        buf.push(KIND_KEEPALIVE);
        buf.extend_from_slice(&seq.to_le_bytes());
        buf
    }

    pub fn parse_keepalive(buf: &[u8]) -> Result<u64> {
        if buf.len() != KEEPALIVE_SIZE || buf[0] != KIND_KEEPALIVE {
            return Err(anyhow::anyhow!("malformed keepalive"));
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&buf[1..9]);
        Ok(u64::from_le_bytes(seq_bytes))
    }

    pub fn channel(&self, key: [u8; larper_channel::KEY_SIZE]) -> Channel {
        Channel::init(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s1_format() {
        let hs = Handshake::new();
        let s1 = hs.build_s1(1, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 0x123456789abcdef0);
        assert_eq!(s1.len(), S1_SIZE);
        assert_eq!(s1[0], KIND_S1);
        let parsed = Handshake::parse_s1(&s1).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(parsed.rid, 0x123456789abcdef0);
    }

    #[test]
    fn test_s2_format() {
        let hs = Handshake::new();
        let s2 = hs.build_s2(1, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(s2.len(), S2_SIZE);
        assert_eq!(s2[0], KIND_S2);
        let parsed = Handshake::parse_s2(&s2).unwrap();
        assert_eq!(parsed.status, 0);
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.mac_peer, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    }

    #[test]
    fn test_s3_format() {
        let hs = Handshake::new();
        let s3 = hs.build_s3(1);
        assert_eq!(s3.len(), S3_SIZE);
        assert_eq!(s3[0], KIND_S3);
        let parsed = Handshake::parse_s3(&s3).unwrap();
        assert_eq!(parsed.status, 0);
        assert_eq!(parsed.version, 1);
    }

    #[test]
    fn test_malformed_keepalive() {
        assert!(Handshake::parse_keepalive(&[]).is_err());
        assert!(Handshake::parse_keepalive(&[0]).is_err());
        assert!(Handshake::parse_keepalive(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(Handshake::parse_keepalive(&[1, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn test_unknown_kind_rejected() {
        assert!(
            Handshake::parse_s1(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .is_err()
        );
        assert!(Handshake::parse_s2(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(Handshake::parse_s3(&[9, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn test_next_sequence() {
        let mut hs = Handshake::new();
        assert_eq!(hs.next_sequence(), 0);
        assert_eq!(hs.next_sequence(), 1);
        assert_eq!(hs.next_sequence(), 2);
    }

    #[test]
    fn test_keepalive_uses_sequence() {
        let mut hs = Handshake::new();
        let ka = hs.build_keepalive();
        assert_eq!(ka.len(), KEEPALIVE_SIZE);
        assert_eq!(ka[0], KIND_KEEPALIVE);
        let seq = Handshake::parse_keepalive(&ka).unwrap();
        assert_eq!(seq, 0);

        let ka2 = hs.build_keepalive();
        let seq2 = Handshake::parse_keepalive(&ka2).unwrap();
        assert_eq!(seq2, 1);
        assert_ne!(ka, ka2);
    }

    #[test]
    fn test_s1_truncated_rejected() {
        let hs = Handshake::new();
        let s1 = hs.build_s1(1, [0; 6], 0);
        for len in 0..S1_SIZE {
            assert!(Handshake::parse_s1(&s1[..len]).is_err());
        }
    }

    #[test]
    fn test_s2_truncated_rejected() {
        let hs = Handshake::new();
        let s2 = hs.build_s2(1, [0; 6]);
        for len in 0..S2_SIZE {
            assert!(Handshake::parse_s2(&s2[..len]).is_err());
        }
    }

    #[test]
    fn test_s3_truncated_rejected() {
        let hs = Handshake::new();
        let s3 = hs.build_s3(1);
        for len in 0..S3_SIZE {
            assert!(Handshake::parse_s3(&s3[..len]).is_err());
        }
    }

    #[test]
    fn test_channel_creation() {
        let hs = Handshake::new();
        let key = [0x42u8; larper_channel::KEY_SIZE];
        let ch = hs.channel(key);
        assert_eq!(ch.iv_enc(), &[0u8; larper_channel::BLOCK_SIZE]);
    }
}
