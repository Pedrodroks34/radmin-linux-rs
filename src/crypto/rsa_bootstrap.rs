use openssl::bn::{BigNum, BigNumContext};
use thiserror::Error;

pub const MARKER: [u8; 4] = [3, 0, 0, 0];
pub const MESSAGE_LENGTH: usize = 76;
pub const SECRET_LENGTH: usize = 64;
pub const EXPONENT: u32 = 65537;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Purpose {
    Register = 3,
    Attach = 4,
    Broker = 5,
}

impl TryFrom<u32> for Purpose {
    type Error = BootstrapError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            3 => Ok(Purpose::Register),
            4 => Ok(Purpose::Attach),
            5 => Ok(Purpose::Broker),
            _ => Err(BootstrapError::InvalidPurpose(value)),
        }
    }
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

const fn decode_hex192(s: &[u8; 384]) -> [u8; 192] {
    let mut out = [0u8; 192];
    let mut i = 0;
    while i < 192 {
        out[i] = (hex_nibble(s[i * 2]) << 4) | hex_nibble(s[i * 2 + 1]);
        i += 1;
    }
    out
}

pub const OFFICIAL_MODULUS: [u8; 192] = decode_hex192(b"e5a22d757626a24793eccf9574b33e3c8a77c2fd468a44ab335095be04336584d9f47a9728f07478b161d3a004fca4fd36da5f28d436c51bcd0baa515909fc2a3697941554747892e205cc165e53d7758175738a4350f22583b2f415aabe3810b5fc60d3958c257523355152c0fca6b6167864514af08b0a0017c76d69d54dff12b63cd7b3d83da7d13315dad870e6f4813a0c58a4d0a7e4d783a4dc2d3b3fa71528549a71c415e02428cf75626d1ef8a7bc654d44efbc249bd5e3ac1dbbba0d");

pub const TEST_N: [u8; 192] = decode_hex192(b"d16eb85104ef6711915c6fd31fa6dc461e76120f5ebf54e756b33e898adf91eaffd304a313d4fde50d8e7d19d1220634447f99e846efe19b2cd1c5156a6652d7bcde397fab1e58469e61acd1e77b8ea912aa43b171a092506ca0b07e41a6c20fd70866da7c37a42b22be95fd097ec6636f85c3a7aa503a20720ceabd90dfac7c51a280cfbab6aac7c1781f9e06b9b99afdb30441546c9fa631ee8cfade1dc2856d22e25332e128066368a7df0e11d7b4119c401d167ef66fdaeb0864a36300cb");

pub const TEST_D: [u8; 192] = decode_hex192(b"979df557ca1fdad910080078b28065156a36060b1487a55ab91c9898906e1c4029a645c41db6637c705d085a2959dd6df76cfd29f838ef761c735c9f8d60b876b0a79caebd5e01805666d5eb3c0eea0fa2909ae31a24a9e8094c2799afc39ed6f36df08fe4acfd104cf43b8017a3a3877c9f699547cc26d934467353965f781913dfa89b09cd66ba1094667dc89ad19c415e4316dcb41725f5be10a51776868cc1baa60b713cfc37e632f5087edd2870ef60e84dd672e60bdbdd1c36fbb497b9");

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BootstrapError {
    #[error("bad key")]
    BadKey,
    #[error("bad block")]
    BadBlock,
    #[error("invalid purpose: {0}")]
    InvalidPurpose(u32),
    #[error("openSSL error: {0}")]
    OpenSslError(String),
    #[error("invalid length: expected {expected}, got {got}")]
    InvalidLength { expected: usize, got: usize },
    #[error("padding byte must be non-zero")]
    ZeroPaddingByte,
}

impl From<openssl::error::ErrorStack> for BootstrapError {
    fn from(err: openssl::error::ErrorStack) -> Self {
        BootstrapError::OpenSslError(err.to_string())
    }
}

pub fn build_message(purpose: u32, z: &[u8; SECRET_LENGTH]) -> [u8; MESSAGE_LENGTH] {
    let mut m = [0u8; MESSAGE_LENGTH];
    m[0..4].copy_from_slice(&MARKER);
    m[4..8].copy_from_slice(&0x4bu32.to_le_bytes());
    m[8..12].copy_from_slice(&purpose.to_le_bytes());
    m[12..].copy_from_slice(z);
    m
}

pub fn padding_length(k: usize) -> usize {
    k - MESSAGE_LENGTH - 3
}

pub struct PublicKey {
    n: BigNum,
    e: BigNum,
    k: usize,
}

impl PublicKey {
    pub fn from_bytes_be(n_bytes: &[u8]) -> Result<Self, BootstrapError> {
        if n_bytes.len() < 87 || n_bytes.len() > 1024 || n_bytes[0] == 0 {
            return Err(BootstrapError::BadKey);
        }
        let last = *n_bytes.last().unwrap();
        if last.is_multiple_of(2) {
            return Err(BootstrapError::BadKey);
        }
        let n = BigNum::from_slice(n_bytes)?;
        let e = BigNum::from_u32(EXPONENT)?;
        Ok(Self {
            n,
            e,
            k: n_bytes.len(),
        })
    }

    pub fn official() -> Result<Self, BootstrapError> {
        Self::from_bytes_be(&OFFICIAL_MODULUS)
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn padding_length(&self) -> usize {
        padding_length(self.k)
    }

    pub fn encrypt<'a>(
        &self,
        msg: &[u8; MESSAGE_LENGTH],
        ps: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], BootstrapError> {
        if ps.len() != self.padding_length() {
            return Err(BootstrapError::InvalidLength {
                expected: self.padding_length(),
                got: ps.len(),
            });
        }
        if ps.contains(&0) {
            return Err(BootstrapError::ZeroPaddingByte);
        }
        let k = self.k;
        if out.len() < k {
            return Err(BootstrapError::InvalidLength {
                expected: k,
                got: out.len(),
            });
        }
        let mut em = vec![0u8; k];
        em[0] = 0;
        em[1] = 2;
        em[2..2 + ps.len()].copy_from_slice(ps);
        em[2 + ps.len()] = 0;
        em[k - MESSAGE_LENGTH..k].copy_from_slice(msg);
        let mut ctx = BigNumContext::new()?;
        let x = BigNum::from_slice(&em)?;
        let mut c = BigNum::new()?;
        c.mod_exp(&x, &self.e, &self.n, &mut ctx)?;
        let cb = c.to_vec_padded(k as i32)?;
        out[0..k].copy_from_slice(&cb);
        Ok(&out[0..k])
    }
}

pub struct PrivateKey {
    public: PublicKey,
    d: BigNum,
}

impl PrivateKey {
    pub fn from_parts(public: PublicKey, d_bytes: &[u8]) -> Result<Self, BootstrapError> {
        let d = BigNum::from_slice(d_bytes)?;
        Ok(Self { public, d })
    }

    pub fn decrypt(&self, block: &[u8]) -> Result<Bootstrap, BootstrapError> {
        let k = self.public.k;
        if block.len() != k {
            return Err(BootstrapError::BadBlock);
        }
        let mut ctx = BigNumContext::new()?;
        let x = BigNum::from_slice(block)?;
        let mut y = BigNum::new()?;
        y.mod_exp(&x, &self.d, &self.public.n, &mut ctx)?;
        let em = y.to_vec_padded(k as i32)?;
        if em[0] != 0 || em[1] != 2 {
            return Err(BootstrapError::BadBlock);
        }
        let sep = em[2..k]
            .iter()
            .position(|&b| b == 0)
            .ok_or(BootstrapError::BadBlock)?;
        if sep < 8 {
            return Err(BootstrapError::BadBlock);
        }
        let m = &em[2 + sep + 1..k];
        if m.len() != MESSAGE_LENGTH {
            return Err(BootstrapError::BadBlock);
        }
        if u32::from_le_bytes([m[0], m[1], m[2], m[3]]) != 3
            || u32::from_le_bytes([m[4], m[5], m[6], m[7]]) != 0x4b
        {
            return Err(BootstrapError::BadBlock);
        }
        let purpose = Purpose::try_from(u32::from_le_bytes([m[8], m[9], m[10], m[11]]))?;
        let mut z = [0u8; SECRET_LENGTH];
        z.copy_from_slice(&m[12..12 + SECRET_LENGTH]);
        Ok(Bootstrap { purpose, z })
    }
}

pub struct Bootstrap {
    pub purpose: Purpose,
    pub z: [u8; SECRET_LENGTH],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v9_build_message_register() {
        let mut z = [0u8; 64];
        for (i, b) in z.iter_mut().enumerate() {
            *b = (0x40u8 + i as u8);
        }
        let m = build_message(3, &z);
        let mut expected = [0u8; MESSAGE_LENGTH];
        expected[0..4].copy_from_slice(&3u32.to_le_bytes());
        expected[4..8].copy_from_slice(&0x4bu32.to_le_bytes());
        expected[8..12].copy_from_slice(&3u32.to_le_bytes());
        expected[12..].copy_from_slice(&z);
        assert_eq!(m, expected);
    }

    #[test]
    fn v9_padding_length_official() {
        let key = PublicKey::official().expect("official key");
        assert_eq!(key.padding_length(), 113);
    }

    #[test]
    fn v9_encrypt_official_key() {
        let key = PublicKey::official().expect("official key");
        let mut z = [0u8; 64];
        for (i, b) in z.iter_mut().enumerate() {
            *b = (0x40u8 + i as u8);
        }
        let m = build_message(3, &z);
        let mut ps = [0u8; 113];
        for (i, b) in ps.iter_mut().enumerate() {
            *b = ((37 * i + 11) % 255 + 1) as u8;
        }
        let mut out = [0u8; 192];
        let ct = key.encrypt(&m, &ps, &mut out).expect("encrypt");
        const V9_CT_HEX: &[u8; 384] = b"34c563e866acfd3b9e60c5a051ef80ae4f3a358fd4bd2c54f7accd6423474999f724107c471e2f287b1aafb6c4a635141f26bfffef59f85e67b39872970a359763ce2b594eb53e6040409348808d26f988cd309f756fee8138bc344050ec31b33875796b7438a367addac788078438e3a6d88fb96226a9836b0c211295ab354c6c215947e368b782871087ca5ce64f53b88de4ebed8a7545a66707077ecca65de3326311c12972c9ef3c8689c153e827067654f663b63b2f83c918dd45bda419";
        const V9_CT: [u8; 192] = decode_hex192(V9_CT_HEX);
        assert_eq!(ct, V9_CT);
    }

    #[test]
    fn roundtrip_test_key_pair() {
        let pub_key = PublicKey::from_bytes_be(&TEST_N).expect("test n");
        let mut z = [0u8; 64];
        for (i, b) in z.iter_mut().enumerate() {
            *b = (i * 3 + 1) as u8;
        }
        let m = build_message(4, &z);
        let mut ps = [0u8; 113];
        for (i, b) in ps.iter_mut().enumerate() {
            *b = (i % 250 + 1) as u8;
        }
        let mut out = [0u8; 192];
        let block = pub_key.encrypt(&m, &ps, &mut out).expect("encrypt");
        let priv_key = PrivateKey::from_parts(pub_key, &TEST_D).expect("test d");
        let boot = priv_key.decrypt(block).expect("decrypt");
        assert_eq!(boot.purpose, Purpose::Attach);
        assert_eq!(boot.z, z);

        let mut damaged = block.to_vec();
        damaged[100] ^= 1;
        assert!(priv_key.decrypt(&damaged).is_err());
        assert!(priv_key.decrypt(&block[..191]).is_err());
    }

    #[test]
    fn invalid_keys_rejected() {
        assert!(PublicKey::from_bytes_be(&[0xffu8; 86]).is_err());
        let mut with_zero = [0u8; 193];
        with_zero[0] = 0;
        with_zero[1..].copy_from_slice(&OFFICIAL_MODULUS);
        assert!(PublicKey::from_bytes_be(&with_zero).is_err());
        let mut par = OFFICIAL_MODULUS;
        par[191] ^= 1;
        assert!(PublicKey::from_bytes_be(&par).is_err());
    }
}
