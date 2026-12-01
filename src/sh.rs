//! SH (Secure Handshake) helper functions for private network verifier.

use crate::session::control_handshake::get_srp_prime_n;
use anyhow::Result;
use crc::{Crc, CRC_64_WE};
use openssl::bn::{BigNum, BigNumContext};
use openssl::sha::sha1;
use zeroize::Zeroizing;

pub const VERIFIER_SALT_LENGTH: usize = 32;
pub const MAX_VERIFIER_BLOB: usize = 4 + VERIFIER_SALT_LENGTH + 192;

/// Computa o networkId: CRC-64/WE das unidades UTF-16 do nome em little-endian.
pub fn network_id(name: &str) -> Result<u64, std::string::FromUtf16Error> {
    let crc = Crc::<u64>::new(&CRC_64_WE);
    let mut digest = crc.digest();
    for c in name.encode_utf16() {
        digest.update(&c.to_le_bytes());
    }
    Ok(digest.finalize())
}

/// Gera o blob do verificador de uma rede privada (§9.3).
/// password deve ser os bytes da senha em UTF-8 seguidos de 0x00.
pub fn verifier_blob(
    id: u64,
    password: &[u8],
    salt: &[u8; VERIFIER_SALT_LENGTH],
    out: &mut [u8; MAX_VERIFIER_BLOB],
) -> Result<usize> {
    let n = get_srp_prime_n()?;
    let mut ctx = BigNumContext::new()?;

    let x = compute_srp_x(id, password, salt)?;

    if x == BigNum::from_u32(0)? {
        return Err(anyhow::anyhow!("Degenerate"));
    }

    out[0..4].copy_from_slice(&(VERIFIER_SALT_LENGTH as u32).to_le_bytes());
    out[4..36].copy_from_slice(salt);

    let g = BigNum::from_u32(5)?;
    let mut v = BigNum::new()?;
    v.mod_exp(&g, &x, &n, &mut ctx)?;

    let v_bytes = v.to_vec();
    let v_len = std::cmp::min(v_bytes.len(), 192);
    let start = 192 - v_len;
    out[36 + start..36 + start + v_len].copy_from_slice(&v_bytes[v_bytes.len() - v_len..]);

    Ok(36 + v_len)
}

fn compute_srp_x(id: u64, password: &[u8], salt: &[u8]) -> Result<BigNum> {
    let mut cred_buf = Zeroizing::new(Vec::with_capacity(8 + 1 + password.len()));
    cred_buf.extend_from_slice(&id.to_le_bytes());
    cred_buf.push(0);
    cred_buf.extend_from_slice(password);
    let h1 = Zeroizing::new(sha1(&cred_buf));

    let mut x_buf = Zeroizing::new(Vec::with_capacity(salt.len() + h1.len()));
    x_buf.extend_from_slice(salt);
    x_buf.extend_from_slice(&*h1);
    let x_bytes = Zeroizing::new(sha1(&x_buf));

    BigNum::from_slice(&*x_bytes).map_err(|e| anyhow::anyhow!("falha ao carregar BN: {e}"))
}
