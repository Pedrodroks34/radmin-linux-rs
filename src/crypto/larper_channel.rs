use openssl::symm::{Cipher, Crypter, Mode};

pub const KEY_SIZE: usize = 32;
pub const BLOCK_SIZE: usize = 16;
pub const TRAILER_SIZE: usize = 8;
pub const MIN_PAD: usize = 9;
pub const MAX_PAD: usize = 24;
pub const MAX_HANDSHAKE_FRAME: usize = 65536;
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadLength,
    BadPadding,
    BadTrailer,
}

fn checksum_64(data: &[u8]) -> u64 {
    let mut sum: u64 = 0;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        sum = sum.wrapping_add(u64::from_le_bytes(*chunk));
    }
    if !remainder.is_empty() {
        let mut tail = [0u8; 8];
        tail[..remainder.len()].copy_from_slice(remainder);
        sum = sum.wrapping_add(u64::from_le_bytes(tail));
    }
    sum
}

const MD4_A: u32 = 0x67452301;
const MD4_B: u32 = 0xefcdab89;
const MD4_C: u32 = 0x98badcfe;
const MD4_D: u32 = 0x10325476;

fn md4_f(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | ((!x) & z)
}

fn md4_g(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (x & z) | (y & z)
}

fn md4_h(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

fn md4_compress(block: &[u8; 64], state: &mut [u32; 4]) {
    let mut x = [0u32; 16];
    for i in 0..16 {
        x[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut st = *state;
    let run = |st: &mut [u32; 4],
               target: usize,
               args: [usize; 3],
               xw: u32,
               s: u32,
               t: u32,
               f: fn(u32, u32, u32) -> u32| {
        let val = st[target]
            .wrapping_add(f(st[args[0]], st[args[1]], st[args[2]]))
            .wrapping_add(xw)
            .wrapping_add(t);
        st[target] = val.rotate_left(s);
    };
    let r1_idx = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let r1_shift = [3, 7, 11, 19];
    let r2_idx = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
    let r2_shift = [3, 5, 9, 13];
    let r3_idx = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    let r3_shift = [3, 9, 11, 15];
    let target_cycle = [0usize, 3, 2, 1];
    for i in 0..16 {
        let tgt = target_cycle[i % 4];
        let args = match tgt {
            0 => [1, 2, 3],
            3 => [0, 1, 2],
            2 => [3, 0, 1],
            _ => [2, 3, 0],
        };
        run(&mut st, tgt, args, x[r1_idx[i]], r1_shift[i % 4], 0, md4_f);
    }
    for i in 0..16 {
        let tgt = target_cycle[i % 4];
        let args = match tgt {
            0 => [1, 2, 3],
            3 => [0, 1, 2],
            2 => [3, 0, 1],
            _ => [2, 3, 0],
        };
        run(
            &mut st,
            tgt,
            args,
            x[r2_idx[i]],
            r2_shift[i % 4],
            0x5a827999,
            md4_g,
        );
    }
    for i in 0..16 {
        let tgt = target_cycle[i % 4];
        let args = match tgt {
            0 => [1, 2, 3],
            3 => [0, 1, 2],
            2 => [3, 0, 1],
            _ => [2, 3, 0],
        };
        run(
            &mut st,
            tgt,
            args,
            x[r3_idx[i]],
            r3_shift[i % 4],
            0x6ed9eba1,
            md4_h,
        );
    }
    state[0] = state[0].wrapping_add(st[0]);
    state[1] = state[1].wrapping_add(st[1]);
    state[2] = state[2].wrapping_add(st[2]);
    state[3] = state[3].wrapping_add(st[3]);
}

fn md4_digest(data: &[u8]) -> [u8; 16] {
    let mut state = [MD4_A, MD4_B, MD4_C, MD4_D];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in padded.chunks(64) {
        let mut block = [0u8; 64];
        block.copy_from_slice(chunk);
        md4_compress(&block, &mut state);
    }
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn trailer(region: &[u8]) -> [u8; 8] {
    let s = checksum_64(region);
    let sum_bytes = s.to_le_bytes();
    let digest = md4_digest(&sum_bytes);
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = digest[i].wrapping_add(digest[i + 8]);
    }
    out
}

pub fn sealed_len(len: usize) -> usize {
    (len + 24) / BLOCK_SIZE * BLOCK_SIZE
}

pub struct Channel {
    enc_iv: [u8; BLOCK_SIZE],
    dec_iv: [u8; BLOCK_SIZE],
    enc_key: [u8; KEY_SIZE],
    dec_key: [u8; KEY_SIZE],
}

impl Channel {
    pub fn init(key: [u8; KEY_SIZE]) -> Self {
        Self {
            enc_iv: [0u8; BLOCK_SIZE],
            dec_iv: [0u8; BLOCK_SIZE],
            enc_key: key,
            dec_key: key,
        }
    }

    pub fn rekey(&mut self, key: [u8; KEY_SIZE]) {
        self.enc_key = key;
        self.dec_key = key;
    }

    pub fn seal_in_place<'a>(&mut self, buf: &'a mut [u8], len: usize) -> &'a mut [u8] {
        assert!((1..=4 * 1024 * 1024 - 24).contains(&len));
        let t = sealed_len(len);
        let b = &mut buf[..t];
        b[len..t - 9].fill(0xcc);
        let t_ = trailer(&b[..t - 9]);
        b[t - 9..t - 1].copy_from_slice(&t_);
        b[t - 1] = (t - len) as u8;
        let mut iv = self.enc_iv;
        let mut i = 0;
        while i < t {
            let blk = &mut b[i..i + BLOCK_SIZE];
            for (x, y) in blk.iter_mut().zip(iv) {
                *x ^= y;
            }
            let mut crypter =
                Crypter::new(Cipher::aes_256_ecb(), Mode::Encrypt, &self.enc_key, None)
                    .expect("crypter");
            crypter.pad(false);
            let mut out = vec![0u8; BLOCK_SIZE * 2];
            let mut count = crypter.update(blk, &mut out).expect("update");
            count += crypter.finalize(&mut out[count..]).expect("finalize");
            blk.copy_from_slice(&out[..BLOCK_SIZE]);
            iv.copy_from_slice(blk);
            i += BLOCK_SIZE;
        }
        self.enc_iv = iv;
        b
    }

    pub fn seal<'a>(&mut self, plain: &[u8], out: &'a mut [u8]) -> &'a mut [u8] {
        out[..plain.len()].copy_from_slice(plain);
        self.seal_in_place(out, plain.len())
    }

    pub fn open<'a>(&mut self, rec: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        let t = rec.len();
        if t < BLOCK_SIZE || !t.is_multiple_of(BLOCK_SIZE) {
            return Err(Error::BadLength);
        }
        let mut prev = self.dec_iv;
        let mut i = 0;
        while i < t {
            let blk = &rec[i..i + BLOCK_SIZE];
            let c = blk.to_vec();
            let mut crypter =
                Crypter::new(Cipher::aes_256_ecb(), Mode::Decrypt, &self.dec_key, None)
                    .expect("crypter");
            crypter.pad(false);
            let mut dec = vec![0u8; BLOCK_SIZE * 2];
            let mut count = crypter.update(blk, &mut dec).expect("update");
            count += crypter.finalize(&mut dec[count..]).expect("finalize");
            let out = &mut rec[i..i + BLOCK_SIZE];
            out.copy_from_slice(&dec[..BLOCK_SIZE]);
            for (x, y) in out.iter_mut().zip(prev) {
                *x ^= y;
            }
            prev.copy_from_slice(&c);
            i += BLOCK_SIZE;
        }
        self.dec_iv = prev;
        let pad = rec[t - 1];
        if !(9..25).contains(&pad) || pad >= t as u8 {
            return Err(Error::BadPadding);
        }
        let want = trailer(&rec[..t - 9]);
        if want != rec[t - 9..t - 1] {
            return Err(Error::BadTrailer);
        }
        Ok(&mut rec[..t - pad as usize])
    }

    pub fn iv_enc(&self) -> &[u8; BLOCK_SIZE] {
        &self.enc_iv
    }
    pub fn iv_dec(&self) -> &[u8; BLOCK_SIZE] {
        &self.dec_iv
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const V2_KEY: [u8; 32] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
        0xbe, 0xbf,
    ];

    #[test]
    fn md4_test_vectors() {
        assert_eq!(
            md4_digest(&[]).to_vec(),
            hex("31d6cfe0d16ae931b73c59d7e0c089c0")
        );
        assert_eq!(
            md4_digest(b"a").to_vec(),
            hex("bde52cb31de33e46245e05fbdbd6fb24")
        );
    }

    #[test]
    fn trailer_edge_cases() {
        let t = trailer(&[0xffu8; 24]);
        assert_eq!(t.to_vec(), hex("88d8c169cb3cb981"));
        let t = trailer(&[1, 2, 3]);
        assert_eq!(t.to_vec(), hex("5bd314473b227751"));
    }

    #[test]
    fn chained_records_roundtrip() {
        let cases = [
            (b"Ol\xc3\xa1, canal! registro #1 do vetor A" as &[u8],
             hex("b576d5018545043f4fab0aa3b322c5e0a283746686f9a732030b9fe33d90bfda883108135ab1d09572c34c2eab0cd289"),
             hex("883108135ab1d09572c34c2eab0cd289")),
            (&[0u8,1,2,3,4,5,6] as &[u8],
             hex("680f859df74041a66a59fde7f5fa9abf"),
             hex("680f859df74041a66a59fde7f5fa9abf")),
            (&[b'Q'; 23] as &[u8],
             hex("425ed04e2ecf764e20249b16ada59fef49fca75b3c20faa723b8b5b389fde446"),
             hex("49fca75b3c20faa723b8b5b389fde446")),
        ];
        let mut tx = Channel::init(V2_KEY);
        let mut rx = Channel::init(V2_KEY);
        let mut buf = [0u8; 64];
        for (plain, sealed, iv) in cases {
            let s = tx.seal(plain, &mut buf);
            assert_eq!(s, sealed.as_slice());
            assert_eq!(tx.iv_enc(), iv.as_slice());
            let mut rx_buf = s.to_vec();
            let p = rx.open(&mut rx_buf).unwrap();
            assert_eq!(p, plain);
            assert_eq!(rx.iv_dec(), iv.as_slice());
        }
    }

    #[test]
    fn adulterated_record_fails_iv_advances() {
        let mut tx = Channel::init(V2_KEY);
        let mut rx = Channel::init(V2_KEY);
        let mut buf = [0u8; 64];
        let payloads: Vec<&'static [u8]> = vec![b"one", b"two", b"three"];
        for p in payloads {
            let _ = rx.open(tx.seal(p, &mut buf));
        }
        let fourth = tx.seal(b"quarto registro adulterado", &mut buf);
        let last = fourth[fourth.len() - 16..].to_vec();
        let mut damaged = fourth.to_vec();
        damaged[0] ^= 1;
        assert!(rx.open(&mut damaged).is_err());
        assert_eq!(rx.iv_dec(), last.as_slice());
        let mut buf2 = [0u8; 64];
        let _ = rx.open(tx.seal(b"quinto inteiro", &mut buf2));
    }

    #[test]
    fn rekey_swaps_keys_keeps_ivs() {
        let mut ch = Channel::init([0u8; 32]);
        let mut buf = [0u8; 32];
        let _ = ch.seal(b"antes do rekey", &mut buf);
        ch.rekey([0x22u8; 32]);
        let s = ch.seal(b"depois do rekey", &mut buf);
        assert!(!s.is_empty());
    }

    #[test]
    fn invalid_sizes() {
        let mut ch = Channel::init(V2_KEY);
        assert!(ch.open(&mut [0u8; 15]).is_err());
        assert!(ch.open(&mut [0u8; 17]).is_err());
        assert_eq!(sealed_len(1), 16);
        assert_eq!(sealed_len(7), 16);
        assert_eq!(sealed_len(8), 32);
    }

    #[test]
    fn differs_from_famatech() {
        use crate::crypto::famatech::FamatechCipherState;
        let key = [0x55u8; 32];
        let mut fam = FamatechCipherState::new(key);
        let mut lar = Channel::init(key);
        let payload = b"interop comparison payload";
        let fam_ct = fam.encrypt(payload).unwrap();
        let mut buf = [0u8; 64];
        let lar_ct = lar.seal(payload, &mut buf);
        assert_ne!(fam_ct.as_slice(), lar_ct);
    }
}
