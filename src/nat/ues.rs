use crate::Result;
use std::net::{Ipv4Addr, SocketAddrV4};
use thiserror::Error;

pub const TAMANHO_PEDIDO: usize = 20;
pub const TAMANHO_RESPOSTA: usize = 32;
pub const TIPO_PEDIDO: u16 = 0x0001;
pub const TIPO_RESPOSTA: u16 = 0x0101;
pub const ATRIBUTO_MAPEADO: u16 = 0x0001;

pub const ENVIOS_MS: [i64; 4] = [0, 400, 900, 1500];
pub const PRAZO_MS: i64 = 2500;

pub type Transacao = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classe {
    Concordam,
    VariaPorDestino,
    ServidorUnico,
}

pub struct Resultado {
    pub endpoint: SocketAddrV4,
    pub classe: Classe,
}

#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum ErroResposta {
    #[error("menos de 20 bytes")]
    Curta,
    #[error("tipo != 0x0101")]
    TipoErrado,
    #[error("transacao errada")]
    TransacaoErrada,
    #[error("tamanho errado")]
    TamanhoErrado,
    #[error("atributo truncado")]
    AtributoTruncado,
    #[error("mapeado repetido")]
    MapeadoRepetido,
    #[error("mapeado invalido")]
    MapeadoInvalido,
    #[error("sem mapeado")]
    SemMapeado,
    #[error("endereco invalido")]
    EnderecoInvalido,
}

pub fn montar_pedido(t: &Transacao) -> [u8; TAMANHO_PEDIDO] {
    let mut b = [0u8; TAMANHO_PEDIDO];
    b[0..2].copy_from_slice(&TIPO_PEDIDO.to_be_bytes());
    b[2..4].copy_from_slice(&0u16.to_be_bytes());
    b[4..20].copy_from_slice(t);
    b
}

pub fn ler_pedido(d: &[u8]) -> Option<Transacao> {
    if d.len() != TAMANHO_PEDIDO {
        return None;
    }
    if &d[0..4] != &[0, 1, 0, 0] {
        return None;
    }
    let mut t = [0u8; 16];
    t.copy_from_slice(&d[4..20]);
    Some(t)
}

pub fn montar_resposta(t: &Transacao, origem: SocketAddrV4) -> [u8; TAMANHO_RESPOSTA] {
    let mut b = [0u8; TAMANHO_RESPOSTA];
    b[0..2].copy_from_slice(&TIPO_RESPOSTA.to_be_bytes());
    b[2..4].copy_from_slice(&(TAMANHO_RESPOSTA as u16 - 20).to_be_bytes());
    b[4..20].copy_from_slice(t);
    b[20..22].copy_from_slice(&ATRIBUTO_MAPEADO.to_be_bytes());
    b[22..24].copy_from_slice(&8u16.to_be_bytes());
    b[24] = 0;
    b[25] = 1;
    b[26..28].copy_from_slice(&origem.port().to_be_bytes());
    b[28..32].copy_from_slice(&origem.ip().octets());
    b
}

pub fn ler_resposta(d: &[u8], t: &Transacao) -> Result<SocketAddrV4, ErroResposta> {
    if d.len() < 20 {
        return Err(ErroResposta::Curta);
    }
    if u16::from_be_bytes(d[0..2].try_into().expect("header slice")) != TIPO_RESPOSTA {
        return Err(ErroResposta::TipoErrado);
    }
    if &d[4..20] != t {
        return Err(ErroResposta::TransacaoErrada);
    }
    if u16::from_be_bytes(d[2..4].try_into().expect("header slice")) as usize != d.len() - 20 {
        return Err(ErroResposta::TamanhoErrado);
    }
    let mut resto = &d[20..];
    let mut achado: Option<SocketAddrV4> = None;
    while !resto.is_empty() {
        if resto.len() < 4 {
            return Err(ErroResposta::AtributoTruncado);
        }
        let tipo = u16::from_be_bytes(resto[0..2].try_into().expect("attribute header"));
        let len = u16::from_be_bytes(resto[2..4].try_into().expect("attribute header")) as usize;
        if resto.len() - 4 < len {
            return Err(ErroResposta::AtributoTruncado);
        }
        let v = &resto[4..4 + len];
        resto = &resto[4 + len..];
        if tipo != ATRIBUTO_MAPEADO {
            continue;
        }
        if achado.is_some() {
            return Err(ErroResposta::MapeadoRepetido);
        }
        if len != 8 || v[0] != 0 || v[1] != 1 {
            return Err(ErroResposta::MapeadoInvalido);
        }
        let port = u16::from_be_bytes(v[2..4].try_into().expect("mapped address port"));
        let ip = Ipv4Addr::new(v[4], v[5], v[6], v[7]);
        achado = Some(SocketAddrV4::new(ip, port));
    }
    let ep = achado.ok_or(ErroResposta::SemMapeado)?;
    if ep.port() == 0
        || *ep.ip() == Ipv4Addr::UNSPECIFIED
        || *ep.ip() == Ipv4Addr::BROADCAST
        || ep.ip().octets()[0] >= 224
    {
        return Err(ErroResposta::EnderecoInvalido);
    }
    Ok(ep)
}

pub fn escolher(hosts: &[[u8; 4]], sorteio: u32) -> Option<[[u8; 4]; 2]> {
    let mut buf: [[u8; 4]; 32] = [[0; 4]; 32];
    let mut n = 0;
    for h in hosts {
        let ja = buf[0..n].iter().any(|x| x == h);
        if ja || n == buf.len() {
            continue;
        }
        buf[n] = *h;
        n += 1;
    }
    if n < 2 {
        return None;
    }
    buf[0..n].sort();
    let i = sorteio as usize % n;
    Some([buf[i], buf[(i + 1) % n]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for c in s.as_bytes().chunks(2) {
            out.push(u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap());
        }
        out
    }

    fn h<const N: usize>(s: &str) -> [u8; N] {
        let bytes = hex_bytes(s);
        let mut arr = [0u8; N];
        arr.copy_from_slice(&bytes);
        arr
    }

    fn hv(s: &str) -> Vec<u8> {
        hex_bytes(s)
    }

    #[test]
    fn test_pedido_e_resposta() {
        let t1 = h::<16>("a1b2c3d4e5f60718293a4b5c6d7e8f90");
        let pedido = montar_pedido(&t1);
        assert_eq!(pedido, h::<20>("00010000a1b2c3d4e5f60718293a4b5c6d7e8f90"));
        let r1 = montar_resposta(&t1, "203.0.113.77:61000".parse().unwrap());
        assert_eq!(
            r1,
            h::<32>("0101000ca1b2c3d4e5f60718293a4b5c6d7e8f90000100080001ee48cb00714d")
        );
        let dec = ler_resposta(&r1, &t1).unwrap();
        assert_eq!(dec, "203.0.113.77:61000".parse::<SocketAddrV4>().unwrap());

        let t2 = h::<16>("00112233445566778899aabbccddeeff");
        let pedido2 = montar_pedido(&t2);
        assert_eq!(pedido2, h::<20>("0001000000112233445566778899aabbccddeeff"));
        let r2 = montar_resposta(&t2, "198.51.100.77:61001".parse().unwrap());
        assert_eq!(
            r2,
            h::<32>("0101000c00112233445566778899aabbccddeeff000100080001ee49c633644d")
        );
        let dec2 = ler_resposta(&r2, &t2).unwrap();
        assert_eq!(dec2, "198.51.100.77:61001".parse::<SocketAddrV4>().unwrap());

        assert_eq!(ler_pedido(&montar_pedido(&t1)), Some(t1));
        assert_eq!(ler_pedido(&montar_pedido(&t1)[0..19]), None);
        let curto: [u8; 4] = [0, 1, 0, 4];
        assert_eq!(ler_pedido(&curto), None);
    }

    #[test]
    fn test_respostas_malformadas() {
        let t = h::<16>("00112233445566778899aabbccddeeff");
        let casos: &[(&[u8], ErroResposta)] = &[
            (
                &hv("0101000c00112233445566778899aabbccdd"),
                ErroResposta::Curta,
            ),
            (
                &hv("0111000c00112233445566778899aabbccddeeff000100080001ee49c633644d"),
                ErroResposta::TipoErrado,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeefe000100080001ee49c633644d"),
                ErroResposta::TransacaoErrada,
            ),
            (
                &hv("0101000d00112233445566778899aabbccddeeff000100080001ee49c633644d"),
                ErroResposta::TamanhoErrado,
            ),
            (
                &hv("0101000e00112233445566778899aabbccddeeff000100080001ee49c633644d0000"),
                ErroResposta::AtributoTruncado,
            ),
            (
                &hv("0101000600112233445566778899aabbccddeeff00010008ee49"),
                ErroResposta::AtributoTruncado,
            ),
            (
                &hv("0101001800112233445566778899aabbccddeeff000100080001ee49c633644d000100080001ee49c633644d"),
                ErroResposta::MapeadoRepetido,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeeff000100080002ee49c633644d"),
                ErroResposta::MapeadoInvalido,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeeff000100080101ee49c633644d"),
                ErroResposta::MapeadoInvalido,
            ),
            (
                &hv("0101000b00112233445566778899aabbccddeeff000100070001ee49c63364"),
                ErroResposta::MapeadoInvalido,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeeff0001000800010000c633644d"),
                ErroResposta::EnderecoInvalido,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeeff000100080001ee4900000000"),
                ErroResposta::EnderecoInvalido,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeeff000100080001ee49e0000001"),
                ErroResposta::EnderecoInvalido,
            ),
            (
                &hv("0101000c00112233445566778899aabbccddeeff000100080001ee49ffffffff"),
                ErroResposta::EnderecoInvalido,
            ),
            (
                &hv("0101000000112233445566778899aabbccddeeff"),
                ErroResposta::SemMapeado,
            ),
        ];
        for (dados, esperado) in casos {
            assert_eq!(ler_resposta(dados, &t), Err(*esperado));
        }
    }

    #[test]
    fn test_escolha_dois_hosts() {
        let a: [u8; 4] = [198, 51, 100, 7];
        let b: [u8; 4] = [198, 51, 100, 8];
        let c: [u8; 4] = [203, 0, 113, 1];
        assert_eq!(escolher(&[a, a], 0), None);
        assert_eq!(escolher(&[b, a, a], 0), Some([a, b]));
        assert_eq!(escolher(&[b, a], 1), Some([b, a]));
        assert_eq!(escolher(&[c, b, a, c], 5), Some([c, a]));
    }
}
