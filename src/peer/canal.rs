use crate::crypto::larper_channel::{self as larper_channel};
use crate::session::sessao::{ShClient, ShError, ShServer};
use crate::Result;
use thiserror::Error;

pub const MAX_REGISTRO: usize = 65536;
pub const MAX_PLAINTEXT: usize = 65527;
pub const MARCADOR: [u8; 4] = [0xef, 0xbe, 0xad, 0xde];
pub const TAMANHO_GUID: usize = 16;
pub const TAMANHO_SALT: usize = 16;
pub const VERSAO_SERVICO: u32 = 8;
pub const MIN_VERSAO: u32 = 5;

pub const PRAZO_SH1_SECS: u64 = 25;
pub const PRAZO_REGISTRO_SECS: u64 = 10;
pub const INTERVALO_KEEPALIVE_SECS: u64 = 15;
pub const PRAZO_INATIVIDADE_SECS: u64 = 65;
pub const PRAZO_PING_MS: u64 = 3000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag;
impl Tag {
    pub const VERSAO: u32 = 0x01000302;
    pub const MAC: u32 = 0x09000304;
    pub const RID: u32 = 0x020001E1;
    pub const STATUS: u32 = 0x02000303;
}

pub type Mac = [u8; 6];

pub fn mac_do_vip(vip: [u8; 4]) -> Mac {
    [0x02, 0x1a, vip[0], vip[1], vip[2], vip[3]]
}

pub fn mac_unicast(m: Mac) -> bool {
    m[0] & 1 == 0
}

pub struct Lado {
    pub rid_proprio: u64,
    pub rid_outro: u64,
    pub mac: Mac,
    pub senha: Vec<u8>,
}

pub struct Sorteio {
    pub secreto: Vec<u8>,
    pub guid: [u8; TAMANHO_GUID],
    pub salt: [u8; TAMANHO_SALT],
}

impl Sorteio {
    pub fn novo() -> Self {
        let mut secreto = vec![0u8; 64];
        let mut guid = [0u8; TAMANHO_GUID];
        let mut salt = [0u8; TAMANHO_SALT];
        openssl::rand::rand_bytes(&mut secreto).expect("rand");
        openssl::rand::rand_bytes(&mut guid).expect("rand");
        openssl::rand::rand_bytes(&mut salt).expect("rand");
        // GUID version 4
        guid[7] = (guid[7] & 0x0f) | 0x40;
        guid[8] = (guid[8] & 0x3f) | 0x80;
        Self {
            secreto,
            guid,
            salt,
        }
    }
}

#[derive(Debug, Error)]
pub enum ErroHandshake {
    #[error("identidade errada")]
    IdentidadeErrada,
    #[error("marcador errado")]
    MarcadorErrado,
    #[error("guid errado")]
    GuidErrado,
    #[error("serviço malformado")]
    ServicoMalformado,
    #[error("versão inválida")]
    VersaoInvalida,
    #[error("mac inválido")]
    MacInvalido,
    #[error("rid errado")]
    RidErrado,
    #[error("serviço recusado")]
    ServicoRecusado,
    #[error("confirmação errada")]
    ConfirmacaoErrada,
}

#[derive(Debug, Error)]
pub enum ErroDados {
    #[error("registro curto")]
    RegistroCurto,
    #[error("quadros malformados")]
    QuadrosMalformados,
    #[error("keepalive malformado")]
    KeepaliveMalformado,
}

#[derive(Debug, Error)]
pub enum ErroEnvio {
    #[error("quadro inválido")]
    QuadroInvalido,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1 {
    pub versao: u32,
    pub mac: Mac,
    pub rid: u64,
}

pub struct S2 {
    pub versao: u32,
    pub mac: Mac,
}

pub struct S3 {
    pub status: u64,
    pub versao: u32,
}

#[derive(Debug, Clone)]
pub enum Mensagem {
    Quadros(Vec<Vec<u8>>),
    Keepalive(u32),
    Resposta(u32),
    Arquivo(Vec<u8>),
    Desconhecido(u16),
}

#[derive(Debug, Clone)]
pub struct Quadros {
    pub quadros: Vec<Vec<u8>>,
}

pub struct Canal<R: std::io::Read, W: std::io::Write> {
    r: R,
    w: W,
    cc: larper_channel::Channel,
    rx: Vec<u8>,
    tx: Vec<u8>,
    pub mac_peer: Mac,
    pub versao: u32,
    seq: u32,
}

impl<R: std::io::Read, W: std::io::Write> Canal<R, W> {
    /// O abridor: SH como cliente, com a identidade do respondedor; marcador, GUID e S1 sem esperar;
    /// confere o S2 e manda o S3.
    pub fn abrir(
        mut r: R,
        mut w: W,
        mut rx: Vec<u8>,
        mut tx: Vec<u8>,
        lado: &Lado,
        sorteio: &Sorteio,
    ) -> Result<Self, ErroHandshake> {
        assert!(rx.len() >= MAX_REGISTRO && tx.len() >= MAX_REGISTRO);
        if !mac_unicast(lado.mac) {
            return Err(ErroHandshake::MacInvalido);
        }
        let mut cli = ShClient::novo(lado.rid_outro, &lado.senha, &sorteio.secreto)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;
        let mut b1 = [0u8; 20];
        let sh1 = cli.hello(&mut b1);
        enviar_claro(&mut w, sh1)?;
        let mut b3 = vec![0u8; 200];
        let sh2 = receber_claro(&mut r, &mut rx)?;
        let sh3_len = cli
            .group(&sh2, &mut b3)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;
        enviar_claro(&mut w, &b3[..sh3_len])?;
        let mut b5 = vec![0u8; 200];
        let sh4 = receber_claro(&mut r, &mut rx)?;
        let sh5_len = cli
            .public(&sh4, &mut b5)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;
        enviar_claro(&mut w, &b5[..sh5_len])?;
        let sh6 = receber_claro(&mut r, &mut rx)?;
        let chave = cli
            .finish(&sh6)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;

        let mut k0 = [0u8; 32];
        k0.copy_from_slice(&chave[0..32]);
        let mut cc = larper_channel::Channel::init(k0);
        let s = Self {
            r,
            w,
            cc,
            rx,
            tx,
            mac_peer: [0u8; 6],
            versao: 0,
            seq: 0,
        };

        // Fase 3: os passos 1 a 3 em sequência
        let mut s = s;
        s.selar(&MARCADOR)?;
        s.selar(&sorteio.guid)?;
        let mut b_s1 = [0u8; 42];
        let s1_bytes = montar_s1(lado, &mut b_s1);
        s.selar(s1_bytes)?;
        s.w.flush().map_err(|e| ErroHandshake::ServicoMalformado)?;
        let s2 = ler_s2(&s.abrir_registro()?)?;
        s.mac_peer = s2.mac;
        s.versao = s2.versao.min(VERSAO_SERVICO);
        let mut b_s3 = [0u8; 28];
        let s3_bytes = montar_s3(s.versao, &mut b_s3);
        s.selar(s3_bytes)?;
        s.w.flush().map_err(|e| ErroHandshake::ServicoMalformado)?;
        Ok(s)
    }

    /// O respondedor: SH como servidor por senha, exigindo o próprio RID no SH-1; confere marcador,
    /// GUID e S1, responde o S2 e confere o S3.
    pub fn aceitar(
        mut r: R,
        mut w: W,
        mut rx: Vec<u8>,
        mut tx: Vec<u8>,
        lado: &Lado,
        sorteio: &Sorteio,
    ) -> Result<Self, ErroHandshake> {
        assert!(rx.len() >= MAX_REGISTRO && tx.len() >= MAX_REGISTRO);
        if !mac_unicast(lado.mac) {
            return Err(ErroHandshake::MacInvalido);
        }
        if lado.senha.len() < 6 {
            return Err(ErroHandshake::MacInvalido);
        }
        let mut srv = ShServer::novo(&sorteio.secreto);
        let id = srv
            .hello(&receber_claro(&mut r, &mut rx)?)
            .map_err(|e| ErroHandshake::IdentidadeErrada)?;
        if id != lado.rid_proprio {
            return Err(ErroHandshake::IdentidadeErrada);
        }
        let mut b2 = vec![0u8; 200];
        let sh2_len = srv
            .offer_password(&lado.senha, &sorteio.salt, &mut b2)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;
        enviar_claro(&mut w, &b2[..sh2_len])?;
        let mut b4 = vec![0u8; 200];
        let sh3 = receber_claro(&mut r, &mut rx)?;
        let sh4_len = srv
            .public(&sh3, &mut b4)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;
        enviar_claro(&mut w, &b4[..sh4_len])?;
        let mut b6 = vec![0u8; 200];
        let sh5 = receber_claro(&mut r, &mut rx)?;
        let fim = srv
            .finish(&sh5, &mut b6)
            .map_err(|e| ErroHandshake::ServicoMalformado)?;
        enviar_claro(&mut w, &fim.0)?;

        let mut k0 = [0u8; 32];
        k0.copy_from_slice(&fim.1[0..32]);
        let mut cc = larper_channel::Channel::init(k0);
        let mut s = Self {
            r,
            w,
            cc,
            rx,
            tx,
            mac_peer: [0u8; 6],
            versao: 0,
            seq: 0,
        };

        if s.abrir_registro()? != MARCADOR.to_vec() {
            return Err(ErroHandshake::MarcadorErrado);
        }
        let guid = s.abrir_registro()?;
        if guid.len() != TAMANHO_GUID {
            return Err(ErroHandshake::GuidErrado);
        }
        let s1 = ler_s1(&s.abrir_registro()?)?;
        if s1.rid != lado.rid_outro {
            return Err(ErroHandshake::RidErrado);
        }
        s.mac_peer = s1.mac;
        s.versao = s1.versao.min(VERSAO_SERVICO);
        let mut b_s2 = [0u8; 42];
        let s2_bytes = montar_s2(s.versao, lado.mac, &mut b_s2);
        s.selar(s2_bytes)?;
        s.w.flush().map_err(|e| ErroHandshake::ServicoMalformado)?;
        let s3 = ler_s3(&s.abrir_registro()?)?;
        if s3.status != 0 || s3.versao != s.versao {
            return Err(ErroHandshake::ConfirmacaoErrada);
        }
        Ok(s)
    }

    fn selar(&mut self, plain: &[u8]) -> Result<(), ErroHandshake> {
        let sealed_len = larper_channel::sealed_len(plain.len());
        if sealed_len > self.tx.len() {
            return Err(ErroHandshake::ServicoMalformado);
        }
        let sealed = &mut self.tx[..sealed_len];
        self.cc.seal_in_place(sealed, plain.len());
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&(sealed_len as u32).to_be_bytes());
        self.w
            .write_all(&len_buf)
            .map_err(|_| ErroHandshake::ServicoMalformado)?;
        self.w
            .write_all(sealed)
            .map_err(|_| ErroHandshake::ServicoMalformado)?;
        Ok(())
    }

    fn abrir_registro(&mut self) -> Result<Vec<u8>, ErroHandshake> {
        let max = MAX_REGISTRO.min(self.rx.len());
        let mut len_buf = [0u8; 4];
        self.r
            .read_exact(&mut len_buf)
            .map_err(|_| ErroHandshake::ServicoMalformado)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > max {
            return Err(ErroHandshake::ServicoMalformado);
        }
        let mut body = vec![0u8; len];
        self.r
            .read_exact(&mut body)
            .map_err(|_| ErroHandshake::ServicoMalformado)?;
        let plain = self
            .cc
            .open(&mut body)
            .map_err(|_| ErroHandshake::ServicoMalformado)?;
        Ok(plain.to_vec())
    }

    pub fn enviar_quadro(&mut self, quadro: &[u8]) -> Result<(), ErroEnvio> {
        self.enviar_quadros(&[quadro])
    }

    pub fn enviar_quadros(&mut self, quadros: &[&[u8]]) -> Result<(), ErroEnvio> {
        if quadros.is_empty() {
            return Err(ErroEnvio::QuadroInvalido);
        }
        let mut len: usize = 2;
        for q in quadros {
            if q.len() < MIN_QUADRO || q.len() > MAX_QUADRO {
                return Err(ErroEnvio::QuadroInvalido);
            }
            len += 8 + q.len();
        }
        if len > MAX_PLAINTEXT || larper_channel::sealed_len(len) > self.tx.len() {
            return Err(ErroEnvio::QuadroInvalido);
        }
        let p = &mut self.tx[..len];
        p[0..2].copy_from_slice(&0u16.to_be_bytes());
        let mut i = 2;
        for q in quadros {
            p[i..i + 4].copy_from_slice(&0u32.to_be_bytes());
            p[i + 4..i + 8].copy_from_slice(&(q.len() as u32).to_be_bytes());
            p[i + 8..i + 8 + q.len()].copy_from_slice(q);
            i += 8 + q.len();
        }
        let sealed_len = larper_channel::sealed_len(len);
        let sealed = &mut self.tx[..sealed_len];
        self.cc.seal_in_place(sealed, len);
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&(sealed_len as u32).to_be_bytes());
        self.w
            .write_all(&len_buf)
            .map_err(|_| ErroEnvio::QuadroInvalido)?;
        self.w
            .write_all(sealed)
            .map_err(|_| ErroEnvio::QuadroInvalido)?;
        self.w.flush().map_err(|_| ErroEnvio::QuadroInvalido)?;
        Ok(())
    }

    pub fn pedir_keepalive(&mut self) -> Result<u32, ErroEnvio> {
        self.seq = self.proxima_sequencia();
        self.enviar_keepalive(3, self.seq)?;
        Ok(self.seq)
    }

    pub fn proxima_sequencia(&self) -> u32 {
        if self.seq == u32::MAX {
            1
        } else {
            self.seq + 1
        }
    }

    pub fn responder_keepalive(&mut self, seq: u32) -> Result<(), ErroEnvio> {
        self.enviar_keepalive(7, seq)
    }

    fn enviar_keepalive(&mut self, kind: u16, seq: u32) -> Result<(), ErroEnvio> {
        let mut p = [0u8; 6];
        p[0..2].copy_from_slice(&kind.to_be_bytes());
        p[2..6].copy_from_slice(&seq.to_be_bytes());
        self.selar(&p).map_err(|_| ErroEnvio::QuadroInvalido)?;
        self.w.flush().map_err(|_| ErroEnvio::QuadroInvalido)?;
        Ok(())
    }

    pub fn receber(&mut self) -> Result<Option<Mensagem>, ErroDados> {
        // Read the 4-byte length prefix
        let mut len_buf = [0u8; 4];
        match self.r.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) => {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Ok(None); // EOF - connection closed
                }
                return Err(ErroDados::RegistroCurto);
            }
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > self.rx.len() {
            return Err(ErroDados::RegistroCurto);
        }

        // Read the encrypted record
        let mut body = vec![0u8; len];
        self.r
            .read_exact(&mut body)
            .map_err(|_| ErroDados::RegistroCurto)?;

        // Decrypt the record in place
        let plain = self
            .cc
            .open(&mut body)
            .map_err(|_| ErroDados::QuadrosMalformados)?;

        // Decode the plaintext
        decodificar(plain).map(Some)
    }
}

fn enviar_claro<W: std::io::Write>(w: &mut W, msg: &[u8]) -> Result<(), ErroHandshake> {
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&(msg.len() as u32).to_be_bytes());
    w.write_all(&len_buf)
        .map_err(|_| ErroHandshake::ServicoMalformado)?;
    w.write_all(msg)
        .map_err(|_| ErroHandshake::ServicoMalformado)?;
    w.flush().map_err(|_| ErroHandshake::ServicoMalformado)?;
    Ok(())
}

fn receber_claro<R: std::io::Read>(r: &mut R, rx: &mut [u8]) -> Result<Vec<u8>, ErroHandshake> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .map_err(|_| ErroHandshake::ServicoMalformado)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > rx.len() {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .map_err(|_| ErroHandshake::ServicoMalformado)?;
    Ok(body)
}

fn montar_s1<'a>(lado: &'a Lado, buf: &'a mut [u8]) -> &'a [u8] {
    let mut at = 0;
    // Tag VERSAO: length=4, tag=0x01000302
    buf[at..at + 4].copy_from_slice(&4u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::VERSAO.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&VERSAO_SERVICO.to_be_bytes());
    at += 4;
    // Tag MAC: length=6, tag=0x09000304
    buf[at..at + 4].copy_from_slice(&6u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::MAC.to_be_bytes());
    at += 4;
    buf[at..at + 6].copy_from_slice(&lado.mac);
    at += 6;
    // Tag RID: length=8, tag=0x020001E1
    buf[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::RID.to_be_bytes());
    at += 4;
    buf[at..at + 8].copy_from_slice(&lado.rid_proprio.to_be_bytes());
    at += 8;
    &buf[..at]
}

fn montar_s2<'a>(versao: u32, mac: Mac, buf: &'a mut [u8]) -> &'a [u8] {
    let mut at = 0;
    // Tag STATUS: length=8, tag=0x02000303, value=0
    buf[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::STATUS.to_be_bytes());
    at += 4;
    buf[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
    at += 8;
    // Tag VERSAO: length=4, tag=0x01000302
    buf[at..at + 4].copy_from_slice(&4u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::VERSAO.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&versao.to_be_bytes());
    at += 4;
    // Tag MAC: length=6, tag=0x09000304
    buf[at..at + 4].copy_from_slice(&6u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::MAC.to_be_bytes());
    at += 4;
    buf[at..at + 6].copy_from_slice(&mac);
    at += 6;
    &buf[..at]
}

fn montar_s3<'a>(versao: u32, buf: &'a mut [u8]) -> &'a [u8] {
    let mut at = 0;
    // Tag STATUS: length=8, tag=0x02000303, value=0
    buf[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::STATUS.to_be_bytes());
    at += 4;
    buf[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
    at += 8;
    // Tag VERSAO: length=4, tag=0x01000302
    buf[at..at + 4].copy_from_slice(&4u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::VERSAO.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&versao.to_be_bytes());
    at += 4;
    &buf[..at]
}

fn conferir_versao_mac(versao: u32, mac: Mac) -> Result<(), ErroHandshake> {
    if versao.min(VERSAO_SERVICO) < MIN_VERSAO {
        return Err(ErroHandshake::VersaoInvalida);
    }
    if !mac_unicast(mac) {
        return Err(ErroHandshake::MacInvalido);
    }
    Ok(())
}

fn ler_s1(p: &[u8]) -> Result<S1, ErroHandshake> {
    if p.len() < 28 {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let _len1 = u32::from_be_bytes(p[0..4].try_into().unwrap()) as usize;
    let tag1 = u32::from_be_bytes(p[4..8].try_into().unwrap());
    if tag1 != Tag::VERSAO {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let versao = u32::from_be_bytes(p[8..12].try_into().unwrap());
    let _len2 = u32::from_be_bytes(p[12..16].try_into().unwrap()) as usize;
    let tag2 = u32::from_be_bytes(p[16..20].try_into().unwrap());
    if tag2 != Tag::MAC {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let mac: Mac = p[20..26].try_into().unwrap();
    let _len3 = u32::from_be_bytes(p[26..30].try_into().unwrap()) as usize;
    let tag3 = u32::from_be_bytes(p[30..34].try_into().unwrap());
    if tag3 != Tag::RID {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let rid = u64::from_be_bytes(p[34..42].try_into().unwrap());
    let _ = conferir_versao_mac(versao, mac)?;
    Ok(S1 { versao, mac, rid })
}

fn ler_s2(p: &[u8]) -> Result<S2, ErroHandshake> {
    if p.len() < 34 {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let _len1 = u32::from_be_bytes(p[0..4].try_into().unwrap()) as usize;
    let tag1 = u32::from_be_bytes(p[4..8].try_into().unwrap());
    if tag1 != Tag::STATUS {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let status = u64::from_be_bytes(p[8..16].try_into().unwrap());
    if status != 0 {
        return Err(ErroHandshake::ServicoRecusado);
    }
    let _len2 = u32::from_be_bytes(p[16..20].try_into().unwrap()) as usize;
    let tag2 = u32::from_be_bytes(p[20..24].try_into().unwrap());
    if tag2 != Tag::VERSAO {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let versao = u32::from_be_bytes(p[24..28].try_into().unwrap());
    let _len3 = u32::from_be_bytes(p[28..32].try_into().unwrap()) as usize;
    let tag3 = u32::from_be_bytes(p[32..36].try_into().unwrap());
    if tag3 != Tag::MAC {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let mac: Mac = p[36..42].try_into().unwrap();
    let _ = conferir_versao_mac(versao, mac)?;
    Ok(S2 { versao, mac })
}

fn ler_s3(p: &[u8]) -> Result<S3, ErroHandshake> {
    if p.len() < 24 {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let _len1 = u32::from_be_bytes(p[0..4].try_into().unwrap()) as usize;
    let tag1 = u32::from_be_bytes(p[4..8].try_into().unwrap());
    if tag1 != Tag::STATUS {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let status = u64::from_be_bytes(p[8..16].try_into().unwrap());
    let _len2 = u32::from_be_bytes(p[16..20].try_into().unwrap()) as usize;
    let tag2 = u32::from_be_bytes(p[20..24].try_into().unwrap());
    if tag2 != Tag::VERSAO {
        return Err(ErroHandshake::ServicoMalformado);
    }
    let versao = u32::from_be_bytes(p[24..28].try_into().unwrap());
    Ok(S3 { status, versao })
}

/// O kind, o `u16be` no começo de todo registro da fase de dados (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Quadros = 0,
    Keepalive = 3,
    Resposta = 7,
    /// Transferência direta de arquivos entre dois larperRadmin (peers oficiais ignoram §8.1).
    Arquivo = 0x4c46,
}

/// Um registro kind 0 com um quadro (§8.2).
pub const MIN_QUADRO: usize = 14;
pub const MAX_QUADRO: usize = 65535;
pub const CABECALHO_QUADRO: usize = 8;

/// Decodifica o plaintext de um registro da fase de dados (§8.1 a §8.3).
pub fn decodificar(p: &[u8]) -> Result<Mensagem, ErroDados> {
    if p.len() < 2 {
        return Err(ErroDados::RegistroCurto);
    }
    let kind = u16::from_be_bytes(p[0..2].try_into().unwrap());
    match kind {
        0 => {
            // O registro inteiro é validado antes de qualquer quadro ser entregue.
            if p[2..].is_empty() {
                return Err(ErroDados::QuadrosMalformados);
            }
            let mut resto = &p[2..];
            let mut quadros = Vec::new();
            while !resto.is_empty() {
                if resto.len() < CABECALHO_QUADRO + MIN_QUADRO {
                    return Err(ErroDados::QuadrosMalformados);
                }
                let flags = u32::from_le_bytes(resto[0..4].try_into().unwrap());
                let len = u32::from_le_bytes(resto[4..8].try_into().unwrap()) as usize;
                if flags != 0
                    || len < MIN_QUADRO
                    || len > MAX_QUADRO
                    || len > resto.len() - CABECALHO_QUADRO
                {
                    return Err(ErroDados::QuadrosMalformados);
                }
                let quadro = resto[CABECALHO_QUADRO..CABECALHO_QUADRO + len].to_vec();
                quadros.push(quadro);
                resto = &resto[CABECALHO_QUADRO + len..];
            }
            Ok(Mensagem::Quadros(quadros))
        }
        3 | 7 => {
            if p.len() != 6 {
                return Err(ErroDados::KeepaliveMalformado);
            }
            let seq = u32::from_be_bytes(p[2..6].try_into().unwrap());
            if kind == 3 {
                Ok(Mensagem::Keepalive(seq))
            } else {
                Ok(Mensagem::Resposta(seq))
            }
        }
        0x4c46 => Ok(Mensagem::Arquivo(p[2..].to_vec())),
        _ => Ok(Mensagem::Desconhecido(kind)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_mac_do_vip() {
        let mac = mac_do_vip([10, 20, 30, 40]);
        assert_eq!(mac, [0x02, 0x1a, 10, 20, 30, 40]);
        assert!(mac_unicast(mac));
        assert!(!mac_unicast([0x01, 0x00, 0x00, 0x00, 0x00, 0x00]));
    }

    #[test]
    fn test_montar_s1() {
        let lado = Lado {
            rid_proprio: 0x1234567890abcdef,
            rid_outro: 0xfedcba0987654321,
            mac: [0x02, 0x1a, 10, 20, 30, 40],
            senha: b"testpassword".to_vec(),
        };
        let mut buf = [0u8; 42];
        let s1_bytes = montar_s1(&lado, &mut buf);
        assert_eq!(s1_bytes.len(), 42);
        // VERSAO tag: length=4, tag=0x01000302, value=8
        assert_eq!(&s1_bytes[0..4], &4u32.to_be_bytes());
        assert_eq!(&s1_bytes[4..8], &0x01000302u32.to_be_bytes());
        assert_eq!(&s1_bytes[8..12], &8u32.to_be_bytes());
        // MAC tag: length=6, tag=0x09000304
        assert_eq!(&s1_bytes[12..16], &6u32.to_be_bytes());
        assert_eq!(&s1_bytes[16..20], &0x09000304u32.to_be_bytes());
        assert_eq!(&s1_bytes[20..26], &[0x02, 0x1a, 10, 20, 30, 40]);
        // RID tag: length=8, tag=0x020001E1
        assert_eq!(&s1_bytes[26..30], &8u32.to_be_bytes());
        assert_eq!(&s1_bytes[30..34], &0x020001E1u32.to_be_bytes());
        assert_eq!(&s1_bytes[34..42], &0x1234567890abcdefu64.to_be_bytes());
    }

    #[test]
    fn test_ler_s1() {
        let mut buf = [0u8; 42];
        // Build S1 manually
        buf[0..4].copy_from_slice(&4u32.to_be_bytes());
        buf[4..8].copy_from_slice(&0x01000302u32.to_be_bytes());
        buf[8..12].copy_from_slice(&8u32.to_be_bytes());
        buf[12..16].copy_from_slice(&6u32.to_be_bytes());
        buf[16..20].copy_from_slice(&0x09000304u32.to_be_bytes());
        buf[20..26].copy_from_slice(&[0x02, 0x1a, 10, 20, 30, 40]);
        buf[26..30].copy_from_slice(&8u32.to_be_bytes());
        buf[30..34].copy_from_slice(&0x020001E1u32.to_be_bytes());
        buf[34..42].copy_from_slice(&0x1234567890abcdefu64.to_be_bytes());

        let s1 = ler_s1(&buf).unwrap();
        assert_eq!(s1.versao, 8);
        assert_eq!(s1.mac, [0x02, 0x1a, 10, 20, 30, 40]);
        assert_eq!(s1.rid, 0x1234567890abcdef);
    }

    #[test]
    fn test_decodificar_quadros() {
        // Build a kind 0 record with two frames
        let mut p = Vec::new();
        p.extend_from_slice(&0u16.to_be_bytes()); // kind=0
                                                  // Frame 1: flags=0, len=14, data="hello\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        p.extend_from_slice(&0u32.to_le_bytes()); // flags
        p.extend_from_slice(&14u32.to_le_bytes()); // len
        p.extend_from_slice(b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        // Frame 2: flags=0, len=14, data="world\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        p.extend_from_slice(&0u32.to_le_bytes()); // flags
        p.extend_from_slice(&14u32.to_le_bytes()); // len
        p.extend_from_slice(b"world\x00\x00\x00\x00\x00\x00\x00\x00\x00");

        let msg = decodificar(&p).unwrap();
        match msg {
            Mensagem::Quadros(q) => {
                assert_eq!(q.len(), 2);
                assert_eq!(q[0], b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
                assert_eq!(q[1], b"world\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            }
            _ => panic!("expected Quadros"),
        }
    }

    #[test]
    fn test_decodificar_keepalive() {
        let mut p = Vec::new();
        p.extend_from_slice(&3u16.to_be_bytes()); // kind=keepalive
        p.extend_from_slice(&42u32.to_be_bytes()); // seq=42

        let msg = decodificar(&p).unwrap();
        match msg {
            Mensagem::Keepalive(seq) => assert_eq!(seq, 42),
            _ => panic!("expected Keepalive"),
        }
    }

    #[test]
    fn test_decodificar_resposta() {
        let mut p = Vec::new();
        p.extend_from_slice(&7u16.to_be_bytes()); // kind=resposta
        p.extend_from_slice(&100u32.to_be_bytes()); // seq=100

        let msg = decodificar(&p).unwrap();
        match msg {
            Mensagem::Resposta(seq) => assert_eq!(seq, 100),
            _ => panic!("expected Resposta"),
        }
    }

    #[test]
    fn test_conferir_versao_mac() {
        // Valid: version 8, unicast MAC
        assert!(conferir_versao_mac(8, [0x02, 0x00, 0x00, 0x00, 0x00, 0x00]).is_ok());
        // Invalid: version 4 < 5
        assert!(conferir_versao_mac(4, [0x02, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
        // Invalid: multicast MAC
        assert!(conferir_versao_mac(8, [0x01, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
    }

    #[test]
    fn test_sorteio_novo() {
        let s = Sorteio::novo();
        assert_eq!(s.secreto.len(), 64);
        assert_eq!(s.guid.len(), 16);
        assert_eq!(s.salt.len(), 16);
        // GUID version 4 check
        assert_eq!(s.guid[7] & 0xf0, 0x40);
        assert_eq!(s.guid[8] & 0xc0, 0x80);
    }

    /// Test the receive path with a pre-built encrypted record
    #[test]
    fn test_receber_decodificar_quadros() {
        // Use the test key from A.3 test vectors (32 bytes exactly)
        let chave = [
            0xea, 0x6c, 0xf5, 0x83, 0x26, 0xf4, 0x53, 0x5f, 0x91, 0xd8, 0xb5, 0x5e, 0xdc, 0x58,
            0x83, 0xed, 0x48, 0xed, 0xad, 0x64, 0x5d, 0x31, 0xd9, 0xec, 0xbc, 0x40, 0x04, 0x16,
            0xe1, 0x4f, 0x5c, 0x6c,
        ];

        let mut cc = larper_channel::Channel::init(chave);

        let mut plain = Vec::new();
        plain.extend_from_slice(&0u16.to_be_bytes());
        plain.extend_from_slice(&0u32.to_le_bytes());
        plain.extend_from_slice(&14u32.to_le_bytes());
        plain.extend_from_slice(b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");

        let sealed_len = larper_channel::sealed_len(plain.len());
        let mut sealed = vec![0u8; sealed_len];
        sealed[..plain.len()].copy_from_slice(&plain);
        cc.seal_in_place(&mut sealed, plain.len());

        let mut buf = vec![];
        buf.extend_from_slice(&(sealed_len as u32).to_be_bytes());
        buf.extend_from_slice(&sealed);

        let rx = vec![0u8; 65536];
        let tx = vec![0u8; 65536];
        let mut canal = Canal {
            r: std::io::Cursor::new(buf),
            w: std::io::sink(),
            cc,
            rx,
            tx,
            mac_peer: [0u8; 6],
            versao: 8,
            seq: 0,
        };

        let msg = canal.receber().unwrap().unwrap();
        match msg {
            Mensagem::Quadros(q) => {
                assert_eq!(q.len(), 1);
                assert_eq!(q[0], b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            }
            _ => panic!("expected Quadros"),
        }
    }
}
