//! Ethernet handling (ARP, IPv4, frame handling).

use crate::Result;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const TAM_CABECALHO: usize = 14;
pub const TAM_MAX_QUADRO: usize = 1514;
pub const MIN_QUADRO: usize = 14;
pub const CABECALHO_QUADRO: usize = 8;
pub const MAX_QUADRO: usize = 65535;
pub const TIPO_IPV4: u16 = 0x0800;
pub const TIPO_ARP: u16 = 0x0806;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variante {
    Estrita,
    Permissiva,
}

pub type Mac = [u8; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct No {
    pub mac: Mac,
    pub vip: [u8; 4],
}

impl No {
    pub fn new(mac: Mac, vip: [u8; 4]) -> Self {
        Self { mac, vip }
    }
}

#[derive(Debug, Clone)]
pub struct Quadro {
    pub dados: Vec<u8>,
}

impl Quadro {
    pub fn new(dados: Vec<u8>) -> Self {
        Self { dados }
    }
}

#[derive(Debug, Clone)]
pub struct CabecalhoEthernet {
    pub destino: Mac,
    pub origem: Mac,
    pub tipo: u16,
}

#[derive(Debug, Clone)]
pub struct CabecalhoIpv4 {
    pub versao_ihl: u8,
    pub dscp_ecn: u8,
    pub comprimento_total: u16,
    pub identificacao: u16,
    pub flags_fragmento: u16,
    pub ttl: u8,
    pub protocolo: u8,
    pub checksum: u16,
    pub origem: Ipv4Addr,
    pub destino: Ipv4Addr,
}

#[derive(Debug, Clone)]
pub struct CabecalhoArp {
    pub hardware_type: u16,
    pub protocol_type: u16,
    pub hardware_size: u8,
    pub protocol_size: u8,
    pub opcode: u16,
    pub sender_mac: Mac,
    pub sender_ip: [u8; 4],
    pub target_mac: Mac,
    pub target_ip: [u8; 4],
}

#[derive(Debug, Clone)]
pub struct QuadroCompleto {
    pub cabecalho: CabecalhoEthernet,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ServidorLan {
    pub jogo_buf: [u8; 24],
    pub jogo_len: u8,
    pub porta: u16,
    pub nome_buf: [u8; 48],
    pub nome_len: u8,
    pub ate_ms: i64,
}

impl Default for ServidorLan {
    fn default() -> Self {
        Self {
            jogo_buf: [0u8; 24],
            jogo_len: 0,
            porta: 0,
            nome_buf: [0u8; 48],
            nome_len: 0,
            ate_ms: 0,
        }
    }
}

impl ServidorLan {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn jogo(&self) -> &[u8] {
        &self.jogo_buf[0..self.jogo_len as usize]
    }

    pub fn nome(&self) -> &[u8] {
        &self.nome_buf[0..self.nome_len as usize]
    }

    pub fn porta(&self) -> u16 {
        self.porta
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classificacao {
    Unicast,
    Multicast,
    Broadcast,
    Arp,
    Ipv4,
    Ipv6,
    Descartar,
}

pub fn mac_do_vip(vip: [u8; 4]) -> Mac {
    [0x02, 0x1a, vip[0], vip[1], vip[2], vip[3]]
}

pub fn classificar(quadro: &[u8], eu: crate::ethernet::No, variante: Variante) -> Classificacao {
    if quadro.len() < TAM_CABECALHO {
        return Classificacao::Descartar;
    }
    let destino = destino(quadro);
    let origem = origem(quadro);
    let tipo = u16::from_be_bytes([quadro[12], quadro[13]]);

    if eh_grupo(destino) {
        if destino == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] {
            Classificacao::Broadcast
        } else {
            Classificacao::Multicast
        }
    } else if destino == eu.mac {
        match tipo {
            TIPO_ARP => Classificacao::Arp,
            TIPO_IPV4 => Classificacao::Ipv4,
            _ => Classificacao::Descartar,
        }
    } else {
        Classificacao::Descartar
    }
}

pub fn eh_grupo(mac: Mac) -> bool {
    mac[0] & 0x01 != 0
}

pub fn destino(quadro: &[u8]) -> Mac {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&quadro[0..6]);
    mac
}

pub fn origem(quadro: &[u8]) -> Mac {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&quadro[6..12]);
    mac
}

pub fn montar_cabecalho(buf: &mut [u8], destino: Mac, origem: Mac, tipo: u16) {
    buf[0..6].copy_from_slice(&destino);
    buf[6..12].copy_from_slice(&origem);
    buf[12..14].copy_from_slice(&tipo.to_be_bytes());
}

pub fn montar_ipv4(
    buf: &mut [u8],
    origem: [u8; 4],
    destino: [u8; 4],
    protocolo: u8,
    payload_len: usize,
) {
    let total_len = 20 + payload_len;
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&0u16.to_be_bytes());
    buf[6..8].copy_from_slice(&0u16.to_be_bytes());
    buf[8] = 64;
    buf[9] = 0;
    buf[10..12].copy_from_slice(&0u16.to_be_bytes());
    buf[12..16].copy_from_slice(&origem);
    buf[16..20].copy_from_slice(&destino);
}

pub fn ipv4_do_quadro(quadro: &[u8]) -> Result<(CabecalhoIpv4, &[u8]), crate::Error> {
    if quadro.len() < TAM_CABECALHO + 20 {
        return Err(anyhow::anyhow!("Quadro muito pequeno para IPv4"));
    }
    let ip_start = TAM_CABECALHO;
    let ip_bytes = &quadro[ip_start..ip_start + 20];
    let ihl = (ip_bytes[0] & 0x0F) as usize * 4;
    if ihl < 20 || quadro.len() < TAM_CABECALHO + ihl {
        return Err(anyhow::anyhow!("IPv4 header inválido"));
    }
    let cabecalho = CabecalhoIpv4 {
        versao_ihl: ip_bytes[0],
        dscp_ecn: ip_bytes[1],
        comprimento_total: u16::from_be_bytes([ip_bytes[2], ip_bytes[3]]),
        identificacao: u16::from_be_bytes([ip_bytes[4], ip_bytes[5]]),
        flags_fragmento: u16::from_be_bytes([ip_bytes[6], ip_bytes[7]]),
        ttl: ip_bytes[8],
        protocolo: ip_bytes[9],
        checksum: u16::from_be_bytes([ip_bytes[10], ip_bytes[11]]),
        origem: Ipv4Addr::new(ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15]),
        destino: Ipv4Addr::new(ip_bytes[16], ip_bytes[17], ip_bytes[18], ip_bytes[19]),
    };
    let payload = &quadro[TAM_CABECALHO + ihl..];
    Ok((cabecalho, payload))
}

pub fn resposta_local(quadro: &[u8], eu: No, peer: No, out: &mut [u8]) -> Option<Vec<u8>> {
    None
}

pub fn detectar_servidor_lan(quadro: &[u8]) -> Option<ServidorLan> {
    None
}

pub fn arp_anuncio(eu: No) -> Vec<u8> {
    Vec::new()
}

pub fn arp_pedido(eu: No, vip_alvo: [u8; 4]) -> Vec<u8> {
    Vec::new()
}

pub fn arp_resposta(eu: No, alvo: No) -> Vec<u8> {
    Vec::new()
}
