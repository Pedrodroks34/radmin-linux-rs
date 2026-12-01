use crate::relay::tcp::Ticket as RelayTicket;
use crate::relay::{RelayClient, RelayServer};
use crate::session::sessao::{Sessao, ShClient, ShServer, Sorteio};
use crate::transport::{ChannelConfig, TcpChannel, TcpChannelListener};
use crate::Result;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

pub const CID_TESTE: u64 = 0x1122334455667788;
pub const RID_I: u64 = 5000001;
pub const RID_A: u64 = 10000001;
pub const MAX_LOGIN: usize = 4096;
pub const MAX_BROKER: usize = 4096;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("oferta invalida")]
    OfertaInvalida,
    #[error("recusado")]
    Recusado,
    #[error("encerrado")]
    Encerrado,
    #[error("sem oferta")]
    SemOferta,
    #[error("valor invalido")]
    ValorInvalido,
    #[error("ausente")]
    Ausente,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepasseTcp {
    Repassar,
    Quebrar,
    Nao,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repasse {
    pub tcp: RepasseTcp,
    pub udp: bool,
}

impl Default for Repasse {
    fn default() -> Self {
        Self {
            tcp: RepasseTcp::Repassar,
            udp: true,
        }
    }
}

pub const VERSAO_SERVICO: u32 = 8;
pub const MIN_VERSAO: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPurpose {
    Register = 3,
    Attach = 4,
    Broker = 5,
}

impl RsaPurpose {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            3 => Some(RsaPurpose::Register),
            4 => Some(RsaPurpose::Attach),
            5 => Some(RsaPurpose::Broker),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Papel {
    Register,
    Attach,
    Broker,
}

impl From<RsaPurpose> for Papel {
    fn from(p: RsaPurpose) -> Self {
        match p {
            RsaPurpose::Register => Papel::Register,
            RsaPurpose::Attach => Papel::Attach,
            RsaPurpose::Broker => Papel::Broker,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Oferta {
    pub cid: u64,
    pub rid: u64,
    pub senha: Vec<u8>,
}

impl Oferta {
    pub fn new(cid: u64, rid: u64, senha: Vec<u8>) -> Self {
        Self { cid, rid, senha }
    }

    pub fn senha(&self) -> &[u8] {
        &self.senha
    }
}

#[derive(Debug, Clone)]
pub struct Iniciado {
    pub id_servidor: Option<u32>,
    pub oferta: Option<Oferta>,
    pub relay: Option<RelayInfo>,
    pub relay_ticket: Option<RelayTicket>,
}

impl Iniciado {
    pub fn novo() -> Self {
        Self {
            id_servidor: None,
            oferta: None,
            relay: None,
            relay_ticket: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayInfo {
    pub destino: SocketAddr,
    pub ticket: RelayTicket,
}

#[derive(Debug, Clone)]
pub struct Relay {
    pub info: RelayInfo,
}

impl Relay {
    pub fn new(info: RelayInfo) -> Self {
        Self { info }
    }
}

pub struct Iniciador {
    id_servidor: Option<u32>,
    oferta: Option<Oferta>,
    relay: Option<RelayInfo>,
    relay_ticket: Option<RelayTicket>,
}

impl Iniciador {
    pub fn novo() -> Self {
        Self {
            id_servidor: None,
            oferta: None,
            relay: None,
            relay_ticket: None,
        }
    }
}

#[derive(Debug)]
pub struct Aceitante {
    oferta: Oferta,
    relay: Option<RelayInfo>,
}

impl Aceitante {
    pub fn new(oferta: Oferta) -> Self {
        Self {
            oferta,
            relay: None,
        }
    }

    pub fn montar_pedido_relay(&self, _buf: &mut [u8]) -> Result<&[u8], crate::Error> {
        Err(anyhow::anyhow!("not implemented"))
    }

    pub fn entregar(&mut self, _m: &[u8]) -> bool {
        false
    }
}

pub struct IniciadoSessao {
    ro: SessaoRoteiro,
}

struct SessaoRoteiro {
    entrada: Vec<u8>,
    saida: Vec<u8>,
    rx: Vec<u8>,
    tx: Vec<u8>,
    r: Box<dyn std::io::Read>,
    w: Box<dyn std::io::Write>,
    s: Sessao<Box<dyn std::io::Read>, Box<dyn std::io::Write>>,
    chave: [u8; 32],
}

impl SessaoRoteiro {
    fn montar(&mut self, _msgs: &[&[u8]]) {}

    fn enviadas(&mut self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oferta_creation() {
        let oferta = Oferta::new(0x1122334455667788, RID_A, b"test".to_vec());
        assert_eq!(oferta.cid, 0x1122334455667788);
        assert_eq!(oferta.rid, RID_A);
    }
}
