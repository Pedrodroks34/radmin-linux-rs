//! Tipos centrais da malha.

use crate::ethernet::{Mac, No};
use crate::peer::Ping;
use crate::protocol::control::{self as controle};
use crate::protocol::tlv::TlvMessage;
use crate::relay::tcp::Ticket as RelayTicket;
use crate::relay::{RelayClient, RelayServer};
use crate::session::sessao::{Sessao, ShClient, ShServer, Sorteio};
use crate::transport::enet_channel::{self as enet_channel};
use crate::transport::{ChannelConfig, TcpChannel, TcpChannelListener};
use crate::Result;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

/// A rota por onde o canal passa: "Direto" (TCP ou UDP) ou "Relay" na janela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rota {
    Relay,
    Tcp,
    Udp,
}

/// O papel de cada lado na negociação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Papel {
    Iniciador,
    Aceitante,
}

/// Um canal estabelecido com um peer, como a janela vê.
#[derive(Debug, Clone)]
pub struct Vinculo {
    pub rid: u64,
    pub rtt_ms: u32,
    pub rota: Rota,
    pub perda_pm: u16,
    pub jitter_ms: u32,
    pub rx_bps: u32,
    pub tx_bps: u32,
    pub desde_ms: i64,
    pub lan_jogo_buf: [u8; 24],
    pub lan_jogo_len: u8,
    pub lan_porta: u16,
    pub lan_nome_buf: [u8; 48],
    pub lan_nome_len: u8,
}

impl Vinculo {
    pub fn lan_jogo(&self) -> &[u8] {
        &self.lan_jogo_buf[0..self.lan_jogo_len as usize]
    }

    pub fn lan_nome(&self) -> &[u8] {
        &self.lan_nome_buf[0..self.lan_nome_len as usize]
    }
}

/// Um servidor LAN anunciado recentemente por um peer (expira em 30 s sem novos anúncios).
#[derive(Debug, Clone)]
pub struct LanAnuncio {
    pub jogo_buf: [u8; 24],
    pub jogo_len: u8,
    pub porta: u16,
    pub nome_buf: [u8; 48],
    pub nome_len: u8,
    pub ate_ms: i64,
}

impl Default for LanAnuncio {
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

/// Um peer que dá para discar (§2.1), copiado do modelo.
#[derive(Debug, Clone)]
pub struct Alvo {
    pub rid: u64,
    pub vip: [u8; 4],
    pub servidor: [u8; 4],
    pub privado: bool,
    pub preferir_direto: bool,
}

/// A sessão de propósito 5 do iniciador, que fica aberta enquanto o canal viver.
pub struct Controle5 {
    pub stream: tokio::net::TcpStream,
    pub rb: [u8; 8192],
    pub wb: [u8; 8192],
    pub sr: tokio::io::BufReader<tokio::net::TcpStream>,
    pub sw: tokio::io::BufWriter<tokio::net::TcpStream>,
    pub rx: [u8; 65536],
    pub tx: [u8; 65536],
    pub s: crate::session::sessao::Sessao<
        Box<dyn std::io::Read + Send>,
        Box<dyn std::io::Write + Send>,
    >,
    pub envio: tokio::sync::Mutex<()>,
}

impl Controle5 {
    pub async fn enviar(&mut self, msg: &[u8]) -> crate::Result<()> {
        let _guard = self.envio.lock().await;
        self.s.enviar(msg).map_err(crate::Error::new)
    }
}

/// O estado das tentativas de discar um peer, para o backoff (§7.7).
#[derive(Debug, Clone, Default)]
pub struct Tentativa {
    pub andamento: bool,
    pub falhas: u32,
    pub proxima_ms: i64,
    pub inalcancavel: bool,
    pub preferir_direto: bool,
}

/// Um canal visto pela escolha de vaga.
#[derive(Debug, Clone, Copy)]
pub struct Ocupante {
    pub publico: bool,
    pub demandado: bool,
    pub fechando: bool,
    pub ultimo_dado_ms: i64,
}

/// Se cabe mais um canal, e quem cede o lugar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vaga {
    Livre,
    Despejar(usize),
    Cheia,
}

/// Os eventos do broker que chegam pela anexação.
#[derive(Debug, Clone)]
pub enum EventoBroker {
    Login {
        id_servidor: u32,
    },
    NewConnection(crate::broker::Oferta),
    CandidatosTcp(Vec<SocketAddr>),
    CandidatosUdp {
        candidatos: Vec<SocketAddr>,
        nonce: Option<u16>,
    },
    EndpointMapeado {
        endpoint: SocketAddr,
        nonce: Option<u16>,
    },
    OfertaRelay(crate::broker::Relay),
    Recusa,
    Encerrada,
    Nada,
}

/// Erro ao esperar um evento.
#[derive(Debug, Error)]
pub enum ErroEspera {
    #[error("timeout")]
    Timeout,
    #[error("cancelado")]
    Cancelado,
}

/// Erro ao esperar um evento do broker.
#[derive(Debug, Error)]
pub enum ErroEventoBroker {
    #[error("recusado")]
    Recusado,
    #[error("encerrado")]
    Encerrado,
    #[error("oferta inválida")]
    OfertaInvalida,
    #[error("sem oferta")]
    SemOferta,
}
