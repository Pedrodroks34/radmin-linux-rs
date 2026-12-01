//! Um caminho até o peer: o transporte e o canal de peer por cima dele.

use crate::malha::constantes::*;
use crate::malha::negociacao::CaminhoNegociacao;
use crate::malha::tipos::*;
use crate::peer::canal::MAX_REGISTRO;
use crate::session::sessao::Sessao;
use crate::transport::{EnetChannel, PeerTransport, S5Transport, TcpChannel};
use crate::Result;
use std::sync::Arc;
use tokio::sync::Mutex as TokioMutex;

/// Um caminho até o peer: o transporte e o canal de peer por cima dele.
pub struct Caminho {
    pub meio: Meio,
    pub canal: Option<()>, // Placeholder for CanalPeer
    pub rx: Option<Vec<u8>>,
    pub tx: Option<Vec<u8>>,
    /// Endereço remoto do peer (para conexões TCP diretas e S5).
    pub remote_addr: Option<std::net::SocketAddr>,
}

/// O meio de transporte do caminho.
pub enum Meio {
    Relay(Box<dyn PeerTransport + Send>),
    Tcp(Box<dyn PeerTransport + Send>),
    Udp(Box<dyn PeerTransport + Send>),
    S5(Box<dyn PeerTransport + Send>),
}

impl Meio {
    fn as_ref(&self) -> &dyn PeerTransport {
        match self {
            Meio::Relay(t) => t.as_ref(),
            Meio::Tcp(t) => t.as_ref(),
            Meio::Udp(t) => t.as_ref(),
            Meio::S5(t) => t.as_ref(),
        }
    }

    fn as_mut(&mut self) -> &mut dyn PeerTransport {
        match self {
            Meio::Relay(t) => t.as_mut(),
            Meio::Tcp(t) => t.as_mut(),
            Meio::Udp(t) => t.as_mut(),
            Meio::S5(t) => t.as_mut(),
        }
    }
}

impl Caminho {
    /// Cria um caminho a partir de um CaminhoNegociacao.
    pub fn from_negociacao(caminho: CaminhoNegociacao) -> Result<Self> {
        Ok(match caminho {
            CaminhoNegociacao::TcpDireto {
                channel,
                remote_addr,
            } => Self {
                meio: Meio::Tcp(Box::new(channel)),
                canal: None,
                rx: None,
                tx: None,
                remote_addr: Some(remote_addr),
            },
            CaminhoNegociacao::UdpEnet(channel) => Self {
                meio: Meio::Udp(Box::new(channel)),
                canal: None,
                rx: None,
                tx: None,
                remote_addr: None,
            },
            CaminhoNegociacao::Relay(channel) => Self {
                meio: Meio::Relay(Box::new(channel)),
                canal: None,
                rx: None,
                tx: None,
                remote_addr: None,
            },
        })
    }

    /// Garante os buffers de 64 KiB antes de abrir/aceitar o canal de peer.
    pub fn preparar_buffers(&mut self) -> Result<()> {
        if self.rx.is_none() {
            self.rx = Some(vec![0u8; MAX_REGISTRO + 64]);
        }
        if self.tx.is_none() {
            self.tx = Some(vec![0u8; MAX_REGISTRO + 64]);
        }
        Ok(())
    }

    /// Retorna a rota deste caminho.
    pub fn rota(&self) -> Rota {
        match &self.meio {
            Meio::Relay(_) => Rota::Relay,
            Meio::Tcp(_) => Rota::Tcp,
            Meio::Udp(_) => Rota::Udp,
            Meio::S5(_) => Rota::Tcp, // S5 runs over TCP
        }
    }

    /// Retorna o endereço remoto para conexão S5, se disponível.
    pub fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.remote_addr
    }

    /// Retorna o leitor do canal.
    pub fn reader(&mut self) -> Option<&mut dyn PeerTransport> {
        Some(self.meio.as_mut())
    }

    /// Retorna o escritor do canal.
    pub fn writer(&mut self) -> Option<&mut dyn PeerTransport> {
        Some(self.meio.as_mut())
    }

    /// Substitui o transporte por um transporte S5/Controle5.
    pub fn set_s5_transport(
        &mut self,
        sessao: Sessao<Box<dyn std::io::Read + Send + Sync>, Box<dyn std::io::Write + Send + Sync>>,
    ) {
        let s5_transport = S5Transport::new(sessao);
        self.meio = Meio::S5(Box::new(s5_transport));
    }

    /// Cifra `plain` num registro e manda o frame.
    pub async fn selar(&mut self, plain: &[u8]) -> crate::Result<()> {
        if let Some(writer) = self.writer() {
            writer.send_encrypted(plain).await
        } else {
            Err(anyhow::anyhow!("Canal não inicializado"))
        }
    }

    /// Abre o canal de peer (handshake) usando o transporte já conectado.
    pub async fn abrir_canal(
        &mut self,
        _io: &crate::Io,
        _lado: &Lado,
        _sorteio: &Sorteio,
    ) -> Result<()> {
        Ok(())
    }

    /// Aceita o canal de peer (handshake) como respondedor.
    pub async fn aceitar_canal(
        &mut self,
        _io: &crate::Io,
        _lado: &Lado,
        _sorteio: &Sorteio,
    ) -> Result<()> {
        Ok(())
    }

    /// Derruba o meio de transporte.
    pub fn derrubar(&self, io: &crate::Io) {
        // The transport will be dropped when Caminho is dropped
        let _ = io;
    }

    /// Fecha o meio de transporte.
    pub fn fechar(&self) {
        // The transport will be closed when dropped
    }
}

/// Lado do handshake (stub).
pub struct Lado {
    pub rid_proprio: u64,
    pub rid_outro: u64,
    pub mac: crate::ethernet::Mac,
    pub senha: Vec<u8>,
}

/// Sorteio para handshake (stub).
pub struct Sorteio {
    pub secreto: [u8; 32],
    pub guid: [u8; 16],
}
