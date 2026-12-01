//! A negociação de um canal com um peer.

use crate::broker::{Oferta, RelayInfo};
use crate::crypto::rsa_bootstrap::*;
use crate::ethernet::Mac;
use crate::malha::caminho::Caminho as CaminhoMalha;
use crate::malha::constantes::*;
use crate::malha::malha::Malha;
use crate::malha::tipos::{Controle5, Papel, Rota};
use crate::peer::tcpdireto::tcp_direct_connect;
use crate::peer::udpdireto::*;
use crate::protocol::control::*;
use crate::relay::tcp::Ticket as RelayTicket;
use crate::relay::RelayClient;
use crate::session::sessao::*;
use crate::session::sessao::{ShClient, ShServer, Sorteio};
use crate::transport::enet_channel::{EnetChannel, EnetCommandType};
use crate::Result;
use rand::rngs::StdRng;
use rand::RngCore;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as TokioMutex;
use tokio::time::timeout;
use tracing::{info, warn};

/// Uma negociação de conexão com um peer.
pub struct Negociacao {
    pub papel: Papel,
    pub rid_outro: u64,
    pub oferta: Option<Oferta>,
    pub vip: [u8; 4],
    pub mac: Mac,
    pub rota: Option<SocketAddr>,
    pub s5: Option<Controle5>,
    pub preambulo: [u8; 32],
    pub nonce: u16,
    pub trava: TokioMutex<()>,
    pub privado: bool,
    pub preferir_direto: bool,
    pub vez: TokioMutex<()>,
    pub mudou: tokio::sync::Notify,
    pub fim: tokio::sync::Notify,
    pub grupo: tokio::task::JoinSet<()>,

    // O que chegou do broker (sob `trava`).
    pub sid: Option<u32>,
    pub ues: Vec<[u8; 4]>,
    pub tcp: Option<Vec<SocketAddr>>,
    pub udp_local: Option<CandidatosUdp>,
    pub mapeado: Option<Mapeado>,
    pub relay: Option<RelayInfo>,
    pub t_ms: Option<i64>,
    pub janela_fechada: bool,
    pub sinal: bool,
    pub vencedor: Option<Box<CaminhoNegociacao>>,
    pub falha: Option<anyhow::Error>,
    pub caminhos: u32,
    pub diretas: u32,
    pub ativas: [Option<std::sync::atomic::AtomicBool>; MAX_ATIVAS],
    pub n_ativas: usize,
    pub s_ms: Option<i64>,

    // SH key from anexação (SRP shared secret)
    pub sh_key: Option<[u8; 32]>,
}

/// Candidatos UDP (stub).
#[derive(Debug, Clone)]
pub struct CandidatosUdp {
    pub candidatos: Vec<SocketAddr>,
    pub nonce: Option<u16>,
}

/// Endpoint mapeado (stub).
#[derive(Debug, Clone)]
pub struct Mapeado {
    pub endpoint: Option<SocketAddr>,
    pub nonce: Option<u16>,
}

impl Negociacao {
    pub fn new(
        _m: *mut Malha,
        _papel: Papel,
        _rid: u64,
        _vip: [u8; 4],
        _mac: Mac,
        _privado: bool,
        _preferir_direto: bool,
    ) -> Self {
        Self {
            papel: _papel,
            rid_outro: _rid,
            oferta: None,
            vip: _vip,
            mac: _mac,
            rota: None,
            s5: None,
            preambulo: [0u8; 32],
            nonce: 0,
            trava: TokioMutex::new(()),
            privado: _privado,
            preferir_direto: _preferir_direto,
            vez: TokioMutex::new(()),
            mudou: tokio::sync::Notify::new(),
            fim: tokio::sync::Notify::new(),
            grupo: tokio::task::JoinSet::new(),
            sid: None,
            ues: Vec::new(),
            tcp: None,
            udp_local: None,
            mapeado: None,
            relay: None,
            t_ms: None,
            janela_fechada: false,
            sinal: false,
            vencedor: None,
            falha: None,
            caminhos: 0,
            diretas: 0,
            ativas: Default::default(),
            n_ativas: 0,
            s_ms: None,
            sh_key: None,
        }
    }

    pub fn eh_loopback(&self, _r: Rota) -> bool {
        false
    }

    fn entregar(&mut self, _msg: &[u8]) {}

    /// Roda a negociação completa de conexão (§5, §6, §7).
    /// Ordem de preferência: TCP direto → UDP/ENet → Relay.
    pub async fn rodar(&mut self) -> Result<()> {
        // Gera nonce se não tiver
        if self.nonce == 0 {
            self.nonce = crate::peer::udpdireto::sortear_nonce()?;
        }

        // 1. UES - Detecção de NAT (op 3/4) §3.5
        if let Err(e) = self.executar_ues().await {
            warn!("UES falhou: {}", e);
            self.falha = Some(e.into());
            return Err(anyhow::anyhow!("UES falhou"));
        }

        // 2. Obter candidatos do broker (op 28/29) §4.3
        if let Err(e) = self.obter_candidatos_do_broker().await {
            warn!("Falha ao obter candidatos do broker: {}", e);
            self.falha = Some(e.into());
            return Err(anyhow::anyhow!("Falha ao obter candidatos"));
        }

        // 3. Tentar conexão direta TCP (§4)
        if let Err(e) = self.tentar_tcp_direto().await {
            warn!("TCP direto falhou: {}", e);
        } else {
            info!("Conexão TCP direta estabelecida");
            return Ok(());
        }

        // 4. Tentar UDP rendezvous + ENet (§5, §6)
        if let Err(e) = self.tentar_udp_enet().await {
            warn!("UDP/ENet falhou: {}", e);
        } else {
            info!("Conexão UDP/ENet estabelecida");
            return Ok(());
        }

        // 5. Fallback para relay (§7)
        if let Err(e) = self.tentar_relay().await {
            warn!("Relay falhou: {}", e);
            self.falha = Some(e.into());
            return Err(anyhow::anyhow!("Todas as tentativas de conexão falharam"));
        } else {
            info!("Conexão via relay estabelecida");
            return Ok(());
        }
    }

    /// Executa UES (Universal Endpoint Service) para detecção de NAT (§3.5).
    async fn executar_ues(&mut self) -> Result<()> {
        if !self.privado {
            return Ok(()); // Pula UES se não for privado
        }

        // O UES detecta o tipo de NAT e endpoints públicos
        // O resultado vem via callback/oneshot do broker
        // Por enquanto, assumimos que o broker já forneceu `self.ues`

        if self.ues.is_empty() {
            warn!("UES: nenhum endpoint público disponível");
        } else {
            info!(
                "UES: {} endpoint(s) público(s) detectado(s)",
                self.ues.len()
            );
        }

        Ok(())
    }

    /// Obtém candidatos TCP/UDP do broker (op 28/29) §4.3.
    async fn obter_candidatos_do_broker(&mut self) -> Result<()> {
        // Os candidatos chegam via mensagens do broker:
        // - CandidatosTcp (op 28)
        // - CandidatosUdp (op 29)
        // - EndpointMapeado (para TCP direto)

        // Os candidatos são preenchidos via callback do broker
        // Aqui apenas verificamos se temos candidatos válidos

        let tem_tcp = self.tcp.as_ref().map(|v| !v.is_empty()).unwrap_or(false);
        let tem_udp = self
            .udp_local
            .as_ref()
            .map(|v| !v.candidatos.is_empty())
            .unwrap_or(false);
        let tem_mapeado = self.mapeado.is_some();

        if !tem_tcp && !tem_udp && !tem_mapeado {
            return Err(anyhow::anyhow!("Nenhum candidato disponível do broker"));
        }

        info!(
            "Candidatos obtidos: TCP={}, UDP={}, Mapeado={}",
            tem_tcp, tem_udp, tem_mapeado
        );

        Ok(())
    }

    /// Tenta conexão direta TCP (§4).
    async fn tentar_tcp_direto(&mut self) -> Result<()> {
        let tcp_candidates = match self.tcp.take() {
            Some(v) if !v.is_empty() => v,
            _ => return Err(anyhow::anyhow!("Sem candidatos TCP")),
        };

        for addr in tcp_candidates {
            if let Err(e) = self.tentar_conexao_tcp(addr).await {
                warn!("TCP direto para {} falhou: {}", addr, e);
                continue;
            }
            info!("Conexão TCP direta estabelecida com {}", addr);
            return Ok(());
        }

        Err(anyhow::anyhow!("Todos os endpoints TCP falharam"))
    }

    /// Tenta conexão TCP para um endereço específico.
    async fn tentar_conexao_tcp(&mut self, addr: SocketAddr) -> Result<()> {
        // Gera CID e SID para o preâmbulo
        let cid = rand::random::<u64>();
        let _sid = rand::random::<u32>();

        let mut channel = tokio::time::timeout(
            Duration::from_secs(10),
            tcp_direct_connect(addr, self.rid_outro, cid, 0),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout na conexão TCP"))??;

        // Realiza handshake S1/S2/S3
        self.realizar_handshake_peer(&mut channel).await?;

        // Sucesso - armazena o canal vencedor
        self.vencedor = Some(Box::new(CaminhoNegociacao::TcpDireto {
            channel,
            remote_addr: addr,
        }));
        self.caminhos += 1;
        self.diretas += 1;

        Ok(())
    }

    /// Tenta UDP rendezvous + ENet (§5, §6).
    async fn tentar_udp_enet(&mut self) -> Result<()> {
        let udp_candidates = match self.udp_local.take() {
            Some(v) if !v.candidatos.is_empty() => v.candidatos,
            _ => return Err(anyhow::anyhow!("Sem candidatos UDP")),
        };

        let nonce = self.nonce;

        for addr in udp_candidates {
            if let Err(e) = self.tentar_conexao_udp_enet(addr, nonce).await {
                warn!("UDP/ENet para {} falhou: {}", addr, e);
                continue;
            }
            info!("Conexão UDP/ENet estabelecida com {}", addr);
            return Ok(());
        }

        Err(anyhow::anyhow!("Todos os endpoints UDP falharam"))
    }

    /// Tenta conexão UDP + ENet para um endereço.
    async fn tentar_conexao_udp_enet(&mut self, addr: SocketAddr, nonce: u16) -> Result<()> {
        let mut tentativa = crate::peer::udpdireto::Tentativa::novo(
            tokio::net::UdpSocket::bind("0.0.0.0:0").await?,
            crate::peer::udpdireto::Papel::Iniciador,
            nonce,
        )?;

        tentativa.adicionar_candidato(addr);

        // Rendezvous UDP
        let escolhido = tokio::time::timeout(
            crate::peer::udpdireto::JANELA_RENDEZVOUS,
            tentativa.conectar(&[addr], crate::peer::udpdireto::JANELA_RENDEZVOUS),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout no rendezvous UDP"))??;

        let destino = match escolhido {
            Some(d) => d,
            None => {
                return Err(anyhow::anyhow!(
                    "Rendezvous UDP falhou: nenhum endpoint escolhido"
                ))
            }
        };

        // Estabelece ENet sobre o endpoint escolhido
        let mut canal = tentativa
            .conectar_enet(destino, crate::transport::ChannelConfig::default())
            .await?;

        // Handshake S1/S2/S3 sobre ENet
        self.realizar_handshake_peer(&mut canal).await?;

        self.vencedor = Some(Box::new(CaminhoNegociacao::UdpEnet(canal)));
        self.caminhos += 1;
        self.diretas += 1;

        Ok(())
    }

    /// Tenta conexão via relay (§7).
    async fn tentar_relay(&mut self) -> Result<()> {
        let relay_info = match self.relay.take() {
            Some(r) => r,
            None => return Err(anyhow::anyhow!("Sem informações de relay")),
        };

        let ticket = relay_info.ticket;

        let mut channel = tokio::time::timeout(
            Duration::from_secs(10),
            crate::relay::tcp::relay_handshake_with_channel(
                &relay_info.destino.to_string(),
                &ticket,
                Duration::from_secs(10),
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout no handshake de relay"))??;

        // Handshake S1/S2/S3 sobre relay
        self.realizar_handshake_peer(&mut channel).await?;

        self.vencedor = Some(Box::new(CaminhoNegociacao::Relay(channel)));
        self.caminhos += 1;

        Ok(())
    }

    /// Realiza handshake S1/S2/S3 de peer (§8.7).
    /// Se sh_key estiver disponível (vindo da anexação via SRP), usa ele para inicializar o canal criptográfico.
    async fn realizar_handshake_peer(
        &mut self,
        canal: &mut (dyn crate::transport::PeerTransport + Send),
    ) -> Result<()> {
        let mut handshake = crate::peer::handshake::Handshake::new();

        // Se temos SH key da anexação, inicializa o canal com ela ANTES do handshake
        if let Some(sh_key) = self.sh_key {
            canal.enable_encryption(sh_key);
        }

        // S1 - Iniciador envia hello
        let s1 = handshake.build_s1(
            crate::peer::handshake::HANDSHAKE_VERSION,
            self.mac,
            self.rid_outro,
        );
        canal.send_encrypted(&s1).await?;

        // Recebe S2
        let s2 = canal.receive_encrypted().await?;
        let _s2 = crate::peer::handshake::Handshake::parse_s2(&s2)?;

        // Envia S3
        let s3 = handshake.build_s3(crate::peer::handshake::HANDSHAKE_VERSION);
        canal.send_encrypted(&s3).await?;

        Ok(())
    }
}

/// Caminho de conexão estabelecido (wrapper para os caminhos da malha).
#[derive(Debug)]
pub enum CaminhoNegociacao {
    TcpDireto {
        channel: crate::transport::TcpChannel,
        remote_addr: std::net::SocketAddr,
    },
    UdpEnet(crate::transport::enet_channel::EnetChannel),
    Relay(crate::transport::TcpChannel),
}
