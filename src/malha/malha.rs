//! A malha principal: gerencia os canais, negociações e o laço principal.

use crate::broker::{Oferta, RelayInfo};
use crate::ethernet::{Mac, No};
use crate::malha::caminho::Caminho;
use crate::malha::constantes::{SILÊNCIO_MAX_MS, VALIDADE_DEMANDA_MS};
use crate::malha::elo::Elo;
use crate::malha::escudo::Escudo;
use crate::malha::fila::Fila;
use crate::malha::negociacao::{CaminhoNegociacao, Negociacao};
use crate::malha::tipos::{Papel, Rota, Tentativa};
use crate::malha::transferencia::TransferenciaMesa;
use crate::peer::Ping;
use crate::Result;
use tracing::{info, warn};

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::Mutex as TokioMutex;
use tokio::task::JoinHandle;

/// Eventos internos da malha.
#[derive(Debug)]
pub enum EventoMalha {
    /// Nova conexão do broker (iniciador).
    NovaConexao { oferta: Oferta },
    /// Candidatos TCP do broker.
    CandidatosTcp {
        candidatos: Vec<std::net::SocketAddr>,
    },
    /// Candidatos UDP do broker.
    CandidatosUdp {
        candidatos: Vec<std::net::SocketAddr>,
        nonce: Option<u16>,
    },
    /// Endpoint mapeado do broker (para TCP direto).
    EndpointMapeado {
        endpoint: std::net::SocketAddr,
        nonce: Option<u16>,
    },
    /// Oferta de relay do broker.
    OfertaRelay { relay: RelayInfo },
    /// Peer deve ser conectado (demanda de usuário).
    ConectarPeer {
        rid: u64,
        vip: [u8; 4],
        servidor: [u8; 4],
        privado: bool,
        preferir_direto: bool,
    },
    /// Peer deve ser desconectado.
    DesconectarPeer { rid: u64 },
    /// Sinal de shutdown.
    Shutdown,
    /// Passo de entrada (SH handshake continuation) do broker.
    PassoEntrada {
        id: u64,
        sequencia: u32,
        status: crate::protocol::control::StatusEntrada,
        blob: Vec<u8>,
        sh_key: Option<[u8; 32]>,
    },
    /// Aprovação de entrada na rede do broker.
    JoinApproved {
        linhas: Vec<crate::protocol::control::LinhaAprovacao>,
    },
    /// Nova conexão de peer (iniciada pelo outro lado).
    NovaConexaoPeer {
        cid: u64,
        rid: u64,
        segredo: Vec<u8>,
    },
    /// Registro de elo após negociação bem-sucedida (vem da task background).
    RegistrarElo {
        rid: u64,
        caminho: CaminhoNegociacao,
        sh_key: Option<[u8; 32]>,
    },
}

/// Stub para configuração local.
pub struct Local;

/// A malha principal.
pub struct Malha {
    pub io: crate::Io,
    pub gpa: std::alloc::Global,
    pub rid: u64,
    pub nome: String,
    pub credencial: String,
    pub chave: Vec<u8>,
    pub local: Option<Local>,
    pub eu: crate::ethernet::No,
    pub elos: Vec<Box<Elo>>,
    pub negs: Vec<Box<Negociacao>>,
    pub tentativas: HashMap<u64, Tentativa>,
    pub demandas: HashMap<u64, i64>,
    pub ultima_demanda_vip_ms: i64,
    pub escudo_ativo: AtomicBool,
    pub escudo_bloqueados: std::sync::atomic::AtomicU64,
    pub escudo_trava: TokioMutex<()>,
    pub escudo: Escudo,
    pub dscp: AtomicBool,
    pub pausadas: [[u8; 16]; 32],
    pub n_pausadas: usize,
    pub privadas: [[u8; 16]; 64],
    pub n_privadas: usize,
    pub arq: Option<TransferenciaMesa>,
    pub arq_trava: TokioMutex<()>,
    pub grupo: tokio::task::JoinSet<()>,

    // Event loop
    tx_evento: Option<mpsc::UnboundedSender<EventoMalha>>,
    rx_evento: Option<mpsc::UnboundedReceiver<EventoMalha>>,
    shutting_down: Arc<AtomicBool>,
    writer_handles: HashMap<u64, JoinHandle<()>>,
}

impl Malha {
    pub fn new(
        io: crate::Io,
        gpa: std::alloc::Global,
        rid: u64,
        nome: String,
        credencial: String,
        chave: Vec<u8>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            io,
            gpa,
            rid,
            nome,
            credencial,
            chave,
            local: None,
            eu: No::new([0u8; 6], [0u8; 4]),
            elos: Vec::new(),
            negs: Vec::new(),
            tentativas: HashMap::new(),
            demandas: HashMap::new(),
            ultima_demanda_vip_ms: 0,
            escudo_ativo: AtomicBool::new(false),
            escudo_bloqueados: std::sync::atomic::AtomicU64::new(0),
            escudo_trava: TokioMutex::new(()),
            escudo: Escudo::new(),
            dscp: AtomicBool::new(false),
            pausadas: [[0u8; 16]; 32],
            n_pausadas: 0,
            privadas: [[0u8; 16]; 64],
            n_privadas: 0,
            arq: None,
            arq_trava: TokioMutex::new(()),
            grupo: tokio::task::JoinSet::new(),
            tx_evento: Some(tx),
            rx_evento: Some(rx),
            shutting_down: Arc::new(AtomicBool::new(false)),
            writer_handles: HashMap::new(),
        }
    }

    /// Retorna um sender para enviar eventos para a malha.
    pub fn event_sender(&self) -> Option<mpsc::UnboundedSender<EventoMalha>> {
        self.tx_evento.clone()
    }

    pub fn nova_negociacao(
        &mut self,
        papel: Papel,
        rid: u64,
        vip: [u8; 4],
        _privado: bool,
    ) -> Result<Box<Negociacao>> {
        let mac: Mac = [0u8; 6];
        Ok(Box::new(Negociacao::new(
            std::ptr::null_mut(),
            papel,
            rid,
            vip,
            mac,
            _privado,
            true,
        )))
    }

    pub fn derrubar_tudo(&self, _io: &crate::Io) {}

    /// Processa o laço principal de eventos da malha.
    pub async fn processar(&mut self) -> Result<()> {
        let mut rx = self
            .rx_evento
            .take()
            .ok_or_else(|| anyhow::anyhow!("event receiver already taken"))?;

        info!("Malha: iniciando laço principal de eventos");

        loop {
            tokio::select! {
                Some(evento) = rx.recv() => {
                    if let Err(e) = self.processar_evento(evento).await {
                        warn!("Malha: erro ao processar evento: {}", e);
                    }
                }
                else => {
                    // Canal fechado
                    break;
                }
            }

            // Verifica shutdown
            if self.shutting_down.load(Ordering::Relaxed) {
                info!("Malha: shutdown solicitado, encerrando laço");
                break;
            }
        }

        self.shutdown().await?;
        info!("Malha: laço principal encerrado");
        Ok(())
    }

    /// Processa um evento individual.
    async fn processar_evento(&mut self, evento: EventoMalha) -> Result<()> {
        match evento {
            EventoMalha::NovaConexao { oferta } => {
                self.processar_nova_conexao(oferta).await?;
            }
            EventoMalha::CandidatosTcp { candidatos } => {
                self.processar_candidatos_tcp(candidatos).await?;
            }
            EventoMalha::CandidatosUdp { candidatos, nonce } => {
                self.processar_candidatos_udp(candidatos, nonce).await?;
            }
            EventoMalha::EndpointMapeado { endpoint, nonce } => {
                self.processar_endpoint_mapeado(endpoint, nonce).await?;
            }
            EventoMalha::OfertaRelay { relay } => {
                self.processar_oferta_relay(relay).await?;
            }
            EventoMalha::ConectarPeer {
                rid,
                vip,
                servidor,
                privado,
                preferir_direto,
            } => {
                self.processar_conectar_peer(rid, vip, servidor, privado, preferir_direto)
                    .await?;
            }
            EventoMalha::DesconectarPeer { rid } => {
                self.processar_desconectar_peer(rid).await?;
            }
            EventoMalha::Shutdown => {
                self.shutting_down.store(true, Ordering::Relaxed);
            }
            EventoMalha::PassoEntrada {
                id,
                sequencia,
                status,
                blob,
                sh_key,
            } => {
                self.processar_passo_entrada(id, sequencia, status, blob, sh_key)
                    .await?;
            }
            EventoMalha::JoinApproved { linhas } => {
                self.processar_join_approved(linhas).await?;
            }
            EventoMalha::NovaConexaoPeer { cid, rid, segredo } => {
                self.processar_nova_conexao_peer(cid, rid, segredo).await?;
            }
            EventoMalha::RegistrarElo {
                rid,
                caminho,
                sh_key,
            } => {
                self.registrar_elo(rid, caminho, sh_key).await?;
            }
        }
        Ok(())
    }

    /// Processa nova conexão do broker (oferta de anexação).
    async fn processar_nova_conexao(&mut self, oferta: Oferta) -> Result<()> {
        let rid = oferta.rid;
        info!("Malha: nova conexão do broker para rid={}", rid);

        // Verifica se já temos negociação ou elo para este peer
        if self.negociacao_existe(rid) || self.elo_existe(rid) {
            info!(
                "Malha: negociação ou elo já existe para rid={}, ignorando",
                rid
            );
            return Ok(());
        }

        // Cria negociação como aceitante
        let mut neg = self.nova_negociacao(Papel::Aceitante, rid, [0u8; 4], false)?;
        neg.oferta = Some(oferta);

        // Armazena a negociação
        self.negs.push(neg);

        // Inicia a negociação em background
        self.iniciar_negociacao(rid).await?;
        Ok(())
    }

    /// Processa candidatos TCP do broker.
    async fn processar_candidatos_tcp(
        &mut self,
        candidatos: Vec<std::net::SocketAddr>,
    ) -> Result<()> {
        info!(
            "Malha: recebidos {} candidatos TCP do broker",
            candidatos.len()
        );

        // Distribui para negociações pendentes
        for neg in &mut self.negs {
            if neg.tcp.is_none() && !candidatos.is_empty() {
                neg.tcp = Some(candidatos.clone());
                neg.mudou.notify_one();
            }
        }
        Ok(())
    }

    /// Processa candidatos UDP do broker.
    async fn processar_candidatos_udp(
        &mut self,
        candidatos: Vec<std::net::SocketAddr>,
        nonce: Option<u16>,
    ) -> Result<()> {
        info!(
            "Malha: recebidos {} candidatos UDP do broker (nonce={:?})",
            candidatos.len(),
            nonce
        );

        for neg in &mut self.negs {
            if neg.udp_local.is_none() && !candidatos.is_empty() {
                neg.udp_local = Some(crate::malha::negociacao::CandidatosUdp {
                    candidatos: candidatos.clone(),
                    nonce,
                });
                neg.mudou.notify_one();
            }
        }
        Ok(())
    }

    /// Processa endpoint mapeado do broker.
    async fn processar_endpoint_mapeado(
        &mut self,
        endpoint: std::net::SocketAddr,
        nonce: Option<u16>,
    ) -> Result<()> {
        info!(
            "Malha: endpoint mapeado recebido: {} (nonce={:?})",
            endpoint, nonce
        );

        for neg in &mut self.negs {
            if neg.mapeado.is_none() {
                neg.mapeado = Some(crate::malha::negociacao::Mapeado {
                    endpoint: Some(endpoint),
                    nonce,
                });
                neg.mudou.notify_one();
            }
        }
        Ok(())
    }

    /// Processa oferta de relay do broker.
    async fn processar_oferta_relay(&mut self, relay: RelayInfo) -> Result<()> {
        info!("Malha: oferta de relay recebida para {}", relay.destino);

        for neg in &mut self.negs {
            if neg.relay.is_none() {
                neg.relay = Some(relay.clone());
                neg.mudou.notify_one();
            }
        }
        Ok(())
    }

    /// Processa demanda de conexão a um peer.
    async fn processar_conectar_peer(
        &mut self,
        rid: u64,
        vip: [u8; 4],
        servidor: [u8; 4],
        privado: bool,
        preferir_direto: bool,
    ) -> Result<()> {
        info!(
            "Malha: demanda de conexão para rid={} vip={:?} servidor={:?} privado={} preferir_direto={}",
            rid, vip, servidor, privado, preferir_direto
        );

        // Verifica se já temos conexão
        if self.elo_existe(rid) {
            info!("Malha: elo já existe para rid={}, atualizando demanda", rid);
            self.demandas.insert(rid, self.agora_ms());
            return Ok(());
        }

        if self.negociacao_existe(rid) {
            info!(
                "Malha: negociação já em andamento para rid={}, atualizando demanda",
                rid
            );
            self.demandas.insert(rid, self.agora_ms());
            return Ok(());
        }

        // Registra demanda
        self.demandas.insert(rid, self.agora_ms());

        // Cria negociação como iniciador
        let mut neg = self.nova_negociacao(Papel::Iniciador, rid, vip, privado)?;
        neg.preferir_direto = preferir_direto;

        // Armazena a negociação
        self.negs.push(neg);

        // Inicia a negociação em background
        self.iniciar_negociacao(rid).await?;
        Ok(())
    }

    /// Processa desconexão de um peer.
    async fn processar_desconectar_peer(&mut self, rid: u64) -> Result<()> {
        info!("Malha: desconectando peer rid={}", rid);

        // Remove negociação se existir
        self.negs.retain(|n| n.rid_outro != rid);

        // Remove elo se existir
        if let Some(idx) = self.elos.iter().position(|e| e.rid == rid) {
            let elo = self.elos.remove(idx);
            elo.derrubar(&self.io);
            elo.fechar();
            // Cancela writer task se existir
            if let Some(handle) = self.writer_handles.remove(&rid) {
                handle.abort();
            }
        }

        // Remove demanda
        self.demandas.remove(&rid);

        // Remove tentativas
        self.tentativas.remove(&rid);

        Ok(())
    }

    /// Inicia uma negociação em background.
    async fn iniciar_negociacao(&mut self, rid: u64) -> Result<()> {
        // Encontra o índice da negociação
        let idx = self
            .negs
            .iter()
            .position(|n| n.rid_outro == rid)
            .ok_or_else(|| anyhow::anyhow!("negociação não encontrada para rid={}", rid))?;

        // Remove a negociação do vetor para tomar ownership
        let mut neg = self.negs.remove(idx);

        let shutting_down = self.shutting_down.clone();
        let tx_evento = self.tx_evento.clone();

        // Spawn task para rodar a negociação
        self.grupo.spawn(async move {
            let resultado = neg.rodar().await;

            match resultado {
                Ok(()) => {
                    info!("Negociação concluída com sucesso para rid={}", rid);
                    if let Some(vencedor) = neg.vencedor.take() {
                        // Envia evento para registrar o elo com o caminho real
                        let sh_key = neg.sh_key;
                        if let Some(tx) = tx_evento {
                            let _ = tx.send(EventoMalha::RegistrarElo {
                                rid,
                                caminho: *vencedor,
                                sh_key,
                            });
                        }
                    }
                }
                Err(e) => {
                    warn!("Negociação falhou para rid={}: {}", rid, e);
                    neg.falha = Some(e.into());
                }
            }
        });

        Ok(())
    }

    /// Verifica se existe negociação para o RID.
    fn negociacao_existe(&self, rid: u64) -> bool {
        self.negs.iter().any(|n| n.rid_outro == rid)
    }

    /// Verifica se existe elo para o RID.
    fn elo_existe(&self, rid: u64) -> bool {
        self.elos.iter().any(|e| e.rid == rid)
    }

    /// Registra um elo estabelecido a partir de uma negociação bem-sucedida.
    pub async fn registrar_elo(
        &mut self,
        rid: u64,
        caminho: CaminhoNegociacao,
        sh_key: Option<[u8; 32]>,
    ) -> Result<()> {
        if self.elo_existe(rid) {
            return Err(anyhow::anyhow!("elo já existe para rid={}", rid));
        }

        // Clone caminho for logging after move
        let caminho_for_log = match &caminho {
            CaminhoNegociacao::TcpDireto { .. } => Rota::Tcp,
            CaminhoNegociacao::UdpEnet(_) => Rota::Udp,
            CaminhoNegociacao::Relay(_) => Rota::Relay,
        };

        // Converte CaminhoNegociacao para Caminho da malha
        let mut caminho_malha = Caminho::from_negociacao(caminho)?;
        caminho_malha.preparar_buffers()?;

        // Obtém o endereço remoto para S5 (apenas para TCP direto)
        let s5_addr = caminho_malha.remote_addr();

        // Cria o elo com Arc<Mutex<>> para cam e fila
        let mut elo = Box::new(Elo {
            rid,
            no: No::new([0u8; 6], [0u8; 4]), // Será preenchido com MAC real
            cam: Arc::new(tokio::sync::Mutex::new(caminho_malha)),
            s5_stream: None,
            s5_sessao: None,
            s5_sh_key: sh_key,
            envio: TokioMutex::new(()),
            fila: Arc::new(tokio::sync::Mutex::new(Fila::new())),
            escritor: None,
            leitor: None,
            escrevendo_desde_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            ping_trava: TokioMutex::new(()),
            ping: Ping::default(),
            desde_ms: self.agora_ms(),
            ultimo_rx_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            rtt_ms: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            perda_pm: Arc::new(std::sync::atomic::AtomicU16::new(0)),
            jitter_ms: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            reconectar_logo: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            so_publico: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fechando: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ocioso: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            iniciado_aqui: true,
            rx_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            tx_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            rx_antes: 0,
            tx_antes: 0,
            rx_bps: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            tx_bps: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            refs: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        });

        // Inicializa S5/Controle5 se temos sh_key e endereço remoto (TCP direto)
        if let Some(addr) = s5_addr {
            if sh_key.is_some() {
                if let Err(e) = elo.inicializar_s5(addr).await {
                    warn!("Falha ao inicializar S5 para rid={}: {}", rid, e);
                }
            }
        }

        // Inicia tarefa do escritor
        let escritor_handle = elo.iniciar_escritor();
        self.writer_handles.insert(rid, escritor_handle);

        // Inicia tarefa do leitor
        let leitor_handle = elo.iniciar_leitor();
        elo.leitor = Some(leitor_handle);

        self.elos.push(elo);
        info!(
            "Malha: elo registrado para rid={} (rota={:?})",
            rid, caminho_for_log
        );
        Ok(())
    }

    /// Shutdown gracioso da malha.
    async fn shutdown(&mut self) -> Result<()> {
        info!("Malha: iniciando shutdown gracioso");

        // Sinaliza shutdown para todas as tasks
        self.shutting_down.store(true, Ordering::Relaxed);

        // Para todas as negociações em andamento
        for neg in &mut self.negs {
            neg.fim.notify_one();
        }

        // Sinaliza fechando para todos os elos (para parar writer/reader tasks)
        for elo in &self.elos {
            elo.fechando.store(true, Ordering::Relaxed);
        }

        // Aguarda tasks do grupo terminarem (com timeout)
        let mut remaining = self.grupo.len();
        while remaining > 0 {
            tokio::select! {
                _ = self.grupo.join_next() => {
                    remaining = self.grupo.len();
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    warn!("Malha: timeout aguardando tasks, abortando restantes");
                    self.grupo.abort_all();
                    break;
                }
            }
        }

        // Fecha todos os elos
        for elo in &self.elos {
            elo.derrubar(&self.io);
            elo.fechar();
        }

        // Aborta writer handles
        for (_, handle) in self.writer_handles.drain() {
            handle.abort();
        }

        // Aborta reader handles (stored in elos)
        for elo in &mut self.elos {
            if let Some(handle) = elo.leitor.take() {
                handle.abort();
            }
        }

        self.elos.clear();
        self.negs.clear();
        self.demandas.clear();
        self.tentativas.clear();

        info!("Malha: shutdown completo");
        Ok(())
    }

    /// Timestamp atual em milissegundos.
    fn agora_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    /// Tick periódico: deve ser chamado regularmente para manutenção.
    pub async fn tick(&mut self) -> Result<()> {
        let agora = self.agora_ms();

        // Limpa negociações falhadas
        self.negs.retain(|n| n.falha.is_none());

        // Limpa demandas expiradas
        self.demandas
            .retain(|_, &mut ts| agora - ts < VALIDADE_DEMANDA_MS);

        // Limpa tentativas inalcançáveis antigas
        self.tentativas.retain(|_, t| {
            if t.inalcancavel && agora - t.proxima_ms > 300_000 {
                false
            } else {
                true
            }
        });

        // Keepalives para elos ativos
        for elo in &mut self.elos {
            if !elo.fechando.load(Ordering::Relaxed) {
                let ultimo_rx = elo.ultimo_rx_ms.load(Ordering::Relaxed);
                if agora - ultimo_rx > SILÊNCIO_MAX_MS {
                    warn!(
                        "Malha: elo rid={} silencioso por {} ms, derrubando",
                        elo.rid, SILÊNCIO_MAX_MS
                    );
                    elo.derrubar(&self.io);
                    elo.fechando.store(true, Ordering::Relaxed);
                }
            }
        }

        // Remove elos fechando
        self.elos.retain(|e| !e.fechando.load(Ordering::Relaxed));

        Ok(())
    }

    /// Processa passo de entrada (continuação do handshake SH).
    async fn processar_passo_entrada(
        &mut self,
        id: u64,
        sequencia: u32,
        status: crate::protocol::control::StatusEntrada,
        blob: Vec<u8>,
        sh_key: Option<[u8; 32]>,
    ) -> Result<()> {
        info!(
            "Malha: passo entrada id={} seq={} status={:?} blob_len={} sh_key={}",
            id,
            sequencia,
            status,
            blob.len(),
            sh_key.is_some()
        );

        // Encontra a negociação correspondente pelo ID
        if let Some(idx) = self.negs.iter().position(|n| n.rid_outro == id) {
            let mut neg = self.negs.remove(idx);

            // Armazena o blob para a continuação do handshake
            neg.preambulo = [0u8; 32];
            let len = blob.len().min(32);
            neg.preambulo[..len].copy_from_slice(&blob[..len]);

            // Armazena a SH key se disponível
            if let Some(key) = sh_key {
                neg.sh_key = Some(key);
                info!("Malha: SH key armazenada na negociação para id={}", id);
            }

            // Se status é OK, continua a negociação
            match status {
                crate::protocol::control::StatusEntrada::Ok => {
                    info!(
                        "Malha: passo entrada OK para id={}, continuando negociação",
                        id
                    );
                    self.negs.push(neg);
                    self.iniciar_negociacao(id).await?;
                }
                _ => {
                    warn!(
                        "Malha: passo entrada falhou para id={} com status={:?}",
                        id, status
                    );
                    neg.falha = Some(anyhow::anyhow!("Passo entrada falhou: {:?}", status));
                }
            }
        } else {
            warn!("Malha: passo entrada para id={} não encontrado", id);
        }

        Ok(())
    }

    /// Processa aprovação de entrada na rede (JoinApproved).
    async fn processar_join_approved(
        &mut self,
        linhas: Vec<crate::protocol::control::LinhaAprovacao>,
    ) -> Result<()> {
        info!(
            "Malha: join approved recebido com {} linha(s)",
            linhas.len()
        );

        for linha in linhas {
            let rid = linha.rid;
            let nid = linha.nid;
            let papel = linha.papel;

            info!(
                "Malha: join approved para rid={} nid={:?} papel={:?}",
                rid, nid, papel
            );

            // Se já temos elo ou negociação, ignora
            if self.elo_existe(rid) || self.negociacao_existe(rid) {
                info!(
                    "Malha: elo ou negociação já existe para rid={}, ignorando join approved",
                    rid
                );
                continue;
            }

            // Cria negociação como aceitante para o peer aprovado
            let mut neg = self.nova_negociacao(Papel::Aceitante, rid, [0u8; 4], false)?;

            // Armazena a negociação
            self.negs.push(neg);

            // Inicia a negociação em background
            self.iniciar_negociacao(rid).await?;
        }

        Ok(())
    }

    /// Processa nova conexão de peer (iniciada pelo outro lado).
    async fn processar_nova_conexao_peer(
        &mut self,
        cid: u64,
        rid: u64,
        segredo: Vec<u8>,
    ) -> Result<()> {
        info!(
            "Malha: nova conexão peer cid={} rid={} segredo_len={}",
            cid,
            rid,
            segredo.len()
        );

        // Verifica se já temos negociação ou elo para este peer
        if self.negociacao_existe(rid) || self.elo_existe(rid) {
            info!(
                "Malha: negociação ou elo já existe para rid={}, ignorando nova conexão",
                rid
            );
            return Ok(());
        }

        // Cria oferta a partir da nova conexão
        let oferta = Oferta::new(cid, rid, segredo);

        // Cria negociação como aceitante
        let mut neg = self.nova_negociacao(Papel::Aceitante, rid, [0u8; 4], false)?;
        neg.oferta = Some(oferta);

        // Armazena a negociação
        self.negs.push(neg);

        // Inicia a negociação em background
        self.iniciar_negociacao(rid).await?;

        Ok(())
    }
}

impl Drop for Malha {
    fn drop(&mut self) {
        // Shutdown não pode ser async no Drop, mas garantimos limpeza básica
        self.shutting_down.store(true, Ordering::Relaxed);
        for elo in &self.elos {
            elo.fechar();
        }
    }
}
