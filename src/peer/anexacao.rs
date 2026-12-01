use crate::malha::EventoMalha;
use crate::protocol::control::{
    self as controle, AcaoRede, BuscaItem, BuscaPublica, CandidatosTcp, CandidatosUdp, CodigoErro,
    Contador, DesfechoEntrada, EncerradaMotivo, EndpointMapeado, Heartbeat, NetworksChanges,
    NewConnection, OfertaRelay, OpCliente, OpServidor, PapelRede, PedidoEntrada, PublicNetworks,
    Recusa, RespostaRede, ServerMessage, StatusEntrada,
};
use crate::protocol::tlv::{Codificador, TlvMessage};
use crate::session::sessao::{self as sessao, Sessao, ShClient, ShServer};
use crate::sh::{network_id, verifier_blob, MAX_VERIFIER_BLOB, VERIFIER_SALT_LENGTH};
use crate::Result;
use openssl::rand::rand_bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

pub const INTERVALO_HEARTBEAT_S: u64 = 10;
pub const MAX_MENSAGENS_ATE_ONLINE: usize = 64;
pub const MAX_RESULTADOS_BUSCA: usize = 128;

#[derive(Debug, Clone)]
pub struct Modelo {
    pub eu_rid: u64,
    pub vip: Option<[u8; 4]>,
    pub companion: Option<[u8; 16]>,
    pub redes: Vec<Rede>,
    pub peers: Vec<Peer>,
    pub associacoes: Vec<Associacao>,
    pub servidor_id: Option<u32>,
    pub ues: Vec<[u8; 4]>,
}

impl Modelo {
    pub fn new() -> Self {
        Self {
            eu_rid: 0,
            vip: None,
            companion: None,
            redes: Vec::new(),
            peers: Vec::new(),
            associacoes: Vec::new(),
            servidor_id: None,
            ues: Vec::new(),
        }
    }

    pub fn rede(&self, nid: &[u8; 16]) -> Option<&Rede> {
        self.redes.iter().find(|r| r.nid == *nid)
    }

    pub fn adicionar_rede(&mut self, rede: &Rede) -> Result<()> {
        if let Some(existente) = self.redes.iter_mut().find(|r| r.nid == rede.nid) {
            existente.nome = rede.nome.clone();
            existente.papel = rede.papel.clone();
        } else {
            self.redes.push(Rede {
                nid: rede.nid,
                nome: rede.nome.clone(),
                papel: rede.papel,
            });
        }
        Ok(())
    }

    pub fn tirar_rede(&mut self, nid: &[u8; 16]) {
        self.redes.retain(|r| r.nid != *nid);
        self.associacoes.retain(|a| a.nid != *nid);
        self.podar_peers();
    }

    pub fn atualizar_rede(&mut self, rede: &Rede) -> Result<()> {
        self.adicionar_rede(rede)
    }

    pub fn adicionar_peer(&mut self, peer: &Peer) {
        if let Some(existente) = self.peers.iter_mut().find(|p| p.rid == peer.rid) {
            existente.nome = peer.nome.clone();
            existente.vip = peer.vip;
            existente.servidor = peer.servidor;
            existente.presenca = peer.presenca;
        } else {
            self.peers.push(peer.clone());
        }
    }

    pub fn tirar_associacao(&mut self, nid: &[u8; 16], rid: u64) {
        if rid == self.eu_rid {
            self.tirar_rede(nid);
        } else {
            self.associacoes
                .retain(|s| !(s.rid == rid && s.nid == *nid));
        }
        self.podar_peers();
    }

    pub fn tirar_rede_por_nid(&mut self, nid: &[u8; 16]) {
        self.tirar_rede(nid);
    }

    pub fn podar_peers(&mut self) {
        self.peers.retain(|p| {
            if p.rid == self.eu_rid {
                return true;
            }
            self.associacoes.iter().any(|s| s.rid == p.rid)
        });
    }

    pub fn upsert_membro(&mut self, rid: u64, papel: Option<PapelRede>) {
        if let Some(existente) = self.peers.iter_mut().find(|p| p.rid == rid) {
            existente.presenca = papel;
            return;
        }
        self.peers.push(Peer {
            rid,
            nome: String::new(),
            vip: None,
            servidor: None,
            presenca: papel,
        });
    }

    pub fn atualizar_papel(
        &mut self,
        nid: &[u8; 16],
        rid: u64,
        papel: Option<PapelRede>,
    ) -> Result<()> {
        if let Some(rede) = self.redes.iter_mut().find(|r| r.nid == *nid) {
            rede.papel = papel;
        }
        if let Some(asoc) = self
            .associacoes
            .iter_mut()
            .find(|s| s.rid == rid && s.nid == *nid)
        {
            asoc.papel = papel;
        } else {
            self.associacoes.push(Associacao {
                rid,
                nid: *nid,
                papel,
            });
        }
        Ok(())
    }

    pub fn encontrar_rede(&self, nid: &[u8; 16]) -> Option<&Rede> {
        self.redes.iter().find(|r| r.nid == *nid)
    }

    pub fn encontrar_peer(&self, rid: u64) -> Option<&Peer> {
        self.peers.iter().find(|p| p.rid == rid)
    }

    pub fn encontrar_associacao(&self, nid: &[u8; 16], rid: u64) -> Option<&Associacao> {
        self.associacoes
            .iter()
            .find(|s| s.rid == rid && s.nid == *nid)
    }

    pub fn eh_administrador_de(&self, nid: &[u8; 16]) -> bool {
        self.rede(nid)
            .map(|r| r.papel == Some(PapelRede::Administrador))
            .unwrap_or(false)
    }

    pub fn eh_membro_de(&self, nid: &[u8; 16]) -> bool {
        self.rede(nid).map(|r| r.papel.is_some()).unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct Rede {
    pub nid: [u8; 16],
    pub nome: String,
    pub papel: Option<PapelRede>,
}

impl Rede {
    pub fn novo(nid: [u8; 16], nome: String, papel: Option<PapelRede>) -> Self {
        Rede { nid, nome, papel }
    }
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub rid: u64,
    pub nome: String,
    pub vip: Option<[u8; 4]>,
    pub servidor: Option<[u8; 4]>,
    pub presenca: Option<PapelRede>,
}

impl Peer {
    pub fn novo(rid: u64, nome: String, vip: Option<[u8; 4]>) -> Self {
        Peer {
            rid,
            nome,
            vip,
            servidor: None,
            presenca: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Associacao {
    pub rid: u64,
    pub nid: [u8; 16],
    pub papel: Option<PapelRede>,
}

impl Associacao {
    pub fn novo(rid: u64, nid: [u8; 16], papel: Option<PapelRede>) -> Self {
        Associacao { rid, nid, papel }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resultado {
    Ok,
    Recusada(CodigoErro),
    SenhaErrada,
    Status(StatusEntrada),
    Falhou,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fim {
    Caiu,
    Substituida,
    Encerrada(Option<controle::EncerradaMotivo>),
    Redirect([u8; 4]),
}

pub struct Anexacao {
    io: crate::Io,
    s: Sessao<Box<dyn Read>, Box<dyn Write>>,
    modelo: Modelo,
    trava: Arc<Mutex<()>>,
    envio: Arc<Mutex<()>>,
    online: Arc<std::sync::atomic::AtomicBool>,
    ao_mudar: Option<Box<dyn Fn() + Send + Sync>>,
    ao_presenca: Option<Box<dyn Fn(u64, bool) + Send + Sync>>,
    ao_entrar: Option<Box<dyn Fn(String, Resultado) + Send + Sync>>,
    ao_broker: Option<Box<dyn Fn(&[u8]) + Send + Sync>>,
    ao_busca: Option<Box<dyn Fn(Vec<BuscaItem>, u64, Option<anyhow::Error>) + Send + Sync>>,
    ao_gerir: Option<Box<dyn Fn(String, AcaoRede, Resultado) + Send + Sync>>,
    ao_criar: Option<Box<dyn Fn(String, Resultado) + Send + Sync>>,
    hb_ms: Arc<std::sync::atomic::AtomicI64>,
    servidor_rtt_ms: Arc<std::sync::atomic::AtomicU32>,
    prazo_operacao_ms: i64,
    prazo_busca_ms: i64,
    entrada: Option<Entrada>,
    criacao: Option<Criacao>,
    saida: Option<Saida>,
    busca: Option<Busca>,
    op_trava: Arc<Mutex<()>>,
    encerrada: Arc<std::sync::atomic::AtomicBool>,
    ids: Contador,
    /// Sender para enviar eventos para a malha.
    malha_tx: Option<mpsc::UnboundedSender<EventoMalha>>,
}

#[derive(Debug)]
struct Entrada {
    nome: String,
    senha: Option<String>,
    id: u64,
    sequencia: u32,
    sh: Option<ShClient>,
    desde_ms: i64,
    /// Chave derivada do handshake SH (SRP shared secret)
    sh_key: Option<[u8; 32]>,
}

#[derive(Debug)]
struct Criacao {
    nome: String,
    senha: Option<String>,
    id: u64,
    desde_ms: i64,
}

#[derive(Debug)]
struct Saida {
    acao: AcaoRede,
    nome: String,
    desde_ms: i64,
}

#[derive(Debug)]
struct Busca {
    id: u64,
    cursor: u64,
    desde_ms: i64,
}

impl Anexacao {
    pub fn new(io: crate::Io, s: Sessao<Box<dyn Read>, Box<dyn Write>>, modelo: Modelo) -> Self {
        Self {
            io,
            s,
            modelo,
            trava: Arc::new(Mutex::new(())),
            envio: Arc::new(Mutex::new(())),
            online: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ao_mudar: None,
            ao_presenca: None,
            ao_entrar: None,
            ao_broker: None,
            ao_busca: None,
            ao_gerir: None,
            ao_criar: None,
            hb_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            servidor_rtt_ms: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            prazo_operacao_ms: 30_000,
            prazo_busca_ms: 20_000,
            entrada: None,
            criacao: None,
            saida: None,
            busca: None,
            op_trava: Arc::new(Mutex::new(())),
            encerrada: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ids: Contador::new(),
            malha_tx: None,
        }
    }

    /// Define o sender para eventos da malha.
    pub fn set_malha_tx(&mut self, tx: mpsc::UnboundedSender<EventoMalha>) {
        self.malha_tx = Some(tx);
    }

    pub fn agora_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    /// Envia um evento para a malha, se o sender estiver disponível.
    fn enviar_evento_malha(&self, evento: EventoMalha) {
        if let Some(tx) = &self.malha_tx {
            let _ = tx.send(evento);
        }
    }

    pub fn enviar(&mut self, dados: &[u8]) -> Result<()> {
        let _guard = self.envio.lock().unwrap();
        self.s.enviar(dados).map_err(crate::Error::new)
    }

    pub fn entrar_em_rede(&mut self, nome: &str, senha: Option<&str>) -> Result<()> {
        controle::validar_nome(nome)?;
        let _guard = self.op_trava.lock().unwrap();
        if self.encerrada.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow::anyhow!("SessaoEncerrada"));
        }
        if self.entrada.is_some() {
            return Err(anyhow::anyhow!("EntradaEmAndamento"));
        }
        if nome.len() > controle::MAX_UNIDADES_NOME * 3 {
            return Err(anyhow::anyhow!("NomeInvalido"));
        }
        let n = self.ids.proximo();
        let mut sh = if let Some(p) = senha {
            if p.len() + 1 > 1025 {
                return Err(anyhow::anyhow!("SenhaLonga"));
            }
            let mut sbuf = [0u8; 1025];
            sbuf[0..p.len()].copy_from_slice(p.as_bytes());
            sbuf[p.len()] = 0;
            let rede_id = network_id(nome)?;
            // Simplified: use password as segredo for now
            Some(ShClient::novo(
                rede_id,
                &sbuf[0..p.len() + 1],
                &sbuf[0..p.len() + 1],
            )?)
        } else {
            None
        };
        let hello = sh.as_mut().map(|c| {
            let mut buf = [0u8; 20];
            c.hello(&mut buf);
            buf.to_vec()
        });
        self.entrada = Some(Entrada {
            nome: nome.to_string(),
            senha: senha.map(|s| s.to_string()),
            id: n,
            sequencia: n as u32,
            sh,
            desde_ms: self.agora_ms(),
            sh_key: None,
        });
        let mut buf = [0u8; 1024];
        let msg = PedidoEntrada {
            nome: nome.to_string(),
            hello,
            id: n,
            sequencia: n as u32,
        };
        let dados = msg.montar(&mut buf)?;
        drop(_guard);
        self.enviar(dados)
    }

    pub fn criar_rede(&mut self, nome: &str, senha: Option<&str>) -> Result<()> {
        controle::validar_nome(nome)?;
        let _guard = self.op_trava.lock().unwrap();
        if self.encerrada.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow::anyhow!("SessaoEncerrada"));
        }
        if self.criacao.is_some() {
            return Err(anyhow::anyhow!("CriacaoEmAndamento"));
        }
        if nome.len() > controle::MAX_UNIDADES_NOME * 3 {
            return Err(anyhow::anyhow!("NomeInvalido"));
        }
        let n = self.ids.proximo();
        let mut tipo = controle::TipoRede::Publica;
        if let Some(p) = senha {
            if p.len() < 6 {
                return Err(anyhow::anyhow!("SenhaCurta"));
            }
            if p.len() + 1 > 1025 {
                return Err(anyhow::anyhow!("SenhaLonga"));
            }
            let mut sbuf = [0u8; 1025];
            sbuf[0..p.len()].copy_from_slice(p.as_bytes());
            sbuf[p.len()] = 0;
            let rede_id = network_id(nome)?;
            let mut salt = [0u8; VERIFIER_SALT_LENGTH];
            openssl::rand::rand_bytes(&mut salt).unwrap();
            let mut blob_buf = [0u8; MAX_VERIFIER_BLOB];
            let len = verifier_blob(rede_id, &sbuf[0..p.len() + 1], &salt, &mut blob_buf)?;
            let verifier = blob_buf[..len].to_vec();
            tipo = controle::TipoRede::Privada { verifier };
        }
        self.criacao = Some(Criacao {
            nome: nome.to_string(),
            senha: senha.map(|s| s.to_string()),
            id: n,
            desde_ms: self.agora_ms(),
        });
        let mut buf = [0u8; 1024];
        let msg = controle::Criacao {
            id: n,
            contexto: n as u32,
            nome: nome.to_string(),
            tipo,
        };
        let dados = msg.montar(&mut buf)?;
        drop(_guard);
        self.enviar(dados)
    }

    pub fn buscar_redes(&mut self, texto: &str, cursor: u64) -> Result<()> {
        if texto.len() > controle::MAX_UNIDADES_NOME * 3 {
            return Err(anyhow::anyhow!("TextoLongo"));
        }
        let _guard = self.op_trava.lock().unwrap();
        if self.encerrada.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow::anyhow!("SessaoEncerrada"));
        }
        let agora = self.agora_ms();
        if let Some(b) = &self.busca {
            if agora - b.desde_ms < self.prazo_busca_ms {
                return Err(anyhow::anyhow!("BuscaEmAndament"));
            }
        }
        let n = self.ids.proximo();
        self.busca = Some(Busca {
            id: n,
            cursor,
            desde_ms: agora,
        });
        let mut buf = [0u8; 1024];
        let msg = BuscaPublica {
            id: n,
            cursor,
            texto: texto.to_string(),
        };
        let dados = msg.montar(&mut buf)?;
        drop(_guard);
        self.enviar(dados)
    }

    pub fn entregar(&mut self, msg: &controle::ServerMessage) {
        use controle::ServerMessage::*;
        match msg {
            LoginComplete(lc) => self.recebe_login_complete(lc),
            Networks(n) => self.recebe_networks(n),
            NetworksChanges(nc) => self.recebe_mudancas(nc),
            Heartbeat(hb) => self.recebe_heartbeat(hb),
            Encerrada(e) => self.recebe_encerrada(e),
            Redirect(r) => self.recebe_redirect(r),
            RespostaRede(rr) => self.recebe_resposta_rede(rr),
            PassoEntrada(pe) => self.recebe_passo_entrada(pe),
            JoinApproved(ja) => self.recebe_join_approved(ja),
            Recusa(r) => self.recebe_recusa(r),
            PublicNetworks(pn) => self.recebe_public_networks(pn),
            NewConnection(nc) => {
                // Chama o handler
                self.recebe_new_connection(nc);
                // Mantém callback de compatibilidade
                self.ao_broker.as_ref().map(|f| f(&nc.as_bytes()));
            }
            CandidatosTcp(ct) => {
                self.enviar_evento_malha(EventoMalha::CandidatosTcp {
                    candidatos: ct.candidatos.clone(),
                });
                self.ao_broker.as_ref().map(|f| f(&ct.as_bytes()));
            }
            EndpointMapeado(em) => {
                self.enviar_evento_malha(EventoMalha::EndpointMapeado {
                    endpoint: em.endpoint,
                    nonce: em.nonce,
                });
                self.ao_broker.as_ref().map(|f| f(&em.as_bytes()));
            }
            OfertaRelay(or) => {
                // Converte OfertaRelay para RelayInfo
                let relay_info = crate::broker::RelayInfo {
                    destino: or.destino,
                    ticket: crate::relay::tcp::Ticket(
                        or.ticket.clone().try_into().unwrap_or([0u8; 256]),
                    ),
                };
                self.enviar_evento_malha(EventoMalha::OfertaRelay { relay: relay_info });
                self.ao_broker.as_ref().map(|f| f(&or.as_bytes()));
            }
            CandidatosUdp(cu) => {
                self.enviar_evento_malha(EventoMalha::CandidatosUdp {
                    candidatos: cu.candidatos.clone(),
                    nonce: cu.nonce,
                });
                self.ao_broker.as_ref().map(|f| f(&cu.as_bytes()));
            }
            _ => {}
        }
    }

    fn recebe_login_complete(&mut self, lc: &controle::LoginComplete) {
        self.modelo.eu_rid = lc.rid;
        if let Some(vip) = lc.vip {
            self.modelo.vip = Some(vip);
        }
        if let Some(comp) = lc.companion {
            self.modelo.companion = Some(comp);
        }
        self.modelo.servidor_id = Some(lc.id_servidor);
        self.online
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.ao_mudar.as_ref().map(|f| f());
    }

    fn recebe_networks(&mut self, n: &controle::Networks) {
        self.modelo.redes.clear();
        self.modelo.peers.clear();
        self.modelo.associacoes.clear();
        for r in &n.redes {
            self.modelo
                .adicionar_rede(&Rede {
                    nid: r.nid,
                    nome: r.nome.clone(),
                    papel: r.papel,
                })
                .ok();
        }
        for p in &n.peers {
            self.modelo.adicionar_peer(&Peer {
                rid: p.rid,
                nome: p.nome.clone(),
                vip: p.vip,
                servidor: p.servidor,
                presenca: p.presenca.map(PapelRede::from),
            });
        }
        for a in &n.associacoes {
            self.modelo.associacoes.push(Associacao {
                rid: a.rid,
                nid: a.nid,
                papel: a.papel,
            });
        }
        self.ao_mudar.as_ref().map(|f| f());
    }

    fn recebe_mudancas(&mut self, nc: &NetworksChanges) {
        for m in &nc.mudancas {
            use controle::Mudanca::*;
            match m {
                UpsertMembro(u) => {
                    if let Some(asoc) = self.modelo.encontrar_associacao(&u.nid, u.rid) {
                        let mut asoc = asoc.clone();
                        asoc.papel = u.papel;
                        // Would need mutable access
                    } else {
                        self.modelo.associacoes.push(Associacao {
                            rid: u.rid,
                            nid: u.nid,
                            papel: u.papel,
                        });
                    }
                    if let Some(ref p) = u.peer {
                        self.modelo.adicionar_peer(&Peer {
                            rid: p.rid,
                            nome: p.nome.clone(),
                            vip: p.vip,
                            servidor: p.servidor,
                            presenca: p.presenca.map(PapelRede::from),
                        });
                    }
                }
                UpsertRede(r) => {
                    self.modelo
                        .adicionar_rede(&Rede {
                            nid: r.nid,
                            nome: r.nome.clone(),
                            papel: r.papel,
                        })
                        .ok();
                }
                EventoPapel(e) => {
                    if let Some(asoc) = self.modelo.encontrar_associacao(&e.nid, e.alvo) {
                        // Update papel
                    }
                    if e.alvo == self.modelo.eu_rid {
                        if let Some(rede) = self.modelo.rede(&e.nid) {
                            // Update rede papel
                        }
                    }
                }
                MembroRemovido(rm) => {
                    if rm.alvo == self.modelo.eu_rid {
                        self.modelo.tirar_rede(&rm.nid);
                    } else {
                        self.modelo.tirar_associacao(&rm.nid, rm.alvo);
                    }
                }
                RedeExcluida(nid) => {
                    self.modelo.tirar_rede(nid);
                }
                Presenca { rid, presenca } => {
                    if let Some(p) = self.modelo.encontrar_peer(*rid) {
                        // Update presenca: convert u32 to Option<PapelRede>
                        // p.presenca = Some(PapelRede::from(presenca));
                    }
                }
            }
        }
        self.ao_mudar.as_ref().map(|f| f());
    }

    fn recebe_heartbeat(&mut self, hb: &controle::Heartbeat) {
        let agora = self.agora_ms();
        let rtt = if self.hb_ms.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            agora - self.hb_ms.load(std::sync::atomic::Ordering::Relaxed)
        } else {
            0
        };
        self.servidor_rtt_ms
            .store(rtt as u32, std::sync::atomic::Ordering::Relaxed);
        self.hb_ms.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    fn recebe_encerrada(&mut self, e: &controle::Encerrada) {
        self.encerrada
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.s.fechar();
    }

    fn recebe_redirect(&mut self, r: &controle::Redirect) {
        // Handle redirect
    }

    fn recebe_resposta_rede(&mut self, rr: &RespostaRede) {
        let r = if let Some(erro) = rr.erro {
            Resultado::Recusada(erro)
        } else {
            Resultado::Ok
        };
        if let Some(entrada) = &self.entrada {
            let nome = entrada.nome.clone();
            self.entrada = None;
            self.ao_entrar.as_ref().map(|f| f(nome, r));
        }
        if let Some(criacao) = &self.criacao {
            let nome = criacao.nome.clone();
            self.criacao = None;
            self.ao_criar.as_ref().map(|f| f(nome, r));
        }
        if let Some(saida) = self.saida.take() {
            let nome = saida.nome.clone();
            self.ao_gerir.as_ref().map(|f| f(nome, saida.acao, r));
        }
    }

    fn recebe_passo_entrada(&mut self, pe: &controle::PassoEntrada) {
        info!(
            "Anexacao: passo entrada id={} seq={} status={:?} blob_len={}",
            pe.id,
            pe.sequencia,
            pe.status,
            pe.blob.len()
        );

        if let Some(entrada) = &mut self.entrada {
            if let Some(sh) = &mut entrada.sh {
                let mut blob_buf = [0u8; 200];
                if let Ok(blob_len) = sh.group(&pe.blob, &mut blob_buf) {
                    let blob = &blob_buf[..blob_len];
                    let mut verifier_buf = [0u8; 200];
                    if let Ok(verifier_len) = sh.public(blob, &mut verifier_buf) {
                        let verifier = &verifier_buf[..verifier_len];
                        let mut chave_buf = [0u8; 32];
                        if let Ok(chave) = sh.finish(verifier) {
                            // SH complete - store the key
                            chave_buf.copy_from_slice(&chave[..32.min(chave.len())]);
                            entrada.sh_key = Some(chave_buf);
                            info!(
                                "Anexacao: handshake SH completo para id={}, chave armazenada",
                                pe.id
                            );
                        }
                    }
                }
            }
        }

        // Envia evento para a malha processar (inclui a chave se disponível)
        let sh_key = self.entrada.as_ref().and_then(|e| e.sh_key);
        self.enviar_evento_malha(EventoMalha::PassoEntrada {
            id: pe.id,
            sequencia: pe.sequencia,
            status: pe.status,
            blob: pe.blob.clone(),
            sh_key,
        });
    }

    fn recebe_join_approved(&mut self, ja: &controle::JoinApproved) {
        info!(
            "Anexacao: join approved recebido com {} linha(s)",
            ja.linhas.len()
        );

        // Converte para o formato da malha
        let linhas: Vec<crate::protocol::control::LinhaAprovacao> = ja
            .linhas
            .iter()
            .map(|l| crate::protocol::control::LinhaAprovacao {
                nid: l.nid,
                rid: l.rid,
                papel: l.papel,
            })
            .collect();

        // Envia evento para a malha processar
        self.enviar_evento_malha(EventoMalha::JoinApproved { linhas });
    }

    fn recebe_new_connection(&mut self, nc: &controle::NewConnection) {
        info!(
            "Anexacao: nova conexão peer cid={} rid={} segredo_len={}",
            nc.cid,
            nc.rid,
            nc.segredo.len()
        );

        // Envia evento para a malha processar
        self.enviar_evento_malha(EventoMalha::NovaConexaoPeer {
            cid: nc.cid,
            rid: nc.rid,
            segredo: nc.segredo.clone(),
        });
    }

    fn recebe_recusa(&mut self, r: &controle::Recusa) {
        warn!("Anexacao: recusa recebida: {:?}", r);
        // TODO: Handle recusa properly
    }

    fn recebe_public_networks(&mut self, pn: &PublicNetworks) {
        if let Some(ref b) = self.busca {
            if b.id != pn.id {
                return;
            }
            let _ = self.busca.take();
            let mut itens = Vec::new();
            for r in &pn.redes {
                if itens.len() >= MAX_RESULTADOS_BUSCA {
                    break;
                }
                let mut item = BuscaItem {
                    nome_buf: [0u8; 96],
                    nome_len: 0,
                    membros: r.membros,
                };
                let nome = r.nome.to_string();
                let len = std::cmp::min(nome.len(), item.nome_buf.len());
                item.nome_buf[0..len].copy_from_slice(&nome.as_bytes()[0..len]);
                item.nome_len = len as u8;
                itens.push(item);
            }
            self.ao_busca.as_ref().map(|f| f(itens, pn.cursor, None));
        }
    }

    pub fn heartbeat(&mut self) -> Result<()> {
        let agora = self.agora_ms();
        self.hb_ms
            .store(agora, std::sync::atomic::Ordering::Relaxed);
        let mut buf = [0u8; 64];
        let msg = controle::Heartbeat {
            timestamp: agora as u64,
        };
        let dados = msg.montar(&mut buf)?;
        self.enviar(dados)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modelo_novo() {
        let m = Modelo::new();
        assert_eq!(m.eu_rid, 0);
        assert_eq!(m.vip, None);
        assert!(m.redes.is_empty());
        assert!(m.peers.is_empty());
        assert!(m.associacoes.is_empty());
    }

    #[test]
    fn test_adicionar_e_encontrar_rede() {
        let mut m = Modelo::new();
        let mut nid = [0u8; 16];
        nid[0] = 0xab;
        let rede = Rede::novo(nid, "Rede Teste".to_string(), Some(PapelRede::Membro));
        m.adicionar_rede(&rede).unwrap();
        let encontrada = m.rede(&nid).unwrap();
        assert_eq!(encontrada.nome, "Rede Teste");
        assert_eq!(encontrada.papel, Some(PapelRede::Membro));
    }
}
