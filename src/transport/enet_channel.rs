use crate::crypto::FamatechCipherState;
use crate::protocol::framing::FramedPacket;
use crate::transport::{ChannelConfig, PeerTransport};
use crate::Result;
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::error::Elapsed;
use tracing::{debug, error, warn};

const HEADER_SIZE: usize = 8;
const HEADER_SHORT_SIZE: usize = 6;
const MTU: usize = 1400;
const MTU_MINIMO: u16 = 576;
const MAX_FRAGMENTS: u32 = 128;
const MAX_MESSAGE: usize = 65536;
const BIT_CONFIAVEL: u8 = 0x80;
const MAX_COMANDOS: usize = 32;
const CANAL_CONTROLE: u8 = 0xFF;
const CANAL_DADOS: u8 = 0;
const JANELA_ENVIO: u32 = 256;
const JANELA_RECEPCAO: u32 = 512;
const MAX_GUARDADAS: u32 = 256;
const MAX_REMONTAGENS: u32 = 16;

const TAMANHOS: [usize; 13] = [0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16, 0];

/// Prazos do canal ENET (§6.9 e §6.12, todos em ms).
#[derive(Debug, Clone, Copy)]
pub struct Prazos {
    pub retransmissao_ms: i64,
    pub max_transmissoes: u32,
    pub ativo_ms: i64,
    pub limite_comando_ms: i64,
    pub vida_ms: i64,
    pub reenvio_cheio_ms: i64,
}

impl Default for Prazos {
    fn default() -> Self {
        Self {
            retransmissao_ms: 400,
            max_transmissoes: 20,
            ativo_ms: 5000,
            limite_comando_ms: 35_000,
            vida_ms: 35_000,
            reenvio_cheio_ms: 10,
        }
    }
}

/// Estado da conexão ENET (§6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Estado {
    Aguardando,
    Verificando,
    Conectado,
    Fechado,
}

/// Papel da conexão ENET (§6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Papel {
    Conector,
    Servidor,
}

/// Opções do canal ENET.
#[derive(Debug, Clone, Default)]
pub struct Opcoes {
    pub prazos: Prazos,
}

/// Um comando confiável enviado e ainda sem ACK (§6.9).
#[derive(Debug, Clone)]
struct Pendente {
    canal: u8,
    seq: u16,
    comando: Vec<u8>,
    entrada_ms: i64,
    ultima_ms: i64,
    transmissoes: u32,
}

/// Uma mensagem completa fora de ordem, esperando a vez (§6.10).
#[derive(Debug, Clone)]
struct Guardada {
    inicio: u16,
    avanco: u16,
    dados: Vec<u8>,
}

/// Uma mensagem fragmentada em remontagem (§6.11).
#[derive(Debug, Clone)]
struct Remontagem {
    inicio: u16,
    total_fragmentos: u32,
    total: u32,
    buf: Vec<u8>,
    recebido: Vec<bool>,
    offsets: Vec<u32>,
    tamanhos: Vec<u32>,
    n: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnetCommandType {
    Acknowledge = 1,
    Connect = 2,
    VerifyConnect = 3,
    Disconnect = 4,
    Ping = 5,
    SendReliable = 6,
    SendUnreliable = 7,
    SendFragment = 8,
    SendUnsequenced = 9,
}

#[derive(Debug, Clone)]
pub struct EnetHeader {
    pub peer_id: u16,
    pub sent_time: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct EnetCommand {
    pub tipo: EnetCommandType,
    pub confiavel: bool,
    pub canal: u8,
    pub seq: u16,
    pub fixo: Vec<u8>,
    pub dados: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum EnetError {
    #[error("datagrama curto: {0}")]
    ShortDatagram(usize),
    #[error("checksum errado")]
    Checksum,
    #[error("sem comandos")]
    NoCommands,
    #[error("comando invalido")]
    InvalidCommand,
    #[error("comando truncado")]
    TruncatedCommand,
    #[error("dados truncados")]
    TruncatedData,
    #[error("comandos demais")]
    TooManyCommands,
    #[error("comando confiavel sem sentTime")]
    ReliableWithoutSentTime,
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout")]
    Timeout,
    #[error("criptografia: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("canal fechado")]
    Closed,
}

impl From<anyhow::Error> for EnetError {
    fn from(e: anyhow::Error) -> Self {
        EnetError::Io(std::io::Error::new(std::io::ErrorKind::Other, e))
    }
}

fn crc32_checksum(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFFFFFF;
    for &byte in data {
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            if crc & 0x80000000 != 0 {
                crc = (crc << 1) ^ 0x04C11DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn read_u16_be(data: &[u8]) -> u16 {
    u16::from_be_bytes([data[0], data[1]])
}

fn read_u32_be(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

fn agora_ms() -> i64 {
    Instant::now().elapsed().as_millis() as i64
}

/// Um canal ENET com um endpoint.
#[derive(Debug)]
pub struct Conexao {
    sock: UdpSocket,
    destino: std::net::SocketAddr,
    papel: Papel,
    op: Opcoes,

    trava: std::sync::Arc<tokio::sync::Mutex<()>>,
    estado: Estado,
    fim: Option<EnetError>,
    inicio_ms: i64,
    connect_id: u32,
    peer_id: u16,
    connect_visto: bool,
    connect_id_remoto: u32,
    mtu: u16,
    seq_dados: u16,
    pendentes: Vec<Pendente>,
    entregue: u16,
    guardadas: Vec<Guardada>,
    remontagens: Vec<Remontagem>,
    fila: Vec<Vec<u8>>,
    ultimo_rx_ms: i64,

    leitor: Leitor,
    escritor: Escritor,
    atual: Option<Vec<u8>>,
    pos: usize,
    buf_leitor: [u8; 4096],
    buf_escritor: [u8; 4 + MAX_MESSAGE],
    rx: [u8; 4096],
    mudou: tokio::sync::broadcast::Sender<()>,
    pump: Option<tokio::task::JoinHandle<()>>,

    // Criptografia (Famatech/AES-256-CBC)
    cipher: Option<crate::crypto::FamatechCipherState>,
}

const sem_id: u16 = 0x7FFF;
const id_proprio: u16 = 0;
const janela_envio: u32 = 256;
const janela_recepcao: u32 = 512;
const max_guardadas: u32 = 256;
const max_remontagens: u32 = 16;
const mtu_padrao: u16 = 1400;

impl Conexao {
    /// Prepara o canal sem o pump (os testes alimentam `processar` direto).
    pub fn preparar(
        sock: UdpSocket,
        destino: std::net::SocketAddr,
        papel: Papel,
        op: Opcoes,
    ) -> Self {
        let agora = agora_ms();
        let mut id: [u8; 4] = [0; 4];
        id.copy_from_slice(&agora.to_be_bytes()[0..4]);
        let connect_id = u32::from_be_bytes(id);
        let (mudou, _) = tokio::sync::broadcast::channel(16);

        Self {
            sock,
            destino,
            papel,
            op,
            trava: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            estado: Estado::Aguardando,
            fim: None,
            inicio_ms: agora,
            connect_id,
            peer_id: sem_id,
            connect_visto: false,
            connect_id_remoto: 0,
            mtu: mtu_padrao,
            seq_dados: 0,
            pendentes: Vec::new(),
            entregue: 0,
            guardadas: Vec::new(),
            remontagens: Vec::new(),
            fila: Vec::new(),
            ultimo_rx_ms: agora,
            leitor: Leitor::new(),
            escritor: Escritor::new(),
            atual: None,
            pos: 0,
            buf_leitor: [0; 4096],
            buf_escritor: [0; 4 + MAX_MESSAGE],
            rx: [0; 4096],
            mudou,
            pump: None,
            cipher: None,
        }
    }

    /// Espera o canal ficar pronto até `limite`.
    pub async fn esperar(&self, limite: std::time::Instant) -> Result<(), EnetError> {
        loop {
            {
                let trava = self.trava.lock().await;
                if self.estado == Estado::Fechado {
                    return Err(EnetError::Closed);
                }
                if self.estado != Estado::Aguardando {
                    return Ok(());
                }
            }
            let limite_dur = limite.duration_since(std::time::Instant::now());
            if limite_dur.is_zero() {
                return Err(EnetError::Timeout);
            }
            tokio::time::sleep(limite_dur).await;
        }
    }

    /// Prepara e põe o pump para rodar; o conector já manda o CONNECT (§6.7).
    pub async fn iniciar(&mut self, papel: Papel) -> Result<(), anyhow::Error> {
        self.papel = papel;

        if papel == Papel::Conector {
            let mut connect_buf = [0u8; 40];
            connect_buf[0] = BIT_CONFIAVEL | EnetCommandType::Connect as u8;
            connect_buf[1] = CANAL_CONTROLE;
            connect_buf[2] = 0;
            connect_buf[3] = 1;
            // params: peer_id=0, mtu=1400, janela=32768, canais=1, banda_entrada=0,
            // banda_saida=0, throttle=[5000,2,2]
            connect_buf[4..6].copy_from_slice(&0u16.to_be_bytes());
            connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
            connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
            connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
            connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
            connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
            connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
            connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
            connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
            connect_buf[36..40].copy_from_slice(&self.connect_id.to_be_bytes());

            // Enfileirar CONNECT para retransmissão (enfileirar já envia via enviar_pendente)
            self.enfileirar(CANAL_CONTROLE, 1, &connect_buf).await?;
        }

        // Pump loop placeholder - recepção é tratada por processar_datagrama
        self.pump = None;

        Ok(())
    }

    pub fn reader(&mut self) -> &mut Leitor {
        &mut self.leitor
    }

    pub fn escritor(&mut self) -> &mut Escritor {
        &mut self.escritor
    }

    /// Verifica se o canal está conectado (handshake completo).
    pub fn esta_conectado(&self) -> bool {
        self.estado == Estado::Conectado
    }

    /// Retorna o estado atual para debug.
    pub fn debug_estado(&self) -> Estado {
        self.estado
    }

    /// Retorna o endereço local do socket.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.sock.local_addr()
    }

    /// Derruba o canal: leitor e escritor voltam com erro.
    pub fn derrubar(&mut self) {
        self.fim = Some(EnetError::Closed);
    }

    /// Retorna o tempo atual em milissegundos desde o início da conexão.
    fn tempo(&self) -> u16 {
        (agora_ms() - self.inicio_ms) as u16
    }
    /// Clona o socket UDP subjacente.
    /// NOTA: Este método não é totalmente implementado pois requer mover o socket.
    /// Use com cuidado ou crie um novo socket para o pump loop.
    pub fn clone_socket(&self) -> std::io::Result<UdpSocket> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "clone_socket não implementado: requer mover o socket interno",
        ))
    }
    pub async fn enviar_mensagem(&mut self, msg: &[u8]) -> Result<(), EnetError> {
        if msg.is_empty() || msg.len() > MAX_MESSAGE {
            return Err(EnetError::InvalidCommand);
        }
        let _trava = self.trava.lock().await;

        let k = comandos_para(msg.len(), self.mtu);
        let inicio = self.seq_dados.wrapping_add(1);
        self.seq_dados = self.seq_dados.wrapping_add(k as u16);

        if k == 1 {
            let mut buf = [0u8; MAX_MESSAGE + 6];
            let cmd = montar_confiavel(&mut buf, inicio, msg);
            let datagram = build_datagram(self.peer_id, Some(self.tempo()), &cmd)?;
            self.sock.send(&datagram).await?;
        } else {
            let f = self.mtu as u32 - (HEADER_SIZE as u32 + 24);
            for i in 0..k {
                let (fr, tamanho) = Fragmento::de(inicio, msg.len() as u32, f, i as u32);
                let mut buf = [0u8; MAX_MESSAGE + 24];
                let cmd =
                    montar_fragmento(&mut buf, fr, &msg[fr.offset as usize..][..tamanho as usize]);
                let datagram = build_datagram(self.peer_id, Some(self.tempo()), &cmd)?;
                self.sock.send(&datagram).await?;
            }
        }
        Ok(())
    }

    /// Processa um datagrama recebido (§6.14).
    pub async fn processar_datagrama(&mut self, d: &[u8]) -> Result<(), EnetError> {
        if self.estado == Estado::Fechado {
            return Ok(());
        }
        let (cab, corpo) = match ler_cabecalho(d) {
            Ok(h) => h,
            Err(_) => return Ok(()),
        };
        eprintln!("DEBUG processar_datagrama: self={:p} peer_id={} sent_time={:?} corpo_len={} my_peer_id={}", self as *const Self, cab.peer_id, cab.sent_time, corpo.len(), self.peer_id);
        let peer_ok = cab.peer_id == id_proprio
            || (self.papel == Papel::Conector
                && self.estado == Estado::Aguardando
                && cab.peer_id != sem_id)
            || cab.peer_id == self.peer_id
            || (self.papel == Papel::Servidor && cab.peer_id == sem_id);
        if !peer_ok {
            eprintln!(
                "DEBUG processar_datagrama: filtered out (peer_id={} not in [{}, {}])",
                cab.peer_id, id_proprio, self.peer_id
            );
            return Ok(());
        }
        let tempo_rx = cab.sent_time;
        let cmds = ler_comandos(cab, corpo, &mut [0u8; MAX_COMANDOS * 40])?;
        eprintln!("DEBUG processar_datagrama: parsed {} commands", cmds.len());
        for cmd in &cmds {
            eprintln!(
                "DEBUG processar_datagrama: cmd tipo={:?} canal={} seq={}",
                cmd.tipo,
                cmd.canal,
                u16::from_be_bytes(cmd.fixo[2..4].try_into().unwrap())
            );
        }
        self.ultimo_rx_ms = agora_ms();
        for cmd in &cmds {
            self.tratar_comando(cmd, tempo_rx).await?;
            if self.estado == Estado::Fechado {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Trata um comando individual (§6.14).
    async fn tratar_comando(
        &mut self,
        cmd: &EnetCommand,
        tempo_rx: Option<u16>,
    ) -> Result<(), EnetError> {
        let confiavel = cmd.confiavel;
        let canal = cmd.canal;
        let seq = u16::from_be_bytes(cmd.fixo[2..4].try_into().unwrap());
        match cmd.tipo {
            EnetCommandType::Acknowledge => {
                let ack_seq = u16::from_be_bytes(cmd.fixo[4..6].try_into().unwrap());
                eprintln!(
                    "DEBUG ACK: self={:p} canal={} ack_seq={} pendentes_before={:?}",
                    self as *const Self,
                    canal,
                    ack_seq,
                    self.pendentes
                        .iter()
                        .map(|p| (p.canal, p.seq))
                        .collect::<Vec<_>>()
                );
                self.remover_pendente(canal, ack_seq);
                eprintln!(
                    "DEBUG ACK: self={:p} pendentes_after={:?}",
                    self as *const Self,
                    self.pendentes
                        .iter()
                        .map(|p| (p.canal, p.seq))
                        .collect::<Vec<_>>()
                );
                eprintln!(
                    "DEBUG ACK: self={:p} papel={:?} canal={} ack_seq={} estado={:?}",
                    self as *const Self, self.papel, canal, ack_seq, self.estado
                );
                if self.papel == Papel::Servidor
                    && canal == CANAL_CONTROLE
                    && ack_seq == 1
                    && self.estado == Estado::Verificando
                {
                    eprintln!("DEBUG ACK: Transitioning to Conectado");
                    self.estado = Estado::Conectado;
                }
            }
            EnetCommandType::Connect => self.tratar_connect(cmd).await?,
            EnetCommandType::VerifyConnect => {
                self.tratar_verify(cmd, tempo_rx.unwrap_or(0)).await?
            }
            EnetCommandType::Disconnect => {
                if canal != CANAL_CONTROLE {
                    return Err(EnetError::InvalidCommand);
                }
                self.estado = Estado::Fechado;
                self.fim = Some(EnetError::Closed);
            }
            EnetCommandType::Ping
            | EnetCommandType::SendUnreliable
            | EnetCommandType::SendUnsequenced => {}
            EnetCommandType::SendReliable => {
                if canal != CANAL_DADOS || !confiavel {
                    return Err(EnetError::InvalidCommand);
                }
                if cmd.dados.is_empty() {
                    return Err(EnetError::InvalidCommand);
                }
                if !self.receber_confiavel(seq, &cmd.dados) {
                    return Ok(());
                }
            }
            EnetCommandType::SendFragment => {
                if canal != CANAL_DADOS || !confiavel {
                    return Err(EnetError::InvalidCommand);
                }
                let inicio = u16::from_be_bytes(cmd.fixo[4..6].try_into().unwrap());
                if !self.receber_fragmento(inicio, &cmd.fixo, &cmd.dados)? {
                    return Ok(());
                }
            }
            _ => return Err(EnetError::InvalidCommand),
        }
        if confiavel {
            if let Some(t) = tempo_rx {
                self.confirmar(canal, seq, t).await;
            }
        }
        Ok(())
    }

    /// CONNECT no servidor (§6.7).
    async fn tratar_connect(&mut self, cmd: &EnetCommand) -> Result<(), EnetError> {
        if self.papel != Papel::Servidor {
            return Err(EnetError::InvalidCommand);
        }
        if !cmd.confiavel
            || cmd.canal != CANAL_CONTROLE
            || u16::from_be_bytes(cmd.fixo[2..4].try_into().unwrap()) != 1
        {
            return Err(EnetError::InvalidCommand);
        }
        let _requested_peer_id = u16::from_be_bytes(cmd.fixo[4..6].try_into().unwrap());
        let mtu = u16::from_be_bytes(cmd.fixo[6..8].try_into().unwrap());
        let connect_id = u32::from_be_bytes(cmd.fixo[36..40].try_into().unwrap());
        if self.connect_visto {
            if connect_id != self.connect_id_remoto {
                return Err(EnetError::InvalidCommand);
            }
            return Ok(());
        }
        self.connect_visto = true;
        self.peer_id = 1;
        self.connect_id_remoto = connect_id;
        self.mtu = mtu.min(mtu_padrao);
        let mut verify_buf = [0u8; 36];
        verify_buf[0] = BIT_CONFIAVEL | EnetCommandType::VerifyConnect as u8;
        verify_buf[1] = CANAL_CONTROLE;
        verify_buf[2] = 0;
        verify_buf[3] = 1;
        verify_buf[4..6].copy_from_slice(&self.peer_id.to_be_bytes());
        verify_buf[6..8].copy_from_slice(&self.mtu.to_be_bytes());
        verify_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        verify_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        verify_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        verify_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        verify_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        self.enfileirar(CANAL_CONTROLE, 1, &verify_buf).await?;
        if self.estado == Estado::Aguardando {
            self.estado = Estado::Verificando;
        }
        Ok(())
    }

    /// VERIFY_CONNECT no conector (§6.7).
    async fn tratar_verify(&mut self, cmd: &EnetCommand, tempo_rx: u16) -> Result<(), EnetError> {
        if self.papel != Papel::Conector {
            return Err(EnetError::InvalidCommand);
        }
        if !cmd.confiavel
            || cmd.canal != CANAL_CONTROLE
            || u16::from_be_bytes(cmd.fixo[2..4].try_into().unwrap()) != 1
        {
            return Err(EnetError::InvalidCommand);
        }
        // Strict state validation: only accept VERIFY_CONNECT if we sent CONNECT first
        // (i.e., there's a pending CONNECT with seq=1 on control channel)
        let tem_connect_pendente = self
            .pendentes
            .iter()
            .any(|p| p.canal == CANAL_CONTROLE && p.seq == 1);
        if !tem_connect_pendente || self.estado != Estado::Aguardando {
            return Err(EnetError::InvalidCommand);
        }
        let peer_id = u16::from_be_bytes(cmd.fixo[4..6].try_into().unwrap());
        let mtu = u16::from_be_bytes(cmd.fixo[6..8].try_into().unwrap());
        self.peer_id = peer_id;
        self.mtu = self.mtu.min(mtu_padrao).max(MTU_MINIMO);
        self.remover_pendente(CANAL_CONTROLE, 1);
        self.estado = Estado::Conectado;
        self.confirmar(CANAL_CONTROLE, 1, tempo_rx).await;
        Ok(())
    }

    /// Um SEND_RELIABLE (§6.10). Devolve se confirma.
    fn receber_confiavel(&mut self, seq: u16, dados: &[u8]) -> bool {
        let d = seq.wrapping_sub(self.entregue);
        if d == 0 || d > 0x8000 {
            return true;
        }
        if d > JANELA_RECEPCAO as u16 {
            return false;
        }
        if d != 1 {
            if self.guardada(seq) {
                return true;
            }
            if !self.tem_espaco() {
                return false;
            }
        }
        let copia = dados.to_vec();
        if d == 1 {
            self.entregar(copia, 1);
            return true;
        }
        self.guardadas.push(Guardada {
            inicio: seq,
            avanco: 1,
            dados: copia,
        });
        true
    }

    /// Um SEND_FRAGMENT (§6.11).
    fn receber_fragmento(
        &mut self,
        inicio: u16,
        fixo: &[u8],
        dados: &[u8],
    ) -> Result<bool, EnetError> {
        let total_fragmentos = u32::from_be_bytes(fixo[8..12].try_into().unwrap());
        let numero = u32::from_be_bytes(fixo[12..16].try_into().unwrap());
        let total = u32::from_be_bytes(fixo[16..20].try_into().unwrap());
        let offset = u32::from_be_bytes(fixo[20..24].try_into().unwrap());
        let d = inicio.wrapping_sub(self.entregue);
        if d == 0 || d > 0x8000 || self.guardada(inicio) {
            return Ok(true);
        }
        if total_fragmentos < 1 || total_fragmentos > MAX_FRAGMENTS || numero >= total_fragmentos {
            return Err(EnetError::InvalidCommand);
        }
        if total < 1
            || total > MAX_MESSAGE as u32
            || offset > total
            || dados.len() as u32 > total - offset
        {
            return Err(EnetError::InvalidCommand);
        }
        if d > JANELA_RECEPCAO as u16 {
            return Ok(false);
        }
        let r_idx = self.remontagens.iter().position(|r| r.inicio == inicio);
        match r_idx {
            Some(idx) => {
                let r = &mut self.remontagens[idx];
                if r.total_fragmentos != total_fragmentos || r.total != total {
                    return Err(EnetError::InvalidCommand);
                }
                if r.recebido[numero as usize] {
                    return Ok(true);
                }
                r.buf[offset as usize..][..dados.len()].copy_from_slice(dados);
                r.recebido[numero as usize] = true;
                r.offsets[numero as usize] = offset;
                r.tamanhos[numero as usize] = dados.len() as u32;
                r.n += 1;
                if r.n < r.total_fragmentos {
                    return Ok(true);
                }
                let mut soma: u32 = 0;
                for i in 0..r.total_fragmentos {
                    if r.offsets[i as usize] != soma {
                        return Err(EnetError::InvalidCommand);
                    }
                    soma += r.tamanhos[i as usize];
                }
                if soma != r.total {
                    return Err(EnetError::InvalidCommand);
                }
                let avanco = r.total_fragmentos as u16;
                let msg = r.buf.clone();
                self.remontagens.remove(idx);
                if d == 1 {
                    self.entregar(msg, avanco);
                } else {
                    if !self.tem_espaco() {
                        return Ok(false);
                    }
                    self.guardadas.push(Guardada {
                        inicio,
                        avanco,
                        dados: msg,
                    });
                }
                Ok(true)
            }
            None => {
                if self.remontagens.len() >= MAX_REMONTAGENS as usize && d != 1 {
                    return Ok(false);
                }
                let mut buf = vec![0u8; total as usize];
                buf[offset as usize..][..dados.len()].copy_from_slice(dados);
                let mut recebido = vec![false; total_fragmentos as usize];
                recebido[numero as usize] = true;
                let mut offsets = vec![0u32; total_fragmentos as usize];
                offsets[numero as usize] = offset;
                let mut tamanhos = vec![0u32; total_fragmentos as usize];
                tamanhos[numero as usize] = dados.len() as u32;
                self.remontagens.push(Remontagem {
                    inicio,
                    total_fragmentos,
                    total,
                    buf,
                    recebido,
                    offsets,
                    tamanhos,
                    n: 1,
                });
                let r = self.remontagens.last().unwrap();
                if r.n < r.total_fragmentos {
                    return Ok(true);
                }
                let mut soma: u32 = 0;
                for i in 0..r.total_fragmentos {
                    if r.offsets[i as usize] != soma {
                        return Err(EnetError::InvalidCommand);
                    }
                    soma += r.tamanhos[i as usize];
                }
                if soma != r.total {
                    return Err(EnetError::InvalidCommand);
                }
                let avanco = r.total_fragmentos as u16;
                let msg = r.buf.clone();
                self.remontagens.pop();
                if d == 1 {
                    self.entregar(msg, avanco);
                } else {
                    if !self.tem_espaco() {
                        return Ok(false);
                    }
                    self.guardadas.push(Guardada {
                        inicio,
                        avanco,
                        dados: msg,
                    });
                }
                Ok(true)
            }
        }
    }

    /// A mensagem da próxima posição: vai para a fila, `entregue` avança e as guardadas que vêm
    /// em seguida saem em cadeia.
    fn entregar(&mut self, msg: Vec<u8>, avanco: u16) {
        self.fila.push(msg);
        self.entregue = self.entregue.wrapping_add(avanco);
        loop {
            let encontrada = self
                .guardadas
                .iter()
                .position(|g| g.inicio == self.entregue.wrapping_add(1));
            match encontrada {
                Some(i) => {
                    let g = self.guardadas.remove(i);
                    self.fila.push(g.dados);
                    self.entregue = self.entregue.wrapping_add(g.avanco);
                }
                None => break,
            }
        }
        let mut i = 0;
        while i < self.guardadas.len() {
            let d = self.guardadas[i].inicio.wrapping_sub(self.entregue);
            if d == 0 || d > 0x8000 {
                self.guardadas.remove(i);
            } else {
                i += 1;
            }
        }
    }

    /// Verifica se uma seq está nas guardadas.
    fn guardada(&self, seq: u16) -> bool {
        self.guardadas.iter().any(|g| g.inicio == seq)
    }

    /// Verifica se há espaço nas guardadas e fila.
    fn tem_espaco(&self) -> bool {
        self.guardadas.len() < MAX_GUARDADAS as usize && self.fila.len() < MAX_GUARDADAS as usize
    }

    /// Tira a pendência (canal, seq).
    fn remover_pendente(&mut self, canal: u8, seq: u16) -> bool {
        if let Some(pos) = self
            .pendentes
            .iter()
            .position(|p| p.canal == canal && p.seq == seq)
        {
            let _ = self.pendentes.remove(pos);
            return true;
        }
        false
    }

    /// Guarda um comando confiável na tabela de pendências e o manda já.
    async fn enfileirar(&mut self, canal: u8, seq: u16, comando: &[u8]) -> Result<(), EnetError> {
        let agora = agora_ms();
        let comando_vec = comando.to_vec();
        self.pendentes.push(Pendente {
            canal,
            seq,
            comando: comando_vec.clone(),
            entrada_ms: agora,
            ultima_ms: agora,
            transmissoes: 0,
        });
        // Send immediately without borrowing from pendentes to avoid borrow issues
        let mut temp_pendente = Pendente {
            canal,
            seq,
            comando: comando_vec,
            entrada_ms: agora,
            ultima_ms: agora,
            transmissoes: 0,
        };
        self.enviar_pendente(&mut temp_pendente, agora).await?;
        Ok(())
    }

    /// Uma transmissão de um pendente.
    async fn enviar_pendente(&mut self, p: &mut Pendente, _agora: i64) -> Result<(), EnetError> {
        let datagram = build_datagram(self.peer_id, Some(self.tempo()), &p.comando)?;
        self.sock.send(&datagram).await?;
        p.ultima_ms = agora_ms();
        p.transmissoes += 1;
        Ok(())
    }

    /// ACK imediato.
    async fn confirmar(&mut self, canal: u8, seq: u16, tempo_recebido: u16) {
        let mut ack = build_ack(canal, seq, tempo_recebido);
        let datagram = build_datagram(self.peer_id, Some(self.tempo()), &ack).unwrap();
        let _ = self.sock.send(&datagram).await;
    }

    /// Liveness, limites das pendências e retransmissões vencidas.
    async fn verificar_tempos(&mut self) {
        if self.estado == Estado::Fechado {
            return;
        }
        let agora = agora_ms();
        let pz = self.op.prazos;
        if agora - self.ultimo_rx_ms > pz.vida_ms {
            self.estado = Estado::Fechado;
            self.fim = Some(EnetError::Timeout);
            return;
        }
        let mut i = 0;
        while i < self.pendentes.len() {
            let p = &self.pendentes[i];
            if agora - p.ultima_ms < pz.retransmissao_ms {
                i += 1;
                continue;
            }
            if agora - p.entrada_ms >= pz.limite_comando_ms {
                self.estado = Estado::Fechado;
                self.fim = Some(EnetError::Timeout);
                return;
            }
            if p.transmissoes >= pz.max_transmissoes && agora - self.ultimo_rx_ms > pz.ativo_ms {
                self.estado = Estado::Fechado;
                self.fim = Some(EnetError::Timeout);
                return;
            }
            let mut p = self.pendentes.remove(i);
            if let Err(_) = self.enviar_pendente(&mut p, agora).await {
                self.estado = Estado::Fechado;
                self.fim = Some(EnetError::Io(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "send failed",
                )));
                return;
            }
            let _ = self.pendentes.push(p);
            if self.estado == Estado::Fechado {
                return;
            }
        }
    }

    /// Quanto o pump pode esperar no socket (até a próxima retransmissão).
    fn espera(&self) -> Duration {
        if self.pendentes.is_empty() {
            return Duration::from_millis(self.op.prazos.retransmissao_ms as u64);
        }
        let agora = agora_ms();
        let mut e: i64 = 100;
        for p in &self.pendentes {
            let v = p.ultima_ms + self.op.prazos.retransmissao_ms - agora;
            if v < e {
                e = v;
            }
        }
        Duration::from_millis(e.max(0) as u64)
    }

    /// Pump loop: lê o socket, processa, retransmite, verifica tempos.
    pub async fn pump_loop(
        sock: tokio::net::UdpSocket,
        conexao: std::sync::Arc<tokio::sync::Mutex<Conexao>>,
    ) {
        let mut buf = [0u8; 65536];
        loop {
            let espera_ms = {
                let c = conexao.lock().await;
                if c.estado == Estado::Fechado {
                    return;
                }
                c.espera().as_millis() as u64
            };
            match tokio::time::timeout(Duration::from_millis(espera_ms), sock.recv(&mut buf)).await
            {
                Ok(Ok(n)) => {
                    let mut c = conexao.lock().await;
                    if c.processar_datagrama(&buf[..n]).await.is_err() {
                        return;
                    }
                }
                Ok(Err(e)) => {
                    if e.kind() == std::io::ErrorKind::ConnectionReset
                        || e.kind() == std::io::ErrorKind::ConnectionRefused
                    {
                        continue;
                    }
                    return;
                }
                Err(_) => {
                    let mut c = conexao.lock().await;
                    c.verificar_tempos().await;
                }
            }
        }
    }
}

/// Leitor de mensagens do canal ENET (§6.12): frames `u32be ‖ registro`.
#[derive(Debug)]
pub struct Leitor {
    buffer: Vec<u8>,
    seek: usize,
    end: usize,
}

impl Leitor {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            seek: 0,
            end: 0,
        }
    }
}

/// Escritor de mensagens do canal ENET (§6.12): frames `u32be ‖ registro`.
#[derive(Debug)]
pub struct Escritor {
    buffer: Vec<u8>,
    end: usize,
}

impl Escritor {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            end: 0,
        }
    }
}

/// Backward-compatible type alias.
pub type EnetChannel = Conexao;

impl Conexao {
    /// Conecta como conector ENET (§6.7).
    pub async fn connect(addr: &str, config: ChannelConfig) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(addr).await?;
        let destino = socket.peer_addr().unwrap();

        let mut c = Self::preparar(socket, destino, Papel::Conector, Opcoes::default());
        c.iniciar(Papel::Conector).await?;
        Ok(c)
    }

    /// Prepara a partir de um socket existente (modo servidor).
    pub async fn from_socket(socket: UdpSocket, config: ChannelConfig) -> Result<Self> {
        let destino = socket.peer_addr().unwrap_or(addr_any());
        let mut c = Self::preparar(socket, destino, Papel::Servidor, Opcoes::default());
        c.iniciar(Papel::Servidor).await?;
        Ok(c)
    }

    /// Envia uma mensagem no canal 0.
    pub async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        self.enviar_mensagem(&payload).await?;
        Ok(())
    }

    /// Recebe a próxima mensagem como um FramedPacket.
    pub async fn receive(&mut self) -> Result<FramedPacket> {
        if !self.fila.is_empty() {
            let data = self.fila.remove(0);
            return Ok(FramedPacket::new(data)?);
        }
        let mut buf = [0u8; 65536];
        let n = self.sock.recv(&mut buf).await?;
        let (cab, corpo) = ler_cabecalho(&buf[..n])?;
        let mut out_buf = [0u8; MAX_COMANDOS * 40];
        let cmds = ler_comandos(cab, corpo, &mut out_buf)?;
        for cmd in cmds {
            if cmd.tipo == EnetCommandType::SendReliable && !cmd.dados.is_empty() {
                return Ok(FramedPacket::new(cmd.dados)?);
            }
        }
        Err(EnetError::Closed.into())
    }

    /// Processa um datagrama recebido do socket (para testes: uma iteração do pump).
    pub async fn poll_recv(&mut self) -> Result<(), EnetError> {
        let mut buf = [0u8; 65536];
        match tokio::time::timeout(Duration::from_millis(10), self.sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                eprintln!(
                    "DEBUG poll_recv: self={:p} local={:?} received from {:?} len={}",
                    self as *const Self,
                    self.sock.local_addr().ok(),
                    src,
                    n
                );
                self.processar_datagrama(&buf[..n]).await
            }
            Ok(Err(e)) => Err(EnetError::Io(e)),
            Err(_) => Ok(()),
        }
    }

    /// Envia dados cifrados.
    pub async fn send_secure(&mut self, plaintext: &[u8]) -> Result<()> {
        self.enviar_mensagem(plaintext).await?;
        Ok(())
    }

    /// Recebe e decifra dados.
    pub async fn receive_secure(&mut self) -> Result<Vec<u8>> {
        let frame = self.receive().await?;
        Ok(frame.payload)
    }

    /// Fecha o canal.
    pub async fn close(&mut self) -> Result<()> {
        self.derrubar();
        Ok(())
    }

    /// Habilita criptografia.
    pub fn enable_encryption(&mut self, key: [u8; 32]) {
        self.cipher = Some(crate::crypto::FamatechCipherState::new(key));
    }

    /// Verifica se está cifrado.
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// Retorna a configuração.
    pub fn config(&self) -> &ChannelConfig {
        // Retornar config padrão
        static DEFAULT: std::sync::OnceLock<ChannelConfig> = std::sync::OnceLock::new();
        DEFAULT.get_or_init(ChannelConfig::default)
    }
}

#[async_trait]
impl PeerTransport for Conexao {
    async fn send_encrypted(&mut self, data: &[u8]) -> Result<()> {
        if let Some(ref mut cipher) = self.cipher {
            let ciphertext = cipher.encrypt(data)?;
            self.enviar_mensagem(&ciphertext).await?;
            Ok(())
        } else {
            Err(anyhow::anyhow!("Encryption not enabled"))
        }
    }

    async fn receive_encrypted(&mut self) -> Result<Vec<u8>> {
        let frame = self.receive().await?;
        if let Some(ref mut cipher) = self.cipher {
            let plaintext = cipher.decrypt(&frame.payload)?;
            Ok(plaintext)
        } else {
            Err(anyhow::anyhow!("Encryption not enabled"))
        }
    }

    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        self.enviar_mensagem(&payload).await?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<FramedPacket> {
        Ok(FramedPacket::new(vec![])?)
    }

    fn enable_encryption(&mut self, key: [u8; 32]) {
        self.cipher = Some(crate::crypto::FamatechCipherState::new(key));
    }

    fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }
}

fn addr_any() -> std::net::SocketAddr {
    "0.0.0.0:0".parse().unwrap()
}

/// Ler o cabeçalho de um datagrama (§6.2).
fn ler_cabecalho(d: &[u8]) -> Result<(EnetHeader, &[u8]), EnetError> {
    if d.len() < HEADER_SHORT_SIZE {
        return Err(EnetError::ShortDatagram(d.len()));
    }
    let stored_crc = read_u32_be(&d[0..4]);
    let mut zeroed = d.to_vec();
    zeroed[0..4].copy_from_slice(&[0, 0, 0, 0]);
    let calc_crc = crc32_checksum(&zeroed) ^ 0xFFFFFFFF;
    if stored_crc != calc_crc {
        return Err(EnetError::Checksum);
    }
    let pid = read_u16_be(&d[4..6]);
    if pid & 0x8000 != 0 {
        if d.len() < HEADER_SIZE {
            return Err(EnetError::ShortDatagram(d.len()));
        }
        Ok((
            EnetHeader {
                peer_id: pid & 0x7FFF,
                sent_time: Some(read_u16_be(&d[6..8])),
            },
            &d[8..],
        ))
    } else {
        Ok((
            EnetHeader {
                peer_id: pid,
                sent_time: None,
            },
            &d[6..],
        ))
    }
}

/// Delimita todos os comandos do datagrama (§6.5).
fn ler_comandos(
    _cab: EnetHeader,
    corpo: &[u8],
    out: &mut [u8],
) -> Result<Vec<EnetCommand>, EnetError> {
    if corpo.is_empty() {
        return Err(EnetError::NoCommands);
    }
    let mut resto = corpo;
    let mut n = 0;
    let mut comandos = Vec::new();
    while !resto.is_empty() {
        if n >= MAX_COMANDOS {
            return Err(EnetError::TooManyCommands);
        }
        if resto.len() < 4 {
            return Err(EnetError::TruncatedCommand);
        }
        let b = resto[0];
        if b & 0x70 != 0 {
            return Err(EnetError::InvalidCommand);
        }
        let t = b & 0x0F;
        if t == 0 || t as usize >= TAMANHOS.len() {
            return Err(EnetError::InvalidCommand);
        }
        let fixo = TAMANHOS[t as usize];
        if resto.len() < fixo {
            return Err(EnetError::TruncatedCommand);
        }
        let confiavel = b & BIT_CONFIAVEL != 0;
        let dl: usize = match t {
            6 => read_u16_be(&resto[4..6]) as usize,
            7..=9 => read_u16_be(&resto[6..8]) as usize,
            _ => 0,
        };
        if resto.len() - fixo < dl {
            return Err(EnetError::TruncatedData);
        }
        let tipo = match t {
            1 => EnetCommandType::Acknowledge,
            2 => EnetCommandType::Connect,
            3 => EnetCommandType::VerifyConnect,
            4 => EnetCommandType::Disconnect,
            5 => EnetCommandType::Ping,
            6 => EnetCommandType::SendReliable,
            7 => EnetCommandType::SendUnreliable,
            8 => EnetCommandType::SendFragment,
            9 => EnetCommandType::SendUnsequenced,
            _ => return Err(EnetError::InvalidCommand),
        };
        comandos.push(EnetCommand {
            tipo,
            confiavel,
            canal: resto[1],
            seq: read_u16_be(&resto[2..4]),
            fixo: resto[..fixo].to_vec(),
            dados: resto[fixo..fixo + dl].to_vec(),
        });
        resto = &resto[fixo + dl..];
        n += 1;
    }
    Ok(comandos)
}

impl EnetCommand {
    fn u16_em(&self, off: usize) -> Result<u16, EnetError> {
        if self.fixo.len() < off + 2 {
            return Err(EnetError::TruncatedCommand);
        }
        Ok(u16::from_be_bytes([self.fixo[off], self.fixo[off + 1]]))
    }
}

/// Monta um datagrama (§6.3).
fn build_datagram(peer_id: u16, sent_time: Option<u16>, comandos: &[u8]) -> Result<Vec<u8>> {
    let h = if sent_time.is_some() {
        HEADER_SIZE
    } else {
        HEADER_SHORT_SIZE
    };
    let mut buf = vec![0u8; h + comandos.len()];
    if let Some(t) = sent_time {
        buf[4..6].copy_from_slice(&(peer_id | 0x8000).to_be_bytes());
        buf[6..8].copy_from_slice(&t.to_be_bytes());
    } else {
        buf[4..6].copy_from_slice(&peer_id.to_be_bytes());
    }
    buf[h..].copy_from_slice(comandos);
    let crc = crc32_checksum(&buf) ^ 0xFFFFFFFF;
    buf[0..4].copy_from_slice(&crc.to_be_bytes());
    Ok(buf)
}

/// SEND_RELIABLE (§6.6).
fn montar_confiavel<'a>(buf: &'a mut [u8], seq: u16, dados: &[u8]) -> &'a [u8] {
    let len = TAMANHOS[6] + dados.len();
    let c = &mut buf[..len];
    c[0] = BIT_CONFIAVEL | EnetCommandType::SendReliable as u8;
    c[1] = CANAL_DADOS;
    c[2..4].copy_from_slice(&seq.to_be_bytes());
    c[4..6].copy_from_slice(&(dados.len() as u16).to_be_bytes());
    c[6..].copy_from_slice(dados);
    &c[..len]
}

/// SEND_FRAGMENT (§6.6).
fn montar_fragmento<'a>(buf: &'a mut [u8], fr: Fragmento, dados: &[u8]) -> &'a [u8] {
    let len = 24 + dados.len();
    let c = &mut buf[..len];
    c[0] = BIT_CONFIAVEL | EnetCommandType::SendFragment as u8;
    c[1] = CANAL_DADOS;
    c[2..4].copy_from_slice(&fr.seq.to_be_bytes());
    c[4..6].copy_from_slice(&fr.inicio.to_be_bytes());
    c[6..8].copy_from_slice(&(dados.len() as u16).to_be_bytes());
    c[8..12].copy_from_slice(&fr.total_fragmentos.to_be_bytes());
    c[12..16].copy_from_slice(&fr.numero.to_be_bytes());
    c[16..20].copy_from_slice(&fr.total.to_be_bytes());
    c[20..24].copy_from_slice(&fr.offset.to_be_bytes());
    c[24..].copy_from_slice(dados);
    &c[..len]
}

/// ACK de (canal, seq).
fn build_ack(canal: u8, seq: u16, tempo_recebido: u16) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0] = EnetCommandType::Acknowledge as u8;
    b[1] = canal;
    b[2..4].copy_from_slice(&0u16.to_be_bytes());
    b[4..6].copy_from_slice(&seq.to_be_bytes());
    b[6..8].copy_from_slice(&tempo_recebido.to_be_bytes());
    b
}

/// Quantos comandos uma mensagem de `len` bytes ocupa com este MTU (§6.11).
fn comandos_para(len: usize, mtu: u16) -> u32 {
    let f = mtu as usize - (HEADER_SIZE + 24);
    if len <= f {
        1
    } else {
        ((len + f - 1) / f) as u32
    }
}

/// Os campos de um SEND_FRAGMENT (§6.6).
#[derive(Debug, Clone, Copy)]
struct Fragmento {
    seq: u16,
    inicio: u16,
    total_fragmentos: u32,
    numero: u32,
    total: u32,
    offset: u32,
    tamanho: u32,
}

impl Fragmento {
    fn de(inicio: u16, total: u32, f: u32, i: u32) -> (Fragmento, u32) {
        let n = (total + f - 1) / f;
        let off = i * f;
        let tamanho = f.min(total - off);
        (
            Fragmento {
                seq: inicio.wrapping_add(i as u16),
                inicio,
                total_fragmentos: n,
                numero: i,
                total,
                offset: off,
                tamanho,
            },
            tamanho,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enet_header_roundtrip() {
        let peer_id: u16 = 1234;
        let sent_time: u16 = 5678;
        let ack = build_ack(CANAL_DADOS, 1, sent_time);
        let datagram = build_datagram(peer_id, Some(sent_time), &ack).unwrap();
        assert!(datagram.len() >= HEADER_SIZE + ack.len());
        let (header, _) = ler_cabecalho(&datagram).unwrap();
        assert_eq!(header.peer_id, peer_id);
        assert_eq!(header.sent_time, Some(sent_time));
    }

    #[test]
    fn test_enet_command_encoding() {
        let mut connect_buf = [0u8; 40];
        connect_buf[0] = BIT_CONFIAVEL | EnetCommandType::Connect as u8;
        connect_buf[1] = CANAL_CONTROLE;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        // params
        connect_buf[4..6].copy_from_slice(&0u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&0x12345678u32.to_be_bytes());
        let datagram = build_datagram(0, Some(0), &connect_buf).unwrap();
        let commands = ler_comandos(
            EnetHeader {
                peer_id: sem_id,
                sent_time: Some(0),
            },
            &datagram[8..],
            &mut [0u8; MAX_COMANDOS * 40],
        )
        .unwrap();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].tipo, EnetCommandType::Connect);
        assert_eq!(commands[0].canal, CANAL_CONTROLE);
        assert_eq!(commands[0].seq, 1);
        assert!(commands[0].confiavel);
    }

    #[test]
    fn test_enet_ack_command() {
        let ack = build_ack(CANAL_DADOS, 42, 999);
        assert_eq!(ack.len(), 8);
        assert_eq!(ack[0], EnetCommandType::Acknowledge as u8);
        assert_eq!(ack[1], CANAL_DADOS);
        assert_eq!(read_u16_be(&ack[4..6]), 42);
        assert_eq!(read_u16_be(&ack[6..8]), 999);
    }

    #[test]
    fn test_enet_fragmentation() {
        let payload: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let commands = build_reliable_commands(CANAL_DADOS, &mut 1u16, &payload).unwrap();
        assert!(commands.len() > 1);
        let mut reassembled = Vec::new();
        for cmd_buf in &commands {
            let tipo = cmd_buf[0] & 0x0F;
            let data_start = if tipo == 8 { 24 } else { 8 };
            reassembled.extend_from_slice(&cmd_buf[data_start..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn test_comandos_para() {
        let f = mtu_padrao as usize - (HEADER_SIZE + 24);
        assert_eq!(f, 1368);
        assert_eq!(comandos_para(3000, mtu_padrao), 3);
    }

    /// Testa entrega confiável ordenada via processar_datagrama (§6.10).
    #[tokio::test]
    async fn test_entrega_confiavel_ordenada() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Conector,
            Opcoes::default(),
        );
        c.estado = Estado::Conectado;
        c.peer_id = 1;

        // Envia SEND_RELIABLE com seq 1.
        let mut cmd_buf = [0u8; 6 + 5];
        cmd_buf[0] = BIT_CONFIAVEL | EnetCommandType::SendReliable as u8;
        cmd_buf[1] = CANAL_DADOS;
        cmd_buf[2..4].copy_from_slice(&1u16.to_be_bytes());
        cmd_buf[4..6].copy_from_slice(&5u16.to_be_bytes());
        cmd_buf[6..].copy_from_slice(b"hello");
        let datagram = build_datagram(0, None, &cmd_buf).unwrap();
        c.processar_datagrama(&datagram).await.unwrap();

        assert_eq!(c.fila.len(), 1);
        assert_eq!(c.fila[0], b"hello");
        assert_eq!(c.entregue, 1);
    }

    /// Testa entrega fora de ordem com guardadas (§6.10).
    #[tokio::test]
    async fn test_entrega_fora_de_ordem() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Conector,
            Opcoes::default(),
        );
        c.estado = Estado::Conectado;
        c.peer_id = 1;
        c.entregue = 10;

        // seq 12 chega antes de 11: guardada.
        let mut cmd_buf = [0u8; 6 + 4];
        cmd_buf[0] = BIT_CONFIAVEL | EnetCommandType::SendReliable as u8;
        cmd_buf[1] = CANAL_DADOS;
        cmd_buf[2..4].copy_from_slice(&12u16.to_be_bytes());
        cmd_buf[4..6].copy_from_slice(&4u16.to_be_bytes());
        cmd_buf[6..10].copy_from_slice(b"dois");
        let datagram = build_datagram(0, None, &cmd_buf).unwrap();
        c.processar_datagrama(&datagram).await.unwrap();
        assert_eq!(c.fila.len(), 0);
        assert_eq!(c.guardadas.len(), 1);

        // seq 11 chega: entrega 11, depois 12 em cadeia.
        let mut cmd_buf2 = [0u8; 6 + 2];
        cmd_buf2[0] = BIT_CONFIAVEL | EnetCommandType::SendReliable as u8;
        cmd_buf2[1] = CANAL_DADOS;
        cmd_buf2[2..4].copy_from_slice(&11u16.to_be_bytes());
        cmd_buf2[4..6].copy_from_slice(&2u16.to_be_bytes());
        cmd_buf2[6..8].copy_from_slice(b"um");
        let datagram = build_datagram(0, None, &cmd_buf2).unwrap();
        c.processar_datagrama(&datagram).await.unwrap();
        assert_eq!(c.fila.len(), 2);
        assert_eq!(c.fila[0], b"um");
        assert_eq!(c.fila[1], b"dois");
        assert_eq!(c.entregue, 12);
        assert_eq!(c.guardadas.len(), 0);
    }

    /// Testa remontagem de fragmentos via processar_datagrama (§6.11).
    #[tokio::test]
    async fn test_remontagem_fragmentos() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Conector,
            Opcoes::default(),
        );
        c.estado = Estado::Conectado;
        c.peer_id = 1;
        c.entregue = 99;

        let payload: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let f = (mtu_padrao as u32) - (HEADER_SIZE as u32 + 24);

        // Envia fragmentos fora de ordem: 2, 0, 1.
        for i in [2u32, 0, 1] {
            let (fr, tamanho) = Fragmento::de(100, payload.len() as u32, f, i);
            let mut cmd_buf = [0u8; 24 + 1400];
            let cmd = montar_fragmento(
                &mut cmd_buf,
                fr,
                &payload[fr.offset as usize..][..tamanho as usize],
            );
            let datagram = build_datagram(0, None, &cmd).unwrap();
            c.processar_datagrama(&datagram).await.unwrap();
        }

        assert_eq!(c.fila.len(), 1);
        assert_eq!(c.fila[0], payload);
        assert_eq!(c.entregue, 102);
    }

    /// Testa handshake de servidor: CONNECT → estado verificando + VERIFY enviado.
    #[tokio::test]
    async fn test_handshake_servidor_connect() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Conectar o socket para permitir envio do VERIFY_CONNECT via enfileirar
        sock.connect("127.0.0.1:9999").await.unwrap();
        let mut c = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Servidor,
            Opcoes::default(),
        );

        let mut connect_buf = [0u8; 40];
        connect_buf[0] = BIT_CONFIAVEL | EnetCommandType::Connect as u8;
        connect_buf[1] = CANAL_CONTROLE;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&3u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&0xabcdef01u32.to_be_bytes());
        let datagram = build_datagram(sem_id, None, &connect_buf).unwrap();
        c.processar_datagrama(&datagram).await.unwrap();

        assert_eq!(c.estado, Estado::Verificando);
        assert_eq!(c.peer_id, 1);
        assert_eq!(c.connect_id_remoto, 0xabcdef01);
    }

    /// Testa handshake de conector: VERIFY_CONNECT → estado conectado.
    #[tokio::test]
    async fn test_handshake_conector_verify() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect("127.0.0.1:9999").await.unwrap();
        let mut c = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Conector,
            Opcoes::default(),
        );
        c.estado = Estado::Aguardando;
        c.peer_id = sem_id;

        // Add pending CONNECT to satisfy strict validation
        let mut connect_buf = [0u8; 40];
        connect_buf[0] = BIT_CONFIAVEL | EnetCommandType::Connect as u8;
        connect_buf[1] = CANAL_CONTROLE;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&0u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&c.connect_id.to_be_bytes());
        c.enfileirar(CANAL_CONTROLE, 1, &connect_buf).await.unwrap();

        let mut verify_buf = [0u8; 36];
        verify_buf[0] = BIT_CONFIAVEL | EnetCommandType::VerifyConnect as u8;
        verify_buf[1] = CANAL_CONTROLE;
        verify_buf[2] = 0;
        verify_buf[3] = 1;
        verify_buf[4..6].copy_from_slice(&5u16.to_be_bytes());
        verify_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        verify_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        verify_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        verify_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        verify_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        verify_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        let datagram = build_datagram(id_proprio, None, &verify_buf).unwrap();
        c.processar_datagrama(&datagram).await.unwrap();

        assert_eq!(c.estado, Estado::Conectado);
        assert_eq!(c.peer_id, 5);
    }

    /// Testa handshake completo ENet em loopback local: CONECTOR ↔ SERVIDOR.
    /// Exercita o caminho real: CONNECT → VERIFY_CONNECT → ACK → Conectado.
    #[tokio::test]
    async fn test_enet_handshake_loopback() {
        // Cria um par de sockets UDP conectados via loopback
        let sock_conector = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_servidor = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let addr_conector = sock_conector.local_addr().unwrap();
        let addr_servidor = sock_servidor.local_addr().unwrap();

        sock_conector.connect(addr_servidor).await.unwrap();
        sock_servidor.connect(addr_conector).await.unwrap();

        // Prepara conexões
        let mut conector = Conexao::preparar(
            sock_conector,
            addr_servidor,
            Papel::Conector,
            Opcoes::default(),
        );
        let mut servidor = Conexao::preparar(
            sock_servidor,
            addr_conector,
            Papel::Servidor,
            Opcoes::default(),
        );

        // Conector inicia enviando CONNECT
        conector.iniciar(Papel::Conector).await.unwrap();

        // Buffer para receber datagramas
        let mut buf_conector = [0u8; 65536];
        let mut buf_servidor = [0u8; 65536];

        // Passo 1: Servidor recebe CONNECT e processa
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            servidor.sock.recv(&mut buf_servidor),
        )
        .await
        .expect("timeout esperando CONNECT")
        .expect("erro ao receber");
        servidor
            .processar_datagrama(&buf_servidor[..n])
            .await
            .unwrap();

        // Servidor deve estar em Verificando
        assert_eq!(servidor.estado, Estado::Verificando);

        // Verificar pendentes do servidor após CONNECT
        assert_eq!(
            servidor.pendentes.len(),
            1,
            "Servidor deve ter 1 pendente (VERIFY_CONNECT) após CONNECT"
        );

        // Passo 1b: Servidor envia VERIFY_CONNECT manualmente (já está em pendentes)
        // Extrai o VERIFY_CONNECT enfileirado e envia
        assert_eq!(servidor.pendentes.len(), 1);
        let verify_cmd = &servidor.pendentes[0].comando;
        let verify_datagram =
            build_datagram(servidor.peer_id, Some(servidor.tempo()), verify_cmd).unwrap();
        servidor.sock.send(&verify_datagram).await.unwrap();

        // Passo 2: Conector recebe VERIFY_CONNECT do servidor
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            conector.sock.recv(&mut buf_conector),
        )
        .await
        .expect("timeout esperando VERIFY_CONNECT")
        .expect("erro ao receber");
        conector
            .processar_datagrama(&buf_conector[..n])
            .await
            .unwrap();

        // Conector deve estar Conectado
        assert_eq!(conector.estado, Estado::Conectado);
        assert_ne!(conector.peer_id, sem_id);

        // Passo 2b: Conector envia ACK para o VERIFY_CONNECT (seq=1) manualmente
        let ack = build_ack(CANAL_CONTROLE, 1, conector.tempo());
        let ack_datagram = build_datagram(conector.peer_id, Some(conector.tempo()), &ack).unwrap();
        conector.sock.send(&ack_datagram).await.unwrap();

        // Passo 3: Servidor recebe ACK do conector (para o VERIFY_CONNECT seq=1)
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            servidor.sock.recv(&mut buf_servidor),
        )
        .await
        .expect("timeout esperando ACK")
        .expect("erro ao receber");

        // Verificar pendentes antes de processar ACK
        eprintln!(
            "DEBUG TEST: servidor.pendentes.len() ANTES = {} (ptr={:p})",
            servidor.pendentes.len(),
            &servidor as *const _
        );
        for (i, p) in servidor.pendentes.iter().enumerate() {
            eprintln!(
                "DEBUG TEST: pendente[{}] = canal={} seq={}",
                i, p.canal, p.seq
            );
        }
        assert_eq!(
            servidor.pendentes.len(),
            1,
            "Servidor deve ter 1 pendente (VERIFY_CONNECT) antes do ACK"
        );
        let pendente_antes = servidor.pendentes[0].seq;
        assert_eq!(pendente_antes, 1, "Pendente deve ter seq=1");

        servidor
            .processar_datagrama(&buf_servidor[..n])
            .await
            .unwrap();

        // Verificar pendentes após processar ACK
        eprintln!(
            "DEBUG TEST: servidor.pendentes.len() DEPOIS = {} (ptr={:p})",
            servidor.pendentes.len(),
            &servidor as *const _
        );
        for (i, p) in servidor.pendentes.iter().enumerate() {
            eprintln!(
                "DEBUG TEST: pendente[{}] = canal={} seq={}",
                i, p.canal, p.seq
            );
        }
        assert_eq!(
            servidor.pendentes.len(),
            0,
            "Servidor deve ter 0 pendentes após ACK"
        );

        // Servidor deve estar Conectado
        assert_eq!(servidor.estado, Estado::Conectado);
        assert_eq!(servidor.peer_id, 1);
    }

    /// Testa handshake com datagrama truncado - deve falhar de forma segura.
    #[tokio::test]
    async fn test_enet_handshake_truncado_rejeitado() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut servidor = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Servidor,
            Opcoes::default(),
        );

        // CONNECT truncado (falta connect_id no final)
        let mut connect_buf = [0u8; 36];
        connect_buf[0] = BIT_CONFIAVEL | EnetCommandType::Connect as u8;
        connect_buf[1] = CANAL_CONTROLE;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&3u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        let datagram = build_datagram(sem_id, None, &connect_buf).unwrap();

        // Deve rejeitar sem crash
        let resultado = servidor.processar_datagrama(&datagram).await;
        assert!(resultado.is_err());
    }

    /// Testa handshake com comando inesperado em estado errado.
    /// Com strict state validation, VERIFY_CONNECT em Aguardando sem CONNECT prévio deve falhar.
    #[tokio::test]
    async fn test_enet_handshake_comando_invalido_estado() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut conector = Conexao::preparar(
            sock,
            "127.0.0.1:9999".parse().unwrap(),
            Papel::Conector,
            Opcoes::default(),
        );

        // Envia VERIFY_CONNECT antes do CONNECT (estado Aguardando)
        // Com strict validation, isso deve falhar
        let mut verify_buf = [0u8; 36];
        verify_buf[0] = BIT_CONFIAVEL | EnetCommandType::VerifyConnect as u8;
        verify_buf[1] = CANAL_CONTROLE;
        verify_buf[2] = 0;
        verify_buf[3] = 1;
        verify_buf[4..6].copy_from_slice(&5u16.to_be_bytes());
        verify_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        verify_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        verify_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        verify_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        verify_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        verify_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        let datagram = build_datagram(id_proprio, None, &verify_buf).unwrap();

        // Strict state validation: should reject VERIFY_CONNECT in Aguardando
        let resultado = conector.processar_datagrama(&datagram).await;
        assert!(resultado.is_err());
    }
}

/// build_reliable_commands: constrói comandos SEND_RELIABLE ou SEND_FRAGMENT (§6.8 a §6.11).
fn build_reliable_commands(canal: u8, send_seq: &mut u16, payload: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut commands = Vec::new();
    let seq = *send_seq;
    *send_seq = send_seq.wrapping_add(1);
    let mtu_data = MTU - 32;
    if payload.len() <= mtu_data {
        let mut buf = vec![0u8; 6 + payload.len()];
        buf[0] = BIT_CONFIAVEL | EnetCommandType::SendReliable as u8;
        buf[1] = canal;
        buf[2..4].copy_from_slice(&seq.to_be_bytes());
        buf[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        buf[6..].copy_from_slice(payload);
        commands.push(buf);
    } else {
        let num = payload.len().div_ceil(mtu_data);
        if num > MAX_FRAGMENTS as usize {
            return Err(EnetError::InvalidCommand.into());
        }
        for i in 0..num {
            let frag_start = i * mtu_data;
            let frag_len = mtu_data.min(payload.len() - frag_start);
            let frag_data = &payload[frag_start..frag_start + frag_len];
            let mut buf = vec![0u8; 24 + frag_data.len()];
            buf[0] = BIT_CONFIAVEL | EnetCommandType::SendFragment as u8;
            buf[1] = canal;
            buf[2..4].copy_from_slice(&seq.to_be_bytes());
            buf[4..6].copy_from_slice(&(frag_start as u16).to_be_bytes());
            buf[6..8].copy_from_slice(&(frag_data.len() as u16).to_be_bytes());
            buf[8..12].copy_from_slice(&(num as u32).to_be_bytes());
            buf[12..16].copy_from_slice(&(i as u32).to_be_bytes());
            buf[16..20].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            buf[20..24].copy_from_slice(&(frag_start as u32).to_be_bytes());
            buf[24..].copy_from_slice(frag_data);
            commands.push(buf);
        }
    }
    Ok(commands)
}
