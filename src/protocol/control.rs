use crate::peer::anexacao::Associacao;
use crate::protocol::tlv::{Codificador, TlvMessage, TlvRecord, TlvTag};
use crate::session::control_handshake::encode_item;
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::net::{Ipv4Addr, SocketAddr};
use thiserror::Error;

pub const TAG_CLIENT_VERSION: TlvTag = TlvTag(0x010001d8);
pub const TAG_MACHINE_ID: TlvTag = TlvTag(0x010001db);
pub const TAG_VIRTUAL_IPV4: TlvTag = TlvTag(0x010001de);
pub const TAG_SESSION_TOKEN: TlvTag = TlvTag(0x010001df);
pub const TAG_PEER_STATUS: TlvTag = TlvTag(0x0100032b);
pub const TAG_MEMBER_COUNT: TlvTag = TlvTag(0x010001e3);
pub const TAG_NETWORK_ID: TlvTag = TlvTag(0x020001d5);
pub const TAG_TIMESTAMP: TlvTag = TlvTag(0x020001e1);
pub const TAG_RSA_PUBLIC_KEY: TlvTag = TlvTag(0x090001ca);
pub const TAG_NETWORK_NAME: TlvTag = TlvTag(0x090001dc);
pub const TAG_PASSWORD_HASH: TlvTag = TlvTag(0x090001dd);
pub const TAG_VIRTUAL_IPV6: TlvTag = TlvTag(0x090001e0);
pub const TAG_NODE_ID: TlvTag = TlvTag(0x02000008);
pub const DIRECAO_CLIENTE: TlvTag = TlvTag(0x0100031f);
pub const DIRECAO_SERVIDOR: TlvTag = TlvTag(0x01000320);
pub const TAG_GESTAO_REDE: TlvTag = TlvTag(0x0100031f);
pub const TAG_RESPOSTA_REDE: TlvTag = TlvTag(0x01000320);
pub const TAG_ACAO_REDE: TlvTag = TlvTag(0x0100030c);
pub const TAG_GESTAO_CONTAINER: TlvTag = TlvTag(0x00001319);
pub const TAG_RESPOSTA_REDE_CONTAINER: TlvTag = TlvTag(0x0000131a);
pub const TAG_REDE_CONTAINER: TlvTag = TlvTag(0x00001315);
pub const TAG_SNAPSHOT_CONTAINER: TlvTag = TlvTag(0x00001316);
pub const TAG_ID_REQUISICAO: TlvTag = TlvTag(0x02000340);
pub const TAG_CONTEXTO: TlvTag = TlvTag(0x0100034a);
pub const TAG_NID: TlvTag = TlvTag(0x0D000309);
pub const TAG_RID: TlvTag = TlvTag(0x020001e1);
pub const TAG_PAPEL: TlvTag = TlvTag(0x0100030a);
pub const TAG_MOTIVO: TlvTag = TlvTag(0x010001d2);
pub const TAG_CODIGO_ERRO: TlvTag = TlvTag(0x010001d2);
pub const TAG_ID_SERVIDOR: TlvTag = TlvTag(0x0100025b);
pub const TAG_ACAO: TlvTag = TlvTag(0x0100030c);
pub const TAG_NOME_REDE: TlvTag = TlvTag(0x03000306);
pub const TAG_CONTAGEM_MEMBROS: TlvTag = TlvTag(0x01000341);
pub const TAG_MUDANCAS: TlvTag = TlvTag(0x0000131F);
pub const TAG_UPSERT_MEMBRO: TlvTag = TlvTag(0x0000131E);
pub const TAG_UPSERT_REDE: TlvTag = TlvTag(0x00001323);
pub const TAG_ASSOCIACAO: TlvTag = TlvTag(0x00001318);
pub const TAG_MEMBRO_REMOVIDO: TlvTag = TlvTag(0x0000131D);
pub const TAG_REDE_EXCLUIDA: TlvTag = TlvTag(0x0000132E);
pub const TAG_MUDANCA_PRESENCA: TlvTag = TlvTag(0x00001366);
pub const TAG_RESULTADO: TlvTag = TlvTag(0x00001334);
pub const TAG_CONSULTA: TlvTag = TlvTag(0x00001332);
pub const TAG_CURSOR: TlvTag = TlvTag(0x0200030F);
pub const TAG_REDE_PUBLICA: TlvTag = TlvTag(0x00001333);
pub const TAG_HELLO: TlvTag = TlvTag(0x0100030b);
pub const TAG_SEQUENCIA: TlvTag = TlvTag(0x02000342);
pub const TAG_TIPO_REDE: TlvTag = TlvTag(0x01000313);
pub const TAG_VERIFICADOR: TlvTag = TlvTag(0x01000314);
pub const TAG_STATUS_ENTRADA: TlvTag = TlvTag(0x01000315);
pub const TAG_BLOB: TlvTag = TlvTag(0x01000316);
pub const TAG_CANDIDATOS: TlvTag = TlvTag(0x01000317);
pub const TAG_IP_ENDPOINT: TlvTag = TlvTag(0x01000318);
pub const TAG_PORTA_ENDPOINT: TlvTag = TlvTag(0x01000319);
pub const TAG_HOST_RELAY: TlvTag = TlvTag(0x0100031a);
pub const TAG_PORTA_RELAY: TlvTag = TlvTag(0x0100031b);
pub const TAG_TICKET: TlvTag = TlvTag(0x0100031c);
pub const TAG_NONCE: TlvTag = TlvTag(0x0100031d);
pub const TAG_MENSAGEM: TlvTag = TlvTag(0x0100031e);
pub const TAG_REDIRECT_IP: TlvTag = TlvTag(0x0100031f);
pub const TAG_SEGREDO: TlvTag = TlvTag(0x0100031d);
pub const TAG_CID: TlvTag = TlvTag(0x02000343);
pub const TAG_HOSTS_UES: TlvTag = TlvTag(0x02000344);
pub const TAG_OFERTA_CONEXAO: TlvTag = TlvTag(0x01000321);
pub const TAG_OFERTA_RELAY: TlvTag = TlvTag(0x01000322);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum OpCliente {
    CandidatosTcp = 2,
    EndpointMapeado = 3,
    Heartbeat = 4,
    Login = 20,
    PedidoRelay = 22,
    CandidatosUdp = 28,
    EntrarRede = 39,
    BuscarRedes = 43,
    GestaoRede = 52,
}

impl From<u32> for OpCliente {
    fn from(v: u32) -> Self {
        match v {
            2 => OpCliente::CandidatosTcp,
            3 => OpCliente::EndpointMapeado,
            4 => OpCliente::Heartbeat,
            20 => OpCliente::Login,
            22 => OpCliente::PedidoRelay,
            28 => OpCliente::CandidatosUdp,
            39 => OpCliente::EntrarRede,
            43 => OpCliente::BuscarRedes,
            52 => OpCliente::GestaoRede,
            other => OpCliente::GestaoRede,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum OpServidor {
    CandidatosTcp = 6,
    EndpointMapeado = 7,
    Registered = 8,
    Mensagem = 9,
    NewConnection = 11,
    Redirect = 12,
    Encerrada = 16,
    Heartbeat = 17,
    LoginComplete = 21,
    OfertaRelay = 23,
    CandidatosUdp = 29,
    RespostaRede = 37,
    Networks = 38,
    PassoEntrada = 40,
    NetworksChanges = 41,
    JoinApproved = 42,
    Recusa = 44,
    PublicNetworks = 45,
}

impl From<u32> for OpServidor {
    fn from(v: u32) -> Self {
        match v {
            6 => OpServidor::CandidatosTcp,
            7 => OpServidor::EndpointMapeado,
            8 => OpServidor::Registered,
            9 => OpServidor::Mensagem,
            11 => OpServidor::NewConnection,
            12 => OpServidor::Redirect,
            16 => OpServidor::Encerrada,
            17 => OpServidor::Heartbeat,
            21 => OpServidor::LoginComplete,
            23 => OpServidor::OfertaRelay,
            29 => OpServidor::CandidatosUdp,
            37 => OpServidor::RespostaRede,
            38 => OpServidor::Networks,
            40 => OpServidor::PassoEntrada,
            41 => OpServidor::NetworksChanges,
            42 => OpServidor::JoinApproved,
            44 => OpServidor::Recusa,
            45 => OpServidor::PublicNetworks,
            other => OpServidor::Mensagem,
        }
    }
}

pub const SH_TAG_INDEX: u32 = 0x10000000;
pub const SH_TAG_IDENTITY: u32 = 0x20000000;
pub const SH_TAG_PRIME: u32 = 0x30000000;
pub const SH_TAG_GENERATOR: u32 = 0x40000000;
pub const SH_TAG_SALT: u32 = 0x50000000;
pub const SH_TAG_PUBLIC: u32 = 0x60000000;
pub const SH_TAG_PROOF: u32 = 0x70000000;

pub fn hash_network_password(password: &str) -> [u8; 20] {
    openssl::sha::sha1(password.as_bytes())
}

#[derive(Debug, Error)]
pub enum ControlProtocolError {
    #[error("tag obrigatória ausente: 0x{0:08x}")]
    MissingRequiredTag(u32),
    #[error("tipo de dado TLV inválido para tag 0x{tag:08x}: esperado {expected}")]
    InvalidTagType { tag: u32, expected: &'static str },
    #[error("tamanho inválido para endereço IPv4: esperado 4 bytes, encontrado {0}")]
    InvalidIpv4Length(usize),
    #[error("formato UTF-8 inválido para nome da rede: {0}")]
    Utf8Error(#[from] std::string::FromUtf8Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum PeerStatus {
    Offline = 1,
    Online = 2,
    Connecting = 3,
    Unknown(u32),
}

impl From<u32> for PeerStatus {
    fn from(val: u32) -> Self {
        match val {
            1 => Self::Offline,
            2 => Self::Online,
            3 => Self::Connecting,
            other => Self::Unknown(other),
        }
    }
}

impl From<PeerStatus> for u32 {
    fn from(status: PeerStatus) -> Self {
        match status {
            PeerStatus::Offline => 1,
            PeerStatus::Online => 2,
            PeerStatus::Connecting => 3,
            PeerStatus::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum AcaoRede {
    Criar = 1,
    Entrar = 2,
    Sair = 3,
    Expulsar = 4,
    Excluir = 7,
    ConcederAdmin = 8,
    RevogarAdmin = 9,
    Unknown(u32),
}

impl From<u32> for AcaoRede {
    fn from(val: u32) -> Self {
        match val {
            1 => Self::Criar,
            2 => Self::Entrar,
            3 => Self::Sair,
            4 => Self::Expulsar,
            7 => Self::Excluir,
            8 => Self::ConcederAdmin,
            9 => Self::RevogarAdmin,
            other => Self::Unknown(other),
        }
    }
}

impl From<AcaoRede> for u32 {
    fn from(acao: AcaoRede) -> Self {
        match acao {
            AcaoRede::Criar => 1,
            AcaoRede::Entrar => 2,
            AcaoRede::Sair => 3,
            AcaoRede::Expulsar => 4,
            AcaoRede::Excluir => 7,
            AcaoRede::ConcederAdmin => 8,
            AcaoRede::RevogarAdmin => 9,
            AcaoRede::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum PapelRede {
    Pendente = 0,
    Membro = 1,
    Administrador = 2,
    Unknown(u32),
}

impl From<u32> for PapelRede {
    fn from(val: u32) -> Self {
        match val {
            0 => Self::Pendente,
            1 => Self::Membro,
            2 => Self::Administrador,
            other => Self::Unknown(other),
        }
    }
}

impl From<PapelRede> for u32 {
    fn from(papel: PapelRede) -> Self {
        match papel {
            PapelRede::Pendente => 0,
            PapelRede::Membro => 1,
            PapelRede::Administrador => 2,
            PapelRede::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum CodigoErro {
    Generico = 1,
    NaoEncontrado = 2,
    NaoMembro = 3,
    SemPermissao = 5,
    NomeExiste = 6,
    PedidoInvalido = 7,
    UltimoAdmin = 19,
    RedeCheia = 20,
    Unknown(u32),
}

impl From<u32> for CodigoErro {
    fn from(val: u32) -> Self {
        match val {
            1 => Self::Generico,
            2 => Self::NaoEncontrado,
            3 => Self::NaoMembro,
            5 => Self::SemPermissao,
            6 => Self::NomeExiste,
            7 => Self::PedidoInvalido,
            19 => Self::UltimoAdmin,
            20 => Self::RedeCheia,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rede {
    pub nid: [u8; 16],
    pub nome: String,
    pub papel: Option<PapelRede>,
}

impl Rede {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let nid_bytes = msg
            .get_buffer(TAG_NID)
            .ok_or_else(|| anyhow::anyhow!("rede sem tag nid 0x0D000309"))?;
        if nid_bytes.len() != 16 {
            return Err(anyhow::anyhow!(
                "rede nid com {} bytes (esperado 16)",
                nid_bytes.len()
            ));
        }
        let mut nid = [0u8; 16];
        nid.copy_from_slice(nid_bytes);

        let nome_bytes = msg
            .get_buffer(TAG_NOME_REDE)
            .ok_or_else(|| anyhow::anyhow!("rede sem tag nome_rede 0x03000306"))?;
        let nome = std::str::from_utf8(nome_bytes)
            .map_err(|e| anyhow::anyhow!("rede nome_rede não é UTF-8 válido: {e}"))?
            .to_string();

        let papel = msg.get_u32(TAG_PAPEL).map(|p| PapelRede::from(p));

        Ok(Self { nid, nome, papel })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RespostaRedeDesfecho {
    Recusada(CodigoErro),
    Criada(Rede),
    Concluida,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaRede {
    pub acao: AcaoRede,
    pub id: u64,
    pub contexto: Option<u32>,
    pub erro: Option<CodigoErro>,
    pub nid: Option<[u8; 16]>,
    pub rid: Option<u64>,
    pub rede: Option<Rede>,
}

impl RespostaRede {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        if msg.get_u32(TAG_RESPOSTA_REDE_CONTAINER).is_none() {
            return Err(anyhow::anyhow!(
                "op 37 sem contêiner 0x0000131A de resposta de rede"
            ));
        }
        let container = extract_container(msg, TAG_RESPOSTA_REDE_CONTAINER)?;

        let acao = container
            .get_u32(TAG_ACAO_REDE)
            .ok_or_else(|| anyhow::anyhow!("resposta 37 sem tag acao 0x0100030C"))?;
        let id = container
            .get_u64(TAG_ID_REQUISICAO)
            .ok_or_else(|| anyhow::anyhow!("resposta 37 sem tag id_requisicao 0x02000340"))?;
        if id == 0 {
            return Err(anyhow::anyhow!("resposta 37 com id_requisicao zero"));
        }

        let contexto = container
            .get_u32(TAG_CONTEXTO)
            .map(|c| {
                if c == 0 {
                    Err(anyhow::anyhow!("resposta 37 com contexto zero"))
                } else {
                    Ok(c)
                }
            })
            .transpose()?;

        let erro = container.get_u32(TAG_MOTIVO).map(CodigoErro::from);

        let nid = container
            .get_buffer(TAG_NID)
            .map(|b| {
                if b.len() != 16 {
                    return Err(anyhow::anyhow!(
                        "resposta 37 com nid de {} bytes (esperado 16)",
                        b.len()
                    ));
                }
                let mut nid = [0u8; 16];
                nid.copy_from_slice(b);
                if nid.iter().all(|&x| x == 0) {
                    return Err(anyhow::anyhow!("resposta 37 com nid zerado"));
                }
                Ok(nid)
            })
            .transpose()?;

        let rid = container
            .get_u64(TAG_RID)
            .map(|r| if r == 0 { None } else { Some(r) })
            .unwrap_or(None);

        let rede = extract_container(&container, TAG_REDE_CONTAINER)
            .ok()
            .and_then(|m| Rede::from_tlv(&m).ok());

        Ok(Self {
            acao: AcaoRede::from(acao),
            id,
            contexto,
            erro,
            nid,
            rid,
            rede,
        })
    }

    pub fn conferir_criacao(&self, pedido: &ManageNetworkPedido) -> Option<RespostaRedeDesfecho> {
        if self.id != pedido.id_requisicao {
            return None;
        }
        if self.acao != AcaoRede::Criar {
            return None;
        }
        match (self.contexto, pedido.contexto) {
            (Some(ctx), pedido_ctx) if ctx == pedido_ctx => {}
            _ => return None,
        }
        if let Some(erro) = self.erro {
            return Some(RespostaRedeDesfecho::Recusada(erro));
        }
        let rede = self.rede.as_ref()?;
        if rede.nome != pedido.nome || rede.papel.is_none() {
            return None;
        }
        Some(RespostaRedeDesfecho::Criada(rede.clone()))
    }

    pub fn conferir_gestao(&self, pedido: &ManageNetworkPedido) -> Option<RespostaRedeDesfecho> {
        if self.id != pedido.id_requisicao {
            return None;
        }
        if self.acao != pedido.acao {
            return None;
        }
        match (self.contexto, pedido.contexto) {
            (Some(ctx), pedido_ctx) if ctx == pedido_ctx => {}
            _ => return None,
        }
        if let Some(erro) = self.erro {
            return Some(RespostaRedeDesfecho::Recusada(erro));
        }
        let nid = self.nid?;
        if nid != pedido.nid {
            return None;
        }
        if let Some(alvo) = pedido.rid {
            match self.rid {
                Some(rid) if rid == alvo => {}
                _ => return None,
            }
        }
        Some(RespostaRedeDesfecho::Concluida)
    }
}

fn extract_container(msg: &TlvMessage, tag: TlvTag) -> Result<TlvMessage> {
    let raw = msg
        .get_buffer(tag)
        .ok_or_else(|| anyhow::anyhow!("contêiner 0x{:08x} ausente", tag.0))?;
    TlvMessage::parse(raw).map_err(|e| anyhow::anyhow!("contêiner 0x{:08x} inválido: {}", tag.0, e))
}

pub struct ManageNetworkPedido {
    pub acao: AcaoRede,
    pub id_requisicao: u64,
    pub contexto: u32,
    pub nid: [u8; 16],
    pub nome: String,
    pub rid: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    Login {
        client_version: u32,
        machine_id: u32,
        session_token: u32,
    },
    LoginResponse {
        session_token: u32,
        virtual_ip: Ipv4Addr,
        node_id: u64,
    },
    JoinNetwork {
        network_name: String,
        password_hash: Vec<u8>,
    },
    LeaveNetwork {
        network_id: u64,
    },
    NetworkInfo {
        network_id: u64,
        name: String,
        member_count: u32,
    },
    PeerInfo {
        node_id: u64,
        virtual_ip: Ipv4Addr,
        status: PeerStatus,
        last_seen_ms: u64,
    },
    Keepalive {
        session_token: u32,
        timestamp_ms: u64,
    },
    ManageNetwork {
        acao: AcaoRede,
        id_requisicao: u64,
        contexto: u32,
        nid: [u8; 16],
        papel: PapelRede,
        rid: Option<u64>,
    },
    ManageNetworkResponse {
        acao: AcaoRede,
        id_requisicao: u64,
        contexto: u32,
        nid: [u8; 16],
        papel: PapelRede,
        rid: Option<u64>,
        sucesso: bool,
    },
}

impl ControlMessage {
    pub fn to_tlv(&self) -> TlvMessage {
        let mut msg = TlvMessage::new();
        match self {
            Self::Login {
                client_version,
                machine_id,
                session_token,
            } => {
                msg.add_u32(TAG_CLIENT_VERSION, *client_version);
                msg.add_u32(TAG_MACHINE_ID, *machine_id);
                msg.add_u32(TAG_SESSION_TOKEN, *session_token);
            }
            Self::LoginResponse {
                session_token,
                virtual_ip,
                node_id,
            } => {
                msg.add_u32(TAG_SESSION_TOKEN, *session_token);
                msg.add_u32(TAG_VIRTUAL_IPV4, virtual_ip.to_bits());
                msg.add_u64(TAG_NODE_ID, *node_id);
            }
            Self::JoinNetwork {
                network_name,
                password_hash,
            } => {
                msg.add_buffer(TAG_NETWORK_NAME, network_name.as_bytes().to_vec());
                msg.add_buffer(TAG_PASSWORD_HASH, password_hash.clone());
            }
            Self::LeaveNetwork { network_id } => {
                msg.add_u64(TAG_NETWORK_ID, *network_id);
            }
            Self::NetworkInfo {
                network_id,
                name,
                member_count,
            } => {
                msg.add_u64(TAG_NETWORK_ID, *network_id);
                msg.add_buffer(TAG_NETWORK_NAME, name.as_bytes().to_vec());
                msg.add_u32(TAG_MEMBER_COUNT, *member_count);
            }
            Self::PeerInfo {
                node_id,
                virtual_ip,
                status,
                last_seen_ms,
            } => {
                msg.add_u64(TAG_NODE_ID, *node_id);
                msg.add_u32(TAG_VIRTUAL_IPV4, virtual_ip.to_bits());
                msg.add_u32(TAG_PEER_STATUS, (*status).into());
                msg.add_u64(TAG_TIMESTAMP, *last_seen_ms);
            }
            Self::Keepalive {
                session_token,
                timestamp_ms,
            } => {
                msg.add_u32(TAG_SESSION_TOKEN, *session_token);
                msg.add_u64(TAG_TIMESTAMP, *timestamp_ms);
            }
            Self::ManageNetwork {
                acao,
                id_requisicao,
                contexto,
                nid,
                papel,
                rid,
            } => {
                msg.add_u32(TAG_GESTAO_REDE, 52);
                msg.add_u32(TAG_ACAO_REDE, (*acao).into());
                msg.add_u64(TAG_ID_REQUISICAO, *id_requisicao);
                msg.add_u32(TAG_CONTEXTO, *contexto);
                msg.add(TlvRecord::new_raw(TAG_NID, nid.to_vec()));
                msg.add_u32(TAG_PAPEL, (*papel).into());
                if let Some(rid) = rid {
                    msg.add_u64(TAG_RID, *rid);
                }
            }
            Self::ManageNetworkResponse {
                acao,
                id_requisicao,
                contexto,
                nid,
                papel,
                rid,
                sucesso,
            } => {
                msg.add_u32(TAG_RESPOSTA_REDE, 37);
                msg.add_u32(TAG_ACAO_REDE, (*acao).into());
                msg.add_u64(TAG_ID_REQUISICAO, *id_requisicao);
                msg.add_u32(TAG_CONTEXTO, *contexto);
                msg.add(TlvRecord::new_raw(TAG_NID, nid.to_vec()));
                msg.add_u32(TAG_PAPEL, (*papel).into());
                if let Some(rid) = rid {
                    msg.add_u64(TAG_RID, *rid);
                }
                msg.add_u32(TlvTag(0x01000312), if *sucesso { 1 } else { 0 });
            }
        }
        msg
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_tlv().to_bytes()
    }

    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        if let (Some(token), Some(ts)) =
            (msg.get_u32(TAG_SESSION_TOKEN), msg.get_u64(TAG_TIMESTAMP))
        {
            if msg.records.len() == 2 {
                return Ok(Self::Keepalive {
                    session_token: token,
                    timestamp_ms: ts,
                });
            }
        }

        if let (Some(ver), Some(mach), Some(token)) = (
            msg.get_u32(TAG_CLIENT_VERSION),
            msg.get_u32(TAG_MACHINE_ID),
            msg.get_u32(TAG_SESSION_TOKEN),
        ) {
            return Ok(Self::Login {
                client_version: ver,
                machine_id: mach,
                session_token: token,
            });
        }

        if let (Some(token), Some(ip_bits), Some(node_id)) = (
            msg.get_u32(TAG_SESSION_TOKEN),
            msg.get_u32(TAG_VIRTUAL_IPV4),
            msg.get_u64(TAG_NODE_ID),
        ) {
            return Ok(Self::LoginResponse {
                session_token: token,
                virtual_ip: Ipv4Addr::from_bits(ip_bits),
                node_id,
            });
        }

        if let (Some(node_id), Some(ip_bits), Some(st), Some(ts)) = (
            msg.get_u64(TAG_NODE_ID),
            msg.get_u32(TAG_VIRTUAL_IPV4),
            msg.get_u32(TAG_PEER_STATUS),
            msg.get_u64(TAG_TIMESTAMP),
        ) {
            return Ok(Self::PeerInfo {
                node_id,
                virtual_ip: Ipv4Addr::from_bits(ip_bits),
                status: PeerStatus::from(st),
                last_seen_ms: ts,
            });
        }

        if let (Some(name_bytes), Some(pwd)) = (
            msg.get_buffer(TAG_NETWORK_NAME),
            msg.get_buffer(TAG_PASSWORD_HASH),
        ) {
            let network_name = String::from_utf8(name_bytes.to_vec())?;
            return Ok(Self::JoinNetwork {
                network_name,
                password_hash: pwd.to_vec(),
            });
        }

        if let Some(net_id) = msg.get_u64(TAG_NETWORK_ID) {
            if msg.records.len() == 1 {
                return Ok(Self::LeaveNetwork { network_id: net_id });
            }
        }

        if let (Some(net_id), Some(name_bytes)) = (
            msg.get_u64(TAG_NETWORK_ID),
            msg.get_buffer(TAG_NETWORK_NAME),
        ) {
            let members = msg
                .get_u32(TAG_MEMBER_COUNT)
                .or_else(|| msg.get_u32(TAG_PEER_STATUS))
                .unwrap_or(0);
            let name = String::from_utf8(name_bytes.to_vec())?;
            return Ok(Self::NetworkInfo {
                network_id: net_id,
                name,
                member_count: members,
            });
        }

        if let (Some(acao), Some(id_req), Some(contexto), Some(nid_bytes), Some(papel)) = (
            msg.get_u32(TAG_ACAO_REDE),
            msg.get_u64(TAG_ID_REQUISICAO),
            msg.get_u32(TAG_CONTEXTO),
            msg.get_buffer(TAG_NID),
            msg.get_u32(TAG_PAPEL),
        ) {
            if id_req == 0 {
                return Err(anyhow::anyhow!("id_requisicao deve ser diferente de zero"));
            }
            if contexto == 0 {
                return Err(anyhow::anyhow!("contexto deve ser diferente de zero"));
            }
            if nid_bytes.iter().all(|&b| b == 0) {
                return Err(anyhow::anyhow!("nid deve ser diferente de zero"));
            }
            if let Some(rid) = msg.get_u64(TAG_RID) {
                if rid == 0 {
                    return Err(anyhow::anyhow!(
                        "rid deve ser diferente de zero quando presente"
                    ));
                }
            }
            let mut nid = [0u8; 16];
            nid.copy_from_slice(nid_bytes);
            let rid = msg.get_u64(TAG_RID);
            let acao = AcaoRede::from(acao);
            let papel = PapelRede::from(papel);
            if msg.get_u32(TAG_RESPOSTA_REDE).is_some() {
                let sucesso = msg.get_u32(TlvTag(0x01000312)).unwrap_or(0) != 0;
                return Ok(Self::ManageNetworkResponse {
                    acao,
                    id_requisicao: id_req,
                    contexto,
                    nid,
                    papel,
                    rid,
                    sucesso,
                });
            }
            return Ok(Self::ManageNetwork {
                acao,
                id_requisicao: id_req,
                contexto,
                nid,
                papel,
                rid,
            });
        }

        Err(anyhow::anyhow!(
            "Mensagem TLV não corresponde a nenhum padrão de controle conhecido"
        ))
    }

    pub fn parse(payload: &[u8]) -> Result<Self> {
        let tlv = TlvMessage::parse(payload)?;
        Self::from_tlv(&tlv)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedePublica {
    pub nome: String,
    pub membros: u32,
}

impl RedePublica {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let nome_bytes = msg
            .get_buffer(TAG_NOME_REDE)
            .ok_or_else(|| anyhow::anyhow!("rede publica sem tag nome_rede 0x03000306"))?;
        let nome = String::from_utf8(nome_bytes.to_vec())?;
        let membros = msg
            .get_u32(TAG_CONTAGEM_MEMBROS)
            .ok_or_else(|| anyhow::anyhow!("rede publica sem tag contagem_membros 0x01000341"))?;
        Ok(Self { nome, membros })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicNetworks {
    pub id: u64,
    pub cursor: u64,
    pub redes: Vec<RedePublica>,
}

impl PublicNetworks {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let id = msg
            .get_u64(TAG_ID_REQUISICAO)
            .ok_or_else(|| anyhow::anyhow!("public networks sem tag id_requisicao 0x02000340"))?;
        let cursor = msg
            .get_u64(TAG_CURSOR)
            .ok_or_else(|| anyhow::anyhow!("public networks sem tag cursor 0x0200030F"))?;
        let resultado_bytes = msg
            .get_buffer(TAG_RESULTADO)
            .ok_or_else(|| anyhow::anyhow!("public networks sem tag resultado 0x00001334"))?;
        let resultado_records = raw_records(resultado_bytes)?;
        let rede_container_bytes = raw_find(&resultado_records, TAG_REDE_PUBLICA.0)
            .ok_or_else(|| anyhow::anyhow!("public networks sem tag rede_publica 0x00001333"))?;
        let rede_records = raw_records(rede_container_bytes)?;
        let mut redes = Vec::new();
        for (tag, bytes) in rede_records {
            if tag == TAG_REDE_PUBLICA.0 {
                let rede_fields = raw_records(&bytes)?;
                let nome_bytes = raw_find(&rede_fields, TAG_NOME_REDE.0)
                    .ok_or_else(|| anyhow::anyhow!("rede publica sem nome_rede 0x03000306"))?;
                let nome = String::from_utf8(nome_bytes.to_vec())?;
                let membros =
                    raw_u32_val(raw_find(&rede_fields, TAG_CONTAGEM_MEMBROS.0).ok_or_else(
                        || anyhow::anyhow!("rede publica sem contagem_membros 0x01000341"),
                    )?)
                    .ok_or_else(|| anyhow::anyhow!("rede publica contagem_membros invalido"))?;
                redes.push(RedePublica { nome, membros });
            }
        }
        Ok(Self { id, cursor, redes })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuscaPublica {
    pub id: u64,
    pub cursor: u64,
    pub texto: String,
}

impl BuscaPublica {
    pub fn to_tlv(&self, msg: &mut TlvMessage) {
        msg.records
            .push(TlvRecord::new_u64(TAG_ID_REQUISICAO, self.id));
        msg.records
            .push(TlvRecord::new_u64(TAG_CURSOR, self.cursor));
        msg.records
            .push(TlvRecord::new_string(TAG_CONSULTA, self.texto.clone()));
    }

    pub fn montar<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut msg = TlvMessage::new();
        self.to_tlv(&mut msg);
        let encoded = msg.to_bytes();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mudanca {
    UpsertMembro(UpsertMembro),
    UpsertRede(UpsertRede),
    EventoPapel(EventoPapel),
    MembroRemovido(MembroRemovido),
    RedeExcluida([u8; 16]),
    Presenca { rid: u64, presenca: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertMembro {
    pub nid: [u8; 16],
    pub rid: u64,
    pub papel: Option<PapelRede>,
    pub peer: Option<PeerInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRede {
    pub nid: [u8; 16],
    pub nome: String,
    pub papel: Option<PapelRede>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoPapel {
    pub alvo: u64,
    pub autor: Option<u64>,
    pub nid: [u8; 16],
    pub papel: Option<PapelRede>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembroRemovido {
    pub alvo: u64,
    pub autor: Option<u64>,
    pub nid: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinApproved {
    pub linhas: Vec<LinhaAprovacao>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinhaAprovacao {
    pub nid: [u8; 16],
    pub rid: u64,
    pub papel: PapelRede,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub rid: u64,
    pub nome: String,
    pub vip: Option<[u8; 4]>,
    pub servidor: Option<[u8; 4]>,
    pub presenca: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworksChanges {
    pub mudancas: Vec<Mudanca>,
    pub descartadas: u32,
    pub primeiro_erro: Option<u32>,
}

impl NetworksChanges {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let mudancas_bytes = msg
            .get_buffer(TAG_MUDANCAS)
            .ok_or_else(|| anyhow::anyhow!("mudancas sem tag 0x0000131F"))?;
        let mudancas_records = raw_records(mudancas_bytes)?;
        let mut mudancas = Vec::new();
        let mut descartadas: u32 = 0;
        let mut primeiro_erro: Option<u32> = None;
        for (tag, bytes) in mudancas_records {
            if tag == TAG_UPSERT_MEMBRO.0 {
                mudancas.push(Mudanca::UpsertMembro(parse_upsert_membro_raw(
                    &raw_records(&bytes)?,
                )?));
            } else if tag == TAG_UPSERT_REDE.0 {
                mudancas.push(Mudanca::UpsertRede(parse_upsert_rede_raw(&raw_records(
                    &bytes,
                )?)?));
            } else if tag == TAG_ASSOCIACAO.0 {
                mudancas.push(Mudanca::EventoPapel(parse_evento_papel_raw(&raw_records(
                    &bytes,
                )?)?));
            } else if tag == TAG_MEMBRO_REMOVIDO.0 {
                mudancas.push(Mudanca::MembroRemovido(parse_membro_removido_raw(
                    &raw_records(&bytes)?,
                )?));
            } else if tag == TAG_REDE_EXCLUIDA.0 {
                if bytes.len() != 16 {
                    if primeiro_erro.is_none() {
                        primeiro_erro = Some(tag);
                    }
                    continue;
                }
                let mut nid = [0u8; 16];
                nid.copy_from_slice(&bytes);
                mudancas.push(Mudanca::RedeExcluida(nid));
            } else if tag == TAG_MUDANCA_PRESENCA.0 {
                let fields = raw_records(&bytes)?;
                let rid = raw_u64_val(
                    raw_find(&fields, TAG_RID.0)
                        .ok_or_else(|| anyhow::anyhow!("presenca sem rid 0x020001E1"))?,
                )
                .ok_or_else(|| anyhow::anyhow!("presenca rid invalido"))?;
                let presenca = raw_u32_val(
                    raw_find(&fields, TAG_PEER_STATUS.0)
                        .ok_or_else(|| anyhow::anyhow!("presenca sem presenca 0x0100032b"))?,
                )
                .ok_or_else(|| anyhow::anyhow!("presenca invalida"))?;
                mudancas.push(Mudanca::Presenca { rid, presenca });
            } else {
                descartadas += 1;
            }
        }
        Ok(Self {
            mudancas,
            descartadas,
            primeiro_erro,
        })
    }
}

fn parse_upsert_membro_raw(fields: &[(u32, Vec<u8>)]) -> Result<UpsertMembro> {
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("upsert_membro sem nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "upsert_membro nid com {} bytes (esperado 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    let rid = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("upsert_membro sem rid 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("upsert_membro rid invalido"))?;
    let papel = raw_find(fields, TAG_PAPEL.0)
        .and_then(|b| raw_u32_val(b))
        .map(PapelRede::from);
    let peer = raw_find(fields, 0x0100031B)
        .map(|b| parse_peer_info(b))
        .transpose()?;
    Ok(UpsertMembro {
        nid,
        rid,
        papel,
        peer,
    })
}

fn parse_upsert_rede_raw(fields: &[(u32, Vec<u8>)]) -> Result<UpsertRede> {
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("upsert_rede sem nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "upsert_rede nid com {} bytes (esperado 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    let nome = String::from_utf8(
        raw_find(fields, TAG_NOME_REDE.0)
            .ok_or_else(|| anyhow::anyhow!("upsert_rede sem nome_rede 0x03000306"))?
            .to_vec(),
    )?;
    let papel = raw_find(fields, TAG_PAPEL.0)
        .and_then(|b| raw_u32_val(b))
        .map(PapelRede::from);
    Ok(UpsertRede { nid, nome, papel })
}

fn parse_evento_papel_raw(fields: &[(u32, Vec<u8>)]) -> Result<EventoPapel> {
    let alvo = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("evento_papel sem alvo 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("evento_papel alvo invalido"))?;
    let autor = raw_find(fields, TAG_RID.0).and_then(|b| raw_u64_val(b));
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("evento_papel sem nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "evento_papel nid com {} bytes (esperado 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    let papel = raw_find(fields, TAG_PAPEL.0)
        .and_then(|b| raw_u32_val(b))
        .map(PapelRede::from);
    Ok(EventoPapel {
        alvo,
        autor,
        nid,
        papel,
    })
}

fn parse_membro_removido_raw(fields: &[(u32, Vec<u8>)]) -> Result<MembroRemovido> {
    let alvo = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("membro_removido sem alvo 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("membro_removido alvo invalido"))?;
    let autor = raw_find(fields, TAG_RID.0).and_then(|b| raw_u64_val(b));
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("membro_removido sem nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "membro_removido nid com {} bytes (esperado 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    Ok(MembroRemovido { alvo, autor, nid })
}

impl JoinApproved {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let mut linhas = Vec::new();
        for rec in msg.records.iter() {
            if rec.tag == TAG_ASSOCIACAO {
                let fields = raw_records(rec.as_bytes())?;
                let nid_bytes = raw_find(&fields, TAG_NID.0)
                    .ok_or_else(|| anyhow::anyhow!("linha aprovacao sem nid 0x0D000309"))?;
                if nid_bytes.len() != 16 {
                    return Err(anyhow::anyhow!(
                        "linha aprovacao nid com {} bytes (esperado 16)",
                        nid_bytes.len()
                    ));
                }
                let mut nid = [0u8; 16];
                nid.copy_from_slice(nid_bytes);
                let rid = raw_u64_val(
                    raw_find(&fields, TAG_RID.0)
                        .ok_or_else(|| anyhow::anyhow!("linha aprovacao sem rid 0x020001E1"))?,
                )
                .ok_or_else(|| anyhow::anyhow!("linha aprovacao rid invalido"))?;
                let papel = raw_find(&fields, TAG_PAPEL.0)
                    .and_then(|b| raw_u32_val(b))
                    .ok_or_else(|| anyhow::anyhow!("linha aprovacao sem papel 0x0100030A"))?;
                linhas.push(LinhaAprovacao {
                    nid,
                    rid,
                    papel: PapelRede::from(papel),
                });
            }
        }
        Ok(Self { linhas })
    }
}

impl PeerInfo {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 {
            return Err(anyhow::anyhow!("peer info vazio"));
        }
        let rid = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let nome = String::from_utf8_lossy(&bytes[8..]).to_string();
        Ok(Self {
            rid,
            nome,
            vip: None,
            servidor: None,
            presenca: None,
        })
    }
}

/// Contador para ID, sequência e contexto (§5).
#[derive(Debug, Clone, Default)]
pub struct Contador {
    valor: u64,
}

impl Contador {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn proximo(&mut self) -> u64 {
        self.valor = self.valor.wrapping_add(1);
        self.valor
    }
}

pub const MAX_UNIDADES_NOME: usize = 64;

pub fn validar_nome(nome: &str) -> Result<()> {
    if nome.is_empty() || nome.len() > MAX_UNIDADES_NOME * 3 {
        return Err(anyhow::anyhow!("nome invalido"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuscaItem {
    #[serde(with = "serde_bytes")]
    pub nome_buf: [u8; 96],
    pub nome_len: u8,
    pub membros: u32,
}

impl BuscaItem {
    pub fn nome(&self) -> &[u8] {
        &self.nome_buf[0..self.nome_len as usize]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoEntrada {
    pub nome: String,
    pub hello: Option<Vec<u8>>,
    pub id: u64,
    pub sequencia: u32,
}

impl PedidoEntrada {
    pub fn montar<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut writer = Codificador::new();
        writer.mensagem(DIRECAO_CLIENTE, OpCliente::EntrarRede as u32)?;
        writer.texto(TAG_NOME_REDE, &self.nome)?;
        if let Some(h) = &self.hello {
            writer.binario(TAG_HELLO, h)?;
        }
        writer.int64(TAG_ID_REQUISICAO, self.id)?;
        writer.int32(TAG_SEQUENCIA, self.sequencia)?;
        let encoded = writer.into_inner();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Criacao {
    pub id: u64,
    pub contexto: u32,
    pub nome: String,
    pub tipo: TipoRede,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TipoRede {
    Publica,
    Privada { verifier: Vec<u8> },
}

impl Criacao {
    pub fn montar<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut writer = Codificador::new();
        writer.mensagem(DIRECAO_CLIENTE, OpCliente::GestaoRede as u32)?;
        writer.int64(TAG_ID_REQUISICAO, self.id)?;
        writer.abrir(TAG_ACAO_REDE)?;
        writer.int32(TAG_ACAO, u32::from(AcaoRede::Criar))?;
        writer.int64(TAG_CONTEXTO, self.contexto as u64)?;
        writer.texto(TAG_NOME_REDE, &self.nome)?;
        match &self.tipo {
            TipoRede::Publica => {
                writer.int32(TAG_TIPO_REDE, 1)?;
            }
            TipoRede::Privada { verifier } => {
                writer.int32(TAG_TIPO_REDE, 2)?;
                writer.binario(TAG_VERIFICADOR, verifier)?;
            }
        }
        writer.fechar()?;
        let encoded = writer.into_inner();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaEntrada {
    pub id: u64,
    pub contexto: u32,
    pub nid: [u8; 16],
    pub desfecho: DesfechoEntrada,
}

impl RespostaEntrada {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let id = msg
            .get_u64(TAG_ID_REQUISICAO)
            .ok_or_else(|| anyhow::anyhow!("resposta rede sem id"))?;
        let contexto = msg
            .get_u32(TAG_CONTEXTO)
            .ok_or_else(|| anyhow::anyhow!("resposta rede sem contexto"))?;
        let nid_bytes = msg
            .get_buffer(TAG_NID)
            .ok_or_else(|| anyhow::anyhow!("resposta rede sem nid"))?;
        if nid_bytes.len() != 16 {
            return Err(anyhow::anyhow!("nid invalido"));
        }
        let mut nid = [0u8; 16];
        nid.copy_from_slice(nid_bytes);
        let desfecho = if let Some(sucesso) = msg.get_u32(TlvTag(0x01000312)) {
            if sucesso != 0 {
                DesfechoEntrada::Concluida
            } else if let Some(codigo) = msg.get_u32(TAG_CODIGO_ERRO) {
                DesfechoEntrada::Recusada(CodigoErro::from(codigo))
            } else {
                DesfechoEntrada::Recusada(CodigoErro::Generico)
            }
        } else if let Some(codigo) = msg.get_u32(TAG_CODIGO_ERRO) {
            DesfechoEntrada::Recusada(CodigoErro::from(codigo))
        } else {
            DesfechoEntrada::Concluida
        };
        Ok(Self {
            id,
            contexto,
            nid,
            desfecho,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesfechoEntrada {
    Recusada(CodigoErro),
    Criada(Rede),
    Concluida,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassoEntrada {
    pub id: u64,
    pub sequencia: u32,
    pub status: StatusEntrada,
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum StatusEntrada {
    Ok = 0,
    NaoEncontrado = 1,
    NaoMembro = 2,
    SemPermissao = 3,
    SenhaErrada = 4,
    RedeCheia = 5,
    PedidoInvalido = 6,
    UltimoAdmin = 7,
    Unknown(u32),
}

impl From<u32> for StatusEntrada {
    fn from(v: u32) -> Self {
        match v {
            0 => StatusEntrada::Ok,
            1 => StatusEntrada::NaoEncontrado,
            2 => StatusEntrada::NaoMembro,
            3 => StatusEntrada::SemPermissao,
            4 => StatusEntrada::SenhaErrada,
            5 => StatusEntrada::RedeCheia,
            6 => StatusEntrada::PedidoInvalido,
            7 => StatusEntrada::UltimoAdmin,
            other => StatusEntrada::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub timestamp: u64,
}

impl Heartbeat {
    pub fn montar<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut writer = Codificador::new();
        writer.mensagem(DIRECAO_CLIENTE, OpCliente::Heartbeat as u32)?;
        writer.int64(TAG_TIMESTAMP, self.timestamp)?;
        let encoded = writer.into_inner();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encerrada {
    pub motivo: Option<EncerradaMotivo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum EncerradaMotivo {
    Generico = 0,
    OutraInstancia = 1,
    Desconectado = 2,
    Erro = 3,
    Unknown(u32),
}

impl From<u32> for EncerradaMotivo {
    fn from(v: u32) -> Self {
        match v {
            0 => EncerradaMotivo::Generico,
            1 => EncerradaMotivo::OutraInstancia,
            2 => EncerradaMotivo::Desconectado,
            3 => EncerradaMotivo::Erro,
            other => EncerradaMotivo::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    pub ip: [u8; 4],
}

impl Redirect {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let ip_bytes = msg
            .get_buffer(TAG_REDIRECT_IP)
            .ok_or_else(|| anyhow::anyhow!("redirect sem ip"))?;
        if ip_bytes.len() != 4 {
            return Err(anyhow::anyhow!("redirect ip invalido"));
        }
        let mut ip = [0u8; 4];
        ip.copy_from_slice(ip_bytes);
        Ok(Self { ip })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recusa {
    pub rid: u64,
    pub motivo: CodigoErro,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMessage {
    LoginComplete(LoginComplete),
    Networks(Networks),
    NetworksChanges(NetworksChanges),
    Heartbeat(Heartbeat),
    Encerrada(Encerrada),
    Redirect(Redirect),
    RespostaRede(RespostaRede),
    PassoEntrada(PassoEntrada),
    JoinApproved(JoinApproved),
    Recusa(Recusa),
    PublicNetworks(PublicNetworks),
    NewConnection(NewConnection),
    CandidatosTcp(CandidatosTcp),
    EndpointMapeado(EndpointMapeado),
    OfertaRelay(OfertaRelay),
    CandidatosUdp(CandidatosUdp),
    Mensagem(MensagemServidor),
    Unknown(Vec<u8>),
}

impl ServerMessage {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let msg = TlvMessage::parse(bytes)?;
        let opcode = msg
            .get_u32(DIRECAO_SERVIDOR)
            .ok_or_else(|| anyhow::anyhow!("sem opcode servidor"))?;
        match OpServidor::from(opcode) {
            OpServidor::LoginComplete => {
                Ok(ServerMessage::LoginComplete(LoginComplete::from_tlv(&msg)?))
            }
            OpServidor::Networks => Ok(ServerMessage::Networks(Networks::from_tlv(&msg)?)),
            OpServidor::NetworksChanges => Ok(ServerMessage::NetworksChanges(
                NetworksChanges::from_tlv(&msg)?,
            )),
            OpServidor::Heartbeat => Ok(ServerMessage::Heartbeat(Heartbeat {
                timestamp: msg.get_u64(TAG_TIMESTAMP).unwrap_or(0),
            })),
            OpServidor::Encerrada => Ok(ServerMessage::Encerrada(Encerrada {
                motivo: msg.get_u32(TAG_MOTIVO).map(EncerradaMotivo::from),
            })),
            OpServidor::Redirect => Ok(ServerMessage::Redirect(Redirect::from_tlv(&msg)?)),
            OpServidor::RespostaRede => {
                Ok(ServerMessage::RespostaRede(RespostaRede::from_tlv(&msg)?))
            }
            OpServidor::PassoEntrada => Ok(ServerMessage::PassoEntrada(PassoEntrada {
                id: msg.get_u64(TAG_ID_REQUISICAO).unwrap_or(0),
                sequencia: msg.get_u32(TAG_SEQUENCIA).unwrap_or(0),
                status: msg
                    .get_u32(TAG_STATUS_ENTRADA)
                    .map(StatusEntrada::from)
                    .unwrap_or(StatusEntrada::Ok),
                blob: msg.get_buffer(TAG_BLOB).unwrap_or(&[]).to_vec(),
            })),
            OpServidor::JoinApproved => {
                Ok(ServerMessage::JoinApproved(JoinApproved::from_tlv(&msg)?))
            }
            OpServidor::Recusa => Ok(ServerMessage::Recusa(Recusa {
                rid: msg.get_u64(TAG_RID).unwrap_or(0),
                motivo: msg
                    .get_u32(TAG_CODIGO_ERRO)
                    .map(CodigoErro::from)
                    .unwrap_or(CodigoErro::Generico),
            })),
            OpServidor::PublicNetworks => Ok(ServerMessage::PublicNetworks(
                PublicNetworks::from_tlv(&msg)?,
            )),
            OpServidor::NewConnection => {
                Ok(ServerMessage::NewConnection(NewConnection::from_tlv(&msg)?))
            }
            OpServidor::CandidatosTcp => {
                Ok(ServerMessage::CandidatosTcp(CandidatosTcp::from_tlv(&msg)?))
            }
            OpServidor::EndpointMapeado => Ok(ServerMessage::EndpointMapeado(
                EndpointMapeado::from_tlv(&msg)?,
            )),
            OpServidor::OfertaRelay => Ok(ServerMessage::OfertaRelay(OfertaRelay::from_tlv(&msg)?)),
            OpServidor::CandidatosUdp => {
                Ok(ServerMessage::CandidatosUdp(CandidatosUdp::from_tlv(&msg)?))
            }
            OpServidor::Mensagem => Ok(ServerMessage::Mensagem(MensagemServidor::from_tlv(&msg)?)),
            _ => Ok(ServerMessage::Unknown(bytes.to_vec())),
        }
    }

    pub fn cid_broker(&self) -> Option<u64> {
        match self {
            ServerMessage::NewConnection(nc) => Some(nc.cid),
            ServerMessage::OfertaRelay(or) => Some(or.cid),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginComplete {
    pub rid: u64,
    pub id_servidor: u32,
    pub vip: Option<[u8; 4]>,
    pub companion: Option<[u8; 16]>,
    pub ues: Vec<[u8; 4]>,
}

impl LoginComplete {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let rid = msg
            .get_u64(TAG_NODE_ID)
            .ok_or_else(|| anyhow::anyhow!("login complete sem rid"))?;
        let id_servidor = msg
            .get_u32(TAG_ID_SERVIDOR)
            .ok_or_else(|| anyhow::anyhow!("login complete sem id_servidor"))?;
        let vip = msg.get_u32(TAG_VIRTUAL_IPV4).map(|v| {
            let mut b = [0u8; 4];
            b.copy_from_slice(&v.to_be_bytes());
            b
        });
        let companion = msg.get_buffer(TAG_VIRTUAL_IPV6).map(|b| {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            arr
        });
        let mut ues = Vec::new();
        if let Some(ues_bytes) = msg.get_buffer(TAG_HOSTS_UES) {
            for chunk in ues_bytes.chunks(4) {
                if chunk.len() == 4 {
                    let mut ip = [0u8; 4];
                    ip.copy_from_slice(chunk);
                    ues.push(ip);
                }
            }
        }
        Ok(Self {
            rid,
            id_servidor,
            vip,
            companion,
            ues,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Networks {
    pub redes: Vec<Rede>,
    pub peers: Vec<PeerInfo>,
    pub associacoes: Vec<Associacao>,
}

impl Networks {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let mut redes = Vec::new();
        for rec in msg.records.iter() {
            if rec.tag == TAG_GESTAO_REDE || rec.tag == TAG_RESPOSTA_REDE {
                if let Ok(r) = Rede::from_tlv(&TlvMessage::parse(rec.as_bytes())?) {
                    redes.push(r);
                }
            }
        }
        // Parse peers from network snapshot
        Ok(Self {
            redes,
            peers: Vec::new(),
            associacoes: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewConnection {
    pub cid: u64,
    pub rid: u64,
    pub segredo: Vec<u8>,
}

impl NewConnection {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("new connection sem cid"))?;
        let rid = msg
            .get_u64(TAG_RID)
            .ok_or_else(|| anyhow::anyhow!("new connection sem rid"))?;
        let segredo = msg
            .get_buffer(TAG_SEGREDO)
            .ok_or_else(|| anyhow::anyhow!("new connection sem segredo"))?
            .to_vec();
        Ok(Self { cid, rid, segredo })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut msg = TlvMessage::new();
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        msg.records.push(TlvRecord::new_u64(TAG_RID, self.rid));
        msg.records
            .push(TlvRecord::new_bytes(TAG_SEGREDO, self.segredo.clone()));
        msg.to_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatosTcp {
    pub cid: u64,
    pub candidatos: Vec<SocketAddr>,
}

impl CandidatosTcp {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("candidatos tcp sem cid"))?;
        let mut candidatos = Vec::new();
        if let Some(cand_bytes) = msg.get_buffer(TAG_CANDIDATOS) {
            for chunk in cand_bytes.chunks(6) {
                if chunk.len() == 6 {
                    let ip = std::net::Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                    let port = u16::from_be_bytes([chunk[4], chunk[5]]);
                    candidatos.push(std::net::SocketAddr::from((ip, port)));
                }
            }
        }
        Ok(Self { cid, candidatos })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut msg = TlvMessage::new();
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        let mut cand_bytes = Vec::new();
        for addr in &self.candidatos {
            let ip = addr.ip();
            if let std::net::IpAddr::V4(ip) = ip {
                cand_bytes.extend_from_slice(&ip.octets());
            }
            cand_bytes.extend_from_slice(&addr.port().to_be_bytes());
        }
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        msg.records
            .push(TlvRecord::new_bytes(TAG_CANDIDATOS, cand_bytes));
        msg.to_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointMapeado {
    pub cid: u64,
    pub endpoint: SocketAddr,
    pub nonce: Option<u16>,
}

impl EndpointMapeado {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("endpoint sem cid"))?;
        let endpoint = if let Some(ip) = msg.get_u32(TAG_IP_ENDPOINT) {
            let port = msg.get_u32(TAG_PORTA_ENDPOINT).unwrap_or(0) as u16;
            let mut ip_bytes = [0u8; 4];
            ip_bytes.copy_from_slice(&ip.to_be_bytes());
            std::net::SocketAddr::from((std::net::Ipv4Addr::from(ip_bytes), port))
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let nonce = msg.get_u32(TAG_NONCE).map(|v| v as u16);
        Ok(Self {
            cid,
            endpoint,
            nonce,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut msg = TlvMessage::new();
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        let ip = self.endpoint.ip();
        if let std::net::IpAddr::V4(ip) = ip {
            msg.records.push(TlvRecord::new_u32(
                TAG_IP_ENDPOINT,
                u32::from_be_bytes(ip.octets()),
            ));
        }
        msg.records.push(TlvRecord::new_u32(
            TAG_PORTA_ENDPOINT,
            self.endpoint.port() as u32,
        ));
        if let Some(nonce) = self.nonce {
            msg.records
                .push(TlvRecord::new_u32(TAG_NONCE, nonce as u32));
        }
        msg.to_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfertaRelay {
    pub cid: u64,
    pub destino: SocketAddr,
    pub ticket: Vec<u8>,
}

impl OfertaRelay {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("oferta relay sem cid"))?;
        let ip = msg
            .get_u32(TAG_HOST_RELAY)
            .ok_or_else(|| anyhow::anyhow!("oferta relay sem host"))?;
        let port = msg
            .get_u32(TAG_PORTA_RELAY)
            .ok_or_else(|| anyhow::anyhow!("oferta relay sem porta"))? as u16;
        let ticket = msg
            .get_buffer(TAG_TICKET)
            .ok_or_else(|| anyhow::anyhow!("oferta relay sem ticket"))?
            .to_vec();
        let mut ip_bytes = [0u8; 4];
        ip_bytes.copy_from_slice(&ip.to_be_bytes());
        let destino = std::net::SocketAddr::from((std::net::Ipv4Addr::from(ip_bytes), port));
        Ok(Self {
            cid,
            destino,
            ticket,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut msg = TlvMessage::new();
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        let ip = self.destino.ip();
        if let std::net::IpAddr::V4(ip) = ip {
            msg.records.push(TlvRecord::new_u32(
                TAG_HOST_RELAY,
                u32::from_be_bytes(ip.octets()),
            ));
        }
        msg.records.push(TlvRecord::new_u32(
            TAG_PORTA_RELAY,
            self.destino.port() as u32,
        ));
        msg.records
            .push(TlvRecord::new_bytes(TAG_TICKET, self.ticket.clone()));
        msg.to_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatosUdp {
    pub cid: u64,
    pub candidatos: Vec<SocketAddr>,
    pub nonce: Option<u16>,
}

impl CandidatosUdp {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("candidatos udp sem cid"))?;
        let mut candidatos = Vec::new();
        if let Some(cand_bytes) = msg.get_buffer(TAG_CANDIDATOS) {
            for chunk in cand_bytes.chunks(6) {
                if chunk.len() == 6 {
                    let ip = std::net::Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                    let port = u16::from_be_bytes([chunk[4], chunk[5]]);
                    candidatos.push(std::net::SocketAddr::from((ip, port)));
                }
            }
        }
        let nonce = msg.get_u32(TAG_NONCE).map(|v| v as u16);
        Ok(Self {
            cid,
            candidatos,
            nonce,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut msg = TlvMessage::new();
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        let mut cand_bytes = Vec::new();
        for addr in &self.candidatos {
            let ip = addr.ip();
            if let std::net::IpAddr::V4(ip) = ip {
                cand_bytes.extend_from_slice(&ip.octets());
            }
            cand_bytes.extend_from_slice(&addr.port().to_be_bytes());
        }
        msg.records.push(TlvRecord::new_u64(TAG_CID, self.cid));
        msg.records
            .push(TlvRecord::new_bytes(TAG_CANDIDATOS, cand_bytes));
        if let Some(nonce) = self.nonce {
            msg.records
                .push(TlvRecord::new_u32(TAG_NONCE, nonce as u32));
        }
        msg.to_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MensagemServidor {
    pub texto: String,
}

impl MensagemServidor {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let texto_bytes = msg
            .get_buffer(TAG_MENSAGEM)
            .ok_or_else(|| anyhow::anyhow!("mensagem sem texto"))?;
        let texto = String::from_utf8(texto_bytes.to_vec())?;
        Ok(Self { texto })
    }
}

fn parse_peer_info(bytes: &[u8]) -> Result<PeerInfo> {
    PeerInfo::from_bytes(bytes)
}

fn raw_records(buf: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut input = buf;
    while !input.is_empty() {
        if input.len() < 8 {
            return Err(anyhow::anyhow!("tlv bruto truncado no cabeçalho"));
        }
        let len = u32::from_be_bytes(input[0..4].try_into().unwrap()) as usize;
        let tag = u32::from_be_bytes(input[4..8].try_into().unwrap());
        if input.len() < 8 + len {
            return Err(anyhow::anyhow!("tlv bruto truncado no valor"));
        }
        out.push((tag, input[8..8 + len].to_vec()));
        input = &input[8 + len..];
    }
    Ok(out)
}

fn raw_find(records: &[(u32, Vec<u8>)], tag: u32) -> Option<&[u8]> {
    records
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, b)| b.as_slice())
}

fn raw_u32_val(bytes: &[u8]) -> Option<u32> {
    if bytes.len() == 4 {
        Some(u32::from_be_bytes(bytes.try_into().unwrap()))
    } else {
        None
    }
}

fn raw_u64_val(bytes: &[u8]) -> Option<u64> {
    if bytes.len() == 8 {
        Some(u64::from_be_bytes(bytes.try_into().unwrap()))
    } else {
        None
    }
}

pub fn build_sh1_blob(identity_bytes: &[u8; 8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&encode_item(SH_TAG_IDENTITY, identity_bytes).expect("encode_item sh1"));
    out
}

pub fn build_sh3_blob(public_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&3u32.to_be_bytes());
    out.extend_from_slice(&encode_item(SH_TAG_PUBLIC, public_bytes).expect("encode_item sh3"));
    out
}

pub fn build_sh5_blob(proof: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&5u32.to_be_bytes());
    out.extend_from_slice(&encode_item(SH_TAG_PROOF, proof).expect("encode_item sh5"));
    out
}

pub fn parse_sh2_blob(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if blob.len() < 4 {
        return Err(anyhow::anyhow!("sh2 blob muito curto para indice"));
    }
    let _index = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let items = crate::session::control_handshake::decode_items(&blob[4..])
        .map_err(|e| anyhow::anyhow!("falha ao decodificar sh2 items: {e}"))?;
    let prime = crate::session::control_handshake::find_item(&items, SH_TAG_PRIME)
        .ok_or_else(|| anyhow::anyhow!("sh2 sem tag prime 0x30000000"))?
        .to_vec();
    let salt = crate::session::control_handshake::find_item(&items, SH_TAG_SALT)
        .ok_or_else(|| anyhow::anyhow!("sh2 sem tag salt 0x50000000"))?
        .to_vec();
    Ok((prime, salt))
}

pub fn parse_sh4_blob(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 4 {
        return Err(anyhow::anyhow!("sh4 blob muito curto para indice"));
    }
    let _index = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let items = crate::session::control_handshake::decode_items(&blob[4..])
        .map_err(|e| anyhow::anyhow!("falha ao decodificar sh4 items: {e}"))?;
    let public = crate::session::control_handshake::find_item(&items, SH_TAG_PUBLIC)
        .ok_or_else(|| anyhow::anyhow!("sh4 sem tag public 0x60000000"))?
        .to_vec();
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::TlvType;

    fn raw_u32(tag: u32, val: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&4u32.to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(&val.to_be_bytes());
        b
    }

    fn raw_u64(tag: u32, val: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&8u32.to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(&val.to_be_bytes());
        b
    }

    fn raw_buffer(tag: u32, val: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(val.len() as u32).to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(val);
        b
    }

    fn raw_string(tag: u32, val: &str) -> Vec<u8> {
        raw_buffer(tag, val.as_bytes())
    }

    #[test]
    fn test_login_message_roundtrip() {
        let msg = ControlMessage::Login {
            client_version: 0x02010495, // 2.1.4951
            machine_id: 0x00aabbcc,
            session_token: 1,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_login_response_roundtrip() {
        let msg = ControlMessage::LoginResponse {
            session_token: 42,
            virtual_ip: Ipv4Addr::new(26, 12, 34, 56),
            node_id: 0x0102030405060708,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_join_network_roundtrip() {
        let hash = hash_network_password("secret123");
        assert_eq!(hash.len(), 20); // SHA-1 / CALG_SHA1 0x8004
        let msg = ControlMessage::JoinNetwork {
            network_name: "RedeAmigos".to_string(),
            password_hash: hash.to_vec(),
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_peer_info_roundtrip() {
        let msg = ControlMessage::PeerInfo {
            node_id: 0xdeadbeefcafebabe,
            virtual_ip: Ipv4Addr::new(26, 100, 200, 1),
            status: PeerStatus::Online,
            last_seen_ms: 1700000000000,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_keepalive_roundtrip() {
        let msg = ControlMessage::Keepalive {
            session_token: 99,
            timestamp_ms: 1730480000000,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_gestao_op_code_constants() {
        assert_eq!(TAG_GESTAO_REDE.0, 0x0100031f);
        assert_eq!(TAG_RESPOSTA_REDE.0, 0x01000320);
        assert_eq!(TAG_ACAO_REDE.0, 0x0100030c);
        assert_eq!(TAG_GESTAO_CONTAINER.0, 0x00001319);
        assert_eq!(TAG_GESTAO_REDE.tlv_type(), TlvType::U32);
        assert_eq!(TAG_ACAO_REDE.tlv_type(), TlvType::U32);
        assert_eq!(TAG_ID_REQUISICAO.tlv_type(), TlvType::U64);
        assert_eq!(TAG_CONTEXTO.tlv_type(), TlvType::U32);
        assert_eq!(TAG_NID.tlv_type(), TlvType::List);
        assert_eq!(TAG_RID.tlv_type(), TlvType::U64);
        assert_eq!(TAG_PAPEL.tlv_type(), TlvType::U32);
    }

    #[test]
    fn test_acao_rede_enum_mapping() {
        assert_eq!(AcaoRede::from(1), AcaoRede::Criar);
        assert_eq!(AcaoRede::from(2), AcaoRede::Entrar);
        assert_eq!(AcaoRede::from(3), AcaoRede::Sair);
        assert_eq!(AcaoRede::from(4), AcaoRede::Expulsar);
        assert_eq!(AcaoRede::from(7), AcaoRede::Excluir);
        assert_eq!(AcaoRede::from(8), AcaoRede::ConcederAdmin);
        assert_eq!(AcaoRede::from(9), AcaoRede::RevogarAdmin);
        assert_eq!(AcaoRede::from(99), AcaoRede::Unknown(99));
        assert_eq!(u32::from(AcaoRede::Criar), 1);
        assert_eq!(u32::from(AcaoRede::RevogarAdmin), 9);
    }

    #[test]
    fn test_papel_rede_enum_mapping() {
        assert_eq!(PapelRede::from(0), PapelRede::Pendente);
        assert_eq!(PapelRede::from(1), PapelRede::Membro);
        assert_eq!(PapelRede::from(2), PapelRede::Administrador);
        assert_eq!(PapelRede::from(99), PapelRede::Unknown(99));
        assert_eq!(u32::from(PapelRede::Pendente), 0);
        assert_eq!(u32::from(PapelRede::Administrador), 2);
    }

    #[test]
    fn test_gestao_network_roundtrip() {
        let mut nid = [0u8; 16];
        nid[0] = 0xab;
        let msg = ControlMessage::ManageNetwork {
            acao: AcaoRede::Criar,
            id_requisicao: 42,
            contexto: 7,
            nid,
            papel: PapelRede::Membro,
            rid: None,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_gestao_response_roundtrip() {
        let mut nid = [0u8; 16];
        nid[5] = 0xcd;
        let msg = ControlMessage::ManageNetworkResponse {
            acao: AcaoRede::ConcederAdmin,
            id_requisicao: 42,
            contexto: 7,
            nid,
            papel: PapelRede::Administrador,
            rid: Some(100),
            sucesso: true,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_gestao_validation_rejects_zero_id_requisicao() {
        let mut nid = [0u8; 16];
        nid[0] = 0x01;
        let msg = ControlMessage::ManageNetwork {
            acao: AcaoRede::Criar,
            id_requisicao: 0,
            contexto: 7,
            nid,
            papel: PapelRede::Membro,
            rid: None,
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_gestao_validation_rejects_zero_contexto() {
        let mut nid = [0u8; 16];
        nid[0] = 0x01;
        let msg = ControlMessage::ManageNetwork {
            acao: AcaoRede::Criar,
            id_requisicao: 42,
            contexto: 0,
            nid,
            papel: PapelRede::Membro,
            rid: None,
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_gestao_validation_rejects_zero_nid() {
        let msg = ControlMessage::ManageNetwork {
            acao: AcaoRede::Criar,
            id_requisicao: 42,
            contexto: 7,
            nid: [0u8; 16],
            papel: PapelRede::Membro,
            rid: None,
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_gestao_validation_rejects_zero_rid_when_present() {
        let mut nid = [0u8; 16];
        nid[0] = 0x01;
        let msg = ControlMessage::ManageNetwork {
            acao: AcaoRede::Expulsar,
            id_requisicao: 42,
            contexto: 7,
            nid,
            papel: PapelRede::Membro,
            rid: Some(0),
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_busca_publica_to_tlv() {
        let busca = BuscaPublica {
            id: 7,
            cursor: 3,
            texto: "RedeBusca".to_string(),
        };
        let mut msg = TlvMessage::new();
        busca.to_tlv(&mut msg);
        assert_eq!(msg.get_u64(TAG_ID_REQUISICAO), Some(7));
        assert_eq!(msg.get_u64(TAG_CURSOR), Some(3));
        assert_eq!(
            std::str::from_utf8(msg.get_buffer(TAG_CONSULTA).unwrap()),
            Ok("RedeBusca")
        );
    }

    #[test]
    fn test_public_networks_from_tlv() {
        let rede_inner: Vec<u8> = raw_buffer(0x03000306, "RedeX".as_bytes())
            .into_iter()
            .chain(raw_u32(0x01000341, 12))
            .collect();
        let rede_container = raw_buffer(0x00001333, &rede_inner);
        let resultado_container: Vec<u8> = raw_buffer(0x00001333, &rede_container)
            .into_iter()
            .collect();
        let msg_bytes: Vec<u8> = raw_u64(0x02000340, 7)
            .into_iter()
            .chain(raw_u64(0x0200030F, 3))
            .chain(raw_buffer(0x00001334, &resultado_container))
            .collect();
        let msg = TlvMessage::parse(&msg_bytes).unwrap();
        let parsed = PublicNetworks::from_tlv(&msg).unwrap();
        assert_eq!(parsed.id, 7);
        assert_eq!(parsed.cursor, 3);
        assert_eq!(parsed.redes.len(), 1);
        assert_eq!(parsed.redes[0].nome, "RedeX");
        assert_eq!(parsed.redes[0].membros, 12);
    }

    #[test]
    fn test_networks_changes_from_tlv() {
        let mut nid = [0u8; 16];
        nid[0] = 0xab;
        let up_inner: Vec<u8> = raw_buffer(0x0D000309, &nid)
            .into_iter()
            .chain(raw_u64(0x020001E1, 100))
            .chain(raw_u32(0x0100030A, 1))
            .collect();
        let mut nid2 = [0u8; 16];
        nid2[1] = 0xcd;
        let ev_inner: Vec<u8> = raw_u64(0x020001E1, 200)
            .into_iter()
            .chain(raw_buffer(0x0D000309, &nid2))
            .chain(raw_u32(0x0100030A, 2))
            .collect();
        let exc_inner = vec![0x11u8; 16];
        let mudancas_container: Vec<u8> = raw_buffer(0x0000131E, &up_inner)
            .into_iter()
            .chain(raw_buffer(0x00001318, &ev_inner))
            .chain(raw_buffer(0x0000132E, &exc_inner))
            .collect();
        let msg_bytes = raw_buffer(0x0000131F, &mudancas_container);
        let msg = TlvMessage::parse(&msg_bytes).unwrap();
        let parsed = NetworksChanges::from_tlv(&msg).unwrap();
        assert_eq!(parsed.mudancas.len(), 3);
        assert_eq!(parsed.descartadas, 0);
        assert_eq!(parsed.primeiro_erro, None);
    }

    #[test]
    fn test_join_approved_from_tlv() {
        let mut nid = [0u8; 16];
        nid[0] = 0xab;
        let linha_inner: Vec<u8> = raw_buffer(0x0D000309, &nid)
            .into_iter()
            .chain(raw_u64(0x020001E1, 100))
            .chain(raw_u32(0x0100030A, 2))
            .collect();
        let msg_bytes = raw_buffer(0x00001318, &linha_inner);
        let msg = TlvMessage::parse(&msg_bytes).unwrap();
        let parsed = JoinApproved::from_tlv(&msg).unwrap();
        assert_eq!(parsed.linhas.len(), 1);
        assert_eq!(parsed.linhas[0].rid, 100);
        assert_eq!(parsed.linhas[0].papel, PapelRede::Administrador);
    }

    #[test]
    fn test_sh1_sh2_sh3_sh4_sh5_blobs() {
        let identity: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        let sh1 = build_sh1_blob(&identity);
        assert_eq!(u32::from_be_bytes([sh1[0], sh1[1], sh1[2], sh1[3]]), 1);

        let public = vec![0xAA; 192];
        let sh3 = build_sh3_blob(&public);
        assert_eq!(u32::from_be_bytes([sh3[0], sh3[1], sh3[2], sh3[3]]), 3);

        let proof = vec![0xBB; 20];
        let sh5 = build_sh5_blob(&proof);
        assert_eq!(u32::from_be_bytes([sh5[0], sh5[1], sh5[2], sh5[3]]), 5);

        let sh2_blob = {
            let mut b = Vec::new();
            b.extend_from_slice(&2u32.to_be_bytes());
            b.extend_from_slice(&encode_item(SH_TAG_PRIME, &vec![0x01; 192]).unwrap());
            b.extend_from_slice(&encode_item(SH_TAG_SALT, &vec![0x02; 16]).unwrap());
            b
        };
        let (prime, salt) = parse_sh2_blob(&sh2_blob).unwrap();
        assert_eq!(prime, vec![0x01; 192]);
        assert_eq!(salt, vec![0x02; 16]);

        let sh4_blob = {
            let mut b = Vec::new();
            b.extend_from_slice(&4u32.to_be_bytes());
            b.extend_from_slice(&encode_item(SH_TAG_PUBLIC, &public).unwrap());
            b
        };
        let pub_out = parse_sh4_blob(&sh4_blob).unwrap();
        assert_eq!(pub_out, public);
    }
}
