use crate::transport::{ChannelConfig, EnetChannel};
use crate::Result;
use openssl::rand::rand_bytes;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use thiserror::Error;

/// Número máximo de candidatos anunciados por tentativa (§5.5).
pub const MAX_CANDIDATOS: usize = 32;
/// Número máximo de portas aprendidas por IP candidato (§5.5).
pub const MAX_APRENDIDAS: usize = 8;

/// Os 7 bytes do datagrama de punch UDP (§5.1).
/// Confirmado byte a byte contra src/udp.zig do larperRadmin (commit 4bf28ef).
pub const PUNCH_SIZE: usize = 7;

/// Marcadores de punch (§5.1).
pub const PUNCH_SONDA: u8 = b'P';
pub const PUNCH_RECEBIDO: u8 = b'A';
pub const PUNCH_ESCOLHIDO: u8 = b'C';

/// Prazo padrão para cada tentativa de candidato (§4.3).
pub const PRAZO_CANDIDATO: Duration = Duration::from_secs(3);
/// Prazo para o respondedor receber o punch após o bind (§5.4).
pub const PRAZO_RENDEZVOUS: Duration = Duration::from_secs(14);
/// Prazo para o handshake completo no respondedor (§4.6).
pub const PRAZO_HANDSHAKE: Duration = Duration::from_secs(10);

/// Papel de cada lado no rendezvous UDP (§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Papel {
    /// O iniciador manda P, responde A a cada P, escolhe a origem do C e manda CONNECT.
    Iniciador,
    /// O aceitante manda P, responde C ao primeiro P/A admitido, escolhe essa origem.
    Aceitante,
}

/// Janela de rendezvous, que vale até o canal de peer ficar pronto (§5.4 e §6.12).
pub const JANELA_RENDEZVOUS: Duration = Duration::from_secs(14);
/// As rodadas de P: a cada 100 ms nos primeiros 2 s, depois a cada 250 ms (§5.4).
pub const INTERVALO_INICIAL_MS: u64 = 100;
pub const INTERVALO_MS: u64 = 250;
pub const FASE_INICIAL_MS: u64 = 2000;

/// O nonce do aceitante (§4.5): 16 bits aleatórios; 0 vira 1.
pub fn sortear_nonce() -> Result<u16> {
    let mut b = [0u8; 2];
    rand_bytes(&mut b).map_err(|e| UdpDiretoError::Io(e.to_string()))?;
    let n = u16::from_le_bytes(b);
    Ok(if n == 0 { 1 } else { n })
}

/// As classes que nunca são candidato (spec 04 §4.1 e §4.6): não especificado, multicast,
/// 255.255.255.255, 0.0.0.0/8 e IPv6 link-local.
pub fn proibido(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || (o[0] >= 224 && o[0] <= 239) || o == [255, 255, 255, 255]
        }
        IpAddr::V6(v6) => {
            let by = v6.octets();
            by.iter().all(|&x| x == 0) || by[0] == 0xff || (by[0] == 0xfe && (by[1] & 0xc0) == 0x80)
        }
    }
}

/// 127.0.0.0/8 e ::1.
pub fn loopback(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => {
            let by = v6.octets();
            by[0..15].iter().all(|&x| x == 0) && by[15] == 1
        }
    }
}

/// Compara dois endereços apenas pelo IP (ignora a porta).
pub fn mesmo_ip(a: SocketAddr, b: SocketAddr) -> bool {
    match (a.ip(), b.ip()) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y,
        _ => false,
    }
}

/// Os candidatos locais do op 28 (§4.1): só o IP de rota com a porta do socket.
/// Vazio se o IP for de classe proibida ou a porta for zero.
pub fn candidatos_locais(rota: SocketAddr, porta: u16) -> Vec<SocketAddr> {
    if proibido(rota) || porta == 0 {
        return Vec::new();
    }
    vec![SocketAddr::new(rota.ip(), porta)]
}

#[derive(Debug, Error)]
pub enum UdpDiretoError {
    #[error("punch UDP muito curto: esperado {PUNCH_SIZE} bytes, recebido {0}")]
    PunchTruncated(usize),
    #[error("nonce inválido: esperado {0}, recebido outro")]
    PunchBadNonce(u16),
    #[error("porta zero no punch: porta_remota ou porta_local é zero")]
    PunchZeroPort,
    #[error("marcador de punch inválido: {0}")]
    PunchBadMarker(u8),
    #[error("conexão direta UDP recusada pelo peer")]
    PeerRefused,
    #[error("timeout na conexão direta UDP")]
    Timeout,
    #[error("erro de I/O na conexão direta UDP: {0}")]
    Io(String),
}

/// Datagrama de punch UDP (§5.1): nonce + porta_remota + porta_local + marcador.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Punch {
    /// ≠ 0.
    pub nonce: u16,
    /// A porta de destino, como o remetente endereça o datagrama.
    pub porta_remota: u16,
    /// A porta local (bind) do socket remetente, não a mapeada pelo NAT.
    pub porta_local: u16,
    pub marcador: u8,
}

impl Punch {
    /// Codifica o punch em 7 bytes (§5.1).
    pub fn to_bytes(&self) -> [u8; PUNCH_SIZE] {
        let mut b = [0u8; PUNCH_SIZE];
        b[0..2].copy_from_slice(&self.nonce.to_be_bytes());
        b[2..4].copy_from_slice(&self.porta_remota.to_be_bytes());
        b[4..6].copy_from_slice(&self.porta_local.to_be_bytes());
        b[6] = self.marcador;
        b
    }

    /// Decodifica 7 bytes em um punch (§5.2).
    pub fn from_bytes(bytes: &[u8], nonce: u16) -> Result<Self> {
        if bytes.len() != PUNCH_SIZE {
            return Err(UdpDiretoError::PunchTruncated(bytes.len()).into());
        }
        let nonce_r = u16::from_be_bytes(bytes[0..2].try_into().unwrap());
        if nonce_r != nonce {
            return Err(UdpDiretoError::PunchBadNonce(nonce_r).into());
        }
        let porta_remota = u16::from_be_bytes(bytes[2..4].try_into().unwrap());
        let porta_local = u16::from_be_bytes(bytes[4..6].try_into().unwrap());
        if porta_remota == 0 || porta_local == 0 {
            return Err(UdpDiretoError::PunchZeroPort.into());
        }
        let marcador = bytes[6];
        if marcador != PUNCH_SONDA && marcador != PUNCH_RECEBIDO && marcador != PUNCH_ESCOLHIDO {
            return Err(UdpDiretoError::PunchBadMarker(marcador).into());
        }
        Ok(Self {
            nonce,
            porta_remota,
            porta_local,
            marcador,
        })
    }
}

/// Gerenciamento de admissão de origem para o rendezvous UDP (§5.5).
/// Um candidato anunciado ou uma porta já aprendida entra; uma porta
/// nova de um IP candidato é aprendida, até 8; o resto se ignora.
#[derive(Debug, Clone, Default)]
pub struct Admissao {
    candidatos: std::vec::Vec<std::net::SocketAddr>,
    aprendidas: std::vec::Vec<std::net::SocketAddr>,
}

impl Admissao {
    pub fn novo() -> Self {
        Self {
            candidatos: Vec::with_capacity(MAX_CANDIDATOS),
            aprendidas: Vec::with_capacity(MAX_APRENDIDAS),
        }
    }

    /// Acrescenta um candidato, sem duplicatas, até MAX_CANDIDATOS.
    pub fn por(&mut self, c: std::net::SocketAddr) {
        if self.candidatos.iter().any(|x| *x == c) {
            return;
        }
        if self.candidatos.len() >= MAX_CANDIDATOS {
            return;
        }
        self.candidatos.push(c);
    }

    /// Admite uma origem: retorna true se for um candidato conhecido
    /// ou uma porta já aprendida. Aprende portas novas de um IP
    /// candidato, até MAX_APRENDIDAS.
    pub fn admitir(&mut self, origem: std::net::SocketAddr) -> bool {
        // Correspondência exata (IP + porta) entre candidatos.
        if self.candidatos.iter().any(|x| *x == origem) {
            return true;
        }
        // Correspondência exata entre já aprendidas.
        if self.aprendidas.iter().any(|x| *x == origem) {
            return true;
        }
        // Aprende uma porta nova de um IP candidato já conhecido.
        if self.aprendidas.len() >= MAX_APRENDIDAS {
            return false;
        }
        if self.candidatos.iter().any(|x| x.ip() == origem.ip()) {
            self.aprendidas.push(origem);
            return true;
        }
        false
    }

    pub fn candidatos(&self) -> &[std::net::SocketAddr] {
        &self.candidatos
    }

    pub fn aprendidas(&self) -> &[std::net::SocketAddr] {
        &self.aprendidas
    }
}

/// Uma tentativa UDP (iniciador ou aceitante) com rendezvous por punch (§5).
/// Gerencia candidatos, portas aprendidas, rodadas de P com intervalos temporizados
/// e a escolha do endpoint via C.
pub struct Tentativa {
    pub socket: tokio::net::UdpSocket,
    pub papel: Papel,
    pub nonce: u16,
    pub adm: Admissao,
    pub escolhido: Option<std::net::SocketAddr>,
    pub ouvido: bool,
    buf: [u8; 4096],
}

impl Tentativa {
    pub fn novo(socket: tokio::net::UdpSocket, papel: Papel, nonce: u16) -> Result<Self> {
        if nonce == 0 {
            return Err(UdpDiretoError::PunchBadNonce(0).into());
        }
        Ok(Self {
            socket,
            papel,
            nonce,
            adm: Admissao::novo(),
            escolhido: None,
            ouvido: false,
            buf: [0u8; 4096],
        })
    }

    /// Adiciona um candidato à admissão, filtrando inválidos (§4.6 e §5.5).
    pub fn adicionar_candidato(&mut self, addr: std::net::SocketAddr) -> bool {
        let ip = addr.ip();
        // Classes que nunca são candidato (§4.1 e §4.6): não especificado, multicast,
        // 255.255.255.255, 0.0.0.0/8 e IPv6 link-local.
        match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                if octets[0] == 0
                    || (octets[0] >= 224 && octets[0] <= 239)
                    || octets == [255, 255, 255, 255]
                {
                    return false;
                }
            }
            std::net::IpAddr::V6(v6) => {
                let bytes = v6.octets();
                if bytes.iter().all(|&b| b == 0)
                    || bytes[0] == 0xff
                    || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
                {
                    return false;
                }
            }
        }
        if addr.port() == 0 {
            return false;
        }
        self.adm.por(addr);
        true
    }

    /// Uma rodada: envia P a cada candidato e a cada porta aprendida.
    pub async fn rodada(&mut self) -> Result<()> {
        let todos: Vec<std::net::SocketAddr> = self
            .adm
            .candidatos()
            .iter()
            .chain(self.adm.aprendidas().iter())
            .copied()
            .collect();
        for destino in todos {
            let punch = Punch {
                nonce: self.nonce,
                porta_remota: destino.port(),
                porta_local: self.socket.local_addr()?.port(),
                marcador: PUNCH_SONDA,
            };
            self.socket.send_to(&punch.to_bytes(), &destino).await?;
        }
        Ok(())
    }

    /// Recebe um punch com timeout, validando nonce e marcador.
    /// Retorna o punch e o endereço do remetente.
    pub async fn receber_punch(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(Punch, std::net::SocketAddr)>> {
        let mut buf = [0u8; PUNCH_SIZE];
        match tokio::time::timeout(timeout, self.socket.recv_from(&mut buf)).await {
            Ok(Ok((n, origem))) => {
                if n != PUNCH_SIZE {
                    return Ok(None);
                }
                Punch::from_bytes(&buf[..PUNCH_SIZE], self.nonce)
                    .map(|p| Some((p, origem)))
                    .map_err(|e| e.into())
            }
            Ok(Err(e)) => Err(UdpDiretoError::Io(e.to_string()).into()),
            Err(_) => Ok(None),
        }
    }

    /// Envia um punch de resposta para um destino.
    pub async fn enviar_punch(
        &mut self,
        destino: std::net::SocketAddr,
        marcador: u8,
    ) -> Result<()> {
        let punch = Punch {
            nonce: self.nonce,
            porta_remota: destino.port(),
            porta_local: self.socket.local_addr()?.port(),
            marcador,
        };
        self.socket.send_to(&punch.to_bytes(), &destino).await?;
        Ok(())
    }

    /// Rendezvous por punch (§5) até escolher o endpoint.
    /// Roda rodadas de P com intervalos temporizados (100 ms nos primeiros 2 s,
    /// depois 250 ms) até o prazo de janela expirar ou um endpoint ser escolhido.
    pub async fn conectar(
        &mut self,
        candidatos: &[std::net::SocketAddr],
        janela: Duration,
    ) -> Result<Option<std::net::SocketAddr>> {
        if self.nonce == 0 {
            return Err(UdpDiretoError::PunchBadNonce(0).into());
        }

        // Adiciona candidatos válidos à admissão.
        for &c in candidatos {
            self.adicionar_candidato(c);
        }
        if self.adm.candidatos().is_empty() {
            return Err(UdpDiretoError::PeerRefused.into());
        }

        let inicio = tokio::time::Instant::now();
        let mut proxima = inicio;
        let mut fim_primeira_fase = inicio + Duration::from_millis(FASE_INICIAL_MS);

        loop {
            let agora = tokio::time::Instant::now();
            let resta = janela.saturating_sub(agora.duration_since(inicio));
            if resta <= Duration::from_secs(0) {
                return Err(UdpDiretoError::Timeout.into());
            }

            // Hora de uma nova rodada de punches P.
            if agora >= proxima {
                self.rodada().await?;
                proxima = agora
                    + if agora < fim_primeira_fase {
                        Duration::from_millis(INTERVALO_INICIAL_MS)
                    } else {
                        Duration::from_millis(INTERVALO_MS)
                    };
            }

            // Espera pelo próximo punch, com prazo até a próxima rodada ou o fim da janela.
            let espera = std::cmp::min(proxima.duration_since(agora), resta);
            match self.receber_punch(espera).await? {
                Some((p, origem)) => {
                    // Admissão da origem (§5.5).
                    if !self.adm.admitir(origem) {
                        continue;
                    }
                    self.ouvido = true;

                    match self.papel {
                        Papel::Iniciador => match p.marcador {
                            PUNCH_SONDA => {
                                self.enviar_punch(origem, PUNCH_RECEBIDO).await?;
                            }
                            PUNCH_RECEBIDO => {}
                            PUNCH_ESCOLHIDO => {
                                self.escolhido = Some(origem);
                                return Ok(self.escolhido);
                            }
                            _ => unreachable!(),
                        },
                        Papel::Aceitante => {
                            if p.marcador == PUNCH_ESCOLHIDO {
                                // O aceitante ignora C (§5.5).
                                continue;
                            }
                            self.enviar_punch(origem, PUNCH_ESCOLHIDO).await?;
                            self.escolhido = Some(origem);
                            return Ok(self.escolhido);
                        }
                    }
                }
                None => {
                    // Timeout sem punch: continua o loop se ainda houver tempo.
                    continue;
                }
            }
        }
    }

    /// Após o rendezvous, estabelece ENET sobre o socket UDP (§6).
    /// Consome a tentativa; o conector manda CONNECT, o servidor espera VERIFY.
    pub async fn conectar_enet(
        self,
        destino: std::net::SocketAddr,
        config: crate::transport::ChannelConfig,
    ) -> Result<EnetChannel> {
        let papel = match self.papel {
            Papel::Iniciador => crate::transport::enet_channel::Papel::Conector,
            Papel::Aceitante => crate::transport::enet_channel::Papel::Servidor,
        };
        let mut c = EnetChannel::preparar(
            self.socket,
            destino,
            papel,
            crate::transport::enet_channel::Opcoes::default(),
        );
        c.iniciar(papel).await?;
        Ok(c)
    }
}

/// Conecta como iniciador de conexão direta UDP com ENET (§5 e §6).
/// Envia punches P ao candidato, aguarda A, escolhe origem via C, depois estabelece ENET.
pub async fn udp_direct_connect(
    addr: SocketAddr,
    _rid: u64,
    _cid: u64,
    _sid: u32,
    nonce: u16,
) -> Result<EnetChannel> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;

    let mut t = Tentativa::novo(socket, Papel::Iniciador, nonce)?;
    t.adicionar_candidato(addr);

    // Rendezvous por punch até escolher o endpoint.
    let escolhido = t.conectar(&[addr], JANELA_RENDEZVOUS).await?;
    let destino = escolhido.ok_or(UdpDiretoError::PeerRefused)?;

    // Estabelece ENET sobre o endpoint escolhido (consome a tentativa).
    t.conectar_enet(destino, ChannelConfig::default()).await
}

/// Aceita uma conexão direta UDP de peer com ENET (§5 e §6).
/// Aguarda o punch P do iniciador, responde C, depois estabelece ENET.
pub async fn udp_direct_accept(
    addr: SocketAddr,
    _rid: u64,
    _cid: u64,
    _sid: u32,
    nonce: u16,
) -> Result<EnetChannel> {
    let socket = tokio::net::UdpSocket::bind(addr).await?;

    let mut t = Tentativa::novo(socket, Papel::Aceitante, nonce)?;

    // Aguarda o punch P do iniciador.
    let mut buf = [0u8; PUNCH_SIZE];
    let escolhido = loop {
        let resultado = tokio::time::timeout(PRAZO_RENDEZVOUS, t.socket.recv_from(&mut buf)).await;
        match resultado {
            Ok(Ok((n, origem))) => {
                if n != PUNCH_SIZE {
                    continue;
                }
                match Punch::from_bytes(&buf[..PUNCH_SIZE], nonce) {
                    Ok(p) if p.marcador == PUNCH_SONDA => {
                        t.adicionar_candidato(origem);
                        t.ouvido = true;
                        // Responde com C ao primeiro P admitido.
                        let punch = Punch {
                            nonce,
                            porta_remota: origem.port(),
                            porta_local: t.socket.local_addr()?.port(),
                            marcador: PUNCH_ESCOLHIDO,
                        };
                        t.socket.send_to(&punch.to_bytes(), &origem).await?;
                        break origem;
                    }
                    _ => continue,
                }
            }
            _ => return Err(UdpDiretoError::Timeout.into()),
        }
    };

    // Estabelece ENET sobre o endpoint escolhido.
    t.conectar_enet(escolhido, ChannelConfig::default()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admissao_adiciona_candidatos_sem_duplicatas() {
        let mut a = Admissao::novo();
        let c1: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let c2: std::net::SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        a.por(c1);
        a.por(c1);
        a.por(c2);
        assert_eq!(a.candidatos().len(), 2);
    }

    #[test]
    fn test_admissao_limite_candidatos() {
        let mut a = Admissao::novo();
        for i in 0..MAX_CANDIDATOS {
            let addr: std::net::SocketAddr = format!("198.51.100.{}:40000", i + 1).parse().unwrap();
            a.por(addr);
        }
        assert_eq!(a.candidatos().len(), MAX_CANDIDATOS);
        // Um a mais não entra.
        let extra: std::net::SocketAddr = "198.51.100.99:40000".parse().unwrap();
        a.por(extra);
        assert_eq!(a.candidatos().len(), MAX_CANDIDATOS);
    }

    #[test]
    fn test_admissao_admite_candidato_exato() {
        let mut a = Admissao::novo();
        let c1: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        a.por(c1);
        assert!(a.admitir(c1));
    }

    #[test]
    fn test_admissao_rejeita_ip_estranho() {
        let mut a = Admissao::novo();
        let c1: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        a.por(c1);
        let outro: std::net::SocketAddr = "198.51.100.8:40000".parse().unwrap();
        assert!(!a.admitir(outro));
    }

    #[test]
    fn test_admissao_aprende_portas_novas_do_mesmo_ip() {
        let mut a = Admissao::novo();
        let base: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        a.por(base);

        // Aprende até MAX_APRENDIDAS portas novas do mesmo IP.
        for i in 0..MAX_APRENDIDAS {
            let addr: std::net::SocketAddr = format!("198.51.100.7:{}", 50000 + i).parse().unwrap();
            assert!(a.admitir(addr));
        }
        assert_eq!(a.aprendidas().len(), MAX_APRENDIDAS);

        // A nona porta nova é rejeitada.
        let nona: std::net::SocketAddr = "198.51.100.7:60000".parse().unwrap();
        assert!(!a.admitir(nona));

        // As já aprendidas continuam sendo admitidas.
        let ja_aprendida: std::net::SocketAddr = "198.51.100.7:50003".parse().unwrap();
        assert!(a.admitir(ja_aprendida));
        // O candidato exato também continua sendo admitido.
        let exato: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert!(a.admitir(exato));
    }

    #[test]
    fn test_punch_roundtrip() {
        let punch = Punch {
            nonce: 0x5a3c,
            porta_remota: 40000,
            porta_local: 51515,
            marcador: PUNCH_SONDA,
        };
        let bytes = punch.to_bytes();
        assert_eq!(bytes.len(), PUNCH_SIZE);
        assert_eq!(&bytes[0..2], &0x5a3cu16.to_be_bytes());
        assert_eq!(&bytes[2..4], &40000u16.to_be_bytes());
        assert_eq!(&bytes[4..6], &51515u16.to_be_bytes());
        assert_eq!(bytes[6], PUNCH_SONDA);

        let decoded = Punch::from_bytes(&bytes, 0x5a3c).unwrap();
        assert_eq!(decoded.nonce, punch.nonce);
        assert_eq!(decoded.porta_remota, punch.porta_remota);
        assert_eq!(decoded.porta_local, punch.porta_local);
        assert_eq!(decoded.marcador, punch.marcador);
    }

    #[test]
    fn test_punch_rejects_invalid_nonce() {
        let punch = Punch {
            nonce: 0x5a3c,
            porta_remota: 40000,
            porta_local: 51515,
            marcador: PUNCH_SONDA,
        };
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x0000);
        assert!(result.is_err());
    }

    #[test]
    fn test_punch_rejects_wrong_marker() {
        let punch = Punch {
            nonce: 0x5a3c,
            porta_remota: 40000,
            porta_local: 51515,
            marcador: b'X',
        };
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x5a3c);
        assert!(result.is_err());
    }

    #[test]
    fn test_punch_rejects_zero_port() {
        let mut punch = Punch {
            nonce: 0x5a3c,
            porta_remota: 0,
            porta_local: 51515,
            marcador: PUNCH_SONDA,
        };
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x5a3c);
        assert!(result.is_err());

        punch.porta_remota = 40000;
        punch.porta_local = 0;
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x5a3c);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_tentativa_rejeita_nonce_zero() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resultado = Tentativa::novo(socket, Papel::Iniciador, 0);
        assert!(resultado.is_err());
    }

    #[tokio::test]
    async fn test_tentativa_adiciona_candidato_valido() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert!(t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 1);
    }

    #[tokio::test]
    async fn test_tentativa_rejeita_multicast() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "224.0.0.1:40000".parse().unwrap();
        assert!(!t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 0);
    }

    #[tokio::test]
    async fn test_tentativa_rejeita_broadcast() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "255.255.255.255:40000".parse().unwrap();
        assert!(!t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 0);
    }

    #[tokio::test]
    async fn test_tentativa_rejeita_rede_zero() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "0.0.0.0:40000".parse().unwrap();
        assert!(!t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 0);
    }

    #[tokio::test]
    async fn test_tentativa_rejeita_porta_zero() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "198.51.100.7:0".parse().unwrap();
        assert!(!t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 0);
    }

    #[tokio::test]
    async fn test_tentativa_aceita_ipv6_global() {
        let socket = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        assert!(t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 1);
    }

    #[tokio::test]
    async fn test_tentativa_rejeita_ipv6_link_local() {
        let socket = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "[fe80::1]:40000".parse().unwrap();
        assert!(!t.adicionar_candidato(addr));
        assert_eq!(t.adm.candidatos().len(), 0);
    }

    #[tokio::test]
    async fn test_conectar_sem_candidatos_retorna_peer_refused() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let resultado = t.conectar(&[], Duration::from_secs(1)).await;
        assert!(resultado.is_err());
    }

    #[tokio::test]
    async fn test_conectar_timeout_sem_punches() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = Tentativa::novo(socket, Papel::Iniciador, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        t.adicionar_candidato(addr);
        let resultado = t.conectar(&[addr], Duration::from_millis(100)).await;
        assert!(resultado.is_err());
    }

    #[test]
    fn test_sortear_nunca_zero() {
        for _ in 0..64 {
            let n = sortear_nonce().unwrap();
            assert_ne!(n, 0);
        }
    }

    #[test]
    fn test_proibido_rejeita_multicast() {
        assert!(proibido("224.0.0.1:40000".parse().unwrap()));
        assert!(proibido("239.255.255.255:40000".parse().unwrap()));
    }

    #[test]
    fn test_proibido_rejeita_broadcast_e_zero() {
        assert!(proibido("255.255.255.255:40000".parse().unwrap()));
        assert!(proibido("0.0.0.0:40000".parse().unwrap()));
    }

    #[test]
    fn test_proibido_aceita_privado() {
        assert!(!proibido("192.168.1.1:40000".parse().unwrap()));
        assert!(!proibido("10.0.0.1:40000".parse().unwrap()));
        assert!(!proibido("172.16.0.1:40000".parse().unwrap()));
    }

    #[test]
    fn test_proibido_rejeita_ipv6_link_local() {
        assert!(proibido("[fe80::1]:40000".parse().unwrap()));
        assert!(proibido("[::]:40000".parse().unwrap()));
    }

    #[test]
    fn test_loopback_detecta_ipv4_e_ipv6() {
        assert!(loopback("127.0.0.1:40000".parse().unwrap()));
        assert!(loopback("[::1]:40000".parse().unwrap()));
        assert!(!loopback("192.168.1.1:40000".parse().unwrap()));
    }

    #[test]
    fn test_mesmo_ip_ignora_porta() {
        assert!(mesmo_ip(
            "192.168.1.1:40000".parse().unwrap(),
            "192.168.1.1:50000".parse().unwrap(),
        ));
        assert!(!mesmo_ip(
            "192.168.1.1:40000".parse().unwrap(),
            "192.168.1.2:40000".parse().unwrap(),
        ));
    }

    #[test]
    fn test_candidatos_locais_retorna_ip_com_nova_porta() {
        let r = candidatos_locais("192.168.1.20:0".parse().unwrap(), 50000);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0], "192.168.1.20:50000".parse().unwrap());
    }

    #[test]
    fn test_candidatos_locais_vazio_para_proibido() {
        assert!(candidatos_locais("224.0.0.1:50000".parse().unwrap(), 50000).is_empty());
        assert!(candidatos_locais("192.168.1.1:50000".parse().unwrap(), 0).is_empty());
    }
}
