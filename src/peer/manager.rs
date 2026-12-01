use crate::peer::handshake::{Handshake, HANDSHAKE_VERSION};
use crate::peer::tcpdireto::tcp_direct_connect;
use crate::peer::udpdireto::udp_direct_connect;
use crate::relay::tcp::{relay_handshake, Ticket};
use crate::transport::{ChannelConfig, PeerTransport, TcpChannel, TransportType};
use crate::Result;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerSessionState {
    Disconnected,
    Handshaking,
    Established,
    Failed(String),
    Closed,
}

pub struct PeerSession {
    pub rid: u64,
    pub nid: [u8; 16],
    pub state: PeerSessionState,
    pub transport: Option<Box<dyn PeerTransport>>,
    pub transport_type: Option<TransportType>,
    pub handshake: Option<Handshake>,
    pub role: Role,
    pub last_activity: u64,
}

impl PeerSession {
    pub fn new(rid: u64, nid: [u8; 16], role: Role) -> Self {
        Self {
            rid,
            nid,
            state: PeerSessionState::Disconnected,
            transport: None,
            transport_type: None,
            handshake: Some(Handshake::new()),
            role,
            last_activity: now_ms(),
        }
    }

    pub fn initiate_handshake(&mut self) -> Result<Vec<u8>> {
        let hs = self
            .handshake
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing handshake"))?;
        let s1 = hs.build_s1(HANDSHAKE_VERSION, [0u8; 6], self.rid);
        self.state = PeerSessionState::Handshaking;
        self.last_activity = now_ms();
        Ok(s1)
    }

    pub fn process_handshake_message(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        let hs = self
            .handshake
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing handshake"))?;
        let kind = msg
            .first()
            .copied()
            .ok_or_else(|| anyhow::anyhow!("empty handshake message"))?;

        match kind {
            1 => {
                let _s1 = Handshake::parse_s1(msg)?;
                let s2 = hs.build_s2(HANDSHAKE_VERSION, [0u8; 6]);
                self.state = PeerSessionState::Handshaking;
                self.last_activity = now_ms();
                Ok(s2)
            }
            2 => {
                let _s2 = Handshake::parse_s2(msg)?;
                let s3 = hs.build_s3(HANDSHAKE_VERSION);
                self.state = PeerSessionState::Established;
                self.last_activity = now_ms();
                Ok(s3)
            }
            3 => {
                let _s3 = Handshake::parse_s3(msg)?;
                self.state = PeerSessionState::Established;
                self.last_activity = now_ms();
                Ok(Vec::new())
            }
            _ => Err(anyhow::anyhow!("unknown handshake kind {}", kind)),
        }
    }

    pub async fn send_encrypted(&mut self, data: &[u8]) -> Result<()> {
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing transport"))?;
        transport.send_encrypted(data).await?;
        self.last_activity = now_ms();
        Ok(())
    }

    pub async fn receive_encrypted(&mut self) -> Result<Vec<u8>> {
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing transport"))?;
        let result = transport.receive_encrypted().await?;
        self.last_activity = now_ms();
        Ok(result)
    }

    pub fn set_transport(&mut self, transport: Box<dyn PeerTransport>) {
        self.transport = Some(transport);
    }
}

pub struct PeerManager {
    sessions: HashMap<u64, PeerSession>,
    next_rid: u64,
}

impl PeerManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            next_rid: 1,
        }
    }

    pub fn add_peer(&mut self, rid: u64, nid: [u8; 16], role: Role) -> Option<PeerSession> {
        let session = PeerSession::new(rid, nid, role);
        self.next_rid = self.next_rid.wrapping_add(1);
        self.sessions.insert(rid, session)
    }

    pub fn get_session(&self, rid: u64) -> Option<&PeerSession> {
        self.sessions.get(&rid)
    }

    pub fn get_session_mut(&mut self, rid: u64) -> Option<&mut PeerSession> {
        self.sessions.get_mut(&rid)
    }

    pub fn remove_peer(&mut self, rid: u64) -> Option<PeerSession> {
        self.sessions.remove(&rid)
    }

    pub fn list_peers(&self) -> Vec<u64> {
        let mut rids: Vec<u64> = self.sessions.keys().copied().collect();
        rids.sort();
        rids
    }

    pub async fn try_connect_peer(
        &mut self,
        rid: u64,
        nid: [u8; 16],
        addr: String,
        role: Role,
    ) -> Result<(TransportType, PeerSessionState)> {
        let socket_addr: SocketAddr = addr.parse()?;

        let mut chosen: Option<(TransportType, Box<dyn PeerTransport>)> = None;

        if let Ok(channel) = udp_direct_connect(socket_addr, rid, 0, 0, 0).await {
            let mut ch = channel;
            ch.enable_encryption([0x42u8; 32]);
            chosen = Some((TransportType::EnetUdp, Box::new(ch)));
        }

        if chosen.is_none() {
            if let Ok(channel) = tcp_direct_connect(socket_addr, rid, 0, 0).await {
                let mut ch = channel;
                ch.enable_encryption([0x42u8; 32]);
                chosen = Some((TransportType::DirectTcp, Box::new(ch)));
            }
        }

        if chosen.is_none() {
            let ticket = Ticket::generate();
            if relay_handshake(&addr, &ticket, Duration::from_secs(5))
                .await
                .is_ok()
            {
                if let Ok(channel) = TcpChannel::connect(&addr, ChannelConfig::default()).await {
                    let mut ch = channel;
                    ch.enable_encryption([0x42u8; 32]);
                    chosen = Some((TransportType::Relay, Box::new(ch)));
                }
            }
        }

        let (transport_type, channel) =
            chosen.ok_or_else(|| anyhow::anyhow!("all transports failed for {}", addr))?;

        let session = self
            .get_session_mut(rid)
            .ok_or_else(|| anyhow::anyhow!("peer {} not found", rid))?;
        session.set_transport(channel);
        session.transport_type = Some(transport_type);

        let s1 = session.initiate_handshake()?;
        session.send_encrypted(&s1).await?;
        let s2 = session.receive_encrypted().await?;
        let s3 = session.process_handshake_message(&s2)?;
        session.send_encrypted(&s3).await?;
        session.state = PeerSessionState::Established;
        session.last_activity = now_ms();

        Ok((transport_type, session.state.clone()))
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{ChannelConfig, EnetChannel, TcpChannel};
    use tokio::net::UdpSocket;

    #[test]
    fn test_peer_session_new() {
        let session = PeerSession::new(42, [0u8; 16], Role::Initiator);
        assert_eq!(session.rid, 42);
        assert_eq!(session.state, PeerSessionState::Disconnected);
        assert!(session.transport.is_none());
        assert!(session.handshake.is_some());
    }

    #[test]
    fn test_peer_session_new_with_transport() {
        let session = PeerSession::new(42, [0u8; 16], Role::Initiator);
        assert_eq!(session.rid, 42);
        assert_eq!(session.state, PeerSessionState::Disconnected);
        assert!(session.transport.is_none());
        assert!(session.handshake.is_some());
    }

    #[test]
    fn test_peer_handshake_s1_s2_s3() {
        let mut initiator = PeerSession::new(1, [1u8; 16], Role::Initiator);
        let mut responder = PeerSession::new(2, [2u8; 16], Role::Responder);

        assert_eq!(initiator.state, PeerSessionState::Disconnected);
        assert_eq!(responder.state, PeerSessionState::Disconnected);

        let s1 = initiator.initiate_handshake().unwrap();
        assert_eq!(initiator.state, PeerSessionState::Handshaking);
        assert_eq!(s1[0], 1);

        let s2 = responder.process_handshake_message(&s1).unwrap();
        assert!(!s2.is_empty());
        assert_eq!(s2[0], 2);
        assert_eq!(responder.state, PeerSessionState::Handshaking);

        let s3 = initiator.process_handshake_message(&s2).unwrap();
        assert!(!s3.is_empty());
        assert_eq!(s3[0], 3);
        assert_eq!(initiator.state, PeerSessionState::Established);

        let response = responder.process_handshake_message(&s3).unwrap();
        assert_eq!(response.len(), 0);
        assert_eq!(responder.state, PeerSessionState::Established);
    }

    #[tokio::test]
    async fn test_peer_encrypted_roundtrip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        let mut initiator = PeerSession::new(1, [1u8; 16], Role::Initiator);
        let mut responder = PeerSession::new(2, [2u8; 16], Role::Responder);

        let s1 = initiator.initiate_handshake().unwrap();
        let s2 = responder.process_handshake_message(&s1).unwrap();
        let s3 = initiator.process_handshake_message(&s2).unwrap();
        let _ = responder.process_handshake_message(&s3).unwrap();

        assert_eq!(initiator.state, PeerSessionState::Established);
        assert_eq!(responder.state, PeerSessionState::Established);

        let config = ChannelConfig::default();
        let mut client_ch = TcpChannel::from_stream(client_stream, config.clone());
        let mut server_ch = TcpChannel::from_stream(server_stream, config);
        client_ch.enable_encryption([0x42u8; 32]);
        server_ch.enable_encryption([0x42u8; 32]);
        initiator.transport = Some(Box::new(client_ch));
        responder.transport = Some(Box::new(server_ch));

        let msg = b"hello peer";
        initiator.send_encrypted(msg).await.unwrap();
        let received = responder.receive_encrypted().await.unwrap();
        assert_eq!(received, msg);

        let reply = b"ack";
        responder.send_encrypted(reply).await.unwrap();
        let received_back = initiator.receive_encrypted().await.unwrap();
        assert_eq!(received_back, reply);
    }

    #[tokio::test]
    async fn test_peer_encrypted_roundtrip_with_enet() {
        let mut initiator = PeerSession::new(1, [1u8; 16], Role::Initiator);
        let mut responder = PeerSession::new(2, [2u8; 16], Role::Responder);

        let s1 = initiator.initiate_handshake().unwrap();
        let s2 = responder.process_handshake_message(&s1).unwrap();
        let s3 = initiator.process_handshake_message(&s2).unwrap();
        let _ = responder.process_handshake_message(&s3).unwrap();

        assert_eq!(initiator.state, PeerSessionState::Established);
        assert_eq!(responder.state, PeerSessionState::Established);

        let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = socket_b.local_addr().unwrap();
        let addr_a = socket_a.local_addr().unwrap();
        socket_a.connect(addr_b).await.unwrap();
        socket_b.connect(addr_a).await.unwrap();

        let config = ChannelConfig::default();
        let mut client_ch = EnetChannel::from_socket(socket_a, config.clone())
            .await
            .unwrap();
        let mut server_ch = EnetChannel::from_socket(socket_b, config).await.unwrap();
        client_ch.enable_encryption([0x42u8; 32]);
        server_ch.enable_encryption([0x42u8; 32]);

        initiator.set_transport(Box::new(client_ch));
        responder.set_transport(Box::new(server_ch));

        let msg = b"hello enet";
        initiator.send_encrypted(msg).await.unwrap();
        let received = responder.receive_encrypted().await.unwrap();
        assert_eq!(received, msg);

        let reply = b"ack enet";
        responder.send_encrypted(reply).await.unwrap();
        let received_back = initiator.receive_encrypted().await.unwrap();
        assert_eq!(received_back, reply);
    }

    #[test]
    fn test_peer_manager_add_remove() {
        let mut mgr = PeerManager::new();
        assert_eq!(mgr.list_peers(), Vec::<u64>::new());

        mgr.add_peer(1, [1u8; 16], Role::Initiator);
        mgr.add_peer(2, [2u8; 16], Role::Responder);
        let mut peers = mgr.list_peers();
        assert_eq!(peers, vec![1, 2]);

        assert!(mgr.get_session(1).is_some());
        assert!(mgr.get_session_mut(2).is_some());
        assert!(mgr.get_session(3).is_none());

        mgr.remove_peer(1);
        assert!(mgr.get_session(1).is_none());
        assert!(mgr.get_session(2).is_some());
        assert_eq!(mgr.list_peers(), vec![2]);
    }

    #[test]
    fn test_peer_duplicate_rid() {
        let mut mgr = PeerManager::new();
        mgr.add_peer(1, [1u8; 16], Role::Initiator);
        let replaced = mgr.add_peer(1, [2u8; 16], Role::Responder);
        assert!(replaced.is_some());
        assert_eq!(mgr.list_peers(), vec![1]);
        assert_eq!(mgr.get_session(1).unwrap().role, Role::Responder);
    }

    #[tokio::test]
    async fn test_peer_manager_set_transport() {
        let mut mgr = PeerManager::new();
        mgr.add_peer(1, [1u8; 16], Role::Initiator);
        mgr.add_peer(2, [2u8; 16], Role::Responder);

        let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = ChannelConfig::default();
        let ch_a = EnetChannel::from_socket(socket_a, config.clone())
            .await
            .unwrap();
        let ch_b = EnetChannel::from_socket(socket_b, config).await.unwrap();

        let session_a = mgr.get_session_mut(1).unwrap();
        session_a.set_transport(Box::new(ch_a));
        let session_b = mgr.get_session_mut(2).unwrap();
        session_b.set_transport(Box::new(ch_b));

        assert!(mgr.get_session(1).unwrap().transport.is_some());
        assert!(mgr.get_session(2).unwrap().transport.is_some());
    }
}
