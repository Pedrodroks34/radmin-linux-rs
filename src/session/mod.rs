pub mod control;
pub mod control_handshake;
pub mod handshake;

pub use control::{
    ControlConnection, ControlConnectionState, ControlSessionError, ControlStats,
    DEFAULT_CONTROL_TIMEOUT, RADMIN_CONTROL_PORT,
};
#[cfg(any(test, feature = "srp-test-emulator"))]
pub use control_handshake::{ControlServerSession, ControlServerState};

pub use control_handshake::{
    decode_identity, decode_items, encode_identity, encode_identity_le, encode_item, find_item,
    get_srp_prime_n, srp_k, ControlClientNegotiator, ControlClientState, ControlHandshakeError,
    ControlItem, ControlStepOutput, CONTROL_SESSION_KEY_SIZE, RADMIN_SRP1536_MODULUS_LEN,
    RADMIN_SRP1536_PRIME_HEX, RADMIN_SRP_DIGEST_LEN, RADMIN_SRP_GENERATOR,
    RADMIN_SRP_KDF_KEY_LEN, SHELPER_PROTOCOL_VERSION, TAG_GENERATOR, TAG_IDENTITY, TAG_MODULUS,
    TAG_PROOF, TAG_PUBLIC_EPHEMERAL, TAG_SALT, TAG_STEP,
    ControlClientState::Established as ControlEstablished,
};
pub use handshake::{
    HandshakeError, HandshakeNegotiator, HandshakeStage, HandshakeStepOutput, RSessionServer,
    DEFAULT_RSA_PUBLIC_EXPONENT, HANDSHAKE_MAGIC, RSESSION_AES256_KEY_SIZE,
    RSESSION_CLIENT_HEADER_SIZE, RSESSION_KEY_MATERIAL_SIZE, RSESSION_PLAINTEXT_SIZE,
    RSESSION_RSA_BLOCK_SIZE, RSESSION_SERVER_TOKEN_SIZE, SHELPER_NETWORK_PROTOCOL_VERSION,
};

use crate::protocol::{AuthSessionId, RosNodeAddress};
use crate::transport::{ChannelConfig, TcpChannel};
use crate::Result;
use openssl::bn::BigNum;
use openssl::pkey::Public;
use openssl::rsa::Rsa;
use std::time::{Duration, Instant, SystemTime};
use thiserror::Error;
use tracing::{debug, info, warn};

pub const RADMIN_DEFAULT_PORT: u16 = 17301;
pub const RADMIN_RELAY_PORT: u16 = 17351;
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const INITIAL_MAGIC: [u8; 4] = HANDSHAKE_MAGIC;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("session permanently closed (Closed); cannot be reused")]
    SessionClosed,
    #[error("invalid operation in current session state: {state:?}")]
    InvalidState { state: SessionState },
    #[error("session is not active and authenticated (current state: {state:?})")]
    SessionNotActive { state: SessionState },
    #[error("cryptographic channel is not installed in the session")]
    EncryptionNotInstalled,
    #[error("server RSA-2048 public key not configured for RSession handshake")]
    MissingServerPublicKey,
    #[error("timeout waiting for server handshake response")]
    HandshakeTimeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Disconnected,
    Connecting,
    ConnectedUnencrypted,
    Handshaking,
    KeyExchange,
    SessionActive,
    Reconnecting,
    Failed(String),
    Closed,
}

#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub keepalives_sent: u64,
    pub last_activity: Option<Instant>,
}

#[derive(Debug)]
pub struct Session {
    pub session_id: Option<AuthSessionId>,
    pub state: SessionState,
    pub nodes: Vec<RosNodeAddress>,
    pub connected_since: Option<SystemTime>,
    pub stats: SessionStats,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            session_id: None,
            state: SessionState::Disconnected,
            nodes: Vec::new(),
            connected_since: None,
            stats: SessionStats::default(),
        }
    }
}

pub struct SessionManager {
    session: Session,
    channel: Option<TcpChannel>,
    negotiator: Option<HandshakeNegotiator>,
    server_public_key: Option<Rsa<Public>>,
    client_params: [u32; 3],
    server_token: Option<u32>,
    server_addr: Option<String>,
    handshake_timeout: Duration,
    connect_retries: u32,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            session: Session::default(),
            channel: None,
            negotiator: None,
            server_public_key: None,
            client_params: [0, 0, 0],
            server_token: None,
            server_addr: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            connect_retries: 3,
        }
    }

    pub fn with_server_public_key(
        client_params: [u32; 3],
        server_public_key: Rsa<Public>,
    ) -> Result<Self> {
        let mut mgr = Self::new();
        mgr.set_client_params(client_params);
        mgr.set_server_public_key(server_public_key)?;
        Ok(mgr)
    }

    pub fn set_server_public_key_components(
        &mut self,
        modulus: &[u8],
        exponent: &[u8],
    ) -> Result<()> {
        if modulus.is_empty() || exponent.is_empty() {
            return Err(
                HandshakeError::InvalidRsaKey("empty RSA modulus or exponent".to_string()).into(),
            );
        }
        let n = BigNum::from_slice(modulus).map_err(|e| {
            HandshakeError::InvalidRsaKey(format!("BN_bin2bn(modulus) falhou: {e}"))
        })?;
        let e = BigNum::from_slice(exponent).map_err(|e| {
            HandshakeError::InvalidRsaKey(format!("BN_bin2bn(exponent) falhou: {e}"))
        })?;
        let pub_key = Rsa::from_public_components(n, e).map_err(|err| {
            HandshakeError::InvalidRsaKey(format!("Rsa::from_public_components falhou: {err}"))
        })?;
        self.set_server_public_key(pub_key)
    }

    pub fn set_server_public_key(&mut self, pub_key: Rsa<Public>) -> Result<()> {
        if pub_key.size() as usize != RSESSION_RSA_BLOCK_SIZE {
            return Err(HandshakeError::InvalidRsaKey(format!(
                "invalid RSA key size: {} bytes (expected {} bytes)",
                pub_key.size(),
                RSESSION_RSA_BLOCK_SIZE
            ))
            .into());
        }
        self.server_public_key = Some(pub_key);
        Ok(())
    }

    pub fn set_client_params(&mut self, client_params: [u32; 3]) {
        self.client_params = client_params;
    }

    pub fn set_handshake_timeout(&mut self, timeout: Duration) {
        self.handshake_timeout = timeout;
    }

    pub fn set_connect_retries(&mut self, retries: u32) {
        self.connect_retries = retries.max(1);
    }

    pub fn state(&self) -> SessionState {
        self.session.state.clone()
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn stats(&self) -> &SessionStats {
        &self.session.stats
    }

    pub fn server_token(&self) -> Option<u32> {
        self.server_token
    }

    pub fn is_active(&self) -> bool {
        self.session.state == SessionState::SessionActive && self.is_encrypted()
    }

    pub fn is_encrypted(&self) -> bool {
        self.channel.as_ref().is_some_and(|ch| ch.is_encrypted())
    }

    pub async fn connect_tcp(&mut self, addr: &str) -> Result<()> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }

        self.cleanup_resources().await;

        self.server_addr = Some(addr.to_string());
        self.session.state = SessionState::Connecting;
        info!("Starting session TCP connection to {}", addr);

        let config = ChannelConfig {
            connect_timeout: self.handshake_timeout,
            keepalive_interval: KEEPALIVE_INTERVAL,
            ..ChannelConfig::default()
        };

        let channel = match TcpChannel::connect_with_retry(
            addr,
            config,
            self.connect_retries,
            Duration::from_millis(200),
        )
        .await
        {
            Ok(ch) => ch,
            Err(e) => {
                let err_msg = format!("TCP connection failure to {addr}: {e}");
                return Err(self.fail_session(err_msg).await);
            }
        };

        self.channel = Some(channel);
        self.session.state = SessionState::ConnectedUnencrypted;
        Ok(())
    }

    pub async fn connect(&mut self, addr: &str, username: String, password: String) -> Result<()> {
        self.connect_tcp(addr).await?;
        self.perform_handshake().await?;
        self.perform_control_handshake(username, password).await
    }

    pub async fn perform_handshake(&mut self) -> Result<()> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }

        if self.session.state != SessionState::ConnectedUnencrypted {
            let current = self.session.state.clone();
            let err_msg = format!(
                "perform_handshake requires state ConnectedUnencrypted, found {current:?}"
            );
            return Err(self.fail_session(err_msg).await);
        }

        let server_pub_key = match self.server_public_key.as_ref() {
            Some(pk) => {
                let n = pk.n().to_owned().map_err(|e| anyhow::anyhow!(e))?;
                let e = pk.e().to_owned().map_err(|e| anyhow::anyhow!(e))?;
                Rsa::from_public_components(n, e).map_err(|e| anyhow::anyhow!(e))?
            }
            None => {
                return Err(self
                    .fail_session(SessionError::MissingServerPublicKey.to_string())
                    .await);
            }
        };

        let mut negotiator =
            match HandshakeNegotiator::with_server_public_key(self.client_params, server_pub_key) {
                Ok(neg) => neg,
                Err(e) => {
                    return Err(self
                        .fail_session(format!("Failed to initialize RSession: {e}"))
                        .await);
                }
            };

        self.session.state = SessionState::Handshaking;
        let step1 = match negotiator.get_next_buffer(None) {
            Ok(step) => step,
            Err(e) => {
                return Err(self
                    .fail_session(format!("Handshake State 0 failure: {e}"))
                    .await);
            }
        };

        let rsa_block = match step1.output {
            Some(pkt) if pkt.len() == RSESSION_RSA_BLOCK_SIZE && !step1.is_complete => pkt,
            _ => {
                return Err(self
                    .fail_session("State 0 did not produce a 256-byte RSA block".to_string())
                    .await);
            }
        };

        {
            let channel = match self.channel.as_mut() {
                Some(ch) => ch,
                None => {
                    return Err(self.fail_session("TCP channel missing during handshake").await);
                }
            };

            if let Err(e) = channel.send(rsa_block.clone()).await {
                return Err(self
                    .fail_session(format!("Failed to send 256-byte RSA block: {e}"))
                    .await);
            }
        }
        self.session.stats.tx_bytes += (4 + rsa_block.len()) as u64;
        self.session.stats.tx_packets += 1;

        self.session.state = SessionState::KeyExchange;
        let timeout_duration = self.handshake_timeout;

        let response_frame = {
            let channel = match self.channel.as_mut() {
                Some(ch) => ch,
                None => {
                    return Err(self
                        .fail_session("TCP channel missing during key exchange")
                        .await);
                }
            };

            match tokio::time::timeout(timeout_duration, channel.receive()).await {
                Ok(Ok(frame)) => frame,
                Ok(Err(e)) => {
                    return Err(self
                        .fail_session(format!(
                            "Connection closed or invalid while waiting for server token: {e}"
                        ))
                        .await);
                }
                Err(_) => {
                    return Err(self
                        .fail_session(SessionError::HandshakeTimeout.to_string())
                        .await);
                }
            }
        };

        self.session.stats.rx_bytes += (4 + response_frame.payload.len()) as u64;
        self.session.stats.rx_packets += 1;

        let step2 = match negotiator.get_next_buffer(Some(&response_frame.payload)) {
            Ok(step) => step,
            Err(e) => {
                return Err(self
                    .fail_session(format!("Invalid server response in State 2: {e}"))
                    .await);
            }
        };

        if !step2.is_complete || !negotiator.is_established() {
            return Err(self
                .fail_session("RSession handshake incomplete after State 2".to_string())
                .await);
        }

        let server_token = match negotiator.get_server_token() {
            Ok(tok) => tok,
            Err(e) => {
                return Err(self
                    .fail_session(format!("Server token unavailable: {e}"))
                    .await);
            }
        };

        let cipher = match negotiator.create_cipher() {
            Ok(c) => c,
            Err(e) => {
                return Err(self
                    .fail_session(format!("Session key material unavailable: {e}"))
                    .await);
            }
        };

        {
            let channel = match self.channel.as_mut() {
                Some(ch) => ch,
                None => {
                    return Err(self
                        .fail_session("TCP channel missing when installing AES-256 key")
                        .await);
                }
            };
            channel.enable_cipher(cipher);
            if !channel.is_encrypted() {
                return Err(self
                    .fail_session(SessionError::EncryptionNotInstalled.to_string())
                    .await);
            }
        }

        self.server_token = Some(server_token);
        self.negotiator = Some(negotiator);
        self.session.state = SessionState::SessionActive;
        self.session.connected_since = Some(SystemTime::now());
        self.session.stats.last_activity = Some(Instant::now());

        info!(
            "RSession established and AES-256-CBC channel activated (token: 0x{:08x})",
            server_token
        );
        Ok(())
    }

    /// Perform the control channel handshake (SRP-6a) after RSession handshake.
    /// Uses the existing encrypted channel to authenticate with the relay server.
    pub async fn perform_control_handshake(
        &mut self,
        username: String,
        password: String,
    ) -> Result<()> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }

        if self.session.state != SessionState::SessionActive {
            return Err(SessionError::SessionNotActive {
                state: self.session.state.clone(),
            }
            .into());
        }

        if !self.is_encrypted() {
            return Err(SessionError::EncryptionNotInstalled.into());
        }

        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("TCP channel missing during control handshake"))?;

        // Create control client negotiator with username/password
        let mut negotiator = ControlClientNegotiator::new(username, password);

        // Step 1: Version exchange
        self.session.state = SessionState::Handshaking; // Reuse Handshaking state for control handshake
        let version_pkt = ControlClientNegotiator::create_version_packet();
        debug!("Sending protocol version packet ({})...", SHELPER_PROTOCOL_VERSION);

        channel
            .send_secure(&version_pkt)
            .await
            .map_err(|e| anyhow::anyhow!("Version send failed: {}", e))?;

        let version_frame = tokio::time::timeout(self.handshake_timeout, channel.receive_secure())
            .await
            .map_err(|_| anyhow::anyhow!("Timeout waiting for version response"))?
            .map_err(|e| anyhow::anyhow!("Version receive failed: {}", e))?;

        negotiator.process_version_response(&version_frame)?;

        // Step 2: SRP-6a handshake (Steps 1-6)
        // Step 1 -> Send identity (username)
        let step1_out = negotiator.step(None)?;
        if let Some(buf) = step1_out.buffer_to_send {
            channel.send_secure(&buf).await?;
        }

        // Step 2 -> Receive server params (salt, N, g)
        let step2_frame = tokio::time::timeout(self.handshake_timeout, channel.receive_secure())
            .await
            .map_err(|_| anyhow::anyhow!("Timeout waiting for server parameters"))?
            .map_err(|e| anyhow::anyhow!("Step 2 receive failed: {}", e))?;

        let step3_out = negotiator.step(Some(&step2_frame))?;
        if let Some(buf) = step3_out.buffer_to_send {
            channel.send_secure(&buf).await?;
        }

        // Step 3 -> Receive server ephemeral (B)
        let step4_frame = tokio::time::timeout(self.handshake_timeout, channel.receive_secure())
            .await
            .map_err(|_| anyhow::anyhow!("Timeout waiting for server ephemeral"))?
            .map_err(|e| anyhow::anyhow!("Step 4 receive failed: {}", e))?;

        let step5_out = negotiator.step(Some(&step4_frame))?;
        if let Some(buf) = step5_out.buffer_to_send {
            channel.send_secure(&buf).await?;
        }

        // Step 4 -> Receive server proof (M2)
        let step6_frame = tokio::time::timeout(self.handshake_timeout, channel.receive_secure())
            .await
            .map_err(|_| anyhow::anyhow!("Timeout waiting for server proof"))?
            .map_err(|e| anyhow::anyhow!("Step 6 receive failed: {}", e))?;

        let step6_out = negotiator.step(Some(&step6_frame))?;

        if !step6_out.is_complete || !negotiator.is_established() {
            return Err(anyhow::anyhow!("Control handshake incomplete after Step 6"));
        }

        // Install the control session cipher
        let cipher_state = negotiator.create_cipher_state()?;
        channel.enable_cipher(cipher_state);

        self.session.state = SessionState::SessionActive;
        self.session.stats.last_activity = Some(Instant::now());

        info!("Control handshake (SRP-6a) established successfully!");
        Ok(())
    }

    pub async fn activate_from_negotiator(
        &mut self,
        negotiator: HandshakeNegotiator,
    ) -> Result<()> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }

        if !negotiator.is_established() {
            return Err(self
                .fail_session(
                    "Attempt to activate session without completed RSession handshake or key material"
                        .to_string(),
                )
                .await);
        }

        let token = match negotiator.get_server_token() {
            Ok(t) => t,
            Err(e) => {
                return Err(self
                    .fail_session(format!("Token ausente no negociador: {e}"))
                    .await);
            }
        };

        let cipher = match negotiator.create_cipher() {
            Ok(c) => c,
            Err(e) => {
                return Err(self
                    .fail_session(format!("Key missing from negotiator: {e}"))
                    .await);
            }
        };

        let channel = match self.channel.as_mut() {
            Some(ch) => ch,
            None => {
                return Err(self
                    .fail_session("TCP channel missing when activating session".to_string())
                    .await);
            }
        };

        channel.enable_cipher(cipher);
        self.server_token = Some(token);
        self.negotiator = Some(negotiator);
        self.session.state = SessionState::SessionActive;
        self.session.connected_since = Some(SystemTime::now());
        self.session.stats.last_activity = Some(Instant::now());
        Ok(())
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }
        if self.session.state != SessionState::SessionActive {
            return Err(SessionError::SessionNotActive {
                state: self.session.state.clone(),
            }
            .into());
        }

        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Session disconnected"))?;

        if !channel.is_encrypted() {
            return Err(SessionError::EncryptionNotInstalled.into());
        }

        if let Err(e) = channel.send_secure(data).await {
            warn!("Error sending encrypted session data: {}", e);
            return Err(self
                .fail_session(format!("Secure channel send failure: {e}"))
                .await);
        }

        self.session.stats.tx_bytes += data.len() as u64;
        self.session.stats.tx_packets += 1;
        self.session.stats.last_activity = Some(Instant::now());
        Ok(())
    }

    pub async fn receive_data(&mut self) -> Result<Vec<u8>> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }
        if self.session.state != SessionState::SessionActive {
            return Err(SessionError::SessionNotActive {
                state: self.session.state.clone(),
            }
            .into());
        }

        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Session disconnected"))?;

        if !channel.is_encrypted() {
            return Err(SessionError::EncryptionNotInstalled.into());
        }

        let data = match channel.receive_secure().await {
            Ok(pt) => pt,
            Err(e) => {
                warn!("Error receiving/decrypting session data: {}", e);
                return Err(self
                    .fail_session(format!("Secure channel receive/decrypt failure: {e}"))
                    .await);
            }
        };

        self.session.stats.rx_bytes += data.len() as u64;
        self.session.stats.rx_packets += 1;
        self.session.stats.last_activity = Some(Instant::now());
        Ok(data)
    }

    pub async fn disconnect(&mut self) -> Result<()> {
        if self.session.state == SessionState::Closed {
            return Err(SessionError::SessionClosed.into());
        }
        self.cleanup_resources().await;
        self.session.state = SessionState::Disconnected;
        info!("Session disconnected and cryptographic state cleared");
        Ok(())
    }

    pub async fn close(&mut self) -> Result<()> {
        self.cleanup_resources().await;
        self.session.state = SessionState::Closed;
        info!("Session permanently closed (Closed)");
        Ok(())
    }

    async fn cleanup_resources(&mut self) {
        if let Some(mut negotiator) = self.negotiator.take() {
            negotiator.clear();
        }
        if let Some(mut channel) = self.channel.take() {
            channel.clear_cipher();
            let _ = channel.close().await;
        }
        self.server_token = None;
        self.session.connected_since = None;
    }

    async fn fail_session(&mut self, reason: impl Into<String>) -> anyhow::Error {
        let reason = reason.into();
        self.cleanup_resources().await;
        self.session.state = SessionState::Failed(reason.clone());
        anyhow::anyhow!(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TcpChannelListener;

    fn generate_server_keypair() -> (Rsa<openssl::pkey::Private>, Rsa<Public>) {
        let priv_key = Rsa::generate(2048).unwrap();
        let n = priv_key.n().to_owned().unwrap();
        let e = priv_key.e().to_owned().unwrap();
        let pub_key = Rsa::from_public_components(n, e).unwrap();
        (priv_key, pub_key)
    }

    #[tokio::test]
    async fn test_session_full_handshake_and_encrypted_data_exchange() {
        let (server_priv, server_pub) = generate_server_keypair();
        let expected_params = [0x01020304, 0x05060708, 0x090a0b0c];
        let expected_token = 0xCAFEBABE_u32;

        let mut session =
            SessionManager::with_server_public_key(expected_params, server_pub).unwrap();
        assert_eq!(session.state(), SessionState::Disconnected);
        assert!(!session.is_active());

        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut server_ch = listener.accept().await.unwrap();
            let mut rsession_srv =
                RSessionServer::create_server(expected_token, server_priv).unwrap();

            let frame1 = server_ch.receive().await.unwrap();
            assert_eq!(frame1.payload.len(), RSESSION_RSA_BLOCK_SIZE);

            let srv_step = rsession_srv.get_next_buffer(Some(&frame1.payload)).unwrap();
            assert!(srv_step.is_complete);
            assert_eq!(rsession_srv.get_client_params().unwrap(), expected_params);

            let token_bytes = srv_step.output.unwrap();
            assert_eq!(token_bytes.len(), RSESSION_SERVER_TOKEN_SIZE);
            server_ch.send(token_bytes).await.unwrap();

            let srv_cipher = rsession_srv.create_cipher().unwrap();
            server_ch.enable_cipher(srv_cipher);

            let msg1 = server_ch.receive_secure().await.unwrap();
            assert_eq!(msg1, b"Secure packet #1 C->S");

            let msg2 = server_ch.receive_secure().await.unwrap();
            assert_eq!(msg2, b"Secure packet #2 C->S");

            server_ch
                .send_secure(b"Resposta segura #1 S->C")
                .await
                .unwrap();
            server_ch
                .send_secure(b"Resposta segura #2 S->C")
                .await
                .unwrap();
        });

        session.connect(&addr.to_string()).await.unwrap();
        assert_eq!(session.state(), SessionState::SessionActive);
        assert!(session.is_active());
        assert!(session.is_encrypted());
        assert_eq!(session.server_token(), Some(expected_token));
        assert!(session.session().connected_since.is_some());

        session.send_data(b"Secure packet #1 C->S").await.unwrap();
        session.send_data(b"Secure packet #2 C->S").await.unwrap();

        let reply1 = session.receive_data().await.unwrap();
        assert_eq!(reply1, b"Resposta segura #1 S->C");

        let reply2 = session.receive_data().await.unwrap();
        assert_eq!(reply2, b"Resposta segura #2 S->C");

        server_task.await.unwrap();

        session.close().await.unwrap();
        assert_eq!(session.state(), SessionState::Closed);
        assert!(!session.is_active());
        assert!(!session.is_encrypted());
    }

    #[tokio::test]
    async fn test_tcp_connected_unencrypted_is_not_active_session() {
        let (_server_priv, server_pub) = generate_server_keypair();
        let mut session = SessionManager::with_server_public_key([1, 2, 3], server_pub).unwrap();

        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let _accept_task = tokio::spawn(async move {
            let _srv = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        session.connect_tcp(&addr.to_string()).await.unwrap();
        assert_eq!(session.state(), SessionState::ConnectedUnencrypted);
        assert!(!session.is_active());
        assert!(!session.is_encrypted());

        let send_err = session
            .send_data(b"unauthorized data")
            .await
            .unwrap_err();
        assert!(send_err.to_string().contains("ConnectedUnencrypted"));

        let recv_err = session.receive_data().await.unwrap_err();
        assert!(recv_err.to_string().contains("ConnectedUnencrypted"));
    }

    #[tokio::test]
    async fn test_token_without_key_cannot_activate_session() {
        let (_server_priv, server_pub) = generate_server_keypair();
        let mut session = SessionManager::with_server_public_key([1, 2, 3], server_pub).unwrap();

        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let _accept_task = tokio::spawn(async move {
            let _srv = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        session.connect_tcp(&addr.to_string()).await.unwrap();
        assert_eq!(session.state(), SessionState::ConnectedUnencrypted);

        let unestablished = HandshakeNegotiator::new();
        let err = session
            .activate_from_negotiator(unestablished)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("without completed RSession handshake or key material"));
        assert!(matches!(session.state(), SessionState::Failed(_)));
        assert!(!session.is_active());
    }

    #[tokio::test]
    async fn test_handshake_rejects_invalid_server_token_size_and_closes_channel() {
        let (_server_priv, server_pub) = generate_server_keypair();
        let mut session = SessionManager::with_server_public_key([1, 2, 3], server_pub).unwrap();

        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut server_ch = listener.accept().await.unwrap();
            let frame1 = server_ch.receive().await.unwrap();
            assert_eq!(frame1.payload.len(), RSESSION_RSA_BLOCK_SIZE);

            server_ch.send(vec![0xAA; 12]).await.unwrap();
        });

        let err = session.connect(&addr.to_string()).await.unwrap_err();
        assert!(err.to_string().contains("expected 4 bytes, received 12"));
        assert!(matches!(session.state(), SessionState::Failed(_)));
        assert!(!session.is_active());
        assert!(!session.is_encrypted());
        assert!(session.server_token().is_none());

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_handshake_fails_on_server_disconnect_or_timeout() {
        let (_server_priv, server_pub) = generate_server_keypair();
        let mut session = SessionManager::with_server_public_key([1, 2, 3], server_pub).unwrap();
        session.set_handshake_timeout(Duration::from_millis(150));

        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut server_ch = listener.accept().await.unwrap();
            let _ = server_ch.receive().await.unwrap();
            server_ch.close().await.unwrap();
        });

        let err = session.connect(&addr.to_string()).await.unwrap_err();
        assert!(matches!(session.state(), SessionState::Failed(_)));
        assert!(!session.is_active());
        assert!(err.to_string().contains("waiting for server token"));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_closed_session_cannot_be_reused() {
        let (server_priv, server_pub) = generate_server_keypair();
        let mut session = SessionManager::with_server_public_key([1, 2, 3], server_pub).unwrap();

        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut server_ch = listener.accept().await.unwrap();
            let mut rsession_srv = RSessionServer::create_server(777, server_priv).unwrap();
            let frame1 = server_ch.receive().await.unwrap();
            let srv_step = rsession_srv.get_next_buffer(Some(&frame1.payload)).unwrap();
            server_ch.send(srv_step.output.unwrap()).await.unwrap();
        });

        session.connect(&addr.to_string()).await.unwrap();
        assert_eq!(session.state(), SessionState::SessionActive);
        server_task.await.unwrap();

        session.close().await.unwrap();
        assert_eq!(session.state(), SessionState::Closed);

        assert_eq!(
            session
                .send_data(b"test")
                .await
                .unwrap_err()
                .downcast_ref::<SessionError>(),
            Some(&SessionError::SessionClosed)
        );
        assert_eq!(
            session
                .receive_data()
                .await
                .unwrap_err()
                .downcast_ref::<SessionError>(),
            Some(&SessionError::SessionClosed)
        );
        assert_eq!(
            session
                .connect(&addr.to_string())
                .await
                .unwrap_err()
                .downcast_ref::<SessionError>(),
            Some(&SessionError::SessionClosed)
        );
        assert_eq!(
            session
                .perform_handshake()
                .await
                .unwrap_err()
                .downcast_ref::<SessionError>(),
            Some(&SessionError::SessionClosed)
        );
    }
}
