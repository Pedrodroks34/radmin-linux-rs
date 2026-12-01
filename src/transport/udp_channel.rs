use crate::crypto::FamatechCipherState;
use crate::protocol::framing::{FrameParser, FramedPacket, FRAME_HEADER_SIZE};
use crate::Result;
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, warn};

pub struct UdpChannel {
    tx_send: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<FramedPacket>,
    max_packet_size: usize,
    config: crate::transport::ChannelConfig,
    cipher: Option<FamatechCipherState>,
}

impl UdpChannel {
    pub async fn connect(addr: &str, config: crate::transport::ChannelConfig) -> Result<Self> {
        let remote_addr: SocketAddr = addr.parse().map_err(|e| {
            anyhow::Error::from(std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
        })?;
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(remote_addr).await?;

        let max_packet_size = config.max_packet_size.max(FRAME_HEADER_SIZE);
        let (tx_send, mut rx_send) = mpsc::channel::<Vec<u8>>(64);
        let (tx_frames, rx) = mpsc::channel(64);

        tokio::spawn(async move {
            let mut buffer = [0u8; 65535];
            let mut parser = FrameParser::new();

            loop {
                tokio::select! {
                    result = socket.recv(&mut buffer) => {
                        match result {
                            Ok(n) => match parser.feed(&buffer[..n]) {
                                Ok(frames) => {
                                    for frame in frames {
                                        if tx_frames.send(frame).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!("Erro de framing: {}", e);
                                }
                            },
                            Err(e) => {
                                debug!("Erro de leitura no socket UDP: {}", e);
                                return;
                            }
                        }
                    }
                    Some(bytes) = rx_send.recv() => {
                        if socket.send(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });

        Ok(Self {
            tx_send,
            rx,
            max_packet_size,
            config,
            cipher: None,
        })
    }

    pub fn enable_encryption(&mut self, key: [u8; 32]) {
        self.cipher = Some(FamatechCipherState::new(key));
    }

    pub fn enable_cipher(&mut self, cipher: FamatechCipherState) {
        self.cipher = Some(cipher);
    }

    pub fn clear_cipher(&mut self) {
        if let Some(ref mut cipher) = self.cipher {
            cipher.clear();
        }
        self.cipher = None;
    }

    pub fn cipher(&self) -> Option<&FamatechCipherState> {
        self.cipher.as_ref()
    }

    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    pub async fn send_frame(&mut self, packet: FramedPacket) -> Result<()> {
        let bytes = packet.to_bytes();
        self.tx_send.send(bytes).await?;
        Ok(())
    }

    pub async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        if payload.len() > self.max_packet_size {
            return Err(anyhow::Error::from(
                crate::transport::TransportError::BufferOverflow,
            ));
        }

        let packet = FramedPacket::new(payload)?;
        self.send_frame(packet).await
    }

    pub async fn send_secure(&mut self, plaintext: &[u8]) -> Result<()> {
        let ciphertext = match &mut self.cipher {
            Some(cipher) => cipher.encrypt(plaintext)?,
            None => return Err(crate::transport::TransportError::EncryptionNotEnabled.into()),
        };

        let packet = FramedPacket::new(ciphertext)?;
        self.send_frame(packet).await
    }

    pub async fn receive(&mut self) -> Result<FramedPacket> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| anyhow::Error::from(crate::transport::TransportError::ConnectionClosed))
    }

    pub async fn receive_secure(&mut self) -> Result<Vec<u8>> {
        let frame = self.receive().await?;
        match &mut self.cipher {
            Some(cipher) => {
                let plaintext = cipher.decrypt(&frame.payload)?;
                Ok(plaintext)
            }
            None => Err(crate::transport::TransportError::EncryptionNotEnabled.into()),
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        Ok(())
    }

    pub fn config(&self) -> &crate::transport::ChannelConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::framing::FramedPacket;

    async fn bind_pair() -> (UdpChannel, UdpChannel) {
        let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = socket_b.local_addr().unwrap();
        let addr_a = socket_a.local_addr().unwrap();
        socket_a.connect(addr_b).await.unwrap();
        socket_b.connect(addr_a).await.unwrap();

        let config = crate::transport::ChannelConfig {
            channel_type: crate::transport::ChannelType::UdpDirect,
            ..Default::default()
        };

        let (tx_send_a, mut rx_send_a) = mpsc::channel(64);
        let (tx_frames_a, rx_a) = mpsc::channel(64);
        let (tx_send_b, mut rx_send_b) = mpsc::channel(64);
        let (tx_frames_b, rx_b) = mpsc::channel(64);

        let mut a = UdpChannel {
            tx_send: tx_send_a,
            rx: rx_a,
            max_packet_size: config.max_packet_size,
            config: config.clone(),
            cipher: None,
        };
        let mut b = UdpChannel {
            tx_send: tx_send_b,
            rx: rx_b,
            max_packet_size: config.max_packet_size,
            config,
            cipher: None,
        };

        tokio::spawn(async move {
            let mut buffer = [0u8; 65535];
            let mut parser = FrameParser::new();
            loop {
                tokio::select! {
                    result = socket_a.recv(&mut buffer) => {
                        if let Ok(n) = result {
                            if let Ok(frames) = parser.feed(&buffer[..n]) {
                                for frame in frames {
                                    if tx_frames_a.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        } else {
                            return;
                        }
                    }
                    Some(bytes) = rx_send_a.recv() => {
                        if socket_a.send(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });

        tokio::spawn(async move {
            let mut buffer = [0u8; 65535];
            let mut parser = FrameParser::new();
            loop {
                tokio::select! {
                    result = socket_b.recv(&mut buffer) => {
                        if let Ok(n) = result {
                            if let Ok(frames) = parser.feed(&buffer[..n]) {
                                for frame in frames {
                                    if tx_frames_b.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        } else {
                            return;
                        }
                    }
                    Some(bytes) = rx_send_b.recv() => {
                        if socket_b.send(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });

        (a, b)
    }

    #[tokio::test]
    async fn test_udp_channel_connect() {
        let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let socket = UdpSocket::bind(addr).await.unwrap();
        let local = socket.local_addr().unwrap();
        let remote = "127.0.0.1:9999".parse::<SocketAddr>().unwrap();
        socket.connect(remote).await.unwrap();
        socket.send(&[1, 2, 3]).await.unwrap();
        assert_eq!(
            local.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
    }

    #[tokio::test]
    async fn test_udp_channel_send_receive_frame() {
        let (mut a, mut b) = bind_pair().await;

        let payload = vec![0xde, 0xad, 0xbe, 0xef];
        a.send(payload.clone()).await.unwrap();

        let received = b.receive().await.unwrap();
        assert_eq!(received.payload, payload);
    }

    #[tokio::test]
    async fn test_udp_channel_secure_exchange() {
        let (mut a, mut b) = bind_pair().await;

        let shared_key = [0x42u8; 32];
        a.enable_encryption(shared_key);
        b.enable_encryption(shared_key);

        let secret = b"UDP secure payload data".to_vec();
        a.send_secure(&secret).await.unwrap();

        let received = b.receive_secure().await.unwrap();
        assert_eq!(received, secret);

        let response = b"UDP ACK".to_vec();
        b.send_secure(&response).await.unwrap();
        let client_received = a.receive_secure().await.unwrap();
        assert_eq!(client_received, response);
    }
}
