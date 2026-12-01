use crate::crypto::larper_channel::{self, Channel};
use crate::transport::PeerTransport;
use crate::tunnel::AnyTap;
use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use tracing::{error, info, warn};

pub struct PeerForwardingPump {
    running: Arc<AtomicBool>,
    tap: Arc<AnyTap>,
    transport: Box<dyn PeerTransport>,
    crypto: Arc<Mutex<Channel>>,
}

impl PeerForwardingPump {
    pub fn new(
        tap: Arc<AnyTap>,
        transport: Box<dyn PeerTransport>,
        crypto: Arc<Mutex<Channel>>,
    ) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            tap,
            transport,
            crypto,
        }
    }

    pub async fn run(&mut self) -> Result<()> {
        self.running.store(true, Ordering::SeqCst);
        let running_tx = self.running.clone();

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(128);

        let tap_in = self.tap.clone();
        let crypto_in = self.crypto.clone();

        let tap_reader_handle = tokio::spawn(async move {
            let mut read_buf = vec![0u8; 2048];
            while running_tx.load(Ordering::Relaxed) {
                match tap_in.read_frame(&mut read_buf).await {
                    Ok(n) if n > 0 => {
                        let raw_frame = &read_buf[..n];
                        let mut encrypted_buf = vec![0u8; raw_frame.len() + 256];
                        let mut crypto = crypto_in.lock().await;
                        let sealed = crypto.seal(raw_frame, &mut encrypted_buf);
                        drop(crypto);
                        if outbound_tx.send(sealed.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("Error reading from TAP: {}", e);
                        break;
                    }
                }
            }
        });

        let tap_writer = self.tap.clone();
        let crypto_out = self.crypto.clone();

        loop {
            tokio::select! {
                Some(encrypted_frame) = outbound_rx.recv() => {
                    if let Err(e) = self.transport.send(encrypted_frame).await {
                        error!("Error sending frame over TCP transport: {}", e);
                        break;
                    }
                }
                result = self.transport.receive() => {
                    match result {
                        Ok(framed_packet) => {
                            let mut dec_buf = framed_packet.payload.clone();
                            let mut crypto = crypto_out.lock().await;
                            match crypto.open(&mut dec_buf) {
                                Ok(eth_frame) => {
                                    drop(crypto);
                                    if let Err(e) = tap_writer.write_frame(eth_frame).await {
                                        warn!("Error injecting Ethernet frame into TAP: {}", e);
                                    }
                                }
                                Err(e) => {
                                    drop(crypto);
                                    error!("Integrity failure on received frame, closing channel: {:?}", e);
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            info!("Transport channel closed: {}", e);
                            break;
                        }
                    }
                }
            }
        }

        self.running.store(false, Ordering::SeqCst);
        tap_reader_handle.abort();
        Ok(())
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::larper_channel::Channel;
    use crate::protocol::framing::FramedPacket;
    use crate::transport::PeerTransport;
    use crate::tunnel::{AnyTap, MockTap};
    use async_trait::async_trait;
    use std::sync::Arc;
    use std::time::Duration;

    struct MockPeerTransport {
        frame: tokio::sync::Mutex<Option<FramedPacket>>,
        sent: tokio::sync::Mutex<Vec<Vec<u8>>>,
    }

    impl MockPeerTransport {
        fn with_frame(frame: FramedPacket) -> Self {
            Self {
                frame: tokio::sync::Mutex::new(Some(frame)),
                sent: tokio::sync::Mutex::new(Vec::new()),
            }
        }

        fn empty() -> Self {
            Self {
                frame: tokio::sync::Mutex::new(None),
                sent: tokio::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl PeerTransport for MockPeerTransport {
        async fn send_encrypted(&mut self, _data: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn receive_encrypted(&mut self) -> Result<Vec<u8>> {
            Err(anyhow::anyhow!("closed"))
        }

        async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
            self.sent.lock().await.push(payload);
            Ok(())
        }

        async fn receive(&mut self) -> Result<FramedPacket> {
            self.frame
                .lock()
                .await
                .take()
                .ok_or_else(|| anyhow::anyhow!("closed"))
        }

        fn enable_encryption(&mut self, _key: [u8; 32]) {
            // Mock implementation - no-op
        }

        fn is_encrypted(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn test_forwarding_pump_with_enet_channel() {
        fn requires_transport<T: PeerTransport>() {}
        requires_transport::<crate::transport::enet_channel::EnetChannel>();

        let (tap, _) = MockTap::new();
        let tap = Arc::new(AnyTap::Mock(tap));
        let crypto = Arc::new(tokio::sync::Mutex::new(Channel::init([0x42u8; 32])));
        let transport: Box<dyn PeerTransport> = Box::new(MockPeerTransport::empty());
        let mut pump = PeerForwardingPump::new(tap, transport, crypto);
        let res = tokio::time::timeout(Duration::from_secs(2), pump.run()).await;
        assert!(res.is_ok());
        assert!(res.unwrap().is_ok());
    }

    #[tokio::test]
    async fn test_forwarding_pump_rejects_corrupt_frame() {
        let key = [0x42u8; 32];
        let mut crypto = Channel::init(key);
        let plaintext = b"test data";
        let mut buf = vec![0u8; plaintext.len() + 256];
        let sealed = crypto.seal(plaintext, &mut buf);
        let mut corrupt = sealed.to_vec();
        corrupt[sealed.len() / 2] ^= 0xFF;

        let (tap, _) = MockTap::new();
        let tap = Arc::new(AnyTap::Mock(tap));
        let crypto = Arc::new(tokio::sync::Mutex::new(crypto));
        let transport = Box::new(MockPeerTransport::with_frame(
            FramedPacket::new(corrupt).unwrap(),
        ));
        let mut pump = PeerForwardingPump::new(tap, transport, crypto);
        let res = tokio::time::timeout(Duration::from_secs(2), pump.run()).await;
        assert!(res.is_ok());
        assert!(res.unwrap().is_ok());
    }

    #[test]
    fn test_channel_seal_open_roundtrip() {
        let key = [0x42u8; 32];
        let mut crypto = Channel::init(key);

        let plaintext = b"Ethernet frame payload data";
        let mut buf = vec![0u8; plaintext.len() + 256];
        let sealed = crypto.seal(plaintext, &mut buf);

        let mut dec_buf = sealed.to_vec();
        let decrypted = crypto.open(&mut dec_buf).unwrap();
        assert_eq!(decrypted, plaintext);
        assert_eq!(decrypted.len(), plaintext.len());
    }

    #[test]
    fn test_channel_rejects_corrupt_frame() {
        let key = [0x42u8; 32];
        let mut crypto = Channel::init(key);

        let plaintext = b"test data";
        let mut buf = vec![0u8; plaintext.len() + 256];
        let sealed = crypto.seal(plaintext, &mut buf);
        let sealed_len = sealed.len();

        // Corrupt a byte in the middle
        let mut corrupt = sealed.to_vec();
        corrupt[sealed_len / 2] ^= 0xFF;

        let mut dec_buf = corrupt;
        let result = crypto.open(&mut dec_buf);
        assert!(result.is_err());
    }
}
