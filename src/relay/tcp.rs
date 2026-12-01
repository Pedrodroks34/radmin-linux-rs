use crate::transport::{ChannelConfig, TcpChannel};
use crate::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

static TICKET_COUNTER: AtomicU64 = AtomicU64::new(0);

pub const TICKET_RELAY_PORT: u16 = 17302;
pub const TICKET_LEN: usize = 256;
pub const HELLO_TIPO: u8 = 1;
pub const HELLO_PARAMETRO: u8 = 2;

const HELLO_LEN: usize = 2 + TICKET_LEN;

#[derive(Debug, Error)]
pub enum TcpRelayError {
    #[error("malformed hello: tipo=1 parametro=2 ticket=256 bytes esperados")]
    MalformedHello,
    #[error("ticket expirado")]
    ExpiredTicket,
    #[error("par remoto ausente")]
    MissingPeer,
    #[error("prazo do cliente excedido")]
    ClientDeadline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket(pub [u8; TICKET_LEN]);

impl Ticket {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn generate() -> Self {
        let n = TICKET_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut b = [0u8; TICKET_LEN];
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = n.wrapping_add(i as u64) as u8;
        }
        Self(b)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub tipo: u8,
    pub parametro: u8,
    pub ticket: Ticket,
}

impl Hello {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HELLO_LEN);
        buf.push(self.tipo);
        buf.push(self.parametro);
        buf.extend_from_slice(&self.ticket.0);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TcpRelayError> {
        if bytes.len() != HELLO_LEN {
            return Err(TcpRelayError::MalformedHello);
        }
        let arr: [u8; TICKET_LEN] = match bytes[2..].try_into() {
            Ok(a) => a,
            Err(_) => return Err(TcpRelayError::MalformedHello),
        };
        Ok(Self {
            tipo: bytes[0],
            parametro: bytes[1],
            ticket: Ticket(arr),
        })
    }
}

pub fn pair(ticket_a: &Ticket, ticket_b: &Ticket) -> bool {
    ticket_a == ticket_b
}

pub async fn server_emit_ticket(channel: &mut TcpChannel) -> Result<Ticket> {
    let ticket = Ticket::generate();
    let hello = Hello {
        tipo: HELLO_TIPO,
        parametro: HELLO_PARAMETRO,
        ticket: ticket.clone(),
    };
    channel.send(hello.to_bytes()).await?;
    Ok(ticket)
}

pub async fn client_present_ticket(channel: &mut TcpChannel, ticket: &Ticket) -> Result<()> {
    let hello = Hello {
        tipo: HELLO_TIPO,
        parametro: HELLO_PARAMETRO,
        ticket: ticket.clone(),
    };
    channel.send(hello.to_bytes()).await
}

pub async fn relay_handshake(addr: &str, ticket: &Ticket, deadline: Duration) -> Result<()> {
    let mut channel = tokio::time::timeout(
        deadline,
        TcpChannel::connect(addr, ChannelConfig::default()),
    )
    .await??;
    tokio::time::timeout(deadline, client_present_ticket(&mut channel, ticket)).await??;
    let response = tokio::time::timeout(deadline, channel.receive()).await??;
    Hello::from_bytes(&response.payload)?;
    Ok(())
}

/// Realiza handshake de relay e retorna o canal estabelecido.
pub async fn relay_handshake_with_channel(
    addr: &str,
    ticket: &Ticket,
    deadline: Duration,
) -> Result<TcpChannel> {
    let mut channel = tokio::time::timeout(
        deadline,
        TcpChannel::connect(addr, ChannelConfig::default()),
    )
    .await??;
    tokio::time::timeout(deadline, client_present_ticket(&mut channel, ticket)).await??;
    let response = tokio::time::timeout(deadline, channel.receive()).await??;
    Hello::from_bytes(&response.payload)?;
    Ok(channel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TcpChannelListener;

    #[test]
    fn hello_framing() {
        let ticket = Ticket::generate();
        let hello = Hello {
            tipo: HELLO_TIPO,
            parametro: HELLO_PARAMETRO,
            ticket: ticket.clone(),
        };
        let bytes = hello.to_bytes();
        assert_eq!(bytes.len(), HELLO_LEN);
        assert_eq!(bytes[0], HELLO_TIPO);
        assert_eq!(bytes[1], HELLO_PARAMETRO);
        let decoded = Hello::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, hello);
    }

    #[test]
    fn ticket_generation_256_bytes() {
        let ticket = Ticket::generate();
        assert_eq!(ticket.len(), TICKET_LEN);
    }

    #[test]
    fn pairing_logic() {
        let a = Ticket::generate();
        let b = a.clone();
        assert!(pair(&a, &b));
        let c = Ticket::generate();
        assert!(!pair(&a, &c));
    }

    #[test]
    fn malformed_hello_error() {
        let err = Hello::from_bytes(&[0u8; 10]).unwrap_err();
        assert!(matches!(err, TcpRelayError::MalformedHello));
    }

    #[test]
    fn expired_ticket_error() {
        let err = TcpRelayError::ExpiredTicket;
        assert!(matches!(err, TcpRelayError::ExpiredTicket));
        assert_eq!(err.to_string(), "ticket expirado");
    }

    #[test]
    fn missing_peer_error() {
        let err = TcpRelayError::MissingPeer;
        assert!(matches!(err, TcpRelayError::MissingPeer));
    }

    #[test]
    fn client_deadline_error() {
        let err = TcpRelayError::ClientDeadline;
        assert!(matches!(err, TcpRelayError::ClientDeadline));
    }

    #[tokio::test]
    async fn test_server_emit_ticket() {
        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpChannel::connect(&addr.to_string(), ChannelConfig::default())
            .await
            .unwrap();
        let mut server = listener.accept().await.unwrap();

        let ticket = server_emit_ticket(&mut server).await.unwrap();

        let frame = client.receive().await.unwrap();
        let hello = Hello::from_bytes(&frame.payload).unwrap();
        assert_eq!(hello.tipo, HELLO_TIPO);
        assert_eq!(hello.parametro, HELLO_PARAMETRO);
        assert_eq!(hello.ticket, ticket);
    }

    #[tokio::test]
    async fn test_client_present_ticket() {
        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpChannel::connect(&addr.to_string(), ChannelConfig::default())
            .await
            .unwrap();
        let mut server = listener.accept().await.unwrap();

        let ticket = Ticket::generate();
        client_present_ticket(&mut client, &ticket).await.unwrap();

        let frame = server.receive().await.unwrap();
        let hello = Hello::from_bytes(&frame.payload).unwrap();
        assert_eq!(hello.tipo, HELLO_TIPO);
        assert_eq!(hello.parametro, HELLO_PARAMETRO);
        assert_eq!(hello.ticket, ticket);
    }

    #[tokio::test]
    async fn test_relay_handshake_loopback() {
        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let ticket = Ticket::generate();
        let ticket_clone = ticket.clone();

        let server_handle = tokio::spawn(async move {
            let mut server = listener.accept().await.unwrap();
            let frame = server.receive().await.unwrap();
            let hello = Hello::from_bytes(&frame.payload).unwrap();
            assert_eq!(hello.ticket, ticket_clone);
            server.send(hello.to_bytes()).await.unwrap();
        });

        relay_handshake(&addr.to_string(), &ticket, Duration::from_secs(5))
            .await
            .unwrap();
        server_handle.await.unwrap();
    }
}
