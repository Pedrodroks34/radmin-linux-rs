use crate::protocol::framing::FramedPacket;
use crate::transport::{ChannelConfig, TcpChannel, TcpChannelListener};
use crate::Result;
use std::net::SocketAddr;
use std::time::Duration;
use thiserror::Error;

/// Os 4 primeiros bytes do preâmbulo de conexão direta (§4.4).
/// Confirmado byte a byte contra src/tcpdireto.zig do larperRadmin (commit 4bf28ef).
pub const PREAMBLE_SIGNATURE: [u8; 4] = [0x00, 0x14, 0x00, 0x01];

/// Tamanho do preâmbulo: assinatura (4) + rid (8) + cid (8) + sid (4) = 24 bytes.
pub const PREAMBLE_SIZE: usize = 24;

/// Prazo padrão para cada tentativa de candidato (§4.3).
pub const PRAZO_CANDIDATO: Duration = Duration::from_secs(3);
/// Prazo para o respondedor receber o preâmbulo após o accept (§4.6).
pub const PRAZO_PREAMBULO: Duration = Duration::from_secs(3);
/// Prazo para o handshake completo no respondedor (§4.6).
pub const PRAZO_HANDSHAKE: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum TcpDiretoError {
    #[error(
        "preâmbulo de conexão direta muito curto: esperado {PREAMBLE_SIZE} bytes, recebido {0}"
    )]
    PreambleTruncated(usize),
    #[error("assinatura de preâmbulo inválida: esperado {:02x?}, recebido {:02x?}", PREAMBLE_SIGNATURE, .0)]
    PreambleBadSignature([u8; 4]),
    #[error("conexão direta recusada pelo peer")]
    PeerRefused,
    #[error("timeout na conexão direta")]
    Timeout,
    #[error("erro de I/O na conexão direta: {0}")]
    Io(#[from] std::io::Error),
}

/// Preâmbulo de conexão direta entre peers (§4.4 e §4.5).
/// Enviado em claro logo após o connect, antes de qualquer frame de registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preamble {
    /// RID do nó que inicia a conexão.
    pub rid: u64,
    /// Identificador de conexão escolhido pelo iniciador.
    pub cid: u64,
    /// ID de sessão do iniciador (recebido no LoginComplete da própria sessão).
    pub sid: u32,
}

impl Preamble {
    /// Codifica o preâmbulo em 24 bytes (§4.4).
    pub fn to_bytes(&self) -> [u8; PREAMBLE_SIZE] {
        let mut b = [0u8; PREAMBLE_SIZE];
        b[0..4].copy_from_slice(&PREAMBLE_SIGNATURE);
        b[4..12].copy_from_slice(&self.rid.to_le_bytes());
        b[12..20].copy_from_slice(&self.cid.to_le_bytes());
        b[20..24].copy_from_slice(&self.sid.to_le_bytes());
        b
    }

    /// Decodifica 24 bytes em um preâmbulo.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PREAMBLE_SIZE {
            return Err(TcpDiretoError::PreambleTruncated(bytes.len()).into());
        }
        if bytes[0..4] != PREAMBLE_SIGNATURE {
            return Err(TcpDiretoError::PreambleBadSignature([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])
            .into());
        }
        Ok(Self {
            rid: u64::from_le_bytes(bytes[4..12].try_into().unwrap()),
            cid: u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
            sid: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        })
    }
}

/// Conecta como iniciador de conexão direta (§4.4 e §4.5).
/// Envia o preâmbulo imediatamente após o connect e aguarda o preâmbulo de resposta.
pub async fn tcp_direct_connect(
    addr: SocketAddr,
    rid: u64,
    cid: u64,
    sid: u32,
) -> Result<TcpChannel> {
    let mut channel: TcpChannel = tokio::time::timeout(
        PRAZO_CANDIDATO,
        TcpChannel::connect(&addr.to_string(), ChannelConfig::default()),
    )
    .await?  // Result<anyhow::Result<TcpChannel>, anyhow::Error>
    ?; // TcpChannel

    // Envia o preâmbulo do iniciador.
    let preamble = Preamble { rid, cid, sid };
    channel.send(preamble.to_bytes().to_vec()).await?;

    // Aguarda o preâmbulo de resposta do aceitante.
    let frame: FramedPacket = tokio::time::timeout(
        PRAZO_PREAMBULO,
        channel.receive(),
    )
    .await?  // Result<anyhow::Result<FramedPacket>, anyhow::Error>
    ?; // FramedPacket

    let _response = Preamble::from_bytes(&frame.payload)?;

    Ok(channel)
}

/// Aceita uma conexão direta de peer (§4.4 e §4.5).
/// Aguarda o preâmbulo do iniciador e envia o preâmbulo de resposta.
pub async fn tcp_direct_accept(
    listener: &TcpChannelListener,
    rid: u64,
    cid: u64,
    sid: u32,
) -> Result<TcpChannel> {
    let mut channel = listener.accept().await?;

    // Aguarda o preâmbulo do iniciador.
    let frame: FramedPacket = tokio::time::timeout(
        PRAZO_PREAMBULO,
        channel.receive(),
    )
    .await?  // Result<anyhow::Result<FramedPacket>, anyhow::Error>
    ?; // FramedPacket

    let _received = Preamble::from_bytes(&frame.payload)?;

    // Envia o preâmbulo de resposta.
    let preamble = Preamble { rid, cid, sid };
    channel.send(preamble.to_bytes().to_vec()).await?;

    Ok(channel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preamble_roundtrip() {
        let preamble = Preamble {
            rid: 0x1234567890abcdef,
            cid: 0xfedcba9876543210,
            sid: 0x0a0b0c0d,
        };
        let bytes = preamble.to_bytes();
        assert_eq!(bytes.len(), PREAMBLE_SIZE);
        assert_eq!(&bytes[0..4], &PREAMBLE_SIGNATURE);
        assert_eq!(
            u64::from_le_bytes(bytes[4..12].try_into().unwrap()),
            preamble.rid
        );
        assert_eq!(
            u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
            preamble.cid
        );
        assert_eq!(
            u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            preamble.sid
        );

        let decoded = Preamble::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, preamble);
    }

    #[test]
    fn test_preamble_rejects_wrong_signature() {
        let mut bytes = Preamble {
            rid: 1,
            cid: 2,
            sid: 3,
        }
        .to_bytes();
        bytes[0] = 0x00;
        bytes[1] = 0x00;
        let result = Preamble::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_preamble_rejects_wrong_length() {
        let preamble = Preamble {
            rid: 1,
            cid: 2,
            sid: 3,
        };
        let bytes = preamble.to_bytes();
        let result = Preamble::from_bytes(&bytes[..PREAMBLE_SIZE - 1]);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_tcp_direct_loopback() {
        let listener = TcpChannelListener::bind("127.0.0.1:0", ChannelConfig::default())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let rid = 0x1234567890abcdef;
        let cid = 0xfedcba9876543210u64;
        let sid = 0x0a0b0c0d;

        let mut client = TcpChannel::connect(&addr.to_string(), ChannelConfig::default())
            .await
            .unwrap();
        let mut server = listener.accept().await.unwrap();

        // Iniciador envia preâmbulo primeiro.
        let preamble = Preamble { rid, cid, sid };
        client.send(preamble.to_bytes().to_vec()).await.unwrap();

        // Aceitante recebe preâmbulo e envia resposta.
        let frame = server.receive().await.unwrap();
        let received = Preamble::from_bytes(&frame.payload).unwrap();
        assert_eq!(received.rid, rid);
        assert_eq!(received.cid, cid);
        assert_eq!(received.sid, sid);

        let response = Preamble { rid, cid, sid };
        server.send(response.to_bytes().to_vec()).await.unwrap();

        // Iniciador recebe resposta.
        let frame = client.receive().await.unwrap();
        let received = Preamble::from_bytes(&frame.payload).unwrap();
        assert_eq!(received.rid, rid);
        assert_eq!(received.cid, cid);
        assert_eq!(received.sid, sid);
    }
}
