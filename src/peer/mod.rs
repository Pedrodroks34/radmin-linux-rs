use crate::protocol::RosNodeAddress;

pub mod anexacao;
pub mod canal;
pub mod forwarding;
pub mod handshake;
pub mod manager;
pub mod tcpdireto;
pub mod udpdireto;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeVisualStatus {
    Unknown,
    Applicant,
    Connecting,
    Connected,
    Disconnected,
}

/// Keepalive/ping state for a peer connection.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ping {
    pub seq: u32,
    pub enviado_ms: i64,
    pub respondido: bool,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub node_address: RosNodeAddress,
    pub alias: Option<String>,
    pub status: NodeVisualStatus,
    pub region: Option<String>,
}
