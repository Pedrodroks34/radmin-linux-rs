//! Servidores LAN de jogo detectados recentemente.

use crate::ethernet::ServidorLan;
use crate::malha::constantes::*;
use crate::Result;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Um servidor LAN de jogo anunciado recentemente por um peer.
#[derive(Debug, Clone)]
pub struct LanAnuncio {
    pub jogo_buf: [u8; 24],
    pub jogo_len: u8,
    pub porta: u16,
    pub nome_buf: [u8; 48],
    pub nome_len: u8,
    pub ate_ms: i64,
}

impl Default for LanAnuncio {
    fn default() -> Self {
        Self {
            jogo_buf: [0u8; 24],
            jogo_len: 0,
            porta: 0,
            nome_buf: [0u8; 48],
            nome_len: 0,
            ate_ms: 0,
        }
    }
}

impl LanAnuncio {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn jogo(&self) -> &[u8] {
        &self.jogo_buf[0..self.jogo_len as usize]
    }

    pub fn nome(&self) -> &[u8] {
        &self.nome_buf[0..self.nome_len as usize]
    }
}
