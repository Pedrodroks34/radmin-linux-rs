//! A fila de saída de um elo (§11: 64 quadros; cheia, descarta o quadro sem bloquear).

use crate::ethernet::{MIN_QUADRO, TAM_MAX_QUADRO};
use crate::malha::constantes::*;
use crate::malha::transferencia::Saida;
use crate::peer::Ping;
use crate::Result;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Mutex as TokioMutex;

/// A fila de saída de um elo (§11: 64 quadros; cheia, descarta o quadro sem bloquear).
pub struct Fila {
    pub trava: TokioMutex<()>,
    pub tem: tokio::sync::Notify,
    pub quadros: [[u8; TAM_MAX_QUADRO]; MAX_FILA],
    pub lens: [u16; MAX_FILA],
    /// O primeiro quadro ainda não escrito e quantos há.
    pub ini: usize,
    pub n: usize,
    /// Um keepalive a pedir e a sequência a responder.
    pub pedir_ka: bool,
    pub responder_ka: Option<u32>,
    /// Respostas curtas das transferências de arquivo.
    pub arq: [Saida; MAX_ARQ],
    pub arq_ini: usize,
    pub arq_n: usize,
}

impl Fila {
    pub fn new() -> Self {
        Self {
            trava: TokioMutex::new(()),
            tem: tokio::sync::Notify::new(),
            quadros: [[0u8; TAM_MAX_QUADRO]; MAX_FILA],
            lens: [0u16; MAX_FILA],
            ini: 0,
            n: 0,
            pedir_ka: false,
            responder_ka: None,
            arq: [Saida::default(); MAX_ARQ],
            arq_ini: 0,
            arq_n: 0,
        }
    }

    /// Põe um quadro na fila. Retorna `false` se a fila está cheia ou o quadro é inválido.
    pub async fn enfileirar(&mut self, quadro: &[u8]) -> bool {
        if quadro.len() < MIN_QUADRO || quadro.len() > TAM_MAX_QUADRO {
            return false;
        }
        let mut guard = self.trava.lock().await;
        if self.n == MAX_FILA {
            return false;
        }
        let i = (self.ini + self.n) % MAX_FILA;
        self.quadros[i][..quadro.len()].copy_from_slice(quadro);
        self.lens[i] = quadro.len() as u16;
        self.n += 1;
        drop(guard);
        self.tem.notify_one();
        true
    }

    /// Retira o próximo quadro da fila.
    pub async fn desenfileirar(&mut self) -> Option<Vec<u8>> {
        let mut guard = self.trava.lock().await;
        loop {
            if self.n > 0 {
                break;
            }
            self.tem.notified().await;
        }
        let quadro = self.quadros[self.ini][..self.lens[self.ini] as usize].to_vec();
        self.ini = (self.ini + 1) % MAX_FILA;
        self.n -= 1;
        Some(quadro)
    }
}

impl Default for Fila {
    fn default() -> Self {
        Self::new()
    }
}
