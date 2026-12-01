//! Transferências de arquivo entre peers.

use crate::malha::constantes::*;
use crate::Result;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

/// Estado de uma transferência.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Estado {
    Aguardando,
    Transferindo,
    Concluida,
    Falhou,
    Cancelou,
}

/// Motivo de falha.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motivo {
    Tunel,
    Dados,
    Cancelou,
    Recusou,
}

/// Uma resposta curta de transferência.
#[derive(Debug, Clone, Copy)]
pub struct Saida {
    pub bytes: [u8; 256],
    pub len: usize,
}

impl Default for Saida {
    fn default() -> Self {
        Self {
            bytes: [0u8; 256],
            len: 0,
        }
    }
}

/// Uma vista de transferência para listagem.
#[derive(Debug, Clone)]
pub struct Vista {
    pub id: u32,
    pub rid: u64,
    pub nome: String,
    pub total: u64,
    pub estado: Estado,
    pub progresso: u64,
}

/// A mesa das transferências.
pub struct TransferenciaMesa {
    // Simplified
}

impl TransferenciaMesa {
    pub fn new(io: &crate::Io) -> Self {
        Self {}
    }

    /// Oferece um arquivo.
    pub fn oferecer(
        &mut self,
        rid: u64,
        nome: &str,
        total: u64,
        agora: i64,
        out: &mut [u8],
    ) -> crate::Result<usize> {
        // Simplified
        Ok(0)
    }

    /// Aceita uma oferta.
    pub fn aceitar(
        &mut self,
        rid: u64,
        id: u32,
        pasta: &std::path::Path,
        agora: i64,
        out: &mut Saida,
    ) -> crate::Result<bool> {
        // Simplified
        Ok(false)
    }

    /// Cancela uma transferência.
    pub fn cancelar(
        &mut self,
        rid: u64,
        id: u32,
        recebendo: bool,
        agora: i64,
        out: &mut Saida,
    ) -> bool {
        // Simplified
        false
    }

    /// Lista transferências.
    pub fn listar(&self, out: &mut [Vista]) -> &[Vista] {
        &[]
    }

    /// Estado de envio.
    pub fn estado_envio(&self, rid: u64, id: u32) -> Option<Estado> {
        None
    }

    /// Progresso do envio.
    pub fn progresso_envio(&mut self, rid: u64, id: u32, feitos: u64, agora: i64) {
        // Simplified
    }

    /// Fim do envio.
    pub fn fim_enviado(&self, rid: u64, id: u32, agora: i64) -> bool {
        false
    }

    /// Falha no envio.
    pub fn falhar_envio(
        &mut self,
        rid: u64,
        id: u32,
        motivo: Motivo,
        agora: i64,
        out: Option<&mut Saida>,
    ) {
        // Simplified
    }

    /// Passo periódico.
    pub fn passo(&mut self, agora: i64, saidas: &mut Saidas) {
        // Simplified
    }

    /// Tunnel caiu.
    pub fn tunel_caiu(&mut self, rid: u64, agora: i64) {
        // Simplified
    }
}

/// Saídas de transferência para enviar.
#[derive(Default)]
pub struct Saidas {
    pub itens: [SaidaItem; 16],
    pub n: usize,
}

#[derive(Default)]
pub struct SaidaItem {
    pub rid: u64,
    pub saida: Saida,
}
