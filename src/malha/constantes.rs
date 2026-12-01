//! Constantes da malha (spec 03, 04, 02, etc.)

use std::time::Duration;

/// A porta de controle do servidor do peer (spec 03 §2.1).
pub const PORTA_CONTROLE: u16 = 17301;

/// Prazo para conexão TCP (spec 03 §2.1).
pub const PRAZO_CONEXAO: Duration = Duration::from_secs(8);

/// Prazo para uma tentativa de conexão (spec 03 §7.2).
pub const PRAZO_TENTATIVA: Duration = Duration::from_secs(45);

/// Prazo para o aceitante receber algo (spec 03 §7.3).
pub const PRAZO_ACEITE: Duration = Duration::from_secs(40);

/// O aceitante desiste se nada (6, 7, 23, 29 ou conexão TCP) chegar em 15 s.
pub const PRAZO_ABANDONO: Duration = Duration::from_secs(15);

/// A leitura da sessão de propósito 5: até 30 s, e no máximo 12 s depois do 23.
pub const JANELA_S5: Duration = Duration::from_secs(30);
pub const JANELA_APOS_23: Duration = Duration::from_secs(12);

/// O aceitante pede o próprio ticket em 2 s, se o 23 ainda não chegou.
pub const ESPERA_OP22: Duration = Duration::from_secs(2);

/// A desvantagem do relay (§7.4), em ms: S + 4 s, T + 8 s, e T + 16 s com o peer já ouvido.
pub const RELAY_APOS_S_MS: i64 = 4_000;
pub const RELAY_APOS_T_MS: i64 = 8_000;
pub const RELAY_OUVIDO_MS: i64 = 16_000;

/// Intervalo entre keepalives (spec 04 §8.3).
pub const INTERVALO_KEEPALIVE_MS: i64 = 15_000;

/// Tempo máximo de silêncio antes de fechar o canal (spec 04 §8.4).
pub const SILÊNCIO_MAX_MS: i64 = 65_000;

/// Uma escrita no transporte parada por mais que isto derruba o canal (ESCOLHA: 10 s).
pub const PRAZO_ESCRITA_MS: i64 = 10_000;

/// Limites de concorrência e memória.
pub const MAX_OFERTAS: usize = 4;
pub const MAX_INICIANDO: usize = 4;
pub const MAX_NEGOCIACOES: usize = 6;
pub const MAX_ELOS: usize = 64;
pub const MAX_ELOS_PUBLICOS: usize = 24;
pub const QUOTA_PUBLICA_PROATIVA: usize = 8;

/// Um canal público sem quadro unicast há `OCIOSO_MS` cede o lugar a outro peer público.
pub const OCIOSO_MS: i64 = 60_000;
pub const OCIOSO_PUBLICO_MAX_MS: i64 = 10 * 60_000;
pub const PAUSA_OCIOSA_MS: i64 = 15 * 60_000;

/// Sem papéis no roster para decidir o tipo da rede, a que tem mais membros que isto conta como pública.
pub const MAX_REDE_PRIVADA_SEM_PAPEL: usize = 24;

/// Validade de uma demanda (5 min).
pub const VALIDADE_DEMANDA_MS: i64 = 5 * 60 * 1000;

/// Máximo de alvos de discagem simultâneos.
pub const MAX_ALVOS: usize = 256;

/// Quantos elos um envio (um quadro de broadcast, a escolha de vaga) segura de uma vez.
pub const MAX_ENVIO: usize = 256;

/// A fila de saída de cada canal (§11: 64 quadros; cheia, descarta sem bloquear) e quantos
/// quadros vão num registro (§11: até 32).
pub const MAX_FILA: usize = 64;
pub const MAX_LOTE: usize = 32;

/// As respostas de transferência que a fila de um elo segura.
pub const MAX_ARQ: usize = 16;

/// Numa reconexão que prefere o direto, o relay só autentica quando os caminhos diretos acabam.
pub const RELAY_PREFERINDO_DIRETO_MS: i64 = 20_000;

/// O backoff de §7.7 dobra até 2^max_expoente_backoff (base 12 s; máximo 72 s).
pub const MAX_EXPOENTE_BACKOFF: u32 = 4;

/// Quantas tentativas diretas contam para o G de §7.4 ao mesmo tempo.
pub const MAX_ATIVAS: usize = 24;

/// A variante das regras de §9.6. A estrita só deixa passar IPv4 e ARP.
pub const VARIANTE_ETHERNET: crate::ethernet::Variante = crate::ethernet::Variante::Estrita;
