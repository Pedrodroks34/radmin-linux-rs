//! Um canal com um peer. Fica no heap.

use crate::ethernet::{Mac, MIN_QUADRO, TAM_MAX_QUADRO};
use crate::malha::caminho::Caminho;
use crate::malha::constantes::*;
use crate::malha::fila::Fila;
use crate::malha::malha::Malha;
use crate::malha::tipos::*;
use crate::malha::transferencia::Saida;
use crate::peer::Ping;
use crate::session::sessao::{self as sessao, Sessao, ShClient, ShServer, Sorteio};
use crate::transport::{PeerTransport, S5Transport};
use crate::Result;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex as TokioMutex;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Wrapper que implementa std::io::Read/Write sobre tokio::io::AsyncRead/AsyncWrite
/// usando block_in_place para bloquear nas operações assíncronas.
/// Usa Arc<Mutex<...>> para tornar o wrapper Sync (thread-safe).
struct AsyncReadWriteWrapper {
    read_half: Arc<Mutex<Box<dyn std::io::Read + Send + Sync>>>,
    write_half: Arc<Mutex<Box<dyn std::io::Write + Send + Sync>>>,
}

impl std::io::Read for AsyncReadWriteWrapper {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut read_half = self.read_half.lock().unwrap();
                read_half.read(buf)
            })
        })
    }
}

impl std::io::Write for AsyncReadWriteWrapper {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut write_half = self.write_half.lock().unwrap();
                write_half.write(buf)
            })
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut write_half = self.write_half.lock().unwrap();
                write_half.flush()
            })
        })
    }
}

unsafe impl Send for AsyncReadWriteWrapper {}
unsafe impl Sync for AsyncReadWriteWrapper {}

/// Wrapper to make an async stream readable synchronously
pub struct AsyncStreamReader {
    stream: Arc<tokio::sync::Mutex<OwnedReadHalf>>,
}

impl AsyncStreamReader {
    pub fn new(stream: Arc<tokio::sync::Mutex<OwnedReadHalf>>) -> Self {
        Self { stream }
    }
}

impl std::io::Read for AsyncStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut stream = self.stream.lock().await;
                tokio::io::AsyncReadExt::read(&mut *stream, buf).await
            })
        })
    }
}

/// Wrapper to make an async stream writable synchronously
pub struct AsyncStreamWriter {
    stream: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
}

impl AsyncStreamWriter {
    pub fn new(stream: Arc<tokio::sync::Mutex<OwnedWriteHalf>>) -> Self {
        Self { stream }
    }
}

impl std::io::Write for AsyncStreamWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut stream = self.stream.lock().await;
                tokio::io::AsyncWriteExt::write(&mut *stream, buf).await
            })
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut stream = self.stream.lock().await;
                tokio::io::AsyncWriteExt::flush(&mut *stream).await
            })
        })
    }
}

/// Um elo (canal estabelecido com um peer). Fica no heap.
pub struct Elo {
    pub rid: u64,
    /// O MAC do S1/S2 e o VIP do roster: a origem de todo quadro que vem dele.
    pub no: crate::ethernet::No,
    /// O caminho (transporte) para este peer.
    pub cam: Arc<tokio::sync::Mutex<Caminho>>,
    /// Só o socket da sessão de propósito 5 fica aberto enquanto o canal viver.
    pub s5_stream: Option<tokio::net::TcpStream>,
    /// A sessão S5/Controle5 cifrada (após handshake SRP completo).
    pub s5_sessao: Option<Sessao<Box<dyn Read + Send + Sync>, Box<dyn Write + Send + Sync>>>,
    /// Chave derivada do handshake SH do broker (32 bytes), usada para derivar segredo S5.
    pub s5_sh_key: Option<[u8; 32]>,
    /// Serializa as escritas no transporte: o escritor e a transferência de arquivos.
    pub envio: TokioMutex<()>,
    /// Fila de saída de quadros.
    pub fila: Arc<tokio::sync::Mutex<Fila>>,
    /// A tarefa que escreve o que a fila tem (`escritor`), cancelada no `encerrar`.
    pub escritor: Option<tokio::task::JoinHandle<()>>,
    /// A tarefa que lê do transporte (`leitor`), cancelada no `encerrar`.
    pub leitor: Option<tokio::task::JoinHandle<()>>,
    /// Desde quando o escritor espera o transporte (0: não está escrevendo).
    pub escrevendo_desde_ms: Arc<std::sync::atomic::AtomicI64>,
    /// A medição pelo keepalive. Trava própria, nunca presa durante uma escrita.
    pub ping_trava: TokioMutex<()>,
    pub ping: Ping,
    pub desde_ms: i64,
    pub ultimo_rx_ms: Arc<std::sync::atomic::AtomicI64>,
    /// A medição pelo keepalive.
    pub rtt_ms: Arc<std::sync::atomic::AtomicU32>,
    pub perda_pm: Arc<std::sync::atomic::AtomicU16>,
    pub jitter_ms: Arc<std::sync::atomic::AtomicU32>,
    /// Pedido explícito de reconexão: zera backoff ao fechar.
    pub reconectar_logo: Arc<std::sync::atomic::AtomicBool>,
    /// Se o peer divide só redes públicas com este nó: fica sob o escudo e pode ceder o lugar.
    pub so_publico: Arc<std::sync::atomic::AtomicBool>,
    /// Já derrubado para ceder o lugar (ou por ociosidade): não conta mais na ocupação.
    pub fechando: Arc<std::sync::atomic::AtomicBool>,
    /// Fechado por ficar sem tráfego: a próxima discagem deste nó espera `PAUSA_OCIOSA_MS`.
    pub ocioso: Arc<std::sync::atomic::AtomicBool>,
    /// O canal saiu de uma discagem deste nó (o iniciador), e não de uma oferta.
    pub iniciado_aqui: bool,
    /// Os bytes de quadros que passaram, e a taxa do último segundo.
    pub rx_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub tx_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub rx_antes: u64,
    pub tx_antes: u64,
    pub rx_bps: Arc<std::sync::atomic::AtomicU32>,
    pub tx_bps: Arc<std::sync::atomic::AtomicU32>,
    /// Quem está usando o elo fora da trava da malha.
    pub refs: Arc<std::sync::atomic::AtomicU32>,
}

impl Elo {
    /// Derruba o elo: o rendezvous desiste na próxima rodada e quem lê ou escreve volta com erro.
    pub fn derrubar(&self, io: &crate::Io) {
        let cam = self.cam.blocking_lock();
        cam.derrubar(io);
    }

    /// Põe o quadro na fila do escritor. Fila cheia, ou quadro fora de 14..1514 bytes: descarta.
    pub async fn enfileirar(&self, quadro: &[u8]) -> bool {
        if quadro.len() < MIN_QUADRO || quadro.len() > TAM_MAX_QUADRO {
            return false;
        }
        let mut fila = self.fila.lock().await;
        fila.enfileirar(quadro).await
    }

    /// Pede um keepalive medido ao escritor.
    pub async fn pedir_keepalive(&self, seq: u32) {
        let mut fila = self.fila.lock().await;
        fila.pedir_ka = true;
        fila.responder_ka = Some(seq);
        fila.tem.notify_one();
    }

    /// A resposta ao keepalive `seq` do peer.
    pub async fn responder_keepalive(&self, seq: u32) {
        let mut fila = self.fila.lock().await;
        fila.responder_ka = Some(seq);
        fila.tem.notify_one();
    }

    /// Uma resposta curta de transferência para o escritor mandar.
    pub async fn enviar_arq(&self, saida: Saida) {
        let mut fila = self.fila.lock().await;
        if fila.arq_n < MAX_ARQ {
            let i = (fila.arq_ini + fila.arq_n) % MAX_ARQ;
            fila.arq[i] = saida;
            fila.arq_n += 1;
            fila.tem.notify_one();
        }
    }

    /// O próximo registro. `null`: o outro lado fechou o transporte entre dois registros.
    pub async fn receber(&self, _m: &Malha) -> Option<Mensagem> {
        None
    }

    /// Fecha o elo.
    pub fn fechar(&self) {
        let cam = self.cam.blocking_lock();
        cam.fechar();
    }

    /// Inicializa a sessão S5/Controle5 após o handshake de peer estar completo.
    /// Realiza o handshake completo: RSA bootstrap + SRP (SH-1 a SH-6) conforme §8.
    /// O segredo S5 é derivado da sh_key (32 bytes do handshake SH do broker).
    pub async fn inicializar_s5(&mut self, s5_addr: std::net::SocketAddr) -> crate::Result<()> {
        let sh_key = self
            .s5_sh_key
            .ok_or_else(|| anyhow::anyhow!("sh_key não disponível para S5"))?;

        // Conecta ao endpoint S5 do peer
        let stream = tokio::net::TcpStream::connect(s5_addr).await?;

        // Deriva o Sorteio S5 a partir da sh_key (32 bytes do handshake SH do broker).
        // Ambos os peers têm a mesma sh_key (do handshake SH do broker), então derivam o mesmo Sorteio
        let sorteio = self.derivar_sorteio_s5(&sh_key)?;

        // Determina se somos iniciador (iniciado_aqui) ou respondedor
        let is_initiator = self.iniciado_aqui;

        // Realiza o handshake S5 completo (RSA bootstrap + SRP SH-1 a SH-6)
        // Usa as funções existentes abrirCliente/aceitarServidor que fazem o handshake corretamente
        let sessao = if is_initiator {
            self.s5_handshake_iniciador(stream, &sorteio).await?
        } else {
            self.s5_handshake_respondedor(stream, &sorteio).await?
        };

        // Wire the S5 session into the transport pipeline
        let mut cam = self.cam.lock().await;
        cam.set_s5_transport(sessao);
        drop(cam);

        // Store for s5_sessao field (clone if needed, but we can't clone Sessao)
        // Just re-assign - the session is already moved into the transport
        info!(
            "S5/Controle5 handshake completo para rid={} em {:?}",
            self.rid, s5_addr
        );
        Ok(())
    }

    /// Deriva o Sorteio S5 a partir da sh_key (32 bytes do handshake SH do broker).
    /// Ambos os peers têm a mesma sh_key, então derivam o mesmo Sorteio.
    fn derivar_sorteio_s5(
        &self,
        sh_key: &[u8; 32],
    ) -> crate::Result<crate::session::sessao::Sorteio> {
        use openssl::rand::rand_bytes;
        use openssl::sha::sha256;
        use crate::session::sessao::PublicKey;

        // z: 64 bytes para RSA bootstrap e K0
        // Deriva z expandindo a sh_key (32 bytes) para 64 bytes via hash
        let mut z = [0u8; 64];
        let mut buf1 = Vec::with_capacity(32 + 11);
        buf1.extend_from_slice(sh_key.as_ref());
        buf1.extend_from_slice(b"S5_z_expand");
        let hash1 = sha256(&buf1);
        z[0..32].copy_from_slice(&hash1);

        let mut buf2 = Vec::with_capacity(32 + 12);
        buf2.extend_from_slice(sh_key.as_ref());
        buf2.extend_from_slice(b"S5_z_expand2");
        let hash2 = sha256(&buf2);
        z[32..64].copy_from_slice(&hash2);

        // ps: padding para RSA (178 bytes para chave 2048 bits, não-zero)
        // 2048 bits = 256 bytes, MESSAGE_LENGTH = 75, padding = 256 - 75 - 3 = 178
        let pub_key = PublicKey::official();
        let ps_len = pub_key.padding_length();
        let mut ps = vec![0u8; ps_len];
        openssl::rand::rand_bytes(&mut ps)
            .map_err(|e| anyhow::anyhow!("falha ao gerar ps: {}", e))?;
        for b in &mut ps {
            if *b == 0 {
                *b = 1;
            }
        }

        // a: 64 bytes para segredo SRP (expoente efêmero)
        // Deriva a expandindo a sh_key
        let mut a = [0u8; 64];
        let mut buf_a1 = Vec::with_capacity(32 + 11);
        buf_a1.extend_from_slice(sh_key.as_ref());
        buf_a1.extend_from_slice(b"S5_a_expand");
        let hash_a1 = sha256(&buf_a1);
        a[0..32].copy_from_slice(&hash_a1);

        let mut buf_a2 = Vec::with_capacity(32 + 12);
        buf_a2.extend_from_slice(sh_key.as_ref());
        buf_a2.extend_from_slice(b"S5_a_expand2");
        let hash_a2 = sha256(&buf_a2);
        a[32..64].copy_from_slice(&hash_a2);

        Ok(crate::session::sessao::Sorteio { z, ps, a })
    }

    /// Handshake S5 como iniciador (cliente): usa abrirCliente que faz o handshake completo
    async fn s5_handshake_iniciador(
        &mut self,
        stream: tokio::net::TcpStream,
        sorteio: &crate::session::sessao::Sorteio,
    ) -> crate::Result<
        crate::session::sessao::Sessao<
            Box<dyn std::io::Read + Send + Sync>,
            Box<dyn std::io::Write + Send + Sync>,
        >,
    > {
        use crate::session::sessao::PublicKey;
        use std::io::{BufReader as StdBufReader, BufWriter as StdBufWriter, Cursor};
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};

        // Chave pública oficial do servidor (para propósito 5/broker)
        let pub_key = PublicKey::official();

        // Split stream into read/write halves
        let (read_half, write_half) = stream.into_split();
        let read_half_arc = Arc::new(tokio::sync::Mutex::new(read_half));
        let write_half_arc = Arc::new(tokio::sync::Mutex::new(write_half));

        // Create read wrapper with boxed trait objects
        let read_wrapper = AsyncReadWriteWrapper {
            read_half: Arc::new(Mutex::new(Box::new(AsyncStreamReader::new(read_half_arc))
                as Box<dyn std::io::Read + Send + Sync>)),
            write_half: Arc::new(Mutex::new(
                Box::new(std::io::sink()) as Box<dyn std::io::Write + Send + Sync>
            )),
        };

        // Create write wrapper with boxed trait objects
        let write_wrapper = AsyncReadWriteWrapper {
            read_half: Arc::new(Mutex::new(
                Box::new(std::io::Cursor::new(Vec::new())) as Box<dyn std::io::Read + Send + Sync>
            )),
            write_half: Arc::new(Mutex::new(Box::new(AsyncStreamWriter::new(write_half_arc))
                as Box<dyn std::io::Write + Send + Sync>)),
        };

        // Use the existing abrirCliente which does the full handshake: marker -> RSA -> echo -> SRP SH-1..SH-6
        // Explicitly pass boxed trait objects
        let read_box: Box<dyn std::io::Read + Send + Sync> = Box::new(read_wrapper);
        let write_box: Box<dyn std::io::Write + Send + Sync> = Box::new(write_wrapper);

        let sessao = crate::session::sessao::abrirCliente(
            read_box,
            write_box,
            vec![0u8; 65536], // rx buffer
            vec![0u8; 65536], // tx buffer
            &pub_key,
            crate::session::sessao::PURPOSE_BROKER,
            self.rid,
            b"S5_SECRET", // password for S5 (fixed for peer-to-peer)
            &sorteio,
        )
        .map_err(|e| anyhow::anyhow!("S5 abrirCliente falhou: {}", e))?;

        Ok(sessao)
    }

    /// Handshake S5 como respondedor (servidor): usa aceitarServidor que faz o handshake completo
    async fn s5_handshake_respondedor(
        &mut self,
        stream: tokio::net::TcpStream,
        sorteio: &crate::session::sessao::Sorteio,
    ) -> crate::Result<
        crate::session::sessao::Sessao<
            Box<dyn std::io::Read + Send + Sync>,
            Box<dyn std::io::Write + Send + Sync>,
        >,
    > {
        use crate::session::sessao::PrivateKey;
        use openssl::rsa::Rsa;

        // Gera par de chaves RSA para o respondedor
        let rsa = openssl::rsa::Rsa::generate(2048)
            .map_err(|e| anyhow::anyhow!("falha ao gerar RSA: {}", e))?;
        let priv_key = crate::session::sessao::PrivateKey::from_rsa(rsa);

        // Autenticador: usa o segredo 'a' do sorteio como verificador
        let sorteio_a = sorteio.a;
        let auth = crate::session::sessao::Autenticador {
            segredo: Box::new(move |proposito, ident| {
                if proposito == crate::session::sessao::PURPOSE_BROKER {
                    Some(crate::session::sessao::Segredo::Verificador {
                        salt: vec![0u8; 16],
                        v: sorteio_a.to_vec(),
                    })
                } else {
                    None
                }
            }),
        };

        // Split stream into read/write halves
        let (read_half, write_half) = stream.into_split();
        let read_half_arc = Arc::new(tokio::sync::Mutex::new(read_half));
        let write_half_arc = Arc::new(tokio::sync::Mutex::new(write_half));

        // Create read wrapper with boxed trait objects
        let read_wrapper = AsyncReadWriteWrapper {
            read_half: Arc::new(Mutex::new(Box::new(AsyncStreamReader::new(read_half_arc))
                as Box<dyn std::io::Read + Send + Sync>)),
            write_half: Arc::new(Mutex::new(
                Box::new(std::io::sink()) as Box<dyn std::io::Write + Send + Sync>
            )),
        };

        // Create write wrapper with boxed trait objects
        let write_wrapper = AsyncReadWriteWrapper {
            read_half: Arc::new(Mutex::new(
                Box::new(std::io::Cursor::new(Vec::new())) as Box<dyn std::io::Read + Send + Sync>
            )),
            write_half: Arc::new(Mutex::new(Box::new(AsyncStreamWriter::new(write_half_arc))
                as Box<dyn std::io::Write + Send + Sync>)),
        };

        // Use the existing aceitarServidor which does the full handshake
        // Explicitly pass boxed trait objects
        let read_box: Box<dyn std::io::Read + Send + Sync> = Box::new(read_wrapper);
        let write_box: Box<dyn std::io::Write + Send + Sync> = Box::new(write_wrapper);

        let aceita = crate::session::sessao::aceitarServidor(
            read_box,
            write_box,
            vec![0u8; 65536], // rx buffer
            vec![0u8; 65536], // tx buffer
            &priv_key,
            &auth,
            &[0u8; 16], // salt (not used with verifier)
            &[0u8; 64], // b_segredo (not used with verifier)
        )
        .map_err(|e| anyhow::anyhow!("S5 aceitarServidor falhou: {}", e))?;

        Ok(aceita.sessao)
    }

    /// Inicia a tarefa do escritor (writer task) que lê da fila e envia para o transporte.
    /// Retorna o handle da task para poder cancelar depois.
    pub fn iniciar_escritor(&mut self) -> JoinHandle<()> {
        let cam = self.cam.clone();
        let fila = self.fila.clone();
        let fechando = self.fechando.clone();
        let tx_bytes = self.tx_bytes.clone();
        let tx_bps = self.tx_bps.clone();
        let rx_bytes = self.rx_bytes.clone();

        tokio::spawn(async move {
            debug!("Escritor task iniciada para peer");
            let mut last_bps_update = std::time::Instant::now();
            let mut bytes_since_update: u64 = 0;

            loop {
                if fechando.load(Ordering::Relaxed) {
                    debug!("Escritor task encerrando (fechando=true)");
                    break;
                }

                // Desenfileira o próximo quadro (espera se necessário)
                let quadro = {
                    let mut fila = fila.lock().await;
                    match fila.desenfileirar().await {
                        Some(q) => q,
                        None => continue,
                    }
                };

                // Envia o quadro via transporte
                let resultado = {
                    let mut cam = cam.lock().await;
                    if let Some(writer) = cam.writer() {
                        writer.send_encrypted(&quadro).await
                    } else {
                        Err(anyhow::anyhow!("Transport writer not available"))
                    }
                };

                match resultado {
                    Ok(()) => {
                        let len = quadro.len() as u64;
                        tx_bytes.fetch_add(len, Ordering::Relaxed);
                        bytes_since_update += len;
                    }
                    Err(e) => {
                        warn!("Erro ao enviar quadro: {}", e);
                        fechando.store(true, Ordering::Relaxed);
                        break;
                    }
                }

                // Atualiza taxa de transferência (bps) a cada segundo
                if last_bps_update.elapsed() >= Duration::from_secs(1) {
                    let bps = bytes_since_update * 8;
                    tx_bps.store(bps as u32, Ordering::Relaxed);
                    bytes_since_update = 0;
                    last_bps_update = std::time::Instant::now();
                }
            }
            debug!("Escritor task finalizada");
        })
    }

    /// Inicia a tarefa do leitor (reader task) que lê do transporte e processa mensagens.
    pub fn iniciar_leitor(&mut self) -> JoinHandle<()> {
        let cam = self.cam.clone();
        let fechando = self.fechando.clone();
        let rx_bytes = self.rx_bytes.clone();
        let rx_bps = self.rx_bps.clone();
        let ultimo_rx_ms = self.ultimo_rx_ms.clone();

        tokio::spawn(async move {
            debug!("Leitor task iniciada para peer");
            let mut last_bps_update = std::time::Instant::now();
            let mut bytes_since_update: u64 = 0;

            loop {
                if fechando.load(Ordering::Relaxed) {
                    debug!("Leitor task encerrando (fechando=true)");
                    break;
                }

                // Lê o próximo registro do transporte
                let mensagem = {
                    let mut cam = cam.lock().await;
                    if let Some(reader) = cam.reader() {
                        reader.receive_encrypted().await
                    } else {
                        Err(anyhow::anyhow!("Transport reader not available"))
                    }
                };

                match mensagem {
                    Ok(dados) => {
                        let len = dados.len() as u64;
                        rx_bytes.fetch_add(len, Ordering::Relaxed);
                        // Atualiza timestamp do último RX
                        let agora = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as i64;
                        ultimo_rx_ms.store(agora, Ordering::Relaxed);

                        // TODO: Processar a mensagem (quadros, keepalive, ARQ, etc.)
                        // Por agora, apenas conta os bytes

                        bytes_since_update += len;
                    }
                    Err(e) => {
                        warn!("Erro ao receber dados: {}", e);
                        fechando.store(true, Ordering::Relaxed);
                        break;
                    }
                }

                // Atualiza taxa de transferência (bps) a cada segundo
                if last_bps_update.elapsed() >= Duration::from_secs(1) {
                    let bps = bytes_since_update * 8;
                    rx_bps.store(bps as u32, Ordering::Relaxed);
                    bytes_since_update = 0;
                    last_bps_update = std::time::Instant::now();
                }
            }
            debug!("Leitor task finalizada");
        })
    }
}

/// Uma mensagem da fase de dados, já decifrada e validada.
#[derive(Debug, Clone)]
pub enum Mensagem {
    /// Kind 0: os quadros, na ordem.
    Quadros(Vec<Vec<u8>>),
    /// Kind 3: responda já com `responder_keepalive` e a mesma sequência.
    Keepalive(u32),
    /// Kind 7: a resposta a um pedido; entregue ao `Ping`.
    Resposta(u32),
    /// Kind 0x4c46: bloco de transferência de arquivo entre dois larperRadmin.
    Arquivo(Vec<u8>),
    /// Outro kind: ignore.
    Desconhecido(u16),
}

/// Os quadros de um kind 0 já validado.
#[derive(Debug, Clone)]
pub struct Quadros {
    pub quadros: Vec<Vec<u8>>,
}
