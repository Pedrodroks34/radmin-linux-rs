pub mod ipc;

use crate::peer::manager::{PeerManager, Role};
use crate::protocol::control::{
    build_sh1_blob, build_sh3_blob, build_sh5_blob, parse_sh2_blob, parse_sh4_blob, AcaoRede,
    BuscaPublica, NetworksChanges, PapelRede, PublicNetworks, RespostaRede,
};
use crate::protocol::tlv::TlvTag;
use crate::session::{ControlConnection, SessionManager};
use crate::tunnel::{Tunnel, TunnelConfig};
use crate::Result;
use ipc::{IpcCommand, IpcHandler, IpcResponse, IpcServer};
use openssl::bn::{BigNum, BigNumContext};
use openssl::sha::sha1;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::{error, info, warn};

const CRC64_WE_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut j = 0usize;
        while j < 8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0x42F0E1EBA9EA3693;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc64_we(data: &[u8]) -> u64 {
    let mut crc: u64 = 0xFFFFFFFFFFFFFFFF;
    for &byte in data {
        let index = ((crc ^ byte as u64) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC64_WE_TABLE[index];
    }
    crc ^ 0xFFFFFFFFFFFFFFFF
}

fn build_identity_bytes(id: u64) -> [u8; 8] {
    let le = id.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0usize;
    while i < 4 {
        out[2 * i] = le[2 * i + 1];
        out[2 * i + 1] = le[2 * i];
        i += 1;
    }
    out
}

fn network_id_from_name(name: &str) -> u64 {
    let mut utf16_bytes = Vec::new();
    for c in name.encode_utf16() {
        utf16_bytes.push((c & 0xFF) as u8);
        utf16_bytes.push((c >> 8) as u8);
    }
    crc64_we(&utf16_bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

pub struct DaemonContext {
    pub connected: AtomicBool,
    pub virtual_ip: Mutex<Option<Ipv4Addr>>,
    pub active_network: Mutex<Option<String>>,
    pub joined_networks: Mutex<Vec<String>>,
    pub session_mgr: Mutex<Option<SessionManager>>,
    pub tunnel: Mutex<Option<Tunnel>>,
    pub config: crate::config::Config,
    pub control_conn: Mutex<Option<ControlConnection>>,
    pub peer_manager: Mutex<PeerManager>,
    request_counter: Mutex<u64>,
    pending_requests:
        Mutex<std::collections::HashMap<u64, tokio::sync::oneshot::Sender<RespostaRede>>>,
    pub notification_receiver: Mutex<Option<mpsc::UnboundedReceiver<NetworksChanges>>>,
    self_ref: Mutex<Weak<DaemonContext>>,
}

impl DaemonContext {
    fn next_request_id(&self) -> u64 {
        let mut counter = self.request_counter.blocking_lock();
        *counter = counter.wrapping_add(1);
        if *counter == 0 {
            *counter = 1;
        }
        *counter
    }

    async fn send_and_receive(
        &self,
        msg: crate::protocol::control::ControlMessage,
    ) -> Result<RespostaRede> {
        let mut ctrl = self.control_conn.lock().await;
        let mut control_conn = match ctrl.take() {
            Some(c) => c,
            None => {
                return Err(anyhow::anyhow!("Conexão de controle não estabelecida"));
            }
        };

        if !control_conn.is_active() {
            let server_addr = self.config.server.address.clone();
            if let Err(e) = control_conn.connect(&server_addr).await {
                *ctrl = Some(control_conn);
                return Err(anyhow::anyhow!(
                    "Falha ao conectar canal de controle: {}",
                    e
                ));
            }
        }

        control_conn.send_message(&msg.to_bytes()).await?;

        let response_bytes = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            control_conn.recv_message(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout aguardando resposta"))?
        .map_err(|e| anyhow::anyhow!("Falha ao receber resposta: {}", e))?;

        *ctrl = Some(control_conn);

        let tlv_msg = crate::protocol::tlv::TlvMessage::parse(&response_bytes)?;
        let resposta = RespostaRede::from_tlv(&tlv_msg)?;
        Ok(resposta)
    }

    pub async fn poll_notifications(&self) -> Option<NetworksChanges> {
        let mut rx = self.notification_receiver.lock().await;
        rx.as_mut().and_then(|r| r.try_recv().ok())
    }

    async fn private_join_flow(&self, network_name: &str, password: &str) -> Result<RespostaRede> {
        let network_id = network_id_from_name(network_name);
        let identity_bytes = build_identity_bytes(network_id);

        let mut ctrl = self.control_conn.lock().await;
        let mut control_conn = match ctrl.take() {
            Some(c) => c,
            None => {
                return Err(anyhow::anyhow!("Conexão de controle não estabelecida"));
            }
        };

        if !control_conn.is_active() {
            let server_addr = format!("{}:{}", self.config.server.address, self.config.server.port);
            if let Err(e) = control_conn.connect(&server_addr).await {
                *ctrl = Some(control_conn);
                return Err(anyhow::anyhow!(
                    "Falha ao conectar canal de controle: {}",
                    e
                ));
            }
        }

        let sh1_blob = build_sh1_blob(&identity_bytes);

        let msg_bytes = {
            let mut msg = crate::protocol::tlv::TlvMessage::new();
            msg.records.push(crate::protocol::tlv::TlvRecord::new_u32(
                TlvTag(0x0100030D),
                39,
            ));
            if password.is_empty() {
                msg.records.push(crate::protocol::tlv::TlvRecord::new_raw(
                    TlvTag(0x0100030E),
                    Vec::new(),
                ));
            } else {
                msg.records.push(crate::protocol::tlv::TlvRecord::new_raw(
                    TlvTag(0x0100030E),
                    sh1_blob,
                ));
            }
            msg.to_bytes()
        };

        control_conn.send_message(&msg_bytes).await?;
        let response_bytes = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            control_conn.recv_message(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout aguardando SH-2"))?
        .map_err(|e| anyhow::anyhow!("Falha ao receber SH-2: {}", e))?;

        let tlv_msg = crate::protocol::tlv::TlvMessage::parse(&response_bytes)?;
        let sh2_blob = tlv_msg
            .get_buffer(TlvTag(0x0100030F))
            .ok_or_else(|| anyhow::anyhow!("op 40 sem SH-2 blob"))?;
        let (prime, salt) = parse_sh2_blob(sh2_blob)?;

        let n = BigNum::from_slice(&prime)
            .map_err(|e| anyhow::anyhow!("falha ao carregar primo N: {e}"))?;
        let mut ctx =
            BigNumContext::new().map_err(|e| anyhow::anyhow!("falha ao criar BN ctx: {e}"))?;

        let mut rng_buf = [0u8; 64];
        openssl::rand::rand_bytes(&mut rng_buf)
            .map_err(|e| anyhow::anyhow!("falha no CSPRNG: {e}"))?;
        let mut a_secret = BigNum::from_slice(&rng_buf[..32])
            .map_err(|e| anyhow::anyhow!("falha ao criar expoente a: {e}"))?;
        let one = BigNum::from_u32(1).map_err(|e| anyhow::anyhow!("falha ao criar BN 1: {e}"))?;
        let mut n_minus_1 =
            BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN n-1: {e}"))?;
        n_minus_1
            .checked_sub(&n, &one)
            .map_err(|e| anyhow::anyhow!("falha ao calcular N-1: {e}"))?;
        if &a_secret <= &one || &a_secret >= &n_minus_1 {
            a_secret = BigNum::from_u32(2)
                .map_err(|e| anyhow::anyhow!("falha ao criar expoente a: {e}"))?;
        }

        let g = BigNum::from_u32(5).map_err(|e| anyhow::anyhow!("falha ao criar BN g: {e}"))?;
        let mut a_public =
            BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN A: {e}"))?;
        a_public
            .mod_exp(&g, &a_secret, &n, &mut ctx)
            .map_err(|e| anyhow::anyhow!("falha ao calcular A: {e}"))?;
        let mut a_bytes = a_public.to_vec();
        if a_bytes.len() > 192 {
            a_bytes = a_bytes[a_bytes.len() - 192..].to_vec();
        }
        while a_bytes.len() < 192 {
            a_bytes.insert(0, 0);
        }

        let sh3_blob = build_sh3_blob(&a_bytes);

        let msg_bytes = {
            let mut msg = crate::protocol::tlv::TlvMessage::new();
            msg.records.push(crate::protocol::tlv::TlvRecord::new_u32(
                TlvTag(0x0100030D),
                39,
            ));
            msg.records.push(crate::protocol::tlv::TlvRecord::new_raw(
                TlvTag(0x01000310),
                sh3_blob,
            ));
            msg.to_bytes()
        };

        control_conn.send_message(&msg_bytes).await?;
        let response_bytes = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            control_conn.recv_message(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout aguardando SH-4"))?
        .map_err(|e| anyhow::anyhow!("Falha ao receber SH-4: {}", e))?;

        let tlv_msg = crate::protocol::tlv::TlvMessage::parse(&response_bytes)?;
        let sh4_blob = tlv_msg
            .get_buffer(TlvTag(0x01000311))
            .ok_or_else(|| anyhow::anyhow!("op 40 sem SH-4 blob"))?;
        let b_bytes = parse_sh4_blob(&sh4_blob)?;

        let b = BigNum::from_slice(&b_bytes)
            .map_err(|e| anyhow::anyhow!("falha ao carregar B: {e}"))?;

        let mut inner = Vec::new();
        inner.extend_from_slice(&identity_bytes);
        inner.push(b':');
        inner.extend_from_slice(password.as_bytes());
        let h1 = sha1(&inner);

        let mut x_buf = Vec::new();
        x_buf.extend_from_slice(&salt);
        x_buf.extend_from_slice(&h1);
        let x_bytes = sha1(&x_buf);
        let x = BigNum::from_slice(&x_bytes)
            .map_err(|e| anyhow::anyhow!("falha ao carregar x: {e}"))?;

        let k = BigNum::from_u32(3).map_err(|e| anyhow::anyhow!("falha ao criar BN k: {e}"))?;
        let mut v = BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN v: {e}"))?;
        v.mod_exp(&g, &x, &n, &mut ctx)
            .map_err(|e| anyhow::anyhow!("falha ao calcular v: {e}"))?;

        let mut kv = BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN kv: {e}"))?;
        kv.mod_mul(&k, &v, &n, &mut ctx)
            .map_err(|e| anyhow::anyhow!("falha ao calcular kv: {e}"))?;

        let mut base = BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN base: {e}"))?;
        base.mod_sub(&b, &kv, &n, &mut ctx)
            .map_err(|e| anyhow::anyhow!("falha ao calcular base: {e}"))?;

        let pad_a = {
            let mut padded = vec![0u8; 192usize.saturating_sub(a_bytes.len())];
            padded.extend_from_slice(&a_bytes);
            padded
        };
        let pad_b = {
            let mut padded = vec![0u8; 192usize.saturating_sub(b_bytes.len())];
            padded.extend_from_slice(&b_bytes);
            padded
        };
        let mut u_buf = Vec::new();
        u_buf.extend_from_slice(&pad_a);
        u_buf.extend_from_slice(&pad_b);
        let u_digest = sha1(&u_buf);
        let u = BigNum::from_slice(&u_digest)
            .map_err(|e| anyhow::anyhow!("falha ao calcular u: {e}"))?;

        let mut ux = BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN ux: {e}"))?;
        ux.checked_mul(&u, &x, &mut ctx)
            .map_err(|e| anyhow::anyhow!("falha ao calcular u*x: {e}"))?;

        let mut exp = BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN exp: {e}"))?;
        exp.checked_add(&a_secret, &ux)
            .map_err(|e| anyhow::anyhow!("falha ao calcular a+u*x: {e}"))?;

        let mut s = BigNum::new().map_err(|e| anyhow::anyhow!("falha ao criar BN S: {e}"))?;
        s.mod_exp(&base, &exp, &n, &mut ctx)
            .map_err(|e| anyhow::anyhow!("falha ao calcular S: {e}"))?;

        let s_bytes = {
            let mut padded = vec![0u8; 192usize.saturating_sub(s.to_vec().len())];
            padded.extend_from_slice(&s.to_vec());
            padded
        };

        let k_full = {
            let mut out = [0u8; 40];
            let mut buf0 = Vec::new();
            buf0.extend_from_slice(&s_bytes);
            buf0.extend_from_slice(&0u32.to_be_bytes());
            let k0 = sha1(&buf0);
            out[..20].copy_from_slice(&k0);
            let mut buf1 = Vec::new();
            buf1.extend_from_slice(&s_bytes);
            buf1.extend_from_slice(&1u32.to_be_bytes());
            let k1 = sha1(&buf1);
            out[20..40].copy_from_slice(&k1);
            out
        };

        let n_bytes = n.to_vec();
        let h_n = sha1(&n_bytes);
        let h_g = sha1(&[5u8]);
        let mut h_xor = [0u8; 20];
        for i in 0..20 {
            h_xor[i] = h_n[i] ^ h_g[i];
        }
        let h_i = sha1(&identity_bytes);

        let mut m1_buf = Vec::new();
        m1_buf.extend_from_slice(&h_xor);
        m1_buf.extend_from_slice(&h_i);
        m1_buf.extend_from_slice(&salt);
        m1_buf.extend_from_slice(&a_bytes);
        m1_buf.extend_from_slice(&b_bytes);
        m1_buf.extend_from_slice(&k_full);
        let m1 = sha1(&m1_buf);

        let sh5_blob = build_sh5_blob(&m1);

        let msg_bytes = {
            let mut msg = crate::protocol::tlv::TlvMessage::new();
            msg.records.push(crate::protocol::tlv::TlvRecord::new_u32(
                TlvTag(0x0100030D),
                39,
            ));
            msg.records.push(crate::protocol::tlv::TlvRecord::new_raw(
                TlvTag(0x01000312),
                sh5_blob,
            ));
            msg.to_bytes()
        };

        control_conn.send_message(&msg_bytes).await?;
        let response_bytes = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            control_conn.recv_message(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timeout aguardando resposta_rede"))?
        .map_err(|e| anyhow::anyhow!("Falha ao receber resposta_rede: {}", e))?;

        *ctrl = Some(control_conn);

        let tlv_msg = crate::protocol::tlv::TlvMessage::parse(&response_bytes)?;
        let resposta = RespostaRede::from_tlv(&tlv_msg)?;
        Ok(resposta)
    }
}

impl IpcHandler for DaemonContext {
    fn handle(
        &self,
        cmd: IpcCommand,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + '_>> {
        let is_connected = self.connected.load(Ordering::SeqCst);

        Box::pin(async move {
            match cmd {
                IpcCommand::QueryStatus => {
                    let vip_str = self.virtual_ip.lock().await.map(|ip| ip.to_string());
                    let net = self.active_network.lock().await.clone();
                    IpcResponse::Status {
                        connected: is_connected,
                        virtual_ip: vip_str,
                        active_network: net,
                        peers_online: if is_connected { 1 } else { 0 },
                    }
                }
                IpcCommand::SwitchPower { enable } => {
                    if enable {
                        if is_connected {
                            return IpcResponse::Success {
                                message: "Daemon já está conectado".to_string(),
                            };
                        }
                        info!("Comando SwitchPower(true): conectando túnel e sessão...");
                        let assigned_ip = Ipv4Addr::new(26, 100, 200, 1);
                        *self.virtual_ip.lock().await = Some(assigned_ip);

                        let t_cfg = TunnelConfig {
                            local_ip: Some(assigned_ip.to_string()),
                            ..Default::default()
                        };
                        let mut t = Tunnel::new(t_cfg);
                        if let Err(e) = t.open() {
                            warn!("Aviso ao abrir interface TAP (requer root): {}", e);
                        }
                        *self.tunnel.lock().await = Some(t);

                        let control_conn = ControlConnection::new(
                            self.config.identity.device_id.clone(),
                            self.config.identity.password.clone(),
                        );
                        *self.control_conn.lock().await = Some(control_conn);

                        self.connected.store(true, Ordering::SeqCst);

                        let (tx, rx) = mpsc::unbounded_channel();
                        *self.notification_receiver.lock().await = Some(rx);
                        let context_ref = self.self_ref.lock().await.upgrade().unwrap();
                        let tx_clone = tx.clone();
                        tokio::spawn(async move {
                            let mut interval =
                                tokio::time::interval(std::time::Duration::from_millis(500));
                            loop {
                                interval.tick().await;
                                if !context_ref.connected.load(Ordering::SeqCst) {
                                    break;
                                }
                                let mut ctrl = match context_ref.control_conn.try_lock() {
                                    Ok(c) => c,
                                    Err(_) => continue,
                                };
                                let mut conn = match ctrl.take() {
                                    Some(c) => c,
                                    None => continue,
                                };
                                drop(ctrl);
                                let result = tokio::time::timeout(
                                    std::time::Duration::from_millis(800),
                                    conn.recv_message(),
                                )
                                .await;
                                *context_ref.control_conn.lock().await = Some(conn);
                                match result {
                                    Ok(Ok(bytes)) => {
                                        if let Ok(tlv) =
                                            crate::protocol::tlv::TlvMessage::parse(&bytes)
                                        {
                                            if tlv
                                                .get_buffer(crate::protocol::TlvTag(0x0000131F))
                                                .is_some()
                                            {
                                                if let Ok(changes) = NetworksChanges::from_tlv(&tlv)
                                                {
                                                    let _ = tx_clone.send(changes);
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        });

                        IpcResponse::Success {
                            message: format!("Conectado com sucesso com IP {}", assigned_ip),
                        }
                    } else {
                        info!("Comando SwitchPower(false): desconectando...");
                        self.connected.store(false, Ordering::SeqCst);
                        *self.virtual_ip.lock().await = None;
                        *self.active_network.lock().await = None;
                        if let Some(mut sess) = self.session_mgr.lock().await.take() {
                            let _ = sess.disconnect().await;
                        }
                        if let Some(mut ctrl) = self.control_conn.lock().await.take() {
                            ctrl.close().await;
                        }
                        *self.tunnel.lock().await = None;
                        IpcResponse::Success {
                            message: "Desconectado com sucesso".to_string(),
                        }
                    }
                }
                IpcCommand::Disconnect => {
                    info!("Comando Disconnect recebido");
                    self.connected.store(false, Ordering::SeqCst);
                    *self.virtual_ip.lock().await = None;
                    *self.active_network.lock().await = None;
                    if let Some(mut sess) = self.session_mgr.lock().await.take() {
                        let _ = sess.disconnect().await;
                    }
                    if let Some(mut ctrl) = self.control_conn.lock().await.take() {
                        ctrl.close().await;
                    }
                    *self.tunnel.lock().await = None;
                    IpcResponse::Success {
                        message: "Desconectado com sucesso".to_string(),
                    }
                }
                IpcCommand::JoinNetwork {
                    network_name,
                    password,
                } => {
                    info!("Comando JoinNetwork recebido: {}", network_name);
                    if network_name.trim().is_empty() {
                        return IpcResponse::Error {
                            code: 400,
                            message: "Nome da rede não pode ser vazio".to_string(),
                        };
                    }
                    if password.trim().is_empty() {
                        return IpcResponse::Error {
                            code: 400,
                            message: "Senha da rede não pode ser vazia".to_string(),
                        };
                    }

                    match self.private_join_flow(&network_name, &password).await {
                        Ok(response) => {
                            if response.erro.is_some() {
                                return IpcResponse::Error {
                                    code: 500,
                                    message: format!(
                                        "Falha ao entrar na rede: erro {:?}",
                                        response.erro
                                    ),
                                };
                            }
                            let mut nets = self.joined_networks.lock().await;
                            if !nets.contains(&network_name) {
                                nets.push(network_name.clone());
                            }
                            *self.active_network.lock().await = Some(network_name.clone());
                            IpcResponse::Success {
                                message: format!("Entrou na rede '{}' com sucesso", network_name),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            code: 500,
                            message: format!("Falha ao entrar na rede: {}", e),
                        },
                    }
                }
                IpcCommand::CreateNetwork {
                    network_name,
                    password,
                } => {
                    info!("Comando CreateNetwork recebido: {}", network_name);
                    if network_name.trim().is_empty() {
                        return IpcResponse::Error {
                            code: 400,
                            message: "Nome da rede não pode ser vazio".to_string(),
                        };
                    }
                    if password.len() < 6 {
                        return IpcResponse::Error {
                            code: 400,
                            message: "A senha da rede deve conter pelo menos 6 caracteres"
                                .to_string(),
                        };
                    }

                    let mut ctrl = self.control_conn.lock().await;
                    let mut control_conn = match ctrl.take() {
                        Some(c) => c,
                        None => {
                            return IpcResponse::Error {
                                code: 500,
                                message: "Conexão de controle não estabelecida".to_string(),
                            };
                        }
                    };

                    if !control_conn.is_active() {
                        let server_addr = self.config.server.address.clone();
                        if let Err(e) = control_conn.connect(&server_addr).await {
                            *ctrl = Some(control_conn);
                            return IpcResponse::Error {
                                code: 500,
                                message: format!("Falha ao conectar canal de controle: {}", e),
                            };
                        }
                    }

                    let nid = uuid::Uuid::new_v4().as_u128();
                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::Criar,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: nid.to_le_bytes(),
                        papel: PapelRede::Administrador,
                        rid: None,
                    };

                    let result = control_conn.send_message(&msg.to_bytes()).await;
                    *ctrl = Some(control_conn);

                    match result {
                        Ok(_) => {
                            let mut nets = self.joined_networks.lock().await;
                            if !nets.contains(&network_name) {
                                nets.push(network_name.clone());
                            }
                            *self.active_network.lock().await = Some(network_name.clone());
                            IpcResponse::Success {
                                message: format!("Rede '{}' criada com sucesso", network_name),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            code: 500,
                            message: format!("Falha ao criar rede: {}", e),
                        },
                    }
                }
                IpcCommand::LeaveNetwork { network_id } => {
                    info!("Comando LeaveNetwork recebido: ID {}", network_id);

                    let mut ctrl = self.control_conn.lock().await;
                    let mut control_conn = match ctrl.take() {
                        Some(c) => c,
                        None => {
                            *self.active_network.lock().await = None;
                            return IpcResponse::Success {
                                message: format!("Saiu da rede ID {} (local)", network_id),
                            };
                        }
                    };

                    if !control_conn.is_active() {
                        let server_addr = self.config.server.address.clone();
                        if let Err(_e) = control_conn.connect(&server_addr).await {
                            *ctrl = Some(control_conn);
                            *self.active_network.lock().await = None;
                            return IpcResponse::Success {
                                message: format!("Saiu da rede ID {} (local)", network_id),
                            };
                        }
                    }

                    let active_net = self.active_network.lock().await.clone();
                    let nid = if let Some(name) = active_net {
                        uuid::Uuid::new_v4().as_u128()
                    } else {
                        uuid::Uuid::new_v4().as_u128()
                    };

                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::Sair,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: nid.to_le_bytes(),
                        papel: PapelRede::Membro,
                        rid: None,
                    };

                    let result = control_conn.send_message(&msg.to_bytes()).await;
                    *ctrl = Some(control_conn);

                    *self.active_network.lock().await = None;
                    let msg = if result.is_ok() {
                        format!("Saiu da rede ID {} com sucesso", network_id)
                    } else {
                        format!("Saiu da rede ID {} (local)", network_id)
                    };
                    IpcResponse::Success { message: msg }
                }
                IpcCommand::EnumNetworks => {
                    let mut ctrl = self.control_conn.lock().await;
                    let mut control_conn = match ctrl.take() {
                        Some(c) => c,
                        None => {
                            let nets = self.joined_networks.lock().await.clone();
                            return IpcResponse::NetworkList { networks: nets };
                        }
                    };

                    if !control_conn.is_active() {
                        let server_addr = self.config.server.address.clone();
                        if let Err(_e) = control_conn.connect(&server_addr).await {
                            *ctrl = Some(control_conn);
                            let nets = self.joined_networks.lock().await.clone();
                            return IpcResponse::NetworkList { networks: nets };
                        }
                    }

                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::Entrar,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: [0u8; 16],
                        papel: PapelRede::Membro,
                        rid: None,
                    };

                    let result = control_conn.send_message(&msg.to_bytes()).await;
                    *ctrl = Some(control_conn);

                    let nets = self.joined_networks.lock().await.clone();
                    IpcResponse::NetworkList { networks: nets }
                }
                IpcCommand::GetNodeInfo { node_id } => IpcResponse::NodeInfo {
                    node_id,
                    virtual_ip: Some(format!("26.0.0.{}", node_id % 250 + 1)),
                    online: true,
                },
                IpcCommand::ManageNetwork {
                    action,
                    network_id,
                    target_rid: _,
                    password: _,
                } => {
                    info!(
                        "Comando ManageNetwork recebido: ação {:?}, rede {:x}",
                        action, network_id
                    );
                    match action {
                        ipc::NetworkAction::Leave => {
                            *self.active_network.lock().await = None;
                        }
                        ipc::NetworkAction::Delete => {
                            *self.active_network.lock().await = None;
                        }
                        _ => {}
                    }
                    IpcResponse::NetworkActionResult {
                        success: true,
                        message: format!("Ação {:?} executada na rede {:x}", action, network_id),
                        network_id: Some(network_id),
                    }
                }
                IpcCommand::SearchNetworks { query, cursor } => {
                    info!(
                        "Comando SearchNetworks recebido: query='{}', cursor={}",
                        query, cursor
                    );
                    let mut ctrl = self.control_conn.lock().await;
                    let mut control_conn = match ctrl.take() {
                        Some(c) => c,
                        None => {
                            return IpcResponse::NetworkSearchResults {
                                networks: Vec::new(),
                                next_cursor: cursor,
                            };
                        }
                    };

                    if !control_conn.is_active() {
                        let server_addr = self.config.server.address.clone();
                        if let Err(_e) = control_conn.connect(&server_addr).await {
                            *ctrl = Some(control_conn);
                            return IpcResponse::NetworkSearchResults {
                                networks: Vec::new(),
                                next_cursor: cursor,
                            };
                        }
                    }

                    let busca = BuscaPublica {
                        id: self.next_request_id(),
                        cursor,
                        texto: query,
                    };
                    let mut msg = crate::protocol::tlv::TlvMessage::new();
                    busca.to_tlv(&mut msg);

                    let result = control_conn.send_message(&msg.to_bytes()).await;

                    let response_bytes = match result {
                        Ok(_) => tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            control_conn.recv_message(),
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("Timeout aguardando PublicNetworks"))
                        .and_then(|r| {
                            r.map_err(|e| anyhow::anyhow!("Falha ao receber PublicNetworks: {}", e))
                        }),
                        Err(e) => Err(anyhow::anyhow!("Falha ao enviar BuscaPublica: {}", e)),
                    };

                    *ctrl = Some(control_conn);

                    match response_bytes {
                        Ok(bytes) => match crate::protocol::tlv::TlvMessage::parse(&bytes) {
                            Ok(tlv_msg) => match PublicNetworks::from_tlv(&tlv_msg) {
                                Ok(public_networks) => {
                                    let mut results = Vec::new();
                                    for rede in public_networks.redes {
                                        results.push(ipc::NetworkInfo {
                                            nid: network_id_from_name(&rede.nome) as u128,
                                            name: rede.nome,
                                            network_type: "public".to_string(),
                                            member_count: rede.membros,
                                            role: "member".to_string(),
                                        });
                                    }
                                    IpcResponse::NetworkSearchResults {
                                        networks: results,
                                        next_cursor: public_networks.cursor,
                                    }
                                }
                                Err(_) => IpcResponse::NetworkSearchResults {
                                    networks: Vec::new(),
                                    next_cursor: cursor,
                                },
                            },
                            Err(_) => IpcResponse::NetworkSearchResults {
                                networks: Vec::new(),
                                next_cursor: cursor,
                            },
                        },
                        Err(_) => IpcResponse::NetworkSearchResults {
                            networks: Vec::new(),
                            next_cursor: cursor,
                        },
                    }
                }
                IpcCommand::ManageNetworkKick { nid, target_rid } => {
                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::Expulsar,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: nid.to_le_bytes(),
                        papel: PapelRede::Membro,
                        rid: Some(target_rid),
                    };
                    match self.send_and_receive(msg).await {
                        Ok(_) => IpcResponse::NetworkActionResult {
                            success: true,
                            message: format!("Membro removido da rede {:x}", nid),
                            network_id: Some(nid),
                        },
                        Err(e) => IpcResponse::NetworkActionResult {
                            success: false,
                            message: format!("Falha ao remover membro: {}", e),
                            network_id: Some(nid),
                        },
                    }
                }
                IpcCommand::ManageNetworkPromote { nid, target_rid } => {
                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::ConcederAdmin,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: nid.to_le_bytes(),
                        papel: PapelRede::Membro,
                        rid: Some(target_rid),
                    };
                    match self.send_and_receive(msg).await {
                        Ok(_) => IpcResponse::NetworkActionResult {
                            success: true,
                            message: format!("Membro promovido a administrador na rede {:x}", nid),
                            network_id: Some(nid),
                        },
                        Err(e) => IpcResponse::NetworkActionResult {
                            success: false,
                            message: format!("Falha ao promover membro: {}", e),
                            network_id: Some(nid),
                        },
                    }
                }
                IpcCommand::ManageNetworkDemote { nid, target_rid } => {
                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::RevogarAdmin,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: nid.to_le_bytes(),
                        papel: PapelRede::Membro,
                        rid: Some(target_rid),
                    };
                    match self.send_and_receive(msg).await {
                        Ok(_) => IpcResponse::NetworkActionResult {
                            success: true,
                            message: format!("Membro rebaixado de administrador na rede {:x}", nid),
                            network_id: Some(nid),
                        },
                        Err(e) => IpcResponse::NetworkActionResult {
                            success: false,
                            message: format!("Falha ao rebaixar membro: {}", e),
                            network_id: Some(nid),
                        },
                    }
                }
                IpcCommand::ManageNetworkDelete { nid } => {
                    let msg = crate::protocol::control::ControlMessage::ManageNetwork {
                        acao: AcaoRede::Excluir,
                        id_requisicao: self.next_request_id(),
                        contexto: self.next_request_id() as u32,
                        nid: nid.to_le_bytes(),
                        papel: PapelRede::Membro,
                        rid: None,
                    };
                    match self.send_and_receive(msg).await {
                        Ok(_) => IpcResponse::NetworkActionResult {
                            success: true,
                            message: format!("Rede {:x} excluída", nid),
                            network_id: Some(nid),
                        },
                        Err(e) => IpcResponse::NetworkActionResult {
                            success: false,
                            message: format!("Falha ao excluir rede: {}", e),
                            network_id: Some(nid),
                        },
                    }
                }
                IpcCommand::AddPeer { rid, nid } => {
                    self.peer_manager
                        .lock()
                        .await
                        .add_peer(rid, nid, Role::Initiator);
                    IpcResponse::Success {
                        message: format!("Peer {} adicionado", rid),
                    }
                }
                IpcCommand::RemovePeer { rid } => {
                    self.peer_manager.lock().await.remove_peer(rid);
                    IpcResponse::Success {
                        message: format!("Peer {} removido", rid),
                    }
                }
                IpcCommand::ListPeers => {
                    let peers = self.peer_manager.lock().await.list_peers();
                    IpcResponse::PeerList { peers }
                }
                IpcCommand::PeerSessionStatus { rid } => {
                    let guard = self.peer_manager.lock().await;
                    let session = guard.get_session(rid);
                    let state = session
                        .map(|s| format!("{:?}", s.state))
                        .unwrap_or_else(|| "not found".to_string());
                    let transport_type = session
                        .and_then(|s| s.transport_type)
                        .map(|t| format!("{:?}", t));
                    IpcResponse::PeerSessionStatus {
                        rid,
                        state,
                        transport_type,
                    }
                }
                IpcCommand::ConnectPeer { rid, nid, addr } => {
                    let result = {
                        let mut guard = self.peer_manager.lock().await;
                        guard
                            .try_connect_peer(rid, nid, addr, Role::Initiator)
                            .await
                    };
                    match result {
                        Ok((transport_type, state)) => IpcResponse::PeerSessionStatus {
                            rid,
                            state: format!("{:?}", state),
                            transport_type: Some(format!("{:?}", transport_type)),
                        },
                        Err(e) => IpcResponse::Error {
                            code: 500,
                            message: format!("Falha ao conectar peer: {}", e),
                        },
                    }
                }
                IpcCommand::InitiatePeerHandshake { rid } => {
                    match self
                        .peer_manager
                        .lock()
                        .await
                        .get_session_mut(rid)
                        .map(|s| s.initiate_handshake())
                    {
                        Some(Ok(_)) => IpcResponse::Success {
                            message: format!("Handshake iniciado para peer {}", rid),
                        },
                        Some(Err(e)) => IpcResponse::Error {
                            code: 500,
                            message: format!("Falha ao iniciar handshake: {}", e),
                        },
                        None => IpcResponse::Error {
                            code: 404,
                            message: format!("Peer {} não encontrado", rid),
                        },
                    }
                }
                IpcCommand::SendPeerData { rid, data } => {
                    let result = {
                        let mut guard = self.peer_manager.lock().await;
                        match guard.get_session_mut(rid) {
                            Some(s) => s.send_encrypted(&data).await,
                            None => Err(anyhow::anyhow!("peer not found")),
                        }
                    };
                    match result {
                        Ok(()) => IpcResponse::Success {
                            message: format!("Dados enviados para peer {}", rid),
                        },
                        Err(e) => IpcResponse::Error {
                            code: 500,
                            message: format!("Falha ao enviar dados: {}", e),
                        },
                    }
                }
            }
        })
    }
}

pub struct Daemon {
    state: DaemonState,
    context: Arc<DaemonContext>,
    socket_path: PathBuf,
    shutdown_tx: broadcast::Sender<()>,
    ipc_task: Option<tokio::task::JoinHandle<()>>,
}

impl Daemon {
    pub fn new(config: crate::config::Config) -> Self {
        let (shutdown_tx, _) = broadcast::channel(4);
        let socket_path = crate::daemon::ipc::resolve_socket_path();

        let context = Arc::new(DaemonContext {
            connected: AtomicBool::new(false),
            virtual_ip: Mutex::new(None),
            active_network: Mutex::new(None),
            joined_networks: Mutex::new(Vec::new()),
            session_mgr: Mutex::new(None),
            tunnel: Mutex::new(None),
            config,
            control_conn: Mutex::new(None),
            peer_manager: Mutex::new(PeerManager::new()),
            request_counter: Mutex::new(0),
            pending_requests: Mutex::new(std::collections::HashMap::new()),
            notification_receiver: Mutex::new(None),
            self_ref: Mutex::new(Weak::new()),
        });
        if let Ok(mut sr) = context.self_ref.try_lock() {
            *sr = Arc::downgrade(&context);
        }

        Self {
            state: DaemonState::Stopped,
            context,
            socket_path,
            shutdown_tx,
            ipc_task: None,
        }
    }

    pub fn with_ipc_socket(mut self, path: PathBuf) -> Self {
        self.socket_path = path;
        self
    }

    pub async fn start(&mut self) -> Result<()> {
        self.state = DaemonState::Starting;
        info!("Iniciando daemon do Radmin VPN...");

        let server = IpcServer::new(&self.socket_path);
        let handler = self.context.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        let handle = tokio::spawn(async move {
            if let Err(e) = server.run_loop(handler, shutdown_rx).await {
                error!("Erro fatal no servidor IPC: {}", e);
            }
        });

        self.ipc_task = Some(handle);
        self.state = DaemonState::Running;
        info!("Daemon do Radmin VPN rodando com sucesso!");
        Ok(())
    }

    pub async fn stop(&mut self) -> Result<()> {
        self.state = DaemonState::Stopping;
        info!("Parando daemon do Radmin VPN...");
        let _ = self.shutdown_tx.send(());

        if let Some(task) = self.ipc_task.take() {
            let _ = task.await;
        }

        self.context.connected.store(false, Ordering::SeqCst);
        if let Some(mut sess) = self.context.session_mgr.lock().await.take() {
            let _ = sess.disconnect().await;
        }
        *self.context.tunnel.lock().await = None;

        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }

        self.state = DaemonState::Stopped;
        info!("Daemon parado com sucesso.");
        Ok(())
    }

    pub fn state(&self) -> DaemonState {
        self.state
    }

    pub fn config(&self) -> &crate::config::Config {
        &self.context.config
    }

    pub fn context(&self) -> Arc<DaemonContext> {
        self.context.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tlv::{TlvMessage, TlvRecord, TlvTag};
    use crate::session::control_handshake::{decode_items, encode_item, find_item};
    use ipc::IpcClient;

    #[tokio::test]
    async fn test_daemon_ipc_integration() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_daemon_test_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();
        assert_eq!(daemon.state(), DaemonState::Running);

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let resp = client.send_command(&IpcCommand::QueryStatus).await.unwrap();
        match resp {
            IpcResponse::Status { connected, .. } => assert!(!connected),
            other => panic!("Esperado Status, obtido {:?}", other),
        }

        let resp_power = client
            .send_command(&IpcCommand::SwitchPower { enable: true })
            .await
            .unwrap();
        match resp_power {
            IpcResponse::Success { message } => assert!(message.contains("Conectado")),
            other => panic!("Esperado Success, obtido {:?}", other),
        }

        let resp2 = client.send_command(&IpcCommand::QueryStatus).await.unwrap();
        match resp2 {
            IpcResponse::Status {
                connected,
                virtual_ip,
                ..
            } => {
                assert!(connected);
                assert!(virtual_ip.is_some());
            }
            other => panic!("Esperado Status, obtido {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert_eq!(daemon.state(), DaemonState::Stopped);
        assert!(!sock_path.exists());
    }

    #[test]
    fn test_private_join_sh1_blob_roundtrip() {
        let identity: [u8; 8] = [0xcd, 0xef, 0x89, 0xab, 0x67, 0x45, 0x23, 0x01];
        let sh1 = build_sh1_blob(&identity);
        assert_eq!(u32::from_be_bytes([sh1[0], sh1[1], sh1[2], sh1[3]]), 1);
        let items = decode_items(&sh1[4..]).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].tag, 0x20000000);
        assert_eq!(items[0].payload, identity);
    }

    #[test]
    fn test_private_join_sh2_parse() {
        let prime = vec![0x01u8; 192];
        let salt = vec![0x02u8; 16];
        let mut sh2_blob = Vec::new();
        sh2_blob.extend_from_slice(&2u32.to_be_bytes());
        sh2_blob.extend_from_slice(&encode_item(0x30000000, &prime).unwrap());
        sh2_blob.extend_from_slice(&encode_item(0x50000000, &salt).unwrap());
        let (parsed_prime, parsed_salt) = parse_sh2_blob(&sh2_blob).unwrap();
        assert_eq!(parsed_prime, prime);
        assert_eq!(parsed_salt, salt);
    }

    #[test]
    fn test_private_join_sh3_sh5_flow() {
        let public = vec![0xAAu8; 192];
        let sh3 = build_sh3_blob(&public);
        assert_eq!(u32::from_be_bytes([sh3[0], sh3[1], sh3[2], sh3[3]]), 3);
        let items = decode_items(&sh3[4..]).unwrap();
        assert_eq!(items[0].tag, 0x60000000);
        assert_eq!(items[0].payload, public);

        let proof = vec![0xBBu8; 20];
        let sh5 = build_sh5_blob(&proof);
        assert_eq!(u32::from_be_bytes([sh5[0], sh5[1], sh5[2], sh5[3]]), 5);
        let items = decode_items(&sh5[4..]).unwrap();
        assert_eq!(items[0].tag, 0x70000000);
        assert_eq!(items[0].payload, proof);

        let sh4_blob = {
            let mut b = Vec::new();
            b.extend_from_slice(&4u32.to_be_bytes());
            b.extend_from_slice(&encode_item(0x60000000, &public).unwrap());
            b
        };
        let pub_out = parse_sh4_blob(&sh4_blob).unwrap();
        assert_eq!(pub_out, public);
    }

    #[test]
    fn test_network_id_from_name() {
        let id = network_id_from_name("lan-party-2026");
        assert_ne!(id, 0);
        let id2 = network_id_from_name("Rede Teste \u{03a9}");
        assert_ne!(id2, 0);
        assert_ne!(id, id2);
        let id3 = network_id_from_name("teste");
        assert_ne!(id3, 0);
        assert_ne!(id3, id);
        assert_ne!(id3, id2);
    }

    #[test]
    fn test_build_identity_bytes() {
        let result = build_identity_bytes(0x0123456789abcdef);
        assert_eq!(result, [0xcd, 0xef, 0x89, 0xab, 0x45, 0x67, 0x01, 0x23]);
        let result2 = build_identity_bytes(777);
        assert_eq!(result2, [0x03, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }

    #[tokio::test]
    async fn test_public_search_handler() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_search_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();
        let resp = client
            .send_command(&IpcCommand::SearchNetworks {
                query: "test".to_string(),
                cursor: 0,
            })
            .await
            .unwrap();

        match resp {
            IpcResponse::NetworkSearchResults {
                networks: _,
                next_cursor,
            } => {
                assert_eq!(next_cursor, 0);
            }
            other => panic!("Esperado NetworkSearchResults, obtido {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn test_peer_manager_add_remove_via_ipc() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_peer_ar_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let resp = client
            .send_command(&IpcCommand::AddPeer {
                rid: 42,
                nid: [1u8; 16],
            })
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Success { .. }));

        let resp = client.send_command(&IpcCommand::ListPeers).await.unwrap();
        match resp {
            IpcResponse::PeerList { peers } => assert_eq!(peers, vec![42]),
            other => panic!("Esperado PeerList, obtido {:?}", other),
        }

        let resp = client
            .send_command(&IpcCommand::RemovePeer { rid: 42 })
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Success { .. }));

        let resp = client.send_command(&IpcCommand::ListPeers).await.unwrap();
        match resp {
            IpcResponse::PeerList { peers } => assert!(peers.is_empty()),
            other => panic!("Esperado PeerList vazio, obtido {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn test_peer_session_status() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_peer_ss_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let _ = client
            .send_command(&IpcCommand::AddPeer {
                rid: 7,
                nid: [7u8; 16],
            })
            .await
            .unwrap();

        let resp = client
            .send_command(&IpcCommand::PeerSessionStatus { rid: 7 })
            .await
            .unwrap();
        match resp {
            IpcResponse::PeerSessionStatus {
                rid,
                state,
                transport_type,
            } => {
                assert_eq!(rid, 7);
                assert_eq!(state, "Disconnected");
                assert_eq!(transport_type, None);
            }
            other => panic!("Esperado PeerSessionStatus, obtido {:?}", other),
        }

        let resp = client
            .send_command(&IpcCommand::InitiatePeerHandshake { rid: 7 })
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Success { .. }));

        let resp = client
            .send_command(&IpcCommand::PeerSessionStatus { rid: 7 })
            .await
            .unwrap();
        match resp {
            IpcResponse::PeerSessionStatus {
                rid,
                state,
                transport_type,
            } => {
                assert_eq!(rid, 7);
                assert_eq!(state, "Handshaking");
                assert_eq!(transport_type, None);
            }
            other => panic!("Esperado PeerSessionStatus, obtido {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }
}
