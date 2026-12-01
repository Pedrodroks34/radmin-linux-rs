use crate::Result;
use std::fs::{File, OpenOptions};
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::info;

const TUNSETIFF: u64 = 0x400454ca;
const ETHERNET_TAM_MIN_QUADRO: usize = 60;
const ETHERNET_TAM_MAX_QUADRO: usize = 1514;
const ETHERNET_TAM_CABECALHO: usize = 14;
const ETHERNET_TAM_ARP: usize = 28;
const ETHERNET_TIPO_IPV4: u16 = 0x0800;
const ETHERNET_TIPO_ARP: u16 = 0x0806;
const ARP_OP_PEDIDO: u16 = 1;
const ARP_OP_RESPOSTA: u16 = 2;
const MAC_BROADCAST: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
const MAC_ZERO: [u8; 6] = [0; 6];
const IP_BROADCAST: [u8; 4] = [255, 255, 255, 255];
const IP_REDE_BROADCAST: [u8; 4] = [26, 255, 255, 255];
const PREFIXO_REDE: u8 = 8;
const MAX_VIZINHOS: usize = 1024;
const MAX_LOCAIS: usize = 16;
const INSISTENCIA: u8 = 16;

type IfReq = libc::ifreq;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub fn do_vip(vip: [u8; 4]) -> Self {
        Self([0x02, 0x1a, 0x1a, vip[1], vip[2], vip[3]])
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ip4(pub [u8; 4]);

impl Ip4 {
    pub fn broadcast() -> Self {
        Self(IP_BROADCAST)
    }

    pub fn na_rede(&self, outro: &Ip4) -> bool {
        self.0[0] == 26 && outro.0[0] == 26
    }
}

#[derive(Debug, Clone)]
pub struct TapConfig {
    pub nome: String,
    pub vip: [u8; 4],
    pub mac: Option<[u8; 6]>,
    pub ipv6: Option<[u8; 16]>,
    pub ipv6_prefixo: u8,
    pub rotas_grupo: bool,
    pub anexar_existente: bool,
}

impl Default for TapConfig {
    fn default() -> Self {
        Self {
            nome: "radminvpn0".to_string(),
            vip: [26, 0, 0, 1],
            mac: None,
            ipv6: None,
            ipv6_prefixo: 128,
            rotas_grupo: false,
            anexar_existente: false,
        }
    }
}

pub fn nome_valido(nome: &str) -> bool {
    if nome.is_empty() || nome.len() >= 16 {
        return false;
    }
    if nome == "." || nome == ".." {
        return false;
    }
    nome.bytes()
        .all(|c| c > 0x20 && c < 0x7f && c != b'/' && c != b':')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ArpOp {
    Pedido = 1,
    Resposta = 2,
}

#[derive(Debug, Clone)]
pub struct ArpPacket {
    pub mac_remetente: Mac,
    pub ip_remetente: Ip4,
    pub mac_alvo: Mac,
    pub ip_alvo: Ip4,
    pub op: ArpOp,
}

fn ler_arp(quadro: &[u8]) -> Option<ArpPacket> {
    if quadro.len() < ETHERNET_TAM_CABECALHO + ETHERNET_TAM_ARP {
        return None;
    }
    let ethertype = u16::from_be_bytes([quadro[12], quadro[13]]);
    if ethertype != ETHERNET_TIPO_ARP {
        return None;
    }
    let arp = &quadro[ETHERNET_TAM_CABECALHO..][..ETHERNET_TAM_ARP];
    let op = u16::from_be_bytes([arp[6], arp[7]]);
    Some(ArpPacket {
        mac_remetente: Mac(arp[8..14].try_into().ok()?),
        ip_remetente: Ip4(arp[14..18].try_into().ok()?),
        mac_alvo: Mac(arp[18..24].try_into().ok()?),
        ip_alvo: Ip4(arp[24..28].try_into().ok()?),
        op: match op {
            1 => ArpOp::Pedido,
            2 => ArpOp::Resposta,
            _ => return None,
        },
    })
}

fn arp_pedido(eu: Mac, vip: Ip4, alvo_ip: Ip4) -> [u8; ETHERNET_TAM_ARP] {
    let mut p = [0u8; ETHERNET_TAM_ARP];
    p[0..2].copy_from_slice(&0u16.to_be_bytes());
    p[2..4].copy_from_slice(&ETHERNET_TIPO_IPV4.to_be_bytes());
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&ARP_OP_PEDIDO.to_be_bytes());
    p[8..14].copy_from_slice(&eu.0);
    p[14..18].copy_from_slice(&vip.0);
    p[18..24].copy_from_slice(&MAC_ZERO);
    p[24..28].copy_from_slice(&alvo_ip.0);
    p
}

fn arp_resposta(eu: Mac, vip: Ip4, alvo_mac: Mac, alvo_ip: Ip4) -> [u8; ETHERNET_TAM_ARP] {
    let mut p = [0u8; ETHERNET_TAM_ARP];
    p[0..2].copy_from_slice(&0u16.to_be_bytes());
    p[2..4].copy_from_slice(&ETHERNET_TIPO_IPV4.to_be_bytes());
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&ARP_OP_RESPOSTA.to_be_bytes());
    p[8..14].copy_from_slice(&eu.0);
    p[14..18].copy_from_slice(&vip.0);
    p[18..24].copy_from_slice(&alvo_mac.0);
    p[24..28].copy_from_slice(&alvo_ip.0);
    p
}

fn montar_cabecalho_ethernet(out: &mut [u8], dst: Mac, src: Mac, tipo: u16) {
    out[0..6].copy_from_slice(&dst.0);
    out[6..12].copy_from_slice(&src.0);
    out[12..14].copy_from_slice(&tipo.to_be_bytes());
}

fn destino_ethernet(quadro: &[u8]) -> Option<Mac> {
    if quadro.len() < 6 {
        return None;
    }
    Some(Mac(quadro[0..6].try_into().ok()?))
}

fn origem_ethernet(quadro: &[u8]) -> Option<Mac> {
    if quadro.len() < 12 {
        return None;
    }
    Some(Mac(quadro[6..12].try_into().ok()?))
}

fn ipv4_do_quadro(quadro: &[u8]) -> Option<(Ip4, Ip4, &[u8])> {
    if quadro.len() < ETHERNET_TAM_CABECALHO + 20 {
        return None;
    }
    let ethertype = u16::from_be_bytes([quadro[12], quadro[13]]);
    if ethertype != ETHERNET_TIPO_IPV4 {
        return None;
    }
    let ip = &quadro[ETHERNET_TAM_CABECALHO..];
    let origem = Ip4(ip[12..16].try_into().ok()?);
    let destino = Ip4(ip[16..20].try_into().ok()?);
    let cabecalho_len = (ip[0] & 0x0f) as usize * 4;
    let dados = &ip[cabecalho_len..];
    Some((origem, destino, dados))
}

fn mac_de_grupo(destino: Ip4) -> Option<Mac> {
    if destino.0[0] < 224 || destino.0[0] > 239 {
        return None;
    }
    Some(Mac([
        0x01,
        0x00,
        0x5e,
        destino.0[1] & 0x7f,
        destino.0[2],
        destino.0[3],
    ]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Vizinho {
    pub ip: Ip4,
    pub mac: Option<Mac>,
    pub espera: u8,
}

impl Default for Vizinho {
    fn default() -> Self {
        Self {
            ip: Ip4([0, 0, 0, 0]),
            mac: None,
            espera: 0,
        }
    }
}

/// Ponte entre quadros Ethernet do motor e pacotes IP de uma interface camada 3.
pub struct Ponte {
    pub eu: Mac,
    pub vip: Ip4,
    pub vizinhos: [Vizinho; MAX_VIZINHOS],
    pub locais: [[u8; ETHERNET_TAM_ARP]; MAX_LOCAIS],
    pub primeiro: usize,
    pub n_locais: usize,
}

impl Ponte {
    pub fn init(eu: Mac, vip: Ip4) -> Self {
        Self {
            eu,
            vip,
            vizinhos: core::array::from_fn(|_| Vizinho::default()),
            locais: [[0; ETHERNET_TAM_ARP]; MAX_LOCAIS],
            primeiro: 0,
            n_locais: 0,
        }
    }

    pub fn de_ip(&mut self, pacote: &[u8], out: &mut [u8]) -> Option<usize> {
        if pacote.len() < 20 {
            return None;
        }
        let (_, dst, dados) = ipv4_do_quadro(pacote)?;
        let total = pacote.len();
        if total > ETHERNET_TAM_MAX_QUADRO - ETHERNET_TAM_CABECALHO
            || out.len() < ETHERNET_TAM_CABECALHO + total
        {
            return None;
        }
        let mac_dst = mac_de_grupo(dst).or_else(|| self.resolver(dst))?;
        montar_cabecalho_ethernet(out, mac_dst, self.eu, ETHERNET_TIPO_IPV4);
        out[ETHERNET_TAM_CABECALHO..][..total].copy_from_slice(pacote);
        Some(ETHERNET_TAM_CABECALHO + total)
    }

    pub fn para_ip<'a>(&mut self, quadro: &'a [u8]) -> Option<&'a [u8]> {
        if quadro.len() > ETHERNET_TAM_MAX_QUADRO {
            return None;
        }
        if let Some(arp) = ler_arp(quadro) {
            self.aprender(arp.ip_remetente, arp.mac_remetente);
            if arp.op == ArpOp::Pedido && arp.ip_alvo == self.eu_ip() {
                self.enfileirar(arp_resposta(
                    self.eu,
                    self.vip,
                    arp.mac_remetente,
                    arp.ip_remetente,
                ));
            }
            return None;
        }
        let dst = destino_ethernet(quadro)?;
        if dst != self.eu && !dst.is_multicast() {
            return None;
        }
        let (origem, _, dados) = ipv4_do_quadro(quadro)?;
        self.aprender(origem, origem_ethernet(quadro)?);
        Some(dados)
    }

    pub fn proximo_local(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.n_locais == 0 || out.len() < ETHERNET_TAM_ARP {
            return None;
        }
        out[..ETHERNET_TAM_ARP].copy_from_slice(&self.locais[self.primeiro]);
        self.primeiro = (self.primeiro + 1) % MAX_LOCAIS;
        self.n_locais -= 1;
        Some(ETHERNET_TAM_ARP)
    }

    pub fn tem_local(&self) -> bool {
        self.n_locais != 0
    }

    fn eu_ip(&self) -> Ip4 {
        self.vip
    }

    fn enfileirar(&mut self, quadro: [u8; ETHERNET_TAM_ARP]) {
        if self.n_locais == MAX_LOCAIS {
            return;
        }
        self.locais[(self.primeiro + self.n_locais) % MAX_LOCAIS] = quadro;
        self.n_locais += 1;
    }

    fn aprender(&mut self, ip: Ip4, mac: Mac) {
        if !ip.na_rede(&ip) || ip == self.eu_ip() || ip == Ip4(IP_REDE_BROADCAST) {
            return;
        }
        if mac.is_multicast() || mac == Mac(MAC_ZERO) {
            return;
        }
        self.vaga_mut(ip).mac = Some(mac);
    }

    fn resolver(&mut self, ip: Ip4) -> Option<Mac> {
        if !ip.na_rede(&ip) || ip == self.eu_ip() {
            return None;
        }
        let idx = self.vaga_index(ip);
        let v = &self.vizinhos[idx];
        if v.ip == ip {
            return v.mac;
        }
        self.vizinhos[idx].ip = ip;
        let v = &self.vizinhos[idx];
        if v.espera == 0 {
            self.enfileirar(arp_pedido(self.eu, self.vip, ip));
        }
        None
    }

    fn vaga_mut(&mut self, ip: Ip4) -> &mut Vizinho {
        let h = ((u32::from_be_bytes(ip.0).wrapping_mul(0x9e3779b1)) >> 22) as usize % MAX_VIZINHOS;
        for i in 0..8 {
            let idx = (h + i) % MAX_VIZINHOS;
            let v = &self.vizinhos[idx];
            if v.ip == ip || v.ip == Ip4([0, 0, 0, 0]) {
                return &mut self.vizinhos[idx];
            }
        }
        &mut self.vizinhos[h]
    }

    fn vaga_index(&self, ip: Ip4) -> usize {
        let h = ((u32::from_be_bytes(ip.0).wrapping_mul(0x9e3779b1)) >> 22) as usize % MAX_VIZINHOS;
        for i in 0..8 {
            let idx = (h + i) % MAX_VIZINHOS;
            let v = &self.vizinhos[idx];
            if v.ip == ip || v.ip == Ip4([0, 0, 0, 0]) {
                return idx;
            }
        }
        h
    }
}

#[derive(Debug, Error)]
pub enum TapError {
    #[error("permissão insuficiente para criar/acessar a interface TAP: requer sudo ou a capability CAP_NET_ADMIN (detalhes: {0})")]
    PermissionDenied(String),
    #[error("arquivo do dispositivo /dev/net/tun não encontrado no sistema: {0}")]
    DeviceNotFound(String),
    #[error("falha na chamada ioctl TUNSETIFF: {0}")]
    IoctlFailed(String),
    #[error("erro de E/S no dispositivo TAP: {0}")]
    Io(#[from] std::io::Error),
    #[error("canal de TAP mock desconectado")]
    MockDisconnected,
}

pub struct LinuxTap {
    name: String,
    async_fd: AsyncFd<File>,
}

impl LinuxTap {
    pub fn open(dev_name: &str) -> std::result::Result<Self, TapError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => TapError::PermissionDenied(e.to_string()),
                std::io::ErrorKind::NotFound => TapError::DeviceNotFound(e.to_string()),
                _ => TapError::Io(e),
            })?;

        let fd = file.as_raw_fd();

        let mut ifr: IfReq = unsafe { std::mem::zeroed() };
        ifr.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;

        let name_bytes = dev_name.as_bytes();
        let max_len = ifr.ifr_name.len() - 1;
        let len = name_bytes.len().min(max_len);

        for (i, &b) in name_bytes[..len].iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }

        let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::EPERM)
                || last_err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(TapError::PermissionDenied(last_err.to_string()));
            }
            return Err(TapError::IoctlFailed(last_err.to_string()));
        }

        let assigned_name = unsafe {
            std::ffi::CStr::from_ptr(ifr.ifr_name.as_ptr())
                .to_string_lossy()
                .into_owned()
        };

        info!("Interface TAP Linux criada com sucesso: {}", assigned_name);

        let async_fd = unsafe { AsyncFd::register(file) }
            .map_err(|e| TapError::Io(std::io::Error::other(e.to_string())))?;
        Ok(Self {
            name: assigned_name,
            async_fd,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn read_frame(&self, buf: &mut [u8]) -> std::result::Result<usize, TapError> {
        loop {
            let mut guard = self.async_fd.readable().await?;
            let fd = self.async_fd.get_ref().as_raw_fd();
            let ret = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };

            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Err(TapError::Io(err));
            }

            return Ok(ret as usize);
        }
    }

    pub async fn write_frame(&self, frame: &[u8]) -> std::result::Result<usize, TapError> {
        loop {
            let mut guard = self.async_fd.writable().await?;
            let fd = self.async_fd.get_ref().as_raw_fd();
            let ret =
                unsafe { libc::write(fd, frame.as_ptr() as *const libc::c_void, frame.len()) };

            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Err(TapError::Io(err));
            }

            return Ok(ret as usize);
        }
    }
}

pub struct MockTap {
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    injected_tx: mpsc::Sender<Vec<u8>>,
    outbound_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl MockTap {
    pub fn new() -> (Self, Arc<MockTapEndpoint>) {
        let (to_kernel_tx, to_kernel_rx) = mpsc::channel(128);
        let (from_kernel_tx, from_kernel_rx) = mpsc::channel(128);

        let device = Self {
            tx: from_kernel_tx.clone(),
            rx: tokio::sync::Mutex::new(to_kernel_rx),
            injected_tx: to_kernel_tx,
            outbound_rx: tokio::sync::Mutex::new(from_kernel_rx),
        };

        let endpoint = Arc::new(MockTapEndpoint {
            send_to_tap: device.injected_tx.clone(),
        });

        (device, endpoint)
    }

    pub async fn read_frame(&self, buf: &mut [u8]) -> std::result::Result<usize, TapError> {
        let mut rx = self.rx.lock().await;
        let frame = rx.recv().await.ok_or(TapError::MockDisconnected)?;
        let len = frame.len().min(buf.len());
        buf[..len].copy_from_slice(&frame[..len]);
        Ok(len)
    }

    pub async fn write_frame(&self, frame: &[u8]) -> std::result::Result<usize, TapError> {
        self.tx
            .send(frame.to_vec())
            .await
            .map_err(|_| TapError::MockDisconnected)?;
        Ok(frame.len())
    }

    pub async fn recv_outbound(&self) -> Option<Vec<u8>> {
        let mut rx = self.outbound_rx.lock().await;
        rx.recv().await
    }

    pub async fn inject_inbound(&self, frame: Vec<u8>) -> Result<()> {
        self.injected_tx
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("Mock TAP channel closed"))?;
        Ok(())
    }
}

pub struct MockTapEndpoint {
    send_to_tap: mpsc::Sender<Vec<u8>>,
}

impl MockTapEndpoint {
    pub async fn inject_frame(&self, frame: Vec<u8>) -> Result<()> {
        self.send_to_tap
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("Mock TAP closed"))?;
        Ok(())
    }
}

pub enum AnyTap {
    Linux(LinuxTap),
    Mock(MockTap),
}

impl AnyTap {
    pub async fn read_frame(&self, buf: &mut [u8]) -> std::result::Result<usize, TapError> {
        match self {
            AnyTap::Linux(t) => t.read_frame(buf).await,
            AnyTap::Mock(m) => m.read_frame(buf).await,
        }
    }

    pub async fn write_frame(&self, frame: &[u8]) -> std::result::Result<usize, TapError> {
        match self {
            AnyTap::Linux(t) => t.write_frame(frame).await,
            AnyTap::Mock(m) => m.write_frame(frame).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mock_tap_read_write() {
        let (tap, endpoint) = MockTap::new();

        let test_eth_frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x28,
        ];

        endpoint.inject_frame(test_eth_frame.clone()).await.unwrap();

        let mut read_buf = [0u8; 1514];
        let n = tap.read_frame(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf[..n], &test_eth_frame[..]);

        let reply = vec![0x00, 0x01, 0x02, 0x03];
        tap.write_frame(&reply).await.unwrap();
        let outbound = tap.recv_outbound().await.unwrap();
        assert_eq!(outbound, reply);
    }

    #[test]
    fn test_nome_valido() {
        assert!(nome_valido("radminvpn0"));
        assert!(nome_valido("larper%d"));
        assert!(nome_valido("a"));
        assert!(nome_valido("123456789012345"));
        assert!(!nome_valido(""));
        assert!(!nome_valido("1234567890123456"));
        assert!(!nome_valido("radmin vpn"));
        assert!(!nome_valido("radmin/vpn"));
        assert!(!nome_valido("radmin:0"));
        assert!(!nome_valido("."));
        assert!(!nome_valido(".."));
    }

    #[test]
    fn test_mac_do_vip() {
        let mac = Mac::do_vip([26, 10, 20, 30]);
        assert_eq!(mac.0, [0x02, 0x1a, 0x1a, 0x0a, 0x14, 0x1e]);
    }

    #[test]
    fn test_ponte_responde_arp_e_aprende_vizinhos() {
        let eu = Mac::do_vip([26, 40, 50, 60]);
        let ip_remetente = Ip4([26, 10, 20, 30]);
        let mac_remetente = Mac::do_vip([26, 10, 20, 30]);

        let arp_payload = arp_pedido(mac_remetente, ip_remetente, Ip4([26, 40, 50, 60]));
        let resposta_esperada =
            arp_resposta(eu, Ip4([26, 40, 50, 60]), mac_remetente, ip_remetente);

        let mut quadro = [0u8; ETHERNET_TAM_MAX_QUADRO];
        montar_cabecalho_ethernet(
            &mut quadro,
            Mac(MAC_BROADCAST),
            mac_remetente,
            ETHERNET_TIPO_ARP,
        );
        quadro[ETHERNET_TAM_CABECALHO..][..ETHERNET_TAM_ARP].copy_from_slice(&arp_payload);
        let total = ETHERNET_TAM_CABECALHO + ETHERNET_TAM_ARP;

        let mut ponte = Ponte::init(eu, Ip4([26, 40, 50, 60]));
        let mut out = [0u8; ETHERNET_TAM_MAX_QUADRO];

        let resultado = ponte.para_ip(&quadro[..total]);
        assert!(resultado.is_none());
        let n = ponte.proximo_local(&mut out).unwrap();
        assert_eq!(n, ETHERNET_TAM_ARP);

        let mut resposta_frame = [0u8; ETHERNET_TAM_MAX_QUADRO];
        montar_cabecalho_ethernet(&mut resposta_frame, mac_remetente, eu, ETHERNET_TIPO_ARP);
        resposta_frame[ETHERNET_TAM_CABECALHO..][..ETHERNET_TAM_ARP]
            .copy_from_slice(&resposta_esperada);
        let resposta_total = ETHERNET_TAM_CABECALHO + ETHERNET_TAM_ARP;
        assert_eq!(
            &out[..n],
            &resposta_frame[ETHERNET_TAM_CABECALHO..][..ETHERNET_TAM_ARP]
        );
        assert!(!ponte.tem_local());
    }

    #[test]
    fn test_ponte_pacote_ip_para_maquina_aprende_mac() {
        let eu = Mac::do_vip([26, 40, 50, 60]);
        let mac_origem = Mac::do_vip([26, 10, 20, 30]);

        let mut quadro = [0u8; ETHERNET_TAM_MAX_QUADRO];
        montar_cabecalho_ethernet(&mut quadro, eu, mac_origem, ETHERNET_TIPO_IPV4);
        let pacote_ip = b"HTTP/1.1 200 OK";
        let ip_header = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 26, 10, 20, 30,
            26, 40, 50, 60,
        ];
        let mut corpo = [0u8; 35];
        corpo[..20].copy_from_slice(&ip_header);
        corpo[20..].copy_from_slice(pacote_ip);
        let total = ETHERNET_TAM_CABECALHO + corpo.len();
        quadro[ETHERNET_TAM_CABECALHO..][..corpo.len()].copy_from_slice(&corpo);

        let mut ponte = Ponte::init(eu, Ip4([26, 40, 50, 60]));

        let resultado = ponte.para_ip(&quadro[..total]);
        assert!(resultado.is_some());
        assert_eq!(resultado.unwrap(), pacote_ip);
        assert!(!ponte.tem_local());
    }

    #[test]
    fn test_ponte_destino_desconhecido_nao_retorna_mac() {
        let eu = Mac::do_vip([26, 40, 50, 60]);
        let _ip_alvo = Ip4([26, 0, 1, 1]);

        let mut ponte = Ponte::init(eu, Ip4([26, 40, 50, 60]));
        let mut out = [0u8; ETHERNET_TAM_MAX_QUADRO];

        let pacote_ip = [0u8; 20];

        let resultado = ponte.de_ip(&pacote_ip, &mut out);
        assert!(resultado.is_none());
        assert!(!ponte.tem_local());
    }
}

#[cfg(test)]
mod abi_tests {
    use super::*;

    #[test]
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    fn ifreq_has_kernel_size_and_flags_offset() {
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
        assert_eq!(std::mem::offset_of!(IfReq, ifr_name), 0);
        assert_eq!(std::mem::offset_of!(IfReq, ifr_ifru), 16);
    }

    #[tokio::test]
    #[ignore = "requer /dev/net/tun e CAP_NET_ADMIN"]
    async fn open_tap_device_with_privileges() {
        let tap = LinuxTap::open("radtst0").expect("TAP deve abrir com privilégios");
        assert_eq!(tap.name(), "radtst0");
    }
}
