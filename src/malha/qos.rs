//! QoS / DSCP para sockets dos túneis.

use crate::Result;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Aplica QoS/DSCP no socket.
pub fn aplicar(handle: &std::os::unix::io::RawFd, ativo: bool) -> Result<()> {
    if !ativo {
        return Ok(());
    }
    // DSCP EF (Expedited Forwarding) = 0x2E = 46
    let dscp = 46 << 2; // DSCP no byte ToS
    unsafe {
        let _ = libc::setsockopt(
            *handle,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            &dscp as *const _ as *const libc::c_void,
            std::mem::size_of_val(&dscp) as libc::socklen_t,
        );
    }
    Ok(())
}

pub fn aplicar_ipv6(handle: &std::os::unix::io::RawFd, ativo: bool) -> Result<()> {
    if !ativo {
        return Ok(());
    }
    // DSCP EF no IPv6 (Traffic Class)
    let tc = 46 << 2;
    let tc_val = tc as libc::c_int;
    unsafe {
        let _ = libc::setsockopt(
            *handle,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            &tc_val as *const _ as *const libc::c_void,
            std::mem::size_of_val(&tc_val) as libc::socklen_t,
        );
    }
    Ok(())
}
