//! Four-step anti-SSRF resolver and IP address policy (§7.4).
//!
//! 1. Single asynchronous DNS resolution.
//! 2. Extract embedded IPv4 from `::ffff:0:0/96` (IPv4-mapped) and RFC 6052 `64:ff9b::/96`
//!    and validate against the full IPv4 blacklist; unconditionally reject RFC 8215 `64:ff9b:1::/48`.
//! 3. Validate against full IPv4/IPv6 blacklists:
//!    - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
//!      `169.254.0.0/16`, `100.64.0.0/10`, `100.100.100.200/32`, `0.0.0.0/8`,
//!      `224.0.0.0/4`, `240.0.0.0/4`
//!    - IPv6: `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`
//! 4. Dial only validated `SocketAddr` directly (never re-resolve by name).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

use crate::DEFAULT_CONNECT_TIMEOUT_MS;
use crate::frame::TargetAddr;

/// Errors returned by SSRF validation and outbound dialing.
#[derive(Debug, thiserror::Error)]
pub enum SsrfError {
    #[error("target address blocked by SSRF policy: {0}")]
    Blocked(String),
    #[error("DNS resolution failed: {0}")]
    DnsFailed(std::io::Error),
    #[error("DNS returned no addresses")]
    NoAddresses,
    #[error("outbound TCP connect timed out")]
    Timeout,
    #[error("outbound TCP connect refused/failed: {0}")]
    ConnectFailed(std::io::Error),
}

/// Check if an IPv4 address is forbidden by the §7.4 blacklist.
pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (CGNAT) — also covers 100.100.100.200/32 (Alibaba Cloud metadata)
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return true;
    }
    // Explicit 100.100.100.200/32 check for audit clarity
    if o == [100, 100, 100, 200] {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12
    if o[0] == 172 && (o[1] & 0xF0) == 16 {
        return true;
    }
    // 192.168.0.0/16
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255)
    if o[0] >= 224 {
        return true;
    }
    false
}

/// Check if an IPv6 address is forbidden by the §7.4 blacklist (including NAT64 & IPv4-mapped).
pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();

    // ::/128 (unspecified) and ::1/128 (loopback)
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }

    // fc00::/7 (Unique Local Address)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }

    // fe80::/10 (Link-Local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }

    // ff00::/8 (Multicast)
    if (segs[0] & 0xff00) == 0xff00 {
        return true;
    }

    // RFC 8215 64:ff9b:1::/48 — unconditional full-range reject
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }

    // ::ffff:0:0/96 (IPv4-mapped) — extract lower 32 bits and validate against IPv4 blacklist
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0xffff
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    // RFC 6052 64:ff9b::/96 (Well-Known NAT64 prefix) — extract lower 32 bits and validate
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    false
}

/// Check whether an `IpAddr` is blocked by the §7.4 SSRF policy.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Check whether an `IpAddr` is blocked, optionally allowing loopback for local test harnesses only.
pub fn validate_ip(ip: IpAddr, allow_loopback_for_tests: bool) -> Result<(), SsrfError> {
    if allow_loopback_for_tests && ip.is_loopback() {
        return Ok(());
    }
    if is_blocked_ip(ip) {
        return Err(SsrfError::Blocked(ip.to_string()));
    }
    Ok(())
}

/// Resolve a `TargetAddr` via a single DNS lookup and filter every resolved IP against §7.4.
///
/// If a hostname resolves to multiple A/AAAA records and ANY record is blocked or ALL records
/// are blocked:
/// - Rejects any blocked address; if all resolved addresses are blocked, returns `SsrfError::Blocked`.
/// - Returns only validated `SocketAddr`s so Step 4 dials them directly with zero re-resolution.
pub async fn resolve_and_validate(
    target: &TargetAddr,
    port: u16,
    allow_loopback_for_tests: bool,
) -> Result<Vec<SocketAddr>, SsrfError> {
    match target {
        TargetAddr::Ipv4(ip) => {
            validate_ip(IpAddr::V4(*ip), allow_loopback_for_tests)?;
            Ok(vec![SocketAddr::new(IpAddr::V4(*ip), port)])
        }
        TargetAddr::Ipv6(ip) => {
            validate_ip(IpAddr::V6(*ip), allow_loopback_for_tests)?;
            Ok(vec![SocketAddr::new(IpAddr::V6(*ip), port)])
        }
        TargetAddr::Fqdn(host) => {
            let addrs: Vec<SocketAddr> = lookup_host((host.as_str(), port))
                .await
                .map_err(SsrfError::DnsFailed)?
                .collect();
            if addrs.is_empty() {
                return Err(SsrfError::NoAddresses);
            }
            let mut valid = Vec::with_capacity(addrs.len());
            let mut blocked_sample: Option<String> = None;
            for addr in addrs {
                match validate_ip(addr.ip(), allow_loopback_for_tests) {
                    Ok(()) => valid.push(addr),
                    Err(_) => {
                        if blocked_sample.is_none() {
                            blocked_sample = Some(addr.ip().to_string());
                        }
                    }
                }
            }
            if valid.is_empty() {
                return Err(SsrfError::Blocked(
                    blocked_sample.unwrap_or_else(|| host.clone()),
                ));
            }
            Ok(valid)
        }
    }
}

/// Four-step SSRF-safe dialer: single DNS resolution, full validation, direct `SocketAddr` connect
/// within `connect_timeout` (`T_connect_max = 10,000 ms` by default).
pub async fn connect_validated(
    target: &TargetAddr,
    port: u16,
    connect_timeout: Option<Duration>,
    allow_loopback_for_tests: bool,
) -> Result<TcpStream, SsrfError> {
    let deadline = connect_timeout.unwrap_or(Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS));
    let fut = async {
        let addrs = resolve_and_validate(target, port, allow_loopback_for_tests).await?;
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(SsrfError::ConnectFailed(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "no reachable address")
        })))
    };

    timeout(deadline, fut).await.map_err(|_| SsrfError::Timeout)?
}
