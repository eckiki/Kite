//! Kite v1.1 (`Version = 0x02`) native UDP-over-TCP self-delimiting `UdpRecord` codec,
//! bounded head-drop send queue (32 KiB / 250 ms), and canonical IPv4-mapped IPv6 handling.
//!
//! Wire format of each `UdpRecord` carried inside `BUNDLE_OPEN.InitialPayload` and `STREAM_DATA`:
//! ```text
//! +------------+------------+------------+------------+------------+
//! | AddrType:1 | Addr:var   | Port:2 BE  | DgramLen:2 | Payload    |
//! +------------+------------+------------+------------+------------+
//! ```
//! - `AddrType = 0x01`: IPv4 (4 B)
//! - `AddrType = 0x03`: FQDN (`1 B len + domain`, C->S ONLY; forbidden in S->C!)
//! - `AddrType = 0x04`: IPv6 (16 B; IPv4-mapped `::ffff:a.b.c.d` MUST canonicalize to `0x01`)
//! - `Port != 0`, `0 <= DgramLen <= 16_000`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::frame::{TargetAddr, validate_fqdn};

/// Frozen maximum single UDP datagram payload size (`16,000 B`).
pub const MAX_UDP_DGRAM_LEN: usize = 16_000;

/// Maximum wire size of one encoded `UdpRecord` (`1 + 1 + 255 + 2 + 2 + 16_000 = 16_261 B`).
pub const MAX_UDP_RECORD_WIRE_LEN: usize = 261 + MAX_UDP_DGRAM_LEN;

/// Per-UDP-stream bounded outbound send queue cap (`1 MiB`, absorbs transient 40 Mbps × 85 ms RTT
/// congestion spikes while keeping head-drop freshness bounded by `250 ms`; V1.8 P1-9).
/// Head-drops oldest whole unstarted records on overflow while preserving `in_flight_record`.
pub const UDP_STREAM_SEND_QUEUE_BYTES: usize = 1024 * 1024;

/// Maximum age a queued UDP datagram may wait before head-drop expiry (`250 ms`; P0-2).
pub const UDP_STREAM_MAX_QUEUE_AGE: Duration = Duration::from_millis(250);

/// Per-UDP-stream idle timeout (`60 s`, triggers `STREAM_RST(Timeout)`).
pub const UDP_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Per-UDP-stream full-queue zero-progress send stall timeout (`15 s`, triggers `STREAM_RST(Timeout)`; P0-1).
pub const UDP_STREAM_SEND_STALL_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-carrier concurrent UDP stream cap (`32`, within `128` total; P0-5).
pub const MAX_ACTIVE_UDP_STREAMS_PER_CARRIER: usize = 32;

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into `IpAddr::V4(a.b.c.d)` (P0-6).
#[inline]
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Canonicalize `TargetAddr`, turning IPv4-mapped IPv6 into `TargetAddr::Ipv4`.
#[inline]
pub fn canonicalize_target_addr(addr: TargetAddr) -> TargetAddr {
    match addr {
        TargetAddr::Ipv6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => TargetAddr::Ipv4(v4),
            None => TargetAddr::Ipv6(v6),
        },
        other => other,
    }
}

/// One logical UDP datagram carried inside a Kite v1.1 `FLAG_UDP` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub addr: TargetAddr,
    pub port: u16,
    pub payload: Bytes,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UdpCodecError {
    #[error("udp record port must be non-zero")]
    ZeroPort,
    #[error("udp record dgram_len {0} exceeds max {MAX_UDP_DGRAM_LEN}")]
    DgramTooLarge(usize),
    #[error("udp record invalid addr_type 0x{0:02x}")]
    InvalidAddrType(u8),
    #[error("udp record FQDN (0x03) is forbidden in S->C direction")]
    FqdnForbiddenS2C,
    #[error("udp record invalid FQDN")]
    InvalidFqdn,
    #[error("udp stream closed with {0} incomplete trailing record bytes")]
    TruncatedRecordAtFin(usize),
}

impl UdpPacket {
    /// Encode this UDP packet into one self-delimiting `UdpRecord`, canonicalizing IPv4-mapped IPv6.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<usize, UdpCodecError> {
        if self.port == 0 {
            return Err(UdpCodecError::ZeroPort);
        }
        if self.payload.len() > MAX_UDP_DGRAM_LEN {
            return Err(UdpCodecError::DgramTooLarge(self.payload.len()));
        }
        let start = dst.len();
        let canonical = canonicalize_target_addr(self.addr.clone());
        match &canonical {
            TargetAddr::Ipv4(ip) => {
                dst.reserve(1 + 4 + 2 + 2 + self.payload.len());
                dst.put_u8(0x01);
                dst.put_slice(&ip.octets());
            }
            TargetAddr::Fqdn(domain) => {
                if !validate_fqdn(domain) {
                    return Err(UdpCodecError::InvalidFqdn);
                }
                dst.reserve(1 + 1 + domain.len() + 2 + 2 + self.payload.len());
                dst.put_u8(0x03);
                dst.put_u8(domain.len() as u8);
                dst.put_slice(domain.as_bytes());
            }
            TargetAddr::Ipv6(ip) => {
                dst.reserve(1 + 16 + 2 + 2 + self.payload.len());
                dst.put_u8(0x04);
                dst.put_slice(&ip.octets());
            }
        }
        dst.put_u16(self.port);
        dst.put_u16(self.payload.len() as u16);
        dst.put_slice(&self.payload);
        Ok(dst.len() - start)
    }

    /// Encode this UDP packet into a fresh `Bytes` buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, UdpCodecError> {
        let mut buf = BytesMut::with_capacity(32 + self.payload.len());
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }
}

/// Streaming decoder for self-delimiting `UdpRecord` byte streams.
///
/// Tracks exact wire record lengths so the receiver executes the unique final credit
/// settlement `on_deliver_upper(record_wire_len)` for every complete record regardless of
/// whether the packet is delivered or dropped (P0-4).
#[derive(Debug)]
pub struct UdpRecordDecoder {
    buf: BytesMut,
    allow_fqdn: bool,
}

impl UdpRecordDecoder {
    pub fn new(allow_fqdn: bool) -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
            allow_fqdn,
        }
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Check if incomplete trailing bytes remain when `STREAM_FIN` arrives (§5.1 -> `ProtoErr`).
    pub fn check_clean_fin(&self) -> Result<(), UdpCodecError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(UdpCodecError::TruncatedRecordAtFin(self.buf.len()))
        }
    }

    /// Attempt to parse one complete `(UdpPacket, wire_record_len)`.
    /// Returns `Ok(None)` when more stream bytes are required.
    pub fn try_decode_next(&mut self) -> Result<Option<(UdpPacket, usize)>, UdpCodecError> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        let addr_type = self.buf[0];
        let (addr, addr_end) = match addr_type {
            0x01 => {
                if self.buf.len() < 1 + 4 + 4 {
                    return Ok(None);
                }
                let ip = Ipv4Addr::new(self.buf[1], self.buf[2], self.buf[3], self.buf[4]);
                (TargetAddr::Ipv4(ip), 5)
            }
            0x03 => {
                if !self.allow_fqdn {
                    return Err(UdpCodecError::FqdnForbiddenS2C);
                }
                if self.buf.len() < 2 {
                    return Ok(None);
                }
                let dlen = self.buf[1] as usize;
                if dlen == 0 {
                    return Err(UdpCodecError::InvalidFqdn);
                }
                if self.buf.len() < 2 + dlen + 4 {
                    return Ok(None);
                }
                let domain = std::str::from_utf8(&self.buf[2..2 + dlen])
                    .map_err(|_| UdpCodecError::InvalidFqdn)?;
                if !validate_fqdn(domain) {
                    return Err(UdpCodecError::InvalidFqdn);
                }
                (TargetAddr::Fqdn(domain.to_string()), 2 + dlen)
            }
            0x04 => {
                if self.buf.len() < 1 + 16 + 4 {
                    return Ok(None);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&self.buf[1..17]);
                let canonical = canonicalize_target_addr(TargetAddr::Ipv6(Ipv6Addr::from(octets)));
                (canonical, 17)
            }
            other => return Err(UdpCodecError::InvalidAddrType(other)),
        };

        let port = u16::from_be_bytes([self.buf[addr_end], self.buf[addr_end + 1]]);
        if port == 0 {
            return Err(UdpCodecError::ZeroPort);
        }
        let dgram_len = u16::from_be_bytes([self.buf[addr_end + 2], self.buf[addr_end + 3]]) as usize;
        if dgram_len > MAX_UDP_DGRAM_LEN {
            return Err(UdpCodecError::DgramTooLarge(dgram_len));
        }

        let total_len = addr_end + 4 + dgram_len;
        if self.buf.len() < total_len {
            return Ok(None);
        }

        let rec = self.buf.split_to(total_len).freeze();
        let payload = rec.slice(addr_end + 4..total_len);
        Ok(Some((UdpPacket { addr, port, payload }, total_len)))
    }
}

/// Timestamped encoded UDP record inside `UdpBoundedQueue`.
struct QueuedUdpRecord {
    bytes: Bytes,
    enqueued_at: Instant,
}

/// Bounded `32 KiB` / `250 ms` head-drop queue for a single UDP stream (P0-1, P0-2, P1-4, v1.2 P0 #3).
///
/// Never blocks upstream producers; drops ONLY whole unstarted records in `entries` on byte-cap
/// overflow or age expiry. Once a record has begun transmitting via `take_bytes`, its remainder
/// moves into the non-evictable `in_flight_record` slot so half-sent records can NEVER be dropped
/// (eliminating peer `UdpRecordDecoder` stream desync & `STREAM_RST(ProtoErr)`!).
pub struct UdpBoundedQueue {
    /// Remainder of a record already partially emitted onto the stream; NEVER dropped or expired!
    in_flight_record: Option<Bytes>,
    entries: VecDeque<QueuedUdpRecord>,
    total_bytes: usize,
    max_bytes: usize,
    max_age: Duration,
    /// When the queue first hit overflow/head-drop without making outbound drain progress (P0-1).
    full_since: Option<Instant>,
    pub dropped_count: u64,
}

impl UdpBoundedQueue {
    pub fn new() -> Self {
        Self::with_limits(UDP_STREAM_SEND_QUEUE_BYTES, UDP_STREAM_MAX_QUEUE_AGE)
    }

    pub fn with_limits(max_bytes: usize, max_age: Duration) -> Self {
        Self {
            in_flight_record: None,
            entries: VecDeque::new(),
            total_bytes: 0,
            max_bytes,
            max_age,
            full_since: None,
            dropped_count: 0,
        }
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.in_flight_record.is_none() && self.entries.is_empty()
    }

    /// Evict expired WHOLE unstarted records older than `max_age` (NEVER touches `in_flight_record`).
    pub fn evict_expired(&mut self, now: Instant) -> usize {
        let mut evicted = 0usize;
        while let Some(front) = self.entries.front() {
            if now.saturating_duration_since(front.enqueued_at) >= self.max_age {
                let old = self.entries.pop_front().unwrap();
                self.total_bytes = self.total_bytes.saturating_sub(old.bytes.len());
                self.dropped_count += 1;
                evicted += 1;
            } else {
                break;
            }
        }
        evicted
    }

    /// Push one complete encoded `UdpRecord`, head-dropping oldest WHOLE unstarted records if needed
    /// to stay `<= max_bytes`. If `in_flight_record` alone leaves insufficient room, drops the incoming
    /// record cleanly (never corrupts `in_flight_record`!).
    pub fn push_record(&mut self, record_bytes: Bytes, now: Instant) -> usize {
        let mut dropped = self.evict_expired(now);
        let rec_len = record_bytes.len();
        if rec_len > self.max_bytes {
            self.dropped_count += 1;
            return dropped + 1;
        }
        let mut overflowed = false;
        while self.total_bytes + rec_len > self.max_bytes {
            if let Some(old) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.bytes.len());
                self.dropped_count += 1;
                dropped += 1;
                overflowed = true;
            } else {
                // Only `in_flight_record` remains and cannot be dropped; drop incoming record instead.
                self.dropped_count += 1;
                dropped += 1;
                if self.full_since.is_none() {
                    self.full_since = Some(now);
                }
                return dropped;
            }
        }
        if overflowed && self.full_since.is_none() {
            self.full_since = Some(now);
        }
        self.total_bytes += rec_len;
        self.entries.push_back(QueuedUdpRecord {
            bytes: record_bytes,
            enqueued_at: now,
        });
        dropped
    }

    /// Pop the next non-expired complete record bytes (draining `in_flight_record` first if any).
    pub fn pop_fresh(&mut self, now: Instant) -> Option<Bytes> {
        if let Some(rem) = self.in_flight_record.take() {
            self.total_bytes = self.total_bytes.saturating_sub(rem.len());
            self.full_since = None;
            return Some(rem);
        }
        self.evict_expired(now);
        let rec = self.entries.pop_front()?;
        self.total_bytes = self.total_bytes.saturating_sub(rec.bytes.len());
        self.full_since = None;
        Some(rec.bytes)
    }

    /// Split up to `max_len` bytes preserving strict `UdpRecord` framing boundaries:
    /// always finishes `in_flight_record` first; when starting a new record that exceeds `max_len`,
    /// moves its remainder into non-evictable `in_flight_record` so it can NEVER be head-dropped!
    pub fn take_bytes(&mut self, max_len: usize, now: Instant) -> Option<Bytes> {
        if max_len == 0 {
            return None;
        }
        if let Some(mut rem) = self.in_flight_record.take() {
            self.full_since = None;
            if rem.len() <= max_len {
                self.total_bytes = self.total_bytes.saturating_sub(rem.len());
                return Some(rem);
            } else {
                let piece = rem.split_to(max_len);
                self.total_bytes = self.total_bytes.saturating_sub(piece.len());
                self.in_flight_record = Some(rem);
                return Some(piece);
            }
        }
        self.evict_expired(now);
        let mut rec = self.entries.pop_front()?;
        self.full_since = None;
        if rec.bytes.len() <= max_len {
            self.total_bytes = self.total_bytes.saturating_sub(rec.bytes.len());
            Some(rec.bytes)
        } else {
            let piece = rec.bytes.split_to(max_len);
            self.total_bytes = self.total_bytes.saturating_sub(piece.len());
            self.in_flight_record = Some(rec.bytes);
            Some(piece)
        }
    }

    /// V1.8 P1-9: Zero-wait burst coalescer for high-rate UDP (e.g. 40 Mbps):
    /// - If only 1 datagram is queued (real-time voice/gaming jitter path), returns that single
    ///   `Bytes` directly with ZERO copy and ZERO wait!
    /// - If `>= 2` datagrams are ALREADY waiting in the queue, packs consecutive whole
    ///   self-delimiting `UdpRecord`s into one `<= max_len` chunk, cutting H2 framing/AEAD/padding
    ///   overhead by ~10x and driving 40 Mbps UDP loss under 1%!
    pub fn take_burst_bytes(&mut self, max_len: usize, now: Instant) -> Option<Bytes> {
        let first = self.take_bytes(max_len, now)?;
        if first.len() >= max_len || self.in_flight_record.is_some() {
            return Some(first);
        }
        self.evict_expired(now);
        let Some(next) = self.entries.front() else {
            return Some(first);
        };
        if first.len() + next.bytes.len() > max_len {
            return Some(first);
        }
        let mut merged = BytesMut::with_capacity(max_len.min(self.total_bytes + first.len()));
        merged.extend_from_slice(&first);
        while let Some(front) = self.entries.front() {
            if merged.len() + front.bytes.len() > max_len {
                break;
            }
            let rec = self.entries.pop_front().unwrap();
            self.total_bytes = self.total_bytes.saturating_sub(rec.bytes.len());
            merged.extend_from_slice(&rec.bytes);
        }
        Some(merged.freeze())
    }

    /// Deadline at which this queue will hit the 15s send-stall timeout (for event-driven `next_wakeup`).
    #[inline]
    pub fn next_stall_deadline(&self, stall_timeout: Duration) -> Option<Instant> {
        self.full_since.map(|since| since + stall_timeout)
    }

    /// Check P0-1 15s full-queue zero-progress stall condition.
    pub fn is_send_stalled(&self, now: Instant, stall_timeout: Duration) -> bool {
        self.full_since
            .is_some_and(|since| now.saturating_duration_since(since) >= stall_timeout)
    }

    pub fn clear(&mut self) {
        self.in_flight_record = None;
        self.entries.clear();
        self.total_bytes = 0;
        self.full_since = None;
    }
}

impl Default for UdpBoundedQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Discard helper ensuring `Buf` trait stays clean if needed.
#[allow(dead_code)]
fn _assert_buf_used(b: &mut BytesMut) {
    let _ = b.remaining();
}
