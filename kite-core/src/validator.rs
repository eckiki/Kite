//! Receiver-side unique 4-step validation state machine, zero-memory tombstone,
//! irrevocable StreamID claim, bilateral FIN/RST/DRAIN/END_STREAM rules (§5.2).
//!
//! Strict validation order (Step 1 is NEVER exempted by stream state!):
//! 1. Structural & connection-fatal -> close TLS immediately with 0 new output bytes:
//!    - Base/optional header, Type/Flag (except `BUNDLE_OPEN=1 & 0B`), `TotalFrameLen <= 65568`
//!      (already checked by `RawFrame::try_decode`).
//!    - Server sending `STREAM_OPEN`, or client sending `PROFILE_PUSH`.
//!    - Fixed lengths & enums (`STREAM_RST`, `CARRIER_DRAIN`, `PROFILE_PUSH`).
//!    - `PROFILE_PUSH`: primary-then-backup Ed25519 verify, `ver < persisted_ver` fatal,
//!      `ver == persisted_ver` silent no-op after verify, unknown `TierID`, `IssuedAt` bounds
//!      `[now - 30d, now + 300s]`.
//!    - `StreamID` parity & zero rules:
//!      * Connection frames (`CARRIER_DRAIN`, `PROFILE_PUSH`, `CHAFF_NOISE`): `StreamID == 0`.
//!      * Stream frames (`OPEN`, `DATA`, `FIN`, `RST`, `CREDIT`): `StreamID` MUST be odd (`!= 0`).
//!    - `STREAM_OPEN` `Seq != 0` and control/chaff `Seq != 0`.
//!    - `STREAM_OPEN` `StreamID != expected_next_odd` OR `StreamID == 0xFFFF_FFFF` (P2-3).
//! 2. Zero-memory tombstone:
//!    - Odd `StreamID <= max_seen` AND not active (non-`OPEN` stream frame) -> silent drop.
//! 3. Future StreamID:
//!    - Odd `StreamID > max_seen` (non-`OPEN` stream frame) -> connection-fatal (0 new output bytes,
//!      `max_seen` unchanged).
//! 4. Active stream -> stream-level `STREAM_RST(ErrCode)` and mark inactive:
//!    - `STREAM_OPEN`: bad addr/FQDN/`Port==0`/`BUNDLE_OPEN=1 & 0B`/`BUNDLE_OPEN=0` trailing bytes/
//!      `SSRFBlocked`/`DRAIN` active/`T_connect_max` timeout.
//!    - `DATA`/`FIN`: seq gap/out-of-order/`DATA==0B`/duplicate `FIN`/`DATA` after `FIN`/
//!      `n > granted_unconsumed`/seq > `0xFFFF_FFFE`.
//!    - `CREDIT`: `Delta == 0` or `send_credit + Delta > 4,194,304`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::credit::{max_stream_credit_for_version, RecvCreditLedger, SendCreditLedger};
use crate::crypto::verify_profile_push_sig;
use crate::frame::{
    ErrCode, FLAG_UDP, FrameError, FrameType, ProfilePushPayload, RawFrame, StreamOpenPayload,
    decode_profile_push_payload, decode_stream_open_payload,
};
use crate::udp::{MAX_ACTIVE_UDP_STREAMS_PER_CARRIER, UdpRecordDecoder};
use crate::{PROTOCOL_VERSION, PROTOCOL_VERSION_V1_1};

/// Maximum legal StreamID (`0xFFFF_FFFD`). `0xFFFF_FFFF` is explicitly forbidden (Step 1 fatal).
pub const MAX_VALID_STREAM_ID: u32 = 0xFFFF_FFFD;

/// Maximum legal `StreamSeq` (`0xFFFF_FFFE`).
pub const MAX_VALID_STREAM_SEQ: u32 = 0xFFFF_FFFE;

/// Default hard cap on concurrent active logical streams per server carrier (P0-B).
pub const DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER: usize = 128;

/// `PROFILE_PUSH` `IssuedAt` lower bound window (30 days in seconds).
pub const PROFILE_MAX_PAST_SECS: u64 = 30 * 24 * 3600;

/// `PROFILE_PUSH` `IssuedAt` upper bound window (300 seconds future skew).
pub const PROFILE_MAX_FUTURE_SECS: u64 = 300;

/// Endpoint role in the Kite carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointRole {
    Client,
    Server,
}

/// Profile push verification context (client-side).
#[derive(Debug, Clone)]
pub struct ProfileVerifyContext {
    pub authority_norm: String,
    pub primary_pub: [u8; 32],
    pub backup_pub: Option<[u8; 32]>,
    /// Map of known `tier_id -> SHA-256(JCS TierManifest)`.
    pub known_tiers: HashMap<u16, [u8; 32]>,
    /// Highest persisted profile version for this `authority_norm`.
    pub persisted_ver: u32,
    /// When true (e.g. Split 3), reject `PROFILE_PUSH` if disabled by policy.
    pub disabled: bool,
}

/// Logical transport kind of an active stream (`Tcp` in v1.0/v1.1, `Udp` in v1.1 `Version = 0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Tcp,
    Udp,
}

/// Per-stream protocol state tracked on an active stream.
#[derive(Debug)]
pub struct ActiveStreamState {
    pub stream_id: u32,
    pub kind: StreamKind,
    /// Expected next `StreamSeq` to receive from peer (`C->S`: starts at 1 after OPEN=0; `S->C`: starts at 0).
    pub expected_recv_seq: u32,
    /// Next `StreamSeq` to assign when sending (`C->S`: starts at 1 after OPEN=0; `S->C`: starts at 0).
    pub next_send_seq: u32,
    /// Peer has sent a valid `STREAM_FIN`.
    pub peer_fin_received: bool,
    /// We have sent a `STREAM_FIN`.
    pub local_fin_sent: bool,
    /// Receive-side three-variable credit ledger.
    pub recv_credit: RecvCreditLedger,
    /// Send-side credit ledger.
    pub send_credit: SendCreditLedger,
}

impl ActiveStreamState {
    pub fn new_client(stream_id: u32, initial_payload_len: u32, now: Instant) -> Result<Self, ErrCode> {
        Self::new_client_with_kind(stream_id, StreamKind::Tcp, initial_payload_len, now)
    }

    pub fn new_client_with_kind(
        stream_id: u32,
        kind: StreamKind,
        initial_payload_len: u32,
        now: Instant,
    ) -> Result<Self, ErrCode> {
        Self::new_client_with_version(stream_id, kind, initial_payload_len, now, PROTOCOL_VERSION)
    }

    pub fn new_client_with_version(
        stream_id: u32,
        kind: StreamKind,
        initial_payload_len: u32,
        now: Instant,
        negotiated_version: u8,
    ) -> Result<Self, ErrCode> {
        let max_c = max_stream_credit_for_version(negotiated_version);
        let mut send_credit = SendCreditLedger::new_with_max(max_c);
        if initial_payload_len > 0 && !send_credit.try_consume(initial_payload_len) {
            return Err(ErrCode::ProtoErr);
        }
        Ok(Self {
            stream_id,
            kind,
            expected_recv_seq: 0, // S->C starts at 0
            next_send_seq: 1,     // C->S OPEN occupied 0
            peer_fin_received: false,
            local_fin_sent: false,
            recv_credit: RecvCreditLedger::new_with_max(now, max_c),
            send_credit,
        })
    }

    pub fn new_server(stream_id: u32, now: Instant) -> Self {
        Self::new_server_with_kind(stream_id, StreamKind::Tcp, now)
    }

    pub fn new_server_with_kind(stream_id: u32, kind: StreamKind, now: Instant) -> Self {
        Self::new_server_with_version(stream_id, kind, now, PROTOCOL_VERSION)
    }

    pub fn new_server_with_version(
        stream_id: u32,
        kind: StreamKind,
        now: Instant,
        negotiated_version: u8,
    ) -> Self {
        let max_c = max_stream_credit_for_version(negotiated_version);
        Self {
            stream_id,
            kind,
            expected_recv_seq: 1, // C->S OPEN occupied 0
            next_send_seq: 0,     // S->C starts at 0
            peer_fin_received: false,
            local_fin_sent: false,
            recv_credit: RecvCreditLedger::new_with_max(now, max_c),
            send_credit: SendCreditLedger::new_with_max(max_c),
        }
    }

    /// Allocate the next outbound `StreamSeq` (for `DATA` or `FIN`), checking `<= 0xFFFF_FFFE`.
    pub fn take_send_seq(&mut self) -> Result<u32, ErrCode> {
        if self.next_send_seq > MAX_VALID_STREAM_SEQ {
            return Err(ErrCode::SeqExhausted);
        }
        let seq = self.next_send_seq;
        self.next_send_seq = self.next_send_seq.saturating_add(1);
        Ok(seq)
    }

    /// True if both sides have exchanged `FIN` (stream becomes inactive).
    #[inline]
    pub fn is_bilaterally_finished(&self) -> bool {
        self.peer_fin_received && self.local_fin_sent
    }
}

/// Outcome of feeding one decoded `RawFrame` through the 4-step validator.
#[derive(Debug, PartialEq, Eq)]
pub enum ValidationAction {
    /// Step 1 or Step 3: connection-fatal -> close TLS immediately with 0 new output bytes.
    ConnectionFatal(String),
    /// Step 2 (tombstone), `CHAFF_NOISE`, or equal-version verified `PROFILE_PUSH`: silently drop.
    SilentDrop,
    /// Step 4: send `STREAM_RST(err_code)` and mark stream inactive (already removed from active map).
    StreamRst { stream_id: u32, err_code: ErrCode },
    /// Valid `STREAM_OPEN` accepted on server (stream inserted into active map, initial payload credited).
    StreamOpened {
        stream_id: u32,
        open: StreamOpenPayload,
        is_udp: bool,
    },
    /// Valid `STREAM_DATA` accepted (ledger updated: `G -= n; P += n`).
    StreamData {
        stream_id: u32,
        stream_seq: u32,
        data: Bytes,
    },
    /// Valid `STREAM_FIN` accepted (must be delivered to upper layer ONLY after all `received_pending`).
    StreamFin {
        stream_id: u32,
        stream_seq: u32,
        became_inactive: bool,
    },
    /// Valid `STREAM_RST` received from peer (stream removed; caller MUST NOT send a second RST and
    /// MUST purge all unsent frames including CREDIT for this stream).
    StreamPeerRst { stream_id: u32, err_code: ErrCode },
    /// Valid `STREAM_CREDIT` applied to `send_credit`.
    StreamCredit {
        stream_id: u32,
        delta: u32,
        new_send_credit: u32,
    },
    /// Valid `CARRIER_DRAIN` applied (deadline strictly monotonically shortened).
    CarrierDrain {
        deadline_ms: u32,
        effective_deadline: Instant,
    },
    /// Valid `CARRIER_DRAIN(0)` soft-retire signal: stop assigning new streams without setting a
    /// hard `drain_deadline` (existing long-lived streams are NEVER forcibly RST).
    CarrierSoftRetire,
    /// Valid `PROFILE_PUSH` with `profile_ver > persisted_ver` verified and applied.
    ProfileApplied(ProfilePushPayload),
}

/// Per-carrier protocol state machine enforcing §5.2 (v1.0 `0x01` & v1.1 `0x02`).
#[derive(Debug)]
pub struct CarrierValidator {
    pub role: EndpointRole,
    /// Negotiated wire protocol version (`0x01` v1.0 TCP-only, `0x02` v1.1 TCP + UDP).
    pub negotiated_version: u8,
    /// Highest odd StreamID ever seen (server) or irrevocably claimed (client). Initialized to 0.
    pub max_seen: u32,
    /// Next expected odd StreamID. Initialized to 1.
    pub expected_next_odd: u32,
    /// Active streams keyed by odd StreamID.
    pub active_streams: HashMap<u32, ActiveStreamState>,
    /// Active drain deadline (`Some` once local or peer `CARRIER_DRAIN` takes effect; monotonic shorten-only).
    pub drain_deadline: Option<Instant>,
    /// Optional client-side `PROFILE_PUSH` verification context.
    pub profile_ctx: Option<ProfileVerifyContext>,
    /// True once `expected_next_odd` has passed `0xFFFF_FFFD` (must drain and open new carrier).
    pub stream_id_exhausted: bool,
    /// Hard upper bound on concurrent active streams accepted on this carrier (P0-B, default 128).
    pub max_active_streams: usize,
    /// Hard upper bound on concurrent active UDP streams on this carrier (v1.1 P0-5, default 32).
    pub max_active_udp_streams: usize,
}

impl CarrierValidator {
    pub fn new(role: EndpointRole, profile_ctx: Option<ProfileVerifyContext>) -> Self {
        Self::new_with_version(role, profile_ctx, PROTOCOL_VERSION)
    }

    pub fn new_with_version(
        role: EndpointRole,
        profile_ctx: Option<ProfileVerifyContext>,
        negotiated_version: u8,
    ) -> Self {
        let (max_active_streams, max_active_udp_streams) = match role {
            EndpointRole::Server => (
                DEFAULT_MAX_ACTIVE_STREAMS_PER_CARRIER,
                MAX_ACTIVE_UDP_STREAMS_PER_CARRIER,
            ),
            EndpointRole::Client => (usize::MAX, usize::MAX),
        };
        Self {
            role,
            negotiated_version,
            max_seen: 0,
            expected_next_odd: 1,
            active_streams: HashMap::new(),
            drain_deadline: None,
            profile_ctx,
            stream_id_exhausted: false,
            max_active_streams,
            max_active_udp_streams,
        }
    }

    /// Count of currently active UDP streams on this carrier.
    #[inline]
    pub fn active_udp_count(&self) -> usize {
        self.active_streams
            .values()
            .filter(|s| s.kind == StreamKind::Udp)
            .count()
    }

    /// Override the concurrent active stream limit for this carrier (P0-B).
    pub fn set_max_active_streams(&mut self, max: usize) {
        self.max_active_streams = max;
    }

    /// Client-side irrevocable StreamID claim right before encoding a complete `STREAM_OPEN` header (§5.2).
    ///
    /// Returns `None` if draining or if StreamIDs (`0xFFFF_FFFD`) are exhausted.
    /// Never rolls back once claimed (even on partial write failure — T-O2 terminates the carrier).
    pub fn claim_client_stream_id(
        &mut self,
        initial_payload_len: u32,
        now: Instant,
    ) -> Option<Result<u32, ErrCode>> {
        self.claim_client_stream_id_with_kind(StreamKind::Tcp, initial_payload_len, now)
    }

    pub fn claim_client_stream_id_with_kind(
        &mut self,
        kind: StreamKind,
        initial_payload_len: u32,
        now: Instant,
    ) -> Option<Result<u32, ErrCode>> {
        if self.drain_deadline.is_some() || self.stream_id_exhausted {
            return None;
        }
        if kind == StreamKind::Udp && self.negotiated_version < PROTOCOL_VERSION_V1_1 {
            return Some(Err(ErrCode::ProtoErr));
        }
        let sid = self.expected_next_odd;
        if sid > MAX_VALID_STREAM_ID || (sid & 1) == 0 {
            self.stream_id_exhausted = true;
            return None;
        }
        let state = match ActiveStreamState::new_client_with_version(
            sid,
            kind,
            initial_payload_len,
            now,
            self.negotiated_version,
        ) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        self.max_seen = sid;
        if sid == MAX_VALID_STREAM_ID {
            self.expected_next_odd = 0xFFFF_FFFF; // marks exhausted; never wraps
            self.stream_id_exhausted = true;
        } else {
            self.expected_next_odd = sid + 2;
        }
        self.active_streams.insert(sid, state);
        Some(Ok(sid))
    }

    /// Record local `STREAM_FIN` sent on a stream. Returns `true` if stream became bilaterally inactive.
    pub fn mark_local_fin_sent(&mut self, stream_id: u32) -> bool {
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            st.local_fin_sent = true;
            if st.is_bilaterally_finished() {
                self.active_streams.remove(&stream_id);
                return true;
            }
        }
        false
    }

    /// Mark a stream inactive because local side is sending `STREAM_RST`.
    pub fn mark_local_rst(&mut self, stream_id: u32) -> bool {
        self.active_streams.remove(&stream_id).is_some()
    }

    /// Apply a local or peer `CARRIER_DRAIN(deadline_ms)` monotonically (only shortens existing deadline).
    pub fn apply_drain(&mut self, deadline_ms: u32, now: Instant) -> Instant {
        let candidate = now + Duration::from_millis(deadline_ms as u64);
        let effective = match self.drain_deadline {
            Some(existing) => existing.min(candidate),
            None => candidate,
        };
        self.drain_deadline = Some(effective);
        effective
    }

    /// Whether H2 `END_STREAM` is legally allowed to be sent/received (§5.2):
    /// ONLY when zero active streams remain.
    #[inline]
    pub fn can_send_or_accept_end_stream(&self) -> bool {
        self.active_streams.is_empty()
    }

    /// Validate receiving H2 `END_STREAM` from peer: fatal truncation if any active stream exists.
    pub fn on_peer_end_stream(&self) -> Result<(), String> {
        if self.active_streams.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "carrier truncated: peer sent END_STREAM with {} active stream(s)",
                self.active_streams.len()
            ))
        }
    }

    /// Sum of `granted_unconsumed` across all active streams on this carrier.
    pub fn total_granted_unconsumed(&self) -> u64 {
        self.active_streams
            .values()
            .map(|s| s.recv_credit.granted_unconsumed as u64)
            .sum()
    }

    /// Snapshot `(stream_id, granted_unconsumed, received_pending)` across all active streams
    /// for process-wide high-watermark `MemEvict` victim selection (P0-2).
    pub fn active_stream_credits(&self) -> Vec<(u32, u32, u32)> {
        self.active_streams
            .values()
            .map(|s| {
                (
                    s.stream_id,
                    s.recv_credit.granted_unconsumed,
                    s.recv_credit.received_pending,
                )
            })
            .collect()
    }

    /// Run the exact frozen 4-step validation pipeline on a decoded `RawFrame`.
    pub fn validate_frame(
        &mut self,
        frame: RawFrame,
        now: Instant,
        now_unix_secs: u64,
    ) -> ValidationAction {
        let ft = frame.frame_type;
        let sid = frame.stream_id;
        let seq = frame.stream_seq;

        // =========================================================================
        // STEP 1: Structural & connection-fatal (NEVER exempted by stream state!)
        // =========================================================================

        // Directionality checks
        if ft == FrameType::StreamOpen && self.role == EndpointRole::Client {
            return ValidationAction::ConnectionFatal(
                "server sent STREAM_OPEN to client".into(),
            );
        }
        if ft == FrameType::ProfilePush && self.role == EndpointRole::Server {
            return ValidationAction::ConnectionFatal(
                "client sent PROFILE_PUSH to server".into(),
            );
        }

        // StreamID zero & parity rules
        if ft.is_connection_frame() {
            if sid != 0 {
                return ValidationAction::ConnectionFatal(format!(
                    "connection frame {:?} must have StreamID=0, got {}",
                    ft, sid
                ));
            }
        } else if ft.is_stream_frame() {
            if sid == 0 || (sid & 1) == 0 {
                return ValidationAction::ConnectionFatal(format!(
                    "stream frame {:?} must have odd non-zero StreamID, got {}",
                    ft, sid
                ));
            }
        } else {
            return ValidationAction::ConnectionFatal(format!(
                "unsupported extended frame type {:?}",
                ft
            ));
        }

        // Control / OPEN / Chaff Seq == 0 check
        if ft.requires_zero_seq() && seq != 0 {
            return ValidationAction::ConnectionFatal(format!(
                "frame {:?} requires StreamSeq==0, got {}",
                ft, seq
            ));
        }

        // Defensive Step 1 fixed-length checks even when validate_frame is called directly (P2-14)
        match ft {
            FrameType::StreamRst if frame.payload.len() != 1 => {
                return ValidationAction::ConnectionFatal(format!(
                    "STREAM_RST requires 1-byte payload, got {}",
                    frame.payload.len()
                ));
            }
            FrameType::StreamCredit if frame.payload.len() != 4 => {
                return ValidationAction::ConnectionFatal(format!(
                    "STREAM_CREDIT requires 4-byte payload, got {}",
                    frame.payload.len()
                ));
            }
            FrameType::StreamFin if !frame.payload.is_empty() => {
                return ValidationAction::ConnectionFatal(format!(
                    "STREAM_FIN requires 0-byte payload, got {}",
                    frame.payload.len()
                ));
            }
            _ => {}
        }

        // Connection-level frames (StreamID == 0)
        match ft {
            FrameType::ChaffNoise => return ValidationAction::SilentDrop,
            FrameType::CarrierDrain => {
                if frame.payload.len() != 4 {
                    return ValidationAction::ConnectionFatal("invalid CARRIER_DRAIN len".into());
                }
                let deadline_ms = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]);
                if deadline_ms == 0 {
                    return ValidationAction::CarrierSoftRetire;
                }
                let effective = self.apply_drain(deadline_ms, now);
                return ValidationAction::CarrierDrain {
                    deadline_ms,
                    effective_deadline: effective,
                };
            }
            FrameType::ProfilePush => {
                return self.validate_profile_push(&frame, now_unix_secs);
            }
            _ => {}
        }

        // STREAM_OPEN Step 1 checks (including P2-3: StreamID == 0xFFFF_FFFF fatal, and v1.1 FLAG_UDP version check)
        if ft == FrameType::StreamOpen {
            let is_udp = (frame.flags & FLAG_UDP) != 0;
            if is_udp && self.negotiated_version < PROTOCOL_VERSION_V1_1 {
                return ValidationAction::ConnectionFatal(
                    "STREAM_OPEN FLAG_UDP (0x04) is connection-fatal on Version 0x01".into(),
                );
            }
            if sid == 0xFFFF_FFFF {
                return ValidationAction::ConnectionFatal(
                    "STREAM_OPEN StreamID == 0xFFFF_FFFF is connection-fatal".into(),
                );
            }
            if self.stream_id_exhausted || sid != self.expected_next_odd {
                return ValidationAction::ConnectionFatal(format!(
                    "STREAM_OPEN StreamID {} != expected_next_odd {}",
                    sid, self.expected_next_odd
                ));
            }
            // Advance max_seen & expected_next_odd on Step 1 acceptance of OPEN StreamID (per T-O1).
            self.max_seen = sid;
            if sid == MAX_VALID_STREAM_ID {
                self.expected_next_odd = 0xFFFF_FFFF;
                self.stream_id_exhausted = true;
            } else {
                self.expected_next_odd = sid + 2;
            }

            // Step 4 validation of STREAM_OPEN payload & drain state
            if self.drain_deadline.is_some() {
                return ValidationAction::StreamRst {
                    stream_id: sid,
                    err_code: ErrCode::DrainExpired,
                };
            }
            let open = match decode_stream_open_payload(&frame.payload, frame.flags) {
                Ok(o) => o,
                Err(
                    FrameError::InvalidStreamOpen
                    | FrameError::EmptyBundleOpenPayload
                    | FrameError::TrailingBytesInStreamOpen,
                ) => {
                    return ValidationAction::StreamRst {
                        stream_id: sid,
                        err_code: ErrCode::ProtoErr,
                    };
                }
                Err(e) => return ValidationAction::ConnectionFatal(e.to_string()),
            };

            // P0-B & v1.1 P0-5: Enforce per-carrier concurrent active stream cap (128 total, 32 UDP)
            if self.active_streams.len() >= self.max_active_streams
                || (is_udp && self.active_udp_count() >= self.max_active_udp_streams)
            {
                return ValidationAction::StreamRst {
                    stream_id: sid,
                    err_code: ErrCode::Refused,
                };
            }

            // F-3 (v1.2 P0 #8 / §4.6): For `FLAG_UDP` + `BUNDLE_OPEN`, decode & validate ALL
            // `UdpRecord`s in `initial_payload` BEFORE registering active_streams or emitting any
            // `STREAM_CREDIT`! Any decode error or trailing truncated record returns `STREAM_RST(ProtoErr)`
            // with 0 CREDIT and 0 residual active_streams / ΣG!
            if is_udp && !open.initial_payload.is_empty() {
                let mut dec = UdpRecordDecoder::new(self.role == EndpointRole::Server);
                dec.push_bytes(&open.initial_payload);
                let mut count = 0usize;
                loop {
                    match dec.try_decode_next() {
                        Ok(Some(_)) => count += 1,
                        Ok(None) => break,
                        Err(_) => {
                            return ValidationAction::StreamRst {
                                stream_id: sid,
                                err_code: ErrCode::ProtoErr,
                            };
                        }
                    }
                }
                if count == 0 || dec.buffered_len() > 0 {
                    return ValidationAction::StreamRst {
                        stream_id: sid,
                        err_code: ErrCode::ProtoErr,
                    };
                }
            }

            let kind = if is_udp {
                StreamKind::Udp
            } else {
                StreamKind::Tcp
            };
            let mut st =
                ActiveStreamState::new_server_with_version(sid, kind, now, self.negotiated_version);
            if !open.initial_payload.is_empty() {
                let n = open.initial_payload.len() as u32;
                if st.recv_credit.on_receive_payload(n).is_err() {
                    return ValidationAction::StreamRst {
                        stream_id: sid,
                        err_code: ErrCode::ProtoErr,
                    };
                }
            }
            self.active_streams.insert(sid, st);
            return ValidationAction::StreamOpened {
                stream_id: sid,
                open,
                is_udp,
            };
        }

        // =========================================================================
        // STEP 2: Zero-memory tombstone (odd, StreamID <= max_seen, inactive)
        // =========================================================================
        if sid <= self.max_seen && !self.active_streams.contains_key(&sid) {
            return ValidationAction::SilentDrop;
        }

        // =========================================================================
        // STEP 3: Future StreamID (odd, StreamID > max_seen, non-OPEN) -> Fatal!
        // =========================================================================
        if sid > self.max_seen {
            return ValidationAction::ConnectionFatal(format!(
                "future odd StreamID {} > max_seen {} for {:?}",
                sid, self.max_seen, ft
            ));
        }

        // =========================================================================
        // STEP 4: Active stream validation -> STREAM_RST(ErrCode) + mark inactive
        // =========================================================================
        match ft {
            FrameType::StreamRst => {
                let code = match ErrCode::from_u8(frame.payload[0]) {
                    Some(c) => c,
                    None => {
                        return ValidationAction::ConnectionFatal(format!(
                            "invalid ErrCode 0x{:02x}",
                            frame.payload[0]
                        ));
                    }
                };
                self.active_streams.remove(&sid);
                ValidationAction::StreamPeerRst {
                    stream_id: sid,
                    err_code: code,
                }
            }
            FrameType::StreamCredit => {
                let delta = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]);
                let st = self.active_streams.get_mut(&sid).unwrap();
                match st.send_credit.on_credit_received(delta) {
                    Ok(()) => {
                        let new_credit = st.send_credit.send_credit;
                        ValidationAction::StreamCredit {
                            stream_id: sid,
                            delta,
                            new_send_credit: new_credit,
                        }
                    }
                    Err(_) => {
                        self.active_streams.remove(&sid);
                        ValidationAction::StreamRst {
                            stream_id: sid,
                            err_code: ErrCode::ProtoErr,
                        }
                    }
                }
            }
            FrameType::StreamData => {
                let st = self.active_streams.get_mut(&sid).unwrap();
                if frame.payload.is_empty()
                    || st.peer_fin_received
                    || seq > MAX_VALID_STREAM_SEQ
                    || seq != st.expected_recv_seq
                {
                    let err_code = if seq > MAX_VALID_STREAM_SEQ {
                        ErrCode::SeqExhausted
                    } else {
                        ErrCode::ProtoErr
                    };
                    self.active_streams.remove(&sid);
                    return ValidationAction::StreamRst {
                        stream_id: sid,
                        err_code,
                    };
                }
                let n = frame.payload.len() as u32;
                if st.recv_credit.on_receive_payload(n).is_err() {
                    self.active_streams.remove(&sid);
                    return ValidationAction::StreamRst {
                        stream_id: sid,
                        err_code: ErrCode::ProtoErr,
                    };
                }
                st.expected_recv_seq = st.expected_recv_seq.saturating_add(1);
                ValidationAction::StreamData {
                    stream_id: sid,
                    stream_seq: seq,
                    data: frame.payload,
                }
            }
            FrameType::StreamFin => {
                let st = self.active_streams.get_mut(&sid).unwrap();
                if st.peer_fin_received
                    || seq > MAX_VALID_STREAM_SEQ
                    || seq != st.expected_recv_seq
                {
                    let err_code = if seq > MAX_VALID_STREAM_SEQ {
                        ErrCode::SeqExhausted
                    } else {
                        ErrCode::ProtoErr
                    };
                    self.active_streams.remove(&sid);
                    return ValidationAction::StreamRst {
                        stream_id: sid,
                        err_code,
                    };
                }
                st.peer_fin_received = true;
                st.expected_recv_seq = st.expected_recv_seq.saturating_add(1);
                let became_inactive = st.is_bilaterally_finished();
                if became_inactive {
                    self.active_streams.remove(&sid);
                }
                ValidationAction::StreamFin {
                    stream_id: sid,
                    stream_seq: seq,
                    became_inactive,
                }
            }
            _ => ValidationAction::ConnectionFatal("unexpected frame type in step 4".into()),
        }
    }

    fn validate_profile_push(&mut self, frame: &RawFrame, now_unix_secs: u64) -> ValidationAction {
        let pp = match decode_profile_push_payload(&frame.payload) {
            Ok(p) => p,
            Err(e) => return ValidationAction::ConnectionFatal(e.to_string()),
        };

        let Some(ctx) = self.profile_ctx.as_mut() else {
            return ValidationAction::ConnectionFatal(
                "PROFILE_PUSH received but client has no profile-public-keys configured (P1-15)"
                    .into(),
            );
        };
        if ctx.disabled {
            return ValidationAction::ConnectionFatal(
                "PROFILE_PUSH disabled in current evaluation split".into(),
            );
        }

        // IssuedAt bounds: [now - 30d, now + 300s]
        let issued = pp.issued_at as u64;
        let min_ts = now_unix_secs.saturating_sub(PROFILE_MAX_PAST_SECS);
        let max_ts = now_unix_secs.saturating_add(PROFILE_MAX_FUTURE_SECS);
        if issued < min_ts || issued > max_ts {
            return ValidationAction::ConnectionFatal(format!(
                "PROFILE_PUSH IssuedAt {} outside [{}, {}]",
                issued, min_ts, max_ts
            ));
        }

        // Unknown TierID -> Step 1 fatal
        let Some(manifest_hash) = ctx.known_tiers.get(&pp.tier_id) else {
            return ValidationAction::ConnectionFatal(format!(
                "PROFILE_PUSH unknown TierID {}",
                pp.tier_id
            ));
        };

        // Pure Ed25519 verify: primary key first, then optional backup key
        if verify_profile_push_sig(
            &ctx.primary_pub,
            ctx.backup_pub.as_ref(),
            pp.profile_ver,
            pp.issued_at,
            pp.tier_id,
            &ctx.authority_norm,
            manifest_hash,
            &pp.signature,
        )
        .is_err()
        {
            return ValidationAction::ConnectionFatal(
                "PROFILE_PUSH Ed25519 signature verification failed".into(),
            );
        }

        // Version monotonicity: < persisted -> fatal; == persisted -> silent no-op; > persisted -> persist
        if pp.profile_ver < ctx.persisted_ver {
            return ValidationAction::ConnectionFatal(format!(
                "PROFILE_PUSH version rollback {} < persisted {}",
                pp.profile_ver, ctx.persisted_ver
            ));
        }
        if pp.profile_ver == ctx.persisted_ver {
            return ValidationAction::SilentDrop;
        }
        ctx.persisted_ver = pp.profile_ver;
        ValidationAction::ProfileApplied(pp)
    }
}
