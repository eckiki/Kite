//! Kite v1.0 frozen 12-byte base header, Flag bitmap, exact payload encoders/decoders,
//! and pre-allocation total frame length checks (`TotalFrameLen <= 65,568`).

use crate::{EARLY_PLAINTEXT_MAX, EARLY_PLAINTEXT_MIN, PROTOCOL_VERSION, PROTOCOL_VERSION_V1_1};
use bytes::{BufMut, Bytes, BytesMut};
use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;

pub const BASE_HEADER_LEN: usize = 12;
pub const MAX_TOTAL_FRAME_LEN: usize = 65_568;
/// `CARRIER_DRAIN` payload `deadline_ms = 0` signals soft-retirement: stop assigning new streams,
/// preserve all existing streams to natural completion with ZERO forced `DrainExpired` RST.
pub const DRAIN_DEADLINE_SOFT_RETIRE_MS: u32 = 0;
pub const DRAIN_DEADLINE_MIN_MS: u32 = 1_000;
pub const DRAIN_DEADLINE_MAX_MS: u32 = 60_000;
pub const DRAIN_DEADLINE_DEFAULT_MS: u32 = 15_000;
pub const PROFILE_PUSH_PAYLOAD_LEN: usize = 76;

pub const FLAG_EXT_PAD: u8 = 0x01;
pub const FLAG_BUNDLE_OPEN: u8 = 0x02;
/// Kite v1.1 (`Version = 0x02`): marks a `STREAM_OPEN` as a native UDP-over-TCP stream.
/// Illegal on `Version = 0x01` or on any frame type other than `STREAM_OPEN` (Step 1 fatal).
pub const FLAG_UDP: u8 = 0x04;
pub const FLAG_RESERVED_MASK: u8 = 0x0C; // bits 2..3 must be 0 in v1.0 (0x01)
pub const FLAG_RESERVED_MASK_V1_1: u8 = 0x08; // bit 3 must be 0 in v1.1 (0x02)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    StreamOpen = 0x1,
    StreamData = 0x2,
    StreamFin = 0x3,
    StreamRst = 0x4,
    StreamCredit = 0x7,
    CarrierDrain = 0x8,
    ProfilePush = 0x9,
    ChaffNoise = 0xA,
    Extended = 0xF,
}

impl FrameType {
    pub fn from_nibble(v: u8) -> Option<Self> {
        match v {
            0x1 => Some(Self::StreamOpen),
            0x2 => Some(Self::StreamData),
            0x3 => Some(Self::StreamFin),
            0x4 => Some(Self::StreamRst),
            0x7 => Some(Self::StreamCredit),
            0x8 => Some(Self::CarrierDrain),
            0x9 => Some(Self::ProfilePush),
            0xA => Some(Self::ChaffNoise),
            0xF => Some(Self::Extended),
            _ => None,
        }
    }

    pub fn is_stream_frame(self) -> bool {
        matches!(
            self,
            Self::StreamOpen
                | Self::StreamData
                | Self::StreamFin
                | Self::StreamRst
                | Self::StreamCredit
        )
    }

    pub fn is_connection_frame(self) -> bool {
        matches!(
            self,
            Self::CarrierDrain | Self::ProfilePush | Self::ChaffNoise
        )
    }

    pub fn requires_zero_seq(self) -> bool {
        matches!(
            self,
            Self::StreamOpen
                | Self::StreamRst
                | Self::StreamCredit
                | Self::CarrierDrain
                | Self::ProfilePush
                | Self::ChaffNoise
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrCode {
    Refused = 0x01,
    Timeout = 0x02,
    MemEvict = 0x03,
    DrainExpired = 0x04,
    ProtoErr = 0x05,
    SsrfBlocked = 0x06,
    SeqExhausted = 0x07,
}

impl ErrCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Refused),
            0x02 => Some(Self::Timeout),
            0x03 => Some(Self::MemEvict),
            0x04 => Some(Self::DrainExpired),
            0x05 => Some(Self::ProtoErr),
            0x06 => Some(Self::SsrfBlocked),
            0x07 => Some(Self::SeqExhausted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr),
    Fqdn(String),
    Ipv6(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOpenPayload {
    pub addr: TargetAddr,
    pub port: u16,
    pub initial_payload: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePushPayload {
    pub profile_ver: u32,
    pub issued_at: u32,
    pub tier_id: u16,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub frame_type: FrameType,
    pub flags: u8,
    pub stream_id: u32,
    pub stream_seq: u32,
    pub ext_type: Option<u8>,
    pub payload: Bytes,
    pub pad_len: u16,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("connection fatal: unknown frame type 0x{0:x}")]
    UnknownType(u8),
    #[error("connection fatal: unknown ext_type 0x{0:02x}")]
    UnknownExtType(u8),
    #[error("connection fatal: reserved flag bits set: 0x{0:x}")]
    ReservedFlagSet(u8),
    #[error("connection fatal: BUNDLE_OPEN flag only permitted on STREAM_OPEN")]
    IllegalBundleOpenFlag,
    #[error("connection fatal: UDP flag only permitted on STREAM_OPEN in Version 0x02")]
    IllegalUdpFlag,
    #[error("connection fatal: EXT_PAD=1 requires base PadLen==0, got {0}")]
    NonZeroBasePadWithExtPad(u8),
    #[error("connection fatal: total frame length {0} exceeds max 65568")]
    TotalFrameTooLarge(usize),
    #[error("connection fatal: invalid fixed control payload length")]
    InvalidControlPayloadLen,
    #[error("connection fatal: invalid ErrCode 0x{0:02x}")]
    InvalidErrCode(u8),
    #[error("connection fatal: invalid DrainDeadlineMs {0}")]
    InvalidDrainDeadline(u32),
    #[error("connection fatal: PROFILE_PUSH BodyLen must be 2, got {0}")]
    InvalidProfileBodyLen(u16),
    #[error("stream proto error: invalid STREAM_OPEN payload")]
    InvalidStreamOpen,
    #[error("stream proto error: BUNDLE_OPEN=1 requires non-empty initial payload")]
    EmptyBundleOpenPayload,
    #[error("stream proto error: trailing bytes in non-BUNDLE_OPEN STREAM_OPEN")]
    TrailingBytesInStreamOpen,
    #[error("early envelope fatal: illegal frame type or header fields")]
    IllegalEarlyFrame,
    #[error("early envelope fatal: exact single frame required (length mismatch or trailing bytes)")]
    EarlyFrameLengthMismatch,
    #[error("early envelope fatal: non-zero padding byte in EarlyPlaintext")]
    NonZeroEarlyPadding,
    #[error("early envelope fatal: non-zero payload byte in early CHAFF_NOISE")]
    NonZeroEarlyChaffPayload,
}

/// Stamp a standard unpadded 12-byte `STREAM_DATA` base header (`flags = 0`, `pad_len = 0`)
/// directly in-place into `dst_12[0..12]` for zero-copy pre-framed outbound buffers (V1.6 P1-8).
#[inline]
pub fn stamp_stream_data_header(
    dst_12: &mut [u8],
    stream_id: u32,
    stream_seq: u32,
    payload_len: u16,
) {
    debug_assert!(dst_12.len() >= BASE_HEADER_LEN);
    dst_12[0] = (FrameType::StreamData as u8) << 4;
    dst_12[1] = 0;
    dst_12[2..4].copy_from_slice(&payload_len.to_be_bytes());
    dst_12[4..8].copy_from_slice(&stream_id.to_be_bytes());
    dst_12[8..12].copy_from_slice(&stream_seq.to_be_bytes());
}

impl RawFrame {
    pub fn opt_len(frame_type: FrameType, flags: u8) -> usize {
        let ext = if frame_type == FrameType::Extended { 1 } else { 0 };
        let pad = if (flags & FLAG_EXT_PAD) != 0 { 2 } else { 0 };
        ext + pad
    }

    pub fn encoded_len(&self) -> usize {
        let effective_flags = if self.pad_len > 255 {
            self.flags | FLAG_EXT_PAD
        } else {
            self.flags
        };
        BASE_HEADER_LEN
            + Self::opt_len(self.frame_type, effective_flags)
            + self.payload.len()
            + self.pad_len as usize
    }

    /// Encode frame to wire bytes (Padding bytes are ALWAYS all `0x00`).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), FrameError> {
        if (self.flags & FLAG_RESERVED_MASK_V1_1) != 0 {
            return Err(FrameError::ReservedFlagSet(self.flags));
        }
        if (self.flags & FLAG_UDP) != 0 && self.frame_type != FrameType::StreamOpen {
            return Err(FrameError::IllegalUdpFlag);
        }
        if (self.flags & FLAG_BUNDLE_OPEN) != 0 && self.frame_type != FrameType::StreamOpen {
            return Err(FrameError::IllegalBundleOpenFlag);
        }
        let use_ext_pad = (self.flags & FLAG_EXT_PAD) != 0 || self.pad_len > 255;
        let flags = if use_ext_pad {
            self.flags | FLAG_EXT_PAD
        } else {
            self.flags
        };
        let opt_len = Self::opt_len(self.frame_type, flags);
        let payload_len = self.payload.len();
        if payload_len > u16::MAX as usize {
            return Err(FrameError::TotalFrameTooLarge(
                BASE_HEADER_LEN + opt_len + payload_len + self.pad_len as usize,
            ));
        }
        let total = BASE_HEADER_LEN + opt_len + payload_len + self.pad_len as usize;
        if total > MAX_TOTAL_FRAME_LEN {
            return Err(FrameError::TotalFrameTooLarge(total));
        }

        dst.reserve(total);
        let byte0 = ((self.frame_type as u8) << 4) | (flags & 0x0F);
        dst.put_u8(byte0);
        dst.put_u8(if use_ext_pad { 0 } else { self.pad_len as u8 });
        dst.put_u16(payload_len as u16);
        dst.put_u32(self.stream_id);
        dst.put_u32(self.stream_seq);
        if self.frame_type == FrameType::Extended {
            dst.put_u8(self.ext_type.unwrap_or(0));
        }
        if use_ext_pad {
            dst.put_u16(self.pad_len);
        }
        dst.put_slice(&self.payload);
        if self.pad_len > 0 {
            dst.put_bytes(0x00, self.pad_len as usize);
        }
        Ok(())
    }

    /// Parse one complete frame for Kite v1.0 (`Version = 0x01`).
    pub fn try_decode(buf: &mut BytesMut) -> Result<Option<Self>, FrameError> {
        Self::try_decode_for_version(buf, PROTOCOL_VERSION)
    }

    /// Parse one complete frame from `buf` enforcing `negotiated_version` flag rules (`0x01` vs `0x02`)
    /// and `TotalFrameLen <= 65568` BEFORE allocating payload memory.
    /// Shared header validation & length inspection over any byte slice.
    /// Returns `Ok(Some((frame_type, flags, stream_id, stream_seq, ext_type, opt_len, payload_len, pad_bytes, total_len)))`
    /// when a complete frame is available in `slice`, or `Ok(None)` if more bytes are needed.
    #[allow(clippy::type_complexity)]
    fn inspect_slice_for_version(
        slice: &[u8],
        negotiated_version: u8,
    ) -> Result<
        Option<(FrameType, u8, u32, u32, Option<u8>, usize, usize, u16, usize)>,
        FrameError,
    > {
        if slice.len() < BASE_HEADER_LEN {
            return Ok(None);
        }
        let byte0 = slice[0];
        let type_nibble = byte0 >> 4;
        let flags = byte0 & 0x0F;
        let base_pad_len = slice[1];
        let payload_len = u16::from_be_bytes([slice[2], slice[3]]) as usize;
        let stream_id = u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]);
        let stream_seq = u32::from_be_bytes([slice[8], slice[9], slice[10], slice[11]]);

        let frame_type =
            FrameType::from_nibble(type_nibble).ok_or(FrameError::UnknownType(type_nibble))?;

        if negotiated_version < PROTOCOL_VERSION_V1_1 {
            if (flags & FLAG_RESERVED_MASK) != 0 {
                return Err(FrameError::ReservedFlagSet(flags));
            }
        } else {
            if (flags & FLAG_RESERVED_MASK_V1_1) != 0 {
                return Err(FrameError::ReservedFlagSet(flags));
            }
            if (flags & FLAG_UDP) != 0 && frame_type != FrameType::StreamOpen {
                return Err(FrameError::IllegalUdpFlag);
            }
        }
        if (flags & FLAG_BUNDLE_OPEN) != 0 && frame_type != FrameType::StreamOpen {
            return Err(FrameError::IllegalBundleOpenFlag);
        }
        let ext_pad = (flags & FLAG_EXT_PAD) != 0;
        if ext_pad && base_pad_len != 0 {
            return Err(FrameError::NonZeroBasePadWithExtPad(base_pad_len));
        }

        let opt_len = Self::opt_len(frame_type, flags);
        if slice.len() < BASE_HEADER_LEN + opt_len {
            return Ok(None);
        }

        let cursor = BASE_HEADER_LEN;
        let ext_type = if frame_type == FrameType::Extended {
            let et = slice[cursor];
            return Err(FrameError::UnknownExtType(et));
        } else {
            None
        };

        let pad_bytes = if ext_pad {
            u16::from_be_bytes([slice[cursor], slice[cursor + 1]])
        } else {
            base_pad_len as u16
        };

        let total_len = BASE_HEADER_LEN + opt_len + payload_len + pad_bytes as usize;
        if total_len > MAX_TOTAL_FRAME_LEN {
            return Err(FrameError::TotalFrameTooLarge(total_len));
        }

        match frame_type {
            FrameType::StreamFin if payload_len != 0 => {
                return Err(FrameError::InvalidControlPayloadLen);
            }
            FrameType::StreamRst if payload_len != 1 => {
                return Err(FrameError::InvalidControlPayloadLen);
            }
            FrameType::StreamCredit if payload_len != 4 => {
                return Err(FrameError::InvalidControlPayloadLen);
            }
            FrameType::CarrierDrain if payload_len != 4 => {
                return Err(FrameError::InvalidControlPayloadLen);
            }
            FrameType::ProfilePush if payload_len != PROFILE_PUSH_PAYLOAD_LEN => {
                return Err(FrameError::InvalidControlPayloadLen);
            }
            _ => {}
        }

        if slice.len() < total_len {
            return Ok(None);
        }

        Ok(Some((
            frame_type,
            flags,
            stream_id,
            stream_seq,
            ext_type,
            opt_len,
            payload_len,
            pad_bytes,
            total_len,
        )))
    }

    fn validate_control_payload(frame_type: FrameType, payload: &[u8]) -> Result<(), FrameError> {
        match frame_type {
            FrameType::StreamRst => {
                if ErrCode::from_u8(payload[0]).is_none() {
                    return Err(FrameError::InvalidErrCode(payload[0]));
                }
            }
            FrameType::CarrierDrain => {
                let ms = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if ms != DRAIN_DEADLINE_SOFT_RETIRE_MS
                    && !(DRAIN_DEADLINE_MIN_MS..=DRAIN_DEADLINE_MAX_MS).contains(&ms)
                {
                    return Err(FrameError::InvalidDrainDeadline(ms));
                }
            }
            FrameType::ProfilePush => {
                let body_len = u16::from_be_bytes([payload[8], payload[9]]);
                if body_len != 2 {
                    return Err(FrameError::InvalidProfileBodyLen(body_len));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Returns `Ok(None)` if more bytes are needed.
    pub fn try_decode_for_version(
        buf: &mut BytesMut,
        negotiated_version: u8,
    ) -> Result<Option<Self>, FrameError> {
        let Some((
            frame_type,
            flags,
            stream_id,
            stream_seq,
            ext_type,
            opt_len,
            payload_len,
            pad_bytes,
            total_len,
        )) = Self::inspect_slice_for_version(buf, negotiated_version)?
        else {
            return Ok(None);
        };

        let frame_bytes = buf.split_to(total_len).freeze();
        let payload_start = BASE_HEADER_LEN + opt_len;
        let payload = frame_bytes.slice(payload_start..payload_start + payload_len);
        Self::validate_control_payload(frame_type, &payload)?;

        Ok(Some(Self {
            frame_type,
            flags,
            stream_id,
            stream_seq,
            ext_type,
            payload,
            pad_len: pad_bytes,
        }))
    }

    /// Zero-copy decode directly from an immutable `Bytes` buffer (e.g. an incoming `h2` DATA chunk),
    /// slicing `payload` with 0 `memcpy`! Returns `Ok(None)` if `buf` holds a partial frame.
    pub fn try_decode_from_bytes(
        buf: &mut Bytes,
        negotiated_version: u8,
    ) -> Result<Option<Self>, FrameError> {
        let Some((
            frame_type,
            flags,
            stream_id,
            stream_seq,
            ext_type,
            opt_len,
            payload_len,
            pad_bytes,
            total_len,
        )) = Self::inspect_slice_for_version(buf, negotiated_version)?
        else {
            return Ok(None);
        };

        let frame_bytes = buf.split_to(total_len);
        let payload_start = BASE_HEADER_LEN + opt_len;
        let payload = frame_bytes.slice(payload_start..payload_start + payload_len);
        Self::validate_control_payload(frame_type, &payload)?;

        Ok(Some(Self {
            frame_type,
            flags,
            stream_id,
            stream_seq,
            ext_type,
            payload,
            pad_len: pad_bytes,
        }))
    }

    /// Strict single-frame parser for Kite v1.2 (`Version = 0x03`) `EarlyPlaintext` (§2.3, C5).
    ///
    /// Enforces:
    /// 1. `12 <= plaintext.len() <= 16,357` and `TotalFrameLen == plaintext.len()` (exactly 1 frame, 0 trailing bytes).
    /// 2. ONLY `STREAM_OPEN (0x1)` (`stream_id == 1`, `stream_seq == 0`, `(flags & 0x08) == 0`) OR
    ///    `CHAFF_NOISE (0xA)` (`stream_id == 0`, `stream_seq == 0`, `(flags & !FLAG_EXT_PAD) == 0`, all payload bytes `0x00`).
    /// 3. EVERY padding byte (both base `PadLen` AND `ExtPadLen`) MUST be `0x00`.
    pub fn decode_v3_early_strict(plaintext: &[u8]) -> Result<Self, FrameError> {
        if !(EARLY_PLAINTEXT_MIN..=EARLY_PLAINTEXT_MAX).contains(&plaintext.len()) {
            return Err(FrameError::EarlyFrameLengthMismatch);
        }
        let byte0 = plaintext[0];
        let type_nibble = byte0 >> 4;
        let flags = byte0 & 0x0F;
        let base_pad_len = plaintext[1];
        let payload_len = u16::from_be_bytes([plaintext[2], plaintext[3]]) as usize;
        let stream_id = u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]);
        let stream_seq =
            u32::from_be_bytes([plaintext[8], plaintext[9], plaintext[10], plaintext[11]]);

        let frame_type =
            FrameType::from_nibble(type_nibble).ok_or(FrameError::UnknownType(type_nibble))?;

        match frame_type {
            FrameType::StreamOpen => {
                if (flags & FLAG_RESERVED_MASK_V1_1) != 0 {
                    return Err(FrameError::ReservedFlagSet(flags));
                }
                if stream_id != 1 || stream_seq != 0 {
                    return Err(FrameError::IllegalEarlyFrame);
                }
            }
            FrameType::ChaffNoise => {
                if (flags & !FLAG_EXT_PAD) != 0 {
                    return Err(FrameError::IllegalEarlyFrame);
                }
                if stream_id != 0 || stream_seq != 0 {
                    return Err(FrameError::IllegalEarlyFrame);
                }
            }
            _ => return Err(FrameError::IllegalEarlyFrame),
        }

        let ext_pad = (flags & FLAG_EXT_PAD) != 0;
        if ext_pad && base_pad_len != 0 {
            return Err(FrameError::NonZeroBasePadWithExtPad(base_pad_len));
        }

        let opt_len = Self::opt_len(frame_type, flags);
        if plaintext.len() < BASE_HEADER_LEN + opt_len {
            return Err(FrameError::EarlyFrameLengthMismatch);
        }

        let pad_bytes = if ext_pad {
            u16::from_be_bytes([plaintext[BASE_HEADER_LEN], plaintext[BASE_HEADER_LEN + 1]])
        } else {
            base_pad_len as u16
        };

        let payload_start = BASE_HEADER_LEN + opt_len;
        let total_len = payload_start + payload_len + pad_bytes as usize;
        if total_len != plaintext.len() || total_len > EARLY_PLAINTEXT_MAX {
            return Err(FrameError::EarlyFrameLengthMismatch);
        }

        let payload_slice = &plaintext[payload_start..payload_start + payload_len];
        let pad_slice = &plaintext[payload_start + payload_len..total_len];

        // §2.3: ALL padding bytes (both base PadLen and ExtPadLen) MUST be 0x00.
        if pad_slice.iter().any(|&b| b != 0) {
            return Err(FrameError::NonZeroEarlyPadding);
        }

        // §2.3: Early CHAFF_NOISE payload MUST be all 0x00.
        if frame_type == FrameType::ChaffNoise && payload_slice.iter().any(|&b| b != 0) {
            return Err(FrameError::NonZeroEarlyChaffPayload);
        }

        Ok(Self {
            frame_type,
            flags,
            stream_id,
            stream_seq,
            ext_type: None,
            payload: Bytes::copy_from_slice(payload_slice),
            pad_len: pad_bytes,
        })
    }
}

/// Validate strict ASCII/Punycode FQDN (1..=255 bytes, no empty labels, no trailing dot).
pub fn validate_fqdn(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 255 || !domain.is_ascii() || domain.ends_with('.') {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

pub fn encode_stream_open_payload(open: &StreamOpenPayload) -> Result<Bytes, FrameError> {
    if open.port == 0 {
        return Err(FrameError::InvalidStreamOpen);
    }
    let mut b = BytesMut::new();
    match &open.addr {
        TargetAddr::Ipv4(ip) => {
            b.put_u8(0x01);
            b.put_slice(&ip.octets());
        }
        TargetAddr::Fqdn(domain) => {
            if !validate_fqdn(domain) {
                return Err(FrameError::InvalidStreamOpen);
            }
            b.put_u8(0x03);
            b.put_u8(domain.len() as u8);
            b.put_slice(domain.as_bytes());
        }
        TargetAddr::Ipv6(ip) => {
            b.put_u8(0x04);
            b.put_slice(&ip.octets());
        }
    }
    b.put_u16(open.port);
    b.put_slice(&open.initial_payload);
    Ok(b.freeze())
}

pub fn decode_stream_open_payload(
    payload: &Bytes,
    flags: u8,
) -> Result<StreamOpenPayload, FrameError> {
    if payload.is_empty() {
        return Err(FrameError::InvalidStreamOpen);
    }
    let addr_type = payload[0];
    let (addr, offset) = match addr_type {
        0x01 => {
            if payload.len() < 7 {
                return Err(FrameError::InvalidStreamOpen);
            }
            let ip = Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4]);
            (TargetAddr::Ipv4(ip), 5)
        }
        0x03 => {
            if payload.len() < 4 {
                return Err(FrameError::InvalidStreamOpen);
            }
            let dlen = payload[1] as usize;
            if dlen == 0 || payload.len() < 2 + dlen + 2 {
                return Err(FrameError::InvalidStreamOpen);
            }
            let domain = std::str::from_utf8(&payload[2..2 + dlen])
                .map_err(|_| FrameError::InvalidStreamOpen)?;
            if !validate_fqdn(domain) {
                return Err(FrameError::InvalidStreamOpen);
            }
            (TargetAddr::Fqdn(domain.to_string()), 2 + dlen)
        }
        0x04 => {
            if payload.len() < 19 {
                return Err(FrameError::InvalidStreamOpen);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[1..17]);
            (TargetAddr::Ipv6(Ipv6Addr::from(octets)), 17)
        }
        _ => return Err(FrameError::InvalidStreamOpen),
    };

    let port = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
    if port == 0 {
        return Err(FrameError::InvalidStreamOpen);
    }
    let initial_payload = payload.slice(offset + 2..);
    let has_bundle = (flags & FLAG_BUNDLE_OPEN) != 0;
    if has_bundle && initial_payload.is_empty() {
        return Err(FrameError::EmptyBundleOpenPayload);
    }
    if !has_bundle && !initial_payload.is_empty() {
        return Err(FrameError::TrailingBytesInStreamOpen);
    }
    Ok(StreamOpenPayload {
        addr,
        port,
        initial_payload,
    })
}

pub fn decode_profile_push_payload(payload: &[u8]) -> Result<ProfilePushPayload, FrameError> {
    if payload.len() != PROFILE_PUSH_PAYLOAD_LEN {
        return Err(FrameError::InvalidControlPayloadLen);
    }
    let profile_ver = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let issued_at = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let body_len = u16::from_be_bytes([payload[8], payload[9]]);
    if body_len != 2 {
        return Err(FrameError::InvalidProfileBodyLen(body_len));
    }
    let tier_id = u16::from_be_bytes([payload[10], payload[11]]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&payload[12..76]);
    Ok(ProfilePushPayload {
        profile_ver,
        issued_at,
        tier_id,
        signature,
    })
}

pub fn make_stream_open_frame(
    stream_id: u32,
    open: &StreamOpenPayload,
    pad_len: u16,
) -> Result<RawFrame, FrameError> {
    let payload = encode_stream_open_payload(open)?;
    let mut flags = if open.initial_payload.is_empty() {
        0
    } else {
        FLAG_BUNDLE_OPEN
    };
    if pad_len > 255 {
        flags |= FLAG_EXT_PAD;
    }
    Ok(RawFrame {
        frame_type: FrameType::StreamOpen,
        flags,
        stream_id,
        stream_seq: 0,
        ext_type: None,
        payload,
        pad_len,
    })
}

/// Construct a Kite v1.1 (`Version = 0x02`) `STREAM_OPEN` frame with `FLAG_UDP = 0x04`
/// (and optional 0-RTT `FLAG_BUNDLE_OPEN = 0x02` carrying the first `UdpRecord`).
pub fn make_udp_stream_open_frame(
    stream_id: u32,
    open: &StreamOpenPayload,
    pad_len: u16,
) -> Result<RawFrame, FrameError> {
    let mut f = make_stream_open_frame(stream_id, open, pad_len)?;
    f.flags |= FLAG_UDP;
    Ok(f)
}

pub fn make_stream_data_frame(stream_id: u32, stream_seq: u32, data: Bytes, pad_len: u16) -> RawFrame {
    let flags = if pad_len > 255 { FLAG_EXT_PAD } else { 0 };
    RawFrame {
        frame_type: FrameType::StreamData,
        flags,
        stream_id,
        stream_seq,
        ext_type: None,
        payload: data,
        pad_len,
    }
}

pub fn make_stream_fin_frame(stream_id: u32, stream_seq: u32) -> RawFrame {
    RawFrame {
        frame_type: FrameType::StreamFin,
        flags: 0,
        stream_id,
        stream_seq,
        ext_type: None,
        payload: Bytes::new(),
        pad_len: 0,
    }
}

pub fn make_stream_rst_frame(stream_id: u32, code: ErrCode) -> RawFrame {
    RawFrame {
        frame_type: FrameType::StreamRst,
        flags: 0,
        stream_id,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::copy_from_slice(&[code as u8]),
        pad_len: 0,
    }
}

pub fn make_stream_credit_frame(stream_id: u32, credit_delta: u32) -> RawFrame {
    RawFrame {
        frame_type: FrameType::StreamCredit,
        flags: 0,
        stream_id,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::copy_from_slice(&credit_delta.to_be_bytes()),
        pad_len: 0,
    }
}

pub fn make_carrier_drain_frame(deadline_ms: u32) -> RawFrame {
    RawFrame {
        frame_type: FrameType::CarrierDrain,
        flags: 0,
        stream_id: 0,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::copy_from_slice(&deadline_ms.to_be_bytes()),
        pad_len: 0,
    }
}

pub fn make_profile_push_frame(payload_76: [u8; PROFILE_PUSH_PAYLOAD_LEN]) -> RawFrame {
    RawFrame {
        frame_type: FrameType::ProfilePush,
        flags: 0,
        stream_id: 0,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::copy_from_slice(&payload_76),
        pad_len: 0,
    }
}

pub fn make_chaff_frame(len: usize) -> RawFrame {
    RawFrame {
        frame_type: FrameType::ChaffNoise,
        flags: 0,
        stream_id: 0,
        stream_seq: 0,
        ext_type: None,
        payload: Bytes::from(vec![0u8; len]),
        pad_len: 0,
    }
}
