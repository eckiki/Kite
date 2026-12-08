#!/usr/bin/env python3
"""
Kite v1.5 Passive DPI Audit Tool (P2-4 calibrated) — pure Python 3 standard library, zero external deps.

Usage:
    python3 tools/kite_dpi_audit.py capture.pcap --port 443 [--strict]
    python3 tools/kite_dpi_audit.py --chrome-baseline
    python3 tools/kite_dpi_audit.py --self-test

Parses classic PCAP and PCAPNG captures (Ethernet, Linux SLL, Linux SLL2, Raw IP),
deduplicates TCP retransmissions per directional 4-tuple, reassembles multi-record
TLS Handshake messages (including large Chrome 131 X25519MLKEM768 ClientHello),
and reports Kite v1.5 passive observability gates:
  - full_16k_records       (records in 16,384..16,448 B ciphertext range)
  - split_273_share        (share of 273 B TLS records across app records; gate < 0.01, P0-2)
  - non_full_max_share     (max frequency share in non-full subset AFTER client TLS 1.3 Finished; gate <= 0.15)
  - non_full_entropy       (Shannon entropy in bits of non-full record lengths)
  - non_full_acf1_abs      (lag-1 autocorrelation |rho| of non-full record lengths; gate <= 0.10)
  - gap_unique_ratio       (unique inter-record gap ms buckets / total gaps; gate >= 0.60)
  - client_hello_ja4       (FoxIO-spec JA4 fingerprint(s) with exact JA4_c calculation)
"""

import argparse
import collections
import hashlib
import json
import math
import struct
import sys
from typing import Dict, List, Optional, Tuple

FULL_TLS_CIPHERTEXT_MIN = 16384  # 16,384 B plaintext + >= 17 B AEAD overhead
FULL_TLS_CIPHERTEXT_MAX = 16448  # allow TLS 1.3 tag + small TLS record padding
TLS13_CLIENT_FINISHED_CIPHERTEXT_LEN = 53  # 36 B Finished + 1 B content type + 16 B tag
SPLIT_273_RECORD_LEN = 273  # 256 B H2 split + 1 B content type + 16 B tag (v1.4 btls regression)

# Real Chrome 131+ BoringSSL ClientHello & HTTP/2 initial wire reference baseline (v1.5 P2-4)
CHROME_131_BASELINE = {
    "profile": "Chrome 131+ (BoringSSL TLS 1.3 + HTTP/2)",
    "ciphers_non_grease": [
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
        0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
    ],
    "extensions_non_grease": [
        0x0000,  # server_name (excluded from JA4_c hash, included in JA4_a count)
        0x0005,  # status_request (OCSP)
        0x000A,  # supported_groups (X25519MLKEM768, X25519, P-256, P-384)
        0x000B,  # ec_point_formats
        0x000D,  # signature_algorithms
        0x0010,  # application_layer_protocol_negotiation (h2, http/1.1; excluded from JA4_c hash)
        0x0012,  # signed_certificate_timestamp
        0x0017,  # extended_master_secret
        0x001B,  # compress_certificate (brotli)
        0x0023,  # session_ticket
        0x002B,  # supported_versions
        0x002D,  # psk_key_exchange_modes
        0x0033,  # key_share
        0x44CD,  # application_settings (ALPS new codepoint)
        0xFE0D,  # encrypted_client_hello (ECH GREASE)
        0xFF01,  # renegotiation_info
    ],
    "signature_algorithms": [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ],
    "h2_settings_wire": "1:65536;2:0;4:6291456;6:262144",
    "h2_conn_window_update": 15663105,
    "h2_pseudo_order": "m,a,s,p",
}


def is_grease(val: int) -> bool:
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


def _sha256_trunc12(s: str) -> str:
    if not s:
        return "000000000000"
    return hashlib.sha256(s.encode("ascii")).hexdigest()[:12]


def compute_ja4_from_parts(
    highest_ver: int,
    has_sni: bool,
    ciphers: List[int],
    exts: List[int],
    alpn_first: Optional[str],
    sigalgs: List[int],
) -> str:
    """Compute FoxIO-spec JA4 (`ja4_a_ja4_b_ja4_c`) with exact JA4_c formatting."""
    ver_str = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(highest_ver, "00")
    sni_ch = "d" if has_sni else "i"

    if alpn_first:
        if len(alpn_first) >= 2 and alpn_first[0].isalnum() and alpn_first[-1].isalnum():
            alpn_code = alpn_first[0] + alpn_first[-1]
        elif len(alpn_first) == 1 and alpn_first[0].isalnum():
            alpn_code = alpn_first[0] + alpn_first[0]
        else:
            raw_b = alpn_first.encode("latin-1", errors="ignore")
            alpn_code = f"{raw_b[0]:02x}"[0] + f"{raw_b[-1]:02x}"[-1] if raw_b else "00"
    else:
        alpn_code = "00"

    non_grease_cs = [c for c in ciphers if not is_grease(c)]
    non_grease_exts = [e for e in exts if not is_grease(e)]
    non_grease_sigs = [s for s in sigalgs if not is_grease(s)]

    ja4_a = (
        f"t{ver_str}{sni_ch}"
        f"{min(len(non_grease_cs), 99):02d}"
        f"{min(len(non_grease_exts), 99):02d}"
        f"{alpn_code}"
    )

    cs_csv = ",".join(f"{c:04x}" for c in sorted(non_grease_cs))
    ja4_b = _sha256_trunc12(cs_csv)

    # FoxIO JA4_c: sorted non-GREASE extensions excluding SNI (0x0000) and ALPN (0x0010),
    # joined with comma; if signature_algorithms is non-empty, append "_" + original-order sigalgs.
    filt_exts = sorted(e for e in non_grease_exts if e not in (0x0000, 0x0010))
    ext_csv = ",".join(f"{e:04x}" for e in filt_exts)
    sig_csv = ",".join(f"{s:04x}" for s in non_grease_sigs)
    if ext_csv and sig_csv:
        ja4_c_raw = f"{ext_csv}_{sig_csv}"
    elif ext_csv:
        ja4_c_raw = ext_csv
    elif sig_csv:
        ja4_c_raw = f"_{sig_csv}"
    else:
        ja4_c_raw = ""
    ja4_c = _sha256_trunc12(ja4_c_raw)
    return f"{ja4_a}_{ja4_b}_{ja4_c}"


def parse_ja4_from_client_hello(handshake_msg: bytes) -> Optional[str]:
    """Parse a complete TLS Handshake ClientHello message (`0x01 || uint24 len || body`) into JA4."""
    if len(handshake_msg) < 42 or handshake_msg[0] != 0x01:
        return None
    hs_len = (handshake_msg[1] << 16) | (handshake_msg[2] << 8) | handshake_msg[3]
    # Strict completeness check: NEVER compute a corrupted JA4_c from a truncated ClientHello!
    if len(handshake_msg) < 4 + hs_len:
        return None
    body = handshake_msg[4 : 4 + hs_len]
    if len(body) < 38:
        return None

    legacy_ver = struct.unpack("!H", body[0:2])[0]
    off = 34
    sid_len = body[off]
    off += 1 + sid_len
    if off + 2 > len(body):
        return None
    cs_len = struct.unpack("!H", body[off : off + 2])[0]
    off += 2
    if cs_len % 2 != 0 or off + cs_len > len(body):
        return None
    ciphers = [
        struct.unpack("!H", body[off + i : off + i + 2])[0]
        for i in range(0, cs_len, 2)
    ]
    off += cs_len
    if off + 1 > len(body):
        return None
    comp_len = body[off]
    off += 1 + comp_len
    if off + 2 > len(body):
        return None
    ext_total = struct.unpack("!H", body[off : off + 2])[0]
    off += 2
    if off + ext_total > len(body):
        return None
    end = off + ext_total

    has_sni = False
    highest_ver = legacy_ver
    alpn_first: Optional[str] = None
    exts: List[int] = []
    sigalgs: List[int] = []

    while off + 4 <= end:
        eid, elen = struct.unpack("!HH", body[off : off + 4])
        off += 4
        if off + elen > end:
            return None
        edata = body[off : off + elen]
        off += elen
        if is_grease(eid):
            continue
        exts.append(eid)
        if eid == 0x0000:
            has_sni = len(edata) > 0
        elif eid == 0x002B and len(edata) >= 3:
            vlen = edata[0]
            limit = min(1 + vlen, len(edata))
            for i in range(1, limit - 1, 2):
                v = struct.unpack("!H", edata[i : i + 2])[0]
                if not is_grease(v) and v > highest_ver:
                    highest_ver = v
        elif eid == 0x0010 and len(edata) >= 3:
            plen = edata[2]
            if 3 + plen <= len(edata) and plen > 0:
                proto = edata[3 : 3 + plen].decode("latin-1", errors="ignore")
                if proto:
                    alpn_first = proto
        elif eid == 0x000D and len(edata) >= 2:
            slen = struct.unpack("!H", edata[:2])[0]
            limit = min(2 + slen, len(edata))
            for i in range(2, limit - 1, 2):
                sigalgs.append(struct.unpack("!H", edata[i : i + 2])[0])

    return compute_ja4_from_parts(highest_ver, has_sni, ciphers, exts, alpn_first, sigalgs)


def parse_pcap_packets(path: str) -> List[Tuple[float, int, bytes]]:
    """Return list of (timestamp_sec, linktype, raw_frame)."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("capture file too small")

    magic = struct.unpack("<I", data[:4])[0]
    packets: List[Tuple[float, int, bytes]] = []

    if magic in (0xA1B2C3D4, 0xD4C3B2A1, 0xA1B23C4D, 0x4D3CB2A1):
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        _, _, _, _, _, linktype = struct.unpack(endian + "HHiiii", data[4:24])
        off = 24
        while off + 16 <= len(data):
            ts_sec, ts_sub, incl_len, _ = struct.unpack(endian + "IIII", data[off : off + 16])
            off += 16
            if off + incl_len > len(data):
                break
            ts = ts_sec + (ts_sub / (1e9 if nano else 1e6))
            packets.append((ts, linktype, data[off : off + incl_len]))
            off += incl_len
    elif magic == 0x0A0D0D0A:
        off = 0
        linktypes: List[int] = []
        while off + 12 <= len(data):
            btype, blen = struct.unpack("<II", data[off : off + 8])
            if blen < 12 or off + blen > len(data):
                break
            body = data[off + 8 : off + blen - 4]
            if btype == 0x00000001 and len(body) >= 8:  # IDB
                lt = struct.unpack("<H", body[:2])[0]
                linktypes.append(lt)
            elif btype == 0x00000006 and len(body) >= 20:  # EPB
                iface_id, ts_hi, ts_lo, cap_len, _ = struct.unpack("<IIIII", body[:20])
                ts = ((ts_hi << 32) | ts_lo) / 1e6
                lt = linktypes[iface_id] if iface_id < len(linktypes) else 1
                packets.append((ts, lt, body[20 : 20 + cap_len]))
            off += blen
    else:
        raise ValueError(f"unsupported capture magic: 0x{magic:08x}")

    return packets


def extract_tcp_segment(linktype: int, frame: bytes) -> Optional[Tuple[str, int, str, int, int, bytes]]:
    """Return (src_ip, src_port, dst_ip, dst_port, seq, payload) or None."""
    off = 0
    ethertype = None
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        off = 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack("!H", frame[16:18])[0]
            off = 18
    elif linktype == 113:  # Linux cooked SLL
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        off = 16
    elif linktype == 276:  # Linux SLL2
        if len(frame) < 20:
            return None
        ethertype = struct.unpack("!H", frame[0:2])[0]
        off = 20
    elif linktype in (101, 12, 0):  # Raw IP / Loopback
        if linktype == 0:
            off = 4
        if len(frame) <= off:
            return None
        ver = frame[off] >> 4
        ethertype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else None)
    else:
        return None

    if ethertype == 0x0800:
        if len(frame) < off + 20:
            return None
        ihl = (frame[off] & 0x0F) * 4
        proto = frame[off + 9]
        total_len = struct.unpack("!H", frame[off + 2 : off + 4])[0]
        if proto != 6 or len(frame) < off + ihl + 20:
            return None
        src_ip = ".".join(str(b) for b in frame[off + 12 : off + 16])
        dst_ip = ".".join(str(b) for b in frame[off + 16 : off + 20])
        ip_end = min(len(frame), off + total_len)
        tcp_off = off + ihl
    elif ethertype == 0x86DD:
        if len(frame) < off + 40:
            return None
        proto = frame[off + 6]
        plen = struct.unpack("!H", frame[off + 4 : off + 6])[0]
        if proto != 6 or len(frame) < off + 40 + 20:
            return None
        src_ip = frame[off + 8 : off + 24].hex()
        dst_ip = frame[off + 24 : off + 40].hex()
        ip_end = min(len(frame), off + 40 + plen)
        tcp_off = off + 40
    else:
        return None

    src_port, dst_port, seq = struct.unpack("!HHI", frame[tcp_off : tcp_off + 8])
    data_off = ((frame[tcp_off + 12] >> 4) & 0x0F) * 4
    payload_start = tcp_off + data_off
    if payload_start > ip_end:
        return None
    payload = frame[payload_start:ip_end]
    return (src_ip, src_port, dst_ip, dst_port, seq, payload)


def shannon_entropy(values: List[int]) -> float:
    if not values:
        return 0.0
    n = len(values)
    counts = collections.Counter(values)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def acf1_abs(values: List[int]) -> float:
    if len(values) < 3:
        return 0.0
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values)
    if var <= 1e-12:
        return 0.0
    cov = sum((values[i] - mean) * (values[i + 1] - mean) for i in range(len(values) - 1))
    return abs(cov / var)


def audit_pcap(pcap_path: str, target_port: int) -> dict:
    packets = parse_pcap_packets(pcap_path)
    streams: Dict[Tuple[str, int, str, int], bytearray] = collections.defaultdict(bytearray)
    hs_streams: Dict[Tuple[str, int, str, int], bytearray] = collections.defaultdict(bytearray)
    seen_seqs: Dict[Tuple[str, int, str, int], set] = collections.defaultdict(set)
    skipped_client_finished: Dict[Tuple[str, int, str, int], bool] = collections.defaultdict(bool)
    app_records: List[Tuple[float, int]] = []
    ja4s: List[str] = []

    for ts, lt, frame in packets:
        seg = extract_tcp_segment(lt, frame)
        if not seg:
            continue
        src_ip, src_port, dst_ip, dst_port, seq, payload = seg
        if not payload or (src_port != target_port and dst_port != target_port):
            continue
        key = (src_ip, src_port, dst_ip, dst_port)
        # Skip duplicate TCP retransmissions so TLS framing & JA4 are never corrupted
        seg_id = (seq, len(payload))
        if seg_id in seen_seqs[key]:
            continue
        seen_seqs[key].add(seg_id)

        buf = streams[key]
        buf.extend(payload)
        while len(buf) >= 5:
            rtype = buf[0]
            rver = (buf[1] << 8) | buf[2]
            rlen = (buf[3] << 8) | buf[4]
            if rtype not in (20, 21, 22, 23) or (rver >> 8) != 3 or rlen > 18432:
                buf.clear()
                break
            if len(buf) < 5 + rlen:
                break
            rec_body = bytes(buf[5 : 5 + rlen])
            del buf[: 5 + rlen]
            if rtype == 22 and dst_port == target_port:
                # Reassemble multi-record TLS Handshake messages before JA4 parsing (Chrome MLKEM ClientHello)
                hs_buf = hs_streams[key]
                hs_buf.extend(rec_body)
                while len(hs_buf) >= 4:
                    hs_len = (hs_buf[1] << 16) | (hs_buf[2] << 8) | hs_buf[3]
                    if len(hs_buf) < 4 + hs_len:
                        break
                    msg = bytes(hs_buf[: 4 + hs_len])
                    del hs_buf[: 4 + hs_len]
                    if msg[0] == 0x01:
                        ja4 = parse_ja4_from_client_hello(msg)
                        if ja4:
                            ja4s.append(ja4)
            elif rtype == 23:
                # v1.5 P2-4 D-2 calibration: skip the first client TLS 1.3 Finished record (53 B),
                # which is identical across all browsers and not a Kite fingerprint.
                if (
                    dst_port == target_port
                    and not skipped_client_finished[key]
                    and rlen == TLS13_CLIENT_FINISHED_CIPHERTEXT_LEN
                ):
                    skipped_client_finished[key] = True
                    continue
                app_records.append((ts, rlen))

    full_lens = [l for _, l in app_records if FULL_TLS_CIPHERTEXT_MIN <= l <= FULL_TLS_CIPHERTEXT_MAX]
    non_full_lens = [l for _, l in app_records if l < FULL_TLS_CIPHERTEXT_MIN]
    split_273_count = sum(1 for _, l in app_records if l == SPLIT_273_RECORD_LEN)
    split_273_share = (split_273_count / len(app_records)) if app_records else 0.0

    non_full_max_share = 0.0
    if non_full_lens:
        top_cnt = collections.Counter(non_full_lens).most_common(1)[0][1]
        non_full_max_share = top_cnt / len(non_full_lens)

    gaps_ms = []
    for i in range(1, len(app_records)):
        dt_ms = int(round((app_records[i][0] - app_records[i - 1][0]) * 1000.0))
        if dt_ms > 0:
            gaps_ms.append(dt_ms)
    gap_unique_ratio = (len(set(gaps_ms)) / len(gaps_ms)) if gaps_ms else 1.0

    return {
        "total_app_records": len(app_records),
        "full_16k_records": len(full_lens),
        "non_full_records": len(non_full_lens),
        "split_273_count": split_273_count,
        "split_273_share": split_273_share,
        "non_full_max_share": non_full_max_share,
        "non_full_entropy": shannon_entropy(non_full_lens),
        "non_full_acf1_abs": acf1_abs(non_full_lens),
        "gap_samples": len(gaps_ms),
        "gap_unique_ratio": gap_unique_ratio,
        "ja4_list": sorted(set(ja4s)),
    }


def chrome_131_reference_ja4() -> str:
    b = CHROME_131_BASELINE
    return compute_ja4_from_parts(
        highest_ver=0x0304,
        has_sni=True,
        ciphers=b["ciphers_non_grease"],
        exts=b["extensions_non_grease"],
        alpn_first="h2",
        sigalgs=b["signature_algorithms"],
    )


def _run_self_test() -> int:
    # Build synthetic Chrome 131 ClientHello matching kite-core/tests/v1_3_tests.rs
    def pack_ext(eid: int, data: bytes) -> bytes:
        return struct.pack("!HH", eid, len(data)) + data

    exts = bytearray()
    exts += pack_ext(0x2A2A, b"")  # GREASE 1
    exts += pack_ext(0x0000, b"\x00\x05\x00\x00\x02ab")  # SNI
    exts += pack_ext(0x0017, b"")
    exts += pack_ext(0xFF01, b"\x00")
    exts += pack_ext(0x000A, b"\x00\x06\x00\x1d\x00\x17\x00\x18")
    exts += pack_ext(0x000B, b"\x01\x00")
    exts += pack_ext(0x0023, b"")
    exts += pack_ext(0x0010, b"\x00\x03\x02h2")  # ALPN h2
    exts += pack_ext(0x0005, b"\x01\x00\x00\x00\x00")
    sig_payload = b"".join(struct.pack("!H", s) for s in CHROME_131_BASELINE["signature_algorithms"])
    exts += pack_ext(0x000D, struct.pack("!H", len(sig_payload)) + sig_payload)
    exts += pack_ext(0x0012, b"")
    exts += pack_ext(0x0033, b"\x00\x02\x00\x00")
    exts += pack_ext(0x002D, b"\x01\x01")
    exts += pack_ext(0x002B, b"\x05\x0a\x0a\x03\x04\x03\x03")
    exts += pack_ext(0x001B, b"\x02\x00\x02")
    exts += pack_ext(0x44CD, b"\x00\x03\x02h2")
    exts += pack_ext(0xFE0D, b"\x00")
    exts += pack_ext(0x4A4A, b"\x00")  # GREASE 2

    ciphers = [0x1A1A] + CHROME_131_BASELINE["ciphers_non_grease"]
    body = bytearray()
    body += b"\x03\x03" + (b"\x11" * 32) + b"\x20" + (b"\x22" * 32)
    body += struct.pack("!H", len(ciphers) * 2)
    for c in ciphers:
        body += struct.pack("!H", c)
    body += b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts

    hs = bytes([0x01, (len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + bytes(body)
    got = parse_ja4_from_client_hello(hs)
    expected = chrome_131_reference_ja4()
    assert got == expected, f"JA4 mismatch: got {got} != expected {expected}"
    assert got.startswith("t13d1516h2_8daaf6152771_"), f"unexpected Chrome 131 JA4 prefix: {got}"
    # Truncated ClientHello MUST return None (never bogus JA4_c)
    assert parse_ja4_from_client_hello(hs[:-10]) is None
    print(f"SELF-TEST PASS: chrome131_ja4={got}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Kite v1.5 passive DPI audit (pure stdlib)")
    ap.add_argument("pcap", nargs="?", help="Path to pcap / pcapng file")
    ap.add_argument("--port", type=int, default=443, help="Target TLS port (default: 443)")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero if v1.5 thresholds fail")
    ap.add_argument("--chrome-baseline", action="store_true", help="Print Chrome 131 reference fingerprint JSON")
    ap.add_argument("--self-test", action="store_true", help="Run built-in JA4_c and parser self-test")
    args = ap.parse_args()

    if args.self_test:
        return _run_self_test()

    if args.chrome_baseline:
        out = dict(CHROME_131_BASELINE)
        out["reference_ja4"] = chrome_131_reference_ja4()
        print(json.dumps(out, indent=2))
        return 0

    if not args.pcap:
        ap.error("pcap path is required unless --chrome-baseline or --self-test is specified")

    res = audit_pcap(args.pcap, args.port)
    ref_ja4 = chrome_131_reference_ja4()
    print(f"total_app_records   = {res['total_app_records']}")
    print(f"full_16k_records    = {res['full_16k_records']}")
    print(f"non_full_records    = {res['non_full_records']}")
    print(f"split_273_share     = {res['split_273_share']:.4f}  (n={res['split_273_count']}, gate < 0.01)")
    print(f"non_full_max_share  = {res['non_full_max_share']:.4f}  (gate <= 0.15)")
    print(f"non_full_entropy    = {res['non_full_entropy']:.3f} bits")
    print(f"non_full_acf1_abs   = {res['non_full_acf1_abs']:.4f}  (gate <= 0.10)")
    print(f"gap_unique_ratio    = {res['gap_unique_ratio']:.4f}  (n={res['gap_samples']}, gate >= 0.60)")
    print(f"client_hello_ja4    = {', '.join(res['ja4_list']) if res['ja4_list'] else '(none)'}")
    print(f"chrome131_ref_ja4   = {ref_ja4}")

    if not args.strict:
        return 0

    failures = []
    if res["total_app_records"] >= 20 and res["split_273_share"] >= 0.01:
        failures.append(f"split_273_share {res['split_273_share']:.4f} >= 0.01")
    if res["non_full_records"] >= 20 and res["non_full_max_share"] > 0.15:
        failures.append(f"non_full_max_share {res['non_full_max_share']:.4f} > 0.15")
    if res["non_full_records"] >= 20 and res["non_full_acf1_abs"] > 0.10:
        failures.append(f"non_full_acf1_abs {res['non_full_acf1_abs']:.4f} > 0.10")
    if res["gap_samples"] >= 20 and res["gap_unique_ratio"] < 0.60:
        failures.append(f"gap_unique_ratio {res['gap_unique_ratio']:.4f} < 0.60")

    if failures:
        print("FAIL:", "; ".join(failures), file=sys.stderr)
        return 1
    print("PASS: all Kite v1.5 passive DPI gates satisfied.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
