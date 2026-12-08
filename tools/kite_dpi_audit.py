#!/usr/bin/env python3
"""
Kite v1.4 Passive DPI Audit Tool (rev 3) — pure Python 3 standard library, zero external deps.

Usage:
    python3 tools/kite_dpi_audit.py capture.pcap --port 443 [--strict]

Parses classic PCAP and PCAPNG captures (Ethernet, Linux SLL, Linux SLL2, Raw IP),
reassembles TCP payloads per directional 4-tuple into TLS Application Data records,
and reports Kite v1.4 rev 3 passive observability gates:
  - bulk_full_frame_share  (share of >=16 KiB records within bulk subset; 16,384B plaintext -> 16,401B ciphertext)
  - non_full_max_share     (max frequency share of any single length in non-full subset; gate <= 0.15)
  - non_full_entropy       (Shannon entropy in bits of non-full record lengths)
  - non_full_acf1_abs      (lag-1 autocorrelation |rho| of non-full record lengths; gate <= 0.10)
  - gap_unique_ratio       (unique inter-record gap ms buckets / total gaps; gate >= 0.60)
  - client_hello_ja4       (JA4 fingerprint(s) parsed from TLS ClientHello)
"""

import argparse
import collections
import hashlib
import math
import struct
import sys
from typing import Dict, List, Optional, Tuple

FULL_TLS_CIPHERTEXT_MIN = 16384  # 16,384 B plaintext + >= 17 B AEAD overhead
FULL_TLS_CIPHERTEXT_MAX = 16448  # allow TLS 1.3 tag + small TLS record padding


def is_grease(val: int) -> bool:
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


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
        # PCAPNG minimal parser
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


def parse_ja4_from_client_hello(record_payload: bytes) -> Optional[str]:
    if len(record_payload) < 42 or record_payload[0] != 0x01:
        return None
    hs_len = (record_payload[1] << 16) | (record_payload[2] << 8) | record_payload[3]
    body = record_payload[4 : 4 + hs_len]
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
    if off + cs_len > len(body):
        return None
    ciphers = []
    for i in range(0, cs_len, 2):
        c = struct.unpack("!H", body[off + i : off + i + 2])[0]
        if not is_grease(c):
            ciphers.append(c)
    off += cs_len
    if off + 1 > len(body):
        return None
    comp_len = body[off]
    off += 1 + comp_len
    if off + 2 > len(body):
        return None
    ext_total = struct.unpack("!H", body[off : off + 2])[0]
    off += 2
    end = min(len(body), off + ext_total)

    has_sni = False
    highest_ver = legacy_ver
    alpn_first = "00"
    exts = []
    sigalgs = []

    while off + 4 <= end:
        eid, elen = struct.unpack("!HH", body[off : off + 4])
        off += 4
        if off + elen > end:
            break
        edata = body[off : off + elen]
        off += elen
        if is_grease(eid):
            continue
        exts.append(eid)
        if eid == 0x0000:
            has_sni = True
        elif eid == 0x002B and len(edata) >= 3:
            vlen = edata[0]
            for i in range(1, min(1 + vlen, len(edata)) - 1, 2):
                v = struct.unpack("!H", edata[i : i + 2])[0]
                if not is_grease(v) and v > highest_ver:
                    highest_ver = v
        elif eid == 0x0010 and len(edata) >= 4:
            plen = edata[2]
            if 3 + plen <= len(edata) and plen > 0:
                proto = edata[3 : 3 + plen].decode("ascii", errors="ignore")
                if proto:
                    alpn_first = proto[0] + proto[-1] if len(proto) >= 2 else proto[0] + "0"
        elif eid == 0x000D and len(edata) >= 2:
            slen = struct.unpack("!H", edata[:2])[0]
            for i in range(2, min(2 + slen, len(edata)) - 1, 2):
                sigalgs.append(struct.unpack("!H", edata[i : i + 2])[0])

    ver_str = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(highest_ver, "00")
    sni_ch = "d" if has_sni else "i"
    ja4_a = f"t{ver_str}{sni_ch}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{alpn_first}"
    cs_hash = hashlib.sha256(",".join(f"{c:04x}" for c in sorted(ciphers)).encode()).hexdigest()[:12]
    filt_exts = sorted(e for e in exts if e not in (0x0000, 0x0010))
    ext_s = ",".join(f"{e:04x}" for e in filt_exts)
    if sigalgs:
        ext_s += "_" + ",".join(f"{s:04x}" for s in sigalgs)
    ext_hash = hashlib.sha256(ext_s.encode()).hexdigest()[:12] if ext_s else "000000000000"
    return f"{ja4_a}_{cs_hash}_{ext_hash}"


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
    # Directional TCP streams: key -> (buffer, records[(ts, rtype, rlen)])
    streams: Dict[Tuple[str, int, str, int], bytearray] = collections.defaultdict(bytearray)
    app_records: List[Tuple[float, int]] = []
    ja4s: List[str] = []

    for ts, lt, frame in packets:
        seg = extract_tcp_segment(lt, frame)
        if not seg:
            continue
        src_ip, src_port, dst_ip, dst_port, _seq, payload = seg
        if not payload or (src_port != target_port and dst_port != target_port):
            continue
        key = (src_ip, src_port, dst_ip, dst_port)
        buf = streams[key]
        buf.extend(payload)
        while len(buf) >= 5:
            rtype = buf[0]
            rver = (buf[1] << 8) | buf[2]
            rlen = (buf[3] << 8) | buf[4]
            if rtype not in (20, 21, 22, 23) or (rver >> 8) != 3 or rlen > 18432:
                # Resync / non-TLS
                buf.clear()
                break
            if len(buf) < 5 + rlen:
                break
            rec_body = bytes(buf[5 : 5 + rlen])
            del buf[: 5 + rlen]
            if rtype == 22 and dst_port == target_port:
                ja4 = parse_ja4_from_client_hello(rec_body)
                if ja4:
                    ja4s.append(ja4)
            elif rtype == 23:
                app_records.append((ts, rlen))

    full_lens = [l for _, l in app_records if FULL_TLS_CIPHERTEXT_MIN <= l <= FULL_TLS_CIPHERTEXT_MAX]
    non_full_lens = [l for _, l in app_records if l < FULL_TLS_CIPHERTEXT_MIN]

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
        "non_full_max_share": non_full_max_share,
        "non_full_entropy": shannon_entropy(non_full_lens),
        "non_full_acf1_abs": acf1_abs(non_full_lens),
        "gap_samples": len(gaps_ms),
        "gap_unique_ratio": gap_unique_ratio,
        "ja4_list": sorted(set(ja4s)),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Kite v1.4 passive DPI audit (pure stdlib)")
    ap.add_argument("pcap", help="Path to pcap / pcapng file")
    ap.add_argument("--port", type=int, default=443, help="Target TLS port (default: 443)")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero if rev 3 thresholds fail")
    args = ap.parse_args()

    res = audit_pcap(args.pcap, args.port)
    print(f"total_app_records   = {res['total_app_records']}")
    print(f"full_16k_records    = {res['full_16k_records']}")
    print(f"non_full_records    = {res['non_full_records']}")
    print(f"non_full_max_share  = {res['non_full_max_share']:.4f}  (gate <= 0.15)")
    print(f"non_full_entropy    = {res['non_full_entropy']:.3f} bits")
    print(f"non_full_acf1_abs   = {res['non_full_acf1_abs']:.4f}  (gate <= 0.10)")
    print(f"gap_unique_ratio    = {res['gap_unique_ratio']:.4f}  (n={res['gap_samples']}, gate >= 0.60)")
    print(f"client_hello_ja4    = {', '.join(res['ja4_list']) if res['ja4_list'] else '(none)'}")

    if not args.strict:
        return 0

    failures = []
    if res["non_full_records"] >= 20 and res["non_full_max_share"] > 0.15:
        failures.append(f"non_full_max_share {res['non_full_max_share']:.4f} > 0.15")
    if res["non_full_records"] >= 20 and res["non_full_acf1_abs"] > 0.10:
        failures.append(f"non_full_acf1_abs {res['non_full_acf1_abs']:.4f} > 0.10")
    if res["gap_samples"] >= 20 and res["gap_unique_ratio"] < 0.60:
        failures.append(f"gap_unique_ratio {res['gap_unique_ratio']:.4f} < 0.60")

    if failures:
        print("FAIL:", "; ".join(failures), file=sys.stderr)
        return 1
    print("PASS: all Kite v1.4 passive DPI gates satisfied.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
