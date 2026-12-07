# Kite v1.0 (`Version = 0x01`) — Rust + `clash-rs`

Kite v1.0 is a pure-TCP, HTTP/2-multiplexed encrypted transport protocol built on top of the open-source multi-protocol Rust proxy core [`ibigbug/clash-rs`](https://github.com/ibigbug/clash-rs) (Apache-2.0).

Full frozen specification & four-party verified Appendix A KAT vectors: [`docs/kite_v1_rfc.md`](docs/kite_v1_rfc.md).

## Workspace Layout

```text
Kite/
├── kite-core/        # Frozen Kite v1.0 protocol core (X25519 KEM, 12B framing, 4-step validator,
│                     # 3-variable credit ledger + budget gate, 3-state scheduler, anti-SSRF,
│                     # TLS 1.3 [ring] + h2 0.4 transport, Appendix A KATs)
├── kite-server/      # 1C1G single-binary server (zero DB, out-of-process DNS-01 cert reload,
│                     # 4-stage anti-DoS, same-process Cover, T1 & T7 integration tests)
├── clash-lib/        # Upstream ibigbug/clash-rs multi-protocol core with `type: kite` outbound
│   └── src/proxy/kite/mod.rs
├── docs/kite_v1_rfc.md
├── kite-server.example.toml
└── clash-kite.example.yaml
```

## Key Protocol & Implementation Guarantees

- **Locked TLS 1.3 + `ring` stack**: Explicit `builder_with_provider(ring::default_provider())`, `with_protocol_versions(&[&TLS13])`, ALPN strictly `["h2"]`, `max_early_data_size = 0`, out-of-process DNS-01 certificate hot-reloading (zero `rustls-acme` / `acme-tls/1`).
- **Group A `SETTINGS` byte-for-byte parity**: Matched directly against pure `hyper 1.x` HTTP/2 (`adaptive_window(false)`, `initial_window_size = 4,194,304`, `initial_connection_window_size = 8,388,608`, `max_frame_size = 16,384`, `max_header_list_size = 8,192`, `enable_push = false`).
- **State B `16,375 B` H2 `DATA` invariant**: Explicit `reserve_capacity(16_375)` + `poll_capacity` loop until `capacity() >= 16_375` before submitting, re-checking after any interleaved control frame.
- **Immediate H2 flow-control release**: `recv_stream.flow_control().release_capacity(n)` is invoked immediately and exactly once on H2 read; memory is bounded solely by Kite's 3-variable conservation credit ledger and `cgroup v2` (`550 MiB / 480 MiB` high-watermark hysteresis).
- **10,000 ms zero-progress stall detection**: Driven by a counting `AsyncWrite` wrapper around `TlsStream` (`CountingIo`) tracking actual non-zero bytes written to TLS.
- **Multi-protocol `clash-rs` client integration**: Physical-connection-scoped `KiteCarrierPool`, pure TCP (`support_udp() -> false`), strict local rejection of unresolvable Fake-IPs (`AddrType = 0x03` FQDN preferred).

## Verification & Test Commands

```bash
# 1. Assert rustls enables ONLY ring (zero aws-lc-rs) in kite-core and kite-server
cargo tree -e features -p kite-core -p kite-server

# 2. Run all 26 four-party verified Appendix A KATs + unit tests
cargo test -p kite-core --all-targets

# 3. Run T1 & T7 integration tests (Group A SETTINGS, State B 16,375B, >9MiB slow-reader,
#    acme-tls/1 probe, 4 network-level TLS checks, terminating MITM, T7-OFF equivalence)
cargo test -p kite-server --all-targets

# 4. Run clash-lib Kite outbound & YAML config tests (ring feature)
cargo test -p clash-lib --no-default-features --features zero_copy,ring,dashboard kite
```

## License & Upstream Attribution

This repository is derived from [`ibigbug/clash-rs`](https://github.com/ibigbug/clash-rs) and is licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).
