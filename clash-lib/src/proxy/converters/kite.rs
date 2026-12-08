//! Convert YAML `OutboundKite` config into `proxy::kite::Handler` (P2-15 hardened).

use std::net::Ipv6Addr;
use std::path::PathBuf;

use kite_core::tls_profile::ClientFingerprint;
use kite_core::transport::CredentialCarrier;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;

use crate::config::internal::proxy::OutboundKite;
use crate::proxy::HandlerCommonOptions;
use crate::proxy::kite::{Handler, HandlerOptions, ZeroizedSecret32};

fn decode_hex_fixed<const N: usize>(field: &str, raw: &str) -> Result<[u8; N], crate::Error> {
    let bytes = hex::decode(raw.trim()).map_err(|e| {
        crate::Error::InvalidConfig(format!("kite invalid hex in `{field}`: {e}"))
    })?;
    if bytes.len() != N {
        return Err(crate::Error::InvalidConfig(format!(
            "kite field `{field}` must be {N} bytes ({} hex chars), got {}",
            N * 2,
            bytes.len()
        )));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Format default HTTP/2 `:authority`, bracketing IPv6 literals per RFC 3986 (P2-15).
fn format_default_authority(host: &str, port: u16) -> String {
    let bracketed = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

impl TryFrom<OutboundKite> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundKite) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundKite> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundKite) -> Result<Self, Self::Error> {
        // P2-15: Validate server, port, ServerName, and non-zero server public key at config load
        if s.common_opts.server.trim().is_empty() {
            return Err(crate::Error::InvalidConfig(
                "kite `server` must not be empty".to_string(),
            ));
        }
        if s.common_opts.port == 0 {
            return Err(crate::Error::InvalidConfig(
                "kite `port` must be non-zero".to_string(),
            ));
        }

        let server_public_key =
            decode_hex_fixed::<32>("server-public-key", &s.server_public_key)?;
        if server_public_key == [0u8; 32] {
            return Err(crate::Error::InvalidConfig(
                "kite `server-public-key` must not be all-zero".to_string(),
            ));
        }

        let user_id = decode_hex_fixed::<8>("user-id", &s.user_id)?;
        let user_secret = ZeroizedSecret32(decode_hex_fixed::<32>("user-secret", &s.user_secret)?);

        let profile_public_keys = match &s.profile_public_keys {
            None => None,
            Some(keys) if keys.is_empty() => {
                return Err(crate::Error::InvalidConfig(
                    "kite `profile-public-keys` must contain 1 (primary) or 2 (primary, backup) keys"
                        .to_string(),
                ));
            }
            Some(keys) if keys.len() > 2 => {
                return Err(crate::Error::InvalidConfig(format!(
                    "kite `profile-public-keys` supports at most 2 keys (primary + backup), got {}",
                    keys.len()
                )));
            }
            Some(keys) => {
                let primary = decode_hex_fixed::<32>("profile-public-keys[0]", &keys[0])?;
                let backup = if keys.len() == 2 {
                    Some(decode_hex_fixed::<32>("profile-public-keys[1]", &keys[1])?)
                } else {
                    None
                };
                Some((primary, backup))
            }
        };

        let sni = s
            .sni
            .clone()
            .unwrap_or_else(|| s.common_opts.server.clone());
        ServerName::try_from(sni.clone()).map_err(|_| {
            crate::Error::InvalidConfig(format!("kite invalid TLS SNI `{sni}`"))
        })?;

        let authority = s
            .authority
            .clone()
            .unwrap_or_else(|| format_default_authority(&sni, s.common_opts.port));

        let mut root_certs = RootCertStore::empty();
        root_certs.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let udp = s.udp.unwrap_or(false);
        let allow_udp_443 = s.allow_udp_443.unwrap_or(false);
        let client_fingerprint = match s.client_fingerprint.as_deref() {
            Some(raw) => ClientFingerprint::parse(raw).ok_or_else(|| {
                crate::Error::InvalidConfig(format!(
                    "kite invalid `client-fingerprint`: `{raw}` (expected auto, chrome, safari, or rustls)"
                ))
            })?,
            // v1.4: ALL clients use 0x03 and default to `Auto` (Chrome btls when compiled, else Rustls)
            None => ClientFingerprint::Auto,
        };
        let credential_carrier = match s.credential_carrier.as_deref() {
            None | Some("cookie") => CredentialCarrier::Cookie,
            Some("authorization") | Some("bearer") => CredentialCarrier::Authorization,
            Some(other) => {
                return Err(crate::Error::InvalidConfig(format!(
                    "kite invalid `credential-carrier`: `{other}` (expected cookie or authorization)"
                )));
            }
        };

        let shape_adv = s.shape.clone().unwrap_or_default();
        shape_adv
            .validate()
            .map_err(|e| crate::Error::InvalidConfig(format!("kite invalid `shape`: {e}")))?;

        Handler::new(HandlerOptions {
            name: s.common_opts.name.clone(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
                ..Default::default()
            },
            server: s.common_opts.server.clone(),
            port: s.common_opts.port,
            sni,
            authority,
            key_epoch: s.key_epoch.unwrap_or(1),
            server_public_key,
            user_id,
            user_secret,
            shaping_enabled: s.shaping.unwrap_or(true),
            udp,
            allow_udp_443,
            client_fingerprint,
            credential_carrier,
            channel_paths: s.channel_paths.clone().unwrap_or_default(),
            noise_paths: s.noise_paths.clone().unwrap_or_default(),
            noise_streams_enabled: s.noise_streams.unwrap_or(true),
            conn_lifetime_enabled: s.conn_lifetime.unwrap_or(true),
            prewarm_enabled: s.prewarm.unwrap_or(true),
            shape_adv,
            root_certs,
            profile_public_keys,
            profile_state_path: s.profile_state_path.as_ref().map(PathBuf::from),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::proxy::CommonConfigOptions;
    use crate::proxy::OutboundHandler;

    fn sample_outbound_kite() -> OutboundKite {
        OutboundKite {
            common_opts: CommonConfigOptions {
                name: "kite-unit".to_string(),
                server: "sync.example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            server_public_key:
                "d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66".to_string(),
            user_id: "0102030405060708".to_string(),
            user_secret:
                "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f".to_string(),
            key_epoch: Some(1),
            sni: None,
            authority: None,
            shaping: Some(true),
            profile_public_keys: None,
            profile_state_path: None,
            udp: None,
            allow_udp_443: None,
            client_fingerprint: None,
            channel_paths: None,
            noise_paths: None,
            credential_carrier: None,
            noise_streams: None,
            conn_lifetime: None,
            prewarm: None,
            shape: None,
        }
    }

    #[test]
    fn test_kite_converter_valid_and_validation_errors() {
        let cfg = sample_outbound_kite();
        // P2-3: Debug redacts user_secret
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("50515253"));
        assert!(dbg.contains("<redacted>"));

        let h: Handler = (&cfg).try_into().expect("valid kite config");
        assert_eq!(h.name(), "kite-unit");

        // Reject port == 0
        let mut bad_port = sample_outbound_kite();
        bad_port.common_opts.port = 0;
        assert!(Handler::try_from(&bad_port).is_err());

        // Reject all-zero server_public_key
        let mut zero_pk = sample_outbound_kite();
        zero_pk.server_public_key = "00".repeat(32);
        assert!(Handler::try_from(&zero_pk).is_err());

        // Reject >2 profile_public_keys
        let mut too_many = sample_outbound_kite();
        too_many.profile_public_keys = Some(vec!["aa".repeat(32); 3]);
        assert!(Handler::try_from(&too_many).is_err());

        // P2-15: IPv6 authority bracketing
        assert_eq!(format_default_authority("2001:db8::1", 443), "[2001:db8::1]");
        assert_eq!(
            format_default_authority("2001:db8::1", 8443),
            "[2001:db8::1]:8443"
        );
    }
}
