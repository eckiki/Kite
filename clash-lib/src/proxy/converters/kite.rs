//! Convert YAML `OutboundKite` config into `proxy::kite::Handler`.

use std::path::PathBuf;

use rustls::RootCertStore;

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

impl TryFrom<OutboundKite> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundKite) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundKite> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundKite) -> Result<Self, Self::Error> {
        let server_public_key =
            decode_hex_fixed::<32>("server-public-key", &s.server_public_key)?;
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
        let authority = s.authority.clone().unwrap_or_else(|| {
            if s.common_opts.port == 443 {
                sni.clone()
            } else {
                format!("{}:{}", sni, s.common_opts.port)
            }
        });

        let mut root_certs = RootCertStore::empty();
        root_certs.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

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
            root_certs,
            profile_public_keys,
            profile_state_path: s.profile_state_path.as_ref().map(PathBuf::from),
        })
    }
}
