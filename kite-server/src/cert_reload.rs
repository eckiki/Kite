//! Out-of-process DNS-01 certificate hot-reloader (P1-4, K6).
//!
//! Completely avoids in-process `rustls-acme` TLS-ALPN-01 (which would expose the
//! `acme-tls/1` ALPN probe fingerprint). Certificates are issued/renewed out-of-process
//! via ACME DNS-01 and reloaded atomically from PEM files.
//!
//! K6 hardening: validates `CertifiedKey::keys_match()` before swapping; on any read,
//! parse, or cert/key mismatch error, preserves the existing live certificate untouched.

use std::fs::File;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// Load PEM certificate chain and private key from disk, construct a `ring` `CertifiedKey`,
/// and verify `CertifiedKey::keys_match()` (K6).
pub fn load_certified_key_from_pem(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<Arc<CertifiedKey>> {
    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("cert PEM error: {e}")))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificates found in PEM file",
        ));
    }

    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_reader(&mut key_reader)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("private key PEM error: {e}")))?;

    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("unsupported key: {e}")))?;

    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("certificate and private key do not match: {e}"),
        )
    })?;

    Ok(Arc::new(ck))
}

#[derive(Debug)]
struct CertState {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: Arc<CertifiedKey>,
}

/// Hot-reloadable `ResolvesServerCert` backed by atomic `RwLock`.
/// Never replaces the active certificate if loading or `keys_match()` fails.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    state: RwLock<CertState>,
}

impl ReloadableCertResolver {
    pub fn from_pem_files(cert_path: PathBuf, key_path: PathBuf) -> io::Result<Arc<Self>> {
        let initial = load_certified_key_from_pem(&cert_path, &key_path)?;
        Ok(Arc::new(Self {
            state: RwLock::new(CertState {
                cert_path,
                key_path,
                current: initial,
            }),
        }))
    }

    /// Atomically reload certificate & key from the configured paths.
    /// Keeps old certificate on error (including cert/key mismatch).
    pub fn reload(&self) -> io::Result<()> {
        let (cert_path, key_path) = {
            let g = self.state.read().unwrap();
            (g.cert_path.clone(), g.key_path.clone())
        };
        let next = load_certified_key_from_pem(&cert_path, &key_path)?;
        let mut g = self.state.write().unwrap();
        g.current = next;
        Ok(())
    }

    /// Atomically reload certificate & key from potentially updated paths (e.g. `PUT /configs`).
    /// Keeps old certificate and paths on error.
    pub fn reload_from_paths(&self, cert_path: PathBuf, key_path: PathBuf) -> io::Result<()> {
        let next = load_certified_key_from_pem(&cert_path, &key_path)?;
        let mut g = self.state.write().unwrap();
        g.cert_path = cert_path;
        g.key_path = key_path;
        g.current = next;
        Ok(())
    }

    /// Snapshot the currently active `CertifiedKey` (useful for verification/tests).
    pub fn current_key(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.state.read().unwrap().current)
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.state.read().unwrap().current))
    }
}
