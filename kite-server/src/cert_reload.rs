//! Out-of-process DNS-01 certificate hot-reloader (P1-4).
//!
//! Completely avoids in-process `rustls-acme` TLS-ALPN-01 (which would expose the
//! `acme-tls/1` ALPN probe fingerprint). Certificates are issued/renewed out-of-process
//! via ACME DNS-01 and reloaded atomically from PEM files.

use std::fs::File;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// Load PEM certificate chain and private key from disk and construct a `ring` `CertifiedKey`.
pub fn load_certified_key_from_pem(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<Arc<CertifiedKey>> {
    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificates found in PEM file",
        ));
    }

    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in PEM file"))?;

    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("unsupported key: {e}")))?;

    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Hot-reloadable `ResolvesServerCert` backed by atomic `RwLock<Arc<CertifiedKey>>`.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableCertResolver {
    pub fn from_pem_files(cert_path: PathBuf, key_path: PathBuf) -> io::Result<Arc<Self>> {
        let initial = load_certified_key_from_pem(&cert_path, &key_path)?;
        Ok(Arc::new(Self {
            cert_path,
            key_path,
            current: RwLock::new(initial),
        }))
    }

    /// Atomically reload certificate & key from disk (e.g., on SIGHUP or periodic poll).
    pub fn reload(&self) -> io::Result<()> {
        let next = load_certified_key_from_pem(&self.cert_path, &self.key_path)?;
        let mut guard = self.current.write().unwrap();
        *guard = next;
        Ok(())
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current.read().unwrap()))
    }
}
