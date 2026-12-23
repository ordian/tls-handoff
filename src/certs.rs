//! TLS configs around one self-signed test certificate, shared by all processes of a test.

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::Path;
use std::sync::Arc;

pub fn create(dir: &Path) {
    if !dir.join("key.pem").exists() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    }
}

// rustls marks its ring provider deprecated for lack of post-quantum key exchange, which
// does not matter here: the handoff starts after the handshake.
#[allow(deprecated)]
fn provider(suites: &[u16]) -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.cipher_suites.retain(|s| suites.contains(&s.suite().into()));
    Arc::new(p)
}

pub fn server(dir: &Path, suites: &[u16]) -> Arc<ServerConfig> {
    let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).expect("cert.pem");
    let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).expect("key.pem");
    let mut config = ServerConfig::builder_with_provider(provider(suites))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.enable_secret_extraction = true;
    Arc::new(config)
}

pub fn client(dir: &Path, suites: &[u16]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(dir.join("cert.pem")).expect("cert.pem")).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider(suites))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.enable_secret_extraction = true;
    Arc::new(config)
}
