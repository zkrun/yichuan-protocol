//! Identities and TLS configuration for key mode (spec §6.1).
//!
//! An identity is an Ed25519 key in a self-signed certificate. The certificate
//! is only a container: there is no CA and validity dates are not checked.
//! Peers are authenticated by pinning `SHA256:<base64>` of the certificate DER
//! (ADR-0004). TLS 1.3 only.

pub mod bearer;

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};

/// ALPN protocols offered by both sides.
pub const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// PEM-encoded identity.
#[derive(Clone)]
pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("key_pem", &"<redacted>").finish_non_exhaustive()
    }
}

impl Identity {
    /// Generate a fresh Ed25519 identity.
    pub fn generate() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let params = rcgen::CertificateParams::new(vec!["ych".to_owned()])?;
        let cert = params.self_signed(&key)?;
        Ok(Identity { cert_pem: cert.pem(), key_pem: key.serialize_pem() })
    }

    pub fn load(cert: &Path, key: &Path) -> Result<Self> {
        Ok(Identity {
            cert_pem: std::fs::read_to_string(cert).with_context(|| format!("read {}", cert.display()))?,
            key_pem: std::fs::read_to_string(key).with_context(|| format!("read {}", key.display()))?,
        })
    }

    fn cert_der(&self) -> Result<CertificateDer<'static>> {
        CertificateDer::from_pem_slice(self.cert_pem.as_bytes()).map_err(|e| anyhow!("bad certificate PEM: {e}"))
    }

    fn key_der(&self) -> Result<PrivateKeyDer<'static>> {
        PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes()).map_err(|e| anyhow!("bad key PEM: {e}"))
    }

    pub fn fingerprint(&self) -> Result<String> {
        Ok(fingerprint(&self.cert_der()?))
    }
}

/// `SHA256:` + unpadded standard base64 of SHA-256(certificate DER).
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    let digest = Sha256::digest(cert.as_ref());
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest))
}

/// Crypto provider. `ring` is chosen for painless cross-compilation (ADR-0003);
/// rustls deprecates it because it lacks post-quantum key exchange.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

// ------------------------------------------------------------ authorized clients

/// One line of `authorized_clients`: `SHA256:... name=foo role=admin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedClient {
    pub fingerprint: String,
    pub name: String,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Ro,
}

pub fn parse_authorized_clients(text: &str) -> Result<Vec<AuthorizedClient>> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let fp = parts.next().unwrap_or_default();
        if !fp.starts_with("SHA256:") {
            bail!("authorized_clients line {}: expected SHA256:... fingerprint", n + 1);
        }
        let mut client = AuthorizedClient { fingerprint: fp.to_owned(), name: "unnamed".into(), role: Role::Admin };
        for kv in parts {
            match kv.split_once('=') {
                Some(("name", v)) => client.name = v.to_owned(),
                Some(("role", "admin")) => client.role = Role::Admin,
                Some(("role", "ro")) => client.role = Role::Ro,
                _ => bail!("authorized_clients line {}: unknown option {kv:?}", n + 1),
            }
        }
        out.push(client);
    }
    Ok(out)
}

// ------------------------------------------------------------ server side

/// Requires a client certificate and proof of possession of its key, but
/// accepts any key: authorization happens in the HTTP layer so that unknown
/// keys get a deterministic `401 unauthorized` naming their fingerprint
/// instead of a racy TLS alert (ADR-0004).
#[derive(Debug)]
struct AnyClientKey {
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClientKey {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let _ = end_entity;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Server TLS config: TLS 1.3, client certificate required. Check the peer
/// against `authorized_clients` with [`identify`] before serving anything.
pub fn server_config(identity: &Identity) -> Result<rustls::ServerConfig> {
    let provider = provider();
    let verifier = AnyClientKey { algs: provider.signature_verification_algorithms };
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(vec![identity.cert_der()?], identity.key_der()?)?;
    config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// Look up the authenticated client for a peer certificate.
pub fn identify<'a>(clients: &'a [AuthorizedClient], peer: &CertificateDer<'_>) -> Option<&'a AuthorizedClient> {
    let fp = fingerprint(peer);
    clients.iter().find(|c| c.fingerprint == fp)
}

// ------------------------------------------------------------ client side

#[derive(Debug)]
struct PinnedServer {
    fingerprint: String,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(end_entity);
        if got == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "server fingerprint mismatch: expected {}, got {got}",
                self.fingerprint
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Client TLS config: TLS 1.3, server pinned by fingerprint, client identity presented.
pub fn client_config(identity: &Identity, server_fingerprint: &str) -> Result<rustls::ClientConfig> {
    let provider = provider();
    let verifier =
        PinnedServer { fingerprint: server_fingerprint.to_owned(), algs: provider.signature_verification_algorithms };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![identity.cert_der()?], identity.key_der()?)?;
    config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_prefixed() -> Result<()> {
        let id = Identity::generate()?;
        let a = id.fingerprint()?;
        assert!(a.starts_with("SHA256:"));
        assert_eq!(a, id.fingerprint()?);
        assert_ne!(a, Identity::generate()?.fingerprint()?);
        Ok(())
    }

    #[test]
    fn parses_authorized_clients() -> Result<()> {
        let list = parse_authorized_clients("# c\nSHA256:abc name=ai role=ro\n\nSHA256:def\n")?;
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "ai");
        assert_eq!(list[0].role, Role::Ro);
        assert_eq!(list[1].role, Role::Admin);
        assert!(parse_authorized_clients("SHA256:x bogus=1").is_err());
        Ok(())
    }

    #[test]
    fn configs_build_and_identify() -> Result<()> {
        let host = Identity::generate()?;
        let client = Identity::generate()?;
        let clients = [AuthorizedClient { fingerprint: client.fingerprint()?, name: "c".into(), role: Role::Admin }];
        server_config(&host)?;
        client_config(&client, &host.fingerprint()?)?;
        let der = client.cert_der()?;
        assert_eq!(identify(&clients, &der).map(|c| c.name.as_str()), Some("c"));
        assert!(identify(&clients, &host.cert_der()?).is_none());
        Ok(())
    }
}
