//! The rig for the caller gate: the REAL `AuditService` served through
//! `serve::builder`, the function `main` builds its server with, over a
//! recording `DbStub`, and a client that dials it as the holder of a named
//! leaf. Copied from audit-db's `tests/mtls/mod.rs`.
//!
//! The leaves are shaped as `platform` issues them (a common name
//! `<module>-caller`, a dNSName SAN equal to it, `clientAuth`), from ONE
//! authority. Every leaf verifies; only the name differs. mTLS says "one of
//! ours", and the gate reads WHICH one (ADR-0936).

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Code;
use yadgar_audit::pb::yadgar::auditapi::v1::audit_service_client::AuditServiceClient;
use yadgar_audit::pb::yadgar::auditapi::v1::audit_service_server::AuditServiceServer;
use yadgar_audit::pb::yadgar::auditapi::v1::ListAuthEventsRequest;
use yadgar_audit::serve::{self, ServerLimits};
use yadgar_audit::service::Audit;

use crate::stub::{DbStub, CEILING};

const SERVED_NAME: &str = "localhost";

/// The chart's shipped `server.limits` (ADR-1006).
pub fn limits() -> ServerLimits {
    serve::limits_from_lookup(|key| {
        match key {
            "LISTEN_MAX_CONCURRENT_STREAMS" => Some("256"),
            "LISTEN_KEEPALIVE_INTERVAL_SECS" => Some("30"),
            "LISTEN_KEEPALIVE_TIMEOUT_SECS" => Some("10"),
            "LISTEN_MAX_HEADER_LIST_BYTES" => Some("16384"),
            "LISTEN_MAX_CONNECTION_AGE_SECS" => Some("1800"),
            _ => None,
        }
        .map(str::to_string)
    })
    .expect("the chart's shipped limits are in range")
}

/// One authority, its serving leaf, and named client leaves.
pub struct Pki {
    issuer: CertifiedIssuer<'static, KeyPair>,
    cert_pem: String,
    key_pem: String,
}

impl Pki {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "audit caller-gate test authority");
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![SERVED_NAME.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).unwrap();
        Self {
            issuer,
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// A client leaf as `platform` issues one: `commonName: <module>-caller`.
    pub fn client(&self, common_name: &str) -> Identity {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![common_name.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Identity::from_pem(cert.pem(), key.serialize_pem())
    }
}

/// A PEM file removed on drop, named per test.
pub struct TempPem(PathBuf);

impl TempPem {
    fn new(test: &str, what: &str, body: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "audit-caller-gate-{}-{test}-{what}.pem",
            std::process::id()
        ));
        std::fs::write(&path, body).unwrap();
        Self(path)
    }
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn spawn(router: tonic::transport::server::Router) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = router
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    addr
}

/// Serve the REAL `AuditService` with TLS and the client-auth mode
/// `client_auth` (`required` or `optional`), over `db`.
pub async fn serve_tls(
    test: &str,
    pki: &Pki,
    client_auth: &str,
    db: &DbStub,
) -> (u16, [TempPem; 3]) {
    let cert = TempPem::new(test, "cert", &pki.cert_pem);
    let key = TempPem::new(test, "key", &pki.key_pem);
    let ca = TempPem::new(test, "ca", &pki.issuer.pem());
    let (c, k, a) = (
        cert.0.display().to_string(),
        key.0.display().to_string(),
        ca.0.display().to_string(),
    );
    let mode = client_auth.to_string();
    let tls = serve::from_lookup(|name| match name {
        "LISTEN_TLS_ENABLED" => Some("1".to_string()),
        "LISTEN_TLS_CERT_FILE" => Some(c.clone()),
        "LISTEN_TLS_KEY_FILE" => Some(k.clone()),
        "LISTEN_TLS_CLIENT_AUTH" => Some(mode.clone()),
        "LISTEN_TLS_CLIENT_CA_FILE" => Some(a.clone()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    let audit = Audit::new(db.channel().await, CEILING);
    let router = serve::builder(Some(&tls), &limits())
        .unwrap()
        .add_service(AuditServiceServer::new(audit));
    (spawn(router).await.port(), [cert, key, ca])
}

/// Serve the REAL `AuditService` in CLEARTEXT; returns a channel.
pub async fn serve_cleartext(db: &DbStub) -> Channel {
    let audit = Audit::new(db.channel().await, CEILING);
    let router = serve::builder(None, &limits())
        .unwrap()
        .add_service(AuditServiceServer::new(audit));
    let addr = spawn(router).await;
    Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .expect("connect")
}

/// A channel to `port` over TLS, presenting `identity` when it is `Some`.
pub async fn dial(port: u16, pki: &Pki, identity: Option<Identity>) -> Channel {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(pki.issuer.pem()))
        .domain_name(SERVED_NAME);
    if let Some(identity) = identity {
        tls = tls.identity(identity);
    }
    Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(10))
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .expect("the handshake completes")
}

/// Every `AuditService` RPC, called once: (method, code, message).
pub async fn every_rpc(ch: &Channel) -> Vec<(&'static str, Code, String)> {
    let mut client = AuditServiceClient::new(ch.clone());
    let answer = client
        .list_auth_events(ListAuthEventsRequest::default())
        .await;
    vec![match answer {
        Ok(_) => ("ListAuthEvents", Code::Ok, String::new()),
        Err(s) => ("ListAuthEvents", s.code(), s.message().to_string()),
    }]
}
