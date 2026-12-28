//! `Broker`: a REAL nats-server for the consumer suites, started per test in a
//! container (plan stage AU6: "`Broker` is an in-process `nats-server`
//! started by the test", as gateway's `tests/nats_tls.rs` does).
//!
//! **TLS WITH `verify: true` AND AU3's AUTHORIZATION, VERBATIM.** The broker
//! the estate runs verifies every client leaf, and AU3 (#844) gives:
//!
//! - `audit`: subscribe allow exactly `yadgar.audit.auth.record`, publish deny
//!   `>`, `allow_responses: true`;
//! - `iam`: publish allow `yadgar.audit.auth.record`, subscribe allow
//!   `_INBOX_iam.>`.
//!
//! So a reply reaches the test's requester ONLY through `audit`'s
//! `allow_responses`, as in production. A requester built here uses
//! `custom_inbox_prefix("_INBOX_iam")`, as iam's relay must.
//!
//! **IT FAILS RATHER THAN SKIPS WITHOUT A CONTAINER RUNTIME**, and every
//! container is removed on drop, a panic included.

#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};

/// The image `yadgarhq/platform` vendors (`nats-2.14.6.tgz`), by index digest,
/// as gateway's `tests/nats_tls.rs` pins it.
const IMAGE: &str =
    "nats:2.14.6-alpine@sha256:ad7a43eb7e3337c3c38ce5d784d1461791f95f730f252d2b25eee699752a0ca3";
const READY: Duration = Duration::from_secs(60);
pub const AUDIT_PASSWORD: &str = "audit-pass-@/#";
pub const IAM_PASSWORD: &str = "iam-pass";

static SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn unique(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "audit-au6-{label}-{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

const CONFIG: &str = r#"port: 4222
tls {
  cert_file: "/certs/server.pem"
  key_file: "/certs/server-key.pem"
  ca_file: "/certs/ca.pem"
  verify: true
}
authorization {
  users: [
    {
      user: audit
      password: "audit-pass-@/#"
      permissions: {
        publish: { deny: [">"] }
        subscribe: { allow: ["yadgar.audit.auth.record"] }
        allow_responses: true
      }
    }
    {
      user: iam
      password: "iam-pass"
      permissions: {
        publish: { allow: ["yadgar.audit.auth.record"] }
        subscribe: { allow: ["_INBOX_iam.>"] }
      }
    }
  ]
}
"#;

/// One nats-server, its authority and its files; all removed on drop.
pub struct Broker {
    name: String,
    port: u16,
    dir: PathBuf,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Broker {
    pub fn start() -> Self {
        let dir = std::env::temp_dir().join(unique("certs"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "audit AU6 broker test authority");
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress([127, 0, 0, 1].into()));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).unwrap();
        std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("server-key.pem"), key.serialize_pem()).unwrap();
        std::fs::write(dir.join("ca.pem"), issuer.pem()).unwrap();
        std::fs::write(dir.join("nats.conf"), CONFIG).unwrap();
        std::fs::write(dir.join("audit-password"), format!("{AUDIT_PASSWORD}\n")).unwrap();
        let name = unique("nats");
        // Constructed before any docker call, so a container that was created
        // and then failed to start is still removed on drop.
        let mut broker = Self {
            name,
            port: 0,
            dir,
            issuer,
        };
        // CREATE, COPY, START rather than `run -v`: the files are copied into
        // the container, so no host path is shared with it (the workstation
        // shim refuses bind mounts; same as yadgarhq/iam `tests/nats_tls.rs`,
        // iam#235 merge 6172899, from iam `src/relay/tests.rs`, 93cba02).
        let steps: [Vec<String>; 3] = [
            vec![
                "create".into(),
                "--name".into(),
                broker.name.clone(),
                "-p".into(),
                "127.0.0.1::4222".into(),
                IMAGE.into(),
                "-c".into(),
                "/certs/nats.conf".into(),
            ],
            vec![
                "cp".into(),
                format!("{}/.", broker.dir.display()),
                format!("{}:/certs", broker.name),
            ],
            vec!["start".into(), broker.name.clone()],
        ];
        for args in steps {
            let out = Command::new("docker")
                .args(&args)
                .output()
                .unwrap_or_else(|e| {
                    panic!(
                        "docker could not be run ({e}). This suite stands a real nats-server up \
                         and FAILS rather than skips without one."
                    )
                });
            assert!(
                out.status.success(),
                "docker {} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr)
            );
        }
        broker.port = broker.published_port();
        broker.wait_until_ready();
        broker
    }

    fn published_port(&self) -> u16 {
        let out = Command::new("docker")
            .args(["port", &self.name, "4222/tcp"])
            .output()
            .expect("docker port");
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or_else(|| panic!("no published port in {text:?}"))
    }

    pub fn log(&self) -> String {
        let out = Command::new("docker")
            .args(["logs", &self.name])
            .output()
            .expect("docker logs");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn wait_until_ready(&self) {
        let deadline = Instant::now() + READY;
        while !self.log().contains("Server is ready") {
            assert!(
                Instant::now() < deadline,
                "nats-server never became ready:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn url(&self) -> String {
        format!("nats://localhost:{}", self.port)
    }

    /// Write a client leaf named `name` and return (cert path, key path).
    pub fn leaf(&self, name: &str) -> (PathBuf, PathBuf) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let (c, k) = (
            self.dir.join(format!("{name}.pem")),
            self.dir.join(format!("{name}-key.pem")),
        );
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        (c, k)
    }

    /// The `audit` broker hop, read through `Broker::from_lookup` exactly as
    /// `main` reads it from the chart's environment.
    pub fn audit_hop(&self) -> yadgar_audit::nats::Broker {
        let (cert, key) = self.leaf("audit");
        let vars = [
            ("NATS_URL", self.url()),
            ("NATS_USER", "audit".to_string()),
            (
                "NATS_PASSWORD_FILE",
                self.dir.join("audit-password").display().to_string(),
            ),
            ("NATS_TLS_ENABLED", "1".to_string()),
            (
                "NATS_TLS_CA_FILE",
                self.dir.join("ca.pem").display().to_string(),
            ),
            ("NATS_TLS_CLIENT_CERT_FILE", cert.display().to_string()),
            ("NATS_TLS_CLIENT_KEY_FILE", key.display().to_string()),
        ];
        yadgar_audit::nats::Broker::from_lookup(|k| {
            vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
        })
        .expect("the test hop is a valid configuration")
    }

    /// A requester as iam's relay: account `iam`, inbox `_INBOX_iam`.
    pub async fn iam(&self) -> async_nats::Client {
        let (cert, key) = self.leaf("iam");
        async_nats::ConnectOptions::with_user_and_password("iam".into(), IAM_PASSWORD.into())
            .require_tls(true)
            .add_root_certificates(self.dir.join("ca.pem"))
            .add_client_certificate(cert, key)
            .custom_inbox_prefix("_INBOX_iam")
            .connect(self.url())
            .await
            .expect("iam connects")
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
