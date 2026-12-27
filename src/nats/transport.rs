//! How the broker hop is ENCRYPTED: the `NATS_TLS_*` contract, the boot-time
//! checks of its files, and the `async-nats` options that dial it.
//!
//! Copied from gateway `src/invalidate/transport.rs` (ADR-0852, ADR-0845),
//! with the estate's TLS parser [`UpstreamTls::from_lookup`] under the prefix
//! `NATS`, as the gateway does. The trust store is the CA file alone, and
//! `require_tls` refuses a broker that does not ask for TLS.

use std::path::Path;

use async_nats::rustls::pki_types::pem::PemObject;
use async_nats::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::broker::{Broker, URL};
use crate::upstream::{TlsConfigError, UpstreamTls};

/// The prefix of `NATS_TLS_ENABLED`, `NATS_TLS_CA_FILE`,
/// `NATS_TLS_CLIENT_CERT_FILE` and `NATS_TLS_CLIENT_KEY_FILE`.
const TLS_PREFIX: &str = "NATS";
/// The one `UpstreamTls` variable the broker hop cannot honour.
const TLS_DOMAIN: &str = "NATS_TLS_DOMAIN";

impl Broker {
    /// The account and transport this service presents to the broker.
    ///
    /// The password goes in as a pair, never spliced into the URL: a password
    /// with `@`, `/` or `#` in it would be cut short there. The root store is
    /// the CA file and nothing else (async-nats loads the platform store only
    /// when no root file is given). `require_tls` is the load-bearing option:
    /// without it a cleartext broker would be accepted.
    pub fn connect_options(&self) -> async_nats::ConnectOptions {
        let options = async_nats::ConnectOptions::with_user_and_password(
            self.credentials.user.clone(),
            self.credentials.password.clone(),
        );
        let Some(tls) = &self.tls else {
            return options.require_tls(false);
        };
        let options = options
            .require_tls(true)
            .add_root_certificates(tls.ca_file().to_path_buf());
        match (tls.client_certificate_file(), tls.client_key_file()) {
            (Some(certificate), Some(key)) => {
                options.add_client_certificate(certificate.to_path_buf(), key.to_path_buf())
            }
            // `UpstreamTls` holds both or neither: this arm is "neither".
            _ => options,
        }
    }
}

/// The broker hop's transport, resolved and CHECKED, or `None` for cleartext.
///
/// `NATS_TLS_ENABLED` is required (ADR-0845): absent or empty refuses the boot
/// naming it and `nats.tls.enabled`. Each file is read once here, because
/// async-nats reads them only inside each dial, where a CA file with no
/// certificate is zero trust anchors and NO error.
pub(super) fn broker_tls(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<UpstreamTls>, String> {
    let tls = match UpstreamTls::from_lookup(TLS_PREFIX, lookup) {
        Ok(None) => return Ok(None),
        Ok(Some(tls)) => tls,
        Err(TlsConfigError::EnabledNotBoolean(_, value)) => {
            return Err(format!(
                "NATS_TLS_ENABLED must be \"1\" or \"0\" and is {value}. It has no compiled-in \
                 default (ADR-0845). The chart renders it from `nats.tls.enabled`."
            ))
        }
        Err(e) => return Err(e.to_string()),
    };
    if tls.domain().is_some() {
        return Err(format!(
            "{TLS_DOMAIN} is set, and the broker hop cannot honour it: async-nats verifies the \
             broker's certificate against the host in {URL} and has no override. Unset \
             {TLS_DOMAIN} and point {URL} at a name the broker's certificate carries."
        ));
    }
    let ca = tls.ca_file();
    if certificates_in(ca, "NATS_TLS_CA_FILE")? == 0 {
        return Err(format!(
            "NATS_TLS_CA_FILE names {}, which holds no PEM certificate. That is zero trust \
             anchors, so every handshake with the broker would fail as an unknown issuer.",
            ca.display()
        ));
    }
    if let (Some(certificate), Some(key)) = (tls.client_certificate_file(), tls.client_key_file()) {
        if certificates_in(certificate, "NATS_TLS_CLIENT_CERT_FILE")? == 0 {
            return Err(format!(
                "NATS_TLS_CLIENT_CERT_FILE names {}, which holds no PEM certificate, so this \
                 service has no identity to present to the broker.",
                certificate.display()
            ));
        }
        private_key_in(key)?;
    }
    Ok(Some(tls))
}

/// How many PEM certificates `path` holds.
fn certificates_in(path: &Path, variable: &str) -> Result<usize, String> {
    // ADR-0523-WATCHED: Broker
    let bytes = std::fs::read(path).map_err(|e| {
        format!(
            "{variable} names {}, which cannot be read: {e}. TLS to the broker was asked for, \
             so this refuses to start rather than dialling without it.",
            path.display()
        )
    })?;
    CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map(|certificates| certificates.len())
        .map_err(|e| {
            format!(
                "{variable} names {}, which is not valid PEM: {e}",
                path.display()
            )
        })
}

/// Refuse the boot unless `path` holds a PEM private key.
fn private_key_in(path: &Path) -> Result<(), String> {
    // ADR-0523-WATCHED: Broker
    let bytes = std::fs::read(path).map_err(|e| {
        format!(
            "NATS_TLS_CLIENT_KEY_FILE names {}, which cannot be read: {e}.",
            path.display()
        )
    })?;
    PrivateKeyDer::from_pem_slice(&bytes)
        .map(drop)
        .map_err(|e| {
            format!(
                "NATS_TLS_CLIENT_KEY_FILE names {}, which holds no PEM private key: {e}",
                path.display()
            )
        })
}
