//! WHERE the broker is and WHO this service is on it: `NATS_URL`, `NATS_USER`
//! and `NATS_PASSWORD_FILE`, read and checked at boot, and the connection that
//! reports what the broker says about it.
//!
//! Copied from gateway `src/invalidate/broker.rs` (plan stage AU6, "Fence"),
//! with ONE deliberate difference: **every variable is required.** The gateway
//! treats an empty `NATS_URL` as "the broker is off", because its broker is a
//! cache-invalidation courtesy. For `audit` the broker is the only way an
//! event arrives (ADR-1697), so a deployment with no broker is a deployment
//! that records nothing. The binary refuses to start rather than boot into
//! that state, and the chart refuses to render it (`nats.user`,
//! `nats.passwordSecret`, `nats.tls.enabled`).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::transport::broker_tls;
use crate::upstream::UpstreamTls;

pub(super) const URL: &str = "NATS_URL";
pub(super) const USER: &str = "NATS_USER";
pub(super) const PASSWORD_FILE: &str = "NATS_PASSWORD_FILE";

/// How long one dial may take before it counts as failed.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(3); // ADR-0569-EXCEPTION(CC): gateway's dial bound, copied with the code; not a tuning knob.

/// The account this service presents. The password is never printed.
#[derive(Clone)]
pub struct BrokerCredentials {
    pub user: String,
    pub password: String,
    pub password_file: PathBuf,
}

impl fmt::Debug for BrokerCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerCredentials")
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("password_file", &self.password_file)
            .finish()
    }
}

/// The broker hop, resolved and checked at boot.
#[derive(Clone, Debug)]
pub struct Broker {
    pub(super) url: String,
    pub(super) credentials: BrokerCredentials,
    pub(super) tls: Option<UpstreamTls>,
}

fn required(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    chart: &str,
) -> Result<String, String> {
    match lookup(key) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(format!(
            "{key} is not set or is empty. It has no compiled-in default (ADR-0569): `audit` \
             receives every authentication event over the broker (ADR-1697), so it refuses to \
             start without one rather than record nothing. The chart renders it from `{chart}`."
        )),
    }
}

impl Broker {
    /// The broker's URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The account name this service presents.
    pub fn user(&self) -> &str {
        &self.credentials.user
    }

    /// The password file, for the ADR-0523 watch set.
    pub fn password_file(&self) -> &Path {
        &self.credentials.password_file
    }

    /// The CA bundle and client identity, or `None` when the hop is cleartext.
    pub fn tls(&self) -> Option<&UpstreamTls> {
        self.tls.as_ref()
    }

    /// [`Broker::from_lookup`] over the process environment.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Read and check the broker hop. The order is the order a refusal names:
    /// the URL, the transport, the account, the password file.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let url = required(&lookup, URL, "nats.url")?;
        let tls = broker_tls(&lookup)?;
        let user = required(&lookup, USER, "nats.user")?;
        let path = required(&lookup, PASSWORD_FILE, "nats.passwordSecret")?;
        // ADR-0523-WATCHED: Broker
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "{PASSWORD_FILE} names {path}, which cannot be read: {e}. It is the password \
                 this service presents to the broker. Refusing to start rather than \
                 connecting without one."
            )
        })?;
        let password = raw.trim_end_matches(['\n', '\r']).to_string();
        if password.is_empty() {
            return Err(format!(
                "{PASSWORD_FILE} names {path}, which is empty. A blank password is not one."
            ));
        }
        Ok(Self {
            url,
            credentials: BrokerCredentials {
                user,
                password,
                password_file: PathBuf::from(path),
            },
            tls,
        })
    }

    /// Dial once. A refusal the broker sends later on this connection (a
    /// permissions violation) flips `Connection::refused`.
    pub(super) async fn connect(&self) -> Result<Connection, async_nats::ConnectError> {
        let (refusals, refused) = tokio::sync::watch::channel(false);
        let sender = Arc::new(refusals);
        let client = self
            .connect_options()
            .connection_timeout(CONNECT_TIMEOUT)
            .event_callback(move |event| {
                let sender = Arc::clone(&sender);
                async move { on_event(event, &sender) }
            })
            .connect(&self.url)
            .await?;
        Ok(Connection { client, refused })
    }
}

/// One live connection and the flag its event callback sets.
pub(crate) struct Connection {
    pub(crate) client: async_nats::Client,
    pub(crate) refused: tokio::sync::watch::Receiver<bool>,
}

impl Connection {
    /// Whether the broker refused this service's subscription.
    pub(crate) fn forbidden(&self) -> bool {
        *self.refused.borrow()
    }
}

/// What the broker says about this connection.
///
/// **A PERMISSIONS VIOLATION IS THE LOUD CASE.** NATS answers a forbidden
/// `SUB` with an asynchronous `-ERR`, never on the call. Without this
/// callback the subscription would look live and deliver nothing, and every
/// event would wait in iam's outbox with no line saying why.
pub(super) fn on_event(event: async_nats::Event, refused: &tokio::sync::watch::Sender<bool>) {
    match event {
        async_nats::Event::ServerError(e) => {
            let error = e.to_string();
            if error.contains(super::SUBJECT) {
                let _ = refused.send(true);
                tracing::error!(
                    error,
                    "the broker FORBIDS this service's subscription, so NO authentication \
                     event is recorded and each one waits in iam's outbox. Check the subscribe \
                     permissions of {USER} against {}.",
                    super::SUBJECT
                );
            } else {
                tracing::error!(error, "the broker reported an error on this connection");
            }
        }
        async_nats::Event::Disconnected => tracing::warn!(
            "disconnected from the broker; no authentication event is recorded until it reconnects"
        ),
        async_nats::Event::Connected => tracing::info!("connected to the broker"),
        async_nats::Event::ClientError(e) => {
            tracing::warn!(error = %e, "the broker connection reported a client error");
        }
        other => tracing::info!(event = %other, "broker event"),
    }
}
