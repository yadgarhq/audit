//! The broker hop (D22, ADR-1697): where the broker is, who this service is on
//! it, how the hop is encrypted, and the loop that keeps a subscription to
//! [`SUBJECT`] alive.
//!
//! Copied from gateway `src/invalidate.rs`, `broker.rs` and `transport.rs`
//! (plan stage AU6, "Fence"). What is done with each message is
//! [`crate::consume`].
//!
//! **CORE NATS REQUEST-REPLY, NO JETSTREAM (ADR-1697).** iam's relay sends each
//! outbox row as a request and deletes the row only when a reply comes. This
//! service replies only after `audit-db` has stored the event, so "no reply"
//! is the redelivery signal, and a broker outage, a restart of this service or
//! a refused subscription loses nothing: the row stays in iam-db's outbox.

use std::time::Duration;

mod broker;
mod transport;

use broker::URL;
pub use broker::{Broker, BrokerCredentials};
pub(crate) use broker::{Connection, CONNECT_TIMEOUT};

use crate::consume::{self, Recorder};

/// The one subject this service consumes. iam is the only publisher and this
/// service the only subscriber the broker admits (AU3).
pub const SUBJECT: &str = "yadgar.audit.auth.record";

/// The queue group every replica joins, so each request reaches ONE replica.
pub const QUEUE_GROUP: &str = "audit";

/// The wait before a redial after the connection ends or a dial fails.
const RETRY: Duration = Duration::from_secs(5); // ADR-0569-EXCEPTION(CC): gateway's redial interval, copied with the code; not a tuning knob.
/// The wait after the broker REFUSED this service: a deployment fault, so far
/// longer than [`RETRY`].
const REFUSED_RETRY: Duration = Duration::from_secs(60); // ADR-0569-EXCEPTION(CC): gateway's refused-redial interval, copied with the code; not a tuning knob.

/// Consume [`SUBJECT`] for ever: dial, subscribe, answer, and dial again when
/// the connection or the subscription ends. Never returns.
///
/// **IT DOES NOT BLOCK BOOT.** `main` spawns it after the listener is built.
/// A broker that is down when this pod starts delays the first event, never
/// the gRPC listener; the requests wait in iam-db's outbox.
pub async fn run(broker: Broker, recorder: Recorder) {
    loop {
        let wait = match broker.connect().await {
            Ok(connection) => session(&broker, &connection, &recorder).await,
            Err(e) => dial_failed(&broker, &e),
        };
        tokio::time::sleep(wait).await;
    }
}

/// One connection's life: subscribe, answer until it ends, and report why.
async fn session(broker: &Broker, connection: &Connection, recorder: &Recorder) -> Duration {
    let outcome = consume::drain(connection, recorder).await;
    let forbidden = connection.forbidden();
    match outcome {
        Err(e) => tracing::error!(
            url = %broker.url, error = %e,
            "cannot subscribe to {SUBJECT}; no authentication event is recorded"
        ),
        Ok(()) if forbidden => tracing::error!(
            url = %broker.url,
            "the broker FORBIDS the subscription to {SUBJECT}; retrying every {} seconds",
            REFUSED_RETRY.as_secs()
        ),
        Ok(()) => tracing::error!(
            url = %broker.url,
            "the broker connection ended; no authentication event is recorded until it is \
             re-established"
        ),
    }
    if forbidden {
        REFUSED_RETRY
    } else {
        RETRY
    }
}

/// Report a failed dial and choose the wait before the next one.
fn dial_failed(broker: &Broker, e: &async_nats::ConnectError) -> Duration {
    if e.kind() == async_nats::ConnectErrorKind::AuthorizationViolation {
        tracing::error!(
            url = %broker.url, error = %e, user = %broker.credentials.user,
            "the broker REFUSED this service's account, so no authentication event is \
             recorded. Check NATS_USER and NATS_PASSWORD_FILE against the broker's \
             authorization block. Retrying every {} seconds.",
            REFUSED_RETRY.as_secs()
        );
        REFUSED_RETRY
    } else {
        tracing::error!(
            url = %broker.url, error = %e, tls = broker.tls.is_some(),
            "cannot reach the broker at {URL}, or the TLS handshake with it failed (see \
             `error`); no authentication event is recorded. Retrying every {} seconds.",
            RETRY.as_secs()
        );
        RETRY
    }
}
