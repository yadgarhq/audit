//! What this service does with one request on `yadgar.audit.auth.record`
//! (plan, "Behaviour (`audit`, the logic tier)"; ADR-1697).
//!
//! 1. Decode the payload as an `AuthEvent`.
//! 2. Call `audit-db` `RecordAuthEvent` with it, unchanged.
//! 3. Reply with the encoded `RecordAuthEventResponse` ONLY when audit-db
//!    answered OK (a first write, or an identical replay).
//!
//! **THE REPLY IS THE ACKNOWLEDGEMENT, AND IT COMES LAST.** iam's relay deletes
//! the outbox row when the reply arrives, so a reply sent before audit-db
//! answered would delete a row that may never be stored. Delivery is at least
//! once (ADR-1697): no reply means the relay sends the row again, and audit-db
//! answers an identical replay OK.
//!
//! **THE THREE "NO REPLY" CASES, AND WHICH ONE COUNTS.**
//! - A payload that does not decode, an audit-db `INVALID_ARGUMENT` and an
//!   audit-db `FAILED_PRECONDITION` (a different event under an id already
//!   stored) are REFUSALS. No retry can change them, so each adds 1 to
//!   [`REFUSED`]. Such a row holds the head of iam's outbox, and the outbox
//!   gauge alone stays flat, so the counter is what an alert reads (P10).
//! - Every other code (`UNAVAILABLE`, `DEADLINE_EXCEEDED`, ...) is TRANSIENT.
//!   It is not counted: the next delivery can succeed.
//!
//! In every case this service calls audit-db ONCE per request and never
//! retries in process. Redelivery is the relay's, at its own pace.
//!
//! **NOTHING IDENTIFYING IS LOGGED OR RECORDED (D72, yaadgaar #1247).** A log
//! line carries the refusal class and the gRPC code. It never carries the
//! address, the user id or the event id, and the telemetry record carries
//! sizes only.

use std::time::Duration;

use prost::Message as _;
use tokio_stream::StreamExt;
use tonic::transport::Channel;
use tonic::{Code, Request, Status};
use yadgar_dial::Deadline;
use yadgar_telemetry::estimator::Class;
use yadgar_telemetry::grpc::status_name;
use yadgar_telemetry::observe::{Call, Outcome, Scope};
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::nats::{QUEUE_GROUP, SUBJECT};
use crate::pb::yadgar::audit::v1::audit_db_service_client::AuditDbServiceClient;
use crate::pb::yadgar::audit::v1::{AuthEvent, RecordAuthEventRequest, RecordAuthEventResponse};
use crate::service::SERVICE;

/// The counter of requests refused for good (see the module comment). The
/// name P10's alert reads.
pub const REFUSED: &str = "yadgar_audit_auth_refused_total";

/// What `handle` decided about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// audit-db stored the event (or held an identical one): reply with this.
    Reply(Vec<u8>),
    /// A refusal no retry can change: no reply, and [`REFUSED`] + 1.
    Refused(&'static str),
    /// A fault the next delivery can clear: no reply, not counted.
    Transient(Code),
}

/// The audit-db client the consumer records through.
#[derive(Clone)]
pub struct Recorder {
    db: AuditDbServiceClient<Channel>,
    /// `AUDIT_DB_REQUEST_TIMEOUT_SECONDS` (ADR-1019): the bound on each call.
    ceiling: Duration,
}

impl Recorder {
    pub fn new(channel: Channel, ceiling: Duration) -> Self {
        Self {
            db: AuditDbServiceClient::new(channel),
            ceiling,
        }
    }

    /// Decide what to answer one request with, and count a refusal.
    ///
    /// Inline and on the caller's task, so a test on one thread sees the
    /// counter, the log line and the telemetry record it causes.
    pub async fn handle(&self, payload: &[u8]) -> Answer {
        let call = Call::start(SERVICE, "RecordAuthEvent", Kind::Write, Scope::default());
        let result = call.run(self.record(payload), envelope, status_name).await;
        let answer = match result {
            Ok(response) => Answer::Reply(response.encode_to_vec()),
            Err(status) => classify(&status),
        };
        if let Answer::Refused(class) = answer {
            metrics::counter!(REFUSED).increment(1);
            tracing::warn!(
                class,
                "an authentication event was refused for good and is not acknowledged; it \
                 holds the head of iam's outbox until an operator acts"
            );
        } else if let Answer::Transient(code) = answer {
            tracing::warn!(
                code = ?code,
                "audit-db did not store an authentication event; it is not acknowledged, so \
                 the relay sends it again"
            );
        }
        answer
    }

    /// Decode, then the ONE audit-db call.
    async fn record(&self, payload: &[u8]) -> Result<RecordAuthEventResponse, Status> {
        let event = AuthEvent::decode(payload).map_err(|_| Status::invalid_argument(DECODE))?;
        let mut db = self.db.clone();
        Deadline::none()
            .call(
                self.ceiling,
                Request::new(RecordAuthEventRequest { event: Some(event) }),
                |request| async move { db.record_auth_event(request).await },
            )
            .await
            .map(tonic::Response::into_inner)
    }
}

/// The message of a payload that does not decode. Local, so `classify` can
/// tell it from an audit-db `INVALID_ARGUMENT`.
const DECODE: &str = "the payload is not an encoded yadgar.audit.v1.AuthEvent";

/// Map a failed record to an [`Answer`].
fn classify(status: &Status) -> Answer {
    match status.code() {
        Code::InvalidArgument if status.message() == DECODE => Answer::Refused("decode"),
        Code::InvalidArgument => Answer::Refused("invalid_argument"),
        Code::FailedPrecondition => Answer::Refused("failed_precondition"),
        code => Answer::Transient(code),
    }
}

/// The telemetry record of a stored event: sizes, never the payload text.
fn envelope(response: &RecordAuthEventResponse) -> Outcome {
    Outcome {
        status: "OK",
        encoded_bytes: Some(response.encoded_len() as u64),
        class: Class::Envelope,
        rows: 1,
        ..Default::default()
    }
}

/// Subscribe to [`SUBJECT`] in [`QUEUE_GROUP`] and answer until the
/// subscription or the connection ends, or the broker refuses it.
///
/// **ONE REQUEST AT A TIME per replica.** Each request is answered before the
/// next is read, so the order of audit-db's answer and the reply is the order
/// of the code below, with nothing in between. More replicas in the queue group
/// are how throughput grows; a request this replica has not read yet waits in
/// the broker or times out at the relay, which sends it again.
pub(crate) async fn drain(
    connection: &crate::nats::Connection,
    recorder: &Recorder,
) -> Result<(), async_nats::SubscribeError> {
    let client = &connection.client;
    let mut refused = connection.refused.clone();
    let mut requests = client
        .queue_subscribe(SUBJECT, QUEUE_GROUP.to_string())
        .await?;
    // BOUNDED, as gateway's flush is: an unbounded flush on a socket that
    // dies after the connect returned would park this task for ever, and the
    // redial loop would never run again. A flush that fails or times out
    // ends the session, and `nats::run` dials again.
    if !matches!(
        tokio::time::timeout(crate::nats::CONNECT_TIMEOUT, client.flush()).await,
        Ok(Ok(()))
    ) {
        tracing::error!("the subscription could not be written to the broker; dialling again");
        return Ok(());
    }
    tracing::info!(subject = SUBJECT, queue_group = QUEUE_GROUP, "consuming");
    loop {
        let message = tokio::select! {
            biased;
            _ = refused.changed() => return Ok(()),
            message = requests.next() => match message {
                Some(message) => message,
                None => return Ok(()),
            },
        };
        answer(client, recorder, message).await;
    }
}

/// Handle one message and reply when, and only when, `handle` says so.
async fn answer(client: &async_nats::Client, recorder: &Recorder, message: async_nats::Message) {
    let Answer::Reply(body) = recorder.handle(&message.payload).await else {
        return;
    };
    let Some(reply) = message.reply else {
        tracing::warn!("a stored event arrived with no reply subject, so no one is acknowledged");
        return;
    };
    if let Err(e) = client.publish(reply, body.into()).await {
        tracing::warn!(
            error = %e,
            "the acknowledgement could not be sent; the relay sends the event again"
        );
    }
}
