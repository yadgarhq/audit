//! `AuditService`: the read the gateway's `/admin/auth-events` calls (plan,
//! "Behaviour (`audit`, the logic tier)"; ADR-1698 AQ4; ADR-0492: never an
//! MCP tool).
//!
//! `ListAuthEvents` is the caller gate, the bounds checks, then ONE audit-db
//! call whose answer, or whose error code, passes through.
//!
//! **THE CALLER GATE RUNS FIRST.** mTLS says "one of ours", not "which one":
//! every module's leaf verifies against the same authority. So the handler
//! reads the common name off the verified leaf and admits [`CALLER`] alone. A
//! call with no name (cleartext, or a TLS client that presented no leaf) is
//! refused, fail closed, as ADR-0972 does for iam. A refused call reaches no
//! bounds check and no audit-db call.
//!
//! **THE TRAIT METHOD READS THE NAME; `list_auth_events_as` DOES THE REST**, as
//! audit-db does. A handler called in process has no peer certificate, so the
//! suites call `list_auth_events_as` with the name stated; `tests/caller.rs`
//! proves the trait's wiring over real handshakes.

use std::time::Duration;

use tonic::transport::Channel;
use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_lifecycle::serve_tls::caller_common_name;
use yadgar_telemetry::estimator::Class;
use yadgar_telemetry::grpc::status_name;
use yadgar_telemetry::observe::{Call, Outcome, Scope};
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::bounds;
use crate::pb::yadgar::audit::v1 as db;
use crate::pb::yadgar::audit::v1::audit_db_service_client::AuditDbServiceClient;
use crate::pb::yadgar::auditapi::v1 as api;
use crate::pb::yadgar::auditapi::v1::audit_service_server::AuditService;

/// This service's name, on every telemetry record. ONE spelling, because a
/// dashboard selects on it.
pub const SERVICE: &str = "audit";

/// The ONE caller `AuditService` admits: the gateway's client leaf, as
/// `platform` issues it (`commonName: <module>-caller`, the ADR-0972 shape).
/// Lower-case and exact.
pub const CALLER: &str = "gateway-caller";

/// Admit [`CALLER`] and refuse every other name, and no name at all.
pub fn admit(caller: Option<&str>) -> Result<(), Status> {
    if caller == Some(CALLER) {
        return Ok(());
    }
    Err(Status::permission_denied(format!(
        "audit's AuditService is callable by the gateway only: the client certificate must \
         name {CALLER:?}, and this call carries {}",
        caller.map_or_else(
            || "no client-certificate name".to_string(),
            |c| format!("{c:?}")
        )
    )))
}

#[derive(Clone)]
pub struct Audit {
    db: AuditDbServiceClient<Channel>,
    /// `AUDIT_DB_REQUEST_TIMEOUT_SECONDS` (ADR-1019): the CEILING on the
    /// audit-db call. The effective bound is the smaller of this and what the
    /// caller's own deadline has left.
    ceiling: Duration,
}

impl Audit {
    pub fn new(channel: Channel, ceiling: Duration) -> Self {
        Self {
            db: AuditDbServiceClient::new(channel),
            ceiling,
        }
    }

    /// `ListAuthEvents` for the caller named `caller`.
    pub async fn list_auth_events_as(
        &self,
        caller: Option<String>,
        request: Request<api::ListAuthEventsRequest>,
    ) -> Result<Response<api::ListAuthEventsResponse>, Status> {
        let call = Call::start(SERVICE, "ListAuthEvents", Kind::Read, Scope::default());
        let deadline = Deadline::of(&request);
        call.run(
            async move {
                admit(caller.as_deref())?;
                let request = request.into_inner();
                bounds::list(&request)?;
                self.list(deadline, request).await
            },
            envelope,
            status_name,
        )
        .await
        .map(Response::new)
    }

    /// The ONE audit-db call, under the caller's deadline.
    async fn list(
        &self,
        deadline: Deadline,
        request: api::ListAuthEventsRequest,
    ) -> Result<api::ListAuthEventsResponse, Status> {
        let mut client = self.db.clone();
        let inner = db::ListAuthEventsRequest {
            since: request.since,
            until: request.until,
            source_addr: request.source_addr,
            self_asserted_user_id: request.self_asserted_user_id,
            outcome: request.outcome,
            page_size: request.page_size,
            page_token: request.page_token,
        };
        let answer = deadline
            .call(self.ceiling, Request::new(inner), |r| async move {
                client.list_auth_events(r).await
            })
            .await?
            .into_inner();
        Ok(api::ListAuthEventsResponse {
            events: answer.events,
            next_page_token: answer.next_page_token,
        })
    }
}

/// What the handler records on success: sizes and a row count, NO payload
/// text. A page carries addresses and user ids, which D72 and yaadgaar #1247
/// keep out of telemetry.
fn envelope(response: &api::ListAuthEventsResponse) -> Outcome {
    Outcome {
        status: "OK",
        encoded_bytes: Some(prost::Message::encoded_len(response) as u64),
        class: Class::Envelope,
        rows: response.events.len() as u32,
        ..Default::default()
    }
}

#[tonic::async_trait]
impl AuditService for Audit {
    async fn list_auth_events(
        &self,
        request: Request<api::ListAuthEventsRequest>,
    ) -> Result<Response<api::ListAuthEventsResponse>, Status> {
        let caller = caller_common_name(&request);
        self.list_auth_events_as(caller, request).await
    }
}
