//! `DbStub`: a recording `AuditDbService` served on loopback (plan stage AU6:
//! "`DbStub` records every call").
//!
//! The real `Recorder` and `Audit` dial it through `upstream::connect`, the
//! function `main` dials audit-db with, so the codec, the trailers and the
//! `Status` round trip are the real ones. The stub records every request and
//! the `grpc-timeout` it arrived with, and answers from a script:
//!
//! - `Script::Ok` answers OK (the record echoes the event id; the list
//!   answers `page`).
//! - `Script::Code(c)` answers that code.
//! - `Script::After(d, ..)` answers after `d`.
//! - `Script::Held(..)` waits for `DbStub::release`, so a test can look at
//!   the world while audit-db has not answered yet.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Channel, Server};
use tonic::{Code, Request, Response, Status};
use yadgar_audit::pb::yadgar::audit::v1::audit_db_service_server::{
    AuditDbService, AuditDbServiceServer,
};
use yadgar_audit::pb::yadgar::audit::v1::*;

/// The audit-db ceiling the tests dial with (the chart's shipped 14 s).
pub const CEILING: Duration = Duration::from_secs(14);

#[derive(Clone)]
pub enum Script {
    Ok,
    Code(Code),
    After(Duration, Box<Script>),
    Held(Box<Script>),
}

/// One call the stub received.
#[derive(Clone, Debug, PartialEq)]
pub enum Seen {
    Record(RecordAuthEventRequest),
    List(ListAuthEventsRequest),
    Query,
}

#[derive(Default)]
struct State {
    seen: Vec<Seen>,
    timeouts: Vec<Option<String>>,
}

#[derive(Clone)]
pub struct DbStub {
    state: Arc<Mutex<State>>,
    script: Arc<Mutex<Script>>,
    page: Arc<Mutex<ListAuthEventsResponse>>,
    release: Arc<Notify>,
    answered: Arc<Notify>,
}

impl DbStub {
    pub fn new(script: Script) -> Self {
        Self {
            state: Arc::default(),
            script: Arc::new(Mutex::new(script)),
            page: Arc::default(),
            release: Arc::new(Notify::new()),
            answered: Arc::new(Notify::new()),
        }
    }

    /// What the list answers on OK.
    pub fn with_page(self, page: ListAuthEventsResponse) -> Self {
        *self.page.lock().unwrap() = page;
        self
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.lock().unwrap().seen.clone()
    }

    /// The `RecordAuthEvent` requests, in order.
    pub fn records(&self) -> Vec<RecordAuthEventRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Record(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// The `grpc-timeout` header of each call, in order.
    pub fn timeouts(&self) -> Vec<Option<String>> {
        self.state.lock().unwrap().timeouts.clone()
    }

    /// Let one `Script::Held` call answer.
    pub fn release(&self) {
        self.release.notify_one();
    }

    /// Wait until the stub has answered one call (any answer).
    pub async fn answered(&self) {
        self.answered.notified().await;
    }

    fn note<T>(&self, request: &Request<T>, seen: Seen) {
        let timeout = request
            .metadata()
            .get("grpc-timeout")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut state = self.state.lock().unwrap();
        state.seen.push(seen);
        state.timeouts.push(timeout);
    }

    async fn answer<T>(&self, ok: T) -> Result<Response<T>, Status> {
        let mut script = self.script.lock().unwrap().clone();
        let result = loop {
            match script {
                Script::Ok => break Ok(Response::new(ok)),
                Script::Code(code) => break Err(Status::new(code, "scripted by DbStub")),
                Script::After(wait, next) => {
                    tokio::time::sleep(wait).await;
                    script = *next;
                }
                Script::Held(next) => {
                    self.release.notified().await;
                    script = *next;
                }
            }
        };
        self.answered.notify_one();
        result
    }

    /// Serve the stub on loopback; returns the port.
    pub async fn serve(&self) -> u16 {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = Server::builder().add_service(AuditDbServiceServer::new(self.clone()));
        tokio::spawn(async move {
            let _ = router
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        port
    }

    /// Serve the stub and dial it as `main` dials audit-db.
    pub async fn channel(&self) -> Channel {
        let port = self.serve().await;
        yadgar_audit::upstream::connect("127.0.0.1", port, None, CEILING)
            .await
            .expect("the stub is reachable")
    }
}

#[tonic::async_trait]
impl AuditDbService for DbStub {
    async fn query_audit(
        &self,
        request: Request<QueryAuditRequest>,
    ) -> Result<Response<QueryAuditResponse>, Status> {
        self.note(&request, Seen::Query);
        Err(Status::unimplemented("not in slice 1"))
    }

    async fn record_auth_event(
        &self,
        request: Request<RecordAuthEventRequest>,
    ) -> Result<Response<RecordAuthEventResponse>, Status> {
        self.note(&request, Seen::Record(request.get_ref().clone()));
        let id = request
            .get_ref()
            .event
            .as_ref()
            .map(|e| e.id.clone())
            .unwrap_or_default();
        self.answer(RecordAuthEventResponse { id }).await
    }

    async fn list_auth_events(
        &self,
        request: Request<ListAuthEventsRequest>,
    ) -> Result<Response<ListAuthEventsResponse>, Status> {
        self.note(&request, Seen::List(request.get_ref().clone()));
        let page = self.page.lock().unwrap().clone();
        self.answer(page).await
    }
}

/// An event as iam-db mints one.
pub fn event(n: u32, source_addr: Option<&str>) -> AuthEvent {
    AuthEvent {
        id: format!("yadgar:auth-event:0194d000-0000-7000-8000-{n:012x}"),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_766_000_000 + i64::from(n),
            nanos: 0,
        }),
        kind: AuthKind::Login as i32,
        outcome: AuthOutcome::Failure as i32,
        self_asserted_user_id: None,
        source_addr: source_addr.map(str::to_string),
    }
}
