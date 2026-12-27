//! `ListAuthEvents` (plan stage AU6, criteria 5 and 6): the bounds checks
//! refuse before any audit-db call, and a valid request is ONE audit-db call
//! with the same filters, whose answer or error code passes through.
//!
//! The handler is called in process as `list_auth_events_as` with the admitted
//! name; `tests/caller.rs` proves the gate over real handshakes.

mod stub;

use prost_types::Timestamp;
use stub::{event, DbStub, Script, Seen, CEILING};
use tonic::{Code, Request};
use yadgar_audit::pb::yadgar::audit::v1 as db;
use yadgar_audit::pb::yadgar::audit::v1::AuthOutcome;
use yadgar_audit::pb::yadgar::auditapi::v1::ListAuthEventsRequest;
use yadgar_audit::service::{Audit, CALLER};

async fn list(
    db: &DbStub,
    request: ListAuthEventsRequest,
) -> Result<db::ListAuthEventsResponse, tonic::Status> {
    let audit = Audit::new(db.channel().await, CEILING);
    audit
        .list_auth_events_as(Some(CALLER.to_string()), Request::new(request))
        .await
        .map(|r| {
            let r = r.into_inner();
            db::ListAuthEventsResponse {
                events: r.events,
                next_page_token: r.next_page_token,
            }
        })
}

fn at(seconds: i64) -> Option<Timestamp> {
    Some(Timestamp { seconds, nanos: 0 })
}

/// `page_size` 501, `source_addr` `""`, `since` after `until`, and the other
/// field bounds: `INVALID_ARGUMENT`, and audit-db never called.
#[tokio::test]
async fn an_out_of_bounds_request_is_refused_before_audit_db() {
    let cases = [
        ListAuthEventsRequest {
            page_size: 501,
            ..Default::default()
        },
        ListAuthEventsRequest {
            source_addr: Some(String::new()),
            ..Default::default()
        },
        ListAuthEventsRequest {
            since: at(200),
            until: at(100),
            ..Default::default()
        },
        ListAuthEventsRequest {
            source_addr: Some("198.051.100.7".to_string()),
            ..Default::default()
        },
        ListAuthEventsRequest {
            self_asserted_user_id: Some(String::new()),
            ..Default::default()
        },
        ListAuthEventsRequest {
            self_asserted_user_id: Some("u".repeat(161)),
            ..Default::default()
        },
        ListAuthEventsRequest {
            outcome: Some(0),
            ..Default::default()
        },
    ];
    for request in cases {
        let db = DbStub::new(Script::Ok);
        let status = list(&db, request.clone()).await.expect_err("refused");
        assert_eq!(
            status.code(),
            Code::InvalidArgument,
            "{request:?}: {status:?}"
        );
        assert!(db.seen().is_empty(), "{request:?}: audit-db was called");
    }
}

/// The edges that are in bounds reach audit-db: `page_size` 500 and 0, a
/// 160-byte user, `since` equal to `until`.
#[tokio::test]
async fn the_edges_in_bounds_reach_audit_db() {
    for request in [
        ListAuthEventsRequest {
            page_size: 500,
            ..Default::default()
        },
        ListAuthEventsRequest::default(),
        ListAuthEventsRequest {
            self_asserted_user_id: Some("u".repeat(160)),
            since: at(100),
            until: at(100),
            ..Default::default()
        },
    ] {
        let db = DbStub::new(Script::Ok);
        list(&db, request.clone()).await.expect("in bounds");
        assert_eq!(db.seen().len(), 1, "{request:?}");
    }
}

/// A valid request: exactly one audit-db call with the same filters, and the
/// answer passes through unchanged.
#[tokio::test]
async fn a_valid_request_is_one_call_with_the_same_filters_and_its_answer() {
    let page = db::ListAuthEventsResponse {
        events: vec![event(1, Some("198.51.100.7")), event(2, None)],
        next_page_token: "v1.next".to_string(),
    };
    let db = DbStub::new(Script::Ok).with_page(page.clone());
    let request = ListAuthEventsRequest {
        since: at(100),
        until: at(200),
        source_addr: Some("2001:db8::7".to_string()),
        self_asserted_user_id: Some("u-7".to_string()),
        outcome: Some(AuthOutcome::Success as i32),
        page_size: 50,
        page_token: "v1.token".to_string(),
    };
    let answer = list(&db, request.clone()).await.expect("listed");
    assert_eq!(answer, page, "the answer passes through");
    assert_eq!(
        db.seen(),
        vec![Seen::List(db::ListAuthEventsRequest {
            since: request.since,
            until: request.until,
            source_addr: request.source_addr,
            self_asserted_user_id: request.self_asserted_user_id,
            outcome: request.outcome,
            page_size: request.page_size,
            page_token: request.page_token,
        })]
    );
}

/// audit-db's error code passes through, after exactly one call.
#[tokio::test]
async fn an_audit_db_error_code_passes_through() {
    for code in [
        Code::InvalidArgument,
        Code::Unavailable,
        Code::Internal,
        Code::FailedPrecondition,
    ] {
        let db = DbStub::new(Script::Code(code));
        let status = list(&db, ListAuthEventsRequest::default())
            .await
            .expect_err("audit-db refused");
        assert_eq!(status.code(), code);
        assert_eq!(db.seen().len(), 1, "{code:?}");
    }
}
