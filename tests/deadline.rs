//! The caller's deadline bounds the audit-db call (plan stage AU6, criterion
//! 11; ADR-1019; yaadgaar #1245).
//!
//! **IN PROCESS, SO THE HANDLER'S OWN DEADLINE IS WHAT IS TESTED.** A tonic
//! server cuts a call at its `grpc-timeout` whatever the handler does
//! (#1245), so a test through a server would stay green with a handler that
//! ignores the deadline. Here `list_auth_events_as` runs on this test's task
//! with no server around it: only the handler's `Deadline::of` can end it
//! inside 3 s. And `DbStub` RECORDS the `grpc-timeout` the audit-db call
//! carried, which shows the deadline was passed on, not merely enforced.

mod stub;

use std::time::{Duration, Instant};

use stub::{DbStub, Script, CEILING};
use tonic::{Code, Request};
use yadgar_audit::pb::yadgar::auditapi::v1::ListAuthEventsRequest;
use yadgar_audit::service::{Audit, CALLER};

#[tokio::test]
async fn a_two_second_caller_deadline_answers_deadline_exceeded_within_three() {
    let db = DbStub::new(Script::After(Duration::from_secs(5), Box::new(Script::Ok)));
    let audit = Audit::new(db.channel().await, CEILING);
    let mut request = Request::new(ListAuthEventsRequest::default());
    request.set_timeout(Duration::from_secs(2));

    let started = Instant::now();
    let status = audit
        .list_auth_events_as(Some(CALLER.to_string()), request)
        .await
        .expect_err("audit-db answers after the deadline");
    let took = started.elapsed();

    assert_eq!(status.code(), Code::DeadlineExceeded, "{status:?}");
    assert!(took < Duration::from_secs(3), "took {took:?}");
    let timeouts = db.timeouts();
    assert_eq!(timeouts.len(), 1, "one audit-db call");
    let stamped = timeouts[0]
        .clone()
        .expect("the audit-db call carries grpc-timeout");
    let micros: u64 = stamped
        .trim_end_matches(|c: char| c.is_ascii_alphabetic())
        .parse()
        .expect("a number");
    let unit = stamped.chars().last().unwrap();
    let bound = match unit {
        'S' => Duration::from_secs(micros),
        'm' => Duration::from_millis(micros),
        'u' => Duration::from_micros(micros),
        'n' => Duration::from_nanos(micros),
        other => panic!("unexpected grpc-timeout unit {other}"),
    };
    assert!(
        bound <= Duration::from_secs(2),
        "the audit-db call carries the caller's deadline, not the 14 s ceiling: {stamped}"
    );
}
