//! The consumer of `yadgar.audit.auth.record` (plan stage AU6, criteria 1-4;
//! ADR-1697).
//!
//! Two halves:
//!
//! - **`Recorder::handle`, inline, on this test's own thread**, so the
//!   thread-scoped metrics recorder sees `yadgar_audit_auth_refused_total`.
//!   Each case states both what `DbStub` received and what the counter says,
//!   and the transient and refused cases share one harness, so the refused
//!   case's 1 proves the capture works where the transient case's 0 is read.
//! - **Over a REAL broker** (`broker::Broker`: TLS, verify, AU3's accounts):
//!   the reply comes only after audit-db answers, no reply comes on
//!   `UNAVAILABLE`, and two replicas in queue group `audit` share 20 requests
//!   with no duplicate.

mod broker;
mod stub;

use std::time::Duration;

use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use prost::Message;
use stub::{event, DbStub, Script, CEILING};
use tonic::Code;
use yadgar_audit::consume::{Answer, Recorder, REFUSED};
use yadgar_audit::nats::{QUEUE_GROUP, SUBJECT};
use yadgar_audit::pb::yadgar::audit::v1::{AuthEvent, RecordAuthEventResponse};

const ADDR: &str = "198.51.100.7";

fn refused(snapshotter: &Snapshotter) -> u64 {
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .find(|(key, ..)| key.key().name() == REFUSED)
        .map_or(0, |(.., value)| match value {
            DebugValue::Counter(n) => n,
            other => panic!("{REFUSED} is not a counter: {other:?}"),
        })
}

/// Run `handle` once against a stub scripted `script`, inline, and return the
/// answer, what the stub saw and the counter.
async fn once(script: Script, payload: Vec<u8>) -> (Answer, DbStub, u64) {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let db = DbStub::new(script);
    let consumer = Recorder::new(db.channel().await, CEILING);
    let answer = consumer.handle(&payload).await;
    (answer, db, refused(&snapshotter))
}

fn reply_id(answer: &Answer) -> String {
    match answer {
        Answer::Reply(body) => {
            RecordAuthEventResponse::decode(body.as_slice())
                .expect("the reply decodes")
                .id
        }
        other => panic!("expected a reply, got {other:?}"),
    }
}

/// Named tests a and b, the audit hop: the event reaches audit-db unchanged,
/// the address as `Some("198.51.100.7")` and an absent one as `None`, never
/// `Some("")`; each reply carries that event's id.
#[tokio::test]
async fn named_tests_a_and_b_pass_the_event_on_unchanged() {
    for sent in [event(1, Some(ADDR)), event(2, None)] {
        let (answer, db, counter) = once(Script::Ok, sent.encode_to_vec()).await;
        let records = db.records();
        assert_eq!(records.len(), 1, "one RecordAuthEvent per event");
        let got = records[0].event.clone().expect("the event");
        assert_eq!(got, sent, "the event is passed on unchanged");
        assert_ne!(got.source_addr.as_deref(), Some(""), "never Some(\"\")");
        assert_eq!(reply_id(&answer), sent.id);
        assert_eq!(counter, 0);
    }
    let (_, db, _) = once(Script::Ok, event(3, Some(ADDR)).encode_to_vec()).await;
    assert_eq!(
        db.records()[0]
            .event
            .as_ref()
            .unwrap()
            .source_addr
            .as_deref(),
        Some(ADDR)
    );
}

/// `UNAVAILABLE` is transient: no reply, not counted. `FAILED_PRECONDITION`
/// and `INVALID_ARGUMENT` are refusals: no reply, counted once. In every case
/// audit-db is called exactly ONCE: nothing is retried in process.
#[tokio::test]
async fn a_store_failure_is_never_acknowledged_and_only_a_refusal_counts() {
    let cases = [
        (Code::Unavailable, Answer::Transient(Code::Unavailable), 0),
        (
            Code::DeadlineExceeded,
            Answer::Transient(Code::DeadlineExceeded),
            0,
        ),
        (
            Code::FailedPrecondition,
            Answer::Refused("failed_precondition"),
            1,
        ),
        (
            Code::InvalidArgument,
            Answer::Refused("invalid_argument"),
            1,
        ),
    ];
    for (code, expected, count) in cases {
        let (answer, db, counter) =
            once(Script::Code(code), event(4, Some(ADDR)).encode_to_vec()).await;
        assert_eq!(answer, expected, "{code:?}");
        assert_eq!(db.records().len(), 1, "{code:?}: one call, no retry");
        assert_eq!(counter, count, "{code:?}");
    }
}

/// A payload that does not decode: no reply, no audit-db call, counted once.
#[tokio::test]
async fn a_payload_that_does_not_decode_is_refused_before_audit_db() {
    let garbage = vec![0xff, 0xff, 0xff, 0x0f];
    assert!(AuthEvent::decode(garbage.as_slice()).is_err());
    let (answer, db, counter) = once(Script::Ok, garbage).await;
    assert_eq!(answer, Answer::Refused("decode"));
    assert!(db.seen().is_empty(), "audit-db receives nothing");
    assert_eq!(counter, 1);
}

/// Start one `audit` consumer on the real broker, recording through `db`.
async fn consumer(broker: &broker::Broker, db: &DbStub) {
    let hop = broker.audit_hop();
    let recorder = Recorder::new(db.channel().await, CEILING);
    tokio::spawn(yadgar_audit::nats::run(hop, recorder));
}

/// Send one request as iam does, until a consumer has subscribed.
async fn request(
    iam: &async_nats::Client,
    payload: Vec<u8>,
    timeout: Duration,
) -> Result<async_nats::Message, async_nats::RequestError> {
    let request = async_nats::Request::new()
        .payload(payload.into())
        .timeout(Some(timeout));
    iam.send_request(SUBJECT, request).await
}

/// Wait until a consumer answers: a request with no responder fails at once
/// (`NoResponders`), so retry until the subscription is live.
async fn first_reply(iam: &async_nats::Client, payload: Vec<u8>) -> async_nats::Message {
    for _ in 0..100 {
        match request(iam, payload.clone(), Duration::from_secs(5)).await {
            Ok(reply) => return reply,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    panic!("no consumer answered within 10 s");
}

/// Over the wire, with AU3's accounts: the reply decodes to the event's id,
/// and reaches iam's `_INBOX_iam` inbox only through `allow_responses`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_event_is_acknowledged_over_the_broker() {
    let broker = broker::Broker::start();
    let db = DbStub::new(Script::Ok);
    consumer(&broker, &db).await;
    let iam = broker.iam().await;
    let sent = event(5, Some(ADDR));
    let reply = first_reply(&iam, sent.encode_to_vec()).await;
    let response = RecordAuthEventResponse::decode(reply.payload.as_ref()).unwrap();
    assert_eq!(response.id, sent.id);
    assert_eq!(db.records()[0].event.as_ref(), Some(&sent));
}

/// Wait until a consumer is subscribed, without reaching audit-db: an
/// undecodable probe is refused before the store, so a live subscription
/// answers it with silence (`TimedOut`) where no subscription answers
/// `NoResponders` at once.
async fn subscribed(iam: &async_nats::Client) {
    for _ in 0..100 {
        match request(iam, vec![0xff, 0xff], Duration::from_millis(300)).await {
            Err(e) if e.kind() == async_nats::RequestErrorKind::TimedOut => return,
            _ => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    panic!("no consumer subscribed within 40 s");
}

/// Wait until the stub holds at least one `RecordAuthEvent`.
async fn reached(db: &DbStub) {
    for _ in 0..200 {
        if !db.records().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("audit-db was never reached");
}

/// THE ACK ORDER. While audit-db holds its answer, no reply reaches iam; the
/// reply comes only after audit-db answers OK.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reply_comes_only_after_audit_db_answers() {
    let broker = broker::Broker::start();
    let db = DbStub::new(Script::Held(Box::new(Script::Ok)));
    consumer(&broker, &db).await;
    let iam = broker.iam().await;
    subscribed(&iam).await;
    assert!(db.seen().is_empty(), "the probe never reached audit-db");
    let sent = event(7, Some(ADDR));
    let pending = tokio::spawn({
        let iam = iam.clone();
        let payload = sent.encode_to_vec();
        async move { request(&iam, payload, Duration::from_secs(20)).await }
    });
    reached(&db).await;
    assert_eq!(db.records().len(), 1, "audit-db has the event");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !pending.is_finished(),
        "a reply arrived while audit-db had not answered"
    );
    db.release();
    let reply = pending
        .await
        .unwrap()
        .expect("the reply after audit-db answered");
    let response = RecordAuthEventResponse::decode(reply.payload.as_ref()).unwrap();
    assert_eq!(response.id, sent.id);
}

/// `UNAVAILABLE` and `FAILED_PRECONDITION` over the wire: audit-db answered,
/// and still no reply: the requester times out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_reply_reaches_iam_when_audit_db_does_not_store() {
    for code in [Code::Unavailable, Code::FailedPrecondition] {
        let broker = broker::Broker::start();
        let db = DbStub::new(Script::Code(code));
        consumer(&broker, &db).await;
        let iam = broker.iam().await;
        subscribed(&iam).await;
        let outcome = request(&iam, event(9, None).encode_to_vec(), Duration::from_secs(3)).await;
        assert_eq!(db.records().len(), 1, "{code:?}: audit-db answered once");
        let error = outcome.expect_err("no reply");
        assert_eq!(
            error.kind(),
            async_nats::RequestErrorKind::TimedOut,
            "{code:?}"
        );
    }
}

/// Two replicas in queue group `audit`, 20 requests: exactly 20
/// `RecordAuthEvent` calls in total, none twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_replicas_in_the_queue_group_share_the_requests() {
    assert_eq!(QUEUE_GROUP, "audit");
    let broker = broker::Broker::start();
    let db = DbStub::new(Script::Ok);
    consumer(&broker, &db).await;
    consumer(&broker, &db).await;
    let iam = broker.iam().await;
    first_reply(&iam, event(100, None).encode_to_vec()).await;
    // Give the second replica time to subscribe too.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = db.records().len();
    for n in 0..20 {
        request(
            &iam,
            event(200 + n, None).encode_to_vec(),
            Duration::from_secs(10),
        )
        .await
        .expect("each request is answered");
    }
    let records = db.records();
    assert_eq!(records.len() - before, 20, "exactly 20 calls in total");
    let mut ids: Vec<_> = records[before..]
        .iter()
        .map(|r| r.event.as_ref().unwrap().id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 20, "no request reached audit-db twice");
}
