//! The caller gate (plan stage AU6, criterion 7; "Who can write a row"; docs
//! #294: AU6 admits `gateway-caller`).
//!
//! Every `AuditService` call reads the caller's common name off the client
//! leaf the listener verified, through
//! `yadgar_lifecycle::serve_tls::caller_common_name`, and answers
//! `PERMISSION_DENIED` unless it is `gateway-caller`. The gate runs before
//! the bounds and before audit-db: the recording `DbStub` behind the service
//! shows no call for any refused caller.
//!
//! Three shapes of "not the gateway" are refused: a verifying leaf with any
//! other name (every estate leaf, the bare `gateway` and a case variant); a
//! TLS connection that presents no leaf; a cleartext connection.

mod mtls;
mod stub;

use mtls::{dial, every_rpc, serve_cleartext, serve_tls, Pki};
use stub::{DbStub, Script};
use tonic::Code;
use yadgar_audit::service::CALLER;

#[test]
fn the_admitted_caller_is_named_gateway_caller() {
    assert_eq!(CALLER, "gateway-caller");
}

#[tokio::test]
async fn gateway_caller_passes_the_gate_and_reaches_audit_db() {
    let pki = Pki::new();
    let db = DbStub::new(Script::Ok);
    let (port, _files) = serve_tls("admitted", &pki, "required", &db).await;
    let ch = dial(port, &pki, Some(pki.client(CALLER))).await;
    let answers = every_rpc(&ch).await;
    assert_eq!(answers.len(), 1, "AuditService declares one RPC");
    for (method, code, message) in answers {
        assert_eq!(code, Code::Ok, "{method}: {message}");
    }
    assert_eq!(db.seen().len(), 1, "the admitted call reached audit-db");
}

fn assert_denied(who: &str, answers: Vec<(&'static str, Code, String)>, db: &DbStub) {
    assert_eq!(answers.len(), 1, "AuditService declares one RPC");
    for (method, code, message) in answers {
        assert_eq!(code, Code::PermissionDenied, "{who} on {method}: {message}");
        assert!(
            message.contains("gateway-caller"),
            "{who} on {method}: the refusal names the leaf it admits: {message}"
        );
    }
    assert!(
        db.seen().is_empty(),
        "{who}: a refused call reached audit-db"
    );
}

#[tokio::test]
async fn every_other_verifying_leaf_is_refused_before_audit_db() {
    let pki = Pki::new();
    let db = DbStub::new(Script::Ok);
    let (port, _files) = serve_tls("other-leaf", &pki, "required", &db).await;
    for name in [
        "audit-caller",
        "iam-caller",
        "task-caller",
        "project-caller",
        "seeder-caller",
        "tag-caller",
        "memory-caller",
        "gateway",
        "audit",
        "Gateway-caller",
    ] {
        let ch = dial(port, &pki, Some(pki.client(name))).await;
        let answers = every_rpc(&ch).await;
        for (method, _, message) in &answers {
            assert!(
                message.contains(&format!("{name:?}")),
                "{name} on {method}: the refusal names the leaf it got: {message}"
            );
        }
        assert_denied(name, answers, &db);
    }
}

#[tokio::test]
async fn a_tls_connection_with_no_client_leaf_is_refused() {
    let pki = Pki::new();
    let db = DbStub::new(Script::Ok);
    let (port, _files) = serve_tls("no-leaf", &pki, "optional", &db).await;
    let ch = dial(port, &pki, None).await;
    assert_denied("no leaf", every_rpc(&ch).await, &db);
}

#[tokio::test]
async fn a_cleartext_connection_is_refused() {
    let db = DbStub::new(Script::Ok);
    let ch = serve_cleartext(&db).await;
    assert_denied("cleartext", every_rpc(&ch).await, &db);
}
