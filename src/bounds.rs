//! The bounds `ListAuthEvents` checks before it calls audit-db (plan, "Request
//! bounds" and "Behaviour (`audit-db`)").
//!
//! The same rules audit-db applies, checked here FIRST so a request that can
//! only be refused never costs a call: `page_size` 0 to 500, `source_addr` an
//! IPv4 or IPv6 address in display form (so never `""`), a user id of 1 to 160
//! bytes, an outcome of `SUCCESS` or `FAILURE`, and `since` not after
//! `until`. audit-db keeps its own checks; this tier does not replace them.

use std::net::IpAddr;

use prost_types::Timestamp;
use tonic::Status;

use crate::pb::yadgar::audit::v1::AuthOutcome;
use crate::pb::yadgar::auditapi::v1::ListAuthEventsRequest;

/// The largest page a caller may ask for. 0 means audit-db's default (100).
pub const MAX_PAGE_SIZE: u32 = 500; // ADR-0569-EXCEPTION(CB): the plan's contract constant, as audit-db's.

/// The longest user id, in bytes.
pub const MAX_USER_BYTES: usize = 160; // ADR-0569-EXCEPTION(CB): the plan's field bound, as audit-db's.

fn invalid(message: String) -> Status {
    Status::invalid_argument(message)
}

/// Refuse a `ListAuthEvents` that audit-db could only refuse.
pub fn list(request: &ListAuthEventsRequest) -> Result<(), Status> {
    if request.page_size > MAX_PAGE_SIZE {
        return Err(invalid(format!(
            "page_size must be 0 (meaning 100) to {MAX_PAGE_SIZE}"
        )));
    }
    if let Some(addr) = &request.source_addr {
        source_addr(addr)?;
    }
    if let Some(user) = &request.self_asserted_user_id {
        if !(1..=MAX_USER_BYTES).contains(&user.len()) {
            return Err(invalid(format!(
                "self_asserted_user_id must be 1 to {MAX_USER_BYTES} bytes"
            )));
        }
    }
    if let Some(outcome) = request.outcome {
        if !matches!(
            AuthOutcome::try_from(outcome),
            Ok(AuthOutcome::Success | AuthOutcome::Failure)
        ) {
            return Err(invalid("outcome must be SUCCESS or FAILURE".to_string()));
        }
    }
    window(request.since.as_ref(), request.until.as_ref())
}

/// An address in Rust `IpAddr` display form: parsing and rendering it again
/// gives the same text. `""` does not parse.
fn source_addr(addr: &str) -> Result<(), Status> {
    match addr.parse::<IpAddr>() {
        Ok(ip) if ip.to_string() == addr => Ok(()),
        _ => Err(invalid(
            "source_addr must be an IPv4 or IPv6 address in display form (lower-case, \
             shortest), never empty"
                .to_string(),
        )),
    }
}

/// `since` (inclusive) must not be after `until` (exclusive).
fn window(since: Option<&Timestamp>, until: Option<&Timestamp>) -> Result<(), Status> {
    if let (Some(since), Some(until)) = (since, until) {
        if (since.seconds, since.nanos) > (until.seconds, until.nanos) {
            return Err(invalid("since must not be after until".to_string()));
        }
    }
    Ok(())
}
