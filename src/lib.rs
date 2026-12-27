//! `audit` — the audit module's logic service.
//!
//! **It holds no store, and that absence is the design (D4).** There is no sqlx
//! and no `yadgar-store` in this crate's dependency tree: a logic service reaches
//! its data only over the `-db` API, which is what makes the twin a connection
//! concentrator rather than merely a boundary. N replicas of this service with
//! embedded pools would multiply connections against an engine with hard limits.

#![forbid(unsafe_code)]

pub mod bounds;
pub mod consume;
pub mod nats;
pub mod rotate;
pub mod serve;
pub mod service;
pub mod upstream;

/// The generated contract (D16): `yadgar.audit.v1` for `AuthEvent` and the
/// `AuditDbService` client, `yadgar.auditapi.v1` for the `AuditService` this
/// service serves. Vendored at the tag in `PROTO_VERSION` (D70).
pub mod pb {
    pub mod yadgar {
        pub mod common {
            pub mod v1 {
                tonic::include_proto!("yadgar.common.v1");
            }
        }
        pub mod audit {
            pub mod v1 {
                tonic::include_proto!("yadgar.audit.v1");
            }
        }
        pub mod auditapi {
            pub mod v1 {
                tonic::include_proto!("yadgar.auditapi.v1");
            }
        }
    }
}
