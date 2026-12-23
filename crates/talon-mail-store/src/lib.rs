//! talon-mail-store: the append-only mail record over iotadb.
//!
//! The entities of the design's record shape as typed rows, the event log as
//! the write-ahead, the tenant-indexed projection, and the blob face for the
//! raw report. Every read takes a [`TenantScope`]; there is no unscoped read.

#![forbid(unsafe_code)]

mod entities;
mod scope;
mod store;

pub use entities::{
    Action, Decision, DnsProvider, Domain, Finding, FindingStatus, Observation, PolicyKind,
    PolicyRecord, Report, ReportKind, ReportRow, RowMeta, Selector, SenderKind, SenderSource,
    Tenant, TenantKind,
};
pub use scope::TenantScope;
pub use store::{Record, Result, Row, SchemaRecord, Store, StoreError, SCHEMA_VERSION};
