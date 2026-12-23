//! The entities of the record shape, as typed rows.
//!
//! Every row carries [`RowMeta`] - `tenant_id`, `observed_at`, `source` and a
//! content hash - and nothing is updated in place: a new observation at a
//! later timestamp supersedes the row with the same id, and the previous one
//! stays in the event log.

use serde::{Deserialize, Serialize};

/// Which read produced a row: a checker, a mailbox, a DNS resolver, an operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowMeta {
    /// The tenant this row belongs to. Always present.
    pub tenant_id: String,
    /// Unix seconds when the row was observed.
    pub observed_at: i64,
    /// Which read produced it (`dns`, `report-mailbox`, `api`, ...).
    pub source: String,
    /// SHA-256 of the row's other fields, hex. Set by [`crate::Store`] on write.
    pub content_hash: String,
}

impl RowMeta {
    /// A row's provenance, before the content hash is computed.
    pub fn new(tenant_id: impl Into<String>, observed_at: i64, source: impl Into<String>) -> Self {
        RowMeta {
            tenant_id: tenant_id.into(),
            observed_at,
            source: source.into(),
            content_hash: String::new(),
        }
    }
}

/// The three kinds of tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantKind {
    /// The operator's own estate.
    Owner,
    /// A partner that manages clients.
    Msp,
    /// One end customer.
    Client,
}

/// How a domain's DNS is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProvider {
    /// A zone this deployment can write.
    Managed,
    /// A zone held elsewhere: an exported record set and a verification scan.
    External,
}

/// One tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    /// The tenant id.
    pub id: String,
    /// Provenance (its own id as `tenant_id`).
    pub meta: RowMeta,
    /// Display name.
    pub name: String,
    /// Owner, MSP or client.
    pub kind: TenantKind,
    /// The one parent edge: an MSP or the owner.
    pub parent_id: Option<String>,
    /// Names of the secret slots this tenant's zone access lives in.
    pub zone_slots: Vec<String>,
    /// Unix seconds.
    pub created_at: i64,
}

/// One domain, owned by exactly one tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
    /// `tenant_id/name`, the stable id.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain name, ascii.
    pub name: String,
    /// The zone this deployment writes, when managed.
    pub zone_id: Option<String>,
    /// Managed or external.
    pub dns_provider: DnsProvider,
    /// The MTA host the MX points at, when known.
    pub mta_host: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
}

/// A DKIM selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selector {
    /// `domain/name`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain that owns it.
    pub domain: String,
    /// The selector name.
    pub name: String,
    /// `rsa` or `ed25519`.
    pub key_kind: String,
    /// Key size in bits.
    pub key_bits: u32,
    /// The DNS value (the public key), never the private key.
    pub public_key: String,
    /// The slot name the private key lives in, never the key.
    pub private_key_ref: Option<String>,
    /// Unix seconds the selector became active.
    pub active_from: i64,
}

/// The authentication record families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    /// SPF.
    Spf,
    /// DMARC.
    Dmarc,
    /// MTA-STS.
    Mtasts,
    /// TLS-RPT.
    Tlsrpt,
    /// BIMI.
    Bimi,
}

/// One observed authentication record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    /// `domain/kind/observed_at`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain the record is published for.
    pub domain: String,
    /// Which family.
    pub kind: PolicyKind,
    /// The record text as read.
    pub raw: String,
    /// The parsed form.
    pub parsed: serde_json::Value,
    /// Which resolver read it.
    pub resolver: String,
    /// The TTL the answer carried.
    pub ttl: u32,
}

/// The report kinds the ingester reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    /// DMARC aggregate XML.
    Aggregate,
    /// DMARC failure report.
    Failure,
    /// TLS-RPT JSON.
    Tlsrpt,
}

/// One ingested report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// `tenant_id/report_id/content_hash`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain the report is about.
    pub domain: String,
    /// Which kind.
    pub kind: ReportKind,
    /// The reporting organisation.
    pub org_name: String,
    /// The report's own id.
    pub report_id: String,
    /// The reporting window start, unix seconds.
    pub date_begin: i64,
    /// The reporting window end, unix seconds.
    pub date_end: i64,
    /// When the mailbox delivered it.
    pub received_at: i64,
    /// The blob name of the raw report.
    pub raw_ref: String,
}

/// One row of a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRow {
    /// `<report stored id>/index`: the report's stored id and the row's position in it.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The report this row came in.
    pub report_id: String,
    /// The sending IP.
    pub source_ip: String,
    /// The PTR name, when the resolver answered.
    pub source_host: Option<String>,
    /// Message count.
    pub count: u64,
    /// The SPF result.
    pub spf_result: String,
    /// The DKIM result.
    pub dkim_result: String,
    /// The disposition applied.
    pub disposition: String,
    /// The header From domain.
    pub header_from: String,
    /// The envelope From, when present.
    pub envelope_from: Option<String>,
    /// The DKIM signing domain.
    pub dkim_domain: Option<String>,
    /// The selector.
    pub selector: Option<String>,
}

/// How a sender source is classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderKind {
    /// Sending as the domain without authorisation.
    Forgery,
    /// A legitimate forwarder.
    Forwarder,
    /// The domain's own sender, misconfigured.
    Misconfigured,
    /// An authorised sender.
    Authorized,
}

/// One sender identity seen for a domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderSource {
    /// `domain/identity`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain it sends as.
    pub domain: String,
    /// An IP or a host.
    pub identity: String,
    /// The classification.
    pub kind: SenderKind,
    /// Unix seconds.
    pub first_seen: i64,
    /// Unix seconds.
    pub last_seen: i64,
    /// Who or what set the verdict.
    pub verdict_by: String,
}

/// One raw observation, kept so a claim always has its output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// `domain/kind/content_hash`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain observed.
    pub domain: String,
    /// What was observed (`security-contact`, `ptr`, `asn`, ...).
    pub kind: String,
    /// The observed value.
    pub value: String,
    /// Which resolver answered.
    pub resolver: String,
}

/// The finding lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Newly seen.
    Open,
    /// Acknowledged by an operator.
    Acknowledged,
    /// Resolved.
    Resolved,
    /// Accepted as a known state.
    Accepted,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// `tenant_id/domain/rule_id`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain it is about.
    pub domain: String,
    /// The stable code.
    pub rule_id: String,
    /// `error`, `warn` or `info`.
    pub severity: String,
    /// One line.
    pub title: String,
    /// A blob name or event reference for the evidence.
    pub evidence_ref: String,
    /// Unix seconds.
    pub first_seen: i64,
    /// Unix seconds.
    pub last_seen: i64,
    /// Where it is in its lifecycle.
    pub status: FindingStatus,
}

/// The enforcement action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Monitor only.
    None,
    /// `p=quarantine`.
    Quarantine,
    /// `p=reject`.
    Reject,
}

/// One enforcement decision and its receipt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    /// `tenant_id/domain/decided_at`.
    pub id: String,
    /// Provenance.
    pub meta: RowMeta,
    /// The domain.
    pub domain: String,
    /// What was decided.
    pub action: Action,
    /// The window measured.
    pub window_days: u32,
    /// The pass rate that gated it.
    pub pass_rate: Option<f64>,
    /// The policy record it was taken against.
    pub policy_ref: String,
    /// The receipt of the decision.
    pub receipt_ref: String,
    /// Unix seconds.
    pub decided_at: i64,
}
