//! The append-only record over iotadb.
//!
//! One [`Store`] holds every entity table. A write goes to iotadb's event log
//! first - the write-ahead, fsynced before it returns - and only then into the
//! in-memory projection, so a reopen replays the log into exactly the rows the
//! caller was told were durable. The raw report bytes are iotadb's blob face,
//! content-addressed, and the projection is a set of iotadb tables keyed by
//! row id and indexed by tenant.
//!
//! Every read takes a [`TenantScope`], and the read goes through the tenant
//! index: the query carries the tenant filter. There is no read method without
//! a scope, and the tables are private, so an unscoped read does not compile.

use std::collections::BTreeSet;
use std::path::Path;

use iotadb::blob::{BlobStore, ChunkParams};
use iotadb::event_log::{EventLog, NewEvent};
use iotadb::Store as Table;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::entities::*;
use crate::scope::TenantScope;

/// The schema version this build writes and reads.
///
/// A record written by another version is refused at open: an older file needs
/// its migration, a newer one needs a newer build.
pub const SCHEMA_VERSION: u32 = 1;

/// The schema marker: the version and when it was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaRecord {
    /// The version.
    pub version: u32,
    /// Unix seconds.
    pub written_at: i64,
}

/// Anything the store can fail with.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The event log or the blob store failed.
    #[error("record io: {0}")]
    Io(#[from] std::io::Error),
    /// A row did not serialize.
    #[error("record encoding: {0}")]
    Encoding(#[from] serde_json::Error),
    /// The blob face refused.
    #[error("report blob: {0}")]
    Blob(String),
    /// The named row or blob is not in the scope.
    #[error("not found in this tenant scope")]
    NotFound,
    /// The record was written by another schema version.
    #[error("record schema version {found} != this build's {expected}")]
    Schema {
        /// The version on disk.
        found: u32,
        /// The version this build writes.
        expected: u32,
    },
}

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, StoreError>;

fn blob_error(err: iotadb::blob::BlobError) -> StoreError {
    StoreError::Blob(err.to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A typed row.
pub trait Row: Clone + Serialize + DeserializeOwned + Send + 'static {
    /// The entity name, also the event-log stream.
    const ENTITY: &'static str;
    /// The row id.
    fn id(&self) -> &str;
    /// The owning tenant.
    fn tenant_id(&self) -> &str;
    /// The observation time.
    fn observed_at(&self) -> i64;
    /// The content hash.
    fn content_hash(&self) -> &str;
    /// Replace the content hash.
    fn set_content_hash(&mut self, hash: String);
    /// Wrap this row in the record enum.
    fn into_record(self) -> Record;
}

macro_rules! entity {
    ($name:ident, $entity:literal, $variant:ident) => {
        impl Row for $name {
            const ENTITY: &'static str = $entity;
            fn id(&self) -> &str {
                &self.id
            }
            fn tenant_id(&self) -> &str {
                &self.meta.tenant_id
            }
            fn observed_at(&self) -> i64 {
                self.meta.observed_at
            }
            fn content_hash(&self) -> &str {
                &self.meta.content_hash
            }
            fn set_content_hash(&mut self, hash: String) {
                self.meta.content_hash = hash;
            }
            fn into_record(self) -> Record {
                Record::$variant(self)
            }
        }
    };
}

entity!(Tenant, "tenant", Tenant);
entity!(Domain, "domain", Domain);
entity!(Selector, "selector", Selector);
entity!(PolicyRecord, "policy-record", PolicyRecord);
entity!(Report, "report", Report);
entity!(ReportRow, "report-row", ReportRow);
entity!(SenderSource, "sender-source", SenderSource);
entity!(Observation, "observation", Observation);
entity!(Finding, "finding", Finding);
entity!(Decision, "decision", Decision);

/// One durable record event, tagged by entity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "entity", content = "row", rename_all = "snake_case")]
pub enum Record {
    /// A tenant.
    Tenant(Tenant),
    /// A domain.
    Domain(Domain),
    /// A selector.
    Selector(Selector),
    /// A policy record.
    PolicyRecord(PolicyRecord),
    /// A report.
    Report(Report),
    /// A report row.
    ReportRow(ReportRow),
    /// A sender source.
    SenderSource(SenderSource),
    /// An observation.
    Observation(Observation),
    /// A finding.
    Finding(Finding),
    /// A decision.
    Decision(Decision),
}

impl Record {
    fn stream(&self) -> &'static str {
        match self {
            Record::Tenant(_) => "tenant",
            Record::Domain(_) => "domain",
            Record::Selector(_) => "selector",
            Record::PolicyRecord(_) => "policy-record",
            Record::Report(_) => "report",
            Record::ReportRow(_) => "report-row",
            Record::SenderSource(_) => "sender-source",
            Record::Observation(_) => "observation",
            Record::Finding(_) => "finding",
            Record::Decision(_) => "decision",
        }
    }

    fn event_id(&self) -> String {
        fn one<T: Row>(row: &T) -> String {
            format!("{}@{}#{}", row.id(), row.observed_at(), row.content_hash())
        }
        match self {
            Record::Tenant(r) => one(r),
            Record::Domain(r) => one(r),
            Record::Selector(r) => one(r),
            Record::PolicyRecord(r) => one(r),
            Record::Report(r) => one(r),
            Record::ReportRow(r) => one(r),
            Record::SenderSource(r) => one(r),
            Record::Observation(r) => one(r),
            Record::Finding(r) => one(r),
            Record::Decision(r) => one(r),
        }
    }
}

/// The ids of one tenant's rows in one entity table.
type TenantIndex = BTreeSet<String>;

/// One entity table: the rows and the tenant index the scoped reads use.
struct EntityTable<T> {
    rows: Table<String, T>,
    by_tenant: Table<String, TenantIndex>,
}

impl<T: Row> Default for EntityTable<T> {
    fn default() -> Self {
        EntityTable {
            rows: Table::new(),
            by_tenant: Table::new(),
        }
    }
}

impl<T: Row> EntityTable<T> {
    /// Insert, superseding only when the new observation is newer.
    fn put(&mut self, row: T) {
        let id = row.id().to_string();
        let tenant = row.tenant_id().to_string();
        if let Some(old) = self.rows.get(&id) {
            if old.observed_at() >= row.observed_at() {
                return;
            }
        }
        let mut ids = self.by_tenant.get(&tenant).cloned().unwrap_or_default();
        ids.insert(id.clone());
        self.by_tenant.put(tenant, ids);
        self.rows.put(id, row);
    }

    /// Every row the scope may read. The tenant filter is the loop bound: only
    /// the scope's tenants are looked up, never the whole table.
    fn scoped(&self, scope: &TenantScope) -> Vec<T> {
        let mut out = Vec::new();
        for tenant in scope.tenants() {
            if let Some(ids) = self.by_tenant.get(&tenant.to_string()) {
                for id in ids {
                    if let Some(row) = self.rows.get(id) {
                        out.push(row.clone());
                    }
                }
            }
        }
        out.sort_by(|a, b| a.id().cmp(b.id()));
        out
    }

    /// One row by id, only when the scope may read its tenant.
    fn scoped_get(&self, scope: &TenantScope, id: &str) -> Option<T> {
        self.rows
            .get(&id.to_string())
            .filter(|row| scope.allows(row.tenant_id()))
            .cloned()
    }

    fn all(&self) -> Vec<T> {
        self.rows.iter().map(|(_, row)| row.clone()).collect()
    }
}

#[derive(Default)]
struct Tables {
    tenants: EntityTable<Tenant>,
    domains: EntityTable<Domain>,
    selectors: EntityTable<Selector>,
    policy_records: EntityTable<PolicyRecord>,
    reports: EntityTable<Report>,
    report_rows: EntityTable<ReportRow>,
    sender_sources: EntityTable<SenderSource>,
    observations: EntityTable<Observation>,
    findings: EntityTable<Finding>,
    decisions: EntityTable<Decision>,
}

/// The record.
///
/// ```compile_fail
/// use talon_mail_store::Store;
/// fn unscoped_read(store: &Store) {
///     // No scope: no method. This does not compile.
///     let _ = store.domains();
/// }
/// ```
pub struct Store {
    dir: std::path::PathBuf,
    log: EventLog,
    blobs: BlobStore,
    tables: Tables,
    schema: SchemaRecord,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("dir", &self.dir)
            .field("schema", &self.schema)
            .field("head", &self.log.head())
            .finish()
    }
}

impl Store {
    /// Open (or create) the record under `dir`, replaying the event log into
    /// the projection and checking the schema version.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let log = EventLog::open(&dir.join("events.log"))?;
        let blobs = BlobStore::open(
            dir,
            ChunkParams::parse("1024,8192,65536").map_err(blob_error)?,
        )
        .map_err(blob_error)?;
        let mut store = Store {
            dir: dir.to_path_buf(),
            log,
            blobs,
            tables: Tables::default(),
            schema: SchemaRecord {
                version: 0,
                written_at: 0,
            },
        };
        store.replay()?;
        if store.schema.version == 0 {
            store.append_schema()?;
        } else if store.schema.version != SCHEMA_VERSION {
            return Err(StoreError::Schema {
                found: store.schema.version,
                expected: SCHEMA_VERSION,
            });
        }
        Ok(store)
    }

    /// The directory the record lives in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The schema marker in force.
    pub fn schema(&self) -> SchemaRecord {
        self.schema
    }

    /// The highest event revision written.
    pub fn head(&self) -> u64 {
        self.log.head()
    }

    fn replay(&mut self) -> Result<()> {
        let mut since = 0;
        loop {
            let events = self.log.read(since, None, 1000)?;
            if events.is_empty() {
                break;
            }
            for event in &events {
                since = event.rev;
                if event.stream == "schema" {
                    let schema: SchemaRecord = serde_json::from_slice(&event.data)?;
                    if schema.version >= self.schema.version {
                        self.schema = schema;
                    }
                    continue;
                }
                let record: Record = serde_json::from_slice(&event.data)?;
                self.apply(record);
            }
        }
        Ok(())
    }

    fn append_schema(&mut self) -> Result<()> {
        let written_at = now();
        let schema = SchemaRecord {
            version: SCHEMA_VERSION,
            written_at,
        };
        let data = serde_json::to_vec(&schema)?;
        self.log.append(vec![NewEvent {
            stream: "schema".into(),
            id: format!("schema@{}", schema.version),
            data,
        }])?;
        self.schema = schema;
        Ok(())
    }

    fn append(&mut self, record: Record) -> Result<()> {
        let stream = record.stream().to_string();
        let id = record.event_id();
        let data = serde_json::to_vec(&record)?;
        self.log.append(vec![NewEvent { stream, id, data }])?;
        self.apply(record);
        Ok(())
    }

    fn apply(&mut self, record: Record) {
        match record {
            Record::Tenant(row) => self.tables.tenants.put(row),
            Record::Domain(row) => self.tables.domains.put(row),
            Record::Selector(row) => self.tables.selectors.put(row),
            Record::PolicyRecord(row) => self.tables.policy_records.put(row),
            Record::Report(row) => self.tables.reports.put(row),
            Record::ReportRow(row) => self.tables.report_rows.put(row),
            Record::SenderSource(row) => self.tables.sender_sources.put(row),
            Record::Observation(row) => self.tables.observations.put(row),
            Record::Finding(row) => self.tables.findings.put(row),
            Record::Decision(row) => self.tables.decisions.put(row),
        }
    }

    /// Write one row: seal its content hash, append it to the event log, then
    /// project it. The append is durable before the projection changes.
    pub fn put<T: Row>(&mut self, mut row: T) -> Result<()> {
        row.set_content_hash(String::new());
        let bytes = serde_json::to_vec(&row)?;
        row.set_content_hash(sha256_hex(&bytes));
        self.append(row.into_record())
    }

    /// Re-seal and write a batch in one event-log append.
    pub fn put_many<T: Row>(&mut self, rows: impl IntoIterator<Item = T>) -> Result<()> {
        let mut events = Vec::new();
        let mut records = Vec::new();
        for mut row in rows {
            row.set_content_hash(String::new());
            let bytes = serde_json::to_vec(&row)?;
            row.set_content_hash(sha256_hex(&bytes));
            let record = row.into_record();
            events.push(NewEvent {
                stream: record.stream().to_string(),
                id: record.event_id(),
                data: serde_json::to_vec(&record)?,
            });
            records.push(record);
        }
        if events.is_empty() {
            return Ok(());
        }
        self.log.append(events)?;
        for record in records {
            self.apply(record);
        }
        Ok(())
    }

    // ── reads: every one takes a scope ──────────────────────────────────────

    /// Tenants the scope may read.
    pub fn tenants(&self, scope: &TenantScope) -> Vec<Tenant> {
        self.tables.tenants.scoped(scope)
    }

    /// The scope of one tenant, resolved inside the store. The only way to
    /// reach the tenant rows is through this, so no caller reads them unscoped.
    pub fn scope_for(&self, tenant_id: &str) -> TenantScope {
        TenantScope::resolve(&self.tables.tenants.all(), tenant_id)
    }

    /// Domains the scope may read.
    pub fn domains(&self, scope: &TenantScope) -> Vec<Domain> {
        self.tables.domains.scoped(scope)
    }

    /// One tenant's domains, or empty when it is outside the scope.
    pub fn domains_of(&self, scope: &TenantScope, tenant_id: &str) -> Vec<Domain> {
        match scope.narrow(tenant_id) {
            Some(narrow) => self.tables.domains.scoped(&narrow),
            None => Vec::new(),
        }
    }

    /// A domain by name inside the scope.
    pub fn domain_by_name(&self, scope: &TenantScope, name: &str) -> Option<Domain> {
        self.tables
            .domains
            .scoped(scope)
            .into_iter()
            .find(|domain| domain.name == name)
    }

    /// A domain by id inside the scope.
    pub fn domain(&self, scope: &TenantScope, id: &str) -> Option<Domain> {
        self.tables.domains.scoped_get(scope, id)
    }

    /// Selectors inside the scope, optionally for one domain.
    pub fn selectors(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<Selector> {
        filter_domain(self.tables.selectors.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    /// Policy records inside the scope, optionally for one domain.
    pub fn policy_records(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<PolicyRecord> {
        filter_domain(self.tables.policy_records.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    /// The last policy record per family for a domain.
    pub fn latest_policy_records(&self, scope: &TenantScope, domain: &str) -> Vec<PolicyRecord> {
        let rows = self.policy_records(scope, Some(domain));
        let mut latest: Vec<PolicyRecord> = Vec::new();
        for row in rows {
            match latest.iter_mut().find(|r| r.kind == row.kind) {
                Some(slot) if slot.meta.observed_at < row.meta.observed_at => *slot = row,
                Some(_) => {}
                None => latest.push(row),
            }
        }
        latest.sort_by_key(|r| format!("{:?}", r.kind));
        latest
    }

    /// Reports inside the scope, optionally for one domain.
    pub fn reports(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<Report> {
        filter_domain(self.tables.reports.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    /// One report by id inside the scope.
    pub fn report(&self, scope: &TenantScope, id: &str) -> Option<Report> {
        self.tables.reports.scoped_get(scope, id)
    }

    /// The rows of one report, or empty when the report is outside the scope.
    pub fn report_rows(&self, scope: &TenantScope, report_id: &str) -> Vec<ReportRow> {
        if self.report(scope, report_id).is_none() {
            return Vec::new();
        }
        self.tables
            .report_rows
            .scoped(scope)
            .into_iter()
            .filter(|row| row.report_id == report_id)
            .collect()
    }

    /// Sender sources inside the scope, optionally for one domain.
    pub fn sender_sources(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<SenderSource> {
        filter_domain(self.tables.sender_sources.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    /// Observations inside the scope, optionally for one domain.
    pub fn observations(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<Observation> {
        filter_domain(self.tables.observations.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    /// Findings inside the scope, optionally for one domain.
    pub fn findings(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<Finding> {
        filter_domain(self.tables.findings.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    /// Decisions inside the scope, optionally for one domain.
    pub fn decisions(&self, scope: &TenantScope, domain: Option<&str>) -> Vec<Decision> {
        filter_domain(self.tables.decisions.scoped(scope), domain, |r| {
            r.domain.as_str()
        })
    }

    // ── the raw report blob face ────────────────────────────────────────────

    /// Store raw report bytes, content-addressed. Returns the blob name.
    pub fn put_report_raw(&mut self, bytes: &[u8]) -> Result<String> {
        let digest = sha256_hex(bytes);
        let name = format!("reports/{digest}");
        if self.blobs.stat(&name).is_ok() {
            return Ok(name);
        }
        let mut upload = self
            .blobs
            .begin_upload(&name, &digest)
            .map_err(blob_error)?;
        upload.write(bytes).map_err(blob_error)?;
        upload.finish().map_err(blob_error)?;
        Ok(name)
    }

    /// Read raw report bytes back by blob name, only when a report in the
    /// scope references that blob.
    pub fn report_raw(&self, scope: &TenantScope, name: &str) -> Result<Vec<u8>> {
        if !self.reports(scope, None).iter().any(|r| r.raw_ref == name) {
            return Err(StoreError::NotFound);
        }
        let info = self.blobs.stat(name).map_err(blob_error)?;
        let mut out = Vec::with_capacity(info.size as usize);
        if info.size > 0 {
            self.blobs
                .read_range(name, 0, info.size - 1, &mut |chunk| {
                    out.extend_from_slice(chunk);
                    Ok(())
                })
                .map_err(blob_error)?;
        }
        Ok(out)
    }
}

fn filter_domain<T>(rows: Vec<T>, domain: Option<&str>, of: impl Fn(&T) -> &str) -> Vec<T> {
    match domain {
        Some(domain) => rows.into_iter().filter(|r| of(r) == domain).collect(),
        None => rows,
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsProvider, FindingStatus, ReportKind, TenantKind};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("talon-mail-store-test-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tenant(id: &str, kind: TenantKind, parent: Option<&str>, at: i64) -> Tenant {
        Tenant {
            id: id.into(),
            meta: RowMeta::new(id, at, "test"),
            name: id.into(),
            kind,
            parent_id: parent.map(str::to_string),
            zone_slots: Vec::new(),
            created_at: at,
        }
    }

    fn domain(tenant: &str, name: &str, at: i64) -> Domain {
        Domain {
            id: format!("{tenant}/{name}"),
            meta: RowMeta::new(tenant, at, "test"),
            name: name.into(),
            zone_id: None,
            dns_provider: DnsProvider::External,
            mta_host: None,
            created_at: at,
        }
    }

    fn report(tenant: &str, domain: &str, report_id: &str, hash: &str, at: i64) -> Report {
        Report {
            id: format!("{tenant}/{report_id}/{hash}"),
            meta: RowMeta::new(tenant, at, "report-mailbox"),
            domain: domain.into(),
            kind: ReportKind::Aggregate,
            org_name: "Example Reports".into(),
            report_id: report_id.into(),
            date_begin: at - 86_400,
            date_end: at,
            received_at: at,
            raw_ref: format!("reports/{hash}"),
        }
    }

    fn finding(tenant: &str, domain: &str, rule: &str, at: i64) -> Finding {
        Finding {
            id: format!("{tenant}/{domain}/{rule}"),
            meta: RowMeta::new(tenant, at, "test"),
            domain: domain.into(),
            rule_id: rule.into(),
            severity: "warn".into(),
            title: rule.into(),
            evidence_ref: "reports/x".into(),
            first_seen: at,
            last_seen: at,
            status: FindingStatus::Open,
        }
    }

    #[test]
    fn schema_version_round_trips() {
        let schema = SchemaRecord {
            version: SCHEMA_VERSION,
            written_at: 1_700_000_000,
        };
        let text = serde_json::to_string(&schema).unwrap();
        let back: SchemaRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(schema, back);
    }

    #[test]
    fn open_writes_the_schema_and_reopen_reads_it() {
        let dir = TempDir::new();
        let store = Store::open(&dir.0).unwrap();
        assert_eq!(store.schema().version, SCHEMA_VERSION);
        let head = store.head();
        assert_eq!(head, 1);
        drop(store);
        let reopened = Store::open(&dir.0).unwrap();
        assert_eq!(reopened.schema().version, SCHEMA_VERSION);
        assert_eq!(reopened.head(), 1, "the schema is written once");
    }

    #[test]
    fn rows_survive_a_reopen() {
        let dir = TempDir::new();
        let scope = TenantScope::tenant("acme");
        {
            let mut store = Store::open(&dir.0).unwrap();
            store
                .put(tenant("acme", TenantKind::Owner, None, 10))
                .unwrap();
            store.put(domain("acme", "example.com", 10)).unwrap();
        }
        let store = Store::open(&dir.0).unwrap();
        assert_eq!(store.domains(&scope).len(), 1);
        assert_eq!(store.domains(&scope)[0].name, "example.com");
    }

    #[test]
    fn a_newer_observation_supersedes_and_an_older_one_does_not() {
        let dir = TempDir::new();
        let scope = TenantScope::tenant("acme");
        let mut store = Store::open(&dir.0).unwrap();
        store.put(domain("acme", "example.com", 10)).unwrap();
        let mut newer = domain("acme", "example.com", 20);
        newer.mta_host = Some("mail.example.com".into());
        store.put(newer).unwrap();
        let mut older = domain("acme", "example.com", 5);
        older.mta_host = Some("stale.example.com".into());
        store.put(older).unwrap();
        let rows = store.domains(&scope);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mta_host.as_deref(), Some("mail.example.com"));
    }

    #[test]
    fn the_isolation_test_both_directions_per_entity() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        for (tenant_id, name) in [("acme", "acme.example"), ("globex", "globex.example")] {
            store
                .put(tenant(tenant_id, TenantKind::Owner, None, 10))
                .unwrap();
            store.put(domain(tenant_id, name, 10)).unwrap();
            store
                .put(Selector {
                    id: format!("{tenant_id}/{name}/s1"),
                    meta: RowMeta::new(tenant_id, 10, "dns"),
                    domain: name.into(),
                    name: "s1".into(),
                    key_kind: "rsa".into(),
                    key_bits: 2048,
                    public_key: "v=DKIM1; k=rsa; p=...".into(),
                    private_key_ref: Some("dkim-key-slot".into()),
                    active_from: 10,
                })
                .unwrap();
            store
                .put(PolicyRecord {
                    id: format!("{tenant_id}/{name}/dmarc/10"),
                    meta: RowMeta::new(tenant_id, 10, "dns"),
                    domain: name.into(),
                    kind: PolicyKind::Dmarc,
                    raw: "v=DMARC1; p=none".into(),
                    parsed: serde_json::json!({"p": "none"}),
                    resolver: "static".into(),
                    ttl: 300,
                })
                .unwrap();
            let report = report(tenant_id, name, "r1", "abc", 10);
            store.put(report.clone()).unwrap();
            store
                .put(ReportRow {
                    id: format!("{}/0", report.id),
                    meta: RowMeta::new(tenant_id, 10, "report-mailbox"),
                    report_id: report.id.clone(),
                    source_ip: "192.0.2.1".into(),
                    source_host: None,
                    count: 1,
                    spf_result: "pass".into(),
                    dkim_result: "pass".into(),
                    disposition: "none".into(),
                    header_from: name.into(),
                    envelope_from: None,
                    dkim_domain: None,
                    selector: None,
                })
                .unwrap();
            store
                .put(SenderSource {
                    id: format!("{tenant_id}/{name}/192.0.2.1"),
                    meta: RowMeta::new(tenant_id, 10, "report-mailbox"),
                    domain: name.into(),
                    identity: "192.0.2.1".into(),
                    kind: SenderKind::Authorized,
                    first_seen: 10,
                    last_seen: 10,
                    verdict_by: "test".into(),
                })
                .unwrap();
            store
                .put(Observation {
                    id: format!("{tenant_id}/{name}/dns"),
                    meta: RowMeta::new(tenant_id, 10, "dns"),
                    domain: name.into(),
                    kind: "dmarc".into(),
                    value: "v=DMARC1; p=none".into(),
                    resolver: "static".into(),
                })
                .unwrap();
            store
                .put(finding(tenant_id, name, "dmarc.record.missing", 10))
                .unwrap();
            store
                .put(Decision {
                    id: format!("{tenant_id}/{name}/10"),
                    meta: RowMeta::new(tenant_id, 10, "gate"),
                    domain: name.into(),
                    action: Action::None,
                    window_days: 30,
                    pass_rate: Some(0.99),
                    policy_ref: format!("{tenant_id}/{name}/dmarc/10"),
                    receipt_ref: "receipt".into(),
                    decided_at: 10,
                })
                .unwrap();
        }

        fn only<T>(rows: &[T], tenant: &str, of: impl Fn(&T) -> &str) {
            assert!(!rows.is_empty());
            for row in rows {
                assert_eq!(of(row), tenant, "a row of another tenant leaked");
            }
        }

        for (mine, other, _my_name, other_name) in [
            ("acme", "globex", "acme.example", "globex.example"),
            ("globex", "acme", "globex.example", "acme.example"),
        ] {
            let scope = TenantScope::tenant(mine);
            only(&store.tenants(&scope), mine, |r| &r.id);
            only(&store.domains(&scope), mine, |r| &r.meta.tenant_id);
            only(&store.selectors(&scope, None), mine, |r| &r.meta.tenant_id);
            only(&store.policy_records(&scope, None), mine, |r| {
                &r.meta.tenant_id
            });
            only(&store.reports(&scope, None), mine, |r| &r.meta.tenant_id);
            let my_report = format!("{mine}/r1/abc");
            only(&store.report_rows(&scope, &my_report), mine, |r| {
                &r.meta.tenant_id
            });
            only(&store.sender_sources(&scope, None), mine, |r| {
                &r.meta.tenant_id
            });
            only(&store.observations(&scope, None), mine, |r| {
                &r.meta.tenant_id
            });
            only(&store.findings(&scope, None), mine, |r| &r.meta.tenant_id);
            only(&store.decisions(&scope, None), mine, |r| &r.meta.tenant_id);

            // The other tenant's rows are not reachable by id either.
            assert!(store
                .domain(&scope, &format!("{other}/{other_name}"))
                .is_none());
            let other_report = format!("{other}/r1/abc");
            assert!(store.report(&scope, &other_report).is_none());
            assert!(store.report_rows(&scope, &other_report).is_empty());
            assert!(store.findings(&scope, Some(other_name)).is_empty());
        }
    }

    #[test]
    fn an_msp_scope_reads_its_clients_union() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        store.put(tenant("msp", TenantKind::Msp, None, 10)).unwrap();
        store
            .put(tenant("a", TenantKind::Client, Some("msp"), 10))
            .unwrap();
        store
            .put(tenant("b", TenantKind::Client, Some("msp"), 10))
            .unwrap();
        store
            .put(tenant("c", TenantKind::Client, None, 10))
            .unwrap();
        store.put(domain("a", "a.example", 10)).unwrap();
        store.put(domain("b", "b.example", 10)).unwrap();
        store.put(domain("c", "c.example", 10)).unwrap();
        let scope = store.scope_for("msp");
        let names: Vec<String> = store.domains(&scope).into_iter().map(|d| d.name).collect();
        assert_eq!(names, vec!["a.example", "b.example"]);
    }

    #[test]
    fn a_foreign_domain_id_is_not_found() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        store.put(domain("globex", "globex.example", 10)).unwrap();
        let acme = TenantScope::tenant("acme");
        assert!(store.domain(&acme, "globex/globex.example").is_none());
    }

    #[test]
    fn the_raw_report_is_a_content_addressed_blob_and_is_scoped() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        store
            .put(tenant("acme", TenantKind::Owner, None, 10))
            .unwrap();
        let raw =
            b"<feedback><report_metadata><report_id>r1</report_id></report_metadata></feedback>";
        let name = store.put_report_raw(raw).unwrap();
        assert!(name.starts_with("reports/"));
        let hash = name.trim_start_matches("reports/");
        store
            .put(report("acme", "example.com", "r1", hash, 10))
            .unwrap();
        let acme = TenantScope::tenant("acme");
        assert_eq!(store.report_raw(&acme, &name).unwrap(), raw.to_vec());
        let globex = TenantScope::tenant("globex");
        assert!(matches!(
            store.report_raw(&globex, &name),
            Err(StoreError::NotFound)
        ));
        let again = store.put_report_raw(raw).unwrap();
        assert_eq!(name, again, "the same bytes are one blob");
        let other = store.put_report_raw(b"other").unwrap();
        assert_ne!(name, other);
    }

    #[test]
    fn a_write_is_in_the_log_before_it_is_a_row() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        let before = store.head();
        store.put(domain("acme", "example.com", 10)).unwrap();
        assert_eq!(store.head(), before + 1);
        let events = store.log.read(before, None, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].stream, "domain");
    }
}
