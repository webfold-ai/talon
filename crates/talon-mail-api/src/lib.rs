//! talon-mail-api: the tenant-scoped HTTP JSON API over the mail record.
//!
//! Every handler authenticates a bearer token, resolves it to a tenant and
//! builds that tenant's [`TenantScope`] before it touches the store. The token
//! is a slot name resolved at start - never a committed value - and the slot's
//! value is never logged or echoed.
//!
//! The framework is the house [`servelet`] stack (chosen over axum: it is
//! already in this workspace's dependency graph through iotadb, it brings no
//! third-party HTTP stack, and its router is a plain async function call, so
//! the API tests run in process with no socket).
//!
//! The OpenAPI document is [`openapi`], generated from [`ROUTES`], and a test
//! asserts every route in the document is a route the router really serves.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::{json, Value};
use servelet_core::{HeaderValue, Method, Request, Response, StatusCode};
use servelet_router::{PathParams, Router};
use talon_mail_rollup::{Rollup, Window};
use talon_mail_store::{
    Domain, Finding, Observation, PolicyKind, PolicyRecord, Report, ReportRow, SenderSource, Store,
    TenantScope,
};

/// A slot resolver: a slot name in, its value out, at start.
pub trait SlotResolver {
    /// Resolve one slot, or `None` when it is not held.
    fn resolve(&self, slot: &str) -> Option<String>;
}

/// One tenant's API token slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantToken {
    /// The tenant the token authenticates.
    pub tenant_id: String,
    /// The slot name the token lives in.
    pub token_slot: String,
}

/// What the API needs to start.
#[derive(Clone, Debug)]
pub struct ApiConfig {
    /// One token slot per tenant.
    pub tokens: Vec<TenantToken>,
    /// The clock for rollup windows, unix seconds.
    pub now: i64,
}

/// An API start-up failure.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// A token slot was not held at start.
    #[error("token slot {0:?} is not available")]
    Slot(String),
}

struct Inner {
    store: Mutex<Store>,
    /// Token value to tenant. Never printed.
    tokens: BTreeMap<String, String>,
    now: i64,
}

/// The shared API state. Cheap to clone; the token map is inside.
#[derive(Clone)]
pub struct ApiState {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ApiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiState")
            .field("tenants", &self.inner.tokens.len())
            .field("now", &self.inner.now)
            .finish_non_exhaustive()
    }
}

impl ApiState {
    /// Resolve every token slot at start and build the state.
    pub fn new(
        store: Store,
        config: ApiConfig,
        slots: &dyn SlotResolver,
    ) -> std::result::Result<Self, ApiError> {
        let mut tokens = BTreeMap::new();
        for tenant in &config.tokens {
            let value = slots
                .resolve(&tenant.token_slot)
                .ok_or_else(|| ApiError::Slot(tenant.token_slot.clone()))?;
            tokens.insert(value, tenant.tenant_id.clone());
        }
        Ok(ApiState {
            inner: Arc::new(Inner {
                store: Mutex::new(store),
                tokens,
                now: config.now,
            }),
        })
    }

    fn tenant_for(&self, token: &str) -> Option<&str> {
        self.inner.tokens.get(token).map(String::as_str)
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.inner
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// One route the API serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    /// The HTTP method.
    pub method: &'static str,
    /// The path pattern.
    pub path: &'static str,
    /// One line for the OpenAPI document.
    pub summary: &'static str,
}

/// Every route, the one table the router and the OpenAPI document share.
pub const ROUTES: &[RouteSpec] = &[
    RouteSpec {
        method: "GET",
        path: "/v1/domains",
        summary: "The tenant's domains and each one's last policy records",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/domains/*id",
        summary: "One domain by id, not-found when foreign",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/findings",
        summary: "The tenant's findings",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/reports",
        summary: "The tenant's reports",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/reports/*id",
        summary: "One report and its rows, not-found when foreign",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/sources",
        summary: "The per-source sender table",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/rollups",
        summary: "Pass/fail rollups per window",
    },
    RouteSpec {
        method: "GET",
        path: "/v1/assessments",
        summary: "Control-family assessment rows for a GRC collector",
    },
];

/// The router over `state`.
pub fn router(state: ApiState) -> Router {
    let mut router = Router::new();
    for route in ROUTES {
        let handler_state = state.clone();
        let handler = move |req: Request| std::future::ready(dispatch(&handler_state, req));
        router = router.route(method(route.method), route.path, handler);
    }
    router
}

fn method(name: &str) -> Method {
    match name {
        "GET" => Method::GET,
        "POST" => Method::POST,
        other => panic!("route method {other}"),
    }
}

fn dispatch(state: &ApiState, req: Request) -> Response {
    match (req.method().as_str(), req.uri().path()) {
        ("GET", "/v1/domains") => domains(state, &req),
        ("GET", "/v1/findings") => findings(state, &req),
        ("GET", "/v1/reports") => reports(state, &req),
        ("GET", "/v1/sources") => sources(state, &req),
        ("GET", "/v1/rollups") => rollups(state, &req),
        ("GET", "/v1/assessments") => assessments(state, &req),
        ("GET", path) if path.starts_with("/v1/domains/") => domain(state, &req),
        ("GET", path) if path.starts_with("/v1/reports/") => report(state, &req),
        _ => not_found("no such route"),
    }
}

#[allow(
    clippy::result_large_err,
    reason = "the Err is the ready-made HTTP response the handler returns; boxing it would only move the size"
)]
fn authorized(state: &ApiState, req: &Request) -> std::result::Result<TenantScope, Response> {
    let header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let token = header.strip_prefix("Bearer ").unwrap_or_default();
    let Some(tenant) = state.tenant_for(token) else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
        ));
    };
    let store = state.store();
    Ok(TenantScope::resolve(&store.all_tenants(), tenant))
}

fn json_response(status: StatusCode, value: Value) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_default();
    Response::new(status, body)
        .with_header("content-type", HeaderValue::from_static("application/json"))
}

fn ok<T: Serialize>(value: T) -> Response {
    json_response(
        StatusCode::OK,
        serde_json::to_value(value).unwrap_or(Value::Null),
    )
}

fn not_found(what: &str) -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        json!({"error": "not_found", "detail": what}),
    )
}

fn param(req: &Request, name: &str) -> Option<String> {
    req.extensions()
        .get::<PathParams>()
        .and_then(|params| params.get(name).map(str::to_string))
}

#[derive(Serialize)]
struct DomainView {
    domain: Domain,
    policies: Vec<PolicyRecord>,
}

fn domains(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let store = state.store();
    let views: Vec<DomainView> = store
        .domains(&scope)
        .into_iter()
        .map(|domain| DomainView {
            policies: store.latest_policy_records(&scope, &domain.name),
            domain,
        })
        .collect();
    ok(views)
}

fn domain(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let Some(id) = param(req, "id") else {
        return not_found("no domain id");
    };
    let store = state.store();
    match store.domain(&scope, &id) {
        Some(domain) => ok(DomainView {
            policies: store.latest_policy_records(&scope, &domain.name),
            domain,
        }),
        None => not_found("no such domain in this tenant"),
    }
}

fn findings(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    ok(state.store().findings(&scope, None))
}

fn reports(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    ok(state.store().reports(&scope, None))
}

#[derive(Serialize)]
struct ReportView {
    report: Report,
    rows: Vec<ReportRow>,
}

fn report(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let Some(id) = param(req, "id") else {
        return not_found("no report id");
    };
    let store = state.store();
    match store.report(&scope, &id) {
        Some(report) => ok(ReportView {
            rows: store.report_rows(&scope, &id),
            report,
        }),
        None => not_found("no such report in this tenant"),
    }
}

#[derive(Serialize)]
struct SourceView {
    source: SenderSource,
    observations: Vec<Observation>,
}

fn sources(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let store = state.store();
    let views: Vec<SourceView> = store
        .sender_sources(&scope, None)
        .into_iter()
        .map(|source| SourceView {
            observations: store
                .observations(&scope, Some(&source.domain))
                .into_iter()
                .filter(|o| o.value.contains(&source.identity))
                .collect(),
            source,
        })
        .collect();
    ok(views)
}

#[derive(Serialize)]
struct CellView {
    domain: String,
    source: String,
    disposition: String,
    window: &'static str,
    passes: u64,
    fails: u64,
    pass_rate: Option<f64>,
}

fn rollups(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let wanted = query_param(req, "window").and_then(|w| Window::parse(&w));
    let store = state.store();
    let mut rows_by_report: BTreeMap<String, Vec<ReportRow>> = BTreeMap::new();
    for report in store.reports(&scope, None) {
        rows_by_report.insert(report.id.clone(), store.report_rows(&scope, &report.id));
    }
    let all_rows: Vec<ReportRow> = rows_by_report.into_values().flatten().collect();
    let rollup = Rollup::from_rows(&all_rows, state.inner.now);
    let windows = match wanted {
        Some(window) => vec![window],
        None => Window::ALL.to_vec(),
    };
    let mut cells = Vec::new();
    for window in windows {
        for (key, cell) in rollup.cells(window) {
            cells.push(CellView {
                domain: key.domain.clone(),
                source: key.source.clone(),
                disposition: key.disposition.clone(),
                window: window.as_str(),
                passes: cell.passes(),
                fails: cell.fails(),
                pass_rate: cell.pass_rate(),
            });
        }
    }
    ok(cells)
}

fn query_param(req: &Request, name: &str) -> Option<String> {
    let query = req.uri().path_and_query().split_once('?')?.1;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            return Some(value.to_string());
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AssessmentRow {
    /// The check id, as the GRC product's `control_code`.
    pub control_code: String,
    /// Left to the GRC product.
    pub framework: String,
    /// The asset: the domain.
    pub asset: String,
    /// The control family (`SPF`, `DMARC`, ...).
    pub family: String,
    /// The posture fact.
    pub fact: String,
    /// `pass`, `fail` or `info`.
    pub posture: String,
    /// When the fact was observed.
    pub observed_at: i64,
}

/// The CreatureGRC `Collector` shape: name, version, prerequisites, collect, store.
pub trait Collector {
    /// The source name.
    fn name(&self) -> &'static str;
    /// The source version.
    fn version(&self) -> &'static str;
    /// Can the source run?
    fn check_prerequisites(&self) -> bool;
    /// Collect the rows for a target inside a scope.
    fn collect(&self, scope: &TenantScope) -> Vec<AssessmentRow>;
    /// Persist the rows as findings inside `scope`. An associated function, not a
    /// method: the collector borrows the same store it would write to, so the
    /// write target is passed in, not held.
    fn store(
        scope: &TenantScope,
        rows: &[AssessmentRow],
        store: &mut Store,
    ) -> talon_mail_store::Result<usize>
    where
        Self: Sized;
}

/// The Talon Mail collector.
pub struct TalonMailCollector<'a> {
    store: &'a Store,
}

impl<'a> TalonMailCollector<'a> {
    /// A collector over `store`.
    pub fn new(store: &'a Store) -> Self {
        TalonMailCollector { store }
    }
}

impl Collector for TalonMailCollector<'_> {
    fn name(&self) -> &'static str {
        "talon-mail"
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn check_prerequisites(&self) -> bool {
        true
    }

    fn collect(&self, scope: &TenantScope) -> Vec<AssessmentRow> {
        let mut rows = Vec::new();
        for domain in self.store.domains(scope) {
            let policies = self.store.latest_policy_records(scope, &domain.name);
            for (family, kind) in [
                ("SPF", PolicyKind::Spf),
                ("DMARC", PolicyKind::Dmarc),
                ("MTA-STS", PolicyKind::Mtasts),
                ("TLS-RPT", PolicyKind::Tlsrpt),
            ] {
                let policy = policies.iter().find(|p| p.kind == kind);
                let (fact, posture, observed_at) = match policy {
                    Some(p) => (
                        format!("present: {}", p.raw),
                        "pass".to_string(),
                        p.meta.observed_at,
                    ),
                    None => (format!("{family} record missing"), "fail".to_string(), 0),
                };
                rows.push(AssessmentRow {
                    control_code: format!("{}.record", family.to_ascii_lowercase()),
                    framework: String::new(),
                    asset: domain.name.clone(),
                    family: family.to_string(),
                    fact,
                    posture,
                    observed_at,
                });
            }
            let tls_reports = self
                .store
                .reports(scope, Some(&domain.name))
                .into_iter()
                .filter(|r| r.kind == talon_mail_store::ReportKind::Tlsrpt)
                .count();
            rows.push(AssessmentRow {
                control_code: "tlsrpt.report-count".into(),
                framework: String::new(),
                asset: domain.name.clone(),
                family: "TLS-RPT".into(),
                fact: format!("{tls_reports} TLS-RPT reports seen"),
                posture: "info".into(),
                observed_at: 0,
            });
        }
        rows
    }

    fn store(
        scope: &TenantScope,
        rows: &[AssessmentRow],
        store: &mut Store,
    ) -> talon_mail_store::Result<usize> {
        let mut written = 0;
        let domains = store.domains(scope);
        for row in rows {
            let Some(domain) = domains.iter().find(|d| d.name == row.asset) else {
                continue;
            };
            let tenant_id = domain.meta.tenant_id.clone();
            let finding = Finding {
                id: format!("{tenant_id}/{}/{}/assessment", row.asset, row.control_code),
                meta: talon_mail_store::RowMeta::new(&tenant_id, row.observed_at, "assessment"),
                domain: row.asset.clone(),
                rule_id: row.control_code.clone(),
                severity: if row.posture == "fail" {
                    "warn"
                } else {
                    "info"
                }
                .into(),
                title: row.fact.clone(),
                evidence_ref: "assessment".into(),
                first_seen: row.observed_at,
                last_seen: row.observed_at,
                status: talon_mail_store::FindingStatus::Open,
            };
            store.put(finding)?;
            written += 1;
        }
        Ok(written)
    }
}

fn assessments(state: &ApiState, req: &Request) -> Response {
    let scope = match authorized(state, req) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let store = state.store();
    let collector = TalonMailCollector::new(&store);
    ok(collector.collect(&scope))
}

/// The OpenAPI form of a router path: `*id` and `:id` become `{id}`.
pub fn openapi_path(path: &str) -> String {
    path.replace("*id", "{id}").replace(":id", "{id}")
}

/// The OpenAPI 3.0 document, generated from [`ROUTES`].
pub fn openapi() -> Value {
    let mut paths = serde_json::Map::new();
    for route in ROUTES {
        let entry = paths
            .entry(openapi_path(route.path))
            .or_insert_with(|| json!({}));
        if let Some(object) = entry.as_object_mut() {
            object.insert(
                route.method.to_ascii_lowercase(),
                json!({
                    "summary": route.summary,
                    "responses": {
                        "200": { "description": "the tenant's rows" },
                        "401": { "description": "no or unknown bearer token" },
                        "404": { "description": "not found in this tenant" }
                    }
                }),
            );
        }
    }
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Talon Mail tenant API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "The tenant-scoped JSON API over the mail record. Every read is inside the caller's tenant scope; a foreign id is not-found."
        },
        "components": {
            "securitySchemes": {
                "tenantToken": { "type": "http", "scheme": "bearer" }
            }
        },
        "security": [{ "tenantToken": [] }],
        "paths": paths
    })
}

#[cfg(test)]
mod tests;
