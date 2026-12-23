//! The API tests, through the router in process with two tenants.

use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use servelet_core::{HeaderValue, Method};
use talon_mail_store::{DnsProvider, FindingStatus, ReportKind, RowMeta, Tenant, TenantKind};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("talon-mail-api-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Slots(BTreeMap<String, String>);

impl Slots {
    fn with(mut self, slot: &str, value: &str) -> Self {
        self.0.insert(slot.into(), value.into());
        self
    }
}

impl SlotResolver for Slots {
    fn resolve(&self, slot: &str) -> Option<String> {
        self.0.get(slot).cloned()
    }
}

fn tenant(id: &str, at: i64) -> Tenant {
    Tenant {
        id: id.into(),
        meta: RowMeta::new(id, at, "test"),
        name: id.into(),
        kind: TenantKind::Owner,
        parent_id: None,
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

fn seeded() -> (TempDir, Store) {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0).unwrap();
    for (tenant_id, name) in [("acme", "acme.example"), ("globex", "globex.example")] {
        store.put(tenant(tenant_id, 10)).unwrap();
        store.put(domain(tenant_id, name, 10)).unwrap();
        let report = Report {
            id: format!("{tenant_id}/r1/hash-{tenant_id}"),
            meta: RowMeta::new(tenant_id, 10, "report-mailbox"),
            domain: name.into(),
            kind: ReportKind::Aggregate,
            org_name: "Example Reports".into(),
            report_id: "r1".into(),
            date_begin: 0,
            date_end: 10,
            received_at: 10,
            raw_ref: format!("reports/hash-{tenant_id}"),
        };
        store.put(report.clone()).unwrap();
        store
            .put(ReportRow {
                id: format!("{}/0", report.id),
                meta: RowMeta::new(tenant_id, 10, "report-mailbox"),
                report_id: report.id.clone(),
                source_ip: "192.0.2.1".into(),
                source_host: None,
                count: 3,
                spf_result: "pass".into(),
                dkim_result: "pass".into(),
                disposition: "none".into(),
                header_from: name.into(),
                envelope_from: Some(name.into()),
                dkim_domain: Some(name.into()),
                selector: Some("s1".into()),
            })
            .unwrap();
        store
            .put(Finding {
                id: format!("{tenant_id}/{name}/dmarc.record.missing"),
                meta: RowMeta::new(tenant_id, 10, "test"),
                domain: name.into(),
                rule_id: "dmarc.record.missing".into(),
                severity: "warn".into(),
                title: "no DMARC record".into(),
                evidence_ref: "reports/x".into(),
                first_seen: 10,
                last_seen: 10,
                status: FindingStatus::Open,
            })
            .unwrap();
    }
    (dir, store)
}

fn state(store: Store) -> ApiState {
    ApiState::new(
        store,
        ApiConfig {
            tokens: vec![
                TenantToken {
                    tenant_id: "acme".into(),
                    token_slot: "acme-token".into(),
                },
                TenantToken {
                    tenant_id: "globex".into(),
                    token_slot: "globex-token".into(),
                },
            ],
            now: 10,
        },
        &Slots::default()
            .with("acme-token", "token-acme")
            .with("globex-token", "token-globex"),
    )
    .unwrap()
}

async fn call(router: &Router, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::new(Method::GET, path.parse().unwrap());
    if let Some(token) = token {
        request = request.with_header(
            "authorization",
            HeaderValue::from_bytes(format!("Bearer {token}").into_bytes()).unwrap(),
        );
    }
    let response = router.handle(request).await;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn no_token_is_unauthorized() {
    let (_dir, store) = seeded();
    let router = router(state(store));
    let (status, body) = call(&router, "/v1/domains", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    let (status, _) = call(&router, "/v1/domains", Some("wrong")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn each_tenant_sees_only_its_own_domains() {
    let (_dir, store) = seeded();
    let router = router(state(store));
    let (status, acme) = call(&router, "/v1/domains", Some("token-acme")).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = acme
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["domain"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["acme.example"]);
    let (_, globex) = call(&router, "/v1/domains", Some("token-globex")).await;
    let names: Vec<&str> = globex
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["domain"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["globex.example"]);
}

#[tokio::test]
async fn a_foreign_domain_or_report_id_is_not_found_in_both_directions() {
    let (_dir, store) = seeded();
    let router = router(state(store));
    for (token, foreign) in [
        ("token-acme", "globex/globex.example"),
        ("token-globex", "acme/acme.example"),
    ] {
        let (status, body) = call(&router, &format!("/v1/domains/{foreign}"), Some(token)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{foreign}");
        assert_eq!(body["error"], "not_found");
        let tenant = foreign.split('/').next().unwrap();
        let (status, _) = call(
            &router,
            &format!("/v1/reports/{tenant}/r1/hash-{tenant}"),
            Some(token),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _) = call(&router, "/v1/domains/acme/acme.example", Some("token-acme")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn findings_and_reports_are_scoped() {
    let (_dir, store) = seeded();
    let router = router(state(store));
    let (_, findings) = call(&router, "/v1/findings", Some("token-acme")).await;
    assert_eq!(findings.as_array().unwrap().len(), 1);
    assert_eq!(findings[0]["domain"], "acme.example");
    let (_, reports) = call(&router, "/v1/reports", Some("token-acme")).await;
    assert_eq!(reports.as_array().unwrap().len(), 1);
    assert_eq!(reports[0]["domain"], "acme.example");
    let (status, report) = call(&router, "/v1/reports/acme/r1/hash-acme", Some("token-acme")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["rows"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn rollups_are_per_window_and_tenant() {
    let (_dir, store) = seeded();
    // The rows are at 10, so the run's clock 10 puts them in every window.
    let router = router(state(store));
    let (status, cells) = call(&router, "/v1/rollups", Some("token-acme")).await;
    assert_eq!(status, StatusCode::OK);
    let cells = cells.as_array().unwrap();
    assert_eq!(cells.len(), 3, "one cell per window");
    assert!(cells.iter().all(|c| c["domain"] == "acme.example"));
    let (_, one) = call(&router, "/v1/rollups?window=1d", Some("token-acme")).await;
    assert_eq!(one.as_array().unwrap().len(), 1);
    assert_eq!(one[0]["window"], "1d");
    assert_eq!(one[0]["passes"], 3);
}

#[tokio::test]
async fn assessments_are_control_family_rows_with_observed_at() {
    let (_dir, mut store) = seeded();
    let acme = TenantScope::tenant("acme");
    store.put(tenant("acme", 10)).unwrap();
    store
        .put(PolicyRecord {
            id: "acme/acme.example/dmarc/20".into(),
            meta: RowMeta::new("acme", 20, "dns"),
            domain: "acme.example".into(),
            kind: PolicyKind::Dmarc,
            raw: "v=DMARC1; p=none".into(),
            parsed: json!({ "p": "none" }),
            resolver: "static".into(),
            ttl: 300,
        })
        .unwrap();
    let collector = TalonMailCollector::new(&store);
    assert!(collector.check_prerequisites());
    assert_eq!(collector.name(), "talon-mail");
    let rows = collector.collect(&acme);
    let dmarc = rows.iter().find(|r| r.family == "DMARC").unwrap();
    assert_eq!(dmarc.control_code, "dmarc.record");
    assert_eq!(dmarc.observed_at, 20);
    assert_eq!(dmarc.posture, "pass");
    let spf = rows.iter().find(|r| r.family == "SPF").unwrap();
    assert_eq!(spf.posture, "fail");
    let written = TalonMailCollector::store(&acme, &rows, &mut store).unwrap();
    assert_eq!(written, rows.len());
}

#[test]
fn the_committed_openapi_document_is_the_generated_one() {
    let committed: Value =
        serde_json::from_str(include_str!("../../../docs/mail-record-openapi.json")).unwrap();
    assert_eq!(committed, openapi());
}

#[tokio::test]
async fn the_openapi_document_covers_every_served_route() {
    let (_dir, store) = seeded();
    let router = router(state(store));
    let document = openapi();
    let paths = document["paths"].as_object().unwrap();
    assert_eq!(paths.len(), ROUTES.len());
    for route in ROUTES {
        let entry = paths.get(&openapi_path(route.path)).unwrap();
        assert!(
            entry.get(route.method.to_ascii_lowercase()).is_some(),
            "{} {}",
            route.method,
            route.path
        );
        if route.path.contains('*') {
            // A wildcard route is not in the exact-match table: prove the handler
            // is reached by asking without a token and getting the handler's 401.
            let concrete = route.path.replace("*id", "tenant/name");
            let (status, body) = call(&router, &concrete, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{}", route.path);
            assert_eq!(body["error"], "unauthorized");
        } else {
            assert!(
                router.contains_route(&method(route.method), route.path),
                "{} {}",
                route.method,
                route.path
            );
        }
    }
}

#[test]
fn a_missing_token_slot_is_named_not_a_value() {
    let (_dir, store) = seeded();
    let err = ApiState::new(
        store,
        ApiConfig {
            tokens: vec![TenantToken {
                tenant_id: "acme".into(),
                token_slot: "absent-token".into(),
            }],
            now: 10,
        },
        &Slots::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("absent-token"));
}
