# Item 781 slice A — CISA take-in: decision record

Read 2026-12-22. Operately task `orchestrate-active-pi-21-FJNEflstpE6xKp7tB2o4OR`.
Owner order (Home chat, 2026-12-22): adopt the relevant cisagov modules across webfold + talon,
upgrade saga + Galvanize + caretaker where needed, map saver/trustymail onto the
wazuh + cilium/tetragon + talon detection plane, assess thorium/Malcolm for cubicle's malware sandbox.

**One inventory pass, one verdict per source, nothing built.** No builds, no dependency changes,
no PRs to product repos in this slice. Read-only GitHub reads: `gh api repos/*/contents`,
`gh api repos/*/git/trees/<branch>?recursive=1`, `gh repo view`. No clone heavier than a tree
listing, no `cargo`. Every file:line below was read at head on 2026-12-22.

## 0. How to read this

Verdicts: **ADOPT-MODULE** (port code or data), **ADOPT-CONFIG** (write config / fixtures in our
shape), **EQUIVALENT-OURS** (ours exists — file:line cited), **RESEARCH** (design or format
reference only), **NOT-US** (no engine analogue or no requirement in our repos), **STOP**
(licence forbids). "Searched" lines say what was looked for and where; an absence is a measured
absence in the trees listed in §1, not a guess. Head SHAs were not pinned per repo (tree API at
`HEAD`/default branch); the follow-ups pin them when they touch a file.

## 1. Licence register (GitHub API `license.spdx_id` at source, 2026-12-22)

| Source | Licence | Verified | Note |
|---|---|---|---|
| cisagov/thorium | NOASSERTION on GitHub; **BSD-3-Clause** at file | re-read `LICENSE` (23 lines, NTESS/Sandia copyright, 3-clause text) | usable WITH attribution |
| cisagov/Malcolm | NOASSERTION on GitHub; **Apache-2.0** at file | re-read `LICENSE.txt` (Battelle Energy Alliance) | usable WITH NOTICE |
| cisagov/cyhy-core | **"Closed -> TBD"** | re-read `LICENSE.txt` (1 line) | STOP: ideas only, never vendored or ported |
| cisagov/Detection_Rules, eleVADR, CSAF | **none** (no LICENSE file) | API only | UNLICENSED. eleVADR's README carries a "License: CC0" badge, but with no file it stays unlicensed until one appears |
| cisagov/saver, trustymail_reporter, ScubaGear, ScubaGoggles, ScubaConnect, orchestrator, cyhy-cvesync-lambda, pshtt, findcdn, ansible-role-vdp-scanner, gatherer, vulnrichment | CC0-1.0 | API only (matches the coordinator's reading) | public domain |
| cisagov/cset, playbook-ng, CSAF-Aggregator | MIT | API only | |
| cisagov/network-architecture-verification-and-validation | BSD-3-Clause | API only; last push 2026-07-10 | stale (5 months) |
| cisagov/ansible-role-{wazuh-agent,docker,upgrade,backports,banner,server-setup,nvme,vnc-server}, skeleton-generic, gh-skeleton, skeleton-ansible-role, action-job-preamble, pre-commit-packer, ansible-manage-user | CC0-1.0 | API only | |
| OASIS CSAF v2.0 | open standard | — | usable independent of any repo |
| maester365/maester (what the VDP adopted) | MIT | API | bundles CISA's M365 checks natively (§2.5) |

## 2. Per-repo verdicts

### 2.1 webfold (webfold-ai/webfold, main, 4,952 files)

The scanner family is **not** the TLS/headers family. `crates/webfold-seo/src/scanner/mod.rs:1`
is "GitHub product-basis competitive scanner" (fingerprint packs); the `scanner` cargo feature is
`src/brand/mod.rs` + `src/tech_stack.rs` (README, "Cargo features"). The pshtt-style checks live in
the quality family, `crates/webfold-seo/src/seo_rules/security/`.

| Source | Licence | Verdict | Seam (file:line) or gap | Follow-up |
|---|---|---|---|---|
| pshtt (HTTPS/HSTS/TLS per endpoint) | CC0 | **EQUIVALENT-OURS** (core checks) | `crates/webfold-seo/src/seo_rules/security/tls.rs:10` site-level TLS (trust store `:26`, hostname `:38`, expiry `:48/:57`, protocol floor TLS 1.2 `:70`, `:80`); `security/headers.rs:215-246` SECURITY_HSTS (missing `:219`, max-age=0 `:231`, too short `:235`, malformed `:245`); `security.rs:1082-1096` http:// root → HTTPS (SECURITY_HTTP_NO_REDIRECT, non-HTTPS location); `security.rs:202-207` SECURITY_HTTPS; incumbent id map `security/coverage.rs:16-21, 169-170, 203-204, 239-241` (lighthouse `redirects-http`, `has-hsts`, `is-on-https`; seomator `security-ssl-expiry`) | none for the core |
| pshtt endpoint model | CC0 | **ADOPT-MODULE** (residue) | Gap: pshtt's four-endpoint `Domain` (`src/pshtt/models.py:4-21`, root/www × http/https) and `Endpoint.to_object()` (`:99`) carry `https_self_signed_cert`, `https_bad_chain`, `https_missing_intermediate_cert`, `https_cert_chain_len`, `hsts_all_subdomains`, `hsts_preload`, `redirect_immediately_to_*`/`redirect_eventually_to_*` (`models.py:56-87`). webfold's `TlsFacts` already carries `issuer_cn` and `chain_len` (`seo_probe/net/tls.rs:31-38`) but `security/tls.rs` derives no finding from them; `headers.rs` reads `max-age` only (no `includeSubDomains`/`preload` branch — read `:215-252`). | F3 below |
| pshtt JSON output | CC0 | **ADOPT-CONFIG** | Emit `Endpoint.to_object()`-shaped JSON from the audit so CISA-shaped consumers (saver's `pshtt_csv2mongo.py`) can read it. Gap: webfold-seo reports its own Finding shape (`security.rs:191, 407`). | F3 |
| trustymail / trustymail_reporter (DMARC, SPF, STARTTLS) | CC0 | **ADOPT-MODULE** (probe) / NOT-US (reporter) | Gap at the scan layer: searched the webfold tree for dmarc, starttls, spf, mailauth, mx_ — one hit, `src/dns/spf_expand.rs` (SPF record expansion in the dns face); no DMARC or STARTTLS probe. The reporter itself is mustache→PDF over Mongo (`src/report/trustymail_report.mustache`, `generate_trustymail_report.py`): not-us. | F4 |
| vulnrichment (SSVC / CVSS / CWE per CVE) | CC0 | **NOT-US** (webfold-core has no data face for it) | Searched the 4,952-file tree for vuln, cve, osv, advisory, sbom, ssvc, epss, enrich: hits are `SECURITY.md`, `bench/peer-lanes/*`, `tools/.../quality_parity.rs`, and `webfold-qa/src/evidence/cert.rs` (line 1: a release-manifest/JUnit generator, not CVEs). `src/crates/webfold-core/src/` is acquisition/html_extract/http_cache/fetch/document/wasm; `src/dataset/` is schema.org/markup records. The reader belongs to caretaker-datasource (§2.5). | — |
| findcdn (CDN detection by CNAME/header table) | CC0 | **RESEARCH** → ADOPT-MODULE (low) | `src/tech_stack.rs` fingerprinting exists; no CDN detection (searched cdn, cloudflare, fastly, cloudfront: 0 hits outside `bench/`). Idea only: a CDN table as data (`src/findcdn/cdnEngine/detectCDN/cdn_config.py`). | not in the five |
| cyhy-core | Closed -> TBD | **STOP** | — | — |
| CSAF (repo) | none | **NOT-US** | Format is OASIS; the repo's `tools/csaf2md` is unlicensed Python. | — |

### 2.2 talon (webfold-ai/talon, this worktree at `dd61299`, 0.1.3)

Talon already has a Sigma rules loader and an EVTX path; it also already consumes Tetragon events.

| Source | Licence | Verdict | Seam (file:line) or gap | Follow-up |
|---|---|---|---|---|
| Detection_Rules (23 files at `develop`: 11 yaml under `BOD-26-04/<year>/<CVE>/`, 8 rule files under `Sigma_Rules/2026/`, 3 READMEs, CONTRIBUTING) | none | **EQUIVALENT-OURS** (loader) + **RESEARCH** (fixture set) | Loader: `src/sigma_rule.rs:547` `parse_sigma_rule` (named selections + boolean condition; modifiers `:20-37` contains/endswith/re/windash/all; `Selection::fires :184`; `SigmaRule::fires :245`), `src/lib.rs:569` `lift_sigma` (every quoted value → `AnyOf` patterns), `src/evtx.rs:45` `parse_evtx` → `(field, value)`, CLI `sec detect <yara\|sigma\|semgrep>` `src/bin/talon.rs:1698, 2105`. Sigma as data: `rules/darkweb/sigma/*.yml` (3), SigmaHQ-shaped fixture `tests/fixtures/proc_creation_win_wmic_recon_volume.yml` (`category: process_creation`). **Measured shape of CISA's rules**: the 3 I opened (`CISA_SIGMA_261399_r1` Citrix, `261477_r1v1` NextJS, `261483_r1v1` IIS2Bleed) are all `logsource: product: cisa` + a top-level `detection: keywords:` list, no named selection, no `condition:`. `parse_sigma_rule` returns `None` for that (`:545-546`) and the caller falls back to `lift_sigma`. **Gap**: a top-level `keywords:` detection block is not a first-class `SigmaRule`; the one shipped keyword fixture (`rules/darkweb/sigma/darkweb-ransomware-claim.yml:17-26`) wraps its keywords in a named `selection:` with `condition: selection`, which is a different shape. No CISA file can be committed as a fixture while the repo is unlicensed. | F5 |
| ansible-role-vdp-scanner | CC0 | **ADOPT-CONFIG** (scan-playbook fixture) | `tasks/main.yml` (25 lines: `ansible.builtin.file` ×2, `ansible.builtin.copy` ×1, `mode: u=rwx,g=rx,o=rx`, owner/group `\| default(omit)`), `files/docker-compose.yml` (8 lines: one service `cisagov/vdp-scanner:0.0.3`, `./output:/task/host_mount`), README example `- hosts: all` + `vdp_scanner` role. Gap: `tests/fixtures/` has `mail/` and `web/` only — no playbooks directory. Use: a clean-tree negative fixture for the 8 built-in tree rules (README "Built-in rules") and a real role for Galvanize's role runner (`crates/galvanize-playbook/tests/roles_and_tasks.rs`). | F5 |
| Tetragon (our side) | — | **EQUIVALENT-OURS** | `src/lib.rs:1089-1090` `observe_binaries` folds a Tetragon JSON event stream to exec'd binaries; `sec observe <tetragon-events.json>` `src/bin/talon.rs:1702`. | — |
| Wazuh (our side) | — | precedent | `CHANGELOG.md:52`: "remove wazuh_rule, its GPL fixture and the milter feature (`c21eb8d`)" — Wazuh's ruleset is GPL; we write our own rules (§2.6). | — |

### 2.3 Galvanize (webfold-ai/Galvanize, main, 198 files)

Engine surface read: `docs/build-order.md:19` — 17 covered `ansible.builtin.*` modules
(command/shell/copy/template/file/service/package/cron/lineinfile/stat/assert/debug/set_fact/include_vars/fail/meta)
plus native `docker`/`k8s`; anything else "fails loudly". `docs/ROLES.md` — roles run from
`roles/` or `--roles-path`, `defaults`/`vars`, `include_tasks`, `block` (no `rescue`/`always`),
`when`/`loop`/`register`, `handlers`; not supported: `tags`, `become`, `delegate_to`, Galaxy
`meta/main.yml` dependencies. `docs/ansible-spec-surface.md:43` lists **Lookups (119)** as a
to-codify surface. A GitHub code search for `first_found` and `omit` in webfold-ai/Galvanize
returned 0 hits (both paths; inconclusive for `omit`, which is a variable value, not a token).

Our role corpus already exists: cubicle `deploy/computers-host/roles/{computers_host_base,
computers_firecracker, computers_runtime, computers_gateway, computers_egress,
computers_decommission}` — "run with `galvanize-playbook`" (`deploy/computers-host/README.md:23-31`);
`computers_runtime/tasks/main.yml` pins runc by digest with `get_url` + `checksum:` + `assert`;
`computers_host_base/tasks/main.yml:1` is "preflight, packages, accounts, directories, sysctl and
the cgroup slice". Galvanize's own `examples/roles/docker_app/` is the other in-tree role.

| CISA role | Licence | Verdict | Why (read at `tasks/main.yml`) | Follow-up |
|---|---|---|---|---|
| ansible-role-wazuh-agent | CC0 | **ADOPT** (port as `examples/roles/wazuh_agent/`) | 5 tasks: `assert` (var defined), `include_tasks` via `lookup('first_found', …)` on distro facts, `package: xmlstarlet`, `package: wazuh-agent` with `environment: WAZUH_MANAGER=…`, `systemd_service: daemon_reload`. Needs: lookup `first_found`, task `environment:`, facts `ansible_distribution`/`ansible_os_family`, `systemd_service` (engine ships `systemd`, `modules/builtin/systemd.rs` — alias unverified). Every endpoint in the detection plane needs this agent; the port is also the test that proves the four features. | F6 (conditional) |
| ansible-role-docker | CC0 | **EQUIVALENT-OURS** | Installs Docker CE from the vendor repo (needs `apt_repository`/dnf config, not in the 17). Galvanize talks to a daemon it does not install (`galvanize-docker`, `modules/docker/{container,image}.rs`; `examples/playbooks/docker_app.yml`). Cubicle's host playbooks install runc by digest instead (`computers_runtime`). | — |
| ansible-role-upgrade | CC0 | **NOT-US** | 9 lines: `include_tasks` by `ansible_pkg_mgr` into per-manager "upgrade all" files. Our hosts are Nix (cubicle `deploy/nix/`, Galvanize `flake.nix`, caretaker `nix/lib/`) and Talos/Cozystack (`saga/crates/cozystack-provider`); apt/dnf upgrades are not our path. The mechanism (`package`) exists if ever needed. | — |
| ansible-role-backports | CC0 | **NOT-US** | `apt_repository` / `deb822_repository` / `deb` modules, Debian-only; none in the 17; no Debian-with-backports host in the trees read. | — |
| ansible-role-banner | CC0 | **NOT-US** | `package` + `copy` ×2 + `lineinfile` — would run unchanged today. A US-federal login-banner control (motd, issue, sshd `Banner`); no banner requirement in the VDP package or scope register (searched `Tasmanian-Cloud/vulnerability-disclosure` tree, 66 files, for banner, motd: 0). | — |
| ansible-role-server-setup | CC0 | **NOT-US** | Installs a personal GitHub tarball (`noahpowers/ServerSetup`) plus a "PCA-specific" script — CISA-internal. Our host baseline is cubicle `computers_host_base` (cited above). | — |
| ansible-role-nvme | CC0 | **NOT-US** | `package: nvme-cli` + `set_fact` + `template` to `/etc/modprobe.d/nvme_core.conf`. All three modules are covered, but on Nix-provisioned hosts modprobe.d is a Nix option, not a copied file. | — |
| ansible-role-vnc-server | CC0 | **EQUIVALENT-OURS** | Remote desktops: cubicle's display lane replaces VNC (`README`: `computer-display` "Xvfb displays, the RFB frame/view protocol"). Also needs the `user` module, which the engine has (`modules/builtin/account.rs:1` — `user`/`group`) but the 17-module list does not name. | — |
| ansible-manage-user | CC0 | **EQUIVALENT-OURS** | Two playbooks (`create/playbook.yml`, `delete/playbook.yml`) over a Galaxy role; the engine's `account.rs` implements `user`/`group` idempotently (`:1-5`, reads `getent` first). | — |
| ansible-role-vdp-scanner | CC0 | **ADOPT-CONFIG** (fixture) | `file`/`copy` only (§2.2) — a 25-line role with `\| default(omit)` that exercises the role runner; home `examples/roles/vdp_scanner/`. | F5 |
| skeleton-generic, gh-skeleton, skeleton-ansible-role | CC0 | **NOT-US** | Repo scaffolds. Ours: `galvanize seed` (`.seed` invariants, README "Subcommands"), `galvanize-creator` (`creator/scaffold.rs:8-20`: collection/playbook/role kinds), caretaker-drift's README-identity audit (caretaker README "Drift"). | — |
| action-job-preamble | CC0 | **NOT-US** | A GitHub Actions reusable preamble; our CI is per-repo `.github/workflows` gated by `caretakerctl verify`. | — |
| pre-commit-packer | CC0 | **NOT-US** | Python pre-commit hooks; our gates are fmt/check/clippy/test/deny in caretaker-verification (README "Verify"). | — |

### 2.4 saga (webfold-ai/saga, main, 215 files)

Read: README pipeline table; `crates/saga-planner/src/lib.rs:1-14` — the planner turns a resolved
recipe + intent + destination + authz into a `SagaDefinitionWire` for the Valkey queue
`tas:saga:pending`, with `phases_for(create/update/delete, tofu/ansible/helm)` as the one piece of
saga policy; `crates/saga-pipeline/src/lib.rs:1-20` — "the image-build → deploy pipeline, as pure
data": `lane` (execution backend), `build` (BuildSpec + dedupe key), `edge`, `github`, `intake`,
`jobs`, `preview`, `alias`, `run`. `crates/runner/src/ansible.rs` is the Ansible runner.

| Source | Licence | Verdict | Why | Follow-up |
|---|---|---|---|---|
| orchestrator (`compose.yml`, 106 lines) + gatherer + saver + pshtt_reporter + trustymail_reporter | CC0 | **NOT-US** | The CISA shape is a docker-compose DAG over a shared volume (`./output:/home/cisa/shared`, `orchestrator/compose.yml:23-24, 34, 72, 88, 106`): `gather` → `scan` → `save` → `pshtt_report`/`trustymail_report` with `depends_on` (`:16, 27, 57, 76, 91`) and a `redis` service. A saga is a deployment saga with fixed verb/provider phases and signed envelope handovers; there is no generic DAG runner and no shared-volume artefact handover to fixture. A 5-node fixture would prove nothing about `SagaDefinitionWire`. The report pipeline's home in ours is webfold-seo's audit (`seo_report/`) + webfold `sink` writers (README "Cargo features": jsonl/parquet/iceberg). | — |
| cyhy-core | Closed -> TBD | **STOP** | — | — |

### 2.5 caretaker (webfold-ai/caretaker, main, 1,537 files)

| Source | Licence | Verdict | Seam (file:line) or gap | Follow-up |
|---|---|---|---|---|
| CSAF v2.0 VEX | open standard; repo none | **EQUIVALENT-OURS** | `caretaker-datasource/src/vex.rs:338` `VexDocument::from_json` (OpenVEX `statements` or CSAF `document`/`product_tree`, `:333-348`), `:426` `csaf_products` (walks `product_tree.branches`, reads `product_identification_helper.purl`), `:469` `csaf_status` (maps `product_status` keys), `:480` `parse_csaf`, `:675` `VexStore::load_dir` (`.vex/*.csaf.json`), `:793` `VexTrust`, `:865` `VexFeed`, `:961` `CrawlerConfig`. Gate: `caretaker-verification/src/gates/advisory.rs:1-33` (a VEX statement flips a verdict only for the exact product PURL; feeds + trust anchor). Fixture: `caretaker-datasource/tests/fixtures/vex/csaf-fixed.json` (`csaf_vex`, `DEMO-1.2.3`, `pkg:cargo/demo-crate@1.2.3`, `product_status.fixed`). Tests: `caretaker-verification/tests/vex_advisory.rs:118-259`. **Does the gate need more this quarter? No.** It consumes what a VEX document is for (status per product). The one named gap: `vex.rs:19` and `gates/advisory.rs:16` — "no CSAF signature is checked"; trust is the feed origin. Also unread: `remediations`, `scores`, `flags` (not needed for the verdict). | not in the five (signature verification, low) |
| CSAF-Aggregator (trusted-provider list/mirror) | repo none; aggregator role is OASIS §7.25 | **RESEARCH** → ADOPT-CONFIG | The feed-origins half of `gates/advisory.rs` (`VexFeed`, `CrawlerConfig`) is where a provider list would be configured. No provider list adopted today. | — |
| vulnrichment | CC0 | **ADOPT-MODULE** | Measured record (`2026/106xxx/CVE-2026-106004.json`): CVE JSON 5.x `CVE_RECORD`, `containers.adp[]` titled "CISA ADP Vulnrichment" with `metrics[]` (`cvssV3_1` and `other.type: "ssvc"` → `options[]` Exploitation / Automatable / Technical Impact, `version 2.0.3`) and `problemTypes[].descriptions[].cweId`. No EPSS field in that record (EPSS is FIRST's separate dataset). Gap: `caretaker-datasource/src/` has `advisory.rs` (OSV, `:95-141`), `rustsec.rs`, `vex.rs` and nothing for SSVC/KEV/CVSS — searched `advisory.rs`, `rustsec.rs`, `lib.rs` for ssvc, epss, cwe, kev, vulnrichment, cvss: 0 hits; tree paths: 0. Repo ships `assets/kev_metrics_schema-1.0.json` (schema to type against). Consumer: caretaker-planner's update ordering. | F2 |
| cyhy-cvesync-lambda (NVD JSON → Mongo) | CC0 | **NOT-US** | Lambda + MongoDB; caretaker already queries OSV live (`advisory.rs:127-141`). | — |
| ScubaGear (M365: Entra, Exchange, Teams, SharePoint, Power Platform, Power BI, Defender; PowerShell export + OPA Rego verify — `README:13-46`) | CC0 | **NOT-US** (M365 lane) / **NOT-US** (GCP/AWS baselines) | M365: the runbook item 776 adopted already carries CISA's checks — Maester ships them natively at `powershell/internal/checks/cisa/` (20 checks: exchange 10, entra 3, power-platform 3, teams 3, purview 1; `build/cisa/init.ps1`), and the VDP runbook names "CISA's SCuBA" (`package/smb-kit/maester-baseline.md:3`; `guide/10-msp-playbook.md`). A second runner for the same tenant is a duplicate lane. GCP/AWS: no such tenant in scope — `policy/scope-register.md:9,18,19,23` lists Cloudflare zone settings (report-only) and the M365 tenant (report-only) only. If a customer ever needs full SCuBA coverage beyond Maester's 20 CISA-native checks, run ScubaGear itself (CC0, PowerShell + OPA): nothing to port. | — |
| ScubaGoggles (Google Workspace; Google Admin SDK export + OPA Rego) | CC0 | **NOT-US** | No Google Workspace tenant (`scope-register.md`, 66-file VDP tree). Design note only: its Rego baselines are the same policy shape Galvanize evaluates (`crates/galvanize-playbook/src/policy/{evaluator,policybook,bundle}.rs`). | — |
| ScubaConnect (Terraform that runs Gear/Goggles across tenants, BOD 25-01) | CC0 | **NOT-US** | Federal multi-tenant automation; no requirement. | — |
| playbook-ng (ATT&CK TTP → countermeasure matching, web app) | MIT | **RESEARCH** | The reusable idea is the TTP → countermeasure map; talon already tags `attack.*` in Sigma fixtures and emits STIX (`src/stix.rs:83`). The web app (`/website`) is not-us. | — |
| cset (Windows/.NET ICS questionnaire tool, Docker for Linux) | MIT | **NOT-US** | OT/ICS asset-owner assessment; no OT in any tree read. | — |

### 2.6 Detection plane: saver and trustymail → wazuh + cilium/tetragon + talon

Footprint today (searched for wazuh, cilium, tetragon, victoria, vmalert, hubble, falco, suricata,
zeek, sigma, dmarc, spf, starttls in the trees of webfold-saas-api, peregrine-sre,
fleet-daemon, sre-alerting, fleet-health, hosting-runtime, webfold-ai/0security and
0sec-labs/0security):

- `webfold-saas-api/deploy/net/SEGMENTS.md:499` — "CT 103 | wazuh | GlobalSOC | 10.0.3.9/28 | running": a Wazuh host exists on paper.
- `peregrine-sre/sre/src/integrations/victoria_logs.rs` + `docs/openobserve-victorialogs-cutover-693.md`: VictoriaLogs is the log store (so `vmalert` is the metrics sibling).
- talon: Tetragon `observe` face (`src/lib.rs:1089`), mail `serve-pmg` filter and quarantine sidecar (README "Mail adapter": timestamp, md5, sender, recipients, verdict, reason, peer, body length, version).
- `webfold-saas-api/deploy/stack/` holds eight per-stack config dirs (ai-gateway, build-door, deepeval, freighter, inspect-ai, langwatch, openmeter, promptfoo) — none for the detection plane.
- **No Wazuh rule/decoder file, Tetragon `TracingPolicy`, or vmalert rule file exists in any tree read.** The files below are the proposed home, in that per-stack convention: `webfold-saas-api/deploy/stack/detection-plane/`.

| CISA signal (source field) | Our carrier (file to write) | Wazuh | Tetragon / cilium | vmalert | Output for compatibility |
|---|---|---|---|---|---|
| saver: per-domain HTTPS/HSTS/TLS attack surface (`pshtt_csv2mongo.py`, `sslyze_csv2mongo.py`) | not a log signal — it is the webfold-seo audit (§2.1) exported via webfold `sink` | no Wazuh rule: a scan finding is state, not a log line | no policy: no kernel event | `detection-plane/vmalert/rules/webfold-surface.yml`: alert on audit-exported findings `SECURITY_HTTP_NO_REDIRECT`, `SECURITY_HSTS`, `SECURITY_TLS_CERTIFICATE` for domains we own (metric and exporter do not exist; F1 defines them) | pshtt `Endpoint.to_object()` JSON (`models.py:99`) per endpoint |
| trustymail: DMARC/SPF record present and policy (DNS TXT) | scan-time fact → webfold mail-auth probe (F4); DNS face already at `webfold/src/dns/` | no Wazuh rule (not a log) | no policy | `vmalert/rules/mail-auth.yml`: `dmarc_policy != reject\|quarantine` or no SPF as a per-domain gauge | trustymail CSV as saver ingests it (`src/trustymail_csv2mongo.py`; the column list lives in cisagov/trustymail, not read in this pass) |
| trustymail: STARTTLS offered by each MX | one SMTP handshake at scan time (F4); at run time, the PMG/postfix log line for a peer that refused STARTTLS | `detection-plane/wazuh/rules/local_rules.xml`: custom rules over PMG/postfix mail logs collected by `wazuh/agent/ossec.conf` — ids in the **100000–120000** custom range (Wazuh docs `source/user-manual/ruleset/rules/custom.rst:21`); decoders for `Authentication-Results` (dmarc/spf fail) and the STARTTLS-refused line. No id is pinned here because no log format has been read from our own PMG yet. | cilium/Tetragon: no policy for the TLS content (userspace); the only kernel-visible analogue is a sandbox process connecting to port 25/465/587 — `tetragon/policies/smtp-egress.yaml` (`tcp_connect`, dport 25/465/587) feeding `talon sec observe`; cubicle's deny-by-default egress already blocks it at the container tier (`computer-oci/src/egress.rs`) | `vmalert/rules/mail-auth.yml`: rate of `dmarc=fail` verdicts per tenant per day → alert (threshold to be measured once logs flow) | trustymail CSV |
| saver: report generation over stored results | webfold-seo `seo_report/` (HTML/JSON/CSV) | — | — | — | CISA shapes are per-tool CSV; ours is the audit report |

Licence note for this plane: Wazuh's own ruleset is GPL — talon removed its GPL wazuh_rule fixture
for that reason (`CHANGELOG.md:52`). Everything in `local_rules.xml` and every Tetragon policy
is authored here; nothing is copied from Wazuh or CISA's unlicensed repos.

### 2.7 cubicle (webfold-ai/cubicle, main, 515 files) — fit note, not a plan

| Source | Licence | Verdict | What to lift as ideas / what not yet |
|---|---|---|---|
| thorium (1,039★; layout read at `main`: api 461 files, tools 426, thorctl 123, megathor 72, thoradm 45, scaler 30, cart-rs 27, operator 24, reactor 22, search-streamer 21, agent 17, event-handler 11, thorium-derive 9, minithor 6, base 2) | BSD-3-Clause (NTESS) | **RESEARCH** | Thorium is "a scalable file analysis and data generation platform … orchestrate arbitrary docker/vm/shell tools at scale" (README) with "static and dynamic analysis sandboxes". Lift as ideas: (a) the **agent → operator → scaler** split for a future detonation fleet — cubicle already has the agent (in-guest agent over vsock, `computer-microvm`), the operator (`computer-gateway` + `computer-session`: admission, cgroups, Landlock, seccomp, leases) and no scaler (sessions are created per request; leases in `computer-session`); (b) **cart-rs**: a CART container format — "storing and transferring malware in a safe way … encrypting it with rc4 to prevent accidental execution … zipped with zlib" (`cart-rs/README.md:1-5`) — the idea of a sealed artefact wrapper for sample ingress; cubicle's audit chain already seals *events*, not *samples* (`docs/desktop/computers/audit.md`: append-only `audit.log`, Ed25519 signed head anchors, replicator); (c) thorium's `search-streamer` (full-text search over results) — cubicle has no result index (searched docs for malware, pcap, forensic, zeek, yara: 0 hits). Not yet: a dependency on any thorium crate (api/agent are binaries wired to Thorium's API and k8s operator). |
| Malcolm (2,669★; layout read at `main`: docs 361, malcolm-iso 221, scripts 217, shared 208, dashboards 199, logstash 196, strelka 87, nginx 55, arkime 31, zeek 29, netbox 26, suricata 17, filebeat 15, opensearch-config 12, file-upload 9, pcap-capture 6) | Apache-2.0 (Battelle) | **RESEARCH** | A network-forensics appliance: Zeek + Suricata + Arkime + Strelka (file scanning) + Logstash + OpenSearch, hedgehog-raspi and a malcolm-iso. Lift as ideas: (a) per-session **pcap capture at the egress boundary** — cubicle already owns that boundary (`computer-oci/src/egress.rs`, `computer-exec/src/wasm/egress.rs`, nftables in `deploy/computers-host/roles/computers_egress/templates/computers.nft.j2`) but captures nothing; (b) the **logstash pipeline-per-source** layout (`logstash/pipelines/{zeek,suricata,beats,filescan,enrichment}`) as the shape for a session-event pipeline into VictoriaLogs; (c) Strelka-style file scanning as a consumer of cubicle samples — talon's tree scanner is the Rust-native candidate (no sandbox in talon by design, README "No sandbox and no exploitation"). Not yet: Zeek/Suricata/Arkime as dependencies — a full appliance; the cubicle tier for hostile samples is the micro-VM (`docs/desktop/computers/oci.md:3-6`: "for hostile tenants use the micro-VM tier"). |
| eleVADR (Zeek + 75 detection modules over PCAP) | none (README badge says CC0, no file) | **RESEARCH** (format reference only) | The eleVADR JSON report is the format idea for a per-session network findings report. Unlicensed: not vendored. | 
| network-architecture-verification-and-validation (NAVV: PCAP/Zeek → spreadsheet, Purdue model, eleVADR JSON) | BSD-3-Clause | **RESEARCH** | The auto-segmentation / Purdue-level idea maps onto our netns-per-session segmentation (`computer-oci`: per-session netns, deny-by-default egress). Last push 2026-07-10 — stale. |

## 3. Ordered build list — the five proposed follow-ups

Each is one Operately item; "done means" is one line. Owner order is served in this order:
detection plane (ask 3), caretaker (ask 2), webfold (asks 1 and 3), talon (ask 1).

| # | Item title | Repo | Done means |
|---|---|---|---|
| **F1** | Detection-plane config skeleton: `deploy/stack/detection-plane/` (wazuh `local_rules.xml` + agent log collector, Tetragon `smtp-egress` policy, vmalert `webfold-surface` + `mail-auth` rule groups) | webfold-saas-api | `galvanize-playbook --check` (or the stack's lint) accepts the directory; every Wazuh rule id is inside 100000–120000; each vmalert rule names an existing metric or is marked `# TODO metric: <exporter item>`; no text copied from Wazuh's GPL ruleset or an unlicensed CISA repo (grep-checked in CI). |
| **F2** | caretaker-datasource: vulnrichment reader (`src/vulnrichment.rs`, typed against `CVE_RECORD` ADP container; SSVC Exploitation + KEV membership) → planner priority | caretaker | `cargo test -p caretaker-datasource` has a fixture parsed from a real `cisagov/vulnrichment` record (CC0, committed under `tests/fixtures/vulnrichment/` with NOTICE) asserting the SSVC `Exploitation` value, and caretaker-planner's ordering test shows a KEV/`active` advisory outranking a higher-CVSS `none` one. |
| **F3** | webfold-seo: pshtt-shaped HTTPS endpoint report (four endpoints root/www × http/https, redirect-chain classification, `includeSubDomains`/`preload`, chain-shape findings from `TlsFacts`) + pshtt-compatible JSON emitter | webfold | A `webfold-seo` test runs the audit against a fixture pair (http root redirecting / not redirecting) and asserts the pshtt-shaped JSON keys `redirect_eventually_to_https`, `hsts_preload`, `https_bad_chain` exist with values; `SECURITY_*` finding ids unchanged; ATTRIBUTION.md credits cisagov/pshtt (CC0) for the field model. |
| **F4** | webfold-seo: mail-auth probe (MX + TXT DMARC/SPF via the dns face, one STARTTLS handshake per MX) emitting trustymail-shaped rows | webfold | `cargo test -p webfold-seo` proves four fixture zones (no DMARC, DMARC p=none, DMARC p=reject, SPF present) and a local SMTP fixture that offers / refuses STARTTLS; rows carry the trustymail column names the saver ingests; `src/dns/spf_expand.rs` is reused, not duplicated. |
| **F5** | talon: top-level `detection.keywords` as a first-class `SigmaRule` + CISA-shaped fixtures of our own authorship + `tests/fixtures/playbooks/vdp-scanner/` (CC0 role) | talon | `cargo test --lib` has a `keywords:`-only rule parsing through `parse_sigma_rule` (no fallback) and firing on a raw log line; the three re-authored CISA-shaped files live under `tests/fixtures/sigma/cisa-shape/` with a README stating they are original text in CISA's shape (not copies); `talon-scan tests/fixtures/playbooks/vdp-scanner` exits 0. |

Sixth, conditional (not in the five): **F6** Galvanize — port `ansible-role-wazuh-agent` (CC0) as
`examples/roles/wazuh_agent/`, which first needs `lookup('first_found')`, task-level `environment:`
and distribution facts proven or added; done means `cargo test -p galvanize-playbook
roles_and_tasks` runs the role against a fake package manager and the engine test records the
`WAZUH_MANAGER` environment. Also outside the five: CSAF signature verification in
`caretaker-datasource/src/vex.rs` (low; the gate's trust is the feed origin today, `:19`).

## 4. Searches that found nothing (the negative evidence, in full)

- webfold (4,952 files): vuln, cve, osv, advisory, sbom, ssvc, epss, enrich → no data face; cdn,
  cloudflare, fastly, cloudfront → no CDN detection; dmarc, starttls, spf, mailauth, mx_ → only
  `src/dns/spf_expand.rs`.
- talon: dmarc, starttls, spf in `src/`, README, SCANNING.md → 0 hits.
- caretaker (1,537 files): ssvc, epss, kev, cvss, vulnrich in paths → 0; same tokens in
  `advisory.rs`, `rustsec.rs`, `lib.rs` → 0. maester, scuba in paths → 0 (Maester lives in the VDP repo).
- webfold-ai org code search: `maester` → 0; `tetragon` → 0 in our org; `vmalert` → 0.
- Detection-plane trees (webfold-saas-api 924, peregrine-sre 1,921, fleet-daemon 32,
  sre-alerting 12, fleet-health 20, hosting-runtime 715, webfold-ai/0security 4,450,
  0sec-labs/0security 5,291): wazuh → 1 hit (`SEGMENTS.md:499`); cilium, tetragon, hubble, falco,
  suricata, zeek → 0; victoria → peregrine-sre's VictoriaLogs integration only.
- Galvanize code search (webfold-ai/Galvanize): `first_found` → 0, `omit` → 0.
- cubicle (515 files): malware, pcap, forensic, zeek, yara in paths → 0.
- Tasmanian-Cloud/vulnerability-disclosure (66 files): banner, motd → 0; google, aws, gcp → 0.
