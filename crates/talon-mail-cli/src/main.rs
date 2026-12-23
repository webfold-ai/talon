//! The Talon Mail binary: one subcommand per tool.
//!
//! Global options: `--json` (JSON output), `--sarif <file>` (write SARIF
//! 2.1.0), `--table` (the default), `--resolver <ip>` (override the system
//! resolver) and `--timeout <s>`. A report with an error finding exits 2, so a
//! scan can gate CI; a clean report exits 0.

use clap::{Args, Parser, Subcommand};
use std::error::Error;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use talon_mail_core::{output, HickoryResolver, RecordType, Report, Resolver, UreqFetcher};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(
    name = "talon-mail",
    version,
    about = "Email-authentication posture, reports and domain intelligence"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    /// Print the report as JSON (talon.mail.report/v1).
    #[arg(long, global = true)]
    json: bool,
    /// Write SARIF 2.1.0 to this file.
    #[arg(long, global = true, value_name = "FILE")]
    sarif: Option<PathBuf>,
    /// Print the table form (the default).
    #[arg(long, global = true)]
    table: bool,
    /// Use this DNS server instead of the system resolver.
    #[arg(long, global = true, value_name = "IP")]
    resolver: Option<IpAddr>,
    /// Per-query / per-request timeout in seconds.
    #[arg(long, global = true, default_value_t = 10)]
    timeout: u64,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum Commands {
    /// DMARC record checker and generator.
    Dmarc {
        #[command(subcommand)]
        command: DmarcCommand,
    },
    /// SPF record checker and generator (with flattening).
    Spf {
        #[command(subcommand)]
        command: SpfCommand,
    },
    /// DKIM key-record checker and key generator.
    Dkim {
        #[command(subcommand)]
        command: DkimCommand,
    },
    /// MTA-STS record/policy checker and generator.
    Mtasts {
        #[command(subcommand)]
        command: MtastsCommand,
    },
    /// SMTP TLS Reporting record checker.
    Tlsrpt {
        #[command(subcommand)]
        command: TlsrptCommand,
    },
    /// BIMI record checker, generator and logo converter.
    Bimi {
        #[command(subcommand)]
        command: BimiCommand,
    },
    /// DMARC report analyzer (XML, zip, gzip, eml, TLS-RPT JSON).
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    /// Email tester: evaluate an eml offline.
    Mail {
        #[command(subcommand)]
        command: MailCommand,
    },
    /// DNSBL / URIBL checker.
    Blocklist {
        #[command(subcommand)]
        command: BlocklistCommand,
    },
    /// Domain health scorecard.
    Health {
        #[command(subcommand)]
        command: HealthCommand,
    },
    /// Lookalike domain checker.
    Lookalike {
        #[command(subcommand)]
        command: LookalikeCommand,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum DmarcCommand {
    /// Check a domain's DMARC record.
    Check { domain: String },
    /// Generate a DMARC record and round-trip it through the checker.
    Generate(DmarcGenerate),
}

#[derive(Args)]
struct DmarcGenerate {
    #[arg(long)]
    domain: String,
    #[arg(long, default_value = "none")]
    policy: String,
    #[arg(long)]
    sp: Option<String>,
    #[arg(long, action = clap::ArgAction::Append)]
    rua: Vec<String>,
    #[arg(long, action = clap::ArgAction::Append)]
    ruf: Vec<String>,
    #[arg(long)]
    adkim: Option<String>,
    #[arg(long)]
    aspf: Option<String>,
    #[arg(long)]
    pct: Option<u16>,
    #[arg(long)]
    fo: Option<String>,
    #[arg(long)]
    rf: Option<String>,
    #[arg(long)]
    ri: Option<u32>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum SpfCommand {
    /// Check a domain's SPF record.
    Check { domain: String },
    /// Generate an SPF record, optionally flattened.
    Generate(SpfGenerate),
}

#[derive(Args)]
struct SpfGenerate {
    #[arg(long)]
    domain: String,
    #[arg(long, action = clap::ArgAction::Append)]
    include: Vec<String>,
    #[arg(long, action = clap::ArgAction::Append)]
    ip4: Vec<String>,
    #[arg(long, action = clap::ArgAction::Append)]
    ip6: Vec<String>,
    #[arg(long)]
    a: bool,
    #[arg(long)]
    mx: bool,
    #[arg(long, default_value = "fail")]
    all: String,
    /// Resolve includes and mx to IP networks and emit only ip4/ip6.
    #[arg(long)]
    flatten: bool,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum DkimCommand {
    /// Check the DKIM key record of one or more selectors.
    Check(DkimCheck),
    /// Generate a key pair (or read an existing public key) and print the record.
    Generate(DkimGenerate),
}

#[derive(Args)]
struct DkimCheck {
    #[arg(long)]
    domain: String,
    #[arg(long = "selector", action = clap::ArgAction::Append)]
    selectors: Vec<String>,
    /// Verify this message's signatures live.
    #[arg(long)]
    eml: Option<PathBuf>,
}

#[derive(Args)]
struct DkimGenerate {
    #[arg(long)]
    domain: String,
    #[arg(long, default_value = "default")]
    selector: String,
    #[arg(long, default_value_t = 2048)]
    bits: usize,
    #[arg(long)]
    ed25519: bool,
    /// An existing public key in PEM (RSA only).
    #[arg(long)]
    pubkey_file: Option<PathBuf>,
    /// Write the generated private key here (mode 0600), outside the repository.
    #[arg(long)]
    private_key: Option<PathBuf>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum MtastsCommand {
    /// Check the MTA-STS record and policy.
    Check {
        domain: String,
        /// A JSON state file remembering the previous policy id.
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// Generate the record and the policy file.
    Generate(MtastsGenerate),
}

#[derive(Args)]
struct MtastsGenerate {
    #[arg(long)]
    domain: String,
    #[arg(long, action = clap::ArgAction::Append)]
    mx: Vec<String>,
    #[arg(long, default_value = "enforce")]
    mode: String,
    #[arg(long, default_value_t = 604_800)]
    max_age: u64,
    #[arg(long, default_value = "1")]
    id: String,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum TlsrptCommand {
    /// Check the TLS-RPT record.
    Check { domain: String },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum BimiCommand {
    /// Check the BIMI record, logo and authority certificate.
    Check { domain: String },
    /// Generate the BIMI record and round-trip it through the checker.
    Generate(BimiGenerate),
    /// Validate, sanitise, hash (and preview) a logo.
    ConvertLogo(BimiConvert),
}

#[derive(Args)]
struct BimiGenerate {
    #[arg(long)]
    domain: String,
    #[arg(long)]
    logo_url: String,
    #[arg(long)]
    authority_url: Option<String>,
}

#[derive(Args)]
struct BimiConvert {
    /// The input SVG.
    in_svg: Option<PathBuf>,
    /// Write the sanitised SVG here instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Write 16/32/64/128 previews into this directory (needs the `previews` feature).
    #[arg(long)]
    previews: Option<PathBuf>,
    /// A PNG to wrap (reported non-compliant for BIMI, previews still produced).
    #[arg(long)]
    png: Option<PathBuf>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum ReportCommand {
    /// Analyze one DMARC aggregate/failure report or TLS-RPT JSON.
    Analyze {
        file: PathBuf,
        /// Enrich source IPs with PTR and Team Cymru ASN/origin.
        #[arg(long)]
        enrich: bool,
        /// A JSON state file of report ids already seen.
        #[arg(long)]
        state: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum MailCommand {
    /// Evaluate an eml: SPF, DKIM, DMARC, ARC and header signals.
    Test {
        file: PathBuf,
        /// Brand domains for the lookalike reverse match.
        #[arg(long, action = clap::ArgAction::Append)]
        brand: Vec<String>,
        /// A file of brand domains (one per line).
        #[arg(long)]
        brands_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum BlocklistCommand {
    /// Check an IPv4 address, IPv6 address or domain.
    Check { target: String },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum HealthCommand {
    /// The composed scorecard.
    Check {
        domain: String,
        #[arg(long = "selector", alias = "selectors", action = clap::ArgAction::Append)]
        selectors: Vec<String>,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup; boxing buys nothing here
enum LookalikeCommand {
    /// Generate and check lookalike candidates.
    Check {
        domain: String,
        /// A file of brand domains for the reverse match.
        #[arg(long)]
        against: Option<PathBuf>,
        /// Also query RDAP for registration data.
        #[arg(long)]
        rdap: bool,
        /// Fetch the HTTPS title of registered candidates.
        #[arg(long)]
        probe: bool,
        /// A brand domain (repeatable), in addition to --against.
        #[arg(long, action = clap::ArgAction::Append)]
        brand: Vec<String>,
    },
}

fn read_lines(path: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn live_resolver(server: Option<IpAddr>, timeout: u64) -> Result<HickoryResolver, Box<dyn Error>> {
    HickoryResolver::new(server, Duration::from_secs(timeout), false).map_err(|e| e.into())
}

fn live_fetcher(timeout: u64) -> UreqFetcher {
    UreqFetcher::new(Duration::from_secs(timeout), 10)
}

struct Output {
    json: bool,
    sarif: Option<PathBuf>,
}

fn finish(reports: &[Report], out: &Output) -> Result<i32, Box<dyn Error>> {
    if let Some(path) = &out.sarif {
        let value = output::to_sarif_multi(reports, VERSION);
        std::fs::write(path, serde_json::to_string_pretty(&value)?)?;
        println!("SARIF written to {}", path.display());
    }
    for report in reports {
        if out.json {
            println!("{}", output::to_json(report));
        } else if out.sarif.is_none() {
            print!("{}", output::to_table(report));
        }
    }
    Ok(if reports.iter().any(|r| r.errors() > 0) {
        2
    } else {
        0
    })
}

fn main() {
    let cli = Cli::parse();
    let out = Output {
        json: cli.json,
        sarif: cli.sarif.clone(),
    };
    let timeout = cli.timeout;
    let server = cli.resolver;
    let code = match run(cli.command, &out, server, timeout) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("talon-mail: {err}");
            1
        }
    };
    std::process::exit(code);
}

fn run(
    command: Commands,
    out: &Output,
    server: Option<IpAddr>,
    timeout: u64,
) -> Result<i32, Box<dyn Error>> {
    match command {
        Commands::Dmarc { command } => match command {
            DmarcCommand::Check { domain } => {
                let resolver = live_resolver(server, timeout)?;
                let report = talon_mail_dmarc::check(&domain, &resolver);
                finish(&[report], out)
            }
            DmarcCommand::Generate(args) => {
                let generated = talon_mail_dmarc::generate(&talon_mail_dmarc::GenerateOptions {
                    domain: args.domain,
                    policy: args.policy,
                    sp: args.sp,
                    rua: args.rua,
                    ruf: args.ruf,
                    adkim: args.adkim,
                    aspf: args.aspf,
                    pct: args.pct,
                    fo: args.fo,
                    rf: args.rf,
                    ri: args.ri,
                });
                if out.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "record_name": generated.record_name,
                            "value": generated.value,
                            "ttl": generated.ttl,
                            "notes": generated.notes,
                            "round_trip": output::to_json_value(&generated.report),
                        })
                    );
                } else {
                    println!("name:  {}", generated.record_name);
                    println!("value: {}", generated.value);
                    println!("ttl:   {}", generated.ttl);
                    for note in &generated.notes {
                        println!("note:  {note}");
                    }
                }
                finish(&[generated.report], out)
            }
        },
        Commands::Spf { command } => match command {
            SpfCommand::Check { domain } => {
                let resolver = live_resolver(server, timeout)?;
                let report = talon_mail_spf::check(&domain, &resolver);
                finish(&[report], out)
            }
            SpfCommand::Generate(args) => {
                let resolver = live_resolver(server, timeout)?;
                let generated = talon_mail_spf::generate(
                    &talon_mail_spf::GenerateOptions {
                        domain: args.domain,
                        includes: args.include,
                        ip4: args.ip4,
                        ip6: args.ip6,
                        a: args.a,
                        mx: args.mx,
                        all: args.all,
                        flatten: args.flatten,
                    },
                    &resolver,
                );
                if out.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "value": generated.value,
                            "lookups_before": generated.lookups_before,
                            "lookups_after": generated.lookups_after,
                            "elapsed_ms": generated.elapsed_ms,
                            "flattened": generated.flattened,
                            "notes": generated.notes,
                            "round_trip": output::to_json_value(&generated.report),
                        })
                    );
                } else {
                    println!("value:          {}", generated.value);
                    println!("lookups before: {}", generated.lookups_before);
                    println!("lookups after:  {}", generated.lookups_after);
                    println!("elapsed:        {} ms", generated.elapsed_ms);
                    for row in &generated.flattened {
                        println!("flattened:      {row}");
                    }
                    for note in &generated.notes {
                        println!("note:           {note}");
                    }
                }
                finish(&[generated.report], out)
            }
        },
        Commands::Dkim { command } => match command {
            DkimCommand::Check(args) => {
                let resolver = live_resolver(server, timeout)?;
                let report = talon_mail_dkim::check(
                    &talon_mail_dkim::CheckOptions {
                        domain: args.domain,
                        selectors: args.selectors,
                        eml: args.eml,
                    },
                    &resolver,
                );
                finish(&[report], out)
            }
            DkimCommand::Generate(args) => {
                let generated = talon_mail_dkim::generate(&talon_mail_dkim::GenerateOptions {
                    domain: args.domain,
                    selector: args.selector,
                    bits: args.bits,
                    ed25519: args.ed25519,
                    pubkey_file: args.pubkey_file,
                    private_key_path: args.private_key,
                })
                .map_err(|e| -> Box<dyn Error> { e.into() })?;
                if out.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "record_name": generated.record_name,
                            "value": generated.value,
                            "algorithm": generated.algorithm,
                            "key_bits": generated.key_bits,
                            "private_key_written": generated.private_key_written,
                            "notes": generated.notes,
                        })
                    );
                } else {
                    println!("name:  {}", generated.record_name);
                    println!("value: {}", generated.value);
                    println!("algorithm: {}", generated.algorithm);
                    if let Some(bits) = generated.key_bits {
                        println!("key bits:  {bits}");
                    }
                    if let Some(path) = &generated.private_key_written {
                        println!("private key written once to {path} (mode 0600; never logged, never commit it)");
                    }
                    for note in &generated.notes {
                        println!("note:  {note}");
                    }
                }
                Ok(0)
            }
        },
        Commands::Mtasts { command } => match command {
            MtastsCommand::Check { domain, state } => {
                let resolver = live_resolver(server, timeout)?;
                let fetcher = live_fetcher(timeout);
                let mut state_map = talon_mail_mtasts::State::new();
                if let Some(path) = &state {
                    if let Ok(text) = std::fs::read_to_string(path) {
                        state_map = serde_json::from_str(&text).unwrap_or_default();
                    }
                }
                let report =
                    talon_mail_mtasts::check(&domain, &resolver, &fetcher, Some(&mut state_map));
                if let Some(path) = &state {
                    std::fs::write(path, serde_json::to_string_pretty(&state_map)?)?;
                }
                finish(&[report], out)
            }
            MtastsCommand::Generate(args) => {
                let generated = talon_mail_mtasts::generate(&talon_mail_mtasts::GenerateOptions {
                    domain: args.domain,
                    mx: args.mx,
                    mode: args.mode,
                    max_age: args.max_age,
                    id: args.id,
                });
                if out.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "record_value": generated.record_value,
                            "policy": generated.policy,
                            "locations": generated.locations,
                            "cache_control": generated.cache_control,
                            "round_trip": output::to_json_value(&generated.report),
                        })
                    );
                } else {
                    println!("record: {}", generated.record_value);
                    println!("policy:\n{}", generated.policy);
                    for location in &generated.locations {
                        println!("publish: {location}");
                    }
                    println!("header:  {}", generated.cache_control);
                }
                finish(&[generated.report], out)
            }
        },
        Commands::Tlsrpt { command } => match command {
            TlsrptCommand::Check { domain } => {
                let resolver = live_resolver(server, timeout)?;
                let fetcher = live_fetcher(timeout);
                let report = talon_mail_tlsrpt::check(&domain, &resolver, &fetcher);
                finish(&[report], out)
            }
        },
        Commands::Bimi { command } => match command {
            BimiCommand::Check { domain } => {
                let resolver = live_resolver(server, timeout)?;
                let fetcher = live_fetcher(timeout);
                let report = talon_mail_bimi::check(&domain, &resolver, &fetcher);
                finish(&[report], out)
            }
            BimiCommand::Generate(args) => {
                let generated = talon_mail_bimi::generate(&talon_mail_bimi::GenerateOptions {
                    domain: args.domain,
                    logo_url: args.logo_url,
                    authority_url: args.authority_url,
                });
                if out.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "record_name": generated.record_name,
                            "value": generated.value,
                            "round_trip": output::to_json_value(&generated.report),
                        })
                    );
                } else {
                    println!("name:  {}", generated.record_name);
                    println!("value: {}", generated.value);
                }
                finish(&[generated.report], out)
            }
            BimiCommand::ConvertLogo(args) => {
                let svg = match &args.in_svg {
                    Some(path) => std::fs::read_to_string(path)?,
                    None => String::new(),
                };
                let png = match &args.png {
                    Some(path) => Some(std::fs::read(path)?),
                    None => None,
                };
                let conversion =
                    talon_mail_bimi::convert_logo(&svg, png.as_deref(), args.previews.as_deref());
                if let Some(path) = &args.out {
                    std::fs::write(path, &conversion.sanitized)?;
                    println!("sanitised SVG written to {}", path.display());
                } else {
                    println!("{}", conversion.sanitized);
                }
                for violation in &conversion.violations {
                    println!(
                        "violation: {} - {} [{}]",
                        violation.rule, violation.message, violation.reference
                    );
                }
                println!("sha256: {}", conversion.sha256);
                for preview in &conversion.previews {
                    println!("preview: {preview}");
                }
                for note in &conversion.notes {
                    println!("note: {note}");
                }
                Ok(if conversion.violations.is_empty() {
                    0
                } else {
                    2
                })
            }
        },
        Commands::Report { command } => match command {
            ReportCommand::Analyze {
                file,
                enrich,
                state,
            } => {
                let resolver = live_resolver(server, timeout)?;
                let bytes = std::fs::read(&file)?;
                let mut seen = talon_mail_report::SeenReports::new();
                if let Some(path) = &state {
                    if let Ok(text) = std::fs::read_to_string(path) {
                        let ids: Vec<String> = serde_json::from_str(&text).unwrap_or_default();
                        seen.extend(ids);
                    }
                }
                let report = talon_mail_report::analyze_bytes(
                    &file.display().to_string(),
                    &bytes,
                    &resolver,
                    Some(&mut seen),
                    enrich,
                );
                if let Some(path) = &state {
                    let ids: Vec<&String> = seen.iter().collect();
                    std::fs::write(path, serde_json::to_string_pretty(&ids)?)?;
                }
                finish(&[report], out)
            }
        },
        Commands::Mail { command } => match command {
            MailCommand::Test {
                file,
                brand,
                brands_file,
            } => {
                let raw = std::fs::read(&file)?;
                let mut brands = brand;
                if let Some(path) = &brands_file {
                    brands.extend(read_lines(path)?);
                }
                let authenticator = talon_mail_mailtest::authenticator_with_server(server)
                    .map_err(|e| -> Box<dyn Error> { e.into() })?;
                let resolver = live_resolver(server, timeout)?;
                let from_domain = mail_from_domain(&raw);
                let bimi = resolver
                    .resolve(&format!("default._bimi.{from_domain}"), RecordType::Txt)
                    .map(|answer| {
                        answer
                            .txt()
                            .iter()
                            .any(|t| t.trim_start().to_ascii_uppercase().starts_with("V=BIMI"))
                    })
                    .unwrap_or(false);
                let no_cache = mail_auth::dns::NoCache;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let report = runtime.block_on(talon_mail_mailtest::test_message(
                    &raw,
                    &authenticator,
                    &no_cache,
                    &brands,
                    bimi,
                ));
                finish(&[report], out)
            }
        },
        Commands::Blocklist { command } => match command {
            BlocklistCommand::Check { target } => {
                let resolver = live_resolver(server, timeout)?;
                let report = talon_mail_blocklist::check(&target, &resolver);
                finish(&[report], out)
            }
        },
        Commands::Health { command } => match command {
            HealthCommand::Check { domain, selectors } => {
                let resolver = live_resolver(server, timeout)?;
                let fetcher = live_fetcher(timeout);
                let probe = talon_mail_health::TcpProbe::default();
                let report = talon_mail_health::check(
                    &talon_mail_health::Options { domain, selectors },
                    &resolver,
                    &fetcher,
                    &probe,
                );
                finish(&[report], out)
            }
        },
        Commands::Lookalike { command } => match command {
            LookalikeCommand::Check {
                domain,
                against,
                rdap,
                probe,
                brand,
            } => {
                let resolver = live_resolver(server, timeout)?;
                let fetcher = live_fetcher(timeout);
                let mut brands = brand;
                if let Some(path) = &against {
                    brands.extend(read_lines(path)?);
                }
                let analysis = talon_mail_lookalike::check(
                    &talon_mail_lookalike::Options {
                        domain,
                        against: brands,
                        rdap,
                        probe,
                    },
                    &resolver,
                    &fetcher,
                );
                finish(&[analysis.report], out)
            }
        },
    }
}

fn mail_from_domain(raw: &[u8]) -> String {
    mail_parser::MessageParser::default()
        .parse(raw)
        .and_then(|message| {
            message.from().and_then(|a| match a {
                mail_parser::Address::List(list) => list
                    .first()
                    .and_then(|addr| addr.address())
                    .map(str::to_string),
                mail_parser::Address::Group(groups) => groups
                    .first()
                    .and_then(|g| g.addresses.first())
                    .and_then(|addr| addr.address())
                    .map(str::to_string),
            })
        })
        .and_then(|address| {
            address
                .rsplit_once('@')
                .map(|(_, d)| d.to_ascii_lowercase())
        })
        .unwrap_or_default()
}
