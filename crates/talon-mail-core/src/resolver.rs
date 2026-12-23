//! The DNS resolver seam.
//!
//! Every check takes a `&dyn Resolver`, never a concrete client. The CLI
//! passes [`HickoryResolver`] (live), every unit test passes
//! [`StaticResolver`] (fixtures). mail-auth is wrapped by the same seam in
//! `talon-mail-mailtest`, so SPF, DKIM and DMARC evaluation run against fixtures
//! in tests and against hickory live.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The record types Talon Mail asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordType {
    /// IPv4 address.
    A,
    /// IPv6 address.
    Aaaa,
    /// Text record.
    Txt,
    /// Mail exchange.
    Mx,
    /// Name server.
    Ns,
    /// Start of authority.
    Soa,
    /// Reverse pointer.
    Ptr,
    /// Certification Authority Authorization.
    Caa,
    /// Delegation signer.
    Ds,
}

impl RecordType {
    /// The presentation name (`A`, `AAAA`, `TXT`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Txt => "TXT",
            RecordType::Mx => "MX",
            RecordType::Ns => "NS",
            RecordType::Soa => "SOA",
            RecordType::Ptr => "PTR",
            RecordType::Caa => "CAA",
            RecordType::Ds => "DS",
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One parsed resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Owner name, lowercase without the trailing dot.
    pub name: String,
    /// Time to live in seconds.
    pub ttl: u32,
    /// The record data.
    pub data: Rdata,
}

/// Record data as Talon Mail uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    /// An A record.
    A(Ipv4Addr),
    /// A AAAA record.
    Aaaa(Ipv6Addr),
    /// A TXT record: the character-strings in order, as the wire carries them.
    Txt(Vec<String>),
    /// An MX record.
    Mx {
        /// Preference, lower is preferred.
        preference: u16,
        /// Exchange host.
        exchange: String,
    },
    /// An NS record.
    Ns(String),
    /// A SOA record (the fields Talon Mail reads).
    Soa {
        /// Primary name server.
        mname: String,
        /// Responsible mailbox.
        rname: String,
        /// Zone serial.
        serial: u32,
    },
    /// A PTR record.
    Ptr(String),
    /// A CAA record.
    Caa {
        /// Critical flag bit plus reserved flags.
        flags: u8,
        /// Property tag (`issue`, `iodef`, ...).
        tag: String,
        /// Property value.
        value: String,
    },
    /// A DS record.
    Ds {
        /// Key tag.
        key_tag: u16,
        /// Algorithm number.
        algorithm: u8,
        /// Digest type.
        digest_type: u8,
        /// Digest in uppercase hex.
        digest: String,
    },
}

/// The response code of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rcode {
    /// The name answered (possibly with no records of that type).
    #[default]
    NoError,
    /// The name does not exist.
    NxDomain,
    /// The server failed.
    ServFail,
    /// The server refused the query.
    Refused,
}

/// One answer: the response code plus the records in the answer section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answer {
    /// Response code.
    pub rcode: Rcode,
    /// Answer records.
    pub records: Vec<Record>,
}

impl Answer {
    /// A NOERROR answer with no records (NODATA).
    pub fn empty() -> Self {
        Answer::default()
    }

    /// An NXDOMAIN answer.
    pub fn nxdomain() -> Self {
        Answer {
            rcode: Rcode::NxDomain,
            records: Vec::new(),
        }
    }

    /// A SERVFAIL answer.
    pub fn servfail() -> Self {
        Answer {
            rcode: Rcode::ServFail,
            records: Vec::new(),
        }
    }

    /// True when the response code is NXDOMAIN.
    pub fn is_nxdomain(&self) -> bool {
        self.rcode == Rcode::NxDomain
    }

    /// True when the answer has no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Each TXT record with its character-strings concatenated (the DNS TXT
    /// semantic: the strings of one record are one value).
    pub fn txt(&self) -> Vec<String> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Txt(strings) => Some(strings.concat()),
                _ => None,
            })
            .collect()
    }

    /// Each TXT record as its list of character-strings (for the 255-octet
    /// splitting check).
    pub fn txt_strings(&self) -> Vec<Vec<String>> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Txt(strings) => Some(strings.clone()),
                _ => None,
            })
            .collect()
    }

    /// The MX records as `(preference, exchange)`.
    pub fn mx(&self) -> Vec<(u16, String)> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Mx {
                    preference,
                    exchange,
                } => Some((*preference, exchange.clone())),
                _ => None,
            })
            .collect()
    }

    /// The A addresses.
    pub fn a(&self) -> Vec<Ipv4Addr> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::A(ip) => Some(*ip),
                _ => None,
            })
            .collect()
    }

    /// The AAAA addresses.
    pub fn aaaa(&self) -> Vec<Ipv6Addr> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Aaaa(ip) => Some(*ip),
                _ => None,
            })
            .collect()
    }

    /// The name server names.
    pub fn ns(&self) -> Vec<String> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Ns(name) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    /// The PTR names.
    pub fn ptr(&self) -> Vec<String> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Ptr(name) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    /// The SOA records as `(mname, rname, serial)`.
    pub fn soa(&self) -> Vec<(String, String, u32)> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Soa {
                    mname,
                    rname,
                    serial,
                } => Some((mname.clone(), rname.clone(), *serial)),
                _ => None,
            })
            .collect()
    }

    /// The DS records as `(key_tag, algorithm, digest_type, digest)`.
    pub fn ds(&self) -> Vec<(u16, u8, u8, String)> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Ds {
                    key_tag,
                    algorithm,
                    digest_type,
                    digest,
                } => Some((*key_tag, *algorithm, *digest_type, digest.clone())),
                _ => None,
            })
            .collect()
    }

    /// The CAA records as `(flags, tag, value)`.
    pub fn caa(&self) -> Vec<(u8, String, String)> {
        self.records
            .iter()
            .filter_map(|r| match &r.data {
                Rdata::Caa { flags, tag, value } => Some((*flags, tag.clone(), value.clone())),
                _ => None,
            })
            .collect()
    }
}

/// A resolution failure (the query could not be made or the transport broke).
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The DNS layer returned an error that is not a response code.
    #[error("dns error: {0}")]
    Dns(String),
    /// The query timed out.
    #[error("dns query timed out")]
    Timeout,
    /// The record type is not supported by this resolver.
    #[error("unsupported record type: {0}")]
    Unsupported(RecordType),
}

/// A synchronous DNS resolver.
///
/// Implementations must be usable from one thread at a time; Talon Mail checks
/// are synchronous. `is_live` tells a check whether reverse DNS and other
/// optional enrichment may be attempted.
pub trait Resolver: Send + Sync {
    /// Resolve `name` for `rtype`. A name that does not exist is
    /// `Ok(Answer::nxdomain())`; a transport failure is `Err`.
    fn resolve(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError>;

    /// Resolve `name` through one specific nameserver address.
    ///
    /// Used by `health check` to ask each NS for the zone's SOA (a lame
    /// delegation). The default is [`ResolveError::Unsupported`]: a resolver
    /// that cannot target a server must say so rather than silently answer
    /// from somewhere else.
    fn resolve_at(
        &self,
        _server: IpAddr,
        _name: &str,
        rtype: RecordType,
    ) -> Result<Answer, ResolveError> {
        Err(ResolveError::Unsupported(rtype))
    }

    /// True for a network-backed resolver.
    fn is_live(&self) -> bool {
        false
    }
}

impl<T: Resolver + ?Sized> Resolver for &T {
    fn resolve(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError> {
        (**self).resolve(name, rtype)
    }

    fn resolve_at(
        &self,
        server: IpAddr,
        name: &str,
        rtype: RecordType,
    ) -> Result<Answer, ResolveError> {
        (**self).resolve_at(server, name, rtype)
    }

    fn is_live(&self) -> bool {
        (**self).is_live()
    }
}

impl<T: Resolver + ?Sized> Resolver for Box<T> {
    fn resolve(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError> {
        (**self).resolve(name, rtype)
    }

    fn resolve_at(
        &self,
        server: IpAddr,
        name: &str,
        rtype: RecordType,
    ) -> Result<Answer, ResolveError> {
        (**self).resolve_at(server, name, rtype)
    }

    fn is_live(&self) -> bool {
        (**self).is_live()
    }
}

/// Normalise a name for the fixture map: lowercase, no trailing dot.
pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A resolver backed by a fixed map of answers, for tests and for the
/// generators' round-trip through their own checker.
#[derive(Debug, Clone, Default)]
pub struct StaticResolver {
    entries: BTreeMap<(String, RecordType), Answer>,
    name_defaults: BTreeMap<String, Rcode>,
}

impl StaticResolver {
    /// An empty resolver: every name answers NOERROR with no records.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert one answer.
    pub fn insert(&mut self, name: &str, rtype: RecordType, answer: Answer) -> &mut Self {
        self.entries.insert((normalize_name(name), rtype), answer);
        self
    }

    /// Add TXT record(s). Each argument is one TXT record; its strings are
    /// sent as separate character-strings.
    pub fn txt(&mut self, name: &str, records: &[&[&str]]) -> &mut Self {
        let records = records
            .iter()
            .map(|strings| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Txt(strings.iter().map(|s| s.to_string()).collect()),
            })
            .collect();
        self.insert(
            name,
            RecordType::Txt,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add one TXT record from a single string.
    pub fn txt_one(&mut self, name: &str, value: &str) -> &mut Self {
        self.txt(name, &[&[value]])
    }

    /// Add MX records as `(preference, exchange)`.
    pub fn mx(&mut self, name: &str, records: &[(u16, &str)]) -> &mut Self {
        let records = records
            .iter()
            .map(|(preference, exchange)| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Mx {
                    preference: *preference,
                    exchange: exchange.to_string(),
                },
            })
            .collect();
        self.insert(
            name,
            RecordType::Mx,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add A records.
    pub fn a(&mut self, name: &str, addrs: &[&str]) -> &mut Self {
        let records = addrs
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .map(|ip| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::A(ip),
            })
            .collect();
        self.insert(
            name,
            RecordType::A,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add AAAA records.
    pub fn aaaa(&mut self, name: &str, addrs: &[&str]) -> &mut Self {
        let records = addrs
            .iter()
            .filter_map(|s| s.parse::<Ipv6Addr>().ok())
            .map(|ip| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Aaaa(ip),
            })
            .collect();
        self.insert(
            name,
            RecordType::Aaaa,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add NS records.
    pub fn ns(&mut self, name: &str, servers: &[&str]) -> &mut Self {
        let records = servers
            .iter()
            .map(|s| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Ns(normalize_name(s)),
            })
            .collect();
        self.insert(
            name,
            RecordType::Ns,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add a SOA record.
    pub fn soa(&mut self, name: &str, mname: &str, rname: &str, serial: u32) -> &mut Self {
        self.insert(
            name,
            RecordType::Soa,
            Answer {
                rcode: Rcode::NoError,
                records: vec![Record {
                    name: normalize_name(name),
                    ttl: 3600,
                    data: Rdata::Soa {
                        mname: normalize_name(mname),
                        rname: normalize_name(rname),
                        serial,
                    },
                }],
            },
        )
    }

    /// Add PTR records.
    pub fn ptr(&mut self, name: &str, targets: &[&str]) -> &mut Self {
        let records = targets
            .iter()
            .map(|s| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Ptr(normalize_name(s)),
            })
            .collect();
        self.insert(
            name,
            RecordType::Ptr,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add DS records as `(key_tag, algorithm, digest_type, digest)`.
    pub fn ds(&mut self, name: &str, records: &[(u16, u8, u8, &str)]) -> &mut Self {
        let records = records
            .iter()
            .map(|(key_tag, algorithm, digest_type, digest)| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Ds {
                    key_tag: *key_tag,
                    algorithm: *algorithm,
                    digest_type: *digest_type,
                    digest: digest.to_uppercase(),
                },
            })
            .collect();
        self.insert(
            name,
            RecordType::Ds,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Add CAA records as `(flags, tag, value)`.
    pub fn caa(&mut self, name: &str, records: &[(u8, &str, &str)]) -> &mut Self {
        let records = records
            .iter()
            .map(|(flags, tag, value)| Record {
                name: normalize_name(name),
                ttl: 3600,
                data: Rdata::Caa {
                    flags: *flags,
                    tag: tag.to_string(),
                    value: value.to_string(),
                },
            })
            .collect();
        self.insert(
            name,
            RecordType::Caa,
            Answer {
                rcode: Rcode::NoError,
                records,
            },
        )
    }

    /// Make every query for `name` answer with `rcode`.
    pub fn name_rcode(&mut self, name: &str, rcode: Rcode) -> &mut Self {
        self.name_defaults.insert(normalize_name(name), rcode);
        self
    }

    /// Make `name` NXDOMAIN for every record type.
    pub fn nxdomain(&mut self, name: &str) -> &mut Self {
        self.name_rcode(name, Rcode::NxDomain)
    }
}

impl Resolver for StaticResolver {
    /// The fixture has one answer per name and type: every nameserver sees
    /// the same map. A test that wants a lame NS simply leaves the SOA out.
    fn resolve_at(
        &self,
        _server: IpAddr,
        name: &str,
        rtype: RecordType,
    ) -> Result<Answer, ResolveError> {
        self.resolve(name, rtype)
    }

    fn resolve(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError> {
        let name = normalize_name(name);
        if let Some(answer) = self.entries.get(&(name.clone(), rtype)) {
            return Ok(answer.clone());
        }
        if let Some(rcode) = self.name_defaults.get(&name) {
            return Ok(Answer {
                rcode: *rcode,
                records: Vec::new(),
            });
        }
        Ok(Answer::empty())
    }
}

/// The live resolver: hickory-resolver over UDP/TCP, driven synchronously.
///
/// The tokio runtime is owned by the resolver; do not construct this inside
/// an existing tokio runtime (the CLI is synchronous by design).
pub struct HickoryResolver {
    runtime: tokio::runtime::Runtime,
    resolver: hickory_resolver::TokioResolver,
}

impl fmt::Debug for HickoryResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HickoryResolver").finish_non_exhaustive()
    }
}

impl HickoryResolver {
    /// Build a resolver.
    ///
    /// `server` overrides the system resolver (the CLI's `--resolver`);
    /// `timeout` is the per-query timeout; `dnssec` turns on validation (the
    /// `dnssec` feature is compiled in, so DNSSEC state is available).
    pub fn new(
        server: Option<IpAddr>,
        timeout: Duration,
        dnssec: bool,
    ) -> Result<Self, ResolveError> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use hickory_resolver::TokioResolver;

        let config = match server {
            Some(ip) => ResolverConfig::from_parts(
                None,
                Vec::new(),
                vec![NameServerConfig::udp_and_tcp(ip)],
            ),
            None => {
                let (config, _) = hickory_resolver::system_conf::read_system_conf()
                    .map_err(|e| ResolveError::Dns(e.to_string()))?;
                config
            }
        };
        let mut options = ResolverOpts::default();
        options.timeout = timeout;
        options.attempts = 2;
        options.validate = dnssec;
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(options)
            .build()
            .map_err(|e| ResolveError::Dns(e.to_string()))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| ResolveError::Dns(e.to_string()))?;
        Ok(HickoryResolver { runtime, resolver })
    }

    fn query(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError> {
        use hickory_resolver::proto::rr::RecordType as HRecordType;
        let htype = match rtype {
            RecordType::A => HRecordType::A,
            RecordType::Aaaa => HRecordType::AAAA,
            RecordType::Txt => HRecordType::TXT,
            RecordType::Mx => HRecordType::MX,
            RecordType::Ns => HRecordType::NS,
            RecordType::Soa => HRecordType::SOA,
            RecordType::Ptr => HRecordType::PTR,
            RecordType::Caa => HRecordType::CAA,
            RecordType::Ds => HRecordType::DS,
        };
        let lookup = self
            .runtime
            .block_on(self.resolver.lookup(name.to_string(), htype));
        match lookup {
            Ok(lookup) => Ok(Answer {
                rcode: Rcode::NoError,
                records: lookup
                    .answers()
                    .iter()
                    .filter_map(map_hickory_record)
                    .collect(),
            }),
            Err(err) if err.is_nx_domain() => Ok(Answer::nxdomain()),
            Err(err) if err.is_no_records_found() => Ok(Answer::empty()),
            Err(err) if err.is_transport_error() => Err(ResolveError::Timeout),
            Err(err) => Err(ResolveError::Dns(err.to_string())),
        }
    }
}

impl Resolver for HickoryResolver {
    fn resolve(&self, name: &str, rtype: RecordType) -> Result<Answer, ResolveError> {
        self.query(name, rtype)
    }

    fn resolve_at(
        &self,
        server: IpAddr,
        name: &str,
        rtype: RecordType,
    ) -> Result<Answer, ResolveError> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use hickory_resolver::proto::rr::RecordType as HRecordType;
        use hickory_resolver::TokioResolver;

        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::udp_and_tcp(server)],
        );
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(ResolverOpts::default())
            .build()
            .map_err(|e| ResolveError::Dns(e.to_string()))?;
        let htype = match rtype {
            RecordType::Soa => HRecordType::SOA,
            RecordType::A => HRecordType::A,
            RecordType::Aaaa => HRecordType::AAAA,
            RecordType::Txt => HRecordType::TXT,
            RecordType::Mx => HRecordType::MX,
            RecordType::Ns => HRecordType::NS,
            RecordType::Ptr => HRecordType::PTR,
            RecordType::Caa => HRecordType::CAA,
            RecordType::Ds => HRecordType::DS,
        };
        match self
            .runtime
            .block_on(resolver.lookup(name.to_string(), htype))
        {
            Ok(lookup) => Ok(Answer {
                rcode: Rcode::NoError,
                records: lookup
                    .answers()
                    .iter()
                    .filter_map(map_hickory_record)
                    .collect(),
            }),
            Err(err) if err.is_nx_domain() => Ok(Answer::nxdomain()),
            Err(err) if err.is_no_records_found() => Ok(Answer::empty()),
            Err(err) if err.is_transport_error() => Err(ResolveError::Timeout),
            Err(err) => Err(ResolveError::Dns(err.to_string())),
        }
    }

    fn is_live(&self) -> bool {
        true
    }
}

fn map_hickory_record(record: &hickory_resolver::proto::rr::Record) -> Option<Record> {
    use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
    use hickory_resolver::proto::rr::RData;
    let data = match &record.data {
        RData::A(a) => Rdata::A(a.0),
        RData::AAAA(a) => Rdata::Aaaa(a.0),
        RData::TXT(txt) => Rdata::Txt(
            txt.txt_data
                .iter()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect(),
        ),
        RData::MX(mx) => Rdata::Mx {
            preference: mx.preference,
            exchange: normalize_name(&mx.exchange.to_string()),
        },
        RData::NS(ns) => Rdata::Ns(normalize_name(&ns.0.to_string())),
        RData::PTR(ptr) => Rdata::Ptr(normalize_name(&ptr.0.to_string())),
        RData::SOA(soa) => Rdata::Soa {
            mname: normalize_name(&soa.mname.to_string()),
            rname: normalize_name(&soa.rname.to_string()),
            serial: soa.serial,
        },
        RData::CAA(caa) => Rdata::Caa {
            flags: u8::from(caa.issuer_critical) | caa.reserved_flags,
            tag: caa.tag.clone(),
            value: String::from_utf8_lossy(&caa.value).into_owned(),
        },
        RData::DNSSEC(DNSSECRData::DS(ds)) => Rdata::Ds {
            key_tag: ds.key_tag(),
            algorithm: u8::from(ds.algorithm()),
            digest_type: u8::from(ds.digest_type()),
            digest: ds
                .digest()
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
        },
        _ => return None,
    };
    Some(Record {
        name: normalize_name(&record.name.to_string()),
        ttl: record.ttl,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_txt_joins_multi_string_records() {
        let mut r = StaticResolver::new();
        r.txt(
            "_dmarc.example.com",
            &[&["v=DMARC1; p=none; ", "rua=mailto:a@example.com"]],
        );
        let answer = r.resolve("_DMARC.example.com.", RecordType::Txt).unwrap();
        assert_eq!(
            answer.txt(),
            vec!["v=DMARC1; p=none; rua=mailto:a@example.com"]
        );
        assert_eq!(answer.txt_strings()[0].len(), 2);
    }

    #[test]
    fn static_missing_name_is_nodata_and_explicit_nxdomain() {
        let mut r = StaticResolver::new();
        assert_eq!(
            r.resolve("absent.example", RecordType::Txt).unwrap().rcode,
            Rcode::NoError
        );
        r.nxdomain("absent.example");
        assert!(r
            .resolve("absent.example", RecordType::A)
            .unwrap()
            .is_nxdomain());
    }

    #[test]
    fn static_mx_and_addresses() {
        let mut r = StaticResolver::new();
        r.mx(
            "example.com",
            &[(10, "mx1.example.com"), (20, "mx2.example.com")],
        );
        r.a("mx1.example.com", &["192.0.2.1"]);
        assert_eq!(
            r.resolve("example.com", RecordType::Mx).unwrap().mx()[0].0,
            10
        );
        assert_eq!(
            r.resolve("mx1.example.com", RecordType::A).unwrap().a(),
            vec![Ipv4Addr::new(192, 0, 2, 1)]
        );
    }

    #[test]
    fn record_type_names() {
        assert_eq!(RecordType::Aaaa.to_string(), "AAAA");
        assert_eq!(RecordType::Txt.to_string(), "TXT");
    }
}
