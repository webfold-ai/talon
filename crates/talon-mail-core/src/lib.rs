//! talon-mail-core: the finding model, the DNS resolver seam, the fetcher seam,
//! record helpers and the three output writers shared by every Talon Mail tool.
//!
//! Nothing in this crate talks to the network by itself: `HickoryResolver`
//! and `UreqFetcher` are the live implementations, `StaticResolver` and
//! `StaticFetcher` are the fixture implementations every unit test uses.

pub mod domain;
pub mod fetch;
pub mod finding;
pub mod output;
pub mod resolver;
pub mod tags;
pub mod util;

pub use fetch::{Fetched, Fetcher, StaticFetcher, UreqFetcher};
pub use finding::{Finding, Grade, Report, Severity};
pub use resolver::{
    Answer, HickoryResolver, Rcode, Rdata, Record, RecordType, ResolveError, Resolver,
    StaticResolver,
};
pub use tags::TagList;
