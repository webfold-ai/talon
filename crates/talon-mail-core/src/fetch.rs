//! The HTTP fetcher seam (MTA-STS policy, BIMI logo, BIMI authority
//! certificate, TLS-RPT rua, RDAP, lookalike probes).
//!
//! `UreqFetcher` is the live implementation; `StaticFetcher` is the fixture
//! implementation the unit tests use, so no test touches the network.

use std::collections::BTreeMap;
use std::time::Duration;

/// One HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The URL that was requested.
    pub url: String,
    /// The HTTP status code.
    pub status: u16,
    /// The `content-type` header, when the response carried one.
    pub content_type: Option<String>,
    /// The response body.
    pub body: Vec<u8>,
    /// Response headers, lowercased names.
    pub headers: BTreeMap<String, String>,
}

impl Fetched {
    /// Build a response.
    pub fn new(url: &str, status: u16, content_type: Option<&str>, body: &[u8]) -> Self {
        Fetched {
            url: url.to_string(),
            status,
            content_type: content_type.map(str::to_string),
            body: body.to_vec(),
            headers: BTreeMap::new(),
        }
    }

    /// Set one response header (builder style).
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .insert(name.to_ascii_lowercase(), value.to_string());
        self
    }

    /// One response header by lowercased name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// The body as UTF-8 (lossy).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// True for a 2xx status.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A fetch failure: no response at all (connection, TLS, timeout).
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The transport failed.
    #[error("http fetch failed: {0}")]
    Http(String),
    /// The request exceeded its budget.
    #[error("http fetch timed out")]
    Timeout,
}

/// A synchronous HTTP client.
pub trait Fetcher: Send + Sync {
    /// GET `url`.
    fn get(&self, url: &str) -> Result<Fetched, FetchError>;

    /// HEAD `url`, returning the status code.
    fn head(&self, url: &str) -> Result<u16, FetchError> {
        self.get(url).map(|f| f.status)
    }
}

impl<T: Fetcher + ?Sized> Fetcher for &T {
    fn get(&self, url: &str) -> Result<Fetched, FetchError> {
        (**self).get(url)
    }

    fn head(&self, url: &str) -> Result<u16, FetchError> {
        (**self).head(url)
    }
}

/// A fetcher backed by a fixed map, for tests and the generators' round-trip.
#[derive(Debug, Clone, Default)]
pub struct StaticFetcher {
    responses: BTreeMap<String, Fetched>,
}

impl StaticFetcher {
    /// An empty fetcher: every URL fails.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert one response.
    pub fn insert(&mut self, fetched: Fetched) -> &mut Self {
        self.responses.insert(fetched.url.clone(), fetched);
        self
    }

    /// Insert a 200 text response.
    pub fn text(&mut self, url: &str, content_type: &str, body: &str) -> &mut Self {
        self.insert(Fetched::new(url, 200, Some(content_type), body.as_bytes()))
    }

    /// Insert a response with an explicit status.
    pub fn status(&mut self, url: &str, status: u16) -> &mut Self {
        self.insert(Fetched::new(url, status, None, b""))
    }
}

impl Fetcher for StaticFetcher {
    fn get(&self, url: &str) -> Result<Fetched, FetchError> {
        self.responses
            .get(url)
            .cloned()
            .ok_or_else(|| FetchError::Http(format!("no fixture for {url}")))
    }
}

/// The live fetcher: ureq over the platform TLS verifier.
#[derive(Debug, Clone)]
pub struct UreqFetcher {
    agent: ureq::Agent,
}

impl UreqFetcher {
    /// Build a fetcher with a global timeout and a redirect cap.
    pub fn new(timeout: Duration, max_redirects: u32) -> Self {
        // The Mozilla root store (webpki-roots) is CDLA-Permissive-2.0, a data
        // licence outside the owner's allow-list, so ureq is built without it
        // and verifies against the platform verifier instead (rustls with the
        // aws-lc-rs provider, the same crypto backend as mail-auth/hickory).
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build();
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(max_redirects)
            .tls_config(tls)
            .build();
        UreqFetcher {
            agent: config.into(),
        }
    }

    /// Build a fetcher that follows no redirect at all.
    pub fn no_redirects(timeout: Duration) -> Self {
        Self::new(timeout, 0)
    }
}

impl Default for UreqFetcher {
    fn default() -> Self {
        Self::new(Duration::from_secs(15), 10)
    }
}

impl Fetcher for UreqFetcher {
    fn get(&self, url: &str) -> Result<Fetched, FetchError> {
        match self.agent.get(url).call() {
            Ok(mut response) => {
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let headers = response
                    .headers()
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.as_str().to_ascii_lowercase(), value.to_string()))
                    })
                    .collect();
                let body = response
                    .body_mut()
                    .read_to_vec()
                    .map_err(|e| FetchError::Http(e.to_string()))?;
                Ok(Fetched {
                    url: url.to_string(),
                    status,
                    content_type,
                    body,
                    headers,
                })
            }
            Err(ureq::Error::StatusCode(code)) => Ok(Fetched {
                url: url.to_string(),
                status: code,
                content_type: None,
                body: Vec::new(),
                headers: BTreeMap::new(),
            }),
            Err(err) => Err(FetchError::Http(err.to_string())),
        }
    }

    fn head(&self, url: &str) -> Result<u16, FetchError> {
        match self.agent.head(url).call() {
            Ok(response) => Ok(response.status().as_u16()),
            Err(ureq::Error::StatusCode(code)) => Ok(code),
            Err(err) => Err(FetchError::Http(err.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_fetcher_serves_and_fails() {
        let mut f = StaticFetcher::new();
        f.text(
            "https://mta-sts.example.com/.well-known/mta-sts.txt",
            "text/plain",
            "version: STSv1",
        );
        assert_eq!(
            f.get("https://mta-sts.example.com/.well-known/mta-sts.txt")
                .unwrap()
                .status,
            200
        );
        assert!(f.get("https://absent.example/").is_err());
    }

    #[test]
    fn fetched_text_is_lossy() {
        let fetched = Fetched::new("https://x.example/", 200, None, &[0x68, 0xff]);
        assert_eq!(fetched.text(), "h\u{fffd}");
    }
}
