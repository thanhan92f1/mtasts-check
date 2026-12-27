//! HTTPS policy fetching behind a small trait, with a `reqwest` backend.

use std::fmt;

use serde::Serialize;

/// Upper bound on the policy size. RFC 8461 section 3.3 suggests that
/// senders limit policy bodies to 64 KiB.
pub const MAX_POLICY_SIZE: usize = 64 * 1024;

/// An HTTP response as seen by a sender: redirects are not followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The `Content-Type` header, if any.
    pub content_type: Option<String>,
    /// The `Location` header, if any (for redirects).
    pub location: Option<String>,
    /// The body, at most [`MAX_POLICY_SIZE`] bytes.
    pub body: Vec<u8>,
}

/// Why a fetch failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FetchErrorKind {
    /// The host name could not be resolved.
    Dns,
    /// The TCP connection failed.
    Connect,
    /// The TLS handshake failed, typically because of the certificate.
    Tls,
    /// The request timed out.
    Timeout,
    /// The body is larger than [`MAX_POLICY_SIZE`].
    TooLarge,
    /// Anything else.
    Other,
}

/// A failed fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FetchError {
    /// The category.
    pub kind: FetchErrorKind,
    /// Details, including the underlying error chain.
    pub message: String,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FetchError {}

/// Fetches the policy URL. Implementations must validate the server
/// certificate, must not follow redirects and must not use a cache
/// (RFC 8461 section 3.3).
pub trait PolicyFetcher {
    /// Performs a GET request.
    ///
    /// # Errors
    ///
    /// Returns a [`FetchError`] when no HTTP response was received or the
    /// body exceeds [`MAX_POLICY_SIZE`]. Non-200 responses are not errors.
    fn fetch(&self, url: &str) -> Result<HttpResponse, FetchError>;
}

#[cfg(feature = "net")]
pub use system::ReqwestFetcher;

#[cfg(feature = "net")]
mod system {
    use std::error::Error as _;
    use std::time::Duration;

    use reqwest::header::{HeaderName, CONTENT_TYPE, LOCATION};
    use tokio::runtime::Runtime;

    use super::{FetchError, FetchErrorKind, HttpResponse, PolicyFetcher, MAX_POLICY_SIZE};

    /// Policy fetcher built on `reqwest` with rustls and the Mozilla root
    /// certificates (`webpki-roots`), so results do not depend on the local
    /// trust store.
    pub struct ReqwestFetcher {
        runtime: Runtime,
        client: reqwest::Client,
    }

    impl ReqwestFetcher {
        /// Creates a fetcher with the given overall request timeout.
        ///
        /// # Errors
        ///
        /// Fails when the TLS backend or the runtime cannot be set up.
        pub fn new(timeout: Duration) -> Result<Self, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start the HTTP runtime: {e}"))?;
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .https_only(true)
                .user_agent(concat!("mtasts-check/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| format!("cannot create the HTTP client: {e}"))?;
            Ok(Self { runtime, client })
        }

        async fn get(&self, url: &str) -> Result<HttpResponse, FetchError> {
            let mut response = self
                .client
                .get(url)
                .header("Cache-Control", "no-cache")
                .send()
                .await
                .map_err(|e| convert_error(&e))?;
            let header = |name: HeaderName| {
                response
                    .headers()
                    .get(name)
                    .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            };
            let content_type = header(CONTENT_TYPE);
            let location = header(LOCATION);
            let status = response.status().as_u16();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| convert_error(&e))? {
                if body.len() + chunk.len() > MAX_POLICY_SIZE {
                    return Err(FetchError {
                        kind: FetchErrorKind::TooLarge,
                        message: format!("the response is larger than {MAX_POLICY_SIZE} bytes"),
                    });
                }
                body.extend_from_slice(&chunk);
            }
            Ok(HttpResponse {
                status,
                content_type,
                location,
                body,
            })
        }
    }

    impl PolicyFetcher for ReqwestFetcher {
        fn fetch(&self, url: &str) -> Result<HttpResponse, FetchError> {
            self.runtime.block_on(self.get(url))
        }
    }

    /// Flattens the error chain and guesses the category from it; reqwest
    /// does not expose TLS and DNS failures as distinct error kinds.
    fn convert_error(error: &reqwest::Error) -> FetchError {
        let mut message = error.to_string();
        let mut source = error.source();
        while let Some(inner) = source {
            let text = inner.to_string();
            if !message.contains(&text) {
                message.push_str(": ");
                message.push_str(&text);
            }
            source = inner.source();
        }
        let lower = message.to_ascii_lowercase();
        let kind = if error.is_timeout() {
            FetchErrorKind::Timeout
        } else if lower.contains("certificate")
            || lower.contains("handshake")
            || lower.contains("tls")
            || lower.contains("ssl")
        {
            FetchErrorKind::Tls
        } else if lower.contains("dns error") || lower.contains("failed to lookup address") {
            FetchErrorKind::Dns
        } else if error.is_connect() {
            FetchErrorKind::Connect
        } else {
            FetchErrorKind::Other
        };
        FetchError { kind, message }
    }
}
