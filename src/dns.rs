//! DNS access behind a small trait, with a `hickory-resolver` backend.

use std::fmt;

use serde::Serialize;

/// One MX record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxRecord {
    /// The preference (lower is tried first).
    pub preference: u16,
    /// The exchange host name, lowercase, without the trailing dot. A null
    /// MX (RFC 7505) is represented as `"."`.
    pub exchange: String,
}

/// A failed DNS query. An existing name without records of the requested
/// type (NODATA) is not an error: lookups return an empty list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// The name does not exist (NXDOMAIN).
    NxDomain,
    /// Timeout, SERVFAIL, refused, network failure and so on.
    Failure(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NxDomain => f.write_str("the name does not exist (NXDOMAIN)"),
            Self::Failure(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DnsError {}

/// The DNS queries the checker needs. Names are given without the trailing
/// dot and must be looked up as absolute names (no search domains).
pub trait Dns {
    /// TXT records of `name`; the character strings of one record are
    /// concatenated without separator. CNAMEs must be followed.
    ///
    /// # Errors
    ///
    /// See [`DnsError`].
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError>;

    /// MX records of `name`.
    ///
    /// # Errors
    ///
    /// See [`DnsError`].
    fn mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError>;

    /// TLSA records of `name` (for example `_25._tcp.mx.example.com`), in
    /// presentation format.
    ///
    /// # Errors
    ///
    /// See [`DnsError`].
    fn tlsa(&self, name: &str) -> Result<Vec<String>, DnsError>;
}

#[cfg(feature = "net")]
pub use system::HickoryDns;

#[cfg(feature = "net")]
mod system {
    use std::net::IpAddr;
    use std::time::Duration;

    use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
    use hickory_resolver::name_server::TokioConnectionProvider;
    use hickory_resolver::proto::rr::{RData, RecordType};
    use hickory_resolver::{ResolveError, TokioResolver};
    use tokio::runtime::Runtime;

    use super::{Dns, DnsError, MxRecord};

    /// Resolver that queries real DNS servers with `hickory-resolver`.
    pub struct HickoryDns {
        runtime: Runtime,
        resolver: TokioResolver,
    }

    impl HickoryDns {
        /// Uses the system configuration (`/etc/resolv.conf` on Unix, the
        /// registry on Windows), or the given servers when `servers` is
        /// not empty.
        ///
        /// # Errors
        ///
        /// Fails when the system configuration cannot be read or the async
        /// runtime cannot be started.
        pub fn new(servers: &[IpAddr], timeout: Duration) -> Result<Self, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start the DNS runtime: {e}"))?;
            let mut builder = if servers.is_empty() {
                TokioResolver::builder_tokio()
                    .map_err(|e| format!("cannot read the system DNS configuration: {e}"))?
            } else {
                let group = NameServerConfigGroup::from_ips_clear(servers, 53, true);
                TokioResolver::builder_with_config(
                    ResolverConfig::from_parts(None, Vec::new(), group),
                    TokioConnectionProvider::default(),
                )
            };
            let mut options = ResolverOpts::default();
            options.ndots = 0;
            options.timeout = timeout;
            options.attempts = 2;
            *builder.options_mut() = options;
            let resolver = builder.build();
            Ok(Self { runtime, resolver })
        }

        fn lookup<T>(
            &self,
            name: &str,
            record_type: RecordType,
            pick: impl Fn(&RData) -> Option<T>,
        ) -> Result<Vec<T>, DnsError> {
            let fqdn = format!("{}.", name.trim_end_matches('.'));
            match self
                .runtime
                .block_on(self.resolver.lookup(fqdn, record_type))
            {
                Ok(lookup) => Ok(lookup
                    .records()
                    .iter()
                    .filter_map(|r| pick(r.data()))
                    .collect()),
                Err(error) => convert_error(&error),
            }
        }
    }

    fn convert_error<T>(error: &ResolveError) -> Result<Vec<T>, DnsError> {
        if error.is_nx_domain() {
            Err(DnsError::NxDomain)
        } else if error.is_no_records_found() {
            Ok(Vec::new())
        } else {
            Err(DnsError::Failure(error.to_string()))
        }
    }

    impl Dns for HickoryDns {
        fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
            self.lookup(name, RecordType::TXT, |data| match data {
                RData::TXT(txt) => Some(
                    txt.txt_data()
                        .iter()
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect(),
                ),
                _ => None,
            })
        }

        fn mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
            self.lookup(name, RecordType::MX, |data| match data {
                RData::MX(mx) => {
                    let exchange = mx.exchange().to_ascii();
                    let exchange = match exchange.trim_end_matches('.') {
                        "" => ".".to_string(),
                        host => host.to_ascii_lowercase(),
                    };
                    Some(MxRecord {
                        preference: mx.preference(),
                        exchange,
                    })
                }
                _ => None,
            })
        }

        fn tlsa(&self, name: &str) -> Result<Vec<String>, DnsError> {
            self.lookup(name, RecordType::TLSA, |data| {
                (data.record_type() == RecordType::TLSA).then(|| data.to_string())
            })
        }
    }
}
