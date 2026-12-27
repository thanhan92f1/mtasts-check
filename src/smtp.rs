//! SMTP STARTTLS probing behind a small trait, with a rustls backend.

use serde::Serialize;

/// The step at which a probe failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SmtpStage {
    /// Resolving the host or opening the TCP connection to port 25.
    Connect,
    /// Reading the 220 greeting.
    Greeting,
    /// The EHLO command.
    Ehlo,
    /// The server did not advertise STARTTLS.
    StarttlsNotOffered,
    /// The STARTTLS command was rejected.
    Starttls,
    /// The certificate is not valid for the MX host name, expired, or does
    /// not chain to a trusted root.
    Certificate,
    /// Any other TLS handshake failure.
    Handshake,
}

/// The outcome of probing one MX host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum SmtpResult {
    /// STARTTLS succeeded and the certificate is valid for the host.
    Ok {
        /// Negotiated protocol version, such as `TLSv1_3`.
        tls_version: String,
        /// Negotiated cipher suite.
        cipher_suite: String,
    },
    /// The probe failed.
    Failed {
        /// Where it failed.
        stage: SmtpStage,
        /// Details.
        message: String,
    },
}

/// Connects to an MX host on port 25, issues STARTTLS and validates the
/// certificate against the host name, as RFC 8461 section 4.2 requires.
pub trait SmtpProber {
    /// Probes `host` (an MX exchange name without trailing dot).
    fn probe(&self, host: &str) -> SmtpResult;
}

#[cfg(feature = "net")]
pub use system::RustlsSmtpProber;

#[cfg(feature = "net")]
mod system {
    use std::io::{self, Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

    use super::{SmtpProber, SmtpResult, SmtpStage};

    /// Longest reply line accepted (RFC 5321 allows 512 octets).
    const MAX_LINE: usize = 4096;
    /// Most lines accepted in one multi-line reply.
    const MAX_LINES: usize = 100;

    /// STARTTLS prober using rustls with the Mozilla root certificates.
    pub struct RustlsSmtpProber {
        config: Arc<ClientConfig>,
        timeout: Duration,
        ehlo_name: String,
    }

    impl RustlsSmtpProber {
        /// Creates a prober. `timeout` applies to the connection and to
        /// every read and write; `ehlo_name` is sent in EHLO.
        ///
        /// # Errors
        ///
        /// Fails when the TLS configuration cannot be built.
        pub fn new(timeout: Duration, ehlo_name: &str) -> Result<Self, String> {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            // ring is used instead of aws-lc-rs to keep the static musl and Windows
            // builds simple. Recent rustls marks it deprecated because it lacks
            // post-quantum key exchange, which does not matter for validating a
            // certificate chain.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("cannot configure TLS: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Self {
                config: Arc::new(config),
                timeout,
                ehlo_name: ehlo_name.to_string(),
            })
        }

        fn connect(&self, host: &str) -> Result<TcpStream, String> {
            let addresses = (host, 25)
                .to_socket_addrs()
                .map_err(|e| format!("cannot resolve {host}: {e}"))?;
            let mut last_error = None;
            for address in addresses {
                match TcpStream::connect_timeout(&address, self.timeout) {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_error = Some(format!("{address}: {e}")),
                }
            }
            Err(last_error.unwrap_or_else(|| format!("{host} has no IP addresses")))
        }

        fn run(&self, host: &str) -> Result<(String, String), (SmtpStage, String)> {
            use super::SmtpStage::{
                Certificate, Connect, Ehlo, Greeting, Handshake, Starttls, StarttlsNotOffered,
            };

            let mut tcp = self.connect(host).map_err(|m| (Connect, m))?;
            let timeouts = tcp
                .set_read_timeout(Some(self.timeout))
                .and_then(|()| tcp.set_write_timeout(Some(self.timeout)));
            timeouts.map_err(|e| (Connect, e.to_string()))?;

            let (code, lines) = read_reply(&mut tcp).map_err(|e| (Greeting, e.to_string()))?;
            if code != 220 {
                return Err((
                    Greeting,
                    format!("unexpected greeting: {code} {}", lines.join(" ")),
                ));
            }

            command(&mut tcp, &format!("EHLO {}", self.ehlo_name))
                .map_err(|e| (Ehlo, e.to_string()))?;
            let (code, lines) = read_reply(&mut tcp).map_err(|e| (Ehlo, e.to_string()))?;
            if code != 250 {
                return Err((Ehlo, format!("EHLO rejected: {code} {}", lines.join(" "))));
            }
            let offers_starttls = lines.iter().any(|line| {
                line.split_whitespace()
                    .next()
                    .is_some_and(|keyword| keyword.eq_ignore_ascii_case("STARTTLS"))
            });
            if !offers_starttls {
                return Err((
                    StarttlsNotOffered,
                    "the EHLO response does not advertise STARTTLS".to_string(),
                ));
            }

            command(&mut tcp, "STARTTLS").map_err(|e| (Starttls, e.to_string()))?;
            let (code, lines) = read_reply(&mut tcp).map_err(|e| (Starttls, e.to_string()))?;
            if code != 220 {
                return Err((
                    Starttls,
                    format!("STARTTLS rejected: {code} {}", lines.join(" ")),
                ));
            }

            let name = ServerName::try_from(host.to_string())
                .map_err(|e| (Handshake, format!("invalid server name {host:?}: {e}")))?;
            let connection = ClientConnection::new(Arc::clone(&self.config), name)
                .map_err(|e| (Handshake, e.to_string()))?;
            let mut tls = StreamOwned::new(connection, tcp);
            let mut rounds = 0;
            while tls.conn.is_handshaking() {
                rounds += 1;
                if rounds > 64 {
                    return Err((Handshake, "the TLS handshake did not finish".to_string()));
                }
                if let Err(error) = tls.conn.complete_io(&mut tls.sock) {
                    let is_certificate = error
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                        .is_some_and(|e| matches!(e, rustls::Error::InvalidCertificate(_)));
                    let stage = if is_certificate {
                        Certificate
                    } else {
                        Handshake
                    };
                    return Err((stage, error.to_string()));
                }
            }
            let version = tls
                .conn
                .protocol_version()
                .map_or_else(|| "unknown".to_string(), |v| format!("{v:?}"));
            let suite = tls
                .conn
                .negotiated_cipher_suite()
                .map_or_else(|| "unknown".to_string(), |s| format!("{:?}", s.suite()));
            // Best effort: say goodbye properly, errors no longer matter.
            let _ = tls.write_all(b"QUIT\r\n");
            tls.conn.send_close_notify();
            let _ = tls.flush();
            Ok((version, suite))
        }
    }

    impl SmtpProber for RustlsSmtpProber {
        fn probe(&self, host: &str) -> SmtpResult {
            match self.run(host) {
                Ok((tls_version, cipher_suite)) => SmtpResult::Ok {
                    tls_version,
                    cipher_suite,
                },
                Err((stage, message)) => SmtpResult::Failed { stage, message },
            }
        }
    }

    fn command(stream: &mut impl Write, line: &str) -> io::Result<()> {
        stream.write_all(format!("{line}\r\n").as_bytes())?;
        stream.flush()
    }

    fn invalid(message: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    /// Reads one line without its line ending. Reads byte by byte so that
    /// nothing after the STARTTLS reply is consumed from the socket.
    fn read_line(stream: &mut impl Read) -> io::Result<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if stream.read(&mut byte)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the server closed the connection",
                ));
            }
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > MAX_LINE {
                return Err(invalid("reply line too long".to_string()));
            }
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Reads a possibly multi-line reply; returns the code and the text of
    /// every line.
    fn read_reply(stream: &mut impl Read) -> io::Result<(u16, Vec<String>)> {
        let mut lines = Vec::new();
        loop {
            let line = read_line(stream)?;
            let bytes = line.as_bytes();
            if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
                return Err(invalid(format!("malformed SMTP reply {line:?}")));
            }
            let code: u16 = line[..3]
                .parse()
                .map_err(|_| invalid(format!("malformed SMTP reply {line:?}")))?;
            let more = bytes.get(3) == Some(&b'-');
            lines.push(line.get(4..).unwrap_or_default().to_string());
            if !more {
                return Ok((code, lines));
            }
            if lines.len() > MAX_LINES {
                return Err(invalid("multi-line reply too long".to_string()));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reads_multi_line_replies() {
            let mut input: &[u8] =
                b"250-mx.example.com Hello\r\n250-SIZE 1000\r\n250-starttls\r\n250 8BITMIME\r\n";
            let (code, lines) = read_reply(&mut input).unwrap();
            assert_eq!(code, 250);
            assert_eq!(
                lines,
                ["mx.example.com Hello", "SIZE 1000", "starttls", "8BITMIME"]
            );
        }

        #[test]
        fn accepts_bare_lf_and_code_only_lines() {
            let mut input: &[u8] = b"220\n";
            assert_eq!(read_reply(&mut input).unwrap(), (220, vec![String::new()]));
        }

        #[test]
        fn rejects_garbage_and_eof() {
            let mut input: &[u8] = b"HTTP/1.1 400 Bad Request\r\n";
            assert!(read_reply(&mut input).is_err());
            let mut input: &[u8] = b"250-partial\r\n";
            assert_eq!(
                read_reply(&mut input).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            let long = vec![b'2'; MAX_LINE + 10];
            assert!(read_reply(&mut long.as_slice()).is_err());
        }
    }
}
