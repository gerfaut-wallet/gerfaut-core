//! TLS for Electrum servers, with trust on first use.
//!
//! Most Electrum servers people run — electrs and Fulcrum in the lead —
//! present a certificate no public authority vouches for. A client has
//! three options: refuse them (Gerfaut used to, so self-hosting did not
//! work), accept anything (a lie: the connection is then unauthenticated
//! under a padlock), or do what SSH does — show the fingerprint, let the
//! user accept it once, remember it, and shout when it changes.
//!
//! The third one is implemented here, and the check happens **inside the
//! handshake of the connection that carries the data**. Probing the
//! certificate on one connection and then opening a second one with
//! verification off would leave a window for a man in the middle to let
//! the probe through and answer the real connection itself.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bdk_wallet::bitcoin::hashes::{Hash, sha256};

use crate::chain::{Fault, IoOutage};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

/// What the handshake concluded about the server's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// A public certificate authority vouches for it, and it matches the
    /// host: nothing to ask the user.
    Trusted,
    /// No authority vouches for it, but it is exactly the certificate
    /// the user accepted for this host.
    Pinned,
    /// No authority vouches for it and this host has no accepted
    /// fingerprint yet. The user decides, with the certificate's own
    /// words in front of them.
    Unknown {
        fingerprint: String,
        reason: String,
        /// What the certificate calls itself, when it says so.
        subject: Option<String>,
        /// When it stops being valid, in seconds since the epoch.
        expires: Option<i64>,
    },
    /// This host has an accepted fingerprint and the server presents a
    /// different certificate. Never accepted silently.
    Changed { stored: String, presented: String },
}

/// Why a connection could not be opened.
#[derive(Debug, Clone)]
pub(crate) enum ConnectError {
    /// The certificate was refused; the verdict says what to tell the user.
    Certificate(Verdict),
    /// The server could not be reached: its name does not resolve, it
    /// refused the connection or did not take it in time, or it cut the
    /// opening short, the handshake included. An outage, told by the kind
    /// of the error.
    Unreachable(String),
    /// Everything else: a name that is no host name, an onion without
    /// Tor.
    Io(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Unreachable(detail) | ConnectError::Io(detail) => write!(f, "{detail}"),
            ConnectError::Certificate(Verdict::Unknown {
                fingerprint,
                reason,
                ..
            }) => write!(
                f,
                "the server's certificate is not vouched for by any public authority ({reason}); \
                 its fingerprint is {fingerprint} — accept it in Settings to connect"
            ),
            ConnectError::Certificate(Verdict::Changed { stored, presented }) => write!(
                f,
                "the server's certificate changed: this host was accepted as {stored} and now \
                 presents {presented} — check with whoever runs it before accepting the new one"
            ),
            // Trusted and Pinned never reach an error.
            ConnectError::Certificate(_) => write!(f, "certificate refused"),
        }
    }
}

/// A certificate refused is an outage: the server cannot be used until
/// someone decides about it, and a later one may answer meanwhile.
impl From<ConnectError> for Fault {
    fn from(error: ConnectError) -> Fault {
        match error {
            ConnectError::Certificate(_) => Fault::outage(error.to_string()),
            ConnectError::Unreachable(detail) => Fault::outage(detail),
            ConnectError::Io(detail) => Fault::other(detail),
        }
    }
}

/// A failure of the protocol on a connection being opened, of its kind.
impl From<Fault> for ConnectError {
    fn from(fault: Fault) -> ConnectError {
        if fault.is_outage() {
            ConnectError::Unreachable(fault.to_string())
        } else {
            ConnectError::Io(fault.to_string())
        }
    }
}

/// SHA-256 of the certificate, in the shape every tool prints it:
/// uppercase hex pairs joined by colons, the same string `openssl x509
/// -noout -fingerprint -sha256` returns. One format everywhere means a
/// user can compare it by eye without converting anything.
pub fn fingerprint_of(der: &[u8]) -> String {
    let digest = sha256::Hash::hash(der);
    digest
        .to_byte_array()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// What the certificate says about itself: the name it carries and the
/// day it stops being valid. Both are `None` when it cannot be read,
/// which never blocks anything — the fingerprint is what is trusted.
/// The name is whatever the server wrote into its certificate, so it
/// reaches the dialog as any server's words do
/// ([`crate::chain::server_words`]).
fn describe(der: &[u8]) -> (Option<String>, Option<i64>) {
    match x509_parser::parse_x509_certificate(der) {
        Ok((_, cert)) => (
            Some(crate::chain::server_words(&cert.subject().to_string())).filter(|s| !s.is_empty()),
            Some(cert.validity().not_after.timestamp()),
        ),
        Err(_) => (None, None),
    }
}

/// The public key bytes a signature verifier needs, straight out of the
/// certificate: the `subjectPublicKey` of its `SubjectPublicKeyInfo`.
fn public_key_of(der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(cert.public_key().subject_public_key.data.to_vec())
}

/// Whether a string is a fingerprint in that shape. Guards the stored
/// map against anything else finding its way in.
pub fn is_fingerprint(value: &str) -> bool {
    let parts: Vec<&str> = value.split(':').collect();
    parts.len() == 32
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

/// The crypto provider this module, the HTTP client and the embedded
/// Tor client all use.
///
/// It is ring, and it is installed rather than inferred: `rustls` can
/// carry two backends at once, and with both compiled in the first
/// caller to install one decides for the whole process — which is this
/// function. Only ring is in the tree today, but a dependency that adds
/// the other one must not change which serves.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    if CryptoProvider::get_default().is_none() {
        let _ = CryptoProvider::install_default(rustls::crypto::ring::default_provider());
    }
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// Verifier that decides between the public authorities and the
/// fingerprint the user accepted, and records what it saw so the caller
/// can tell the user exactly what happened.
#[derive(Debug)]
struct Tofu {
    webpki: Arc<WebPkiServerVerifier>,
    pin: Option<String>,
    verdict: Mutex<Option<Verdict>>,
    provider: Arc<CryptoProvider>,
}

impl Tofu {
    fn record(&self, verdict: Verdict) {
        if let Ok(mut slot) = self.verdict.lock() {
            *slot = Some(verdict);
        }
    }

    /// Verifies the handshake signature against the key inside the
    /// certificate itself.
    ///
    /// `webpki` refuses to read a certificate older than X.509 v3, which
    /// several long-lived Electrum servers still present. Refusing them
    /// outright would send their users back to turning verification off
    /// somewhere else, so the signature is checked here instead — the
    /// same check, over the same bytes, on a certificate the user has
    /// accepted by fingerprint. It never applies to the public-authority
    /// path: a certificate meant to be vouched for must parse.
    fn verify_with_own_key(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
        original: rustls::Error,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !matches!(
            self.verdict.lock().ok().and_then(|v| v.clone()),
            Some(Verdict::Pinned)
        ) {
            return Err(original);
        }
        let Some(key) = public_key_of(cert.as_ref()) else {
            return Err(original);
        };
        let algorithms = &self.provider.signature_verification_algorithms;
        let verified = algorithms
            .mapping
            .iter()
            .filter(|(scheme, _)| *scheme == dss.scheme)
            .flat_map(|(_, algorithms)| algorithms.iter())
            .any(|algorithm| {
                algorithm
                    .verify_signature(&key, message, dss.signature())
                    .is_ok()
            });
        if verified {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(original)
        }
    }
}

impl ServerCertVerifier for Tofu {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented = fingerprint_of(end_entity.as_ref());
        match self.pin.as_deref() {
            // An accepted fingerprint replaces the authority chain
            // entirely: a self-signed certificate has no chain to walk,
            // and its name rarely matches the host it is reached at.
            Some(pinned) if pinned == presented => {
                self.record(Verdict::Pinned);
                Ok(ServerCertVerified::assertion())
            }
            Some(pinned) => {
                self.record(Verdict::Changed {
                    stored: pinned.to_owned(),
                    presented,
                });
                Err(rustls::Error::General(
                    "the server's certificate changed".to_owned(),
                ))
            }
            None => match self.webpki.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(verified) => {
                    self.record(Verdict::Trusted);
                    Ok(verified)
                }
                Err(error) => {
                    let (subject, expires) = describe(end_entity.as_ref());
                    self.record(Verdict::Unknown {
                        fingerprint: presented,
                        reason: reason_of(&error),
                        subject,
                        expires,
                    });
                    Err(error)
                }
            },
        }
    }

    // Whichever way the certificate is trusted, the server still has to
    // prove it holds the matching private key: these two stay real. An
    // accepted fingerprint says which certificate to expect, not that
    // whoever presents a copy of it may speak for the server.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
        .or_else(|error| self.verify_with_own_key(message, cert, dss, error))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
        .or_else(|error| self.verify_with_own_key(message, cert, dss, error))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Short reason, in the words a user can act on. Never the verifier's
/// own debug spelling: what reaches the dialog is read by someone
/// deciding whether to trust a server, not by a developer.
fn reason_of(error: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    match error {
        rustls::Error::InvalidCertificate(C::UnknownIssuer) => {
            "self-signed, or signed by an authority this machine does not know".to_owned()
        }
        // The verifier raises these with the dates or the names that make
        // the certificate wrong attached; the bare ones are kept for any
        // other path that raises them.
        rustls::Error::InvalidCertificate(C::Expired | C::ExpiredContext { .. }) => {
            "expired".to_owned()
        }
        rustls::Error::InvalidCertificate(C::NotValidYet | C::NotValidYetContext { .. }) => {
            "not valid yet".to_owned()
        }
        rustls::Error::InvalidCertificate(
            C::NotValidForName | C::NotValidForNameContext { .. },
        ) => "issued for a different host name".to_owned(),
        // Certificates written before X.509 v3 are still served by
        // long-lived Electrum servers; the standard verifier declines to
        // read them at all, which is not the same as finding them wrong.
        rustls::Error::InvalidCertificate(_)
            if error.to_string().contains("UnsupportedCertVersion") =>
        {
            "written in X.509 version 1, older than the standard verifier reads".to_owned()
        }
        rustls::Error::InvalidCertificate(_) => {
            "it cannot be checked against the public authorities".to_owned()
        }
        // Left to the verifier's words: no server writes them. The
        // verifier raises a refused certificate as one of the errors
        // above, and a revocation list only when it is given one, which
        // it never is here; what is left is a fixed sentence of rustls.
        other => other.to_string(),
    }
}

/// Opens a TLS connection to `host:port`.
///
/// `pin` is the fingerprint the user accepted for this host, if any.
/// The returned stream is ready to carry Electrum traffic: the
/// handshake is complete, so a certificate problem surfaces here and
/// never half-way through a sync.
pub(crate) fn connect(
    host: &str,
    port: u16,
    pin: Option<&str>,
    timeout: Duration,
) -> Result<rustls::StreamOwned<ClientConnection, TcpStream>, ConnectError> {
    let mut socket = tcp_connect(host, port, timeout)?;
    let handshake = Handshake::new(pin)?;
    let mut session = ClientConnection::new(handshake.config.clone(), server_name(host)?)
        .map_err(|e| ConnectError::Io(e.to_string()))?;
    // Finish the handshake now: a refused certificate is a connection
    // error, not a surprise on the first read.
    if let Err(error) = session.complete_io(&mut socket) {
        return Err(handshake.refusal(&error));
    }
    Ok(rustls::StreamOwned::new(session, socket))
}

/// What a handshake that failed says, for reasons other than the
/// certificate. An answer that is no TLS record at all is most often a
/// server that speaks in the clear on that port: that is said in words,
/// the library's own ("corrupt message of type InvalidContentType")
/// telling the person nothing they can act on. It can also be someone on
/// the way answering in the server's place, whom turning TLS off would
/// let in: that comes last. Not so for an `onion` address, which answers
/// for the server by itself.
pub(crate) fn handshake_failed(error: &std::io::Error, onion: bool) -> String {
    let not_tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|inner| {
            matches!(
                inner,
                rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType)
            )
        });
    if not_tls && onion {
        "TLS handshake failed: the server answered without TLS. This port may not use TLS: \
         use the server's TLS port, or turn TLS off if it has none"
            .to_owned()
    } else if not_tls {
        "TLS handshake failed: the server answered without TLS. If TLS worked here before, \
         something may be answering in the server's place: keep TLS on and try another \
         network. Otherwise, use the server's TLS port, or turn TLS off if it has none"
            .to_owned()
    } else {
        handshake_words(error)
    }
}

/// What the TLS library says of a handshake that failed, after the step
/// it names. Its words carry what the server presented, the names on a
/// certificate among them, so they are kept to what a server's words
/// may show ([`crate::chain::server_words`]).
pub(crate) fn handshake_words(cause: &dyn std::fmt::Display) -> String {
    format!(
        "TLS handshake failed: {}",
        crate::chain::server_words(&cause.to_string())
    )
}

/// What one TLS connection to an Electrum server is opened with: the
/// configuration carrying the trust-on-first-use verifier, and that
/// verifier, to ask afterwards what it saw. The settings' check of a
/// certificate above and every connection that carries data both go
/// through here, so a server is held to the same check by the two.
pub(crate) struct Handshake {
    pub(crate) config: Arc<ClientConfig>,
    verifier: Arc<Tofu>,
}

impl Handshake {
    pub(crate) fn new(pin: Option<&str>) -> Result<Self, ConnectError> {
        let provider = provider();
        let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| ConnectError::Io(e.to_string()))?;
        let verifier = Arc::new(Tofu {
            webpki,
            pin: pin.map(str::to_owned),
            verdict: Mutex::new(None),
            provider: provider.clone(),
        });

        // A configuration per connection, so its session cache dies with
        // it: a resumed session skips the certificate entirely, and the
        // pin with it. Every connection does the full handshake, and the
        // full check.
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ConnectError::Io(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        Ok(Handshake {
            config: Arc::new(config),
            verifier,
        })
    }

    /// Why the handshake failed: what the verifier concluded about the
    /// certificate when that is the reason; otherwise a server that cut
    /// the opening short, an outage as it is over Tor and over Esplora.
    pub(crate) fn refusal(&self, error: &std::io::Error) -> ConnectError {
        match self.verifier.verdict.lock().ok().and_then(|v| v.clone()) {
            Some(verdict @ (Verdict::Unknown { .. } | Verdict::Changed { .. })) => {
                ConnectError::Certificate(verdict)
            }
            _ => ConnectError::Unreachable(handshake_failed(error, false)),
        }
    }
}

/// The name a handshake is made under. An IP address is a legitimate
/// way to reach a server of one's own; it becomes the SNI-less variant
/// of the name, which rustls handles.
pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>, ConnectError> {
    ServerName::try_from(host.to_owned())
        .map_err(|_| ConnectError::Io(format!("{host} is not a usable host name")))
}

/// The configuration an HTTPS server is reached with: the public
/// authorities and nothing else, what the HTTP client of a sync checks
/// a certificate against.
pub(crate) fn public_config() -> Result<Arc<ClientConfig>, ConnectError> {
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectError::Io(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// The configuration an `ssl://` hidden service is reached with. The
/// onion address is the key of the server and the circuit proves the
/// endpoint holds it; a certificate on top authenticates nothing. Never
/// used for a host that is not an onion.
pub(crate) fn onion_config() -> Result<Arc<ClientConfig>, ConnectError> {
    let provider = provider();
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectError::Io(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OnionIdentity { provider }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Accepts the certificate of a hidden service as it comes; see
/// [`onion_config`].
#[derive(Debug)]
struct OnionIdentity {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for OnionIdentity {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The verdict a completed or refused handshake produced, for the
/// settings screen. Reuses the connection path above so what the user
/// is told is what a sync would actually meet.
pub(crate) fn inspect(
    host: &str,
    port: u16,
    pin: Option<&str>,
    timeout: Duration,
) -> Result<Verdict, ConnectError> {
    match connect(host, port, pin, timeout) {
        Ok(_) => Ok(if pin.is_some() {
            Verdict::Pinned
        } else {
            Verdict::Trusted
        }),
        Err(ConnectError::Certificate(verdict)) => Ok(verdict),
        Err(other) => Err(other),
    }
}

/// Connects to whichever address the host resolves to answers first,
/// the opening as a whole within `timeout` ([`super::dial`]).
pub(crate) fn tcp_connect(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ConnectError> {
    // An onion only ever goes through Tor. Whatever let one get this
    // far, the system resolver never hears its name.
    if crate::chain::is_onion_host(host) {
        return Err(ConnectError::Io(crate::chain::onion_needs_tor(host)));
    }
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|e| ConnectError::Unreachable(format!("{host} does not resolve: {e}")))?;
    let mut last = None;
    let addresses: Vec<_> = addresses.collect();
    if !addresses.is_empty() {
        match super::dial::connect(addresses, timeout) {
            Ok(socket) => {
                socket
                    .set_read_timeout(Some(timeout))
                    .and_then(|()| socket.set_write_timeout(Some(timeout)))
                    .map_err(|e| ConnectError::Io(e.to_string()))?;
                // A batch of requests leaves in one write; without this,
                // the end of it may wait on an acknowledgement first.
                let _ = socket.set_nodelay(true);
                return Ok(socket);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(match last {
        Some(error) if IoOutage::of(error.kind()).is_some() => {
            ConnectError::Unreachable(error.to_string())
        }
        Some(error) => ConnectError::Io(error.to_string()),
        None => ConnectError::Io(format!("{host}:{port} has no address to connect to")),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    /// What a failed handshake reports of the server, the names its
    /// certificate presents included, stays on one line of a server's
    /// words.
    #[test]
    fn a_failed_handshake_says_the_servers_words_on_one_line() {
        let names = format!("x\ny\u{200B}z{}", "a.example, ".repeat(1_000));
        let said = handshake_words(&rustls::Error::General(names));
        let words = said.strip_prefix("TLS handshake failed: ").unwrap();
        assert!(words.contains("xyza.example, "), "{words}");
        assert_eq!(
            words.chars().count(),
            crate::chain::SERVER_WORDS_MAX + 1,
            "{words}"
        );
        assert!(words.ends_with('\u{2026}'));
    }

    /// Whatever the verifier refuses, the reason reaches the user as a
    /// sentence, never as a debug dump.
    #[test]
    fn the_reason_is_written_for_a_reader() {
        use rustls::CertificateError as C;
        assert_eq!(
            reason_of(&rustls::Error::InvalidCertificate(C::UnknownIssuer)),
            "self-signed, or signed by an authority this machine does not know"
        );
        let unreadable = rustls::Error::InvalidCertificate(C::Other(rustls::OtherError(
            std::sync::Arc::new(UnsupportedCertVersion),
        )));
        assert_eq!(
            reason_of(&unreadable),
            "written in X.509 version 1, older than the standard verifier reads"
        );
    }

    /// The verifier says why it refuses a certificate with the dates or
    /// the names that make it wrong attached, and those are the errors
    /// a handshake actually raises. A certificate a public authority
    /// signed for another host is the one a server taken over presents:
    /// the dialog has to say so, not fall back to the sentence for a
    /// certificate nobody vouches for.
    #[test]
    fn the_reason_reads_the_errors_the_verifier_raises() {
        use std::time::Duration;

        use rustls::CertificateError as C;

        let at = |secs| UnixTime::since_unix_epoch(Duration::from_secs(secs));
        let expired = rustls::Error::InvalidCertificate(C::ExpiredContext {
            time: at(2_000_000_000),
            not_after: at(1_000_000_000),
        });
        assert_eq!(reason_of(&expired), "expired");
        let early = rustls::Error::InvalidCertificate(C::NotValidYetContext {
            time: at(1_000_000_000),
            not_before: at(2_000_000_000),
        });
        assert_eq!(reason_of(&early), "not valid yet");
        let other_name = rustls::Error::InvalidCertificate(C::NotValidForNameContext {
            expected: ServerName::try_from("electrum.example").unwrap(),
            presented: vec!["DnsName(\"other.example\")".to_owned()],
        });
        assert_eq!(reason_of(&other_name), "issued for a different host name");

        // The same three without their context still read the same.
        for (error, reason) in [
            (C::Expired, "expired"),
            (C::NotValidYet, "not valid yet"),
            (C::NotValidForName, "issued for a different host name"),
        ] {
            assert_eq!(reason_of(&rustls::Error::InvalidCertificate(error)), reason);
        }
    }

    /// Stands in for the error webpki raises on a pre-v3 certificate.
    #[derive(Debug)]
    struct UnsupportedCertVersion;

    impl std::fmt::Display for UnsupportedCertVersion {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "UnsupportedCertVersion")
        }
    }

    impl std::error::Error for UnsupportedCertVersion {}

    #[test]
    fn a_certificate_is_read_for_what_it_says_about_itself() {
        // Anything that is not a certificate simply says nothing, and
        // never stands in the way of showing the fingerprint.
        assert_eq!(describe(b"not a certificate"), (None, None));
        assert_eq!(public_key_of(b"not a certificate"), None);
    }

    /// A self-signed P-256 certificate whose common name hides a
    /// right-to-left override and a bell between its letters:
    /// `node\u{202E}.example\u{7}`. Its key was thrown away once it was
    /// signed; only the name is read.
    const SPOOFED_NAME_CERT: [&str; 11] = [
        "3082015c30820101a0030201020214088a59585fe7bacdf4d165b92964274d6c",
        "02a3a6300a06082a8648ce3d040302301b3119301706035504030c106e6f6465",
        "e280ae2e6578616d706c65073020170d3236313131323232303934325a180f32",
        "313236313031393232303934325a301b3119301706035504030c106e6f6465e2",
        "80ae2e6578616d706c65073059301306072a8648ce3d020106082a8648ce3d03",
        "0107034200045eff483b4b9ba737b3dc499e54c80259f291e94ee157dfc3903a",
        "141398c109e81a5ff73fe4f3558c80a66ac7ded71ef9a0afb73cbe62a676fcae",
        "79a45e3669dba321301f301d0603551d0e04160414bf8dcf14f287a55ee4327d",
        "edec109b605aaec3a1300a06082a8648ce3d0403020349003046022100ffda05",
        "d37944c555ad8f9cc3ef15a64b6493937c21c988de428382e0e0f10b0a022100",
        "8ade751bc99bbd04841f525c962cf9a3266cd3b52b822248aa9b86dc483e151e",
    ];

    /// The name a certificate gives itself is whatever its server wrote,
    /// and the trust dialog shows it beside the fingerprint: it is held
    /// to what a server's words may be on a screen, without the marks
    /// that turn the text around them or break its line.
    #[test]
    fn a_certificate_name_is_shown_as_a_server_s_words() {
        let der = data_encoding::HEXLOWER
            .decode(SPOOFED_NAME_CERT.concat().as_bytes())
            .unwrap();
        let (subject, expires) = describe(&der);
        assert_eq!(subject.as_deref(), Some("CN=node.example"));
        assert!(expires.is_some());
    }

    #[test]
    fn a_fingerprint_reads_like_openssl_prints_it() {
        // SHA-256 of the empty input, the one digest every tool agrees on.
        let printed = fingerprint_of(&[]);
        assert_eq!(
            printed,
            "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:\
             27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
                .replace(' ', "")
        );
        assert!(is_fingerprint(&printed));
    }

    #[test]
    fn anything_that_is_not_a_fingerprint_is_refused() {
        assert!(!is_fingerprint(""));
        assert!(!is_fingerprint("AB:CD"));
        assert!(!is_fingerprint("ZZ:".repeat(31).trim_end_matches(':')));
        // The right length in the wrong shape stays out.
        assert!(!is_fingerprint(&"AB".repeat(32)));
    }

    /// A port nothing listens on is a server out of reach, told by the
    /// kind of the error the system gives, whatever its words.
    #[test]
    fn a_closed_port_is_unreachable() {
        let port = crate::testkit::closed_port().port();
        let error = tcp_connect("127.0.0.1", port, Duration::from_secs(2)).unwrap_err();
        assert!(matches!(error, ConnectError::Unreachable(_)), "{error}");
        assert!(Fault::from(error).is_outage());
    }

    /// A server that signs its own certificate, for one test: the
    /// certificate above around a key made here, whatever its signature,
    /// which nobody reads of a certificate accepted by its fingerprint.
    /// Its address, that fingerprint, and the lines it read.
    async fn self_signed_server() -> (String, String, Arc<Mutex<Vec<String>>>) {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let random = ring::rand::SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let secret = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, secret.as_ref(), &random).unwrap();
        let mut der = data_encoding::HEXLOWER
            .decode(SPOOFED_NAME_CERT.concat().as_bytes())
            .unwrap();
        // The bit string that holds the key, then its uncompressed point.
        let at = der.windows(4).position(|w| w == [3, 0x42, 0, 4]).unwrap() + 3;
        der[at..at + 65].copy_from_slice(pair.public_key().as_ref());
        let fingerprint = fingerprint_of(&der);
        let key = PrivatePkcs8KeyDer::from(secret.as_ref().to_vec());
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der)], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ssl://{}", listener.local_addr().unwrap());
        let heard: Arc<Mutex<Vec<String>>> = Arc::default();
        let lines = heard.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    continue;
                };
                let mut line = String::new();
                let _ = BufReader::new(&mut stream).read_line(&mut line).await;
                lines.lock().unwrap().push(line);
                let answer = b"{\"id\":0,\"result\":[\"fake\",\"1.4\"]}\n";
                let _ = stream.write_all(answer).await;
            }
        });
        (url, fingerprint, heard)
    }

    /// The certificate accepted for a server is the one that opens a
    /// connection to it: another one there, or any before one is accepted,
    /// is refused, named, and nothing is asked of that server.
    #[tokio::test]
    async fn no_certificate_but_the_accepted_one_opens_a_connection() {
        use crate::chain::electrum::{Target, rpc::Connection};
        let (url, fingerprint, heard) = self_signed_server().await;
        let open = |pin: Option<String>| {
            let target = Target::new(url.clone(), pin);
            async move { Connection::open(&target, None).await.err() }
        };
        assert_eq!(open(Some(fingerprint.clone())).await, None);
        assert_eq!(heard.lock().unwrap().len(), 1);

        let other = ["AA"; 32].join(":");
        let changed = open(Some(other.clone())).await.unwrap();
        assert!(changed.contains(&fingerprint), "{changed}");
        assert!(changed.contains(&other), "{changed}");
        let unknown = open(None).await.unwrap();
        assert!(unknown.contains(&fingerprint), "{unknown}");
        assert_eq!(heard.lock().unwrap().len(), 1);
    }

    /// An Electrum server in the clear behind a TLS address answers the
    /// handshake with a line of JSON: the failure says so and what to do,
    /// not the library's name for a record it cannot read.
    #[test]
    fn a_server_in_the_clear_is_no_reason_to_turn_tls_off_first() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = [0u8; 512];
            let _ = stream.read(&mut hello);
            let _ = stream.write_all(b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32700}}\n");
            // Held until the client has read the answer and gone.
            let _ = stream.read(&mut hello);
        });
        let error = connect("127.0.0.1", port, None, Duration::from_secs(5)).unwrap_err();
        let said = error.to_string();
        assert!(said.contains("answered without TLS"), "{said}");
        // Something else may be answering in the server's place: turning
        // TLS off is never the first thing it says to do.
        let kept = said.find("keep TLS on and try another network");
        let off = said.find("turn TLS off");
        assert!(kept.is_some() && kept < off, "{said}");
        assert!(!said.contains("InvalidContentType"), "{said}");
        // An onion address answers for the server: nobody takes its place.
        let clear = std::io::Error::other(rustls::Error::InvalidMessage(
            rustls::InvalidMessage::InvalidContentType,
        ));
        let onion = handshake_failed(&clear, true);
        assert!(onion.contains("turn TLS off"), "{onion}");
        assert!(!onion.contains("another network"), "{onion}");
        assert!(Fault::from(error).is_outage());
        server.join().unwrap();
    }

    /// A name that does not resolve is a server out of reach, not a
    /// certificate refused.
    #[test]
    fn an_unusable_host_name_is_unreachable_not_a_certificate_refusal() {
        let error = connect("not a host", 50002, None, Duration::from_millis(200))
            .expect_err("connecting to a broken name must fail");
        assert!(matches!(error, ConnectError::Unreachable(_)), "{error}");
        assert!(Fault::from(error).is_outage());
    }
}
