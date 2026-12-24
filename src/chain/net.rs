//! The sockets of the live watcher and of the Electrum client
//! ([`crate::chain::electrum::rpc`]): TCP, the Tor proxy in front of it
//! when the host is a hidden service, and TLS on top when the address
//! asks for it.
//!
//! Everything else goes through `reqwest`, which cannot hold a socket
//! open and wait on it, under the same three rules. An onion host is reached
//! through the SOCKS proxy the caller resolved, by name, and refused
//! when there is none: nothing here ever resolves one. An Electrum
//! server presents its certificate to the verifier of
//! [`crate::chain::tls`], pin included. An HTTPS server is checked
//! against the public authorities, as the HTTP client checks it.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::chain::tor::socks::{self, NO_AUTH, USER_PASS, VERSION};
use crate::chain::{Fault, tls};

/// Anything a session can read from and write to.
pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub(crate) type BoxStream = Box<dyn Stream>;

/// What is laid over the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Security<'a> {
    /// Nothing: `tcp://` and `http://`.
    Plain,
    /// TLS checked against the public authorities: `https://`.
    Public,
    /// TLS checked the Electrum way: the public authorities, or the
    /// fingerprint the user accepted for this host.
    Electrum { pin: Option<&'a str> },
}

/// Opens a connection to `host:port`. `proxy` is the Tor SOCKS proxy
/// the caller resolved, `user:password@host:port` or `host:port`, and
/// is what the connection goes through when given. The whole opening,
/// TLS included, gets `budget`. A connection that cannot be opened, its
/// TLS or its time, is an outage of the server, unless it fails on the
/// way through Tor: that is this device's.
pub(crate) async fn open(
    host: &str,
    port: u16,
    security: Security<'_>,
    proxy: Option<&str>,
    budget: Duration,
) -> Result<BoxStream, Fault> {
    let onion = crate::chain::is_onion_host(host);
    // Checked here again, below whatever the caller decided: the one
    // place a name turns into a connection is the one place an onion
    // without a route must stop.
    if onion && proxy.is_none() {
        return Err(crate::chain::tor::no_route(host).into());
    }
    let opening = async {
        let socket = match proxy {
            Some(proxy) => through_socks(proxy, host, port).await?,
            None => super::dial::connect_async(host, port, budget)
                .await
                // The budget is held below: a time limit here is the
                // system's own.
                .map_err(|e| Fault::of_io(&e, None))?,
        };
        let _ = socket.set_nodelay(true);
        let config = match security {
            Security::Plain => return Ok(Box::new(socket) as BoxStream),
            Security::Public => tls::public_config()?,
            Security::Electrum { .. } if onion => tls::onion_config()?,
            Security::Electrum { pin } => {
                let handshake = tls::Handshake::new(pin)?;
                let name = tls::server_name(host)?;
                return match TlsConnector::from(handshake.config.clone())
                    .connect(name, socket)
                    .await
                {
                    Ok(stream) => Ok(Box::new(stream) as BoxStream),
                    Err(error) => Err(handshake.refusal(&error).into()),
                };
            }
        };
        let name = tls::server_name(host)?;
        TlsConnector::from(config)
            .connect(name, socket)
            .await
            .map(|stream| Box::new(stream) as BoxStream)
            .map_err(|e| Fault::outage(tls::handshake_failed(&e)))
    };
    match tokio::time::timeout(budget, opening).await {
        Ok(result) => result,
        Err(_) => {
            let late = format!("could not connect within {} s", budget.as_secs());
            Err(match proxy {
                Some(_) => Fault::other(late),
                None => Fault::outage(late),
            })
        }
    }
}

/// A SOCKS5 `CONNECT` to `host:port` by name, RFC 1928, with the
/// username and password of RFC 1929 when the proxy string carries
/// them. The name goes to the proxy as spelled: an onion has nowhere
/// to be resolved but inside Tor.
pub(crate) async fn through_socks(
    proxy: &str,
    host: &str,
    port: u16,
) -> Result<TcpStream, SocksFailure> {
    const CONNECT: u8 = 1;
    const DOMAIN: u8 = 3;
    let fail = SocksFailure::Proxy;
    let (credentials, address) = crate::chain::tor::split_proxy(proxy);
    let name = host.as_bytes();
    if name.is_empty() || name.len() > 255 {
        return Err(fail("the host name does not fit a SOCKS request"));
    }
    let mut socket = TcpStream::connect(address)
        .await
        .map_err(|_| fail("the proxy does not answer"))?;
    let io = |_| fail("the proxy closed the connection");

    // One method, the one meant: offered both, a proxy may choose to hear
    // no credentials, and then nothing tells this use from the others.
    let method = match credentials {
        Some(_) => USER_PASS,
        None => NO_AUTH,
    };
    socket.write_all(&[VERSION, 1, method]).await.map_err(io)?;
    let mut choice = [0u8; 2];
    socket.read_exact(&mut choice).await.map_err(io)?;
    match (choice, credentials) {
        ([VERSION, NO_AUTH], None) => {}
        ([VERSION, USER_PASS], Some((username, password))) => {
            if username.len() > 255 || password.len() > 255 {
                return Err(fail("the proxy credentials do not fit a SOCKS request"));
            }
            socket
                .write_all(&socks::login(username, password))
                .await
                .map_err(io)?;
            let mut verdict = [0u8; 2];
            socket.read_exact(&mut verdict).await.map_err(io)?;
            if verdict[1] != 0 {
                return Err(fail("the proxy refused the credentials"));
            }
        }
        _ => return Err(fail("the proxy offers no usable authentication")),
    }

    let mut request = vec![VERSION, CONNECT, 0, DOMAIN, name.len() as u8];
    request.extend_from_slice(name);
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).await.map_err(io)?;
    let mut reply = [0u8; 4];
    socket.read_exact(&mut reply).await.map_err(io)?;
    if reply[0] != VERSION {
        return Err(fail("the proxy does not speak SOCKS5"));
    }
    if reply[1] != 0 {
        return Err(SocksFailure::Reply(reply[1]));
    }
    // The bound address, which nothing here needs: read and dropped.
    let rest = match reply[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        DOMAIN => {
            let mut length = [0u8; 1];
            socket.read_exact(&mut length).await.map_err(io)?;
            usize::from(length[0]) + 2
        }
        _ => return Err(fail("the proxy answered with an unknown address type")),
    };
    let mut bound = [0u8; 257];
    socket.read_exact(&mut bound[..rest]).await.map_err(io)?;
    Ok(socket)
}

/// Why a connection through the Tor proxy did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocksFailure {
    /// The proxy itself: it does not answer, hangs up, or does not
    /// speak SOCKS5 the way it is spoken to. This device's failure.
    Proxy(&'static str),
    /// The proxy answered the `CONNECT` with this reply code of RFC
    /// 1928: the way through Tor to the host failed.
    Reply(u8),
}

/// The RFC 1928 reply code for a connection the host refused.
pub(crate) const SOCKS_REFUSED: u8 = 5;

impl std::fmt::Display for SocksFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self {
            SocksFailure::Proxy(what) => what,
            SocksFailure::Reply(3) => "network unreachable",
            SocksFailure::Reply(4) => "host unreachable",
            SocksFailure::Reply(SOCKS_REFUSED) => "connection refused",
            SocksFailure::Reply(6) => "the circuit timed out",
            SocksFailure::Reply(_) => "the proxy could not reach the host",
        };
        write!(f, "could not connect through Tor: {what}")
    }
}

/// Words of the core's own, as they were when this was a string.
impl From<SocksFailure> for Fault {
    fn from(failure: SocksFailure) -> Fault {
        Fault::other(failure.to_string())
    }
}

/// What [`LineReader`] fails with when a line runs past its limit,
/// inside the `io::Error`, so a caller can tell it from a failure of
/// the connection.
#[derive(Debug)]
pub(crate) struct LineTooLong;

impl std::fmt::Display for LineTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server sent a line without an end")
    }
}

impl std::error::Error for LineTooLong {}

impl LineTooLong {
    pub(crate) fn is(error: &std::io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.is::<LineTooLong>())
    }
}

/// Reads lines off a stream, never holding more than `limit` bytes of
/// one: a server that sends a line without an end is cut off, not
/// buffered. Each byte is moved once whatever the lines are cut into:
/// a server that sends a flood of empty lines costs their length, not
/// its square. Cancel safe: what was read stays here between calls.
pub(crate) struct LineReader<R> {
    inner: R,
    buffer: Vec<u8>,
    /// Where the next line starts in `buffer`.
    start: usize,
    /// Where the search for its end goes on.
    scanned: usize,
    limit: usize,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    pub(crate) fn new(inner: R, limit: usize) -> Self {
        LineReader {
            inner,
            buffer: Vec::new(),
            start: 0,
            scanned: 0,
            limit,
        }
    }

    /// The next line without its end, `None` once the stream is closed.
    pub(crate) async fn next_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(line) = self.held_line() {
                return Ok(Some(line));
            }
            if !self.read_more().await? {
                return Ok(None);
            }
        }
    }

    /// The next line without its end, when it was read whole already.
    pub(crate) fn held_line(&mut self) -> Option<Vec<u8>> {
        let Some(offset) = self.buffer[self.scanned..].iter().position(|b| *b == b'\n') else {
            self.scanned = self.buffer.len();
            return None;
        };
        let end = self.scanned + offset;
        let mut line = self.buffer[self.start..end].to_vec();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        self.start = end + 1;
        self.scanned = self.start;
        Some(line)
    }

    /// Waits for more of the line to come, once: `false` when the stream
    /// is closed. For a caller that times the bytes of a line, not the
    /// line.
    pub(crate) async fn read_more(&mut self) -> std::io::Result<bool> {
        // The lines already handed out go, once, before more is read.
        self.buffer.drain(..self.start);
        self.scanned -= self.start;
        self.start = 0;
        if self.buffer.len() > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                LineTooLong,
            ));
        }
        let mut chunk = [0u8; 4096];
        let read = self.inner.read(&mut chunk).await?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read > 0)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use tokio::net::TcpListener;

    use super::*;

    const ONION: &str = "gerfautexample000000000000000000000000000000000000000.onion";
    const BUDGET: Duration = Duration::from_secs(5);

    /// A port nothing listens on is a server out of reach, read from the
    /// kind of the error by the list every socket reads.
    #[tokio::test]
    async fn a_closed_port_is_an_outage() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let fault = open("127.0.0.1", port, Security::Plain, None, BUDGET)
            .await
            .err()
            .expect("nothing listens there");
        assert!(fault.is_outage(), "{fault}");
        assert_eq!(fault, "could not connect");
    }

    /// An onion host with no proxy never becomes a connection, and so
    /// never a lookup: the refusal comes before any socket exists.
    #[tokio::test]
    async fn an_onion_without_a_route_is_refused_before_any_socket() {
        for security in [
            Security::Plain,
            Security::Public,
            Security::Electrum { pin: None },
        ] {
            let error = open(ONION, 50001, security, None, BUDGET)
                .await
                .err()
                .expect("no route, no connection");
            assert!(error.starts_with("tor: "), "{error}");
        }
        let shouted = ONION.to_ascii_uppercase();
        let error = open(&shouted, 50001, Security::Plain, None, BUDGET)
            .await
            .err()
            .expect("an onion in capitals is an onion");
        assert!(error.starts_with("tor: "), "{error}");
    }

    /// Through the proxy, the name reaches it as spelled, with the
    /// credentials it asks for, and the stream carries bytes both ways.
    #[tokio::test]
    async fn an_onion_goes_through_the_proxy_by_name() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = upstream.accept().await {
                let mut hello = [0u8; 5];
                if stream.read_exact(&mut hello).await.is_ok() {
                    let _ = stream.write_all(b"world").await;
                }
            }
        });
        let asked: Arc<Mutex<Vec<(String, u16)>>> = Arc::default();
        let (listener, address) = socks::bind().await.unwrap();
        let password = socks::Password::new("pass");
        let seen = asked.clone();
        tokio::spawn(socks::serve(listener, password, move |_, host, port| {
            seen.lock().unwrap().push((host, port));
            async move { TcpStream::connect(upstream_address).await }
        }));

        let proxy = format!("user:pass@{address}");
        let mut stream = open(ONION, 50001, Security::Plain, Some(&proxy), BUDGET)
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut answer = [0u8; 5];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"world");
        assert_eq!(*asked.lock().unwrap(), vec![(ONION.to_owned(), 50001)]);

        // The wrong credentials get nothing.
        let wrong = format!("user:nope@{address}");
        assert!(
            open(ONION, 50001, Security::Plain, Some(&wrong), BUDGET)
                .await
                .is_err()
        );
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    /// A way through Tor that takes too long is this device's: the server
    /// may be well.
    #[tokio::test]
    async fn a_proxy_that_never_answers_is_no_outage_of_the_server() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy = listener.local_addr().unwrap().to_string();
        let budget = Duration::from_secs(1);
        let late = open(ONION, 50001, Security::Plain, Some(&proxy), budget)
            .await
            .err()
            .expect("nobody answers");
        assert_eq!(late, "could not connect within 1 s");
        assert!(!late.is_outage());
    }

    /// With credentials to present, no other way in is offered: a proxy
    /// that would rather not ask for them cannot leave them unheard.
    #[tokio::test]
    async fn credentials_are_the_only_method_offered_when_there_are_some() {
        for (login, method) in [("user:pass@", USER_PASS), ("", NO_AUTH)] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let proxy = format!("{login}{}", listener.local_addr().unwrap());
            let heard = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut greeting = Vec::new();
                // The refusal ends the client, and with it the reading.
                stream.read_buf(&mut greeting).await.unwrap();
                stream.write_all(&[VERSION, 0xff]).await.unwrap();
                greeting
            });
            assert!(through_socks(&proxy, ONION, 50001).await.is_err());
            assert_eq!(heard.await.unwrap(), [VERSION, 1, method]);
        }
    }

    #[tokio::test]
    async fn a_line_without_an_end_is_cut_off() {
        let (mut writer, reader) = tokio::io::duplex(1 << 16);
        let mut lines = LineReader::new(reader, 1024);
        writer.write_all(b"one\r\ntwo\nthr").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), b"one");
        assert_eq!(lines.next_line().await.unwrap().unwrap(), b"two");
        writer.write_all(b"ee\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), b"three");
        writer.write_all(&vec![b'x'; 8192]).await.unwrap();
        assert!(lines.next_line().await.is_err());
    }

    /// Many lines in one read come out one by one, whole, in order, the
    /// last one completed by the next read; what was handed out is not
    /// held against the limit.
    #[tokio::test]
    async fn many_lines_in_one_read_come_out_in_order() {
        let (mut writer, reader) = tokio::io::duplex(1 << 20);
        let mut lines = LineReader::new(reader, 64);
        let mut sent = Vec::new();
        for n in 0..20_000u32 {
            sent.extend_from_slice(format!("{n}\n").as_bytes());
        }
        sent.extend_from_slice(b"\r\npart");
        writer.write_all(&sent).await.unwrap();
        for n in 0..20_000u32 {
            assert_eq!(
                lines.next_line().await.unwrap().unwrap(),
                n.to_string().as_bytes()
            );
        }
        assert_eq!(lines.next_line().await.unwrap().unwrap(), b"");
        writer.write_all(b"ial\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), b"partial");
        drop(writer);
        assert!(lines.next_line().await.unwrap().is_none());
    }
}
