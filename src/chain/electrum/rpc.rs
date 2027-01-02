//! The Electrum client of every request but those of the live watcher. It
//! is a future like any other. Dropped, it closes its socket, and nothing
//! of it waits on a thread.
//!
//! The socket is opened the way the live watcher opens its own
//! ([`crate::chain::net`]): TCP, the Tor proxy in front of it for a
//! hidden service and a refusal without one, TLS checked by the
//! verifier every Electrum connection goes through, an accepted
//! fingerprint included. Every answer is one line of at most
//! [`super::MAX_LINE`] bytes, a connection reads [`super::MAX_READ`] at
//! most, every answer together, requests go out a window at a time, each
//! [`WRITE_PART`] of one with the socket timeout to be taken in, and
//! each answer has the socket timeout of the server to start arriving
//! in, then again after each part of it: a long history over a slow line
//! takes the time it takes, and the caller's deadline ends a server that
//! drips.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

use super::{
    CLIENT_NAME, MAX_LINE, MAX_READ, PROTOCOL, TIMEOUT, TOR_TIMEOUT, Target, parse, too_long,
};
use crate::chain::net::{self, BoxStream, LineReader, LineTooLong};
use crate::chain::patience::Progress;
use crate::chain::{Fault, server_words};

/// Requests awaiting their answer at any time. ElectrumX, from 1.18 on,
/// holds small answers back until a kilobyte of them waits or a second
/// has passed, and some forty-byte answers fill that kilobyte; fewer
/// would wait the second at every round. No more than fifty: on a session
/// it slows down, ElectrumX serves a few requests at a time, one every two
/// seconds or so, and a request still waiting after thirty is an error
/// that costs the session a hundred; a hundred waiting would reach that
/// well before the session is cut for what it costs.
pub(crate) const WINDOW: usize = 50;
/// The same for transactions, which Fulcrum reads from bitcoind: past
/// fifty of them waiting there, it holds the client back for at least
/// 200 ms (`bitcoind_throttle`).
const TX_WINDOW: usize = 40;
/// How much of a request is timed at once as it goes out: a transaction
/// of hundreds of kilobytes takes a slow line more than the socket
/// timeout to send, and only a server that takes none of it is down.
const WRITE_PART: usize = 16 << 10;
/// Lines that answer nothing asked, in a row, before the server is
/// taken for one that does not speak the protocol.
const MAX_STRAY: usize = 1_000;
/// The longest error read whole, in bytes of JSON: what is shown of one
/// is a line of words, and of one longer only the start of its message is
/// kept.
const ERROR_MAX: usize = 64 << 10;

/// Why a call came back without its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallError {
    /// The server answered with an error: its words as it sent them, to
    /// show only as [`server_words`] leaves them, and whether it turned
    /// the request down for want of memory ([`super::out_of_budget`]),
    /// which is an outage of the server whatever was asked.
    Refused { words: String, busy: bool },
    /// The answer was longer than a line may be.
    TooLong,
    /// The connection failed, or the answer was not the protocol.
    Failed(Fault),
}

impl CallError {
    /// A refusal in the server's words.
    #[cfg(test)]
    pub(crate) fn refused(words: impl Into<String>) -> CallError {
        CallError::Refused {
            words: words.into(),
            busy: false,
        }
    }
}

/// The answer to a call, `None` where the server refused it: what it
/// would have said is then unknown, and the rest goes on without it.
pub(crate) fn unless_refused<T>(answer: Result<T, CallError>) -> Result<Option<T>, CallError> {
    match answer {
        Ok(answer) => Ok(Some(answer)),
        Err(CallError::Refused { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Refused { words, .. } => {
                write!(f, "the server refused the request: {}", server_words(words))
            }
            CallError::TooLong => f.write_str(&too_long(MAX_LINE)),
            CallError::Failed(fault) => write!(f, "{fault}"),
        }
    }
}

/// A refusal for want of memory is an outage, and a failed connection
/// is what it was found to be; any other refusal, whatever its words,
/// is not.
impl From<CallError> for Fault {
    fn from(error: CallError) -> Fault {
        match &error {
            CallError::Refused { busy: true, .. } => Fault::outage(error.to_string()),
            CallError::Refused { busy: false, .. } | CallError::TooLong => {
                Fault::other(error.to_string())
            }
            CallError::Failed(fault) => fault.clone(),
        }
    }
}

/// The message of a JSON-RPC error, or the error itself without one.
pub(super) fn message(error: &Value) -> String {
    error
        .get("message")
        .and_then(Value::as_str)
        .map_or_else(|| error.to_string(), str::to_owned)
}

/// The refusal the error of an answer tells, `None` for a null one. An
/// error past [`ERROR_MAX`] is a server that echoes what it was sent, as
/// ElectrumX does with a transaction its node refused: the words of the
/// node come first.
fn refusal(error: &str) -> Result<Option<CallError>, CallError> {
    if error.len() > ERROR_MAX {
        #[derive(Deserialize)]
        struct Echo {
            message: String,
        }
        let Ok(Echo { message: mut words }) = serde_json::from_str(error) else {
            return Err(CallError::Failed(Fault::other("unexpected response")));
        };
        words.truncate(words.floor_char_boundary(ERROR_MAX));
        return Ok(Some(CallError::Refused { words, busy: false }));
    }
    let error: Value = serde_json::from_str(error).unwrap_or(Value::Null);
    Ok((!error.is_null()).then(|| CallError::Refused {
        words: message(&error),
        busy: super::out_of_budget(&error),
    }))
}

/// One request as it goes on the wire, its parameters borrowed: a batch
/// keeps them for the requests it asks again, and copies none.
#[derive(Serialize)]
struct Outgoing<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: &'a Value,
}

/// One answer as it comes off the wire: the result and the error are
/// kept as their text, the result until the caller says what it should
/// be, the error until the answer is one a request waits for.
#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(default)]
    id: Option<u64>,
    #[serde(borrow, default)]
    result: Option<&'a RawValue>,
    #[serde(borrow, default)]
    error: Option<&'a RawValue>,
}

pub(crate) struct Connection {
    reader: LineReader<ReadHalf<BoxStream>>,
    writer: WriteHalf<BoxStream>,
    /// The id of the next request, never used twice: an answer given up on
    /// that comes late is no answer to another request.
    next_id: u64,
    /// Requests sent whose answer has not come.
    owed: usize,
    /// How long the server may send nothing of an answer it owes.
    timeout: Duration,
    /// Bytes read since the connection opened, and how many it may.
    read: usize,
    read_max: usize,
    /// The waits left to this connection for a server out of memory:
    /// see [`super::PAUSES`].
    pauses: u32,
    /// What the server answered so far to the sync that runs on it: see
    /// [`crate::chain::patience`].
    progress: Arc<Progress>,
}

impl Connection {
    /// Connects to `target` and agrees on the protocol. `proxy` is the
    /// Tor proxy the caller resolved; only an onion host goes through
    /// it, and an onion host without one is refused before any socket.
    pub(crate) async fn open(target: &Target, proxy: Option<&str>) -> Result<Self, Fault> {
        let (tls, host, port) = parse(&target.url)?;
        let onion = super::is_onion(target, &host);
        let timeout = if onion { TOR_TIMEOUT } else { TIMEOUT };
        let proxy = proxy.filter(|_| onion);
        let stream = net::open(&host, port, target.security(tls), proxy, timeout).await?;
        let mut connection = Connection::over(stream, timeout);
        connection.version().await?;
        Ok(connection)
    }

    /// A connection over a stream already open, TLS and all, before any
    /// call: [`Self::version`] is the one to make first. The server may
    /// send nothing of an answer for `timeout`.
    pub(crate) fn over(stream: BoxStream, timeout: Duration) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Connection {
            reader: LineReader::new(reader, MAX_LINE),
            writer,
            next_id: 0,
            owed: 0,
            timeout,
            read: 0,
            read_max: MAX_READ,
            pauses: super::PAUSES,
            progress: Arc::default(),
        }
    }

    /// Counts the answers from here on in `progress`.
    pub(super) fn counts_in(&mut self, progress: Arc<Progress>) {
        self.progress = progress;
    }

    /// Readies a connection that served one sync for the next, which may
    /// read as much and wait as often as on a new one.
    pub(super) fn renew(&mut self) {
        self.read = 0;
        self.pauses = super::PAUSES;
    }

    /// The requests sent since the connection opened.
    pub(super) fn asked(&self) -> u64 {
        self.next_id
    }

    /// The answers the server still owes.
    pub(super) fn owed(&self) -> usize {
        self.owed
    }

    /// `server.version`, the call that fixes the protocol, and the
    /// server's answer: its software and the version agreed on.
    pub(crate) async fn version(&mut self) -> Result<Value, CallError> {
        self.call("server.version", json!([CLIENT_NAME, [PROTOCOL, PROTOCOL]]))
            .await
    }

    /// One call, and its result read as `T`.
    pub(crate) async fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<T, CallError> {
        let mut answers = self
            .each(method, vec![params], |_, answer| Ok(answer))
            .await?;
        answers.remove(0)
    }

    /// The same method for each of `params`, and what `read` makes of each
    /// answer, in their order: see [`Self::batch`]. The first error of
    /// `read` ends it.
    pub(crate) async fn each<T: DeserializeOwned, U>(
        &mut self,
        method: &str,
        params: Vec<Value>,
        mut read: impl FnMut(usize, Result<T, CallError>) -> Result<U, CallError>,
    ) -> Result<Vec<U>, CallError> {
        let mut answers: Vec<Option<U>> = params.iter().map(|_| None).collect();
        self.batch(method, params, |index, answer| {
            answers[index] = Some(read(index, answer)?);
            Ok(())
        })
        .await?;
        let whole: Option<Vec<U>> = answers.into_iter().collect();
        whole.ok_or_else(|| CallError::Failed(Fault::other("no answer")))
    }

    /// The same method for each of `params`, a window at a time. Each
    /// result is handed to `each` with the index of its parameters as
    /// soon as it arrives, in whatever order the server answers, so a
    /// caller keeps what it needs of it and nothing more. An error from
    /// `each` ends the batch. The requests the server turned down for
    /// want of memory are asked again once, after
    /// [`super::busy_pause`], and their answers then handed over, a
    /// second refusal as a refusal; once the connection has taken its
    /// waits ([`super::PAUSES`]), the first refusal is.
    pub(crate) async fn batch<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Vec<Value>,
        mut each: impl FnMut(usize, Result<T, CallError>) -> Result<(), CallError>,
    ) -> Result<(), CallError> {
        let mut busy = Vec::new();
        let patient = self.pauses > 0;
        self.round(
            method,
            params.iter().enumerate(),
            |index, result| match result {
                Err(CallError::Refused { busy: true, .. }) if patient => {
                    busy.push(index);
                    Ok(())
                }
                result => each(index, result),
            },
        )
        .await?;
        if busy.is_empty() {
            return Ok(());
        }
        self.pauses -= 1;
        tokio::time::sleep(super::busy_pause()).await;
        busy.sort_unstable();
        let again = busy.into_iter().map(|index| (index, &params[index]));
        self.round(method, again, each).await
    }

    /// The requests of `queue`, each the index of its parameters and
    /// those parameters, a window at a time: see [`Self::batch`].
    async fn round<T: DeserializeOwned>(
        &mut self,
        method: &str,
        mut queue: impl Iterator<Item = (usize, &Value)>,
        mut each: impl FnMut(usize, Result<T, CallError>) -> Result<(), CallError>,
    ) -> Result<(), CallError> {
        let window = match method {
            "blockchain.transaction.get" => TX_WINDOW,
            _ => WINDOW,
        };
        let mut waiting: HashMap<u64, usize> = HashMap::new();
        loop {
            while waiting.len() < window {
                let Some((index, params)) = queue.next() else {
                    break;
                };
                let id = self.send(method, params).await?;
                waiting.insert(id, index);
            }
            if waiting.is_empty() {
                return Ok(());
            }
            let (id, result) = self.receive::<T>(&waiting).await?;
            if let Some(index) = waiting.remove(&id) {
                self.owed -= 1;
                each(index, result)?;
            }
        }
    }

    async fn send(&mut self, method: &str, params: &Value) -> Result<u64, CallError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Outgoing {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };
        let mut line = serde_json::to_string(&request)
            .map_err(|_| CallError::Failed(Fault::other("the request could not be written")))?;
        line.push('\n');
        for part in line.as_bytes().chunks(WRITE_PART) {
            let write = async {
                self.writer.write_all(part).await?;
                self.writer.flush().await
            };
            match tokio::time::timeout(self.timeout, write).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => return Err(CallError::Failed(Fault::of_io(&error, None))),
                // A server that takes no more of what it is sent is as
                // down as one that sends nothing back.
                Err(_) => {
                    return Err(CallError::Failed(Fault::outage(
                        "the server stopped reading",
                    )));
                }
            }
        }
        self.owed += 1;
        Ok(id)
    }

    /// The next answer to one of the requests `waiting` for one. Lines
    /// that answer nothing asked, notifications among them, are read
    /// and dropped, within the time the answer has: lines that answer
    /// nothing take from it as much as silence does. The parts of a line
    /// still arriving each start that time again.
    async fn receive<T: DeserializeOwned>(
        &mut self,
        waiting: &HashMap<u64, usize>,
    ) -> Result<(u64, Result<T, CallError>), CallError> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        for _ in 0..MAX_STRAY {
            let line = self.line(deadline).await?;
            self.read = self.read.saturating_add(line.len());
            if self.read > self.read_max {
                return Err(CallError::Failed(Fault::other(format!(
                    "the server sent more than {} MiB on one connection",
                    self.read_max >> 20
                ))));
            }
            let Ok(envelope) = serde_json::from_slice::<Envelope<'_>>(&line) else {
                continue;
            };
            let Some(id) = envelope.id.filter(|id| waiting.contains_key(id)) else {
                continue;
            };
            let refused = envelope.error.map_or(Ok(None), |e| refusal(e.get()));
            if let Some(refused) = refused.unwrap_or_else(Some) {
                return Ok((id, Err(refused)));
            }
            let text = envelope.result.map_or("null", RawValue::get);
            let result = serde_json::from_str::<T>(text)
                .map_err(|_| CallError::Failed(Fault::other("unexpected response")));
            if result.is_ok() {
                self.progress.answered();
                self.progress.weighed(line.len());
            }
            return Ok((id, result));
        }
        Err(CallError::Failed(Fault::other(
            "the server sends answers to nothing it was asked",
        )))
    }

    /// The next line, which starts to arrive by `deadline`, and of which
    /// the server never sends nothing for longer than the timeout.
    async fn line(&mut self, mut deadline: tokio::time::Instant) -> Result<Vec<u8>, CallError> {
        let outage = |words: &str| CallError::Failed(Fault::outage(words));
        loop {
            if let Some(line) = self.reader.held_line() {
                return Ok(line);
            }
            match tokio::time::timeout_at(deadline, self.reader.read_more()).await {
                Ok(Ok(true)) => deadline = tokio::time::Instant::now() + self.timeout,
                Ok(Ok(false)) => return Err(outage("the connection was closed")),
                Ok(Err(error)) if LineTooLong::is(&error) => return Err(CallError::TooLong),
                Ok(Err(error)) => return Err(CallError::Failed(Fault::of_io(&error, None))),
                Err(_) => {
                    let waited = self.timeout.as_secs();
                    return Err(outage(&format!("timed out after {waited} s")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::FakeElectrum;

    /// A connection to a server that sends each of `lines` after its
    /// wait, whatever it is asked, then stays open.
    fn scripted(lines: Vec<(Duration, String)>, timeout: Duration) -> Connection {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            for (wait, line) in lines {
                tokio::time::sleep(wait).await;
                if server
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
            }
            let mut asked = [0u8; 1024];
            while matches!(server.read(&mut asked).await, Ok(read) if read > 0) {}
        });
        Connection::over(Box::new(client), timeout)
    }

    /// Lines that answer nothing, sent each well within the time an
    /// answer has, do not keep a call waiting past that time.
    #[tokio::test(start_paused = true)]
    async fn lines_that_answer_nothing_take_from_the_time_of_an_answer() {
        let stray = (Duration::from_millis(300), r#"{"method":"x"}"#.to_owned());
        let mut lines = vec![stray; 10];
        lines.push((Duration::ZERO, r#"{"id":0,"result":5}"#.to_owned()));
        let mut connection = scripted(lines, Duration::from_secs(1));
        let started = tokio::time::Instant::now();
        let answer = connection
            .call::<Value>("blockchain.transaction.get", json!(["00"]))
            .await;
        assert_eq!(
            answer.unwrap_err(),
            CallError::Failed(Fault::outage("timed out after 1 s"))
        );
        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    /// A large transaction over a slow line takes the time it takes, as
    /// long as the server keeps taking some of it; one that stops taking
    /// it is given up on after the socket timeout.
    #[tokio::test(start_paused = true)]
    async fn a_large_request_is_timed_while_nothing_of_it_goes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const SILENCE: Duration = Duration::from_secs(20);
        // A server that takes 4 KiB a second, `taken` bytes at most.
        let sending = async |taken: usize| {
            let (client, mut server) = tokio::io::duplex(4 << 10);
            tokio::spawn(async move {
                let mut part = vec![0u8; 4 << 10];
                let mut read = 0;
                while read < taken {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let size = server.read(&mut part).await.unwrap();
                    read += size;
                    if part[..size].contains(&b'\n') {
                        let _ = server.write_all(b"{\"id\":0,\"result\":\"ok\"}\n").await;
                        break;
                    }
                }
                std::future::pending::<()>().await;
            });
            let started = tokio::time::Instant::now();
            let answer = Connection::over(Box::new(client), SILENCE)
                .call::<String>(
                    "blockchain.transaction.broadcast",
                    json!(["ab".repeat(100 << 10)]),
                )
                .await;
            (answer, started.elapsed())
        };
        let (answer, took) = sending(usize::MAX).await;
        assert_eq!(answer, Ok("ok".to_owned()));
        assert!(took > SILENCE * 2, "{took:?}");
        let (answer, took) = sending(40 << 10).await;
        assert_eq!(
            answer,
            Err(CallError::Failed(Fault::outage(
                "the server stopped reading"
            )))
        );
        assert!(took < SILENCE * 2, "{took:?}");
    }

    /// A long answer over a slow line takes the time it takes, as long as
    /// some of it keeps coming; one that stops half-way is given up on
    /// once nothing came for the time an answer has; and one that never
    /// ends is given up on by whoever asked, at their own deadline.
    #[tokio::test(start_paused = true)]
    async fn an_answer_is_timed_while_nothing_of_it_comes() {
        const SILENCE: Duration = Duration::from_secs(20);
        let slow = |parts: usize, wait: Duration, end: bool| {
            use tokio::io::AsyncWriteExt;
            let (client, mut server) = tokio::io::duplex(1 << 20);
            tokio::spawn(async move {
                let _ = server.write_all(br#"{"id":0,"result":""#).await;
                for _ in 0..parts {
                    tokio::time::sleep(wait).await;
                    let _ = server.write_all(b"ab").await;
                }
                if end {
                    let _ = server.write_all(b"\"}\n").await;
                }
                std::future::pending::<()>().await;
            });
            Connection::over(Box::new(client), SILENCE)
        };
        let ask = |mut connection: Connection| async move {
            connection
                .call::<String>("blockchain.transaction.get", json!(["00"]))
                .await
        };
        let started = tokio::time::Instant::now();
        let read = ask(slow(10, Duration::from_secs(15), true)).await;
        assert_eq!(read.unwrap(), "ab".repeat(10));
        assert!(started.elapsed() >= Duration::from_secs(150));

        let started = tokio::time::Instant::now();
        assert_eq!(
            ask(slow(2, Duration::from_secs(1), false)).await,
            Err(CallError::Failed(Fault::outage("timed out after 20 s")))
        );
        let waited = started.elapsed();
        assert!(
            waited >= SILENCE && waited <= SILENCE + Duration::from_secs(3),
            "{waited:?}"
        );

        let dripping = slow(usize::MAX, Duration::from_secs(1), false);
        let deadline = Duration::from_secs(600);
        assert!(tokio::time::timeout(deadline, ask(dripping)).await.is_err());
    }

    /// A JSON-RPC error reads as a refusal in its words, a null one as
    /// none. One that echoes the transaction it refuses, longer than an
    /// error may be, keeps the words before it; one that long with no
    /// message is no answer.
    #[tokio::test]
    async fn an_error_is_read_in_its_words_up_to_its_cap() {
        let answer = |line: String| async move {
            let mut connection = scripted(vec![(Duration::ZERO, line)], TIMEOUT);
            connection
                .call::<Value>("blockchain.transaction.get", json!(["00"]))
                .await
        };
        let refusal =
            r#"{"jsonrpc":"2.0","id":0,"error":{"code":1,"message":"no such transaction"}}"#;
        assert_eq!(
            answer(refusal.to_owned()).await.unwrap_err(),
            CallError::refused("no such transaction")
        );
        let none = r#"{"jsonrpc":"2.0","id":0,"error":null,"result":5}"#;
        assert_eq!(answer(none.to_owned()).await.unwrap(), json!(5));
        let echo = format!("min relay fee not met [{}]", "é0".repeat(ERROR_MAX));
        let line = json!({ "id": 0, "error": { "code": 1, "message": echo } });
        let CallError::Refused { words, busy: false } = answer(line.to_string()).await.unwrap_err()
        else {
            panic!("a refusal")
        };
        assert!(words.starts_with("min relay fee not met [é0"));
        assert!(words.len() <= ERROR_MAX);
        let long = format!(r#"{{"id":0,"error":[{}0]}}"#, "0,".repeat(ERROR_MAX));
        assert_eq!(
            answer(long).await.unwrap_err(),
            CallError::Failed(Fault::other("unexpected response"))
        );
    }

    /// A connection the server closed is an outage of the server; one
    /// this device cut, a firewall that says no, tells nothing of it.
    #[tokio::test]
    async fn a_connection_that_fails_is_told_by_what_failed() {
        use std::io::{Error, ErrorKind};
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        /// Takes what it is sent, then fails to read, once.
        struct Broken(Option<Error>);
        impl AsyncRead for Broken {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(self.0.take().map_or(Ok(()), Err))
            }
        }
        impl AsyncWrite for Broken {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                sent: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(sent.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        for (error, outage) in [
            (Error::from(ErrorKind::ConnectionReset), true),
            (Error::other("no route"), false),
        ] {
            let mut connection = Connection::over(Box::new(Broken(Some(error))), TIMEOUT);
            let failed = connection.version().await.unwrap_err();
            assert_eq!(Fault::from(failed.clone()).is_outage(), outage, "{failed}");
        }
    }

    /// A connection reads so much in all, every answer together, and no
    /// more: a server that keeps sending fails the call instead of
    /// keeping the client reading.
    #[tokio::test]
    async fn a_connection_reads_so_much_and_no_more() {
        let server = FakeElectrum::start().await;
        let target = Target::new(format!("tcp://{}", server.address), None);
        let mut connection = Connection::open(&target, None).await.unwrap();
        connection.read_max = connection.read + 1_000;
        let mut answered = 0;
        let headers = (0..50).map(|height| json!([height])).collect();
        let refused = connection
            .batch::<String>("blockchain.block.header", headers, |_, answer| {
                answer?;
                answered += 1;
                Ok(())
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            refused.starts_with("the server sent more than"),
            "{refused}"
        );
        assert!(answered < 10, "{answered}");
    }

    /// The requests of a batch go out a window at a time, wide enough to
    /// fill the kilobyte ElectrumX holds small answers back for: the
    /// server's wait comes at the end of the batch, not at every round.
    #[tokio::test]
    async fn a_batch_fills_what_a_padding_server_holds_back() {
        let server = FakeElectrum::start().await;
        // Held long enough for a busy machine to ask for more meanwhile.
        server.state.lock().unwrap().hold = Some((1024, Duration::from_millis(500)));
        let target = Target::new(format!("tcp://{}", server.address), None);
        let mut connection = Connection::open(&target, None).await.unwrap();
        let hashes = (0..100).map(|n| json!([format!("{n:064x}")])).collect();
        let mut answered = 0;
        connection
            .batch::<Value>("blockchain.scripthash.get_history", hashes, |_, answer| {
                answer?;
                answered += 1;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(answered, 100);
        let waits = server.state.lock().unwrap().timed_flushes;
        assert!(waits <= 2, "{waits} waits");
    }

    /// Requests the server turns down for want of memory, the electrs of
    /// Blockstream under load, are asked again once, five seconds later
    /// and no more than a fifth beyond, all of them after one wait: two
    /// transactions of three here. A second refusal is the answer, in
    /// the server's words: the history on another connection.
    #[tokio::test]
    async fn requests_turned_down_for_memory_are_asked_again_once() {
        use crate::testkit::{nowhere, script, scripthash, transaction};
        let server = FakeElectrum::start().await;
        let txs: Vec<_> = (1..=3)
            .map(|n| transaction(&[nowhere(n, 0)], &[(&script(n), 1_000)]))
            .collect();
        for tx in &txs {
            server.add_tx(tx);
        }
        {
            let mut state = server.state.lock().unwrap();
            state.busy.insert("blockchain.transaction.get", 2);
            state.busy.insert("blockchain.scripthash.get_history", 2);
        }
        let target = Target::new(format!("tcp://{}", server.address), None);
        let mut fetching = Connection::open(&target, None).await.unwrap();
        let mut reading = Connection::open(&target, None).await.unwrap();
        let params: Vec<Value> = txs
            .iter()
            .map(|tx| json!([tx.compute_txid().to_string()]))
            .collect();
        let started = std::time::Instant::now();
        let mut read = vec![false; txs.len()];
        let (fetched, history) = tokio::join!(
            fetching.batch::<String>("blockchain.transaction.get", params, |index, hex| {
                read[index] =
                    hex? == bdk_wallet::bitcoin::consensus::encode::serialize_hex(&txs[index]);
                Ok(())
            }),
            reading.call::<Value>(
                "blockchain.scripthash.get_history",
                json!([scripthash(&script(1))]),
            ),
        );
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(5) && waited < Duration::from_secs(10),
            "{waited:?}"
        );
        fetched.unwrap();
        assert_eq!(read, [true, true, true]);
        assert_eq!(
            history.unwrap_err(),
            CallError::Refused {
                words: "response budget exhausted, retry later".to_owned(),
                busy: true,
            }
        );
        let asked = server.state.lock().unwrap().asked.clone();
        let count = |method: &str| asked.iter().filter(|asked| *asked == method).count();
        assert_eq!(count("blockchain.transaction.get"), 5);
        assert_eq!(count("blockchain.scripthash.get_history"), 2);
    }

    /// A connection waits for a server out of memory three times at most,
    /// fifteen seconds or so in all: past them, the refusal is the answer
    /// at once, an outage of the server, and the sync moves on instead of
    /// waiting out its deadline batch after batch.
    #[tokio::test(start_paused = true)]
    async fn a_connection_waits_three_times_at_most() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (client, server) = tokio::io::duplex(1 << 20);
        // Every other request is turned down, the first among them.
        let heard = tokio::spawn(async move {
            let (reader, mut writer) = tokio::io::split(server);
            let mut lines = BufReader::new(reader).lines();
            let mut heard = 0;
            while let Ok(Some(line)) = lines.next_line().await {
                let id = serde_json::from_str::<Value>(&line).unwrap()["id"].clone();
                let answer = if heard % 2 == 0 {
                    let message = "response budget exhausted, retry later";
                    json!({ "id": id, "error": { "code": 2, "message": message } })
                } else {
                    json!({ "id": id, "result": 5 })
                };
                heard += 1;
                let _ = writer.write_all(format!("{answer}\n").as_bytes()).await;
            }
            heard
        });
        let mut connection = Connection::over(Box::new(client), TIMEOUT);
        let started = tokio::time::Instant::now();
        for _ in 0..3 {
            let answer = connection.call::<Value>("server.ping", json!([])).await;
            assert_eq!(answer.unwrap(), json!(5));
        }
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(15) && waited < Duration::from_secs(19),
            "{waited:?}"
        );
        let refused = connection.call::<Value>("server.ping", json!([])).await;
        assert!(started.elapsed() - waited < Duration::from_secs(1));
        assert!(Fault::from(refused.unwrap_err()).is_outage());
        drop(connection);
        assert_eq!(heard.await.unwrap(), 7);
    }

    /// What a connection may read and how often it waits are counted for
    /// each sync, not for all those it serves.
    #[tokio::test]
    async fn a_kept_connection_counts_anew_for_each_sync() {
        let server = FakeElectrum::start().await;
        let target = Target::new(format!("tcp://{}", server.address), None);
        let network = crate::network::Network::Signet;
        let spare = super::super::spare::Spare::default();
        let mut loan = spare.borrow(network, &target, None).await.unwrap();
        // As a sync that read and waited all it could.
        loan.connection.read_max = loan.connection.read;
        loan.connection.pauses = 0;
        spare.give_back(loan);
        let mut loan = spare.borrow(network, &target, None).await.unwrap();
        assert_eq!(server.state.lock().unwrap().connections.len(), 1);
        loan.connection.read_max = MAX_READ;
        server
            .state
            .lock()
            .unwrap()
            .busy
            .insert("blockchain.block.header", 1);
        let genesis = loan
            .connection
            .call::<String>("blockchain.block.header", json!([0]))
            .await;
        assert!(genesis.is_ok(), "{genesis:?}");
    }

    /// A request the server refuses costs its own answer and no other: the
    /// rest of the batch is read, in its order, without being asked again.
    #[tokio::test]
    async fn a_refusal_costs_no_other_answer_of_its_batch() {
        let server = FakeElectrum::start().await;
        server.state.lock().unwrap().refused_headers.insert(40);
        let target = Target::new(format!("tcp://{}", server.address), None);
        let mut connection = Connection::open(&target, None).await.unwrap();
        let heights = (0..100).map(|height| json!([height])).collect();
        let headers: Vec<Option<String>> = connection
            .each("blockchain.block.header", heights, |_, hex| {
                unless_refused(hex)
            })
            .await
            .unwrap();
        let refused: Vec<usize> = (0..100).filter(|at| headers[*at].is_none()).collect();
        assert_eq!(refused, [40]);
        let alone: String = connection
            .call("blockchain.block.header", json!([41]))
            .await
            .unwrap();
        assert_eq!(headers[41].as_ref(), Some(&alone));
        assert_eq!(server.state.lock().unwrap().asked.len(), 1 + 100 + 1);
    }

    /// Whatever the server wrote, a refusal is shown on one short line: no
    /// line break, no mark that turns the text around, nothing past 200
    /// characters.
    #[test]
    fn a_refusal_is_shown_on_one_short_line() {
        let written = format!("history \u{202E}too long\nsee {}", "x".repeat(300));
        let shown = Fault::from(CallError::refused(written)).to_string();
        let words = shown
            .strip_prefix("the server refused the request: ")
            .unwrap();
        assert!(words.starts_with("history too longsee xx"), "{words}");
        assert_eq!(words.chars().count(), 201);
        assert!(words.ends_with('\u{2026}'));
    }
}
