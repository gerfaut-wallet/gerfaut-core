//! The WebSocket of a mempool instance, `/api/v1/ws`: every block, and
//! the transactions of as many scripts as the server tracks on one
//! connection.
//!
//! That number is `MAX_TRACKED_ADDRESSES` on the server: one by
//! default, ten on the public instances of mainnet, 1,337 on those of
//! signet and the testnets. The first list asked for is as long as one
//! message may be; the server names its number when it refuses a longer
//! list, and the list is cut to it: the head of every wallet is pushed,
//! and the scripts past it are polled over the REST API of the same
//! server, three a minute, thirty on the user's own node.
//!
//! Any Esplora address is tried. A server that is not a mempool
//! instance answers the upgrade with an HTTP status, which is how the
//! watcher learns to poll it instead.

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};
use url::Url;

use super::poll;
use super::{ChangeReason, Exit, Hub, Wake, WatchState, WatchTransport};
use crate::chain::Endpoint;
use crate::chain::net::{self, BoxStream, Security};

/// The largest message read. A notification carries whole
/// transactions, so it can be large; past this the connection is
/// dropped and reopened, which reports every wallet once.
const MAX_MESSAGE: usize = 4 << 20;
/// Scripts asked for before the server has named its limit: past what
/// any instance tracks on one connection, held to what one message
/// carries ([`TRACK_MAX`]).
const FIRST_ASK: usize = 2_000;
/// The longest list of scripts sent at once, in bytes: a mempool
/// instance cuts the connection that sends it a message past 50,000.
const TRACK_MAX: usize = 45_000;

type Socket = WebSocketStream<BoxStream>;

/// The scripts asked for on one connection.
#[derive(Default)]
struct Tracking {
    /// The last list sent.
    scripts: Vec<String>,
    /// How long each list sent was, oldest first, but those a refusal has
    /// settled: the server refuses a list in the order it reads them, and
    /// says nothing of one it takes.
    sent: Vec<usize>,
}

impl Tracking {
    /// How many scripts the server takes, once it has refused a list
    /// naming `named`. The refusal is of the oldest list longer than that:
    /// a second one, for a list sent before the first came back, says
    /// nothing new. A server that names no number, or one its lists kept
    /// to, is asked for none.
    fn limit(&mut self, named: Option<usize>, known: Option<usize>) -> usize {
        let refused = named.and_then(|limit| {
            let at = self.sent.iter().position(|len| *len > limit)?;
            self.sent.drain(..=at);
            Some(limit)
        });
        refused.unwrap_or(0).min(known.unwrap_or(usize::MAX))
    }
}

/// The WebSocket address of an Esplora base address, the host and port
/// to connect to, and what to lay over the socket.
fn address(base: &str) -> Result<(Url, String, u16, bool), String> {
    let mut url = Url::parse(base).map_err(|_| "the address cannot be read".to_owned())?;
    let secure = match url.scheme() {
        "https" => true,
        "http" => false,
        other => return Err(format!("{other}:// has no WebSocket")),
    };
    let host = crate::chain::host_of_parsed(&url).ok_or("the address has no host")?;
    let port = url
        .port_or_known_default()
        .ok_or("the address has no port")?;
    let path = format!("{}/v1/ws", url.path().trim_end_matches('/'));
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    url.set_scheme(if secure { "wss" } else { "ws" })
        .map_err(|()| "the address cannot be read".to_owned())?;
    Ok((url, host, port, secure))
}

pub(super) async fn run(hub: &mut Hub, endpoint: &Endpoint, base: &str) -> Exit {
    let (mut url, host, port, secure) = match address(base) {
        Ok(parts) => parts,
        Err(detail) => return Exit::NoPush(detail),
    };
    let label = endpoint.label();
    hub.set_status(|status| {
        if status.state != WatchState::Reconnecting {
            status.state = WatchState::Connecting;
        }
        status.transport = Some(WatchTransport::MempoolWebsocket);
        status.server = Some(label.clone());
    });
    let (poller, proxy) = match poll::open(hub, endpoint, base).await {
        Ok(opened) => opened,
        Err(exit) => return exit,
    };
    // Credentials in the address travel as a header, the way the HTTP
    // client of a sync sends them, and not in the request line.
    let authorization = (!url.username().is_empty()).then(|| {
        let pair = format!("{}:{}", url.username(), url.password().unwrap_or_default());
        format!("Basic {}", data_encoding::BASE64.encode(pair.as_bytes()))
    });
    let _ = url.set_username("");
    let _ = url.set_password(None);

    let budget = hub.connect_budget(endpoint);
    let opening = {
        let proxy = proxy.clone();
        async move {
            let security = if secure {
                Security::Public
            } else {
                Security::Plain
            };
            let stream = net::open(&host, port, security, proxy.as_deref(), budget)
                .await
                .map_err(|fault| Exit::Unreachable(fault.to_string()))?;
            let mut request = url
                .as_str()
                .into_client_request()
                .map_err(|e| Exit::NoPush(e.to_string()))?;
            if let Some(authorization) = authorization
                && let Ok(value) = HeaderValue::from_str(&authorization)
            {
                request.headers_mut().insert(AUTHORIZATION, value);
            }
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_MESSAGE))
                .max_frame_size(Some(MAX_MESSAGE));
            let upgrade = client_async_with_config(request, stream, Some(config));
            match tokio::time::timeout(budget, upgrade).await {
                Ok(Ok((socket, _))) => Ok(socket),
                // The server answered, and not with a WebSocket: it is
                // there, and has no push to offer.
                Ok(Err(WsError::Http(response))) => Err(Exit::NoPush(format!(
                    "HTTP {}: no WebSocket here",
                    response.status().as_u16()
                ))),
                Ok(Err(error)) => Err(Exit::Unreachable(describe(&error))),
                Err(_) => Err(Exit::Unreachable(format!(
                    "timed out after {} s",
                    budget.as_secs()
                ))),
            }
        }
    };
    let mut socket: Socket = match hub.during(opening).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(exit)) | Err(exit) => return exit,
    };

    hub.alive();
    hub.serve(Some(endpoint));
    hub.set_status(|status| {
        status.state = WatchState::Connected;
        status.transport = Some(WatchTransport::MempoolWebsocket);
        status.server = Some(label.clone());
        status.detail = None;
        status.pushed_scripts = 0;
        status.server_software = None;
    });
    let mut tracked = Tracking::default();
    let want = json!({ "action": "want", "data": ["blocks"] });
    if let Err(detail) = say(&mut socket, &want).await {
        return Exit::Lost(detail);
    }
    if let Err(detail) = track(hub, &mut socket, &mut tracked).await {
        return Exit::Lost(detail);
    }
    // This transport keeps no record of what it missed: at the start,
    // and after a loss, every wallet is worth one sync.
    hub.ready(false);

    let mut next_ping = Instant::now() + hub.timings.keepalive_wait();
    // The REST rounds keep the pace polling keeps, the server's: see
    // [`poll::Pace`].
    let first = hub.pace(endpoint).first_wait(Instant::now());
    let mut next_round = Instant::now() + first.max(hub.timings.poll);
    let mut pong_by: Option<Instant> = None;
    loop {
        let outcome: Result<(), String> = tokio::select! {
            message = socket.next() => match message {
                Some(Ok(Message::Text(text))) => {
                    hub.alive();
                    pong_by = None;
                    match read(hub, text.as_str()) {
                        Some(Refusal(named)) => {
                            hub.track_limit = Some(tracked.limit(named, hub.track_limit));
                            track(hub, &mut socket, &mut tracked).await
                        }
                        None => Ok(()),
                    }
                }
                Some(Ok(Message::Close(_))) | None => Err("the connection was closed".to_owned()),
                Some(Ok(_)) => {
                    hub.alive();
                    pong_by = None;
                    Ok(())
                }
                Some(Err(error)) => Err(describe(&error)),
            },
            wake = hub.wake() => match wake {
                Wake::Stop => {
                    let _ = socket.close(None).await;
                    return Exit::Stop;
                }
                Wake::Reconfigured => {
                    let _ = socket.close(None).await;
                    return Exit::Reconfigured;
                }
                Wake::Wallets if hub.watched.entries.is_empty() => {
                    let _ = socket.close(None).await;
                    return Exit::Reprobe;
                }
                Wake::Wallets => track(hub, &mut socket, &mut tracked).await,
                Wake::Tick { idle } => {
                    // A deadline set before the device slept says
                    // nothing about the server.
                    if idle > hub.timings.keepalive * 2 {
                        pong_by = None;
                    }
                    pong_by.get_or_insert(Instant::now() + hub.pong_budget(endpoint));
                    say(&mut socket, &json!({ "action": "ping" })).await
                }
                Wake::Flushed => Ok(()),
            },
            () = tokio::time::sleep_until(next_ping) => {
                next_ping = Instant::now() + hub.timings.keepalive_wait();
                pong_by.get_or_insert(Instant::now() + hub.pong_budget(endpoint));
                say(&mut socket, &json!({ "action": "ping" })).await
            }
            () = tokio::time::sleep_until(next_round) => {
                // The scripts the server does not push, and only those.
                let plan = poller.plan(&hub.watched, &mut hub.turns, tracked.scripts.len(), 0);
                let began = Instant::now();
                match hub.during(plan.check()).await {
                    Ok(Ok(found)) => poll::apply(hub, found),
                    // The REST side failing does not end a push
                    // connection that works.
                    Ok(Err(_)) => {}
                    Err(exit) => return exit,
                }
                // Nothing was read of the socket during the round: a ping
                // sent before it has the time it took on top of its own.
                pong_by = pong_by.map(|by| by + began.elapsed());
                if let Some(pause) = poller.take_rate_limit() {
                    hub.pace(endpoint).limited(pause, Instant::now());
                }
                let every = hub.timings.poll;
                next_round = Instant::now() + hub.pace(endpoint).wait(every, Instant::now());
                // The list may have changed during the round.
                track(hub, &mut socket, &mut tracked).await
            }
            () = super::sleep_until(pong_by), if pong_by.is_some() => {
                Err("the server stopped answering".to_owned())
            }
        };
        if let Err(detail) = outcome {
            return Exit::Lost(detail);
        }
    }
}

/// Asks the server to track the head of the list, as long as its limit
/// allows, when that differs from what it tracks already.
async fn track(hub: &mut Hub, socket: &mut Socket, tracked: &mut Tracking) -> Result<(), String> {
    let wanted = head(&hub.watched, hub.track_limit.unwrap_or(FIRST_ASK));
    if wanted == tracked.scripts {
        return Ok(());
    }
    say(socket, &json!({ "track-scriptpubkeys": wanted })).await?;
    tracked.sent.push(wanted.len());
    tracked.scripts = wanted;
    let pushed = tracked.scripts.len() as u32;
    hub.set_status(|status| status.pushed_scripts = pushed);
    Ok(())
}

/// The head of the list, as long as a server is asked to track it:
/// `limit` scripts at most, in a message of [`TRACK_MAX`] bytes at most.
fn head(watched: &super::Watched, limit: usize) -> Vec<String> {
    let mut size = json!({ "track-scriptpubkeys": [] }).to_string().len();
    watched
        .entries
        .iter()
        .take(limit)
        .map(|entry| entry.hex.clone())
        .take_while(|hex| {
            // The script, its quotes and the comma before the next.
            size += hex.len() + 3;
            size <= TRACK_MAX
        })
        .collect()
}

/// What is read of a message: the scripts it names, never the
/// transactions under them, and the height of a block, never the block.
/// The rest is skipped as it is parsed, so a large message costs its
/// own size and nothing more.
#[derive(serde::Deserialize)]
struct Frame {
    #[serde(default, rename = "multi-scriptpubkey-transactions")]
    scripts: Option<std::collections::HashMap<String, serde::de::IgnoredAny>>,
    #[serde(default)]
    block: Option<Height>,
    /// The answer to `want`: the recent blocks, the tip among them.
    #[serde(default)]
    blocks: Option<Vec<Height>>,
    #[serde(default, rename = "track-scriptpubkeys-error")]
    refusal: Option<String>,
}

#[derive(serde::Deserialize)]
struct Height {
    #[serde(default)]
    height: Option<u32>,
}

/// A list the server refused to track, and the limit it named.
struct Refusal(Option<usize>);

/// Reads one message. Returns the refusal when it is one.
fn read(hub: &mut Hub, text: &str) -> Option<Refusal> {
    let frame: Frame = serde_json::from_str(text).ok()?;
    for script in frame.scripts.iter().flat_map(|scripts| scripts.keys()) {
        hub.mark_entry(&script.to_ascii_lowercase(), ChangeReason::Activity);
    }
    let tip = frame
        .block
        .iter()
        .chain(frame.blocks.iter().flatten())
        .filter_map(|block| block.height)
        .max();
    if let Some(height) = tip {
        hub.new_tip(height, true);
    }
    // "... supports tracking a maximum of 10 scriptpubkeys"
    let named = frame
        .refusal?
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|digits| digits.parse::<usize>().ok())
        .next_back();
    Some(Refusal(named))
}

async fn say(socket: &mut Socket, message: &Value) -> Result<(), String> {
    let send = socket.send(Message::text(message.to_string()));
    match tokio::time::timeout(std::time::Duration::from_secs(20), send).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(describe(&error)),
        Err(_) => Err("the server stopped reading".to_owned()),
    }
}

fn describe(error: &WsError) -> String {
    match error {
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            "the connection was closed".to_owned()
        }
        WsError::Io(error) => format!("the connection was closed: {error}"),
        WsError::Capacity(_) => "the server sent more than a message may hold".to_owned(),
        _ => "unexpected response".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list of the largest scripts a wallet watches, two thousand of
    /// them, goes out in a message the server takes: well past the
    /// hundred scripts asked for first before, and under its 50,000
    /// bytes.
    #[test]
    fn a_list_to_track_fits_in_one_message() {
        use crate::watch::{WatchLimits, WatchedScript, WatchedWallet};
        let wallet = WatchedWallet {
            wallet_id: "w".to_owned(),
            scripts: (0..2_000u32)
                .map(|n| WatchedScript {
                    script: format!("0020{n:064x}"),
                    lookahead: false,
                    status: None,
                    counts: None,
                    history: Vec::new(),
                })
                .collect(),
            has_pending: false,
            pinned: false,
            holds_coins: false,
            unlisted: 0,
            waiting: Default::default(),
        };
        let watched = super::super::Watched::new(vec![wallet], WatchLimits::OWN_NODE);
        let wanted = head(&watched, FIRST_ASK);
        let message = json!({ "track-scriptpubkeys": wanted }).to_string();
        assert!(message.len() <= TRACK_MAX, "{}", message.len());
        assert!(wanted.len() > 600, "{}", wanted.len());
        assert_eq!(head(&watched, 10).len(), 10);
    }

    #[test]
    fn the_websocket_address_follows_the_esplora_one() {
        let (url, host, port, secure) = address("https://mempool.space/signet/api").unwrap();
        assert_eq!(url.as_str(), "wss://mempool.space/signet/api/v1/ws");
        assert_eq!((host.as_str(), port, secure), ("mempool.space", 443, true));
        let (url, host, port, secure) = address("http://Umbrel.Local:3006/api/").unwrap();
        assert_eq!(url.as_str(), "ws://umbrel.local:3006/api/v1/ws");
        assert_eq!((host.as_str(), port, secure), ("umbrel.local", 3006, false));
        assert!(address("ssl://node.example:50002").is_err());
    }
}
