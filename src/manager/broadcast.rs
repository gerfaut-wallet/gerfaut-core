//! Transactions handed in by the user: what one does before anything
//! leaves the device, sending it, the last ones sent, and where each
//! stands.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use bdk_wallet::bitcoin::{Address, Amount, OutPoint, Transaction, TxOut, Txid};
use bdk_wallet::chain::CanonicalizationParams;

use crate::broadcast::{
    self, BroadcastReport, BroadcastStatus, InputFacts, OutputFacts, RecentBroadcast, Satisfaction,
    SpentBy, SpentIn, TxPreview, WalletRef,
};
use crate::chain::tor::TorUse;
use crate::chain::{self, Failure, Purpose};
use crate::error::{CoreError, CoreResult};
use crate::network::Network;
use crate::now_secs;
use crate::wallet::meta::WalletKind;
use crate::wallet::views;

use super::sync::{Attempts, one_part, sync_failure};
use super::{WalletManager, ensure_engine, find_record};

impl WalletManager {
    /// Decodes a transaction and shows what it does, before anything
    /// leaves the machine. What the container does not carry (previous
    /// outputs, ownership) is taken from the watched wallets first and
    /// from the backend second; a backend that does not answer costs a
    /// less complete preview, never an error.
    ///
    /// Settings that change the way to the servers meanwhile start it
    /// again on the new one, as they do a sync
    /// ([`Self::on_current_route`]).
    pub async fn preview_transaction(
        &self,
        input: &str,
        network: Network,
    ) -> CoreResult<TxPreview> {
        self.on_current_route(network, || self.preview_on_route(input, network))
            .await
    }

    async fn preview_on_route(&self, input: &str, network: Network) -> CoreResult<TxPreview> {
        let decoded = broadcast::decode_transaction(input)?;
        let outpoints = broadcast::outpoints(&decoded);

        // Everything the vault knows, under the lock.
        let (config, certs, mut input_facts, output_facts, mut tip_height) = {
            let mut state = self.state.lock().await;
            let (config, certs) = state.chain_setup(network);
            let ids: Vec<(String, String, WalletKind, u64)> = state
                .payload
                .wallets
                .iter()
                .filter(|record| record.meta.network == network)
                .map(|record| {
                    (
                        record.meta.id.clone(),
                        record.meta.name.clone(),
                        record.meta.kind.clone(),
                        record.meta.last_sync.as_ref().map_or(0, |stamp| stamp.at),
                    )
                })
                .collect();
            let mut input_facts: Vec<InputFacts> =
                outpoints.iter().map(|_| InputFacts::default()).collect();
            let mut output_facts: Vec<OutputFacts> = decoded
                .tx
                .output
                .iter()
                .map(|_| OutputFacts::default())
                .collect();
            let mut tip_height: Option<u32> = None;
            // How sure the wallet whose word stands for each coin is: one
            // that holds its spend in a block, then the latest to sync.
            let mut sure: Vec<Option<(bool, u64)>> = vec![None; outpoints.len()];
            for (id, name, kind, synced_at) in ids {
                let wallet_ref = WalletRef {
                    id: id.clone(),
                    name,
                };
                match kind {
                    WalletKind::Descriptors { .. } => {
                        let engine = ensure_engine(&mut state, &id)?;
                        tip_height = tip_height.max(Some(views::tip_height(engine)));
                        let coins = wallet_coins(engine, &outpoints);
                        for (i, coin) in coins.into_iter().enumerate() {
                            // A coin of this wallet: unspent, or spent by the one
                            // transaction it holds as canonical.
                            let Some((txout, spender)) = coin else {
                                continue;
                            };
                            // Another wallet holds it too: each input goes
                            // by the one that knows more of its coin.
                            let settled = spender.is_some_and(|by| by.place == SpentIn::Block);
                            if sure[i] >= Some((settled, synced_at)) {
                                continue;
                            }
                            sure[i] = Some((settled, synced_at));
                            // The most its policy can take to sign, whatever
                            // the PSBT says.
                            input_facts[i].satisfaction = engine
                                .derivation_of_spk(txout.script_pubkey.clone())
                                .and_then(|(keychain, _)| {
                                    Satisfaction::of_descriptor(engine.public_descriptor(keychain))
                                });
                            input_facts[i].prevout = Some(txout);
                            input_facts[i].listed = false;
                            input_facts[i].wallet = Some(wallet_ref.clone());
                            input_facts[i].spent = Some(spender.is_some());
                            input_facts[i].spent_by = spender;
                        }
                        for (i, output) in decoded.tx.output.iter().enumerate() {
                            // Change of one wallet stays its change, in
                            // whatever order the wallets are read.
                            if !output_facts[i].change
                                && engine.is_mine(output.script_pubkey.clone())
                            {
                                output_facts[i].wallet = Some(wallet_ref.clone());
                                output_facts[i].change = engine
                                    .derivation_of_spk(output.script_pubkey.clone())
                                    .is_some_and(|(keychain, _)| {
                                        keychain == bdk_wallet::KeychainKind::Internal
                                    });
                            }
                        }
                    }
                    WalletKind::SingleAddress { address } => {
                        let script = Address::from_str(&address)
                            .ok()
                            .and_then(|a| a.require_network(network.to_bitcoin()).ok())
                            .map(|a| a.script_pubkey());
                        let Some(script) = script else {
                            continue;
                        };
                        let watch = find_record(&state.payload, &id)?
                            .address_state
                            .clone()
                            .unwrap_or_default();
                        for (i, outpoint) in outpoints.iter().enumerate() {
                            // Held by a descriptor wallet too, which has
                            // the transaction that pays it: a server's
                            // figure does not take its place.
                            if input_facts[i].prevout.is_some() && !input_facts[i].listed {
                                continue;
                            }
                            if let Some(utxo) = watch.utxos.iter().find(|u| {
                                u.txid == outpoint.txid.to_string() && u.vout == outpoint.vout
                            }) {
                                input_facts[i].prevout = Some(TxOut {
                                    value: Amount::from_sat(utxo.value_sats),
                                    script_pubkey: script.clone(),
                                });
                                input_facts[i].wallet = Some(wallet_ref.clone());
                                // The server's figure, not a transaction, and
                                // as old as the last sync: the backend is
                                // asked for the transaction and where the
                                // coin stands now.
                                input_facts[i].listed = true;
                            }
                        }
                        for (i, output) in decoded.tx.output.iter().enumerate() {
                            if output_facts[i].wallet.is_none() && output.script_pubkey == script {
                                output_facts[i].wallet = Some(wallet_ref.clone());
                            }
                        }
                    }
                }
            }
            (config, certs, input_facts, output_facts, tip_height)
        };

        // A listing that the previous transaction the PSBT carries
        // contradicts is set aside: the transaction is the coin, the
        // listing a server's figure. Its attribution and its "unspent" go
        // with it, and the coin is looked up as one no wallet holds.
        for (facts, described) in input_facts.iter_mut().zip(&decoded.inputs) {
            let proof = described
                .prevout
                .as_ref()
                .filter(|_| described.prevout_proven);
            if facts.listed
                && let (Some(listed), Some(proof)) = (facts.prevout.clone(), proof)
                && listed != *proof
            {
                *facts = InputFacts {
                    contradicted_listing: facts.wallet.take().map(|wallet| (wallet, listed)),
                    ..InputFacts::default()
                };
            }
        }

        // What only the chain knows, outside the lock: the coins the
        // vault does not hold, whether known coins are still unspent,
        // and the transactions behind a watched address's listing. One
        // endpoint, the first that answers. A coin the PSBT describes is
        // asked about all the same: its word is its author's, and the
        // preview confronts it with the chain's.
        let needs_chain = input_facts
            .iter()
            .any(|f| f.prevout.is_none() || f.spent.is_none() || f.listed);
        // A height lock is judged against the node the transaction goes
        // to. A wallet's last sync can be blocks behind the lock a
        // signer set at its own tip against fee sniping, so the backend
        // is asked for its height whenever the wallets' would hold the
        // transaction back, or no wallet has one.
        let locktime = decoded.tx.lock_time;
        // A lock at block 0 holds nothing back, whatever the tip.
        let needs_tip = decoded.tx.is_lock_time_enabled()
            && locktime.is_block_height()
            && locktime.to_consensus_u32() > 0
            && tip_height.is_none_or(|tip| locktime.to_consensus_u32() > tip);
        // No backend for this network, or a Tor route that cannot be
        // opened, is no answer at all: the coins stay unchecked below,
        // the same as when every endpoint stopped answering. Without
        // this the PSBT's word went through unconfronted and unmarked.
        let route = if needs_chain || needs_tip {
            match self.send_endpoints(network, &config, &certs, Purpose::Preview) {
                Ok(endpoints) => match self
                    .tor_proxy_for(&endpoints, TorUse::Preview(decoded.tx.compute_txid()))
                    .await
                {
                    Ok(proxy) => Some((endpoints, proxy)),
                    Err(_) => None,
                },
                Err(_) => None,
            }
        } else {
            None
        };
        if let Some((endpoints, proxy)) = route {
            // A coin is settled once an endpoint has spoken for it: it
            // handed the output over, said it has no such outpoint, or
            // refused to say. What it left open, whether the coin is
            // spent, stays open: the next endpoint is another operator,
            // asked only when this one stops answering.
            let mut settled: Vec<bool> = input_facts
                .iter()
                .map(|f| (f.prevout.is_some() && f.spent.is_some() && !f.listed) || f.unknown)
                .collect();
            // The endpoints that stopped answering during this preview: the
            // tip is not asked of them, which would wait out their time
            // limit a second time.
            let mut down = vec![false; endpoints.len()];
            let mut failures: Vec<(&chain::Endpoint, Failure)> = Vec::new();
            for (e, endpoint) in endpoints.iter().enumerate() {
                let asked: Vec<usize> = (0..settled.len()).filter(|&i| !settled[i]).collect();
                if asked.is_empty() {
                    break;
                }
                let coins: Vec<OutPoint> = asked.iter().map(|&i| outpoints[i]).collect();
                let (answers, failed) =
                    chain::fetch_prevouts(endpoint, network, &coins, proxy.as_deref()).await;
                if !answers.is_empty() {
                    self.note_send(endpoint, &failures);
                }
                for (&i, chain_facts) in asked.iter().zip(answers) {
                    let facts = &mut input_facts[i];
                    settled[i] = true;
                    if facts.prevout.is_none() || facts.listed {
                        match chain_facts.txout {
                            Some(txout) => backed(facts, txout),
                            None => facts.unknown = true,
                        }
                    }
                    if facts.spent.is_none() {
                        facts.spent = chain_facts.spent;
                        facts.spent_by = chain_facts.spent_by;
                    }
                }
                // This one has stopped answering — throttled, timed out,
                // cut off, a proxy's page in place of an answer. Asking it
                // about the coins it has not answered about would only make
                // that worse, so they go to the next endpoint instead of
                // being dropped. Nothing a lookup gets is a refusal.
                if let Some(failure) = failed {
                    down[e] = true;
                    failures.push((endpoint, failure));
                }
            }
            if needs_tip {
                for (e, endpoint) in endpoints.iter().enumerate() {
                    if down[e] {
                        continue;
                    }
                    match chain::tip_height(endpoint, network, proxy.as_deref()).await {
                        Ok(height) => {
                            tip_height = Some(height);
                            self.note_send(endpoint, &failures);
                            break;
                        }
                        Err(failure) => {
                            down[e] = true;
                            failures.push((endpoint, failure));
                        }
                    }
                }
            }
        }
        // A coin no endpoint spoke for is not a confirmed coin. The
        // preview still has the PSBT's word for it and still shows a
        // fee, but it says which coin nobody stood behind: without
        // this, a backend that stopped answering, or no backend at all,
        // was indistinguishable from one that agreed.
        // A listing nothing backed is in the same place: the server's
        // figure from the last sync, its coin's standing unknown.
        if needs_chain {
            for facts in input_facts.iter_mut() {
                if (facts.prevout.is_none() || facts.listed) && !facts.unknown {
                    facts.unchecked = true;
                }
            }
        }

        Ok(broadcast::build_preview(
            &decoded,
            network,
            &input_facts,
            &output_facts,
            tip_height,
            now_secs(),
        ))
    }

    /// Hands a signed transaction to the network through the backend
    /// configured for it, its endpoints in the order of
    /// [`chain::send_order`]: the operator of the live watch first. The
    /// next endpoint is tried only when one cannot be reached; the
    /// node's own refusal (a missing signature, a spent input, a fee
    /// below the floor) ends it, and is returned verbatim. Sent means
    /// the server answered with the txid the transaction hashes to, or
    /// said it already held it and handed it over. A transaction the
    /// network took is kept among the [`Self::recent_broadcasts`].
    ///
    /// A failure says how far the transaction went: refused, never handed
    /// to anyone, or handed over with no verdict in return, in which case
    /// it may be on the network ([`CoreError::BroadcastUnanswered`]), what
    /// another server says of it and what fails afterwards aside, a later
    /// call for the same transaction included.
    ///
    /// Settings that change the way to the servers meanwhile are followed
    /// from the next server on. The one it is being handed to is waited
    /// for: it may have the transaction already, and what it answers is
    /// the only word that it left.
    pub async fn broadcast_transaction(
        &self,
        network: Network,
        hex: &str,
    ) -> CoreResult<BroadcastReport> {
        let decoded = broadcast::decode_transaction(hex)?;
        if !decoded.ready {
            return Err(CoreError::InvalidInput {
                kind: "transaction",
                detail: "the transaction is not fully signed".to_owned(),
            });
        }
        let sent = (network, decoded.tx.compute_txid());
        let mut turns = self.unanswered().get(&sent).cloned().unwrap_or_default();
        'way: loop {
            // The servers of the way left behind have nothing to say any
            // more, except those that may have the transaction.
            turns.retain(|turn| turn.end == TurnEnd::NoVerdict);
            let route = self.current_route(network).await;
            let setup = self
                .on_current_route(network, || self.broadcast_setup(network))
                .await;
            let (endpoints, proxy) = match setup {
                Ok(setup) => setup,
                Err(_) if !turns.is_empty() => return Err(broadcast_failure(&turns)),
                Err(error) => return Err(error),
            };
            let mut failures: Vec<(&chain::Endpoint, Failure)> = Vec::new();
            for endpoint in &endpoints {
                match chain::broadcast(endpoint, &decoded.tx, proxy.as_deref()).await {
                    Ok(()) => {
                        self.note_send(endpoint, &failures);
                        self.unanswered().remove(&sent);
                        let report = BroadcastReport {
                            txid: sent.1.to_string(),
                            backend: endpoint.label(),
                            at: now_secs(),
                        };
                        self.remember_broadcast(network, &decoded.tx, &report).await;
                        return Ok(report);
                    }
                    Err(failure) => {
                        let turn = Turn::of(endpoint, &failure);
                        let refused = turn.end == TurnEnd::Refused;
                        if turn.end == TurnEnd::NoVerdict {
                            // A server's last word replaces its earlier one.
                            turns.retain(|held| !held.is_doubt_of(&turn.host));
                            let mut unanswered = self.unanswered();
                            let doubts = unanswered.entry(sent).or_default();
                            doubts.retain(|held| !held.is_doubt_of(&turn.host));
                            doubts.push(turn.clone());
                        }
                        turns.push(turn);
                        if refused {
                            break;
                        }
                        if self.current_route(network).await != route {
                            continue 'way;
                        }
                        failures.push((endpoint, failure));
                    }
                }
            }
            return Err(broadcast_failure(&turns));
        }
    }

    /// The turns of the transactions handed over with no verdict in return,
    /// for as long as the application runs. Only a server that takes one
    /// removes it.
    fn unanswered(&self) -> std::sync::MutexGuard<'_, Unanswered> {
        self.unanswered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The servers a broadcast is handed to, in order, and the Tor proxy
    /// they are reached through.
    async fn broadcast_setup(
        &self,
        network: Network,
    ) -> CoreResult<(Vec<chain::Endpoint>, Option<String>)> {
        let (config, certs) = self.state.lock().await.chain_setup(network);
        let endpoints = self.send_endpoints(network, &config, &certs, Purpose::Broadcast)?;
        let proxy = self.tor_proxy_for(&endpoints, TorUse::Broadcast).await?;
        Ok((endpoints, proxy))
    }

    /// The endpoints the preview, the broadcast and the standing of a
    /// transaction are asked of, in the order they are tried: the one
    /// place that order is decided. The backend's endpoints, the operator
    /// of the live watch first ([`chain::send_order`]), and the servers
    /// relegated for an outage after the others, as the syncs take them
    /// ([`Self::relegated_last`]), never before the server of the watch.
    fn send_endpoints(
        &self,
        network: Network,
        config: &crate::chain::BackendConfig,
        certs: &crate::chain::TrustedCerts,
        purpose: Purpose,
    ) -> CoreResult<Vec<chain::Endpoint>> {
        let live = self.live_endpoint(network, config, certs);
        let ordered = chain::send_order(
            chain::endpoints(config, network, certs)?,
            live.clone(),
            purpose,
        );
        Ok(self.relegated_last(ordered, live.as_ref()))
    }

    /// `answered` answered after each of `failed` went down: those are
    /// relegated, for the syncs as for what is sent. Only an outage of the
    /// server itself counts ([`chain::FaultKind::Outage`]): a node's verdict, a
    /// page a server would not serve, a route through Tor that failed,
    /// relegate nothing.
    fn note_send(&self, answered: &chain::Endpoint, failed: &[(&chain::Endpoint, Failure)]) {
        let down: Vec<&chain::Endpoint> = failed
            .iter()
            .filter(|(_, failure)| failure.fault().is_some_and(chain::Fault::is_outage))
            .map(|(endpoint, _)| *endpoint)
            .collect();
        self.answered_after(answered, &down);
    }

    /// The server the live watch has on `network`, when the backend
    /// names it: the one the preview and the broadcast go to first
    /// ([`chain::send_order`]), the same rule as the syncs'.
    fn live_endpoint(
        &self,
        network: Network,
        config: &crate::chain::BackendConfig,
        certs: &crate::chain::TrustedCerts,
    ) -> Option<chain::Endpoint> {
        self.live_server()
            .filter(|(on, server)| {
                *on == network
                    && crate::watch::servers_for(config, network, certs)
                        .is_ok_and(|allowed| allowed.contains(server))
            })
            .map(|(_, server)| server)
    }

    /// Keeps a transaction the network just took at the head of the
    /// recent broadcasts. Written in place, then saved: the transaction
    /// is on the network whatever the disk says, so a save that fails
    /// costs the next launch its record, never this broadcast its
    /// answer, and the next save that goes through writes it.
    async fn remember_broadcast(
        &self,
        network: Network,
        tx: &Transaction,
        report: &BroadcastReport,
    ) {
        let mut state = self.state.lock().await;
        state.payload.remember_broadcast(RecentBroadcast {
            txid: report.txid.clone(),
            network,
            hex: bdk_wallet::bitcoin::consensus::encode::serialize_hex(tx),
            backend: report.backend.clone(),
            at: report.at,
        });
        if let Err(error) = state.vault.save(&state.payload) {
            log::warn!("a broadcast could not be saved among the recent ones: {error}");
        }
    }

    /// The last transactions this app broadcast on `network`, newest
    /// first, as the vault keeps them across restarts. Nothing is asked
    /// of the backend here: where each stands is
    /// [`Self::transaction_status`], asked when the app wants to know.
    pub async fn recent_broadcasts(&self, network: Network) -> Vec<RecentBroadcast> {
        self.state
            .lock()
            .await
            .payload
            .broadcasts
            .iter()
            .filter(|sent| sent.network == network)
            .cloned()
            .collect()
    }

    /// Drops the vault's record of a broadcast, with no way back. The
    /// transaction itself is on the network and untouched. A txid the
    /// vault does not hold is no error: what was asked is already so.
    pub async fn forget_broadcast(&self, txid: &str) -> CoreResult<()> {
        let mut state = self.state.lock().await;
        if !state
            .payload
            .broadcasts
            .iter()
            .any(|sent| sent.txid == txid)
        {
            return Ok(());
        }
        state.commit(|payload| {
            payload.broadcasts.retain(|sent| sent.txid != txid);
            Ok(())
        })
    }

    /// Where a broadcast transaction stands now. `hex` is the transaction
    /// itself: Electrum can only look a transaction up through one of
    /// its scripts, and the apps already hold the bytes. Asked in the
    /// order of a broadcast ([`chain::send_order`]): the operator the
    /// transaction went to, not the head of the rotation. Asked again on
    /// the new way when the settings change it meanwhile
    /// ([`Self::on_current_route`]).
    pub async fn transaction_status(
        &self,
        network: Network,
        hex: &str,
    ) -> CoreResult<BroadcastStatus> {
        self.on_current_route(network, || self.status_on_route(network, hex))
            .await
    }

    async fn status_on_route(&self, network: Network, hex: &str) -> CoreResult<BroadcastStatus> {
        let decoded = broadcast::decode_transaction(hex)?;
        let txid = decoded.tx.compute_txid();
        let scripts = chain::lookup_scripts(&decoded.tx);
        if scripts.is_empty() {
            return Err(CoreError::InvalidInput {
                kind: "transaction",
                detail: "the transaction creates nothing".to_owned(),
            });
        }
        let (config, certs) = self.state.lock().await.chain_setup(network);
        let endpoints = self.send_endpoints(network, &config, &certs, Purpose::Broadcast)?;
        let proxy = self
            .tor_proxy_for(&endpoints, TorUse::Standing(txid))
            .await?;
        let mut attempts = Attempts::default();
        let mut failures: Vec<(&chain::Endpoint, Failure)> = Vec::new();
        for endpoint in &endpoints {
            match chain::tx_standing(endpoint, network, txid, scripts.clone(), proxy.as_deref())
                .await
            {
                Ok(standing) => {
                    self.note_send(endpoint, &failures);
                    return Ok(BroadcastStatus::new(
                        txid.to_string(),
                        standing.found,
                        standing.block_height,
                        standing.tip_height,
                        endpoint.label(),
                        now_secs(),
                    ));
                }
                Err(fault) => {
                    attempts.failed(endpoint, &fault);
                    failures.push((endpoint, Failure::Transport(fault)));
                }
            }
        }
        Err(sync_failure(&endpoints, attempts))
    }
}

/// For each outpoint, the coin of the wallet it names and the transaction
/// that spends it, as the wallet holds them canonical; `None` where it
/// names no coin of the wallet. This runs under the manager's lock: a
/// wallet that holds none of the transactions the outpoints come from is
/// passed over without making its graph canonical, and one that holds
/// some has it made canonical once, its spends read once.
fn wallet_coins(
    engine: &bdk_wallet::Wallet,
    outpoints: &[OutPoint],
) -> Vec<Option<(TxOut, Option<SpentBy>)>> {
    let graph = engine.tx_graph();
    if outpoints
        .iter()
        .all(|outpoint| graph.get_tx(outpoint.txid).is_none())
    {
        return vec![None; outpoints.len()];
    }
    let spends: Vec<Vec<Txid>> = outpoints
        .iter()
        .map(|outpoint| graph.outspends(*outpoint).iter().copied().collect())
        .collect();
    let wanted: HashSet<Txid> = outpoints
        .iter()
        .map(|outpoint| outpoint.txid)
        .chain(spends.iter().flatten().copied())
        .collect();
    let chain = engine.local_chain();
    // Each wanted transaction the wallet holds as canonical, with whether
    // it is in a block.
    let canonical: HashMap<Txid, (Arc<Transaction>, bool)> = graph
        .list_canonical_txs(
            chain,
            chain.tip().block_id(),
            CanonicalizationParams::default(),
        )
        .filter(|ctx| wanted.contains(&ctx.tx_node.txid))
        .map(|ctx| {
            (
                ctx.tx_node.txid,
                (ctx.tx_node.tx.clone(), ctx.chain_position.is_confirmed()),
            )
        })
        .collect();
    outpoints
        .iter()
        .zip(&spends)
        .map(|(outpoint, spenders)| {
            let (funding, _) = canonical.get(&outpoint.txid)?;
            let txout = funding.output.get(outpoint.vout as usize)?;
            if !engine.is_mine(txout.script_pubkey.clone()) {
                return None;
            }
            // At most one spend is canonical. The wallet holds it, so it
            // is seen spending the coin.
            let spender = spenders.iter().find_map(|txid| {
                canonical.get(txid).map(|&(_, confirmed)| SpentBy {
                    txid: *txid,
                    place: if confirmed {
                        SpentIn::Block
                    } else {
                        SpentIn::Mempool
                    },
                })
            });
            Some((txout.clone(), spender))
        })
        .collect()
}

/// A coin the backend handed over in its transaction, txid checked: the
/// value and script it holds now stand for the coin. A watched address's
/// listing it replaces is kept when the two differ, for the caution
/// that says so, and the wallet keeps the coin only while it sits on
/// the address listed.
fn backed(facts: &mut InputFacts, txout: TxOut) {
    if facts.listed {
        facts.listed = false;
        if let Some(listed) = facts.prevout.take().filter(|listed| *listed != txout) {
            let wallet = if listed.script_pubkey == txout.script_pubkey {
                facts.wallet.clone()
            } else {
                facts.wallet.take()
            };
            facts.contradicted_listing = wallet.map(|wallet| (wallet, listed));
        }
    }
    facts.prevout = Some(txout);
}

/// How the turn of one server that did not take a transaction ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TurnEnd {
    /// It never got the transaction.
    NotHanded,
    /// It got it, or may have, and gave no verdict.
    NoVerdict,
    /// Its node refused it.
    Refused,
}

/// The turn of one server that did not take a transaction, and what it
/// said, or what went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Turn {
    host: String,
    detail: String,
    end: TurnEnd,
}

impl Turn {
    fn of(endpoint: &chain::Endpoint, failure: &Failure) -> Self {
        let (end, detail) = match failure {
            Failure::Transport(fault) => (TurnEnd::NotHanded, fault.to_string()),
            Failure::Unanswered(fault) => (TurnEnd::NoVerdict, fault.to_string()),
            Failure::Refused(words) => (TurnEnd::Refused, words.clone()),
        };
        Turn {
            host: endpoint.label(),
            detail,
            end,
        }
    }

    /// Whether this is `host` leaving a transaction without a verdict.
    fn is_doubt_of(&self, host: &str) -> bool {
        self.end == TurnEnd::NoVerdict && self.host == host
    }
}

/// The servers that may have each transaction: see
/// [`WalletManager::broadcast_transaction`].
pub(super) type Unanswered = HashMap<(Network, Txid), Vec<Turn>>;

/// Why no server took a transaction. One that may have it outweighs one
/// that refused it: what a node turns down, another may have passed on.
/// Every server said the same thing: say it once, with one host.
/// Different answers are listed, each with its host; without a verdict,
/// the servers named are those that may have the transaction.
fn broadcast_failure(turns: &[Turn]) -> CoreError {
    let ended = |end: TurnEnd| turns.iter().any(|turn| turn.end == end);
    let unanswered = ended(TurnEnd::NoVerdict);
    let (backend, detail) = match turns {
        [] => ("backend".to_owned(), "no backend available".to_owned()),
        [first, others @ ..] if others.iter().all(|turn| turn.detail == first.detail) => {
            let named = turns
                .iter()
                .find(|turn| !unanswered || turn.end == TurnEnd::NoVerdict)
                .unwrap_or(first);
            (named.host.clone(), first.detail.clone())
        }
        _ => {
            let mut hosts: Vec<&str> = Vec::new();
            for turn in turns {
                let named = !unanswered || turn.end == TurnEnd::NoVerdict;
                if named && !hosts.contains(&turn.host.as_str()) {
                    hosts.push(&turn.host);
                }
            }
            let details: Vec<String> = turns
                .iter()
                .map(|turn| format!("{}: {}", turn.host, one_part(&turn.detail)))
                .collect();
            (hosts.join(", "), details.join("; "))
        }
    };
    if unanswered {
        CoreError::BroadcastUnanswered { backend, detail }
    } else if ended(TurnEnd::Refused) {
        CoreError::Broadcast { backend, detail }
    } else {
        CoreError::BroadcastUnsent { backend, detail }
    }
}

#[cfg(test)]
mod tests;
