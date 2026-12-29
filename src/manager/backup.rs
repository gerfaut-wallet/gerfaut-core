//! Backups: sealing wallets and settings under a password, reading a
//! backup before anything changes, and restoring what the user picks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bdk_wallet::KeychainKind;

use crate::backup::{
    self, BACKUP_VERSION, BackupBackendPreview, BackupBundle, BackupOptions, BackupPayload,
    BackupPreview, BackupWallet, BackupWalletPreview, CaughtUpWallet, ImportChoices, ImportReport,
    RefusedWallet,
};
use crate::chain::{self, BackendConfig};
use crate::error::{CoreError, CoreResult};
use crate::input::RecognizedKind;
use crate::network::Network;
use crate::now_secs;
use crate::store::{Settings, VaultPayload, WalletRecord};
use crate::wallet::meta::{MAX_GAP_LIMIT, MIN_GAP_LIMIT, WalletKind};

use super::settings::meant_through_tor;
use super::wallets::{bounded_name, clean_name};
use super::{
    Identity, WalletManager, Watched, check_material, engine_for, ensure_engine, find_record,
    find_record_mut, fresh_meta, record_with,
};

impl WalletManager {
    /// Seals the chosen wallets (every wallet by default) and, on
    /// request, the settings worth carrying over, under a password. The
    /// sealed bytes come back in both transport forms: base64 for a
    /// file, `ur:bytes` frames for an animated QR.
    pub async fn export_backup(
        &self,
        options: &BackupOptions,
        password: &str,
    ) -> CoreResult<BackupBundle> {
        let payload = {
            let mut state = self.state.lock().await;
            let chosen = match &options.wallet_ids {
                Some(ids) => {
                    for id in ids {
                        find_record(&state.payload, id)?;
                    }
                    Some(ids.iter().cloned().collect::<HashSet<_>>())
                }
                None => None,
            };
            let is_chosen = |id: &String| chosen.as_ref().is_none_or(|chosen| chosen.contains(id));
            let ids: Vec<String> = state
                .payload
                .wallets
                .iter()
                .map(|record| record.meta.id.clone())
                .filter(is_chosen)
                .collect();
            let handed_out: HashMap<String, u32> = ids
                .into_iter()
                .filter_map(|id| Some((id.clone(), last_receive_index(&mut state, &id)?)))
                .collect();
            let settings = &state.payload.settings;
            let wallets = state
                .payload
                .wallets
                .iter()
                .filter(|record| is_chosen(&record.meta.id))
                .map(|record| BackupWallet {
                    name: record.meta.name.clone(),
                    network: record.meta.network,
                    kind: record.meta.kind.clone(),
                    // The effective limit is the global setting.
                    gap_limit: settings.gap_limit,
                    labels: record.meta.labels.clone(),
                    created_at: record.meta.created_at,
                    live_pinned: record.meta.live_pinned,
                    timelock_alerts: record.meta.timelock_alerts,
                    icon: record.meta.icon,
                    last_receive_index: handed_out.get(&record.meta.id).copied(),
                })
                .collect();
            BackupPayload {
                version: BACKUP_VERSION,
                created_at: now_secs(),
                wallets,
                backends: options.include_settings.then(|| settings.backends.clone()),
                electrum_certs: options
                    .include_settings
                    .then(|| settings.electrum_certs.clone()),
                gap_limit: options.include_settings.then_some(settings.gap_limit),
                timelock_alerts: options
                    .include_settings
                    .then(|| settings.timelock_alerts.clone())
                    .filter(|alerts| !alerts.is_default()),
            }
        };
        // The key derivation is slow on purpose: not under the lock.
        let sealed = backup::seal(&payload, password)?;
        Ok(BackupBundle {
            data: data_encoding::BASE64.encode(&sealed),
            frames: backup::frames(&sealed),
            wallet_count: payload.wallets.len() as u32,
            size_bytes: sealed.len() as u32,
        })
    }

    /// Reads a backup without touching the vault: what it holds, which
    /// of its wallets this vault already watches, and what its settings
    /// would put in place, spelled out so "apply node settings" is an
    /// answer to a question the screen actually asked. All of it is read
    /// off [`plan_restore`], the plan [`Self::import_backup`] carries out:
    /// what the preview promises is what a restore of every wallet does.
    /// It builds the engine of each wallet to restore, as the restore
    /// does, and drops it: some 17 ms for a 2-of-3 wallet on a desktop.
    pub async fn preview_backup(&self, source: &str, password: &str) -> CoreResult<BackupPreview> {
        let payload = backup::open(&backup::decode_source(source)?, password)?;
        let mut state = self.state.lock().await;
        let identities = identities(&payload);
        let handed_out = handed_out(&payload);
        let plan = plan_restore(
            &state.payload,
            &payload,
            &identities,
            0..payload.wallets.len(),
        );
        let catching_up = catching_up(&mut state, &identities, &handed_out);
        let watched = Watched::of(&state.payload);
        // Where the restore leaves a wallet the vault watches, when that
        // is further than it stands.
        let moves_up_to = |index: usize| {
            let id = &watched.find(&identities[index])?.meta.id;
            catching_up
                .iter()
                .find(|wallet| wallet.wallet_id == *id)
                .map(|wallet| wallet.last_receive_index)
        };
        let settings = &state.payload.settings;
        Ok(BackupPreview {
            created_at: payload.created_at.min(LAST_DATE),
            has_settings: payload.has_settings(),
            backends: plan
                .backends
                .iter()
                .map(|(network, config)| BackupBackendPreview {
                    network: *network,
                    backend: config.label(*network),
                    cleartext: config.is_cleartext(),
                    own_node: config.is_own_node(),
                    leaves_tor: meant_through_tor(&settings.backend_for(*network), *network)
                        && !meant_through_tor(config, *network),
                    automatic: config.is_automatic(*network),
                    tor: matches!(config, BackendConfig::Public { tor: true, .. }),
                })
                .collect(),
            electrum_hosts: plan.certs.into_keys().collect(),
            gap_limit: restored_gap_limit(&payload),
            timelock_alerts: payload.timelock_alerts.clone(),
            wallets: plan
                .wallets
                .into_iter()
                .map(|(index, fate)| {
                    let wallet = &payload.wallets[index];
                    let name = restored_name(index, &wallet.name);
                    let restored = matches!(fate, Fate::Restored(_));
                    BackupWalletPreview {
                        index: index as u32,
                        name_taken: restored
                            && state.payload.wallets.iter().any(|record| {
                                record.meta.network == wallet.network
                                    && record.meta.name.to_lowercase() == name.to_lowercase()
                            }),
                        live_pinned: restored && wallet.live_pinned,
                        name,
                        network: wallet.network,
                        kind: wallet.kind.clone(),
                        already_watched: matches!(fate, Fate::Watched),
                        timelock_alerts: Some(wallet.timelock_alerts)
                            .filter(|own| restored && !own.is_default()),
                        last_receive_index: match &fate {
                            Fate::Watched => moves_up_to(index),
                            Fate::Restored(Some(engine)) => {
                                furthest_handed_out(&handed_out, &identities, index)
                                    .map(|last| reachable(engine, last))
                            }
                            Fate::Restored(None) | Fate::Refused(_) => None,
                        },
                        refused: match fate {
                            Fate::Refused(error) => Some(error.to_string()),
                            Fate::Watched | Fate::Restored(_) => None,
                        },
                    }
                })
                .collect(),
        })
    }

    /// Restores the chosen wallets (all by default) as new records, the
    /// way [`Self::add_wallet`] creates them, keeping their names and
    /// labels, with the receive addresses the backup's device handed out
    /// revealed ([`reveal_handed_out`]); a wallet already watched is
    /// skipped, never duplicated or overwritten, but its receive addresses
    /// are brought up to those the backup handed out, never back. The
    /// settings the backup carries are applied only
    /// when asked: backends replace the ones present for the same
    /// networks, the certificates accepted for the servers in service
    /// afterwards are added but never replaced (a fingerprint that
    /// changed is exactly what pinning refuses to switch in silence),
    /// the gap limit is bounded like [`Self::set_gap_limit`], the timelock
    /// alerts, when it carries some, replace the ones here. What is
    /// restored and what is pinned is decided by [`plan_restore`], the
    /// plan the preview shows, engines included: nothing is refused here
    /// that the preview let through. A wallet whose material does not
    /// hold together, a change descriptor of another wallet among it,
    /// asked for by index, fails the restore, named, and the vault is
    /// left as it was: the preview marks such a wallet
    /// ([`BackupWalletPreview::refused`]) so it is never asked for.
    pub async fn import_backup(
        &self,
        source: &str,
        password: &str,
        choices: &ImportChoices,
    ) -> CoreResult<ImportReport> {
        let result: CoreResult<ImportReport> = async {
            let payload = backup::open(&backup::decode_source(source)?, password)?;
            let chosen: BTreeSet<usize> = match &choices.indexes {
                Some(indexes) => indexes
                    .iter()
                    .map(|&index| {
                        let index = index as usize;
                        if index < payload.wallets.len() {
                            Ok(index)
                        } else {
                            Err(CoreError::InvalidInput {
                                kind: "backup",
                                detail: format!("this backup has no wallet at index {index}"),
                            })
                        }
                    })
                    .collect::<CoreResult<_>>()?,
                None => (0..payload.wallets.len()).collect(),
            };
            let settings_applied = choices.apply_settings && payload.has_settings();

            let mut state = self.state.lock().await;
            // Restored wallets take the gap limit in force once the settings
            // are applied.
            let gap_limit = restored_gap_limit(&payload)
                .filter(|_| settings_applied)
                .unwrap_or(state.payload.settings.gap_limit);

            let identities = identities(&payload);
            let handed_out = handed_out(&payload);
            let plan = plan_restore(
                &state.payload,
                &payload,
                &identities,
                chosen.iter().copied(),
            );

            // Everything that can fail happens before the vault changes: a
            // descriptor the engine refused leaves nothing half-restored.
            let mut pending: Vec<(WalletRecord, Option<bdk_wallet::Wallet>)> = Vec::new();
            let mut skipped = (payload.wallets.len() - chosen.len()) as u32;
            // A restore of every wallet leaves out, and names, one it
            // cannot watch, as it skips one already watched; one asked for
            // by index fails the restore, named. Only what the wallet's
            // own material or name is refused for: anything else fails
            // the restore as it is.
            let asked_by_index = choices.indexes.is_some();
            let mut refused = Vec::new();
            for (index, fate) in plan.wallets {
                let wallet = &payload.wallets[index];
                let name = restored_name(index, &wallet.name);
                match fate {
                    Fate::Watched => skipped += 1,
                    Fate::Restored(mut engine) => {
                        if let (Some(engine), Some(last)) = (
                            engine.as_deref_mut(),
                            furthest_handed_out(&handed_out, &identities, index),
                        ) {
                            reveal_handed_out(engine, last);
                        }
                        let mut meta = fresh_meta(
                            &name,
                            wallet.network,
                            wallet.kind.clone(),
                            recognized_kind(&wallet.kind),
                        );
                        meta.labels = wallet.labels.clone();
                        meta.live_pinned = wallet.live_pinned;
                        meta.timelock_alerts = wallet.timelock_alerts;
                        meta.icon = wallet.icon;
                        pending.push(record_with(meta, engine.map(|engine| *engine))?);
                    }
                    Fate::Refused(error) if !asked_by_index && is_refusal(&error) => {
                        refused.push(RefusedWallet {
                            index: index as u32,
                            name: wallet_called(index, &name),
                            reason: error.to_string(),
                        })
                    }
                    Fate::Refused(error) => return Err(refused_wallet(index, &name, error)),
                }
            }

            // Wallets of the vault the backup says went further are brought
            // up to the addresses handed out on the other side, whichever
            // wallets were chosen: the apps never offer one already
            // watched. What revealing staged on their engines is stored
            // with the rest below. Revealing only ever moves forward: a
            // wallet that went further here keeps its own addresses.
            let caught_up = catching_up(&mut state, &identities, &handed_out);
            let mut caught_up_sets = Vec::with_capacity(caught_up.len());
            for wallet in &caught_up {
                let engine = ensure_engine(&mut state, &wallet.wallet_id)?;
                reveal_handed_out(engine, wallet.last_receive_index);
                if let Some(staged) = engine.take_staged() {
                    caught_up_sets.push((wallet.wallet_id.clone(), staged));
                }
            }
            let caught_up_ids: Vec<String> =
                caught_up_sets.iter().map(|(id, _)| id.clone()).collect();

            // The vault changes as a whole or not at all, and the engines
            // are kept only once it has: a save that fails must not leave
            // wallets on screen that the disk never received.
            let mut added = Vec::with_capacity(pending.len());
            let mut engines = Vec::new();
            let saved = state.commit(|next| {
                for (id, staged) in caught_up_sets {
                    use bdk_wallet::chain::Merge;
                    let record = find_record_mut(next, &id)?;
                    match &mut record.changeset {
                        Some(aggregate) => aggregate.merge(staged),
                        None => record.changeset = Some(staged),
                    }
                    if let (None, Some(stamp)) = (record.caught_up_at, &record.meta.last_sync) {
                        record.caught_up_at = Some(stamp.tip_height);
                    }
                }
                if settings_applied {
                    let settings = &mut next.settings;
                    settings.backends.extend(plan.backends);
                    // The plan pins no host the vault pins already.
                    settings.electrum_certs.extend(plan.certs);
                    settings.gap_limit = gap_limit;
                    if let Some(alerts) = &payload.timelock_alerts {
                        settings.timelock_alerts = alerts.clone();
                    }
                }
                for (record, engine) in pending {
                    if let Some(engine) = engine {
                        engines.push((record.meta.id.clone(), engine));
                    }
                    added.push(record.meta.clone().presented(gap_limit));
                    next.wallets.push(record);
                }
                Ok(())
            });
            if let Err(error) = saved {
                // Their engines revealed what the disk never received:
                // dropped, they load again from what it holds.
                for id in &caught_up_ids {
                    state.engines.remove(id);
                }
                return Err(error);
            }
            state.engines.extend(engines);
            Ok(ImportReport {
                added,
                skipped,
                settings_applied,
                refused,
                caught_up,
            })
        }
        .await;
        self.live_refresh().await;
        result
    }
}

/// The last second of the year 9999: a date past it, which only a file
/// written by hand holds, is one no screen can write.
const LAST_DATE: u64 = 253_402_300_799;

/// What a restore of `payload` does to the vault `vault`, decided in one
/// place: [`WalletManager::preview_backup`] shows it and
/// [`WalletManager::import_backup`] carries it out, so the preview never
/// promises what the restore would not do. The settings are those a
/// restore puts in place when they are applied.
struct RestorePlan {
    /// What becomes of each wallet considered, by its index in the
    /// backup, in the order of the backup.
    wallets: Vec<(usize, Fate)>,
    /// The backends the settings put in place, by network, in the form
    /// the settings screen stores them; those of the other networks stay
    /// as they are.
    backends: BTreeMap<Network, BackendConfig>,
    /// The certificates the settings pin, by host; never one the vault
    /// pins already. See [`restorable_certs`].
    certs: BTreeMap<String, String>,
}

/// What a restore does with one wallet of the backup.
enum Fate {
    /// The vault watches the same material on the same network already,
    /// or a wallet of the backup before it is restored with it: skipped.
    Watched,
    /// Its name or its material is refused, for this reason.
    Refused(CoreError),
    /// Restored as a new wallet, with the engine built for it, if it is
    /// a descriptor wallet.
    Restored(Option<Box<bdk_wallet::Wallet>>),
}

/// The plan of a restore of the wallets `chosen`, by index into the
/// backup: a wallet the vault watches, or one of the backup restored
/// before it, is skipped, so two copies of a wallet in one backup come
/// back as one; every other has its engine built ([`restorable`]), the
/// one the import keeps. Whatever building it refuses, the preview shows
/// refused: it never promises a wallet the import then refuses, nor
/// skips as a copy one whose first copy is refused. Two wallets are one
/// by their [`Identity`], `identities` those of the backup's wallets.
fn plan_restore(
    vault: &VaultPayload,
    payload: &BackupPayload,
    identities: &[Identity],
    chosen: impl IntoIterator<Item = usize>,
) -> RestorePlan {
    let watched = Watched::of(vault);
    let mut restored: Vec<&Identity> = Vec::new();
    let wallets = chosen
        .into_iter()
        .map(|index| {
            let wallet = &payload.wallets[index];
            let identity = &identities[index];
            let fate = if watched.find(identity).is_some() || restored.contains(&identity) {
                Fate::Watched
            } else {
                match restorable(index, wallet) {
                    Ok(engine) => {
                        restored.push(identity);
                        Fate::Restored(engine.map(Box::new))
                    }
                    Err(error) => Fate::Refused(error),
                }
            };
            (index, fate)
        })
        .collect();
    // Stored the way the settings screen stores them: a backup from a
    // vault older than that form, or one written by hand, must not put in
    // place an address the screen would have refused. One that cannot be
    // read is left out, and the backend of that network stays as it was.
    let backends: BTreeMap<Network, BackendConfig> = payload
        .backends
        .iter()
        .flatten()
        .filter_map(|(network, config)| {
            Some((*network, config.clone().canonical_on(*network).ok()?))
        })
        .collect();
    let certs = restorable_certs(&vault.settings, &backends, payload);
    RestorePlan {
        wallets,
        backends,
        certs,
    }
}

/// The certificates a restore pins, by host, as an acceptance made by
/// hand stores them. Only those of an Electrum server the settings reach
/// without anyone typing it: one a backend in service after the restore
/// names, the backup's (`backends`) for the networks it replaces and the
/// vault's for the others, or one of the public servers of the catalogue
/// that sign their own certificate, which a person picks from a list. A
/// pin is a decision about such a server; one for a host nothing names
/// would wait in the vault, unseen, for the day that host is typed in,
/// and take its certificate as accepted. Each one also passes the check
/// of the acceptance dialog: a backup must not pin what the dialog would
/// have refused, nor a fingerprint shaped so that no real certificate
/// can ever match it and the host becomes permanently unreachable.
///
/// Two entries of the backup that name the same host under two
/// spellings pin it once when they agree, and not at all when they do
/// not: the restore has no way to tell which one the person accepted,
/// and the acceptance dialog asks again at the first connection. A host
/// the vault pins already keeps its own pin and is left out, never
/// replaced in silence.
///
/// A pin stands in for the check by an authority: one restored for the
/// vault's own server, whose certificate an authority signs, makes that
/// server answer to the backup's fingerprint instead. It is named in the
/// preview and taken only with the settings, which may as well replace
/// that server outright; checking the authority first would take a
/// connection the preview does not make.
fn restorable_certs(
    vault: &Settings,
    backends: &BTreeMap<Network, BackendConfig>,
    payload: &BackupPayload,
) -> BTreeMap<String, String> {
    let mut in_service = vault.backends.clone();
    in_service.extend(backends.clone());
    let served = in_service
        .iter()
        .filter_map(|(network, config)| {
            chain::endpoints(config, *network, &chain::TrustedCerts::new()).ok()
        })
        .flatten()
        .filter_map(|endpoint| match endpoint {
            chain::Endpoint::Electrum(target) => Some(target.url.to_string()),
            chain::Endpoint::Esplora(_) => None,
        });
    let catalogue = Network::ALL
        .into_iter()
        .flat_map(chain::public::public_servers)
        .filter(|server| {
            server.self_signed && server.protocol == chain::public::ServerProtocol::Electrum
        })
        .map(|server| server.url);
    let named: HashSet<String> = served
        .chain(catalogue)
        .map(|url| chain::electrum::certificate_key(&url))
        .collect();
    // Each host with the one fingerprint its entries agree on, or none.
    let mut agreed: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (host, fingerprint) in payload.electrum_certs.iter().flatten() {
        if !chain::tls::is_fingerprint(fingerprint) {
            continue;
        }
        let fingerprint = fingerprint.to_ascii_uppercase();
        agreed
            .entry(chain::electrum::certificate_key(host))
            .and_modify(|seen| {
                if seen.as_deref() != Some(fingerprint.as_str()) {
                    *seen = None;
                }
            })
            .or_insert(Some(fingerprint));
    }
    agreed
        .into_iter()
        .filter_map(|(host, fingerprint)| Some((host, fingerprint?)))
        .filter(|(host, _)| named.contains(host) && !vault.electrum_certs.contains_key(host))
        .collect()
}

/// A wallet of the backup a restore refused, named where the error has
/// words of its own, by its position when it has no name: a backup may
/// hold many, and the error is all a person who asked for it anyway
/// sees.
/// A refusal whose error has no words to add the name to, a network
/// that does not match or private key material, is said as an input of
/// the backup refused, in the words of the error.
fn refused_wallet(index: usize, name: &str, error: CoreError) -> CoreError {
    let named = match wallet_called(index, name) {
        called if name.trim().is_empty() => called,
        called => format!("\"{called}\""),
    };
    match error {
        CoreError::Descriptor(detail) => {
            CoreError::Descriptor(format!("{named} cannot be restored: {detail}"))
        }
        CoreError::InvalidInput { kind, detail } => CoreError::InvalidInput {
            kind,
            detail: format!("{named} cannot be restored: {detail}"),
        },
        error @ (CoreError::NetworkMismatch { .. } | CoreError::PrivateMaterialRejected) => {
            CoreError::InvalidInput {
                kind: "backup",
                detail: format!("{named} cannot be restored: {error}"),
            }
        }
        other => other,
    }
}

/// What a wallet of the backup is called in a refusal: its name, or
/// its place in the backup when it has none.
fn wallet_called(index: usize, name: &str) -> String {
    match name.trim() {
        "" => format!("Wallet {} of the backup", index + 1),
        name => name.to_owned(),
    }
}

/// The name a wallet of the backup is restored under: its own, as
/// [`bounded_name`] keeps it. An earlier version took a name made only
/// of characters left out today: that wallet is named by its place in
/// the backup rather than refused for it. A blank one stays blank.
fn restored_name(index: usize, name: &str) -> String {
    let kept = bounded_name(name);
    if kept.is_empty() && !name.trim().is_empty() {
        return format!("Wallet {}", index + 1);
    }
    kept
}

/// The engine a wallet of the backup is restored with, built the way
/// adding a wallet builds it ([`engine_for`]), or what it is refused
/// for: its name, its material in the words of [`check_material`], then
/// whatever the engine refuses, which has the last word.
fn restorable(index: usize, wallet: &BackupWallet) -> CoreResult<Option<bdk_wallet::Wallet>> {
    clean_name(&restored_name(index, &wallet.name))?;
    check_material(&wallet.kind, wallet.network)?;
    engine_for(&wallet.kind, wallet.network)
}

/// Whether a restore that failed on one wallet failed on that wallet's
/// name or material, which a restore of every wallet leaves out and
/// names, rather than on anything else, which fails it as it is.
fn is_refusal(error: &CoreError) -> bool {
    matches!(
        error,
        CoreError::Descriptor(_)
            | CoreError::InvalidInput { .. }
            | CoreError::PrivateMaterialRejected
            | CoreError::NetworkMismatch { .. }
    )
}

/// The highest receive index a restore reveals. The receive page hands
/// out addresses one at a time, so a real wallet stays far below; past
/// it, a crafted backup would only make the restore derive, and every
/// sync after it read, scripts nobody was given.
const MAX_RESTORED_RECEIVE_INDEX: u32 = 10_000;

/// The receive addresses the wallets of one backup have revealed
/// together at most: ten wallets at the bound above. They are derived
/// while the vault is held, and a crafted backup of thousands of wallets
/// would freeze the app; real ones hand out a few dozen each.
const MAX_RESTORED_ADDRESSES: u32 = 100_000;

/// The last receive address each wallet of the backup has revealed by a
/// restore, by index: what the backup says was handed out, within
/// [`MAX_RESTORED_RECEIVE_INDEX`] for one wallet and
/// [`MAX_RESTORED_ADDRESSES`] for all of them, in the order of the
/// backup. Read off the whole backup, whichever wallets are chosen, so
/// the preview and the restore count the same.
fn handed_out(payload: &BackupPayload) -> Vec<Option<u32>> {
    let mut left = MAX_RESTORED_ADDRESSES;
    payload
        .wallets
        .iter()
        .map(|wallet| {
            let last = wallet
                .last_receive_index?
                .min(MAX_RESTORED_RECEIVE_INDEX)
                .min(left.checked_sub(1)?);
            left -= last + 1;
            Some(last)
        })
        .collect()
}

/// The gap limit applying the backup's settings puts in place, bounded
/// like [`WalletManager::set_gap_limit`]: what the preview shows and
/// the restore applies. `None` when the backup carries none.
fn restored_gap_limit(payload: &BackupPayload) -> Option<u32> {
    payload
        .gap_limit
        .map(|gap_limit| gap_limit.clamp(MIN_GAP_LIMIT, MAX_GAP_LIMIT))
}

/// The index of the last receive address a wallet revealed on this
/// device, for its backup. `None` for a single address, for a wallet
/// that revealed none, and for one whose engine no longer loads: a
/// wallet that cannot say how far it went must not keep the others
/// from being backed up, and restores from its first address, as a
/// backup written before the field did.
fn last_receive_index(state: &mut super::ManagerState, id: &str) -> Option<u32> {
    let record = find_record(&state.payload, id).ok()?;
    if !matches!(record.meta.kind, WalletKind::Descriptors { .. }) {
        return None;
    }
    match ensure_engine(state, id) {
        Ok(engine) => engine.derivation_index(KeychainKind::External),
        Err(error) => {
            log::warn!(
                "a wallet's handed-out addresses were left out of its backup: {}",
                error.code()
            );
            None
        }
    }
}

/// The [`Identity`] of each wallet of the backup, by index, read once
/// for every comparison a restore makes.
fn identities(payload: &BackupPayload) -> Vec<Identity> {
    payload
        .wallets
        .iter()
        .map(|wallet| Identity::of(wallet.network, &wallet.kind))
        .collect()
}

/// The furthest receive index any copy of the wallet at `index` in the
/// backup handed out: a backup may hold one wallet twice, and only one
/// copy is restored, whichever were chosen. `handed_out` and
/// `identities` are those of the backup's wallets ([`handed_out`],
/// [`identities`]).
fn furthest_handed_out(
    handed_out: &[Option<u32>],
    identities: &[Identity],
    index: usize,
) -> Option<u32> {
    handed_out
        .iter()
        .zip(identities)
        .filter(|(_, identity)| **identity == identities[index])
        .filter_map(|(last, _)| *last)
        .max()
}

/// The descriptor wallets of the vault a restore of the backup moves
/// forward, whichever wallets it is asked for, each with the last receive
/// address it then has revealed: the furthest any copy of the backup
/// handed out. One that stands there or further already is not listed,
/// nor a single address, which has nothing to catch up, nor a wallet
/// whose engine no longer loads: it is skipped, and the restore of the
/// others goes on. `identities` and `handed_out` are those of the
/// backup's wallets.
fn catching_up(
    state: &mut super::ManagerState,
    identities: &[Identity],
    handed_out: &[Option<u32>],
) -> Vec<CaughtUpWallet> {
    let mut found: Vec<CaughtUpWallet> = Vec::new();
    {
        let watched = Watched::of(&state.payload);
        for (last, identity) in handed_out.iter().zip(identities) {
            let (Some(last), Some(record)) = (*last, watched.find(identity)) else {
                continue;
            };
            if !matches!(record.meta.kind, WalletKind::Descriptors { .. }) {
                continue;
            }
            match found
                .iter_mut()
                .find(|wallet| wallet.wallet_id == record.meta.id)
            {
                Some(wallet) => wallet.last_receive_index = wallet.last_receive_index.max(last),
                None => found.push(CaughtUpWallet {
                    wallet_id: record.meta.id.clone(),
                    name: record.meta.name.clone(),
                    last_receive_index: last,
                }),
            }
        }
    }
    found.retain_mut(|wallet| match ensure_engine(state, &wallet.wallet_id) {
        Ok(engine) => {
            wallet.last_receive_index = reachable(engine, wallet.last_receive_index);
            engine
                .derivation_index(KeychainKind::External)
                .is_none_or(|stands| stands < wallet.last_receive_index)
        }
        Err(error) => {
            log::warn!(
                "a watched wallet could not take the addresses its backup handed out: {}",
                error.code()
            );
            false
        }
    });
    found
}

/// The last receive address revealing up to `last` comes to: a
/// descriptor with no wildcard has one address, the first.
fn reachable(engine: &bdk_wallet::Wallet, last: u32) -> u32 {
    if engine
        .public_descriptor(KeychainKind::External)
        .has_wildcard()
    {
        last
    } else {
        0
    }
}

/// Reveals the receive addresses of a restored wallet up to `last`, the
/// last one the device that wrote the backup had revealed, bounded by
/// [`handed_out`]: "New address" then passes them over here as it did
/// there. The engine stages what it revealed, and the restore stores it
/// with the wallet.
fn reveal_handed_out(engine: &mut bdk_wallet::Wallet, last: u32) {
    // Revealed as soon as it is called: the addresses it yields are not
    // needed.
    let _ = engine.reveal_addresses_to(KeychainKind::External, last);
}

/// What the import screen would have recognized a restored wallet as:
/// the material says it all.
fn recognized_kind(kind: &WalletKind) -> RecognizedKind {
    match kind {
        WalletKind::Descriptors {
            internal: Some(_), ..
        } => RecognizedKind::DescriptorPair,
        WalletKind::Descriptors { .. } => RecognizedKind::Descriptor,
        WalletKind::SingleAddress { .. } => RecognizedKind::Address,
    }
}

#[cfg(test)]
mod tests;
