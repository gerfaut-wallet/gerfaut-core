//! The timelock alerts of the wallets: which ones are near, what a host
//! is to notify, and what the person mutes. The rules are those of
//! [`crate::timelock`].

use std::collections::HashMap;

use crate::error::{CoreError, CoreResult};
use crate::live::notice::{self, Context, Notice};
use crate::network::Network;
use crate::now_secs;
use crate::store::WalletRecord;
use crate::timelock::{
    self, Due, Held, Reading, Rules, TimelockAlert, TimelockAlerts, TimelockAlertsChange,
    WalletTimelockAlerts,
};
use crate::wallet::canon::Canon;
use crate::wallet::meta::WalletKind;
use crate::wallet::policy::{self, Nearness, PolicyInput};
use crate::wallet::views;

use super::{ManagerState, WalletManager, ensure_engine, find_record, find_record_mut};

impl WalletManager {
    /// The timelock alerts of every wallet, as the settings hold them.
    pub async fn timelock_settings(&self) -> TimelockAlerts {
        self.state
            .lock()
            .await
            .payload
            .settings
            .timelock_alerts
            .clone()
    }

    /// Changes some of the timelock alerts, and answers them all as
    /// stored. Whether this device notifies is a preference
    /// ([`crate::prefs::PreferencesChange::notify_timelocks`]).
    pub async fn set_timelock_settings(
        &self,
        change: TimelockAlertsChange,
    ) -> CoreResult<TimelockAlerts> {
        self.state.lock().await.commit(|payload| {
            let alerts = &mut payload.settings.timelock_alerts;
            *alerts = std::mem::take(alerts).change(change);
            Ok(alerts.clone())
        })
    }

    /// Makes one wallet follow a threshold or paths of its own, or
    /// leaves it out of the alerts. The default follows the settings.
    pub async fn set_wallet_timelock_alerts(
        &self,
        id: &str,
        alerts: WalletTimelockAlerts,
    ) -> CoreResult<()> {
        self.state.lock().await.commit(|payload| {
            find_record_mut(payload, id)?.meta.timelock_alerts = WalletTimelockAlerts {
                threshold: alerts.threshold.map(|threshold| threshold.bounded()),
                ..alerts
            };
            Ok(())
        })
    }

    /// The wallets of a network with a timelock, in the order of the
    /// list: those an app offers alerts of their own for, and those it
    /// keeps synced to announce their timelocks in time.
    pub async fn wallets_with_timelocks(&self, network: Network) -> Vec<String> {
        let state = self.state.lock().await;
        ids_of(&state, |record| record.meta.network == network)
    }

    /// Those of [`Self::wallets_with_timelocks`] that
    /// [`timelock::AlertPaths::Recovery`] never says anything of: none of
    /// their paths is the recovery one. For the settings to say so beside
    /// a wallet that follows it. A wallet that does not load is left out:
    /// it shows its own error elsewhere.
    pub async fn wallets_without_recovery(&self, network: Network) -> Vec<String> {
        let mut state = self.state.lock().await;
        let ids = ids_of(&state, |record| record.meta.network == network);
        ids.into_iter()
            .filter(|id| has_recovery(&mut state, id) == Some(false))
            .collect()
    }

    /// The wallets of a network whose timelocks are near, the most
    /// pressing first: open, then by what is left. Empty while the
    /// badge, the raise to the top and the notifications are all off,
    /// at the cost of a lock.
    ///
    /// # Contract for a host
    ///
    /// - Read it again after every sync, after a change of the settings
    ///   or of a wallet's own, and now and then while the app is open: a
    ///   deadline comes near without anything moving on the chain.
    /// - Mark the wallets whose `badge` says so, and show those whose
    ///   `on_top` does before the others, in this order. That is a view:
    ///   never store it with [`Self::reorder_wallets`], which is given
    ///   the other wallets alone, so that a raised one keeps its place.
    /// - A muted wallet is listed, neither marked nor raised, for its own
    ///   page to say so and offer to undo it.
    pub async fn timelock_alerts(&self, network: Network) -> Vec<TimelockAlert> {
        self.timelock_alerts_at(network, now_secs()).await
    }

    pub(crate) async fn timelock_alerts_at(
        &self,
        network: Network,
        now: u64,
    ) -> Vec<TimelockAlert> {
        let mut state = self.state.lock().await;
        let settings = state.payload.settings.timelock_alerts.clone();
        let notifies = state.payload.settings.preferences.notify_timelocks;
        if !(settings.badge || settings.on_top || notifies) {
            return Vec::new();
        }
        let ids = ids_of(&state, |record| record.meta.network == network);
        let mut alerts: Vec<TimelockAlert> = ids
            .iter()
            .filter_map(|id| {
                let (reading, rules) = near(&mut state, id, now)?;
                let record = find_record(&state.payload, id).ok()?;
                reading.alert(id, &settings, &rules, &record.timelocks, now)
            })
            .collect();
        // Stable: wallets equally pressing keep the order of the list.
        alerts.sort_by_key(TimelockAlert::left);
        alerts
    }

    /// Mutes the alert of a wallet until its next reminder, its path
    /// opening, or another coin coming near; or brings it back.
    pub async fn mute_timelock_alert(&self, id: &str, muted: bool) -> CoreResult<()> {
        let mut state = self.state.lock().await;
        find_record(&state.payload, id)?;
        let reading = near(&mut state, id, now_secs()).map(|(reading, _)| reading);
        state.commit(|payload| {
            let marks = &mut find_record_mut(payload, id)?.timelocks;
            match reading {
                Some(reading) if muted => marks.mute(&reading),
                _ => marks.unmute(),
            }
            Ok(())
        })
    }

    /// The timelocks to announce now, one notification a wallet at most:
    /// each coin is said once when it comes under the threshold, once at
    /// each reminder, and once its path is open. A notification is about
    /// the coins that open together; the others of the wallet follow a
    /// day later, or at once when they press more. Every network is
    /// read. Nothing for a wallet muted, left out, or last synced too
    /// long ago to speak for the chain.
    ///
    /// # Contract for a host
    ///
    /// - Call it after every sync the app or its background check runs,
    ///   after a wallet the live watch synced, and now and then while
    ///   the app is open.
    /// - Post everything returned, under the words of
    ///   [`WalletManager::notices`]: the context is read at the moment
    ///   of posting. A notice that a path comes near is recorded as said
    ///   when it is returned, and never returned again. Do not call it
    ///   from an app that must stay quiet, disguised or refused by the
    ///   system: what is due then waits.
    /// - A notice with something in `opened` says that a path opened. Once
    ///   the system took it, and only then, answer
    ///   [`WalletManager::timelock_posted`]. Unanswered, it is returned
    ///   again half an hour later, and at the next run.
    /// - A notice has no payment: file it by its kind, its wallet and
    ///   `behind`, so that the next one filed the same takes its place,
    ///   and one that can wait goes beside those that press more. All of
    ///   them go with their wallet.
    /// - Empty while [`crate::prefs::Preferences::notify_timelocks`] is
    ///   off, and nothing is recorded then.
    pub async fn timelock_notices(&self, context: &Context) -> CoreResult<Vec<Notice>> {
        self.timelock_notices_at(context, now_secs()).await
    }

    pub(crate) async fn timelock_notices_at(
        &self,
        context: &Context,
        now: u64,
    ) -> CoreResult<Vec<Notice>> {
        let mut state = self.state.lock().await;
        if !state.payload.settings.preferences.notify_timelocks {
            return Ok(Vec::new());
        }
        let mut marks = HashMap::new();
        let mut due: Vec<Due> = Vec::new();
        for id in ids_of(&state, |record| {
            record
                .meta
                .last_sync
                .as_ref()
                .is_some_and(|stamp| timelock::is_fresh(stamp.at, now))
        }) {
            let Some((reading, _)) = near(&mut state, &id, now) else {
                continue;
            };
            let state = &mut *state;
            let mut settled = find_record(&state.payload, &id)?.timelocks.clone();
            let openings = state.openings.entry(id.clone()).or_default();
            settled.settle(&reading, openings);
            due.extend(settled.due(&id, &reading, openings, now));
            marks.insert(id, settled);
        }
        due.sort_by_key(|due| due.alert.left());
        let mut notices = self.within_budget(
            due.iter()
                .map(|due| Notice {
                    opened: due.opened(),
                    behind: due.behind,
                    ..notice::compose_timelock(&due.alert, context)
                })
                .collect(),
        );
        // What the budget held back is not said: it is due again at the
        // next call. The rest is recorded before anything is posted, but
        // for the openings, which wait for the host's answer.
        due.retain(|due| {
            let id = Some(&due.alert.wallet_id);
            notices.iter().any(|notice| notice.wallet_id.as_ref() == id)
        });
        for due in due.iter().filter(|due| due.opened().is_empty()) {
            if let Some(marks) = marks.get_mut(&due.alert.wallet_id) {
                marks.say(due, now);
            }
        }
        // Also with nothing to say: a mark found wrong must not come back
        // at the next reading.
        let mut changed = Vec::new();
        for (id, marks) in marks {
            if find_record(&state.payload, &id)?.timelocks != marks {
                changed.push((id, marks));
            }
        }
        if !changed.is_empty() {
            state.commit(|payload| {
                for (id, marks) in changed {
                    find_record_mut(payload, &id)?.timelocks = marks;
                }
                Ok(())
            })?;
        }
        for notice in &mut notices {
            if let Some(id) = notice.wallet_id.as_ref()
                && let Some(openings) = state.openings.get_mut(id)
            {
                openings.hand(notice.opened.clone(), now);
            }
        }
        Ok(notices)
    }

    /// Records that the host posted a notice of
    /// [`Self::timelock_notices`] that said a path open: `opened` is what
    /// the notice carried. Nothing to do for the others, and nothing
    /// happens twice.
    ///
    /// An error means the vault could not record it. It is not said again
    /// in this run all the same, only after a restart.
    pub async fn timelock_posted(&self, wallet_id: &str, opened: &[String]) -> CoreResult<()> {
        self.timelock_posted_at(wallet_id, opened, now_secs()).await
    }

    pub(crate) async fn timelock_posted_at(
        &self,
        wallet_id: &str,
        opened: &[String],
        now: u64,
    ) -> CoreResult<()> {
        let mut state = self.state.lock().await;
        let posted = state
            .openings
            .get_mut(wallet_id)
            .map(|openings| openings.post(opened))
            .unwrap_or_default();
        if posted.is_empty() {
            return Ok(());
        }
        state.commit(|payload| {
            find_record_mut(payload, wallet_id)?
                .timelocks
                .say_open(posted, now);
            Ok(())
        })
    }
}

fn ids_of(state: &ManagerState, chosen: impl Fn(&WalletRecord) -> bool) -> Vec<String> {
    state
        .payload
        .wallets
        .iter()
        .filter(|record| may_wait(record) && chosen(record))
        .map(|record| record.meta.id.clone())
        .collect()
}

/// Whether a wallet's descriptor holds a timelock at all, read off its
/// text: the engine of one that does not is never loaded for this.
fn may_wait(record: &WalletRecord) -> bool {
    match &record.meta.kind {
        WalletKind::Descriptors { external, .. } => {
            external.contains("older(") || external.contains("after(")
        }
        WalletKind::SingleAddress { .. } => false,
    }
}

/// Whether a wallet has a recovery path to follow; `None` for one that
/// does not load, and for a watched address.
fn has_recovery(state: &mut ManagerState, id: &str) -> Option<bool> {
    let WalletKind::Descriptors {
        external, script, ..
    } = find_record(&state.payload, id).ok()?.meta.kind.clone()
    else {
        return None;
    };
    let now = now_secs();
    let engine = ensure_engine(state, id).ok()?;
    let snapshot = policy::analyze(PolicyInput {
        external_descriptor: &external,
        script,
        coins: Vec::new(),
        tip_height: Some(views::tip_height(engine)),
        moment: crate::timelock::TimelockMarks::default().moment(now, now),
        near: Nearness {
            close: 0,
            imminent: None,
        },
    })
    .ok()?;
    Some(timelock::has_recovery(&snapshot))
}

/// What is near in one wallet, and the rules it was read by. `None` when
/// its alerts are off, before its first sync, for a watched address, and
/// for a wallet that does not load: it shows its own error elsewhere.
fn near(state: &mut ManagerState, id: &str, now: u64) -> Option<(Reading, Rules)> {
    let record = find_record(&state.payload, id).ok()?;
    let rules = Rules::of(
        &state.payload.settings.timelock_alerts,
        &record.meta.timelock_alerts,
    )?;
    let synced = record.meta.last_sync.as_ref()?.at;
    let marks = record.timelocks.clone();
    let WalletKind::Descriptors {
        external, script, ..
    } = record.meta.kind.clone()
    else {
        return None;
    };
    let read = |engine: &bdk_wallet::Wallet| {
        let canon = Canon::of(engine);
        let mut coins = views::coins(&canon);
        let leaving = views::coins_leaving(&canon);
        let held = Held {
            unspent: coins
                .iter()
                .filter(|coin| coin.height.is_some())
                .map(|coin| coin.outpoint.clone())
                .collect(),
            leaving: leaving.iter().map(|coin| coin.outpoint.clone()).collect(),
        };
        coins.extend(leaving);
        let snapshot = policy::analyze(PolicyInput {
            external_descriptor: &external,
            script,
            coins,
            tip_height: Some(views::tip_height(engine)),
            moment: marks.moment(synced, now),
            near: rules.near(),
        })?;
        Ok::<_, CoreError>(timelock::read(&snapshot, &held, &rules, synced))
    };
    match ensure_engine(state, id).and_then(|engine| read(engine)) {
        Ok(reading) => Some((reading, rules)),
        Err(error) => {
            log::warn!("a wallet's timelocks could not be read: {}", error.code());
            None
        }
    }
}

#[cfg(test)]
mod tests;
