//! The update check, seen from the apps: they say when a session is
//! open, when the user closes a notice or turns the check off, and when
//! the button is pressed, and they show what comes back. When a check
//! is due, what to announce and what was closed are decided in
//! [`crate::updates`], over the record the vault keeps.
//!
//! The request takes the route the syncs take (see `settings.rs`):
//! through Tor when a backend is an onion address, and not at all when
//! Tor cannot be had. A change of that route drops a request under way,
//! which goes again on the new one. The check a session makes never
//! starts Tor for itself: it waits for a Tor that already runs. Whether a
//! session is open is the app's word: it never says so behind its lock,
//! nor while it is disguised. Android also says so once a day from the
//! background, when the notification of a new version is on: it is the
//! same check, held to the same once a day.

use std::sync::OnceLock;

use crate::chain::tor::TorUse;
use crate::error::{CoreError, CoreResult};
use crate::now_secs;
use crate::updates::{self, ReleaseFeed, UpdateRecord, UpdateStatus, Version};

use super::WalletManager;

impl WalletManager {
    /// What to tell someone running `current_version` about releases,
    /// from what the vault holds. Reads only.
    pub async fn update_status(&self, current_version: &str) -> UpdateStatus {
        self.state
            .lock()
            .await
            .payload
            .updates
            .status(current_version)
    }

    /// A session is open: the app is on screen and unlocked, and says so
    /// as the session opens and from time to time while it lasts. The
    /// latest release of `feed` is asked for when a check is due, at most
    /// once a day and never within a day of the first session, and the
    /// status that follows comes back.
    ///
    /// It never fails. A check that goes wrong is a day with nothing
    /// new to say, and it counts: "once a day" holds whatever the
    /// network does. When Tor is needed, the check goes through a Tor
    /// that already runs, the system's or the built-in client once a
    /// sync or the live watch started it, and never starts one: an app
    /// says a session is open at every return to the screen, and a
    /// bootstrap for each would take up to a minute and a half, then
    /// keep the client running. Without that Tor nothing is sent and
    /// the day does not count: the next session asks again, and the
    /// status says why nothing was asked.
    pub async fn update_session(&self, feed: ReleaseFeed, current_version: &str) -> UpdateStatus {
        self.update_session_at(&updates::releases_site(), feed, current_version, now_secs())
            .await
    }

    pub(crate) async fn update_session_at(
        &self,
        site: &str,
        feed: ReleaseFeed,
        current_version: &str,
        now: u64,
    ) -> UpdateStatus {
        let due = {
            let state = self.state.lock().await;
            state.payload.updates.due(now)
        };
        // The first session is the start of the day that asks nothing,
        // whatever the setting says now: turned on later, the check
        // does not wait a day more.
        self.note_update(|record| record.session_at(now)).await;
        if due {
            self.check_on_its_own(site, feed, now).await;
        }
        self.update_status(current_version).await
    }

    /// The check a session found due.
    async fn check_on_its_own(&self, site: &str, feed: ReleaseFeed, now: u64) {
        // The stamp before this one, once this check spent the day: sent
        // again on another route, it is not due any more, and is still
        // the check of that day.
        let before = OnceLock::new();
        let before = &before;
        self.on_current_side_route(|| self.daily_check(site, feed, now, before))
            .await;
    }

    async fn daily_check(
        &self,
        site: &str,
        feed: ReleaseFeed,
        now: u64,
        before: &OnceLock<Option<u64>>,
    ) {
        // Tor first, before the day is spent: the proxy is only ever
        // needed for Tor, and when none runs nothing goes out.
        let Ok(proxy) = self.running_beside_syncs_proxy(TorUse::UpdateCheck).await else {
            self.note_update(|record| {
                record.tor_unavailable = true;
                // Dropped when Tor was turned on, before its answer: the
                // day is given back.
                if let Some(before) = before.get() {
                    record.checked_at = *before;
                }
            })
            .await;
            return;
        };
        // Stamped before the request, under the lock: two sessions that
        // found it due at once send one, and a check turned off while
        // Tor was being reached sends none. A stamp that cannot be
        // written sends nothing either, since it is what holds the day.
        {
            let mut state = self.state.lock().await;
            let updates = &state.payload.updates;
            let again = before.get().is_some() && updates.automatic;
            if !(again || updates.due(now)) {
                return;
            }
            let held = updates.checked_at;
            let stamped = state.commit(|payload| {
                payload.updates.checked_at = Some(now);
                payload.updates.tor_unavailable = false;
                Ok(())
            });
            if let Err(error) = stamped {
                log::warn!("the update check was not stamped, and not sent: {error}");
                return;
            }
            // The first alone is kept: another route stamps it again.
            let _ = before.set(held);
        }
        if let Ok(answer) = updates::ask_site(site, feed, proxy.as_deref()).await {
            self.note_update(|record| record.answered(&answer)).await;
        }
    }

    /// Asks the site for the latest release of `feed` now, due or not:
    /// the button in Settings › About. When [`Self::uses_tor`] says
    /// so it goes through the Tor proxy a sync would resolve, and when
    /// that proxy cannot be had it fails with [`CoreError::Tor`] before
    /// any request exists: never a request in the clear. Anything else
    /// that goes wrong is "could not check".
    ///
    /// The answer is on screen as soon as it comes, so the notice has
    /// nothing left to say about the version it offers: that version
    /// counts as closed. A candidate the answer names while candidates
    /// are off was not on screen, and does not. The daily check keeps its
    /// own schedule.
    pub async fn check_update(
        &self,
        feed: ReleaseFeed,
        current_version: &str,
    ) -> CoreResult<UpdateStatus> {
        self.check_update_at(&updates::releases_site(), feed, current_version)
            .await
    }

    pub(crate) async fn check_update_at(
        &self,
        site: &str,
        feed: ReleaseFeed,
        current_version: &str,
    ) -> CoreResult<UpdateStatus> {
        let asked = self
            .on_current_side_route(|| async move {
                let proxy = self.beside_syncs_proxy(TorUse::UpdateCheck).await?;
                Ok::<_, CoreError>(updates::ask_site(site, feed, proxy.as_deref()).await)
            })
            .await;
        let answer = match asked {
            Ok(answer) => answer,
            Err(error) => {
                self.note_update(|record| record.tor_unavailable = true)
                    .await;
                return Err(error);
            }
        };
        self.note_update(|record| {
            record.tor_unavailable = false;
            if let Ok(answer) = &answer {
                record.answered(answer);
                if let Some(offer) = record.offer() {
                    record.dismiss(&offer);
                }
            }
        })
        .await;
        answer?;
        Ok(self.update_status(current_version).await)
    }

    /// Closes the notice on `version`, the release it announced: neither
    /// it nor any release before it is announced again. A version that
    /// does not read as one is refused.
    pub async fn dismiss_update(&self, version: &str) -> CoreResult<()> {
        let version = read_version(version)?;
        self.state.lock().await.commit(|payload| {
            payload.updates.dismiss(&version);
            Ok(())
        })
    }

    /// Turns the check the app makes on its own on or off. The button
    /// asks either way.
    pub async fn set_update_automatic(&self, automatic: bool) -> CoreResult<()> {
        self.state.lock().await.commit(|payload| {
            payload.updates.automatic = automatic;
            Ok(())
        })
    }

    /// Offers release candidates too, or releases alone. Sends nothing:
    /// what the last check found is offered or taken back at once, and
    /// the next check asks what it would have asked anyway.
    pub async fn set_update_candidates(&self, candidates: bool) -> CoreResult<()> {
        self.state.lock().await.commit(|payload| {
            payload.updates.candidates = candidates;
            Ok(())
        })
    }

    /// Turns the system notification of a new version on or off. It
    /// changes nothing to what is asked, nor to the window.
    pub async fn set_update_notify(&self, notify: bool) -> CoreResult<()> {
        self.state.lock().await.commit(|payload| {
            payload.updates.notify = Some(notify);
            Ok(())
        })
    }

    /// What the notification of a new version is worth where nobody chose
    /// yet, said by the app at each session: only the first one counts,
    /// and a choice of the user is left alone. Until then it is off.
    pub async fn settle_update_notify(&self, on: bool) {
        self.note_update(|record| record.settle_notify(on)).await;
    }

    /// The system notification of `version` is on screen, and is not
    /// posted again. It closes nothing: the window still opens at the
    /// next visit. A version that does not read as one is refused.
    pub async fn update_notified(&self, version: &str) -> CoreResult<()> {
        let version = read_version(version)?;
        self.state.lock().await.commit(|payload| {
            payload.updates.said(&version);
            Ok(())
        })
    }

    /// Applies `change` to the update record, and saves it when it
    /// changed anything. A save that fails is logged and left to the
    /// next one: this is what the core noticed, not what the user
    /// decided, and the worst it costs is a check asked again.
    async fn note_update(&self, change: impl FnOnce(&mut UpdateRecord)) {
        let mut state = self.state.lock().await;
        let mut record = state.payload.updates.clone();
        change(&mut record);
        if record == state.payload.updates {
            return;
        }
        if let Err(error) = state.commit(|payload| {
            payload.updates = record;
            Ok(())
        }) {
            log::warn!("the update check could not keep what it found: {error}");
        }
    }
}

/// A version an app hands back, refused when it does not read as one.
fn read_version(version: &str) -> CoreResult<Version> {
    Version::parse(version).ok_or_else(|| CoreError::InvalidInput {
        kind: "version",
        detail: "expected a version such as 1.2.3".to_owned(),
    })
}

#[cfg(test)]
mod tests;
