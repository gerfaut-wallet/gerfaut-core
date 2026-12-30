//! The fiat price, by the preferences and by the route the syncs take:
//! see [`crate::price`].

use crate::chain::tor::TorUse;
use crate::error::{CoreError, CoreResult};
use crate::now_secs;
use crate::price::{
    self, Archive, DollarRates, Endpoints, Plan, PriceHistory, PriceKeeper, PriceQuote, PriceRange,
    PriceReading, Round,
};

use super::WalletManager;

/// What the manager keeps of the price.
#[derive(Debug, Default)]
pub(crate) struct PriceDesk {
    /// The last quotes, the rates and the holds of failing hosts, and
    /// where each of them answers. Held for a few instructions, never
    /// across an await: a chart never waits on a price request under way.
    books: std::sync::Mutex<Books>,
    /// The series the charts were last drawn from.
    archive: Archive,
    /// Held by the one price request under way, across it: asks that
    /// come together wait for it, then read what it brought.
    asking: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default)]
struct Books {
    keeper: PriceKeeper,
    endpoints: Endpoints,
    /// Whether the keeper was given what the vault kept.
    restored: bool,
}

impl PriceDesk {
    fn books(&self) -> std::sync::MutexGuard<'_, Books> {
        self.books
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
impl PriceDesk {
    /// Puts a host of the test's own in place of a public one.
    pub(crate) fn point(&self, change: impl FnOnce(&mut Endpoints)) {
        change(&mut self.books().endpoints);
    }

    /// The clock moving on for what is kept: see
    /// [`PriceKeeper::age_by`].
    pub(crate) fn age_by(&self, secs: u64) {
        self.books().keeper.age_by(secs);
    }
}

impl WalletManager {
    /// The BTC price in the currency the preferences name
    /// ([`crate::prefs::Preferences`]), as the screens should show it.
    /// The apps ask every [`price::REFRESH_SECS`], and only while
    /// something on screen shows it: the fiat value, or a widget placed
    /// for it.
    ///
    /// The sources are asked in turn until one gives it. A currency none
    /// of them quotes is converted from the dollar, at the exchange rate
    /// of the day.
    ///
    /// They are not asked at each call. A quote seconds old is answered
    /// again, and a source that failed is left alone for a wait that
    /// doubles at each failure, or the one it named. When none is left to
    /// ask, the reading says why, and keeps the last quote for a while
    /// ([`PriceReading::Kept`]). Calls that come together share one
    /// round. The vault keeps the last quote and the last rates across
    /// restarts, so the first ask after one that fails still has a price
    /// to show.
    ///
    /// It takes the route the update check takes: through the Tor proxy
    /// a sync would resolve when [`Self::uses_tor`] says so; when that
    /// proxy cannot be had nothing is sent, and the reading says
    /// [`price::TroubleKind::Tor`]. A change of that route while a source is
    /// asked drops the request, which goes again on the new one.
    pub async fn fetch_price(&self) -> CoreResult<PriceReading> {
        self.read_price(false).await
    }

    /// [`Self::fetch_price`] at a person's request, the "Try again" of
    /// the settings: the sources are asked now, however long they were
    /// left alone, but for one that asked for the wait itself (a rate
    /// limit), which is kept.
    pub async fn retry_price(&self) -> CoreResult<PriceReading> {
        self.read_price(true).await
    }

    async fn read_price(&self, forced: bool) -> CoreResult<PriceReading> {
        let _turn = self.prices.asking.lock().await;
        // Read once the turn is ours: an ask that waited on another
        // prices what the preferences say now, not what they said when
        // it began to wait.
        let currency = self.preferences().await.fiat_currency;
        self.restore_price().await;
        let (sources, rates, endpoints) = {
            let books = self.prices.books();
            match books.keeper.plan(currency, now_secs(), forced) {
                Plan::Answer(reading) => return Ok(reading),
                Plan::Ask { sources, rates } => (sources, rates, books.endpoints.clone()),
            }
        };
        let (sources, endpoints) = (&sources, &endpoints);
        let round = self
            .on_current_side_route(|| async move {
                match self.beside_syncs_proxy(TorUse::Price).await {
                    Ok(proxy) => {
                        let proxy = proxy.as_deref();
                        Ok(price::ask(currency, sources, rates, proxy, endpoints).await)
                    }
                    Err(CoreError::Tor(detail)) => Ok(Round::without_tor(sources, detail)),
                    Err(other) => Err(other),
                }
            })
            .await?;
        let rates = round.rates.clone();
        let reading = self
            .prices
            .books()
            .keeper
            .settle(currency, round, now_secs());
        let quote = match &reading {
            PriceReading::Fresh { quote } => Some(quote.clone()),
            PriceReading::Kept { .. } | PriceReading::Missing { .. } => None,
        };
        self.store_price(quote, rates).await;
        Ok(reading)
    }

    /// Hands the keeper, once, what the vault kept from an earlier run: a
    /// restart without network still has a price to show, with its age,
    /// while the sources are asked. The quote is filed under its own
    /// currency, so it shows in no other.
    async fn restore_price(&self) {
        if self.prices.books().restored {
            return;
        }
        let (quote, rates) = {
            let state = self.state.lock().await;
            (
                state.payload.price.clone(),
                state.payload.dollar_rates.clone(),
            )
        };
        let mut books = self.prices.books();
        books.keeper.restore(quote, rates);
        books.restored = true;
    }

    /// Keeps what was just answered in the vault for the next run: the
    /// rates, had twice a day, and the quote when it is worth a rewrite
    /// ([`price::worth_storing`]). A vault that cannot be written costs
    /// the next restart its price, nothing more.
    async fn store_price(&self, quote: Option<PriceQuote>, rates: Option<DollarRates>) {
        let mut state = self.state.lock().await;
        let quote = quote.filter(|quote| price::worth_storing(state.payload.price.as_ref(), quote));
        if quote.is_none() && rates.is_none() {
            return;
        }
        if let Err(error) = state.commit(|payload| {
            if let Some(quote) = quote {
                payload.price = Some(quote);
            }
            if let Some(rates) = rates {
                payload.dollar_rates = Some(rates);
            }
            Ok(())
        }) {
            log::warn!("the last price could not be kept for the next run: {error}");
        }
    }

    /// A BTC price series over `range`, in the same currency and by the
    /// same route as [`Self::fetch_price`]. In a converted one, each
    /// point takes the exchange rate of its own day.
    ///
    /// A source that asked to be left alone is not asked, and with none
    /// left to ask the series is refused, with nothing resolved and
    /// nothing sent, unless it is in memory. A wait asked for here holds
    /// the price too.
    ///
    /// The hourly series is closed by the last quote the price kept, at
    /// its own time, rather than by a request of its own that nothing
    /// would hold back.
    pub async fn fetch_price_history(&self, range: PriceRange) -> CoreResult<PriceHistory> {
        let currency = self.preferences().await.fiat_currency;
        let free_sources = || {
            let now = now_secs();
            let needs = self.prices.archive.needs(currency, range, now);
            let sources = self.prices.books().keeper.sources_for_a_chart(needs, now);
            sources.map_err(|until| price::waiting_error(until.saturating_sub(now)))
        };
        free_sources()?;
        let (endpoints, closing) = {
            let books = self.prices.books();
            let closing = books.keeper.latest(currency, now_secs());
            (books.endpoints.clone(), closing)
        };
        let (free_sources, endpoints, closing) = (&free_sources, &endpoints, closing.as_ref());
        let (failures, history) = self
            .on_current_side_route(|| async move {
                let proxy = self.beside_syncs_proxy(TorUse::Price).await?;
                // Read again: Tor takes a while to start, and a series in
                // memory may have run out meanwhile.
                let sources = free_sources()?;
                Ok::<_, CoreError>(
                    price::ask_history(
                        currency,
                        range,
                        &sources,
                        closing,
                        proxy.as_deref(),
                        endpoints,
                        &self.prices.archive,
                    )
                    .await,
                )
            })
            .await?;
        for (host, failure) in &failures {
            if failure.asks_to_wait() {
                self.prices
                    .books()
                    .keeper
                    .note_wait(*host, failure, now_secs());
            }
        }
        Ok(history?)
    }
}

#[cfg(test)]
mod tests;
