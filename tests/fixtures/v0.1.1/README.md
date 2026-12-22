# Files written by Gerfaut 0.1.1

These files were written by the code of the `v0.1.1` tag, through its public API, the calls the apps make.
`tests/v0_1_1_compat.rs` reads them with the current code and checks that nothing is lost.
Never regenerate them with a later version: their point is to stay what 0.1.1 wrote.

They hold test data only: public test vector keys on signet and testnet4, made-up server names and certificate fingerprint, a test PIN and password.
No private key, no seed.

| File | What it is |
|---|---|
| `data/gerfaut.vault` | The encrypted vault, opened with the raw key `[7u8; 32]` |
| `data/gerfaut.attempts` | The unlock attempts beside it: one wrong PIN |
| `backup-all-with-settings.gerfaut` | The backup file of every wallet, settings included |
| `backup-all-with-settings.qr.txt` | The frames of the same backup's animated QR, one per line |
| `wallets.json` | The wallets as 0.1.1 listed them |
| `settings.json` | The settings as 0.1.1 answered them |

The backup is sealed under `correct horse battery staple`; the app lock PIN is `482916`.

The vault holds four wallets: a multipath `wpkh` descriptor pinned for live watching, a miniscript vault, a bare tpub on testnet4 and a single address.
What 0.1.0 did not write is in it: receive addresses handed out in two wallets, which the backup carries with the icons, a sync that failed, and mainnet read from the public servers through Tor.

## How they were made

`producer.rs` is the program, a test run once in a checkout of `v0.1.1`:

```sh
git checkout v0.1.1
cp <this directory>/producer.rs tests/make_v011_fixtures.rs
GERFAUT_FIXTURES_OUT=<output directory> cargo test --test make_v011_fixtures -- --ignored
```

It writes the files above into the output directory, `data/` included; `data/gerfaut.vault.lock` is left out, as the vault creates it when opened.
