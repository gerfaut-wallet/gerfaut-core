//! The list of what is new in a version, which the site's file carries
//! beside the tag: a few lines an app shows when it announces it.
//!
//! The text comes from the network, so it is believed only when it is
//! signed with the key that signs the releases. A site that was broken
//! into can then withhold the list, and cannot write one. The app and the
//! version are part of what is signed: a true list says nothing about
//! another version, nor in the other app. Whatever is signed is still
//! held to a format that leaves no room for a link, a control character
//! or a long text, and the apps show it as plain text.
//!
//! ```text
//! gerfaut-notes 1
//! app android
//! version 0.2.0
//! Optional alerts before a timelock opens
//! A mark on reused addresses
//! ```
//!
//! What breaks one rule is no list at all. The version is announced all
//! the same, by its number alone.

use minisign_verify::{PublicKey, Signature};

use super::Version;

/// The public half of the key the releases are signed with, the one the
/// README of each app gives to check a download. Changing it takes a new
/// version of the apps: one that holds the former key shows no list.
const RELEASE_KEY: &str = "RWTz3c4gUmglCX5Uvjthigz1ts3TS3ZSdhRNpFgOJRW/Wr4XjGlqTR3O";

/// Most lines a list has.
const MAX_LINES: usize = 5;
/// Most characters in a line.
const MAX_LINE: usize = 80;
/// Most characters in a word. No Bitcoin address fits, nor the digest of
/// a file.
const MAX_WORD: usize = 30;
/// Most bytes a signature takes: four lines, about 300 bytes in all.
const MAX_SIGNATURE: usize = 1024;

/// The key a list must be signed with: [`RELEASE_KEY`]. In a debug build
/// only, the key `GERFAUT_NOTES_KEY` names instead, read as
/// `GERFAUT_RELEASES_SITE` is ([`super::releases_site`]), so that a
/// developer can see a list they signed themselves. A release build reads
/// neither.
#[cfg(not(test))]
pub(super) fn key() -> std::borrow::Cow<'static, str> {
    #[cfg(debug_assertions)]
    if let Some(key) = std::env::var("GERFAUT_NOTES_KEY")
        .ok()
        .or_else(|| option_env!("GERFAUT_NOTES_KEY").map(str::to_owned))
        .filter(|key| !key.is_empty())
    {
        return key.into();
    }
    RELEASE_KEY.into()
}

/// The key the lists of the tests are signed with, made for them and
/// thrown away.
#[cfg(test)]
pub(super) fn key() -> std::borrow::Cow<'static, str> {
    tests::KEY.into()
}

/// The lines of `text`, once `signature` proves it was signed with `key`
/// and it reads as the list of `version` for `app`. The error says which
/// rule it broke, for the log alone.
pub(super) fn verified(
    text: &str,
    signature: &str,
    key: &str,
    app: &str,
    version: &Version,
) -> Result<Vec<String>, &'static str> {
    if signature.len() > MAX_SIGNATURE {
        return Err("its signature is too long");
    }
    let key = PublicKey::from_base64(key).map_err(|_| "the key does not read as one")?;
    let signature =
        Signature::decode(signature).map_err(|_| "its signature does not read as one")?;
    // `false`: the older form of signature, which signs the text itself
    // rather than its hash, is one our releases never had.
    key.verify(text.as_bytes(), &signature, false)
        .map_err(|_| "its signature is not ours")?;
    lines(text, app, version)
}

/// The lines of a list that follows the format to the byte. The tool that
/// signs the lists applies the same rules before it signs.
fn lines(text: &str, app: &str, version: &Version) -> Result<Vec<String>, &'static str> {
    let body = text
        .strip_prefix(&format!("gerfaut-notes 1\napp {app}\nversion {version}\n"))
        .ok_or("it is not for this app and this version")?
        .strip_suffix('\n')
        .ok_or("its last line does not end")?;
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() > MAX_LINES {
        return Err("it has too many lines");
    }
    for line in &lines {
        if line.is_empty() || line.len() > MAX_LINE {
            return Err("a line is empty or too long");
        }
        if !line.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err("a line has more than plain text");
        }
        // A space at either end, or two in a row, leaves an empty word.
        if line
            .split(' ')
            .any(|word| word.is_empty() || word.len() > MAX_WORD)
        {
            return Err("a line has a space too many or a word too long");
        }
        if has_address_or_markup(line) {
            return Err("a line has an address or markup");
        }
    }
    Ok(lines.into_iter().map(str::to_owned).collect())
}

/// Whether `line` holds something a reader could take for an address to
/// open: a colon with no space after it, as a scheme has, an e-mail, a
/// name with a domain, or four numbers with dots. A version (`0.1.1`),
/// `e.g.` and the end of a sentence are none. Or something a page could
/// take for markup: an angle bracket, or a backquote.
fn has_address_or_markup(line: &str) -> bool {
    let scheme = line
        .as_bytes()
        .windows(2)
        .any(|w| w[0] == b':' && w[1] != b' ');
    let domain = line.as_bytes().windows(4).any(|w| {
        w[0].is_ascii_alphanumeric()
            && w[1] == b'.'
            && w[2].is_ascii_alphabetic()
            && w[3].is_ascii_alphabetic()
    });
    let numbers = line
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .any(|run| {
            let mut in_a_row = 0;
            run.split('.').any(|number| {
                in_a_row = if number.is_empty() { 0 } else { in_a_row + 1 };
                in_a_row == 4
            })
        });
    line.contains(['<', '>', '`', '@']) || scheme || domain || numbers
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The public half of a key made for these tests. Its secret half is
    /// nowhere in the repository: the lists below are signed once.
    pub(crate) const KEY: &str = "RWTa2TIUZpr2H/ITr7tI9bEiDdibhvyhMi9aUDilmvlg4YEo3m267A0Z";

    /// The list of 0.2.0 for the desktop app, and its signature.
    pub(crate) const DESKTOP: &str = concat!(
        "gerfaut-notes 1\n",
        "app desktop\n",
        "version 0.2.0\n",
        "Optional alerts before a timelock opens\n",
        "A mark on reused addresses\n",
        "Prices without CoinGecko\n",
    );
    pub(crate) const DESKTOP_SIGNATURE: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RUTa2TIUZpr2H9YmPDmY/Ag4HsDYCXUmYDijlTnJ7og28fcFP1pB1baNfE0g4KMCIbdMawkKILn/qYiaFb88qQc44Rl4nzCcgA8=\n",
        "trusted comment: Gerfaut notes desktop v0.2.0\n",
        "fkh21+nAWmi8WSkbmh3uzpUJUPHBmhQiAwclhq9oq+DnHQmUpvZyZ3+zsViwbZ996Sz3jRse0x6B+t0IVYxKCQ==\n",
    );
    /// The same list for the Android app.
    pub(crate) const ANDROID: &str = concat!(
        "gerfaut-notes 1\n",
        "app android\n",
        "version 0.2.0\n",
        "Optional alerts before a timelock opens\n",
        "A mark on reused addresses\n",
        "Prices without CoinGecko\n",
    );
    pub(crate) const ANDROID_SIGNATURE: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RUTa2TIUZpr2H1IV4Mp3YxaP0pTfJ6wK98LDEvY82ozX1aMf0O8OeLcHUpJpvpmZkocu/Xzxnq/Yq6QaUDFj3/XdcHgBzs4rvAM=\n",
        "trusted comment: Gerfaut notes android v0.2.0\n",
        "k1pj5qfhSBywbzoY1MnVV/OgKJURwHKWMB19T/4aHAbnPrbQivUav0icOQ5wpHCR2oizrqnrx0MUyOMoDX1+Ag==\n",
    );
    /// The list of 0.2.0-rc.4 for the desktop app.
    pub(crate) const CANDIDATE: &str = concat!(
        "gerfaut-notes 1\n",
        "app desktop\n",
        "version 0.2.0-rc.4\n",
        "A window tells you what is new\n",
    );
    pub(crate) const CANDIDATE_SIGNATURE: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RUTa2TIUZpr2HyTllURL14/lLyDBWSih9r2tTS8QpY6ioxXqXTMXtcOBvd+Fkx/juXHn9AAX1wAVh1LCEBE13h4XgdSgWxxn3gA=\n",
        "trusted comment: Gerfaut notes desktop v0.2.0-rc.4\n",
        "Hn9D1OFcPaeh6TManzEmEXq01NmsYR1SWyrH2Pe7CwHFwlY3SF1Z2wTFE1ptsGrWvkhzDjLrmSOIwp8zAD7eAw==\n",
    );
    /// Signed like the others, with a web address in it.
    const ADDRESS: &str = concat!(
        "gerfaut-notes 1\n",
        "app desktop\n",
        "version 0.2.0\n",
        "Go to gerfaut-wallet.com now\n",
    );
    const ADDRESS_SIGNATURE: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RUTa2TIUZpr2H3b6hGAPA2MAx79aUr+vWT0kP6MYormMKChllLAOkxHVk04I2jy/bHHIjMNSqd0/WwNcrXtgrTODDzgKEINfUQ4=\n",
        "trusted comment: Gerfaut notes desktop v0.2.0\n",
        "pFvuei0EcVfu3ZS8DpQOk8L4RFmoNqC97TTU0mK2fWVyyWV+NQ2adS+WN9RIow12hcQHJvrSLb0fxydpwUWOBw==\n",
    );
    /// [`DESKTOP`] signed in the older form of minisign.
    const LEGACY_SIGNATURE: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RWTa2TIUZpr2H0DBqPkQFZrPc+2HtpOfmg2Q4YYSig7o+ZEP43GRtg1LvWCiTSZEb2vkRiyXvgDeX/OC1Rdl7KY1UU45jtrvBwA=\n",
        "trusted comment: legacy\n",
        "2CcCKqmdxxKxJz7IG6Tf+GvE0yOgeXpWAymz6tcRgnnURwwJvhvHkNGZtjQ25lVyP7IGPMwxT5Z3gvcVFPWUBw==\n",
    );

    /// The checksums of 0.1.1 for the desktop app, as published, with
    /// their signature by [`RELEASE_KEY`].
    const CHECKSUMS: &str = concat!(
        "54cc6cd915b3a8e015e9190adadd67e45bccd7660a4771b74a3c8208044cfb4d  Gerfaut-0.1.1-1.x86_64.rpm\n",
        "5735d2bd61f70288666ebc994281712ffe8c2861f968c82551a9d40a7563f0cb  Gerfaut_0.1.1_amd64.AppImage\n",
        "ee3d419c8cd901f05477b771917a1bbb904e9057e0757ffc16be665cfb040665  Gerfaut_0.1.1_amd64.deb\n",
        "4c2273335615a25ef18cebd76bbe2c92adbc5146585fa458af61974122d21560  Gerfaut_0.1.1_universal.zip\n",
        "9a34b53e292ddcb0ee2eb447aeb7c6b0005b29a86d19e028e070f53777b57a39  Gerfaut_0.1.1_x64-setup.exe\n",
    );
    const CHECKSUMS_SIGNATURE: &str = concat!(
        "untrusted comment: signature from minisign secret key\n",
        "RUTz3c4gUmglCZxAOsE6j4qhDPSBQG6nt+245Wzf5O8k96my3H6wD7xsALlXMz11z1Md27DLjsOfvFYKpiePV3EgoaKPqg3DZgc=\n",
        "trusted comment: Gerfaut v0.1.1\n",
        "eJIO3ofXukpLs69sEPfG3q4j4MYxoPAmVj+gPX6Z2N237oTaDAfT/jy7ynZ5SQG9TTCrosvLsaN1Ecrs/xj4DQ==\n",
    );

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    /// The list of 0.2.0 for the desktop app with this body, read without
    /// its signature.
    fn read(body: &str) -> Result<Vec<String>, &'static str> {
        lines(
            &format!("gerfaut-notes 1\napp desktop\nversion 0.2.0\n{body}"),
            "desktop",
            &version("0.2.0"),
        )
    }

    #[test]
    fn a_signed_list_gives_its_lines() {
        let expected = [
            "Optional alerts before a timelock opens",
            "A mark on reused addresses",
            "Prices without CoinGecko",
        ];
        for (text, signature, app) in [
            (DESKTOP, DESKTOP_SIGNATURE, "desktop"),
            (ANDROID, ANDROID_SIGNATURE, "android"),
        ] {
            assert_eq!(
                verified(text, signature, KEY, app, &version("v0.2.0")).unwrap(),
                expected
            );
        }
        assert_eq!(
            verified(
                CANDIDATE,
                CANDIDATE_SIGNATURE,
                KEY,
                "desktop",
                &version("0.2.0-rc.4")
            )
            .unwrap(),
            ["A window tells you what is new"]
        );
    }

    /// A true list, served for another version or to the other app.
    #[test]
    fn a_list_serves_its_app_and_its_version_alone() {
        let not_for = Err("it is not for this app and this version");
        for (app, running) in [
            ("android", "0.2.0"),
            ("desktop", "0.2.1"),
            ("desktop", "0.2.0-rc.4"),
        ] {
            assert_eq!(
                verified(DESKTOP, DESKTOP_SIGNATURE, KEY, app, &version(running)),
                not_for,
                "{app} {running}"
            );
        }
    }

    #[test]
    fn a_list_without_its_own_signature_is_refused() {
        let check = |text: &str, signature: &str| {
            verified(text, signature, KEY, "desktop", &version("0.2.0"))
        };
        let forged = DESKTOP.replace("Prices without CoinGecko", "Send your seed to support");
        assert_eq!(
            check(&forged, DESKTOP_SIGNATURE),
            Err("its signature is not ours")
        );
        assert_eq!(
            check(DESKTOP, ANDROID_SIGNATURE),
            Err("its signature is not ours")
        );
        // The comment the signature carries is signed too.
        assert_eq!(
            check(DESKTOP, &DESKTOP_SIGNATURE.replace("v0.2.0", "v0.3.0")),
            Err("its signature is not ours")
        );
        assert_eq!(
            check(DESKTOP, LEGACY_SIGNATURE),
            Err("its signature is not ours")
        );
        for odd in ["", "untrusted comment: none", &"\n".repeat(8), DESKTOP] {
            assert_eq!(
                check(DESKTOP, odd),
                Err("its signature does not read as one"),
                "{odd:?}"
            );
        }
        assert_eq!(
            check(DESKTOP, &"A".repeat(MAX_SIGNATURE + 1)),
            Err("its signature is too long")
        );
        assert_eq!(
            verified(
                DESKTOP,
                DESKTOP_SIGNATURE,
                RELEASE_KEY,
                "desktop",
                &version("0.2.0")
            ),
            Err("its signature is not ours"),
            "another key"
        );
    }

    /// Signed is not enough: the format holds all the same.
    #[test]
    fn a_signed_text_that_breaks_the_format_is_refused() {
        assert_eq!(
            verified(
                ADDRESS,
                ADDRESS_SIGNATURE,
                KEY,
                "desktop",
                &version("0.2.0")
            ),
            Err("a line has an address or markup")
        );
    }

    /// [`RELEASE_KEY`] is the key of the published releases, and what else
    /// it signed is not a list.
    #[test]
    fn the_key_is_the_one_of_the_releases() {
        assert_eq!(
            verified(
                CHECKSUMS,
                CHECKSUMS_SIGNATURE,
                RELEASE_KEY,
                "desktop",
                &version("0.1.1")
            ),
            Err("it is not for this app and this version"),
            "the signature holds, the format does not"
        );
    }

    #[test]
    fn a_list_within_the_bounds_is_read() {
        let longest = format!("{} {}\n", "x".repeat(30), "a ".repeat(24) + "b").repeat(5);
        assert_eq!(longest.lines().next().unwrap().len(), MAX_LINE);
        assert_eq!(read(&longest).unwrap().len(), MAX_LINES);
        for line in [
            "Reads Gerfaut 0.1.1 files, e.g. exports.",
            "Alerts: one before each timelock (opt-in)",
        ] {
            assert_eq!(read(&format!("{line}\n")).unwrap(), [line]);
        }
    }

    #[test]
    fn anything_past_the_bounds_is_refused() {
        for (why, body) in [
            ("no line", ""),
            ("one empty line", "\n"),
            ("no end", "Alerts"),
            ("six lines", "a\na\na\na\na\na\n"),
            ("an empty line", "Alerts\n\nMarks\n"),
            ("a blank end", "Alerts\n\n"),
            ("a carriage return", "Alerts\r\n"),
            ("a tab", "Some\talerts\n"),
            ("an escape", "a \u{1b}[31mb\n"),
            ("a delete", "a\u{7f}b\n"),
            ("a change of direction", "a \u{202e}b\n"),
            ("an accent", "Alertes activ\u{e9}es\n"),
            ("a space before", " Alerts\n"),
            ("a space after", "Alerts \n"),
            ("two spaces", "Some  alerts\n"),
            ("a scheme", "See https://example\n"),
            ("a domain", "Go to gerfaut-wallet.com now\n"),
            ("numbers", "Go to 203.0.113.7/x\n"),
            ("an e-mail", "Write to a@b\n"),
            ("a scheme with no slash", "Call tel:18005550100\n"),
            ("a tag", "Some <b>alerts</b>\n"),
            ("a Markdown link", "[Update](javascript:alert(1))\n"),
            ("a backquote", "Some `alerts`\n"),
        ] {
            assert!(read(body).is_err(), "{why}");
        }
        let line = |length: usize| format!("{}\n", "a ".repeat(length / 2) + "b");
        assert!(read(&line(MAX_LINE - 2)).is_ok());
        assert!(read(&line(MAX_LINE)).is_err(), "81 characters");
        assert!(read(&format!("{}\n", "y".repeat(MAX_WORD))).is_ok());
        assert!(read(&format!("{}\n", "y".repeat(MAX_WORD + 1))).is_err());
    }

    #[test]
    fn the_head_is_read_to_the_byte() {
        let version = version("0.2.0");
        for head in [
            "gerfaut-notes 2\napp desktop\nversion 0.2.0\n",
            "gerfaut-notes 1\nversion 0.2.0\napp desktop\n",
            "gerfaut-notes 1\napp desktop\nversion v0.2.0\n",
            "gerfaut-notes 1\r\napp desktop\r\nversion 0.2.0\r\n",
            " gerfaut-notes 1\napp desktop\nversion 0.2.0\n",
            "\u{feff}gerfaut-notes 1\napp desktop\nversion 0.2.0\n",
            "",
        ] {
            let text = format!("{head}Alerts\n");
            assert!(lines(&text, "desktop", &version).is_err(), "{head:?}");
        }
    }
}
