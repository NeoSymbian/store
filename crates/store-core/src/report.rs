// SPDX-License-Identifier: Apache-2.0
//! Reports on an app (docs apps/store-classic.md NS23, ST21): the kinds, the body of `POST /v1/apps/{id}/reports`
//! signed with the ratings' device key (server `catalog.AppReportMessage`; the same `ts` rules as a rating), and the
//! reply's tracker and status link.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::json;
use crate::rating::{DeviceKey, base64};

/// The signed message's domain (server `catalog.AppReportDomain`, without its NUL).
pub const DOMAIN: &str = "neostore-app-report-v1";
/// The text's limit on the phone, in characters: the server takes 5000 bytes ([`MAX_TEXT_BYTES`]), and the body
/// must fit STOREGET's 8 KiB.
pub const MAX_TEXT: usize = 2000;
/// The server's limit (`db.MaxReportText`).
pub const MAX_TEXT_BYTES: usize = 5000;
/// STOREGET's POST limit (storeget-ipc `MAX_POST`).
const MAX_BODY: usize = 8 * 1024;

/// The kinds in the sheet's order (server `db.ReportKinds`) with their names; the first needs an email address.
pub const KINDS: [(&str, &str); 4] = [
    ("rights", "Rights or removal request"),
    ("broken", "Doesn't work on my phone"),
    ("info", "Wrong information"),
    ("harmful", "Harmful"),
];

/// One report as the device signs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppReport {
    pub app: String,
    /// One of [`KINDS`]' keys.
    pub kind: String,
    pub text: String,
    /// `""` = none (a rights request needs one).
    pub email: String,
    /// Unix seconds ([`crate::rating::next_ts`]).
    pub ts: i64,
}

impl AppReport {
    /// The bytes the device signs: `DOMAIN 0 app 0 kind 0 email 0 ts 0 text`.
    pub fn message(&self) -> Vec<u8> {
        format!(
            "{DOMAIN}\0{}\0{}\0{}\0{}\0{}",
            self.app, self.kind, self.email, self.ts, self.text
        )
        .into_bytes()
    }

    /// What the server would refuse (with 400), checked before signing: the reason to show.
    pub fn check(&self) -> Result<(), &'static str> {
        let text = self.text.chars().count();
        if self.app.is_empty() || !KINDS.iter().any(|(k, _)| *k == self.kind) {
            Err("Pick what is wrong.")
        } else if self.text.trim().is_empty() {
            Err("Tell us what is wrong.")
        } else if text > MAX_TEXT
            || self.text.len() > MAX_TEXT_BYTES
            || self.text.contains('\0')
            || json::quote(&self.text).len() + json::quote(&self.email).len() > MAX_BODY - 512
        {
            Err("Keep the report under 2000 characters.")
        } else if self.kind == "rights" && self.email.is_empty() {
            Err("A rights request needs your email address, so we can reply.")
        } else if !self.email.is_empty() && !email_ok(&self.email) {
            Err("The email address doesn't look right.")
        } else {
            Ok(())
        }
    }
}

/// An email address the server takes (`db.ValidEmail`: one bare `local@domain`, a dot in the domain, at most 254
/// bytes).
///
/// shortcut: ASCII dot-atoms only, where Go's parser also takes quoted and UTF-8 local parts; widen if people need them
pub fn email_ok(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let atom = |part: &str, ok: fn(u8) -> bool| {
        !part.is_empty()
            && part.split('.').all(|w| !w.is_empty())
            && part.bytes().all(|b| b == b'.' || ok(b))
    };
    s.len() <= 254
        && atom(local, |b| {
            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
        })
        && atom(domain, |b| b.is_ascii_alphanumeric() || b == b'-')
        && domain.contains('.')
}

/// The JSON body of `POST /v1/apps/{id}/reports`.
pub fn report_body(key: &DeviceKey, r: &AppReport) -> String {
    format!(
        "{{\"kind\":{},\"text\":{},\"email\":{},\"ts\":{},\"pubkey\":\"{}\",\"sig\":\"{}\"}}",
        json::quote(&r.kind),
        json::quote(&r.text),
        json::quote(&r.email),
        r.ts,
        base64(&key.public()),
        key.sign(&r.message()),
    )
}

/// The server's 201: the report's tracker (`NSR-ABC123`) and its status page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filed {
    pub tracker: String,
    pub status_url: String,
}

pub fn parse_reply(body: &[u8]) -> Option<Filed> {
    let v = json::parse(body)?;
    let tracker = v.str("tracker").filter(|t| t.starts_with("NSR-"))?;
    let url = v.str("status_url").filter(|u| u.starts_with("https://"))?;
    Some(Filed {
        tracker: tracker.into(),
        status_url: url.into(),
    })
}

/// A failed report's message (the server's 429, 404 and 400, else the store's usual error text).
pub fn post_error(code: i32) -> String {
    match code {
        -1429 => "Too many reports from this phone. Try again in an hour.".into(),
        -1404 => "This app isn't in the store any more.".into(),
        -1400 => "The store refused the report. Check the phone's date and time.".into(),
        _ => crate::text::error(code).replace(" Nothing was changed on the phone.", ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AppReport {
        AppReport {
            app: "neodebug".into(),
            kind: "rights".into(),
            text: "I wrote this app.\nPlease take it \"down\".".into(),
            email: "author@example.org".into(),
            ts: 1_797_430_800,
        }
    }

    fn key() -> DeviceKey {
        DeviceKey::from_seed(&[7; 32]).unwrap()
    }

    #[test]
    fn message_bytes() {
        let r = AppReport {
            app: "a".into(),
            kind: "info".into(),
            text: "t".into(),
            email: "".into(),
            ts: 9,
        };
        assert_eq!(r.message(), b"neostore-app-report-v1\0a\0info\0\x009\0t");
    }

    #[test]
    fn checks_like_the_server() {
        assert_eq!(sample().check(), Ok(()));
        let with = |f: fn(&mut AppReport)| {
            let mut r = sample();
            f(&mut r);
            r.check()
        };
        assert!(with(|r| r.email.clear()).is_err()); // rights needs an email
        assert_eq!(
            with(|r| {
                r.kind = "broken".into();
                r.email.clear();
            }),
            Ok(())
        );
        assert!(with(|r| r.kind = "spam".into()).is_err());
        assert!(with(|r| r.text = " \n".into()).is_err());
        assert!(with(|r| r.text = "x".repeat(MAX_TEXT + 1)).is_err());
        assert_eq!(with(|r| r.text = "ա".repeat(MAX_TEXT)), Ok(())); // 4000 bytes
        assert!(with(|r| r.text = "中".repeat(MAX_TEXT)).is_err()); // 6000 bytes
        assert!(with(|r| r.text = "\u{1}".repeat(MAX_TEXT)).is_err()); // 12000 bytes as JSON
        assert!(with(|r| r.text = "a\0b".into()).is_err());
        assert!(with(|r| r.email = "nope".into()).is_err());
    }

    #[test]
    fn emails() {
        for ok in [
            "a@b.co",
            "first.last+tag@mail.example.am",
            "x_y@sub-1.example.org",
        ] {
            assert!(email_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "a@b",
            "@b.co",
            "a@",
            "a b@c.org",
            "a@b@c.org",
            ".a@b.org",
            "a..b@c.org",
            "a@b..org",
            "a@.org",
            "<a@b.org>",
            "Name <a@b.org>",
        ] {
            assert!(!email_ok(bad), "{bad}");
        }
        assert!(!email_ok(&format!("{}@b.org", "a".repeat(250))));
    }

    #[test]
    fn signs_what_it_says() {
        let k = key();
        let body = report_body(&k, &sample());
        let v = json::parse(body.as_bytes()).unwrap();
        let pk = crate::base64(v.str("pubkey").unwrap()).unwrap();
        let sig = crate::base64(v.str("sig").unwrap()).unwrap();
        let pk = ed25519_compact::PublicKey::from_slice(&pk).unwrap();
        let sig = ed25519_compact::Signature::from_slice(&sig).unwrap();
        pk.verify(sample().message(), &sig).unwrap();
        assert_eq!(
            (v.text("kind"), v.text("text"), v.text("email")),
            (sample().kind, sample().text, sample().email)
        );
        assert_eq!(v.u64("ts"), Some(1_797_430_800));
    }

    /// The vector the server's Go test checks (`server/internal/api/phone_test.go`, `TestRustReportVector`): if
    /// this test fails, regenerate the file and run the Go test.
    #[test]
    fn vector_file_matches() {
        let want = format!(
            "{{\"app\":\"neodebug\",\"body\":{}}}\n",
            report_body(&key(), &sample())
        );
        let got = include_str!("../tests/data/report-vector.json");
        assert_eq!(got, want, "regenerate tests/data/report-vector.json");
    }

    #[test]
    fn replies() {
        let f = parse_reply(
            br#"{"tracker":"NSR-AB12CD","status_url":"https://store.neosymbian.org/r/NSR-AB12CD?t=x%2By"}"#,
        )
        .unwrap();
        assert_eq!(f.tracker, "NSR-AB12CD");
        assert!(f.status_url.ends_with("?t=x%2By"));
        assert_eq!(
            parse_reply(br#"{"tracker":"X","status_url":"https://a"}"#),
            None
        );
        assert_eq!(parse_reply(br#"{"tracker":"NSR-A"}"#), None);
        assert_eq!(parse_reply(b"junk"), None);
        assert!(post_error(-1429).starts_with("Too many reports"));
        assert!(post_error(-36).starts_with("The connection failed"));
        assert!(!post_error(-36).contains("Nothing was changed"));
    }
}
