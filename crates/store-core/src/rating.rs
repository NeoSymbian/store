// SPDX-License-Identifier: Apache-2.0
//! Ratings and reviews (docs apps/store.md ST8, NS03, NS20): the device key, the signed rating the server's
//! `POST /v1/apps/{id}/rating` takes (server README "Ratings", `catalog.RatingMessage`), the reviews it serves, and
//! the phone's own record of what it rated (a stars-only rating never shows in the server's review list).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::json::{self, Value};

/// The signed message's domain (server `catalog.RatingDomain`, without its NUL).
pub const DOMAIN: &str = "neostore-rating-v1";
/// The review text's limit on the phone, in characters (the board; the server takes 2000 bytes, and 500 characters
/// are at most 2000 bytes of UTF-8).
pub const MAX_TEXT: usize = 500;

/// One rating as the device signs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rating {
    pub app: String,
    pub stars: u8,
    pub version: String,
    /// Unix seconds.
    pub ts: i64,
    pub text: String,
}

impl Rating {
    /// The bytes the device signs: `DOMAIN 0 app 0 stars 0 version 0 ts 0 text`.
    pub fn message(&self) -> Vec<u8> {
        format!(
            "{DOMAIN}\0{}\0{}\0{}\0{}\0{}",
            self.app, self.stars, self.version, self.ts, self.text
        )
        .into_bytes()
    }

    /// What the server would refuse (with 400), checked before signing.
    pub fn valid(&self) -> bool {
        (1..=5).contains(&self.stars)
            && version_ok(&self.version)
            && self.text.chars().count() <= MAX_TEXT
            && !self.text.contains('\0')
            && !self.app.is_empty()
    }
}

/// The server's `versionPattern`: one to three dot-separated numbers of 1–5 digits.
pub fn version_ok(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() <= 3
        && parts
            .iter()
            .all(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The phone's Ed25519 key (NS03), kept as its 32-byte seed in `C:\private\e0009001\device.key`.
pub struct DeviceKey(ed25519_compact::KeyPair);

impl DeviceKey {
    /// From the stored seed; `None` for anything but 32 bytes or an all-zero seed (a failed RNG, never a key).
    pub fn from_seed(seed: &[u8]) -> Option<Self> {
        let seed: [u8; 32] = seed.try_into().ok()?;
        if seed.iter().all(|b| *b == 0) {
            return None;
        }
        Some(Self(ed25519_compact::KeyPair::from_seed(
            ed25519_compact::Seed::new(seed),
        )))
    }

    pub fn public(&self) -> [u8; 32] {
        *self.0.pk
    }

    /// The public key in lower-case hex, as the reviews' `key` field.
    pub fn hex(&self) -> String {
        crate::hex(&self.public())
    }

    /// The name reviews show: `Device 9C41` (server `ratings.go`: the key's first four hex digits, upper-case).
    pub fn short(&self) -> String {
        self.hex()[..4].to_uppercase()
    }

    /// Settings' line: `9C41…E07B`.
    pub fn fingerprint(&self) -> String {
        let h = self.hex().to_uppercase();
        format!("{}…{}", &h[..4], &h[60..])
    }

    /// `msg`'s Ed25519 signature, in base64.
    pub(crate) fn sign(&self, msg: &[u8]) -> String {
        base64(self.0.sk.sign(msg, None).as_ref())
    }

    /// The JSON body of `POST /v1/apps/{id}/rating`.
    pub fn rating_body(&self, r: &Rating) -> String {
        format!(
            "{{\"stars\":{},\"text\":{},\"version\":{},\"ts\":{},\"pubkey\":\"{}\",\"sig\":\"{}\"}}",
            r.stars,
            json::quote(&r.text),
            json::quote(&r.version),
            r.ts,
            base64(&self.public()),
            self.sign(&r.message()),
        )
    }
}

/// Standard base64 with padding (what Go's `base64.StdEncoding` reads).
pub fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                ABC[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// A `ts` the server takes: the phone's clock corrected by the server's (`skew` = server − phone, from the index
/// reply's `Date`), and always after the last one this device sent for the app (an equal or older `ts` is a replay).
pub fn next_ts(now: i64, skew: i64, last: Option<i64>) -> i64 {
    let t = now + skew;
    match last {
        Some(l) if l >= t => l + 1,
        _ => t,
    }
}

/// A failed post's message (the server's 409, 429 and 400, else the store's usual error text).
pub fn post_error(code: i32) -> String {
    match code {
        -1409 => "A newer rating from this phone is already there. Try again in a moment.".into(),
        -1429 => "Too many ratings from this phone. Try again in a minute.".into(),
        -1400 => "The store refused the rating. Check the phone's date and time.".into(),
        _ => crate::text::error(code).replace(" Nothing was changed on the phone.", ""),
    }
}

/// One review (server `catalog.Review`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Review {
    /// `9C41`.
    pub device: String,
    /// The device key, 64 lower-case hex digits.
    pub key: String,
    pub stars: u8,
    pub text: String,
    pub version: String,
    /// Unix seconds (from RFC 3339), 0 if unreadable.
    pub updated: i64,
}

impl Review {
    pub fn from_json(v: &Value) -> Option<Self> {
        let stars = v.u64("stars").filter(|s| (1..=5).contains(s))? as u8;
        Some(Self {
            device: v.text("device"),
            key: v.text("key"),
            stars,
            text: v.text("text"),
            version: v.text("version"),
            updated: v.str("updated").and_then(parse_rfc3339).unwrap_or(0),
        })
    }
}

/// `GET /v1/apps/{id}/reviews`: the reviews and the next page's cursor (`""` on the last page).
pub fn parse_reviews(body: &[u8]) -> Option<(Vec<Review>, String)> {
    let v = json::parse(body)?;
    let reviews = v
        .arr("reviews")
        .iter()
        .filter_map(Review::from_json)
        .collect();
    Some((reviews, v.text("next")))
}

/// The reviews page's sorts, in chip order: Newest, Highest, Lowest (the server's `sort=`).
pub const SORTS: [&str; 3] = ["new", "high", "low"];

/// The reviews URL path (under the origin) for a page.
pub fn reviews_path(app: &str, sort: usize, cursor: &str) -> String {
    let mut p = format!(
        "v1/apps/{app}/reviews?sort={}",
        SORTS[sort.min(SORTS.len() - 1)]
    );
    if !cursor.is_empty() {
        p.push_str("&cursor=");
        // the cursor is the server's own base64url token; escape anything else
        for b in cursor.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                p.push(b as char);
            } else {
                p.push_str(&format!("%{b:02X}"));
            }
        }
    }
    p
}

/// What this phone rated, one JSON object per line in `C:\private\e0009001\ratings.txt`; `key` is the device key
/// (hex) it was signed with, so a rating made before a key reset shows but can't be edited.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mine {
    pub rating: Rating,
    pub key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MyRatings(pub Vec<Mine>);

impl MyRatings {
    /// Lines that don't parse are dropped (the file is only ever written whole, by [`Self::to_text`]).
    pub fn parse(text: &str) -> Self {
        Self(
            text.lines()
                .filter_map(|l| {
                    let v = json::parse(l.as_bytes())?;
                    Some(Mine {
                        rating: Rating {
                            app: v.str("app")?.into(),
                            stars: v.u64("stars").filter(|s| (1..=5).contains(s))? as u8,
                            version: v.text("version"),
                            ts: v.num("ts")? as i64,
                            text: v.text("text"),
                        },
                        key: v.text("key"),
                    })
                })
                .collect(),
        )
    }

    pub fn to_text(&self) -> String {
        let mut s = String::new();
        for m in &self.0 {
            let r = &m.rating;
            s.push_str(&format!(
                "{{\"app\":{},\"stars\":{},\"version\":{},\"ts\":{},\"key\":{},\"text\":{}}}\n",
                json::quote(&r.app),
                r.stars,
                json::quote(&r.version),
                r.ts,
                json::quote(&m.key),
                json::quote(&r.text)
            ));
        }
        s
    }

    pub fn get(&self, app: &str) -> Option<&Mine> {
        self.0.iter().find(|m| m.rating.app == app)
    }

    /// Records a posted rating (replacing the app's earlier one).
    pub fn put(&mut self, rating: Rating, key: String) {
        self.0.retain(|m| m.rating.app != rating.app);
        self.0.push(Mine { rating, key });
    }
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's `days_from_civil`).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn hms(t: &str) -> Option<i64> {
    let mut it = t.splitn(3, ':').map(|p| p.parse::<i64>().ok());
    let (h, m, s) = (it.next()??, it.next()??, it.next()??);
    ((0..24).contains(&h) && (0..60).contains(&m) && (0..61).contains(&s))
        .then_some(h * 3600 + m * 60 + s)
}

/// `2026-12-16T10:24:00.123Z` (the server writes UTC) to Unix seconds.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let s = s.get(..19)?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, dd) = (d.next()??, d.next()??, d.next()??);
    ((1..=12).contains(&m) && (1..=31).contains(&dd)).then_some(())?;
    Some(days(y, m, dd) * 86_400 + hms(time)?)
}

/// An HTTP `Date` (`Tue, 16 Dec 2026 10:24:00 GMT`) to Unix seconds.
pub fn parse_http_date(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let f: Vec<&str> = s.split_whitespace().collect();
    if f.len() != 6 || f[5] != "GMT" {
        return None;
    }
    let d: i64 = f[1].parse().ok().filter(|d| (1..=31).contains(d))?;
    let m = MONTHS.iter().position(|m| *m == f[2])? as i64 + 1;
    let y: i64 = f[3].parse().ok()?;
    Some(days(y, m, d) * 86_400 + hms(f[4])?)
}

/// A review's age on its row: `today`, `3 d`, `2 w`, `5 mo`, `1 y`.
pub fn age(then: i64, now: i64) -> String {
    let d = (now - then).max(0) / 86_400;
    match d {
        0 => String::from("today"),
        1..=6 => format!("{d} d"),
        7..=29 => format!("{} w", d / 7),
        30..=364 => format!("{} mo", d / 30),
        _ => format!("{} y", d / 365),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7; 32];

    fn sample() -> Rating {
        Rating {
            app: "neodebug".into(),
            stars: 4,
            version: "0.1.1".into(),
            ts: 1_797_430_800,
            text: "Runs great.\nSound \"works\" now.".into(),
        }
    }

    #[test]
    fn message_bytes() {
        let r = Rating {
            app: "a".into(),
            stars: 5,
            version: "1.2".into(),
            ts: 9,
            text: "t".into(),
        };
        assert_eq!(r.message(), b"neostore-rating-v1\0a\x005\x001.2\x009\0t");
    }

    #[test]
    fn checks_like_the_server() {
        assert!(sample().valid());
        let mut r = sample();
        r.stars = 6;
        assert!(!r.valid());
        r = sample();
        r.version = "v1".into();
        assert!(!r.valid());
        r = sample();
        r.text = "x".repeat(MAX_TEXT + 1);
        assert!(!r.valid());
        r.text = "ա".repeat(MAX_TEXT); // 1000 bytes, 500 characters
        assert!(r.valid());
        r.text = "a\0b".into();
        assert!(!r.valid());
        assert!(
            version_ok("1")
                && version_ok("1.58.0")
                && !version_ok("1.2.3.4")
                && !version_ok("1..2")
        );
    }

    #[test]
    fn key_signs_what_it_says() {
        assert!(DeviceKey::from_seed(&[0; 32]).is_none());
        assert!(DeviceKey::from_seed(&[1; 31]).is_none());
        let k = DeviceKey::from_seed(&SEED).unwrap();
        assert_eq!(k.hex().len(), 64);
        assert_eq!(k.short(), k.hex()[..4].to_uppercase());
        assert!(k.fingerprint().starts_with(&k.short()));
        let body = k.rating_body(&sample());
        let v = json::parse(body.as_bytes()).unwrap();
        let pk = crate::base64(v.str("pubkey").unwrap()).unwrap();
        let sig = crate::base64(v.str("sig").unwrap()).unwrap();
        let pk = ed25519_compact::PublicKey::from_slice(&pk).unwrap();
        let sig = ed25519_compact::Signature::from_slice(&sig).unwrap();
        pk.verify(sample().message(), &sig).unwrap();
        assert_eq!(v.text("text"), sample().text);
        assert_eq!(v.u64("ts"), Some(1_797_430_800));
    }

    /// The vector the server's Go test checks (`server/internal/api/phone_test.go`, `TestRustRatingVector`): if
    /// this test fails, regenerate the file and run the Go test.
    #[test]
    fn vector_file_matches() {
        let k = DeviceKey::from_seed(&SEED).unwrap();
        let want = format!(
            "{{\"app\":\"neodebug\",\"body\":{}}}\n",
            k.rating_body(&sample())
        );
        let got = include_str!("../tests/data/rating-vector.json");
        assert_eq!(got, want, "regenerate tests/data/rating-vector.json");
    }

    #[test]
    fn base64_round_trips() {
        for n in 0..10 {
            let b: Vec<u8> = (0..n).map(|i: u8| i.wrapping_mul(37)).collect();
            assert_eq!(crate::base64(&base64(&b)).unwrap(), b);
        }
        assert_eq!(base64(b"hi"), "aGk=");
    }

    #[test]
    fn ts_moves_forward() {
        assert_eq!(next_ts(100, 5, None), 105);
        assert_eq!(next_ts(100, 5, Some(200)), 201);
        assert_eq!(next_ts(100, 0, Some(99)), 100);
    }

    #[test]
    fn dates() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Wed, 16 Dec 2026 10:24:00 GMT"),
            Some(1_797_416_640)
        );
        assert_eq!(
            parse_rfc3339("2026-12-16T10:24:00.123456Z"),
            Some(1_797_416_640)
        );
        assert_eq!(parse_rfc3339("2026-12-16T10:24:00Z"), Some(1_797_416_640));
        assert_eq!(parse_http_date("16 Dec 2026"), None);
        assert_eq!(parse_rfc3339("2026-13-16T10:24:00Z"), None);
        assert_eq!(age(0, 3600), "today");
        assert_eq!(age(0, 2 * 86_400), "2 d");
        assert_eq!(age(0, 15 * 86_400), "2 w");
        assert_eq!(age(0, 400 * 86_400), "1 y");
    }

    #[test]
    fn reviews_parse() {
        let body = br#"{"reviews":[{"device":"9C41","key":"9c41aa","stars":4,"text":"ok","version":"1.2","updated":"2026-12-16T10:24:00Z"},{"stars":9}],"next":"abc"}"#;
        let (r, next) = parse_reviews(body).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(
            (r[0].device.as_str(), r[0].stars, r[0].updated),
            ("9C41", 4, 1_797_416_640)
        );
        assert_eq!(next, "abc");
        assert_eq!(reviews_path("x", 1, ""), "v1/apps/x/reviews?sort=high");
        assert_eq!(
            reviews_path("x", 0, "a+b"),
            "v1/apps/x/reviews?sort=new&cursor=a%2Bb"
        );
    }

    #[test]
    fn post_errors() {
        assert!(post_error(-1409).starts_with("A newer rating"));
        assert!(post_error(-36).starts_with("The connection failed"));
        assert!(!post_error(-36).contains("Nothing was changed"));
    }

    #[test]
    fn my_ratings_round_trip() {
        let mut m = MyRatings::default();
        m.put(sample(), "aa".into());
        let mut r2 = sample();
        r2.stars = 2;
        m.put(r2.clone(), "bb".into());
        assert_eq!(m.0.len(), 1);
        let back = MyRatings::parse(&m.to_text());
        assert_eq!(back, m);
        assert_eq!(back.get("neodebug").unwrap().rating, r2);
        assert_eq!(back.get("neodebug").unwrap().key, "bb");
        assert!(MyRatings::parse("junk\n{}\n").0.is_empty());
    }
}
