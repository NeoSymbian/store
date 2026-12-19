// SPDX-License-Identifier: Apache-2.0
//! storeget-ipc 1.2: how NEOSTORE.EXE (0xE0009001) talks to STOREGET.EXE (0xE0009004), the `std` helper that does the
//! store's HTTPS (docs apps/store.md NS14, "ST7 contracts"; 1.1 adds POST for ratings, ST8; 1.2 POST_REPLY for app
//! reports, ST21). STOREGET answers only NEOSTORE's SID, GETs only URLs under [`ORIGIN`] and POSTs only to
//! [`allowed_post`]'s.
#![no_std]

/// The server's name (`RSessionBase::CreateSession`).
pub const NAME: &str = "NeoStoreGet";
/// Major, minor, build: a client with another major is refused.
pub const VERSION: (u8, u8, u16) = (1, 2, 0);
/// STOREGET's SID.
pub const SID: u32 = 0xE000_9004;
/// The only client STOREGET serves: NEOSTORE.
pub const CLIENT_SID: u32 = 0xE000_9001;
/// Every URL must start with this.
pub const ORIGIN: &str = "https://store.neosymbian.org/";
/// Where downloads land (STOREGET's private folder; NEOINST reads it with AllFiles).
pub const DL_DIR: &str = "C:\\private\\e0009004\\dl\\";

/// The opcodes (`RMessage2::Function`).
pub mod op {
    /// 0: URL (desc8). 1: out body (desc8). 2: out headers (desc8): `x-neo-sig: …`, `etag: …` and (1.1) `date: …`
    /// lines, lower-case names. Completes with the body length; with `KErrOverflow` (-9) when slot 1 is too small, and then slot 2's
    /// first line is `need: N` (STOREGET keeps that one body, so the retry with a bigger buffer costs no traffic); an
    /// HTTP status other than 200 completes with [`super::http_error`].
    pub const GET: i32 = 1;
    /// 0: URL (`…/dl/{sha256}`). 1: the expected sha256, 64 hex digits (desc8). Completes with a job id (> 0). The
    /// file grows as `DL_DIR<sha256>.part` (resumed with Range after a reboot or a cancel) and is renamed
    /// `DL_DIR<sha256>.pkg` once its sha256 matches.
    pub const DOWNLOAD: i32 = 2;
    /// 0: job id. 1: out (desc8): `done=N\ntotal=N\npath=…\n` (`path` once finished). Async: completes on the next
    /// change (at most every 250 ms) with 0 while running, [`super::FINISHED`] once the file is in place, or the
    /// job's error (< 0).
    pub const WATCH: i32 = 3;
    /// 0: job id. Stops the job; the `.part` stays for a later resume.
    pub const CANCEL: i32 = 4;
    /// (1.1) 0: URL, one [`super::allowed_post`] takes. 1: the JSON body (desc8, at most [`super::MAX_POST`] bytes).
    /// Completes with 0 for a 2xx reply, else [`super::http_error`] or a network error.
    pub const POST: i32 = 5;
    /// (1.2) POST with the reply's body: 0 and 1 as [`POST`]. 2: out reply (desc8). Completes with the reply's
    /// length for a 2xx reply; with `KErrOverflow` (-9) when it is longer than slot 2 or [`super::MAX_REPLY`]; else
    /// as [`POST`].
    pub const POST_REPLY: i32 = 6;
}

/// The largest POST body (the server's own limit is 8 KiB).
pub const MAX_POST: usize = 8 * 1024;
/// The largest reply [`op::POST_REPLY`] hands back.
pub const MAX_REPLY: usize = 4 * 1024;

/// Is `url` one STOREGET will POST to? Only an app's rating or (1.2) a report on it: `ORIGIN`
/// `v1/apps/<id>/rating` or `v1/apps/<id>/reports`, with the id in the server's listing-id alphabet.
#[must_use]
pub fn allowed_post(url: &str) -> bool {
    let Some(rest) = url.strip_prefix(ORIGIN) else {
        return false;
    };
    match rest.strip_prefix("v1/apps/").and_then(|r| {
        r.strip_suffix("/rating")
            .or_else(|| r.strip_suffix("/reports"))
    }) {
        Some(id) => {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }
        None => false,
    }
}

/// WATCH's completion once the download is complete and verified.
pub const FINISHED: i32 = 1;
/// A sha256 mismatch after the whole file arrived (the `.part` is deleted).
pub const KERR_CORRUPT: i32 = -20;

/// The completion code for an HTTP status other than 200 (`-1000 - status`, e.g. 404 → -1404).
#[must_use]
pub const fn http_error(status: u16) -> i32 {
    -1000 - status as i32
}

/// The HTTP status in a completion code from [`http_error`], if it is one.
#[must_use]
pub const fn http_status(code: i32) -> Option<u16> {
    if code <= -1100 && code > -1600 {
        Some((-1000 - code) as u16)
    } else {
        None
    }
}

/// Is `url` one STOREGET will fetch?
#[must_use]
pub fn allowed(url: &str) -> bool {
    url.starts_with(ORIGIN)
        && !url.contains("..")
        && !url.bytes().any(|b| b <= b' ' || b == b'@' || b == b'\\')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_codes_round_trip() {
        assert_eq!(http_error(404), -1404);
        assert_eq!(http_status(-1404), Some(404));
        assert_eq!(http_status(-9), None);
    }

    #[test]
    fn only_the_store() {
        assert!(allowed("https://store.neosymbian.org/v1/index"));
        assert!(!allowed("http://store.neosymbian.org/v1/index"));
        assert!(!allowed(
            "https://store.neosymbian.org.evil.example/v1/index"
        ));
        assert!(!allowed("https://store.neosymbian.org/../x"));
        assert!(!allowed("https://store.neosymbian.org/a b"));
    }

    #[test]
    fn posts_only_ratings_and_reports() {
        assert!(allowed_post(
            "https://store.neosymbian.org/v1/apps/neodebug/rating"
        ));
        assert!(allowed_post(
            "https://store.neosymbian.org/v1/apps/neodebug/reports"
        ));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps/neodebug/report"
        ));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps/../reports"
        ));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps/a/b/reports"
        ));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps/neodebug/reviews/ab/report"
        ));
        assert!(!allowed_post("https://store.neosymbian.org/v1/updates"));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps/../rating"
        ));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps/a/b/rating"
        ));
        assert!(!allowed_post(
            "https://store.neosymbian.org/v1/apps//rating"
        ));
        assert!(!allowed_post(
            "http://store.neosymbian.org/v1/apps/neodebug/rating"
        ));
    }
}
