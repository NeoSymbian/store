// SPDX-License-Identifier: GPL-3.0-only
//! Ratings and reviews (docs apps/store.md ST8, NS03, NS20): the device key, the Rate sheet, the Reviews page and
//! "Your review". A rating is signed here and sent through STOREGET's POST (storeget-ipc 1.1); it goes into
//! `ratings.txt` once the server took it, because a stars-only rating never shows in the server's review list.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use e32::dprintln;
use e32::fs::Fs;
use neoapp::{App, Query};
use slint::ComponentHandle;
use store_core::rating::{self, DeviceKey, MyRatings, Rating, Review};
use store_ui::view::{self, model};
use store_ui::{Store, StoreApp};

use crate::work::{Got, Job, Tag};
use crate::{Asked, State, page};

/// The device key's 32-byte seed (NS03).
const KEY: &str = "C:\\private\\e0009001\\device.key";
const KEY_NEW: &str = "C:\\private\\e0009001\\device.key.new";
/// What this phone rated ([`MyRatings`]).
const MINE: &str = "C:\\private\\e0009001\\ratings.txt";

#[derive(Default)]
pub struct Ratings {
    /// Also signs app reports ([`crate::report`]).
    pub(crate) key: Option<DeviceKey>,
    mine: MyRatings,
    /// The server's clock minus the phone's, in seconds (from the last reply's `Date`).
    pub(crate) skew: i64,
    /// The Reviews page: what the server sent, the next page's cursor, and the path last asked for (an older
    /// answer, after a sort change, is dropped).
    reviews: Vec<Review>,
    next: String,
    asked: String,
    /// The rating being posted.
    posting: Option<Rating>,
}

impl Ratings {
    /// The stored key and ratings; the key is made on the first run (NS03).
    pub fn load(fs: &Fs) -> Self {
        let key = crate::read(fs, KEY)
            .and_then(|seed| DeviceKey::from_seed(&seed))
            .or_else(|| make_key(fs));
        let mine = crate::read(fs, MINE)
            .map(|b| MyRatings::parse(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        Self {
            key,
            mine,
            ..Self::default()
        }
    }
}

/// A new key from the kernel's secure RNG, written whole (a new file, then replacing the old one). `None` when the
/// RNG or the disk fails: then there are no ratings, never a weak key.
fn make_key(fs: &Fs) -> Option<DeviceKey> {
    let mut seed = [0u8; 32];
    let r = e32::sys::math_secure_random(&mut seed);
    if r < 0 {
        dprintln!("store: no secure random ({})", r);
        return None;
    }
    let key = DeviceKey::from_seed(&seed)?;
    if let Err(e) = crate::write(fs, KEY_NEW, &seed).and_then(|()| fs.replace_file(KEY_NEW, KEY)) {
        dprintln!("store: device key not saved ({})", e);
        let _ = fs.delete(KEY_NEW);
        return None;
    }
    Some(key)
}

fn now(st: &State) -> i64 {
    e32::time::utc_now().0 + st.ratings.skew
}

/// Any reply's `Date`: ratings are signed with the server's clock (it takes a `ts` within 10 minutes of its own).
pub fn clock(st: &mut State, g: &Got) {
    if let Some(t) = rating::parse_http_date(&g.date) {
        st.ratings.skew = t - e32::time::utc_now().0;
    }
}

/// The version a rating names: the installed one, if the server takes its form.
fn rated_version(st: &State) -> Option<String> {
    let a = &st.detail.app;
    if a.id.is_empty() || a.id.starts_with("uid:") {
        return None; // not in the catalogue
    }
    let p = crate::installed_of(st, a)?;
    rating::version_ok(&p.version).then(|| p.version.clone())
}

/// The rating parts of the app page and the Reviews page, and Settings' key line.
pub fn fill(ui: &StoreApp, st: &State) {
    let s = ui.global::<Store>();
    let r = &st.ratings;
    let now = now(st);
    let hex = r.key.as_ref().map(DeviceKey::hex).unwrap_or_default();
    s.set_device_key(
        r.key
            .as_ref()
            .map(DeviceKey::fingerprint)
            .unwrap_or_default()
            .into(),
    );
    let d = &st.detail;
    s.set_top_reviews(model(
        d.top_reviews
            .iter()
            .filter(|x| x.key != hex)
            .map(|x| view::review_item(x, now))
            .collect(),
    ));
    let can = r.key.is_some() && rated_version(st).is_some();
    s.set_can_rate(can);
    match r.mine.get(&d.app.id) {
        Some(m) => {
            let short = m.key.get(..4).unwrap_or("").to_uppercase();
            s.set_mine(view::mine_item(&m.rating, &short, now));
            s.set_mine_editable(can && m.key == hex);
            s.set_rated(true);
        }
        None => s.set_rated(false),
    }
    s.set_reviews(model(
        r.reviews
            .iter()
            .filter(|x| x.key != hex)
            .map(|x| view::review_item(x, now))
            .collect(),
    ));
    s.set_reviews_more(!r.next.is_empty());
}

/// "See all": the Reviews page, newest first.
pub fn open(ui: &StoreApp, st: &mut State) {
    ui.global::<Store>().set_review_sort(0);
    fetch(ui, st, false);
    crate::go(ui, st, page::REVIEWS);
}

/// The first page in the chosen sort (`more`: the next page, added).
pub fn fetch(ui: &StoreApp, st: &mut State, more: bool) {
    let s = ui.global::<Store>();
    let id = st.detail.app.id.clone();
    if id.is_empty() || id.starts_with("uid:") {
        return;
    }
    if !more {
        st.ratings.reviews.clear();
        st.ratings.next.clear();
    } else if st.ratings.next.is_empty() {
        return;
    }
    let path = rating::reviews_path(
        &id,
        s.get_review_sort().max(0) as usize,
        if more { &st.ratings.next } else { "" },
    );
    st.ratings.asked = path.clone();
    st.fetch.post(Job::Get {
        path: path.clone(),
        tag: Tag::Reviews(path),
    });
    s.set_reviews_loading(true);
    fill(ui, st);
}

/// A page of reviews arrived (or failed).
pub fn got(ui: &StoreApp, st: &mut State, path: String, r: Result<Got, i32>) {
    if path != st.ratings.asked {
        return;
    }
    ui.global::<Store>().set_reviews_loading(false);
    match r.as_ref().ok().and_then(|g| rating::parse_reviews(&g.body)) {
        Some((list, next)) => {
            if !path.contains("&cursor=") {
                st.ratings.reviews.clear();
            }
            st.ratings.reviews.extend(list);
            st.ratings.next = next;
        }
        None => dprintln!("store: no reviews ({:?})", r.as_ref().err()),
    }
    fill(ui, st);
}

/// A star on "Rate this app" (1..5), or Edit on "Your review" (0: its stars and text again).
pub fn sheet(ui: &StoreApp, st: &State, stars: i32) {
    if st.ratings.key.is_none() || rated_version(st).is_none() {
        return;
    }
    let s = ui.global::<Store>();
    let mine = st.ratings.mine.get(&st.detail.app.id);
    let had = mine.map(|m| i32::from(m.rating.stars)).unwrap_or(0);
    s.set_rate_stars(if stars > 0 { stars } else { had });
    s.set_rate_text(mine.map(|m| m.rating.text.as_str()).unwrap_or("").into());
    s.set_rate_open(true);
}

/// Post: sign the sheet's rating and send it.
pub fn post(app: &App, ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    if st.ratings.posting.is_some() {
        return;
    }
    let (Some(key), Some(version)) = (st.ratings.key.as_ref(), rated_version(st)) else {
        return;
    };
    let id = st.detail.app.id.clone();
    let last = st.ratings.mine.get(&id).map(|m| m.rating.ts);
    let r = Rating {
        app: id.clone(),
        stars: s.get_rate_stars().clamp(0, 5) as u8,
        version,
        ts: rating::next_ts(e32::time::utc_now().0, st.ratings.skew, last),
        text: s.get_rate_text().trim().into(),
    };
    if !r.valid() {
        crate::note(
            app,
            "Pick the stars, and keep the review under 500 characters.",
            "",
        );
        return;
    }
    st.fetch.post(Job::Post {
        path: format!("v1/apps/{id}/rating"),
        body: key.rating_body(&r),
    });
    st.ratings.posting = Some(r);
    s.set_posting(true);
}

/// The server's answer to a post: kept and shown, or the sheet stays open with the reason.
pub fn posted(app: &App, ui: &StoreApp, st: &mut State, r: Result<(), i32>) {
    let s = ui.global::<Store>();
    s.set_posting(false);
    let Some(rating) = st.ratings.posting.take() else {
        return;
    };
    if let Err(e) = r {
        dprintln!("store: rating not posted ({})", e);
        crate::note(app, &rating::post_error(e), "");
        return;
    }
    let id = rating.app.clone();
    let hex = st
        .ratings
        .key
        .as_ref()
        .map(DeviceKey::hex)
        .unwrap_or_default();
    st.ratings.mine.put(rating, hex);
    if let Err(e) = crate::write(&st.fs, MINE, st.ratings.mine.to_text().as_bytes()) {
        dprintln!("store: ratings not saved ({})", e);
    }
    s.set_rate_open(false);
    crate::note(app, "Rating posted", "");
    // the new histogram and reviews
    st.fetch.post(Job::Get {
        path: format!("v1/apps/{id}"),
        tag: Tag::Detail(id),
    });
    if s.get_page() == page::REVIEWS {
        fetch(ui, st, false);
    }
    fill(ui, st);
}

/// Settings' Reset device key: asks first.
pub fn ask_reset(app: &App, st: &mut State) {
    let _ = app.query(&Query {
        text: "Reset the device key?\nYour old ratings stay but can't be edited.".into(),
        buttons: alloc::vec!["Reset".into(), "Cancel".into()],
        destructive: true,
    });
    st.asked = Asked::ResetKey;
}

pub fn reset(app: &App, ui: &StoreApp, st: &mut State) {
    match make_key(&st.fs) {
        Some(k) => st.ratings.key = Some(k),
        None => crate::note(app, "Couldn't make a new key. The old one stays.", ""),
    }
    fill(ui, st);
}
