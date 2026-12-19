// SPDX-License-Identifier: GPL-3.0-only
//! Reports on an app (docs apps/store-classic.md NS23, ST21): ⋮ → Report opens the sheet; Send signs the report with
//! the ratings' device key and sends it through STOREGET's POST_REPLY (storeget-ipc 1.2); the reply's tracker and
//! status link show in the sent sheet, whose Copy link puts the link on the clipboard.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use e32::dprintln;
use neoapp::App;
use slint::ComponentHandle;
use store_core::rating;
use store_core::report::{self, AppReport, KINDS};
use store_ui::{Store, StoreApp};

use crate::State;
use crate::work::Job;

#[derive(Default)]
pub struct Reports {
    /// A report is on its way.
    sending: bool,
    /// The last report's status page, for Copy link.
    url: String,
}

/// Only an app in the catalogue can be reported, and only with a device key.
pub fn can(st: &State) -> bool {
    let id = &st.detail.app.id;
    st.ratings.key.is_some() && !id.is_empty() && !id.starts_with("uid:")
}

/// ⋮ → Report: an empty sheet (the email address of the last report stays).
pub fn sheet(ui: &StoreApp, st: &State) {
    if !can(st) {
        return;
    }
    let s = ui.global::<Store>();
    s.set_report_kind(-1);
    s.set_report_text("".into());
    s.set_report_open(true);
}

/// Send: sign the sheet's report and post it.
pub fn send(app: &App, ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    if st.reports.sending || !can(st) {
        return;
    }
    let Some((kind, _)) = usize::try_from(s.get_report_kind())
        .ok()
        .and_then(|k| KINDS.get(k))
    else {
        return;
    };
    let r = AppReport {
        app: st.detail.app.id.clone(),
        kind: (*kind).into(),
        text: s.get_report_text().trim().into(),
        email: s.get_report_email().trim().into(),
        // reports have no replay rule: the server's clock is enough
        ts: rating::next_ts(e32::time::utc_now().0, st.ratings.skew, None),
    };
    if let Err(why) = r.check() {
        crate::note(app, why, "");
        return;
    }
    let Some(key) = st.ratings.key.as_ref() else {
        return;
    };
    st.fetch.post(Job::Report {
        path: format!("v1/apps/{}/reports", r.app),
        body: report::report_body(key, &r),
    });
    st.reports.sending = true;
    s.set_posting(true);
}

/// The server's answer: the sent sheet, or the reason (the Report sheet stays open).
pub fn reported(app: &App, ui: &StoreApp, st: &mut State, r: Result<Vec<u8>, i32>) {
    let s = ui.global::<Store>();
    s.set_posting(false);
    if !core::mem::take(&mut st.reports.sending) {
        return;
    }
    match r.map(|body| report::parse_reply(&body)) {
        Ok(Some(f)) => {
            s.set_report_open(false);
            s.set_report_text("".into());
            s.set_report_tracker(f.tracker.as_str().into());
            s.set_report_url(f.status_url.as_str().into());
            st.reports.url = f.status_url;
            s.set_report_done_open(true);
        }
        // a 2xx without a tracker: the report is filed, so don't invite a second one
        Ok(None) => {
            s.set_report_open(false);
            crate::note(app, "Report sent. The store's answer had no tracker.", "");
        }
        Err(e) => {
            dprintln!("store: report not sent ({})", e);
            crate::note(app, &report::post_error(e), "");
        }
    }
}

/// The sent sheet's Copy link.
pub fn copy(app: &App, st: &State) {
    if !st.reports.url.is_empty() && app.set_clipboard(&st.reports.url) {
        crate::note(app, "Link copied", "");
    }
}
