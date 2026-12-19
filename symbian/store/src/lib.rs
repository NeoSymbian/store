// SPDX-License-Identifier: GPL-3.0-only
//! NEOSTORE.EXE (0xE0009001): the store app, and since NS17 the one place every install goes through (docs
//! apps/store.md ST7). The screens are store-ui's (the same ones the host snapshots draw); the model is store-core's.
//!
//! - The catalogue: `/v1/index` through STOREGET, its `X-Neo-Sig` checked, cached in `C:\private\e0009001\` so
//!   Discover, Apps, Games and search work offline. App pages, icons and screenshots come on demand.
//! - Installs: a store download (STOREGET DOWNLOAD/WATCH, the approval sidecar written first) or a package from
//!   Files (OPEN page INSTALL with its path, or Install from file through Files' PICK) go through NEOINST's VERIFY,
//!   the sheets [`store_core::flow::Flow`] asks for, INSTALL and WATCH. Progress shows in the button and the shade.
//! - Installed apps, Updates (LIST × the index), Uninstall, Settings. Built-in apps (NS18, ST15) are listed from their
//!   ROM stubs: Update and Remove updates, never Uninstall; Development updates asks for the Dev channel.
//!
//! The UI's callbacks only queue an [`Act`]; the loop runs them, and polls the two workers ([`work`]) while they
//! are busy, since STOREGET's and NEOINST's clients block.
#![no_std]

extern crate alloc;

mod rate;
mod work;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::pin::pin;
use e32::dprintln;
use e32::fs::{File, Fs, mode};
use e32::ipc::TIpcArgs;
use e32::rt::{self, Either};
use e32::sys::TPtr8;
use neoapp::card::{NOTIFY_ONGOING, NOTIFY_SILENT_UPDATE, style};
use neoapp::{App, AppEvent, Notification, Page, Query, open};
use neoui_proto::Rect;
use neoui_proto::ipc as proto;
use slint::{ComponentHandle, Image};
use store_core::catalog::{self, Filter, Installed, Only};
use store_core::flow::{Flow, Sheet, Step};
use store_core::model::{Featured, parse_detail, parse_featured};
use store_core::settings::{self, Settings};
use store_core::{AppRef, Detail, Summary, cache, text};
use store_ui::view::{self, model, strings};
use store_ui::{AppItem, CapItem, KeyboardFocus, Kit, Pair, Scroll, Store, StoreApp, Theme};
use work::{Done, Got, Job, Tag, Worker};

e32::main!(main);

fn main() -> i32 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            dprintln!("store: failed {}", e);
            e
        }
    }
}

/// How often the loop looks at a busy worker.
const POLL_US: i32 = 100_000;
/// The shade entry of the running install.
const NOTE_ID: u32 = 1;
/// Icons are 48 dp, screenshots 160 dp wide, at the phone's 3 px per dp.
const ICON_PX: u32 = 144;
const SHOT_PX: u32 = 480;
/// Discover's rows hold this many apps.
const ROW_MAX: usize = 10;

/// Store.page (the `Pages` global).
mod page {
    pub const TABS: i32 = 0;
    pub const CATEGORY: i32 = 1;
    pub const SEARCH: i32 = 2;
    pub const APP: i32 = 3;
    pub const SCREENS: i32 = 4;
    pub const ABOUT: i32 = 5;
    pub const LIBRARY: i32 = 6;
    pub const SETTINGS: i32 = 7;
    pub const SIDELOAD: i32 = 8;
    pub const REVIEWS: i32 = 9;
}

/// Store.action: the app page's buttons.
mod action {
    pub const INSTALL: i32 = 0;
    pub const DOWNLOADING: i32 = 1;
    pub const INSTALLING: i32 = 2;
    pub const INSTALLED: i32 = 3;
    pub const RETRY: i32 = 4;
    pub const UPDATE: i32 = 5;
}

/// What the UI asked for.
enum Act {
    Tab(i32),
    Menu(i32),
    Search,
    Searched,
    Recent(String),
    RecentRemoved(usize),
    Category(String),
    Chip,
    LibraryChip,
    SeeAll(i32),
    Banner,
    OpenApp(String),
    Row(String),
    Back,
    Filter,
    FilterCount,
    FilterApply,
    Install,
    Cancel,
    Open,
    Uninstall,
    Retry,
    Share,
    Shot(usize),
    About,
    Confirm,
    Dismissed,
    GetFromStore,
    UpdateAll,
    Refresh,
    WifiSettings,
    Library,
    SettingsChanged,
    PickDrive,
    SeeReviews,
    ReviewSort,
    MoreReviews,
    Rate(i32),
    PostRating,
    ResetKey,
}

/// How an installed app is opened.
#[derive(Clone, PartialEq)]
enum Target {
    /// An `.npk`: its shell key.
    Neo(String),
    /// A SIS, by its app's UID (the package UID; see [`open_target`]).
    Classic(Option<u32>),
}

/// What a shell dialog or Files is answering.
#[derive(Clone, PartialEq)]
enum Asked {
    Nothing,
    Pick,
    /// Uninstall, or (true) a built-in app's Remove updates: its UID and name.
    Uninstall(u32, String, bool),
    Failed,
    About,
    ResetKey,
}

/// The install that ended in an error, for Retry: a store id, or a file's path.
#[derive(Clone)]
enum Again {
    Store(String),
    File(String),
}

struct State {
    fs: Fs,
    fetch: &'static Worker,
    inst: &'static Worker,
    settings: Settings,
    index: Vec<Summary>,
    banners: Featured,
    installed: Vec<Installed>,
    /// When LIST last answered ("10:20").
    checked: String,
    /// By app id; `None` while its GET runs (or after it failed).
    icons: BTreeMap<String, Option<Image>>,
    /// The pages under the current one.
    stack: Vec<i32>,
    /// Apps and Games' category chips (slugs; "" = All).
    chips: Vec<String>,
    /// The category page: its title and filter.
    cat: (String, Filter),
    /// The filter sheet's choice, for Apps, Games and a category.
    only: Only,
    min_rating: f32,
    /// The app page: its detail (the summary alone until `/v1/apps/{id}` answers) and whether that answered.
    detail: Detail,
    loaded: bool,
    shots: Vec<Option<Image>>,
    /// The install, its app id ("" for a file not in the catalogue) and name.
    flow: Option<Flow>,
    flow_id: String,
    flow_name: String,
    /// The download's sha256.
    flow_sha: String,
    /// OPEN APP's app, tried again once LIST or the index answers.
    later: Option<String>,
    /// The install waits for this app's `/v1/apps/{id}` (its release and approval).
    want: Option<String>,
    /// Update all's apps still to go.
    queue: VecDeque<String>,
    failed: Option<Again>,
    /// The app being uninstalled, and whether it is Remove updates.
    uninstalling: Option<(String, bool)>,
    /// The shell's protocol, `MAJOR.MINOR`, sent with the index and app pages (NS18 compatibility).
    protocol: Option<(u8, u8)>,
    /// The last percent posted to the shade.
    noted: Option<u8>,
    /// What the toast's Open opens.
    opened: Option<Target>,
    asked: Asked,
    kb: (bool, i32, i32),
    shown: Page,
    ratings: rate::Ratings,
}

fn run() -> Result<(), i32> {
    let app = App::connect()?;
    let ui = StoreApp::new().map_err(|_| -2)?;
    ui.global::<Theme>().set_dp(app.dp);
    let acts: Rc<RefCell<VecDeque<Act>>> = Rc::default();
    wire(&ui, &acts);
    ui.show().map_err(|_| -2)?;
    let weak = ui.as_weak();
    app.set_scrolled(move || {
        weak.upgrade()
            .map_or(((0, 0), Rect::default()), |ui| scrolled(&ui))
    });

    let fs = Fs::connect()?;
    for d in [cache::DIR, cache::APPROVALS] {
        let _ = fs.mkdir(d);
    }
    let settings = read(&fs, settings::PATH)
        .map(|b| Settings::parse(&String::from_utf8_lossy(&b)))
        .unwrap_or_default();
    let index = cached_index(&fs, settings.dev);
    let mut st = State {
        fs,
        fetch: Worker::new()?,
        inst: Worker::new()?,
        settings,
        index,
        banners: Featured::default(),
        installed: Vec::new(),
        checked: String::new(),
        icons: BTreeMap::new(),
        stack: Vec::new(),
        chips: Vec::new(),
        cat: (String::new(), Filter::default()),
        only: Only::All,
        min_rating: 0.0,
        detail: Detail::default(),
        loaded: false,
        shots: Vec::new(),
        flow: None,
        flow_id: String::new(),
        flow_name: String::new(),
        flow_sha: String::new(),
        later: None,
        want: None,
        queue: VecDeque::new(),
        failed: None,
        uninstalling: None,
        protocol: app.shell_version().map(|v| (v.major, v.minor)),
        noted: None,
        opened: None,
        asked: Asked::Nothing,
        kb: (false, 0, 0),
        shown: Page::default(),
        ratings: rate::Ratings::default(),
    };
    st.ratings = rate::Ratings::load(&st.fs);
    rate::fill(&ui, &st);
    let s = ui.global::<Store>();
    s.set_auto_update(st.settings.auto_update);
    s.set_mobile_data(st.settings.mobile_data);
    s.set_show_classic(st.settings.show_classic);
    s.set_dev_updates(st.settings.dev);
    s.set_drive_text(drive_text(st.settings.drive).into());
    s.set_discover_state(if st.index.is_empty() { 1 } else { 0 });
    refresh(&mut st);
    refill(&ui, &mut st);
    describe(&app, &ui, &mut st)?;
    app.draw()?;

    rt::block_on(async {
        loop {
            let mut ev = [0u8; proto::EVENT_LEN];
            let got = {
                let mut des = TPtr8::new(&mut ev);
                let mut args = TIpcArgs::new();
                args.des8(0, &mut des);
                // one NEXT_EVENT stays outstanding while the workers are polled
                let mut next = pin!(app.server.send(proto::NEXT_EVENT, &args));
                loop {
                    let mut wait = app.wake_us().unwrap_or(10_000_000).min(10_000_000) as i32;
                    if st.fetch.busy() || st.inst.busy() {
                        wait = wait.min(POLL_US);
                    }
                    match rt::select(next.as_mut(), e32::time::delay(wait.max(1000))).await {
                        Either::Left(r) => break r,
                        Either::Right(()) => {
                            poll(&app, &ui, &mut st);
                            act_all(&app, &ui, &mut st, &acts);
                            describe(&app, &ui, &mut st)?;
                            sync_keyboard(&app, &ui, &mut st);
                            app.redraw()?;
                        }
                    }
                }
            };
            got?;
            let Some(e) = AppEvent::decode(&ev) else {
                continue;
            };
            app.handle(&e);
            match e {
                AppEvent::Quit => break,
                AppEvent::Back if neoapp::kit_back!(ui) => {}
                AppEvent::Back => go_back(&app, &ui, &mut st),
                AppEvent::Keyboard { h } => {
                    let kf = ui.global::<KeyboardFocus>();
                    kf.set_dismissed(h == 0 && kf.get_open());
                    kf.set_text_h(h as f32);
                    ui.set_kb_h(h as f32);
                }
                AppEvent::Open { page } => opened(&app, &ui, &mut st, page),
                AppEvent::Answer { i } => answer(&app, &ui, &mut st, i),
                AppEvent::NoteAction => {
                    if let Some(t) = st.opened.clone() {
                        open_target(&app, &t);
                    }
                }
                // the shade's card: Open, or the page of the app it is about
                AppEvent::Notified {
                    id: NOTE_ID,
                    action,
                } => match st.opened.clone() {
                    Some(t) if action == 1 => open_target(&app, &t),
                    _ if !st.flow_id.is_empty() => {
                        let id = st.flow_id.clone();
                        open_app(&ui, &mut st, &id);
                    }
                    _ => {}
                },
                AppEvent::Visible(true) if st.asked == Asked::Pick => {
                    st.asked = Asked::Nothing;
                    // the picked file's name is all NEOINST needs (it reads it with AllFiles)
                    let path = app.result_file().and_then(|f| f.file().full_name().ok());
                    if let Some(p) = path {
                        start_file(&app, &ui, &mut st, p);
                    }
                }
                _ => {}
            }
            act_all(&app, &ui, &mut st, &acts);
            poll(&app, &ui, &mut st);
            describe(&app, &ui, &mut st)?;
            sync_keyboard(&app, &ui, &mut st);
            app.redraw()?;
        }
        Ok(())
    })
}

/// Every callback of `Store` queues its [`Act`].
fn wire(ui: &StoreApp, acts: &Rc<RefCell<VecDeque<Act>>>) {
    let s = ui.global::<Store>();
    macro_rules! on {
        // the closure form first: an `expr` would take it whole
        ($cb:ident, |$a:ident : $t:ty| $act:expr) => {{
            let q = acts.clone();
            s.$cb(move |$a: $t| q.borrow_mut().push_back($act));
        }};
        ($cb:ident, $act:expr) => {{
            let q = acts.clone();
            s.$cb(move || q.borrow_mut().push_back($act));
        }};
    }
    on!(on_tab_picked, |i: i32| Act::Tab(i));
    on!(on_menu_picked, |i: i32| Act::Menu(i));
    on!(on_search, Act::Search);
    on!(on_searched, |_t: slint::SharedString| Act::Searched);
    on!(on_recent_picked, |r: slint::SharedString| Act::Recent(
        r.into()
    ));
    on!(on_recent_removed, |i: i32| Act::RecentRemoved(
        i.max(0) as usize
    ));
    on!(on_category_picked, |c: slint::SharedString| Act::Category(
        c.into()
    ));
    on!(on_chip_picked, |_i: i32| Act::Chip);
    on!(on_search_chip_picked, |_i: i32| Act::Chip);
    on!(on_library_chip_picked, |_i: i32| Act::LibraryChip);
    on!(on_see_all, |i: i32| Act::SeeAll(i));
    on!(on_banner, Act::Banner);
    on!(on_open_app, |id: slint::SharedString| Act::OpenApp(
        id.into()
    ));
    on!(on_row_acted, |id: slint::SharedString| Act::Row(id.into()));
    on!(on_back, Act::Back);
    on!(on_filter, Act::Filter);
    on!(on_filter_reset, Act::FilterCount);
    on!(on_filter_apply, Act::FilterApply);
    on!(on_install, Act::Install);
    on!(on_cancel, Act::Cancel);
    on!(on_open, Act::Open);
    on!(on_uninstall, Act::Uninstall);
    on!(on_retry, Act::Retry);
    on!(on_update, Act::Install);
    on!(on_share, Act::Share);
    on!(on_shot_picked, |i: i32| Act::Shot(i.max(0) as usize));
    on!(on_show_about, Act::About);
    on!(on_confirm, Act::Confirm);
    on!(on_dismissed, Act::Dismissed);
    on!(on_get_from_store, Act::GetFromStore);
    on!(on_update_all, Act::UpdateAll);
    on!(on_refresh, Act::Refresh);
    on!(on_offline_retry, Act::Refresh);
    on!(on_wifi_settings, Act::WifiSettings);
    on!(on_library, Act::Library);
    on!(on_settings_changed, Act::SettingsChanged);
    on!(on_pick_drive, Act::PickDrive);
    on!(on_see_reviews, Act::SeeReviews);
    on!(on_review_sort_picked, |_i: i32| Act::ReviewSort);
    on!(on_more_reviews, Act::MoreReviews);
    on!(on_rate, |n: i32| Act::Rate(n));
    on!(on_post_rating, Act::PostRating);
    on!(on_reset_key, Act::ResetKey);
}

fn act_all(app: &App, ui: &StoreApp, st: &mut State, acts: &Rc<RefCell<VecDeque<Act>>>) {
    loop {
        let next = acts.borrow_mut().pop_front();
        match next {
            Some(a) => act(app, ui, st, a),
            None => break,
        }
    }
}

fn act(app: &App, ui: &StoreApp, st: &mut State, a: Act) {
    let s = ui.global::<Store>();
    match a {
        Act::Tab(i) => {
            st.stack.clear();
            s.set_page(page::TABS);
            s.set_chip(0);
            s.set_tab(i);
            if i == 3 {
                st.inst.post(Job::List);
            }
            refill(ui, st);
        }
        Act::Menu(i) => match i {
            0 => library(ui, st),
            1 => {
                act(app, ui, st, Act::Tab(3));
                refresh(st);
            }
            2 => {
                st.asked = Asked::Pick;
                if let Err(e) = app.open(open::files::KEY, open::files::PICK, "sis,sisx,npk") {
                    st.asked = Asked::Nothing;
                    note(app, &text::error(e), "");
                }
            }
            3 => go(ui, st, page::SETTINGS),
            _ => {
                st.asked = Asked::About;
                let _ = app.query(&Query {
                    text: format!(
                        "NeoStore {}\nApps for NeoSymbian and classic S60 apps, from {}",
                        env!("CARGO_PKG_VERSION"),
                        s.get_server()
                    ),
                    buttons: vec!["OK".into()],
                    destructive: false,
                });
            }
        },
        Act::Search => {
            s.set_query("".into());
            s.set_results(false);
            s.set_search_chip(0);
            s.set_recent(strings(&st.settings.recent));
            let mut names: Vec<String> = slugs(&st.index, None)
                .iter()
                .map(|c| view::title_case(c))
                .collect();
            if st.settings.show_classic && st.index.iter().any(Summary::classic) {
                names.push("Classic S60".into());
            }
            s.set_categories(view::chip_rows(&names));
            go(ui, st, page::SEARCH);
        }
        Act::Searched => {
            s.set_results(!s.get_query().trim().is_empty());
            refill(ui, st);
        }
        Act::Recent(r) => {
            s.set_query(r.as_str().into());
            s.set_results(true);
            refill(ui, st);
        }
        Act::RecentRemoved(i) => {
            if i < st.settings.recent.len() {
                st.settings.recent.remove(i);
                save(st);
                s.set_recent(strings(&st.settings.recent));
            }
        }
        Act::Category(name) => {
            let mut f = list_filter(st, None);
            if name == "Classic S60" {
                f.only = Only::Classic;
            } else {
                f.category = slugs(&st.index, None)
                    .into_iter()
                    .find(|c| view::title_case(c) == name);
            }
            st.cat = (name, f);
            go(ui, st, page::CATEGORY);
        }
        Act::Chip | Act::LibraryChip => refill(ui, st),
        Act::SeeAll(i) => {
            let mut f = list_filter(st, None);
            f.only = match i {
                0 => Only::Neo,
                1 => Only::Classic,
                _ => Only::All,
            };
            let title =
                ["New for NeoSymbian", "Classic S60 apps", "Top rated"][i.clamp(0, 2) as usize];
            st.cat = (title.into(), f);
            go(ui, st, page::CATEGORY);
        }
        Act::Banner => {
            if let Some(b) = st.banners.banners.first() {
                let id = b.app_id.clone();
                open_app(ui, st, &id);
            }
        }
        Act::OpenApp(id) => {
            if s.get_page() == page::SEARCH && s.get_results() {
                catalog::remember(&mut st.settings.recent, &s.get_query(), settings::RECENT);
                save(st);
            }
            open_app(ui, st, &id);
        }
        Act::Row(id) => {
            let Some(a) = find(st, &id) else { return };
            let installed = a.uid.and_then(|u| st.installed.iter().find(|p| p.uid == u));
            match installed {
                Some(p) if !p.older_than(a) => {
                    if let Some(t) = target(Some(a)) {
                        open_target(app, &t);
                    }
                }
                // an update goes on in the shade where the row is
                Some(_) => start(app, ui, st, &id),
                // Get: the app page shows the download
                None => {
                    open_app(ui, st, &id);
                    start(app, ui, st, &id);
                }
            }
        }
        Act::Back => go_back(app, ui, st),
        Act::Filter => {
            s.set_filter_only(match st.only {
                Only::All => 0,
                Only::Neo => 1,
                Only::Classic => 2,
            });
            s.set_filter_rating(match st.min_rating {
                r if r >= 4.5 => 3,
                r if r >= 4.0 => 2,
                r if r >= 3.0 => 1,
                _ => 0,
            });
            act(app, ui, st, Act::FilterCount);
            s.set_filter_open(true);
        }
        Act::FilterCount => {
            let (only, min) = sheet_filter(ui);
            let mut f = current_filter(ui, st);
            f.only = only;
            f.min_rating = min;
            let n = f.apply(&st.index).len();
            s.set_filter_show(match n {
                1 => "Show 1 app".into(),
                n => format!("Show {n} apps").into(),
            });
        }
        Act::FilterApply => {
            (st.only, st.min_rating) = sheet_filter(ui);
            st.cat.1.only = st.only;
            st.cat.1.min_rating = st.min_rating;
            refill(ui, st);
        }
        Act::Install => {
            let id = st.detail.app.id.clone();
            start(app, ui, st, &id);
        }
        Act::Cancel | Act::Dismissed => cancel(app, ui, st),
        Act::Open => {
            if let Some(t) = target(Some(&st.detail.app)) {
                open_target(app, &t);
            }
        }
        Act::Uninstall if st.flow.is_some() || st.uninstalling.is_some() => {
            note(app, "Wait for the install to finish", "");
        }
        Act::Uninstall => {
            let a = &st.detail.app;
            let uid = a.uid.or_else(|| match AppRef::parse(&a.id) {
                Some(AppRef::Uid(u)) => Some(u),
                _ => None,
            });
            // a built-in app: only its update goes (the ROM copy can't), never Uninstall
            let system = installed_of(st, a).map(|p| (p.system, p.updated()));
            if let Some(uid) = uid
                && system != Some((true, false))
            {
                let name = a.name.clone();
                let update = system.is_some_and(|(s, _)| s);
                let (text, button) = if update {
                    (
                        format!(
                            "Remove updates?\n{name} goes back to the version that came with the phone. Its data stays."
                        ),
                        "Remove updates",
                    )
                } else {
                    (
                        format!("Uninstall {name}?\nIts data on the phone is deleted too."),
                        "Uninstall",
                    )
                };
                let _ = app.query(&Query {
                    text,
                    buttons: vec![button.into(), "Cancel".into()],
                    destructive: true,
                });
                st.asked = Asked::Uninstall(uid, name, update);
            }
        }
        Act::Retry => retry(app, ui, st),
        Act::Share => {
            let url = format!("{}apps/{}", store_core::ORIGIN, st.detail.app.id);
            if app.set_clipboard(&url) {
                note(app, "Link copied", "");
            }
        }
        Act::Shot(i) => {
            let n = st.shots.len().max(1);
            let i = i.min(n - 1);
            s.set_shot(i as i32);
            s.set_title(format!("{} of {n}", i + 1).into());
            if s.get_page() != page::SCREENS {
                go(ui, st, page::SCREENS);
            }
        }
        Act::About => {
            s.set_title(format!("About {}", st.detail.app.name).into());
            go(ui, st, page::ABOUT);
        }
        Act::Confirm => confirm(app, ui, st),
        Act::GetFromStore => {
            let id = st.flow.as_ref().and_then(|f| f.in_store.clone());
            cancel(app, ui, st);
            if let Some(id) = id {
                open_app(ui, st, &id);
            }
        }
        Act::UpdateAll => {
            let ids: Vec<String> = catalog::updates(&st.installed, &st.index)
                .into_iter()
                .map(|(_, j)| st.index[j].id.clone())
                .collect();
            st.queue.extend(ids);
            next_in_queue(app, ui, st);
        }
        Act::Refresh => {
            if st.index.is_empty() {
                s.set_discover_state(1);
            }
            refresh(st);
        }
        Act::WifiSettings => {
            let _ = app.open(neoui_proto::apps::SETTINGS, 0, "wifi");
        }
        Act::Library => library(ui, st),
        Act::SettingsChanged => {
            st.settings.auto_update = s.get_auto_update();
            st.settings.mobile_data = s.get_mobile_data();
            st.settings.show_classic = s.get_show_classic();
            if st.settings.dev != s.get_dev_updates() {
                // the other channel's index: its cached copy now, the server's next
                st.settings.dev = s.get_dev_updates();
                st.index = cached_index(&st.fs, st.settings.dev);
                refresh(st);
                // the app page's and a waiting install's release are the old channel's: asked again
                st.loaded = false;
                let mut ids = vec![st.detail.app.id.clone()];
                ids.extend(st.want.clone());
                ids.dedup();
                for id in ids.iter().filter(|i| find(st, i).is_some()) {
                    st.fetch.post(detail_job(st, id));
                }
                // a waiting install of an app this channel's index lacks is dropped
                if st.want.as_ref().is_some_and(|w| find(st, w).is_none()) {
                    st.want = None;
                    next_in_queue(app, ui, st);
                }
            }
            save(st);
            refill(ui, st);
        }
        Act::PickDrive => {
            st.settings.drive = if st.settings.drive == b'E' {
                b'C'
            } else {
                b'E'
            };
            s.set_drive_text(drive_text(st.settings.drive).into());
            save(st);
        }
        Act::SeeReviews => rate::open(ui, st),
        Act::ReviewSort => rate::fetch(ui, st, false),
        Act::MoreReviews => rate::fetch(ui, st, true),
        Act::Rate(n) => rate::sheet(ui, st, n),
        Act::PostRating => rate::post(app, ui, st),
        Act::ResetKey => rate::ask_reset(app, st),
    }
}

/// OPEN from another app: Files' Install (a package's path), Settings' Open in NeoStore (an app), Installed apps.
fn opened(app: &App, ui: &StoreApp, st: &mut State, p: u16) {
    let arg = app.arg().unwrap_or_default();
    match p {
        store_core::open::INSTALL => {
            // the path in the arg (by_path); a file handed over with OPEN_FILE works too
            let path = if arg.is_empty() {
                app.arg_file()
                    .and_then(|f| f.file().full_name().ok())
                    .unwrap_or_default()
            } else {
                arg
            };
            if !path.is_empty() {
                start_file(app, ui, st, path);
            }
        }
        store_core::open::APP => {
            if !open_app(ui, st, &arg) {
                st.later = Some(arg);
            }
        }
        store_core::open::LIBRARY => library(ui, st),
        _ => {}
    }
}

fn answer(app: &App, ui: &StoreApp, st: &mut State, i: u16) {
    match core::mem::replace(&mut st.asked, Asked::Nothing) {
        Asked::Uninstall(uid, name, update) if i == 0 => {
            st.uninstalling = Some((name, update));
            st.inst.post(if update {
                Job::RemoveUpdate(uid)
            } else {
                Job::Uninstall(uid)
            });
            ui.global::<Store>().set_action(action::INSTALLING);
        }
        Asked::Failed if i == 0 => retry(app, ui, st),
        Asked::ResetKey if i == 0 => rate::reset(app, ui, st),
        _ => {}
    }
}

/// The index, the banners and LIST, fetched again.
fn refresh(st: &mut State) {
    st.fetch.post(Job::Get {
        path: format!("v1/index{}", query(st)),
        tag: Tag::Index(st.settings.dev),
    });
    st.fetch.post(Job::Get {
        path: "v1/featured".into(),
        tag: Tag::Featured,
    });
    st.inst.post(Job::List);
}

fn library(ui: &StoreApp, st: &mut State) {
    st.inst.post(Job::List);
    ui.global::<Store>().set_library_chip(0);
    go(ui, st, page::LIBRARY);
}

/// What the workers finished.
fn poll(app: &App, ui: &StoreApp, st: &mut State) {
    let mut done = st.fetch.take();
    done.extend(st.inst.take());
    if done.is_empty() {
        return;
    }
    let s = ui.global::<Store>();
    let mut lists = false;
    for d in done {
        match d {
            Done::Got(tag, r) => lists |= got(app, ui, st, tag, r),
            Done::Progress(done, total) => {
                if let Some(f) = st.flow.as_mut() {
                    f.progress(done, total);
                }
                show_flow(app, ui, st);
            }
            Done::Downloaded(sha, r) => {
                let Some(f) = st.flow.as_mut() else { continue };
                // a cancelled download's end, or another's
                if !matches!(f.step, Step::Downloading { .. }) || sha != st.flow_sha {
                    continue;
                }
                match r {
                    Ok(path) => {
                        f.downloaded(path.clone());
                        st.inst.post(Job::Verify(path));
                    }
                    Err(e) => f.failed(e),
                }
                show_flow(app, ui, st);
            }
            Done::Verified(r) => {
                let Some(f) = st.flow.as_mut() else { continue };
                match r {
                    Ok(summary) => {
                        let uid = store_core::flow::Verified::parse(&summary).uid;
                        let in_store =
                            catalog::by_uid(&st.index, uid).map(|i| st.index[i].id.clone());
                        if st.flow_id.is_empty()
                            && let Some(id) = &in_store
                        {
                            st.flow_id = id.clone();
                        }
                        if let Some(i) = f.verified(&summary, in_store) {
                            st.inst.post(install_job(f, i));
                        }
                    }
                    Err(e) => f.failed(e),
                }
                show_flow(app, ui, st);
            }
            Done::Watched(r) => {
                if let Some((name, update)) = st.uninstalling.clone() {
                    let end =
                        r.is_err() || r.is_ok_and(|v| (v >> 8) as u8 == inst_ipc::phase::DONE);
                    if end {
                        st.uninstalling = None;
                        match r {
                            Ok(_) if update => {
                                note(app, &format!("{name} is back to its built-in version"), "")
                            }
                            Ok(_) => note(app, &format!("{name} uninstalled"), ""),
                            Err(e) => note(app, &text::error(e), ""),
                        }
                        st.inst.post(Job::List);
                        next_in_queue(app, ui, st);
                    }
                } else if let Some(f) = st.flow.as_mut() {
                    f.watched(r);
                    show_flow(app, ui, st);
                }
            }
            Done::Listed(r) => match r {
                Ok(t) => {
                    st.installed = catalog::parse_list(&t);
                    let now = e32::time::now();
                    st.checked = format!("{:02}:{:02}", now.hour, now.minute);
                    lists = true;
                }
                Err(e) => dprintln!("store: LIST failed {}", e),
            },
            Done::Posted(r) => rate::posted(app, ui, st, r),
        }
    }
    if lists {
        refill(ui, st);
        if let Some(id) = st.later.take() {
            open_app(ui, st, &id);
        }
    }
    if (page::APP..=page::ABOUT).contains(&s.get_page()) || s.get_page() == page::REVIEWS {
        fill_action(ui, st);
    }
}

/// A GET's answer; true when the lists need building again.
fn got(app: &App, ui: &StoreApp, st: &mut State, tag: Tag, r: Result<Got, i32>) -> bool {
    let s = ui.global::<Store>();
    if let Ok(g) = &r {
        rate::clock(st, g);
    }
    match (tag, r) {
        // asked before Development updates changed: the other channel's, neither cached nor shown
        (Tag::Index(dev) | Tag::Detail(_, dev), _) if dev != st.settings.dev => {}
        (Tag::Reviews(path), r) => rate::got(ui, st, path, r),
        (Tag::Index(_), Ok(g)) => match cache::accept(&g.body, &g.sig) {
            Some((apps, sig)) => {
                let (index, sig_path) = cache::paths(st.settings.dev);
                let _ = write(&st.fs, index, &g.body);
                let _ = write(&st.fs, sig_path, &sig);
                st.index = apps;
                s.set_discover_state(0);
                return true;
            }
            None => {
                dprintln!("store: the index's signature does not hold");
                if st.index.is_empty() {
                    s.set_discover_state(2);
                }
            }
        },
        (Tag::Index(_), Err(e)) => {
            dprintln!("store: no index ({})", e);
            if st.index.is_empty() {
                s.set_discover_state(2);
            }
        }
        (Tag::Featured, Ok(g)) => {
            st.banners = parse_featured(&g.body).unwrap_or_default();
            return true;
        }
        (Tag::Detail(id, _), Ok(g)) => {
            let Some(d) = parse_detail(&g.body, "en") else {
                return false;
            };
            // the rows show the developer from now on
            if let Some(a) = st.index.iter_mut().find(|a| a.id == id) {
                a.developer = d.developer.clone();
            }
            let wanted = st.want.as_deref() == Some(id.as_str());
            if wanted {
                st.want = None;
                begin(app, ui, st, &d);
            }
            if id == st.detail.app.id {
                st.detail = d;
                st.loaded = true;
                st.shots = vec![None; st.detail.screenshots.len()];
                for (i, sha) in st.detail.screenshots.iter().enumerate() {
                    st.fetch.post(Job::Get {
                        path: format!("img/{sha}?w={SHOT_PX}&fmt=argb"),
                        tag: Tag::Shot(id.clone(), i),
                    });
                }
                fill_app(ui, st);
            }
            return true;
        }
        (Tag::Detail(id, _), Err(e)) => {
            dprintln!("store: no page for {} ({})", id, e);
            if st.want.as_deref() == Some(id.as_str()) {
                st.want = None;
                note(app, &text::error(e), "");
            }
        }
        (Tag::Icon(id), r) => {
            let img = r.ok().and_then(|g| view::argb_image(&g.body, ICON_PX));
            let some = img.is_some();
            st.icons.insert(id.clone(), img);
            if some && id == st.detail.app.id {
                fill_app(ui, st);
            }
            return some;
        }
        (Tag::Shot(id, i), Ok(g)) if id == st.detail.app.id && i < st.shots.len() => {
            st.shots[i] = view::argb_image(&g.body, SHOT_PX);
            s.set_shots(model(
                st.shots
                    .iter()
                    .map(|s| s.clone().unwrap_or_default())
                    .collect(),
            ));
        }
        (Tag::Featured | Tag::Shot(..), _) => {}
    }
    false
}

/// The Store lists for what is on screen: Discover, Apps/Games, a category, search, Installed apps, Updates.
fn refill(ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    let (p, tab) = (s.get_page(), s.get_tab());
    if p == page::TABS && tab == 0 {
        let [neo, classic, top] = catalog::discover(&st.index, ROW_MAX, !st.settings.show_classic);
        s.set_new_apps(rows(st, &neo));
        s.set_classic_apps(rows(st, &classic));
        s.set_top_apps(rows(st, &top));
        match st.banners.banners.first() {
            Some(b) => {
                s.set_banner_title(b.title.as_str().into());
                let text = find(st, &b.app_id)
                    .map(|a| a.summary.clone())
                    .unwrap_or_default();
                s.set_banner_text(text.into());
                s.set_banner_count(st.banners.banners.len() as i32);
            }
            None => s.set_banner_title("".into()),
        }
    }
    if p == page::TABS && (tab == 1 || tab == 2) {
        st.chips = slugs(&st.index, Some(tab == 2));
        st.chips.insert(0, String::new());
        let names: Vec<String> = st
            .chips
            .iter()
            .map(|c| {
                if c.is_empty() {
                    "All".into()
                } else {
                    view::title_case(c)
                }
            })
            .collect();
        s.set_chips(strings(&names));
        let f = current_filter(ui, st);
        let list = f.apply(&st.index);
        s.set_list_note("Sorted by rating".into());
        s.set_list(rows(st, &list));
    }
    if p == page::CATEGORY {
        let list = st.cat.1.apply(&st.index);
        let classic = list.iter().filter(|&&i| st.index[i].classic()).count();
        let n = if list.len() == 1 {
            "1 app".into()
        } else {
            format!("{} apps", list.len())
        };
        s.set_title(st.cat.0.as_str().into());
        s.set_list_note(match classic {
            0 => n.into(),
            c => format!("{n} · {c} Classic S60").into(),
        });
        s.set_list(rows(st, &list));
    }
    if p == page::SEARCH && s.get_results() {
        let q = s.get_query();
        let list = catalog::search(&st.index, &q, &current_filter(ui, st));
        s.set_results_note(
            match list.len() {
                0 => format!("Nothing for “{}”. Try another word.", q.trim()),
                1 => format!(
                    "1 result for “{}” in names, developers and descriptions.",
                    q.trim()
                ),
                n => format!(
                    "{n} results for “{}” in names, developers and descriptions.",
                    q.trim()
                ),
            }
            .into(),
        );
        s.set_list(rows(st, &list));
    }
    if p == page::LIBRARY {
        let chip = s.get_library_chip();
        let mut items: Vec<(String, AppItem)> = Vec::new();
        for p in &st.installed {
            let a = catalog::by_uid(&st.index, p.uid).map(|i| &st.index[i]);
            let keep = match chip {
                1 => a.is_some_and(|a| !a.classic()),
                2 => a.is_some_and(Summary::classic),
                _ => true,
            };
            if keep {
                let icon = a.and_then(|a| st.icons.get(&a.id).cloned().flatten());
                items.push((p.name.to_lowercase(), view::library_item(p, a, icon)));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        s.set_installed(model(items.into_iter().map(|(_, i)| i).collect()));
    }
    // the Updates tab (its badge counts on every tab)
    let ups = catalog::updates(&st.installed, &st.index);
    let mut updates = Vec::new();
    let mut size = 0;
    for &(i, j) in &ups {
        let icon = icon(st, j);
        size += st.index[j].size;
        updates.push(view::update_item(&st.installed[i], &st.index[j], icon));
    }
    let mut current = Vec::new();
    for i in (0..st.installed.len()).filter(|i| !ups.iter().any(|u| u.0 == *i)) {
        let j = catalog::by_uid(&st.index, st.installed[i].uid);
        let icon = j.and_then(|j| icon(st, j));
        current.push(view::current_item(
            &st.installed[i],
            j.map(|j| &st.index[j]),
            icon,
        ));
    }
    s.set_updates_title(match ups.len() {
        1 => "1 update".into(),
        n => format!("{n} updates").into(),
    });
    let net = if st.settings.mobile_data {
        "over any network"
    } else {
        "on Wi-Fi only"
    };
    s.set_updates_note(format!("{} · {net}", text::size(size)).into());
    s.set_updates(model(updates));
    s.set_current(model(current));
    s.set_checked_note(
        match st.installed.len() {
            1 => format!("Checked {} · 1 app installed", st.checked),
            n => format!("Checked {} · {n} apps installed", st.checked),
        }
        .into(),
    );
}

/// The rows for these index entries, their icons asked for.
fn rows(st: &mut State, list: &[usize]) -> slint::ModelRc<AppItem> {
    let ups = catalog::updates(&st.installed, &st.index);
    let items = list
        .iter()
        .map(|&i| {
            let icon = icon(st, i);
            let a = &st.index[i];
            let installed = a
                .uid
                .is_some_and(|u| st.installed.iter().any(|p| p.uid == u));
            if installed {
                view::item_installed(a, icon, ups.iter().any(|u| u.1 == i))
            } else {
                view::item(a, icon)
            }
        })
        .collect();
    model(items)
}

/// An app's icon, fetched the first time it is asked for.
fn icon(st: &mut State, i: usize) -> Option<Image> {
    let a = &st.index[i];
    let sha = a.icon.as_ref()?;
    if let Some(img) = st.icons.get(&a.id) {
        return img.clone();
    }
    st.icons.insert(a.id.clone(), None);
    st.fetch.post(Job::Get {
        path: format!("img/{sha}?w={ICON_PX}&fmt=argb"),
        tag: Tag::Icon(a.id.clone()),
    });
    None
}

/// The category slugs in the index (of games, apps or both), sorted.
fn slugs(index: &[Summary], games: Option<bool>) -> Vec<String> {
    let mut v: Vec<String> = index
        .iter()
        .filter(|a| games.is_none_or(|g| a.game == g) && !a.category.is_empty())
        .map(|a| a.category.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The settings' and the filter sheet's part of a list's filter.
fn list_filter(st: &State, games: Option<bool>) -> Filter {
    Filter {
        games,
        only: st.only,
        min_rating: st.min_rating,
        hide_classic: !st.settings.show_classic,
        ..Filter::default()
    }
}

/// The filter of the list on screen.
fn current_filter(ui: &StoreApp, st: &State) -> Filter {
    let s = ui.global::<Store>();
    match s.get_page() {
        page::CATEGORY => st.cat.1.clone(),
        page::SEARCH => Filter {
            only: match s.get_search_chip() {
                1 => Only::Neo,
                2 => Only::Classic,
                _ => Only::All,
            },
            hide_classic: !st.settings.show_classic,
            ..Filter::default()
        },
        _ => {
            let mut f = list_filter(st, Some(s.get_tab() == 2));
            f.category = st
                .chips
                .get(s.get_chip().max(0) as usize)
                .filter(|c| !c.is_empty())
                .cloned();
            f
        }
    }
}

fn sheet_filter(ui: &StoreApp) -> (Only, f32) {
    let s = ui.global::<Store>();
    let only = match s.get_filter_only() {
        1 => Only::Neo,
        2 => Only::Classic,
        _ => Only::All,
    };
    let min = [0.0, 3.0, 4.0, 4.5][s.get_filter_rating().clamp(0, 3) as usize];
    (only, min)
}

fn find<'a>(st: &'a State, id: &str) -> Option<&'a Summary> {
    st.index.iter().find(|a| a.id == id)
}

/// The app page for a store id or `uid:<hex>` (an installed package the catalogue lacks shows what LIST knows).
fn open_app(ui: &StoreApp, st: &mut State, id: &str) -> bool {
    let summary = match AppRef::parse(id) {
        Some(AppRef::Id(id)) => find(st, &id).cloned(),
        Some(AppRef::Uid(uid)) => catalog::by_uid(&st.index, uid)
            .map(|i| st.index[i].clone())
            .or_else(|| {
                let p = st.installed.iter().find(|p| p.uid == uid)?;
                Some(Summary {
                    id: format!("uid:{uid:08x}"),
                    name: p.name.clone(),
                    version: p.version.clone(),
                    size: p.size,
                    uid: Some(uid),
                    ..Summary::default()
                })
            }),
        None => None,
    };
    let Some(a) = summary else {
        dprintln!("store: no app {}", id);
        return false;
    };
    let in_index = find(st, &a.id).is_some();
    st.fetch.forget_images();
    st.loaded = !in_index;
    st.shots.clear();
    if in_index {
        st.fetch.post(detail_job(st, &a.id));
    }
    st.detail = Detail {
        developer: a.developer.clone(),
        description: a.summary.clone(),
        app: a,
        ..Detail::default()
    };
    let s = ui.global::<Store>();
    s.set_shots(model(Vec::new()));
    s.set_shot(0);
    fill_app(ui, st);
    if s.get_page() != page::APP {
        go(ui, st, page::APP);
    }
    true
}

/// The app page, About and the buttons from the detail.
fn fill_app(ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    let d = &st.detail;
    let a = &d.app;
    let installed = installed_of(st, a);
    let icon = st.icons.get(&a.id).cloned().flatten();
    let mut info = view::app_info(d, &view::title_case(&a.category), icon, installed);
    if !st.loaded && d.developer.is_empty() {
        info.developer = view::title_case(&a.category).into();
    }
    s.set_app(info);
    let r = d.release();
    let pair = |k: &str, v: String, mono| Pair {
        key: k.into(),
        value: v.into(),
        mono,
    };
    let mut about = vec![pair(
        "Version",
        match r {
            Some(r) => format!("{} (code {})", a.version, r.code),
            None => a.version.clone(),
        },
        false,
    )];
    about.push(pair(
        "Size",
        format!("{} download", text::size(a.size)),
        false,
    ));
    if !a.format.is_empty() {
        about.push(pair(
            "Package",
            format!("{}-{}.{}", a.id, a.version, a.format),
            true,
        ));
    }
    if let Some(k) = &a.key {
        about.push(pair("App key", k.clone(), true));
    }
    if let Some(u) = a.uid {
        about.push(pair("UID", format!("0x{u:08X}"), true));
    }
    if !d.licence.is_empty() {
        about.push(pair("Licence", d.licence.clone(), false));
    }
    s.set_about(model(about));
    let caps = r.map(|r| r.caps.clone()).unwrap_or_else(|| d.caps.clone());
    s.set_about_caps(model(
        caps.iter()
            .map(|c| CapItem {
                name: c.as_str().into(),
                text: text::cap(c).into(),
            })
            .collect(),
    ));
    s.set_whats_new_title(format!("What's new in {}", a.version).into());
    s.set_whats_new(r.map(|r| r.notes.as_str()).unwrap_or("").into());
    fill_action(ui, st);
}

fn installed_of<'a>(st: &'a State, a: &Summary) -> Option<&'a Installed> {
    st.installed.iter().find(|p| Some(p.uid) == a.uid)
}

/// The app page's buttons: its install's state, else installed or not.
fn fill_action(ui: &StoreApp, st: &State) {
    let s = ui.global::<Store>();
    let a = &st.detail.app;
    let ours = !a.id.is_empty() && st.flow_id == a.id;
    let (act, progress) = match st.flow.as_ref().map(|f| &f.step) {
        Some(Step::Downloading { done, total }) if ours => (
            action::DOWNLOADING,
            if *total > 0 {
                *done as f32 / *total as f32
            } else {
                0.0
            },
        ),
        Some(_) if ours => (action::INSTALLING, 0.0),
        _ if matches!(&st.failed, Some(Again::Store(id)) if *id == a.id) => (action::RETRY, 0.0),
        _ if st.uninstalling.is_some() && installed_of(st, a).is_some() => {
            (action::INSTALLING, 0.0)
        }
        _ => match installed_of(st, a) {
            Some(p) if p.older_than(a) => (action::UPDATE, 0.0),
            Some(_) => (action::INSTALLED, 0.0),
            None => (action::INSTALL, 0.0),
        },
    };
    s.set_action(act);
    // Uninstall; a built-in app's Remove updates (an update on C:), or nothing (its ROM copy)
    s.set_remove(match installed_of(st, a) {
        Some(p) if p.system && p.updated() => 1,
        Some(p) if p.system => 2,
        _ => 0,
    });
    s.set_progress(progress);
    s.set_can_open(target(Some(a)).is_some());
    rate::fill(ui, st);
}

/// How an app is opened, if it can be.
fn target(a: Option<&Summary>) -> Option<Target> {
    let a = a?;
    if a.classic() {
        Some(Target::Classic(a.uid))
    } else {
        a.key.clone().map(Target::Neo)
    }
}

/// Open an installed app. A SIS app opens through the legacy bridge by its UID (`ACTION_OPEN_ENTRY`, which the
/// shell allows NeoStore since ST7); when the bridge doesn't list that UID (an app UID that differs from the package
/// UID), Classic apps' list opens instead.
fn open_target(app: &App, t: &Target) {
    let r = match t {
        Target::Neo(key) => app.open(key, 0, ""),
        Target::Classic(uid) => uid
            .ok_or(-1)
            .and_then(|u| {
                app.settings_action_with(neoui_proto::ipc::ACTION_OPEN_ENTRY, &u.to_le_bytes())
            })
            .or_else(|_| app.open(neoui_proto::apps::CLASSIC, 0, "")),
    };
    if let Err(e) = r {
        dprintln!("store: open failed {}", e);
    }
}

/// Install (or update) a store app: its page's release first, then the download.
fn start(app: &App, ui: &StoreApp, st: &mut State, id: &str) {
    if st.flow.is_some() || st.uninstalling.is_some() {
        if st.flow_id != id && !st.queue.iter().any(|q| q == id) {
            st.queue.push_back(id.into());
            note(app, "Waiting for the install before it", "");
        }
        return;
    }
    st.failed = None;
    if st.loaded && st.detail.app.id == id {
        let d = st.detail.clone();
        begin(app, ui, st, &d);
    } else if st.detail.app.id == id {
        // its page is on its way
        st.want = Some(id.into());
    } else {
        st.want = Some(id.into());
        st.fetch.post(detail_job(st, id));
    }
}

/// The download of `d`'s release, its approval written where NEOINST looks for it.
fn begin(app: &App, ui: &StoreApp, st: &mut State, d: &Detail) {
    let Some(r) = d.release() else {
        note(app, "No release to install", "");
        return;
    };
    if let (Some((payload, sig)), Some(path)) = (&r.approval, cache::approval_path(&r.sha256)) {
        let json = cache::approval_json(payload, sig);
        if let Err(e) = write(&st.fs, &path, json.as_bytes()) {
            dprintln!("store: no approval record ({})", e);
        }
    }
    // a built-in app's update goes on C: only (NS18)
    let system = installed_of(st, &d.app).is_some_and(|p| p.system);
    let drive = if system { b'C' } else { st.settings.drive };
    st.flow = Some(Flow::download(String::new(), drive));
    st.flow_id = d.app.id.clone();
    st.flow_sha = r.sha256.clone();
    st.flow_name = d.app.name.clone();
    st.noted = None;
    st.inst.post(Job::Download {
        sha256: r.sha256.clone(),
    });
    show_flow(app, ui, st);
}

/// A package from Files: VERIFY first.
fn start_file(app: &App, ui: &StoreApp, st: &mut State, path: String) {
    if st.flow.is_some() {
        note(app, "Another install is running", "");
        return;
    }
    st.failed = None;
    let f = Flow::file(path.clone(), st.settings.drive);
    st.flow_name = f.name();
    st.flow = Some(f);
    st.flow_id = String::new();
    st.noted = None;
    st.inst.post(Job::Verify(path));
    show_flow(app, ui, st);
}

fn install_job(f: &Flow, i: store_core::flow::Install) -> Job {
    Job::Install {
        path: f.path.clone(),
        drive: i.drive,
        caps: i.caps,
        flags: i.flags,
    }
}

/// A sheet's main button: the next sheet, or INSTALL.
fn confirm(app: &App, ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    let Some(f) = st.flow.as_mut() else { return };
    f.drive = if s.get_drive() == 1 { b'E' } else { b'C' };
    f.language = s.get_language().max(0) as usize;
    if let Some(i) = f.confirm() {
        st.inst.post(install_job(f, i));
    }
    show_flow(app, ui, st);
}

/// Cancel, a sheet put away, Back on the side-load page: the install stops before INSTALL (a download is stopped;
/// INSTALL itself runs to its end or its rollback).
fn cancel(app: &App, ui: &StoreApp, st: &mut State) {
    let Some(f) = st.flow.as_mut() else { return };
    match f.step {
        Step::Downloading { .. } => st.inst.cancel_download(),
        Step::Verifying | Step::Ask(_) => {}
        _ => return,
    }
    f.cancel();
    st.queue.clear();
    show_flow(app, ui, st);
}

fn retry(app: &App, ui: &StoreApp, st: &mut State) {
    match st.failed.take() {
        Some(Again::Store(id)) => start(app, ui, st, &id),
        Some(Again::File(path)) => start_file(app, ui, st, path),
        None => {}
    }
}

/// The install's step on screen: the sheets, the button, the shade; and its end.
fn show_flow(app: &App, ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    let Some(f) = st.flow.as_ref() else { return };
    if let Some(v) = &f.verified
        && !v.name.is_empty()
    {
        st.flow_name = v.name.clone();
    }
    match &f.step {
        Step::Ask(sheet) => {
            let v = f.verified.clone().unwrap_or_default();
            let listing = f
                .in_store
                .as_deref()
                .or(Some(st.flow_id.as_str()))
                .and_then(|id| find(st, id));
            let free = |d| st.fs.volume(d).map(|v| v.free.max(0) as u64).unwrap_or(0);
            let mut pkg = view::package(&v, &f.path, (free(2), free(4)), listing);
            if let Some(img) = listing.and_then(|a| st.icons.get(&a.id).cloned().flatten()) {
                pkg.icon = img;
                pkg.has_icon = true;
            }
            s.set_pkg(pkg);
            s.set_drive(i32::from(f.drive == b'E'));
            s.set_language(f.language as i32);
            match sheet {
                Sheet::Sideload | Sheet::InStore => {
                    s.set_in_store(*sheet == Sheet::InStore);
                    let file = f.path.rsplit(['\\', '/']).next().unwrap_or("");
                    s.set_title(file.into());
                    if s.get_page() != page::SIDELOAD {
                        go(ui, st, page::SIDELOAD);
                    }
                }
                Sheet::Options => s.set_options_open(true),
                Sheet::Consent => s.set_consent_open(true),
            }
        }
        Step::Downloading { .. } | Step::Verifying | Step::Installing { .. } => {
            if s.get_page() == page::SIDELOAD {
                back(ui, st);
            }
            progress_card(app, st);
        }
        Step::Done | Step::Failed { .. } | Step::Cancelled => end_flow(app, ui, st),
    }
    fill_action(ui, st);
}

/// The shade's progress card, posted again when the percent moves.
fn progress_card(app: &App, st: &mut State) {
    let Some(f) = st.flow.as_ref() else { return };
    let (what, pc) = match f.step {
        Step::Downloading { done, total } => (
            "Downloading",
            (done * 100).checked_div(total).unwrap_or(0).min(100) as u8,
        ),
        Step::Installing { percent, .. } => ("Installing", percent),
        // VERIFY is quick, and a file's sheets come next: no card yet
        _ => return,
    };
    if st.noted == Some(pc) {
        return;
    }
    st.noted = Some(pc);
    let _ = app.notify(&Notification {
        id: NOTE_ID,
        title: st.flow_name.clone(),
        text: format!("{what} · {pc} %"),
        progress: Some(pc),
        style: style::PROGRESS,
        flags: NOTIFY_ONGOING | NOTIFY_SILENT_UPDATE,
        ..Notification::default()
    });
}

/// Done: a toast and a shade card with Open. Failed: the dialog with Retry. Then Update all's next app.
fn end_flow(app: &App, ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    let Some(f) = st.flow.take() else { return };
    s.set_consent_open(false);
    s.set_options_open(false);
    if s.get_page() == page::SIDELOAD {
        back(ui, st);
    }
    let name = st.flow_name.clone();
    match &f.step {
        Step::Done => {
            let t = match find(st, &st.flow_id) {
                Some(a) => target(Some(a)),
                None => f
                    .verified
                    .as_ref()
                    .filter(|v| v.sis())
                    .map(|v| Target::Classic(Some(v.uid))),
            };
            note(
                app,
                &format!("{name} installed"),
                if t.is_some() { "Open" } else { "" },
            );
            let _ = app.notify(&Notification {
                id: NOTE_ID,
                title: name,
                text: "Installed".into(),
                actions: if t.is_some() {
                    vec!["Open".into()]
                } else {
                    Vec::new()
                },
                ..Notification::default()
            });
            st.opened = t;
            st.inst.post(Job::List);
        }
        Step::Failed { text, .. } => {
            let _ = app.cancel_notify(NOTE_ID);
            st.failed = Some(if f.from_store {
                Again::Store(st.flow_id.clone())
            } else {
                Again::File(f.path.clone())
            });
            let _ = app.query(&Query {
                text: format!("Couldn't install {name}\n{text}"),
                buttons: vec!["Retry".into(), "Close".into()],
                destructive: false,
            });
            st.asked = Asked::Failed;
            st.queue.clear();
        }
        _ => {
            let _ = app.cancel_notify(NOTE_ID);
        }
    }
    st.flow_id = String::new();
    fill_action(ui, st);
    next_in_queue(app, ui, st);
}

fn next_in_queue(app: &App, ui: &StoreApp, st: &mut State) {
    if st.flow.is_none()
        && st.want.is_none()
        && let Some(id) = st.queue.pop_front()
    {
        start(app, ui, st, &id);
    }
}

fn go(ui: &StoreApp, st: &mut State, to: i32) {
    let s = ui.global::<Store>();
    st.stack.push(s.get_page());
    s.set_page(to);
    refill(ui, st);
}

/// Back (the key or the header's arrow): on the side-load page it is Cancel.
fn go_back(app: &App, ui: &StoreApp, st: &mut State) {
    let asking = st
        .flow
        .as_ref()
        .is_some_and(|f| matches!(f.step, Step::Ask(_)));
    if ui.global::<Store>().get_page() == page::SIDELOAD && asking {
        cancel(app, ui, st);
    } else {
        back(ui, st);
    }
}

fn back(ui: &StoreApp, st: &mut State) {
    let s = ui.global::<Store>();
    let from = s.get_page();
    if from == page::TABS {
        return;
    }
    let to = st.stack.pop().unwrap_or(page::TABS);
    if from == page::APP && to != page::SCREENS && to != page::ABOUT {
        st.fetch.forget_images();
    }
    s.set_page(to);
    refill(ui, st);
}

fn describe(app: &App, ui: &StoreApp, st: &mut State) -> Result<(), i32> {
    let s = ui.global::<Store>();
    let page = Page {
        title: String::new(),
        can_back: s.get_page() != page::TABS || ui.global::<Kit>().get_layers() > 0,
        ..Page::default()
    };
    if page != st.shown {
        app.page(&page)?;
        st.shown = page;
    }
    Ok(())
}

fn note(app: &App, text: &str, action: &str) {
    let _ = app.note(text, action);
}

fn drive_text(d: u8) -> &'static str {
    if d == b'E' {
        "E: Mass memory"
    } else {
        "C: Phone memory"
    }
}

/// `/v1/apps/{id}` in the current channel.
pub(crate) fn detail_job(st: &State, id: &str) -> Job {
    Job::Get {
        path: format!("v1/apps/{id}{}", query(st)),
        tag: Tag::Detail(id.into(), st.settings.dev),
    }
}

/// The phone API's query for the index and app pages: the channel and the shell's protocol.
fn query(st: &State) -> String {
    cache::query(st.settings.dev, st.protocol)
}

/// The cached index of the channel (Development updates on or off), if its signature still holds.
fn cached_index(fs: &Fs, dev: bool) -> Vec<Summary> {
    let (index, sig) = cache::paths(dev);
    match (read(fs, index), read(fs, sig)) {
        (Some(body), Some(sig)) => cache::load(&body, &sig).unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn save(st: &State) {
    if let Err(e) = write(&st.fs, settings::PATH, st.settings.to_text().as_bytes()) {
        dprintln!("store: settings not saved ({})", e);
    }
}

fn read(fs: &Fs, path: &str) -> Option<Vec<u8>> {
    let f = File::open(fs, path, mode::READ | mode::SHARE_READERS_ONLY).ok()?;
    let n = usize::try_from(f.size().ok()?).ok()?;
    let mut buf = vec![0u8; n];
    let mut at = 0;
    while at < n {
        let got = f.read_at(at as i32, &mut buf[at..]).ok()?;
        if got == 0 {
            return None;
        }
        at += got;
    }
    Some(buf)
}

fn write(fs: &Fs, path: &str, data: &[u8]) -> Result<(), i32> {
    File::replace(fs, path, mode::WRITE)?.write(data)
}

fn sync_keyboard(app: &App, ui: &StoreApp, st: &mut State) {
    let kf = ui.global::<KeyboardFocus>();
    let want = (kf.get_open(), kf.get_seq(), kf.get_mode());
    let had = st.kb;
    if want.0 != had.0 || (want.0 && (want.1, want.2) != (had.1, had.2)) {
        st.kb = want;
        let mode = if want.0 {
            want.2.max(1)
        } else {
            proto::KEYBOARD_HIDDEN
        };
        let h = app.keyboard(mode).unwrap_or(0);
        kf.set_text_h(h as f32);
        ui.set_kb_h(h as f32);
    }
}

/// What the lists scrolled since the last frame (smooth-ui S2d), cleared for the next.
fn scrolled(ui: &StoreApp) -> ((i32, i32), Rect) {
    let sc = ui.global::<Scroll>();
    let moved = (sc.get_dy(), sc.get_lists());
    sc.set_dy(0);
    sc.set_lists(0);
    let list = Rect::new(
        sc.get_x() as i32,
        sc.get_y() as i32,
        sc.get_width() as u32,
        sc.get_height() as u32,
    );
    (moved, list)
}
