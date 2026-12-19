// SPDX-License-Identifier: GPL-3.0-only
// NeoStore v1, one snapshot per phone board (store-*, ST7) with the boards' sample data (made-up apps). Gestures
// (679 dp) unless the board is a Buttons one (store-b-*, 639 dp). One test: Slint's platform is per process.
// Ratings (ST8): rate, reviews, review-mine. Not here: the shade (the shell draws it). The dialogs of install-error and
// uninstall and the installed toast are the shell's (QUERY, NOTE): those shots show the page under them.
mod common;
use slint::{ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer};
use store_core::catalog::Installed;
use store_core::flow::Verified;
use store_core::{Detail, Platform, Summary};
use store_ui::view::{self, glyph, model, rgb, strings};
use store_ui::{AppItem, Pair, Store};

const GESTURES: u32 = 2037;
const BUTTONS: u32 = 1917;

struct Fx {
    s: Summary,
    tint: u32,
    glyph: i32,
}

#[allow(clippy::too_many_arguments)]
fn fx(
    id: &str,
    name: &str,
    dev: &str,
    size: u64,
    rating: f32,
    count: u64,
    s60: bool,
    game: bool,
    cat: &str,
    tint: u32,
    glyph: i32,
) -> Fx {
    Fx {
        s: Summary {
            id: id.into(),
            name: name.into(),
            developer: dev.into(),
            size,
            rating: Some(rating),
            rating_count: count,
            platform: if s60 { Platform::S60 } else { Platform::Neo },
            game,
            category: cat.into(),
            version: "1.0".into(),
            ..Summary::default()
        },
        tint,
        glyph,
    }
}

fn catalogue() -> Vec<Fx> {
    use glyph::*;
    vec![
        fx(
            "tasks",
            "Tasks",
            "Hayk Studio",
            1_400_000,
            4.7,
            1200,
            false,
            false,
            "productivity",
            0x22b46a,
            CHECK,
        ),
        fx(
            "weather",
            "Weather",
            "Ararat Labs",
            2_100_000,
            4.4,
            860,
            false,
            false,
            "tools",
            0x1a9fb5,
            GLOBE,
        ),
        fx(
            "podcasts",
            "Podcasts",
            "Sevan Audio",
            3_800_000,
            4.5,
            412,
            false,
            false,
            "media",
            0x7c4ddb,
            NOTE,
        ),
        fx(
            "converter",
            "Converter",
            "Dilijan Dev",
            600_000,
            4.2,
            97,
            false,
            false,
            "tools",
            0xd6407f,
            REFRESH,
        ),
        fx(
            "frozen-bubble",
            "Frozen Bubble",
            "Frozen Bubble team",
            4_600_000,
            4.8,
            2300,
            true,
            true,
            "puzzle",
            0x3d8bfd,
            GAMEPAD,
        ),
        fx(
            "xplore",
            "X-plore",
            "Lonely Cat Games",
            900_000,
            4.6,
            3100,
            true,
            false,
            "tools",
            0xd99a1e,
            FOLDER,
        ),
        fx(
            "putty",
            "PuTTY for Symbian",
            "S2 PuTTY project",
            700_000,
            4.3,
            540,
            true,
            false,
            "tools",
            0x5b6270,
            KEY,
        ),
        fx(
            "scummvm",
            "ScummVM",
            "ScummVM team",
            5_200_000,
            4.5,
            1100,
            true,
            true,
            "adventure",
            0x8b4fd8,
            GAMEPAD,
        ),
        fx(
            "2048",
            "2048",
            "Gyumri Games",
            800_000,
            4.6,
            1900,
            false,
            true,
            "puzzle",
            0xe8833a,
            APPS,
        ),
        fx(
            "sudoku",
            "Sudoku",
            "Hayk Studio",
            1_000_000,
            4.4,
            640,
            false,
            true,
            "puzzle",
            0x3d8bfd,
            APPS,
        ),
        fx(
            "gpsvp",
            "gpsVP",
            "gpsVP project",
            1_800_000,
            4.1,
            300,
            true,
            false,
            "maps",
            0x22a05a,
            GLOBE,
        ),
        // built-in apps (NS18): NeoStore updates them
        fx(
            "files",
            "Files",
            "NeoSymbian",
            2_100_000,
            4.6,
            210,
            false,
            false,
            "system",
            0x5b6270,
            FOLDER,
        ),
        fx(
            "clock",
            "Clock",
            "NeoSymbian",
            900_000,
            4.5,
            150,
            false,
            false,
            "system",
            0x7c4ddb,
            APPS,
        ),
    ]
}

fn row(f: &Fx) -> AppItem {
    AppItem {
        tint: rgb(f.tint),
        glyph: f.glyph,
        ..view::item(&f.s, None)
    }
}

fn find<'a>(c: &'a [Fx], id: &str) -> &'a Fx {
    c.iter().find(|f| f.s.id == id).unwrap()
}

fn rows(c: &[Fx], ids: &[&str]) -> ModelRc<AppItem> {
    model(ids.iter().map(|id| row(find(c, id))).collect())
}

/// A made-up screenshot: the app's colour, a header bar and list rows (the boards' placeholder shots).
fn shot(tint: u32, bright: bool) -> Image {
    let (w, h) = (240u32, 480u32);
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    let (r, g, b) = ((tint >> 16) as u8, (tint >> 8) as u8, tint as u8);
    let mix = |c: u8, f: f32| (f32::from(c) * f) as u8;
    for (i, px) in buf.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = (i as u32 % w, i as u32 / w);
        let f = if bright {
            0.75 - y as f32 / h as f32 * 0.6
        } else {
            0.25
        };
        let base = if bright {
            (mix(r, f), mix(g, f), mix(b, f))
        } else {
            (0x2a, 0x2e, 0x35)
        };
        let row = (y + 10) % 44;
        let bar = x > 20 && x < 220 && y > 20 && ((y < 60) || (row < 10 && y < 440));
        *px = if bar {
            Rgba8Pixel {
                r: base.0.saturating_add(50),
                g: base.1.saturating_add(50),
                b: base.2.saturating_add(50),
                a: 255,
            }
        } else {
            Rgba8Pixel {
                r: base.0,
                g: base.1,
                b: base.2,
                a: 255,
            }
        };
    }
    Image::from_rgba8(buf)
}

fn tasks_detail(c: &[Fx]) -> Detail {
    let t = &find(c, "tasks").s;
    Detail {
        app: Summary {
            version: "1.3.0".into(),
            ..t.clone()
        },
        developer: "Hayk Studio".into(),
        description: "A simple to-do list with due dates, reminders through the shade and a home widget. Built for NeoSymbian with the neoui kit.".into(),
        histogram: [10, 10, 30, 120, 830],
        ..Detail::default()
    }
}

fn frozen_detail(c: &[Fx]) -> Detail {
    let f = &find(c, "frozen-bubble").s;
    Detail {
        app: Summary {
            version: "1.2.0".into(),
            ..f.clone()
        },
        developer: "Frozen Bubble team".into(),
        description: "The classic bubble shooter, rebuilt for S60 phones. Aim, fire and clear the board before the ceiling drops. Plays with the Gamepad key pad.".into(),
        licence: "GPL-2.0".into(),
        histogram: [20, 20, 40, 150, 770],
        ..Detail::default()
    }
}

fn set_app(
    ui: &store_ui::StoreApp,
    c: &[Fx],
    d: &Detail,
    category: &str,
    installed: Option<&Installed>,
) {
    let s = ui.global::<Store>();
    let id = d.app.id.as_str();
    let mut info = view::app_info(d, category, None, installed);
    info.tint = rgb(find(c, id).tint);
    info.glyph = find(c, id).glyph;
    if d.app.classic() {
        info.classic_line = "S60 3rd Edition · GPL-2.0 · Symbian Signed (expired 2012)".into();
    }
    s.set_app(info);
    let tint = find(c, id).tint;
    s.set_shots(model(vec![
        shot(tint, true),
        shot(tint, false),
        shot(0x3a3f47, false),
    ]));
    s.set_shot(0);
    s.set_page(3);
}

fn tasks_installed() -> Installed {
    Installed {
        uid: 0xE100_0014,
        name: "Tasks".into(),
        version: "1.3.0".into(),
        drive: b'C',
        size: 1_600_000,
        store: true,
        ..Installed::default()
    }
}

fn reset(s: &Store) {
    s.set_page(0);
    s.set_tab(0);
    s.set_action(0);
    s.set_progress(0.0);
    s.set_filter_open(false);
    s.set_consent_open(false);
    s.set_options_open(false);
    s.set_in_store(false);
    s.set_results(false);
    s.set_query("".into());
    s.set_discover_state(0);
    s.set_drive(0);
    s.set_language(0);
}

#[test]
fn boards() {
    let shot_ = common::app();
    let ui = &shot_.ui;
    let s = ui.global::<Store>();
    let c = catalogue();

    // Discover (store-discover, b-discover)
    s.set_banner_title("Classic games are back".into());
    s.set_banner_text("Frozen Bubble, ScummVM and more run in Classic apps.".into());
    s.set_banner_count(4);
    s.set_new_apps(rows(&c, &["tasks", "weather", "podcasts", "converter"]));
    s.set_classic_apps(rows(&c, &["frozen-bubble", "xplore", "putty", "scummvm"]));
    s.set_top_apps(rows(&c, &["frozen-bubble", "tasks", "xplore"]));
    let upd = Installed {
        uid: 2,
        name: "Weather".into(),
        version: "0.9.2".into(),
        drive: b'C',
        size: 2_300_000,
        store: true,
        ..Installed::default()
    };
    let mut wx = find(&c, "weather").s.clone();
    wx.version = "1.0.0".into();
    wx.size = 2_300_000;
    let ups = |f: &Fx, from: &str, to: &str, size: u64| {
        let p = Installed {
            version: from.into(),
            ..upd.clone()
        };
        let a = Summary {
            version: to.into(),
            size,
            ..f.s.clone()
        };
        AppItem {
            tint: rgb(f.tint),
            glyph: f.glyph,
            ..view::update_item(&p, &a, None)
        }
    };
    s.set_updates(model(vec![
        ups(find(&c, "weather"), "0.9.2", "1.0.0", 2_300_000),
        ups(find(&c, "xplore"), "1.58", "1.64", 1_000_000),
        ups(find(&c, "podcasts"), "1.0.1", "1.1.0", 3_900_000),
    ]));
    reset(&s);
    shot_.shoot("store-discover");
    s.set_discover_state(1);
    shot_.shoot("store-discover-loading");
    s.set_discover_state(2);
    shot_.shoot("store-offline");
    s.set_discover_state(0);
    shot_.resize(BUTTONS);
    shot_.shoot("store-b-discover");
    shot_.resize(GESTURES);

    // the ⋮ menu (store-menu): a tap on ⋮ at the header's right
    shot_.press(1080.0 - 72.0, 72.0, 80);
    shot_.shoot("store-menu");
    shot_.press(540.0, 1900.0, 80);
    shot_.tick();

    // Apps, Games (chips, the sorted list), the filter sheet
    s.set_tab(1);
    s.set_chips(strings(&["All", "Tools", "Media", "Productivity", "Maps"]));
    s.set_chip(0);
    s.set_list(rows(
        &c,
        &[
            "tasks",
            "xplore",
            "weather",
            "putty",
            "podcasts",
            "gpsvp",
            "converter",
        ],
    ));
    shot_.shoot("store-apps");
    s.set_filter_show("Show 18 apps".into());
    s.set_filter_open(true);
    shot_.shoot("store-filter");
    s.set_filter_open(false);
    s.set_tab(2);
    s.set_chips(strings(&["All", "Puzzle", "Arcade", "Adventure", "Cards"]));
    s.set_list(rows(&c, &["frozen-bubble", "2048", "scummvm", "sudoku"]));
    shot_.shoot("store-games");

    // a category
    s.set_tab(1);
    s.set_page(1);
    s.set_title("Tools".into());
    s.set_list_note("14 apps · 6 Classic S60".into());
    s.set_list(rows(&c, &["weather", "xplore", "putty", "converter"]));
    shot_.shoot("store-category");
    s.set_list_note("Sorted by rating".into());

    // search: recent and categories, then results
    s.set_page(2);
    s.set_recent(strings(&["frozen", "file manager", "ssh"]));
    s.set_categories(view::chip_rows(
        &[
            "Tools",
            "Media",
            "Productivity",
            "Maps",
            "Puzzle",
            "Arcade",
            "Classic S60",
        ]
        .map(String::from),
    ));
    shot_.shoot("store-search");
    s.set_query("bubble".into());
    s.set_results(true);
    s.set_search_chip(0);
    s.set_list(rows(&c, &["frozen-bubble", "2048", "scummvm"]));
    s.set_results_note("3 results for “bubble” in names, developers and descriptions.".into());
    shot_.shoot("store-search-results");
    reset(&s);

    // the app page and its states
    let tasks = tasks_detail(&c);
    set_app(ui, &c, &tasks, "Productivity", None);
    shot_.shoot("store-app");
    shot_.resize(BUTTONS);
    shot_.shoot("store-b-app");
    shot_.resize(GESTURES);
    s.set_action(1);
    s.set_progress(0.46);
    shot_.shoot("store-downloading");
    s.set_action(2);
    shot_.shoot("store-installing");
    // the consent sheet over the page
    s.set_action(0);
    let v = Verified::parse(
        "uid=e1000014\nname=Tasks\nvendor=Hayk Studio\nversion=1.3.0\nkind=npk\ncaps=ReadUserData,NetworkServices\nsigner=store\nsize=1400000\n",
    );
    let mut pkg = view::package(
        &v,
        "C:\\private\\e0009004\\dl\\x.pkg",
        (5_100_000_000, 21_000_000_000),
        Some(&tasks.app),
    );
    pkg.tint = rgb(0x22b46a);
    pkg.glyph = glyph::CHECK;
    s.set_pkg(pkg);
    s.set_consent_open(true);
    shot_.shoot("store-consent");
    s.set_consent_open(false);
    shot_.tick();
    // installed (the toast is the shell's) and the installed page
    set_app(ui, &c, &tasks, "Productivity", Some(&tasks_installed()));
    s.set_action(3);
    shot_.shoot("store-installed");
    shot_.shoot("store-app-installed");
    // the error (the dialog is the shell's QUERY): Retry
    s.set_action(4);
    shot_.shoot("store-install-error");
    // a built-in app with an update on C: (ST15): Remove updates, never Uninstall
    let files = Detail {
        app: Summary {
            version: "0.3.9".into(),
            ..find(&c, "files").s.clone()
        },
        developer: "NeoSymbian".into(),
        description: "Browse the phone's memory and the card, open pictures, music, videos and PDFs, and unpack archives.".into(),
        licence: "GPL-3.0-only".into(),
        histogram: [5, 5, 10, 40, 150],
        ..Detail::default()
    };
    let files_update = Installed {
        uid: 0xE000_6001,
        name: "Files".into(),
        version: "0.3.9".into(),
        drive: b'C',
        size: 2_100_000,
        store: true,
        code: Some(2612180900),
        system: true,
    };
    set_app(ui, &c, &files, "Built-in apps", Some(&files_update));
    s.set_action(3);
    s.set_remove(1);
    shot_.shoot("store-app-system");
    s.set_remove(0);
    // a classic app
    let fb = frozen_detail(&c);
    set_app(ui, &c, &fb, "Games", None);
    s.set_action(0);
    shot_.shoot("store-app-classic");
    // a SIS's options
    let v = Verified::parse(
        "uid=10205f2a\nname=Frozen Bubble\nvendor=Frozen Bubble team\nversion=1.2.0\nkind=sis\ncaps=\nsigner=store\nsize=4600000\n\
         text=Frozen Bubble is free software under the GPL.\\nContinue?\nlanguages=01,02\n",
    );
    s.set_pkg(view::package(
        &v,
        "x.sis",
        (5_100_000_000, 21_000_000_000),
        None,
    ));
    s.set_options_open(true);
    shot_.shoot("store-sis-options");
    s.set_options_open(false);
    shot_.tick();

    // screenshots and About
    set_app(ui, &c, &tasks, "Productivity", None);
    s.set_page(4);
    s.set_title("1 of 3".into());
    shot_.shoot("store-screens");
    s.set_page(5);
    s.set_title("About Tasks".into());
    let pair = |k: &str, v: &str, mono| Pair {
        key: k.into(),
        value: v.into(),
        mono,
    };
    s.set_about(model(vec![
        pair("Version", "1.3.0 (code 13) · 12 Nov 2026", false),
        pair("Size", "1.4 MB download · 1.6 MB installed", false),
        pair("Package", "tasks-1.3.0.npk", true),
        pair("App key", "tasks", true),
        pair("UID", "0xE1000014", true),
        pair("Needs", "NeoSymbian protocol 1.12 or later", false),
        pair("Licence", "Apache-2.0 · source on GitHub", false),
    ]));
    s.set_about_caps(model(vec![
        store_ui::CapItem {
            name: "ReadUserData".into(),
            text: "Read your contacts and calendar".into(),
        },
        store_ui::CapItem {
            name: "NetworkServices".into(),
            text: "Use the internet to sync tasks".into(),
        },
    ]));
    s.set_whats_new_title("What's new in 1.3.0".into());
    s.set_whats_new(
        "Reminders ring with the phone locked. Home widget shows the next three tasks.".into(),
    );
    shot_.shoot("store-about");

    // side-loads from Files
    let free = (5_100_000_000, 21_000_000_000);
    let v = Verified::parse(
        "uid=10205f2b\nname=X-plore\nvendor=Lonely Cat Games\nversion=1.64.0\nkind=sis\ncaps=\nsigner=sideload\nsize=500000\n",
    );
    let mut pkg = view::package(&v, "E:\\Downloads\\Xplore.sisx", free, None);
    pkg.tint = rgb(0x3d8bfd);
    s.set_pkg(pkg);
    s.set_page(8);
    s.set_title("Xplore.sisx".into());
    s.set_drive(1);
    shot_.shoot("store-sideload-sis");
    let v = Verified::parse(
        "uid=10205f2a\nname=Frozen Bubble\nvendor=Frozen Bubble team\nversion=1.2.0\nkind=sis\ncaps=\nsigner=sideload\nsize=1300000\n",
    );
    let mut pkg = view::package(&v, "E:\\Downloads\\fbubble.sisx", free, None);
    pkg.tint = rgb(0x1aa0b8);
    s.set_pkg(pkg);
    s.set_title("fbubble.sisx".into());
    s.set_in_store(true);
    shot_.shoot("store-sideload-instore");
    s.set_in_store(false);
    let v = Verified::parse(
        "uid=e1000020\nname=2048\nvendor=Gyumri Games\nversion=1.2.0-beta\nkind=npk\ncaps=NetworkServices\nsigner=sideload\nsize=800000\n",
    );
    let mut pkg = view::package(&v, "E:\\Downloads\\2048-1.2.0-beta.npk", free, None);
    pkg.tint = rgb(0xe8833a);
    s.set_pkg(pkg);
    s.set_title("2048-1.2.0-beta.npk".into());
    s.set_drive(0);
    shot_.shoot("store-sideload");
    reset(&s);

    // Installed apps (the uninstall dialog is the shell's QUERY over it)
    s.set_page(6);
    s.set_library_chip(0);
    let lib = |f: &Fx, version: &str, size: u64, drive: u8, store: bool| {
        let p = Installed {
            uid: 9,
            name: f.s.name.clone(),
            version: version.into(),
            drive,
            size,
            store,
            ..Installed::default()
        };
        AppItem {
            tint: rgb(f.tint),
            glyph: f.glyph,
            ..view::library_item(&p, Some(&f.s), None)
        }
    };
    let sys = |f: &Fx, version: &str, size: u64, drive: u8| {
        let p = Installed {
            version: version.into(),
            drive,
            size,
            store: drive != b'Z',
            system: true,
            ..Installed::default()
        };
        AppItem {
            tint: rgb(f.tint),
            glyph: f.glyph,
            ..view::library_item(&p, Some(&f.s), None)
        }
    };
    s.set_installed(model(vec![
        lib(find(&c, "tasks"), "1.3.0", 1_600_000, b'C', true),
        lib(find(&c, "frozen-bubble"), "1.2.0", 4_600_000, b'C', true),
        lib(find(&c, "xplore"), "1.58", 900_000, b'E', true),
        lib(find(&c, "weather"), "0.9.2", 2_300_000, b'C', true),
        lib(find(&c, "2048"), "1.2.0-beta", 800_000, b'C', false),
        // built-in apps (ST15): the ROM copy, and one with an update on C:
        sys(find(&c, "clock"), "0.2.412", 0, b'Z'),
        sys(find(&c, "files"), "0.3.9", 2_100_000, b'C'),
    ]));
    shot_.shoot("store-library");
    shot_.shoot("store-uninstall");

    // Updates, then none
    s.set_page(0);
    s.set_tab(3);
    s.set_updates_title("4 updates".into());
    s.set_updates_note("9.3 MB · on Wi-Fi only".into());
    let mut list: Vec<AppItem> = slint::Model::iter(&s.get_updates()).collect();
    let files_rom = Installed {
        uid: 0xE000_6001,
        name: "files".into(),
        version: "0.3.7".into(),
        drive: b'Z',
        size: 0,
        store: false,
        code: Some(2612161530),
        system: true,
    };
    let f = find(&c, "files");
    list.push(AppItem {
        tint: rgb(f.tint),
        glyph: f.glyph,
        ..view::update_item(
            &files_rom,
            &Summary {
                version: "0.3.9".into(),
                ..f.s.clone()
            },
            None,
        )
    });
    s.set_updates(model(list));
    let cur = |f: &Fx, version: &str| {
        let p = Installed {
            uid: 9,
            name: f.s.name.clone(),
            version: version.into(),
            drive: b'C',
            size: 0,
            store: true,
            ..Installed::default()
        };
        AppItem {
            tint: rgb(f.tint),
            glyph: f.glyph,
            ..view::current_item(&p, Some(&f.s), None)
        }
    };
    let clock = find(&c, "clock");
    let clock_rom = Installed {
        name: "clock".into(),
        version: "0.2.412".into(),
        drive: b'Z',
        system: true,
        ..Installed::default()
    };
    s.set_current(model(vec![
        cur(find(&c, "tasks"), "1.3.0"),
        cur(find(&c, "frozen-bubble"), "1.2.0"),
        AppItem {
            tint: rgb(clock.tint),
            glyph: clock.glyph,
            ..view::current_item(&clock_rom, Some(&clock.s), None)
        },
    ]));
    shot_.shoot("store-updates");
    s.set_updates(model(vec![]));
    s.set_current(model(vec![]));
    s.set_checked_note("Checked 10:20 · 9 apps installed".into());
    shot_.shoot("store-updates-empty");

    // Settings
    s.set_tab(0);
    s.set_page(7);
    s.set_device_key("9C41…E07B".into());
    shot_.shoot("store-settings");

    // ratings (ST8): the Rate sheet over the installed page, the reviews, then with this phone's own
    let now = 1_797_430_800;
    set_app(ui, &c, &frozen_detail(&c), "Games", None);
    s.set_action(3);
    s.set_can_rate(true);
    s.set_rate_stars(4);
    s.set_rate_text("Runs great with the Gamepad pad. Sound works now.".into());
    s.set_rate_open(true);
    shot_.shoot("store-rate");
    s.set_rate_open(false);
    shot_.tick();
    let review = |device: &str, stars: u8, version: &str, days: i64, text: &str| {
        view::review_item(
            &store_core::rating::Review {
                device: device.into(),
                stars,
                version: version.into(),
                updated: now - days * 86_400,
                text: text.into(),
                ..Default::default()
            },
            now,
        )
    };
    s.set_reviews(model(vec![
        review(
            "A7E0",
            5,
            "1.2.0",
            2,
            "Exactly how I remember it on my N95. The Gamepad pad makes it playable.",
        ),
        review(
            "51C8",
            4,
            "1.2.0",
            7,
            "Runs smoothly, but there is no sound on my Pixel yet.",
        ),
        review("3F2A", 5, "1.1.0", 21, "Kids love it."),
    ]));
    s.set_review_sort(0);
    s.set_page(9);
    s.set_can_rate(false);
    shot_.shoot("store-reviews");
    let mine = store_core::rating::Rating {
        app: "frozen-bubble".into(),
        stars: 4,
        version: "1.2.0".into(),
        ts: now - 3600,
        text: "Runs great with the Gamepad pad. Sound works now.".into(),
    };
    s.set_mine(view::mine_item(&mine, "9C41", now));
    s.set_mine_editable(true);
    s.set_rated(true);
    shot_.shoot("store-review-mine");
}
