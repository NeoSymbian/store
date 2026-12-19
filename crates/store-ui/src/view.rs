// SPDX-License-Identifier: GPL-3.0-only
//! store-core's model as the screens' rows and pages: the words on each line, the placeholder icons, the capability
//! texts. One place, so the app and the snapshots show the same thing.

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use slint::{Color, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};
use store_core::catalog::Installed;
use store_core::flow::Verified;
use store_core::rating::{self, Rating, Review};
use store_core::{Detail, Summary, text};

use crate::{AppInfo, AppItem, CapItem, Package, ReviewItem};

/// The glyphs of `Icons.get` (parts.slint).
pub mod glyph {
    pub const APPS: i32 = 0;
    pub const CHECK: i32 = 1;
    pub const GLOBE: i32 = 2;
    pub const NOTE: i32 = 3;
    pub const REFRESH: i32 = 4;
    pub const GAMEPAD: i32 = 5;
    pub const FOLDER: i32 = 6;
    pub const KEY: i32 = 7;
}

/// The tiles' colours for apps without an icon (the boards' palette).
const TINTS: [u32; 8] = [
    0x22b46a, 0x1aa0b8, 0x7c4ddb, 0xd6407f, 0x3d8bfd, 0xd99a1e, 0x5b6270, 0xe8833a,
];

pub fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(v)))
}

pub fn strings<S: AsRef<str>>(v: &[S]) -> ModelRc<SharedString> {
    model(v.iter().map(|s| SharedString::from(s.as_ref())).collect())
}

pub fn rgb(c: u32) -> Color {
    Color::from_argb_encoded(0xff00_0000 | c)
}

/// A placeholder tile for an app without an icon: a colour from its id and a gamepad for games, else the grid.
pub fn placeholder(id: &str, game: bool) -> (Color, i32) {
    let h = id.bytes().fold(2_166_136_261u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(16_777_619)
    });
    let g = if game { glyph::GAMEPAD } else { glyph::APPS };
    (rgb(TINTS[(h % 8) as usize]), g)
}

/// `/img/{sha256}?w=N&fmt=argb`'s raw pixels (A, R, G, B per pixel, row by row) as an image `w` wide.
pub fn argb_image(bytes: &[u8], w: u32) -> Option<Image> {
    let n = bytes.len() / 4;
    if w == 0 || n == 0 || !n.is_multiple_of(w as usize) || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let h = (n / w as usize) as u32;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    for (px, s) in buf
        .make_mut_slice()
        .iter_mut()
        .zip(bytes.as_chunks::<4>().0)
    {
        *px = Rgba8Pixel {
            r: s[1],
            g: s[2],
            b: s[3],
            a: s[0],
        };
    }
    Some(Image::from_rgba8(buf))
}

/// A category's name from its slug when the categories list doesn't have it (`tools` → `Tools`).
pub fn title_case(slug: &str) -> String {
    let mut c = slug.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn base(a: &Summary, icon: Option<Image>) -> AppItem {
    let (tint, g) = placeholder(&a.id, a.game);
    AppItem {
        id: a.id.as_str().into(),
        name: a.name.as_str().into(),
        rating: a.rating.unwrap_or(0.0),
        rating_text: a.rating.map(text::rating).unwrap_or_default().into(),
        count_text: text::count(a.rating_count).into(),
        classic: a.classic(),
        has_icon: icon.is_some(),
        icon: icon.unwrap_or_default(),
        tint,
        glyph: g,
        ..AppItem::default()
    }
}

/// A catalogue row (Apps, Games, a category, search, Discover's tiles): `Developer · 1.4 MB`, Get. Without a
/// developer (the index doesn't carry one) the category stands in.
pub fn item(a: &Summary, icon: Option<Image>) -> AppItem {
    let who = if a.developer.is_empty() {
        title_case(&a.category)
    } else {
        a.developer.clone()
    };
    AppItem {
        line: format!("{who} · {}", text::size(a.size)).into(),
        action: "Get".into(),
        ..base(a, icon)
    }
}

/// The same row for an app that is installed: Open (or Update when the index has a newer one).
pub fn item_installed(a: &Summary, icon: Option<Image>, update: bool) -> AppItem {
    AppItem {
        action: if update { "Update" } else { "Open" }.into(),
        action_flat: !update,
        ..item(a, icon)
    }
}

/// An installed package as Installed apps lists it: `1.3.0 · 1.6 MB · C:` or `1.2.0-beta · side-loaded`, a chevron.
/// `a` is its catalogue entry, if it has one; else NEOINST's name stands.
pub fn library_item(p: &Installed, a: Option<&Summary>, icon: Option<Image>) -> AppItem {
    let line = if p.store {
        format!(
            "{} · {} · {}:",
            p.version,
            text::size(p.size),
            p.drive as char
        )
    } else {
        format!("{} · side-loaded", p.version)
    };
    let mut it = match a {
        Some(a) => base(a, icon),
        None => {
            let (tint, g) = placeholder(&p.name, false);
            AppItem {
                id: format!("uid:{:08x}", p.uid).into(),
                name: p.name.as_str().into(),
                tint,
                glyph: g,
                ..AppItem::default()
            }
        }
    };
    it.line = line.into();
    it.chevron = true;
    it
}

/// Updates' row: `0.9.2 → 1.0.0 · 2.3 MB`, Update.
pub fn update_item(p: &Installed, a: &Summary, icon: Option<Image>) -> AppItem {
    AppItem {
        line: format!("{} → {} · {}", p.version, a.version, text::size(a.size)).into(),
        action: "Update".into(),
        ..base(a, icon)
    }
}

/// Updates' "Installed" row: `1.3.0 · C:` (`· Classic apps` for a classic app), Open.
pub fn current_item(p: &Installed, a: Option<&Summary>, icon: Option<Image>) -> AppItem {
    let mut it = library_item(p, a, icon);
    it.line = if it.classic {
        format!("{} · {}: · Classic apps", p.version, p.drive as char)
    } else {
        format!("{} · {}:", p.version, p.drive as char)
    }
    .into();
    it.chevron = false;
    it.action = "Open".into();
    it.action_flat = true;
    it
}

pub fn caps(names: &[String]) -> ModelRc<CapItem> {
    model(
        names
            .iter()
            .map(|n| CapItem {
                name: n.as_str().into(),
                text: text::cap(n).into(),
            })
            .collect(),
    )
}

/// The app page: `category` is the category's name, `installed` what NEOINST has of it.
pub fn app_info(
    d: &Detail,
    category: &str,
    icon: Option<Image>,
    installed: Option<&Installed>,
) -> AppInfo {
    let a = &d.app;
    let (tint, g) = placeholder(&a.id, a.game);
    let total: u64 = d.histogram.iter().sum();
    let histogram: Vec<f32> = d
        .histogram
        .iter()
        .rev()
        .map(|n| {
            if total == 0 {
                0.0
            } else {
                *n as f32 / total as f32
            }
        })
        .collect();
    let classic_line = if a.classic() {
        let r = d.release();
        let mut parts: Vec<String> = Vec::new();
        if !d.licence.is_empty() && !d.licence.starts_with("LicenseRef-") {
            parts.push(d.licence.clone());
        }
        if let Some(r) = r
            && !r.vendor.is_empty()
        {
            parts.push(format!("from {}", r.vendor));
        }
        parts.push(String::from("certificate shown, not trusted"));
        parts.join(" · ")
    } else {
        String::new()
    };
    // NS24: the release's Pixel run, else the index's grade; a classic app without either is untested
    let compat = d.release().and_then(|r| r.compat.as_ref());
    let grade = match (a.classic(), compat, &a.grade) {
        (false, ..) => "",
        (true, Some(c), _) => c.grade.as_str(),
        (true, None, Some(g)) => g.as_str(),
        (true, None, None) => "untested",
    };
    let (tested, issues) = match compat {
        Some(c) if c.grade != "untested" => {
            let parts: Vec<&str> = [&c.device, &c.tested_build, &c.tested_at]
                .into_iter()
                .map(String::as_str)
                .filter(|p| !p.is_empty())
                .collect();
            let tested = if parts.is_empty() {
                String::new()
            } else {
                format!("Tested on {}", parts.join(" · "))
            };
            let issues: Vec<String> = c.issues.iter().map(|i| format!("•  {i}")).collect();
            (tested, issues.join("\n"))
        }
        _ => (String::new(), String::new()),
    };
    let installed_line = installed
        .map(|p| {
            format!(
                "Installed on {}: · v{} · {}",
                p.drive as char,
                p.version,
                text::size(p.size)
            )
        })
        .unwrap_or_default();
    AppInfo {
        id: a.id.as_str().into(),
        name: a.name.as_str().into(),
        developer: d.developer.as_str().into(),
        classic: a.classic(),
        has_icon: icon.is_some(),
        icon: icon.unwrap_or_default(),
        tint,
        glyph: g,
        rating: a.rating.unwrap_or(0.0),
        rating_text: a.rating.map(text::rating).unwrap_or_default().into(),
        count_text: if a.rating_count == 0 {
            "No ratings".into()
        } else {
            format!("{} ratings", text::count(a.rating_count)).into()
        },
        size: text::size(a.size).into(),
        version: a.version.as_str().into(),
        price: "Free".into(),
        category: category.into(),
        description: d.description.as_str().into(),
        classic_line: classic_line.into(),
        installed_line: installed_line.into(),
        histogram: model(histogram),
        grade: grade.into(),
        tested: tested.into(),
        issues: issues.into(),
    }
}

/// The sideload page and the install sheets for a verified package. `path` is the file's; `free` the two drives'
/// free space; `listing` its catalogue entry (the store's name and icon colour).
pub fn package(v: &Verified, path: &str, free: (u64, u64), listing: Option<&Summary>) -> Package {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let ext = file.rsplit('.').next().unwrap_or("").to_uppercase();
    let (tint, g) = match listing {
        Some(a) => placeholder(&a.id, a.game),
        None => placeholder(&v.name, false),
    };
    let signer = match v.signer {
        store_core::flow::Signer::Store => String::from("NeoStore (reviewed)"),
        _ if v.sis() => String::from("Symbian Signed (expired 2012): shown, not trusted"),
        _ => String::from("The developer's key"),
    };
    let reviewed = if v.signer == store_core::flow::Signer::Store {
        format!("{} · reviewed by NeoStore", v.vendor)
    } else {
        v.vendor.clone()
    };
    Package {
        name: v.name.as_str().into(),
        vendor: v.vendor.as_str().into(),
        line: format!("Version {} · {} · {ext}", v.version, text::size(v.size)).into(),
        file_name: file.into(),
        source: path.into(),
        signer: signer.into(),
        runs_in: if v.sis() { "Classic apps" } else { "" }.into(),
        reviewed: reviewed.into(),
        icon: Image::default(),
        has_icon: false,
        tint,
        glyph: g,
        caps: caps(&v.caps),
        note: v.texts.join("\n\n").into(),
        languages: strings(&v.languages.iter().map(|l| language(l)).collect::<Vec<_>>()),
        size_text: text::size(v.size).into(),
        c_free: format!("{} free", text::size(free.0)).into(),
        e_free: format!("{} free", text::size(free.1)).into(),
    }
}

/// A SIS language code's name (Symbian TLanguage numbers; the codes VERIFY lists).
pub fn language(code: &str) -> String {
    let name = match code.trim_start_matches('0') {
        "1" => "English",
        "2" => "Français",
        "3" => "Deutsch",
        "4" => "Español",
        "5" => "Italiano",
        "6" => "Svenska",
        "7" => "Dansk",
        "8" => "Norsk",
        "9" => "Suomi",
        "10" => "English (US)",
        "13" => "Português",
        "14" => "Türkçe",
        "16" => "Русский",
        "17" => "Magyar",
        "18" => "Nederlands",
        "27" => "Polski",
        "29" => "中文",
        "32" => "日本語",
        "54" => "Ελληνικά",
        "157" => "Հայերեն",
        _ => return format!("Language {code}"),
    };
    name.into()
}

/// A review's row; `now` (Unix seconds) gives its age.
pub fn review_item(r: &Review, now: i64) -> ReviewItem {
    ReviewItem {
        name: format!("Device {}", r.device).into(),
        initial: "D".into(),
        stars: r.stars.into(),
        version: version_tag(&r.version).into(),
        age: rating::age(r.updated, now).into(),
        text: r.text.as_str().into(),
    }
}

/// This phone's own rating as "Your review": `short` is its key's `9C41`.
pub fn mine_item(r: &Rating, short: &str, now: i64) -> ReviewItem {
    ReviewItem {
        name: format!("Device {short}").into(),
        initial: "D".into(),
        stars: r.stars.into(),
        version: version_tag(&r.version).into(),
        age: rating::age(r.ts, now).into(),
        text: r.text.as_str().into(),
    }
}

fn version_tag(v: &str) -> String {
    if v.is_empty() {
        String::new()
    } else {
        format!("v{v}")
    }
}

/// The search page's category chips in rows of three (Slint has no flow layout).
pub fn chip_rows(names: &[String]) -> ModelRc<ModelRc<SharedString>> {
    model(names.chunks(3).map(strings).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_on_the_app_page() {
        let mut d = Detail {
            app: Summary {
                platform: store_core::Platform::S60,
                ..Summary::default()
            },
            ..Detail::default()
        };
        let info = |d: &Detail| app_info(d, "", None, None);
        assert_eq!(info(&d).grade, "untested");
        d.app.grade = Some("B".into());
        assert_eq!(
            (info(&d).grade.as_str(), info(&d).tested.as_str()),
            ("B", "")
        );
        d.releases.push(store_core::Release {
            compat: Some(store_core::Compat {
                grade: "D".into(),
                issues: alloc::vec!["Needs AknSkins ordinal 12".into()],
                device: "Pixel 3a XL".into(),
                tested_at: "2026-12-16".into(),
                ..Default::default()
            }),
            ..Default::default()
        });
        let i = info(&d);
        assert_eq!(
            (i.grade.as_str(), i.tested.as_str()),
            ("D", "Tested on Pixel 3a XL · 2026-12-16")
        );
        assert_eq!(i.issues, "•  Needs AknSkins ordinal 12");
        d.app.platform = store_core::Platform::Neo;
        assert_eq!(info(&d).grade, "");
    }

    #[test]
    fn rows_say_the_boards_words() {
        let a = Summary {
            id: "tasks".into(),
            name: "Tasks".into(),
            developer: "Hayk Studio".into(),
            size: 1_400_000,
            rating: Some(4.7),
            rating_count: 1200,
            version: "1.3.0".into(),
            ..Summary::default()
        };
        let it = item(&a, None);
        assert_eq!(it.line, "Hayk Studio · 1.4 MB");
        assert_eq!(
            (it.rating_text.as_str(), it.count_text.as_str()),
            ("4.7", "1.2k")
        );
        let p = Installed {
            uid: 1,
            name: "Tasks".into(),
            version: "1.2.0".into(),
            drive: b'C',
            size: 1_600_000,
            store: true,
        };
        assert_eq!(library_item(&p, Some(&a), None).line, "1.2.0 · 1.6 MB · C:");
        assert_eq!(update_item(&p, &a, None).line, "1.2.0 → 1.3.0 · 1.4 MB");
        let side = Installed { store: false, ..p };
        assert_eq!(library_item(&side, None, None).id, "uid:00000001");
        assert_eq!(language("01"), "English");
        assert_eq!(title_case("tools"), "Tools");
        assert!(argb_image(&[0; 8], 3).is_none());
        assert!(argb_image(&[255, 1, 2, 3, 255, 4, 5, 6], 2).is_some());
        let r = Review {
            device: "3F2A".into(),
            stars: 5,
            version: "1.1.0".into(),
            updated: 0,
            ..Review::default()
        };
        let it = review_item(&r, 21 * 86_400);
        assert_eq!(
            (it.name.as_str(), it.version.as_str(), it.age.as_str()),
            ("Device 3F2A", "v1.1.0", "3 w")
        );
    }
}
