// SPDX-License-Identifier: Apache-2.0
//! The phone API's replies (server `internal/catalog/types.go`): `/v1/index` and `/v1/search` (arrays of
//! [`Summary`]), `/v1/apps/{id}` ([`Detail`]), `/v1/featured` ([`Featured`]), `/v1/categories` ([`Category`]).

use alloc::string::String;
use alloc::vec::Vec;

use crate::json::{self, Value};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Platform {
    /// A NeoSymbian app (`.npk`).
    #[default]
    Neo,
    /// A classic S60 app (`.sis`/`.sisx`): it runs in Classic apps.
    S60,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub id: String,
    pub name: String,
    pub summary: String,
    /// `app` or `game`.
    pub game: bool,
    pub platform: Platform,
    pub category: String,
    /// The icon's sha256 (`/img/{sha256}`), if it has one.
    pub icon: Option<String>,
    pub uid: Option<u32>,
    /// The average stars, if rated.
    pub rating: Option<f32>,
    pub rating_count: u64,
    pub version: String,
    pub code: u64,
    pub size: u64,
    pub sha256: String,
    /// `npk`, `sis` or `sisx`.
    pub format: String,
    /// The shell's key of an `.npk` app (what OPEN takes), if it has one.
    pub key: Option<String>,
    /// The developer's name: only `/v1/apps/{id}` carries it (the index doesn't); `""` until known.
    pub developer: String,
    /// A classic release's grade from its Pixel run (NS24): `A`, `B`, `C`, `D` or `untested`; `None` = not graded.
    pub grade: Option<String>,
}

/// A classic release's Pixel run (NS24, server `catalog.Compat`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compat {
    /// `A` works well, `B` works with issues, `C` starts but is unusable, `D` fails at start, or `untested`.
    pub grade: String,
    pub issues: Vec<String>,
    pub tested_build: String,
    /// `YYYY-MM-DD`.
    pub tested_at: String,
    pub device: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Release {
    pub id: u64,
    pub uid: u32,
    pub code: u64,
    pub version: String,
    pub format: String,
    pub sha256: String,
    pub size: u64,
    pub notes: String,
    pub licence: String,
    pub vendor: String,
    pub caps: Vec<String>,
    pub system_caps: Vec<String>,
    /// The download path (`/dl/{sha256}`).
    pub download: String,
    /// The store's detached approval record as received: `(payload, signature)`, both base64.
    pub approval: Option<(String, String)>,
    /// A classic release's grade and issues (NS24).
    pub compat: Option<Compat>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Detail {
    pub app: Summary,
    pub developer: String,
    pub caption: String,
    pub description: String,
    pub licence: String,
    pub source_url: String,
    pub banner: Option<String>,
    /// Screenshots' sha256s, in order.
    pub screenshots: Vec<String>,
    pub releases: Vec<Release>,
    pub caps: Vec<String>,
    /// Stars 1..=5 counts.
    pub histogram: [u64; 5],
    /// Up to three reviews the server picks (ST8).
    pub top_reviews: Vec<crate::rating::Review>,
}

impl Detail {
    /// The release the index offers (the same sha256), else the newest by code.
    pub fn release(&self) -> Option<&Release> {
        self.releases
            .iter()
            .find(|r| r.sha256 == self.app.sha256)
            .or_else(|| self.releases.iter().max_by_key(|r| r.code))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Category {
    pub slug: String,
    pub name: String,
    pub game: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Banner {
    pub title: String,
    pub app_id: String,
    pub image: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Featured {
    pub banners: Vec<Banner>,
    /// `(name, app ids)`.
    pub collections: Vec<(String, Vec<String>)>,
}

fn opt(v: &Value, key: &str) -> Option<String> {
    v.str(key).filter(|s| !s.is_empty()).map(String::from)
}

impl Summary {
    pub fn from_json(v: &Value) -> Option<Self> {
        let id = v.str("id").filter(|s| !s.is_empty())?.into();
        Some(Summary {
            id,
            name: v.text("name"),
            summary: v.text("summary"),
            game: v.str("kind") == Some("game"),
            platform: if v.str("platform") == Some("s60") {
                Platform::S60
            } else {
                Platform::Neo
            },
            category: v.text("category"),
            icon: opt(v, "icon"),
            uid: v.u64("uid").and_then(|u| u32::try_from(u).ok()),
            rating: v.num("rating").map(|r| r as f32),
            rating_count: v.u64("rating_count").unwrap_or(0),
            version: v.text("version"),
            code: v.u64("code").unwrap_or(0),
            size: v.u64("size").unwrap_or(0),
            sha256: v.text("sha256"),
            format: v.text("format"),
            key: opt(v, "key"),
            developer: v
                .get("developer")
                .map(|d| d.text("name"))
                .unwrap_or_default(),
            grade: opt(v, "grade"),
        })
    }

    pub fn classic(&self) -> bool {
        self.platform == Platform::S60
    }
}

/// `/v1/index` or `/v1/search`: every entry that parses (an entry without an id is skipped).
pub fn parse_index(body: &[u8]) -> Option<Vec<Summary>> {
    match json::parse(body)? {
        Value::Arr(a) => Some(a.iter().filter_map(Summary::from_json).collect()),
        _ => None,
    }
}

/// `/v1/apps/{id}`; `lang` picks the texts (else English, else the first).
pub fn parse_detail(body: &[u8], lang: &str) -> Option<Detail> {
    let v = json::parse(body)?;
    let mut app = Summary::from_json(&v)?;
    let developer = v
        .get("developer")
        .map(|d| d.text("name"))
        .unwrap_or_default();
    app.developer.clone_from(&developer);
    let texts = match v.get("texts") {
        Some(Value::Obj(o)) => o
            .iter()
            .find(|(k, _)| k == lang)
            .or_else(|| o.iter().find(|(k, _)| k == "en"))
            .or(o.first())
            .map(|(_, t)| t.clone()),
        _ => None,
    };
    let text = |k| texts.as_ref().map(|t| t.text(k)).unwrap_or_default();
    if let Some(name) = texts.as_ref().and_then(|t| opt(t, "name")) {
        app.name = name;
    }
    let mut histogram = [0; 5];
    for (h, n) in histogram.iter_mut().zip(v.arr("rating_histogram")) {
        if let Value::Num(n) = n {
            *h = *n as u64;
        }
    }
    Some(Detail {
        developer,
        caption: text("caption"),
        description: text("description"),
        licence: v.text("licence"),
        source_url: v.text("source_url"),
        banner: opt(&v, "banner"),
        screenshots: v
            .arr("screenshots")
            .iter()
            .filter_map(|s| match s {
                Value::Str(s) => Some(s.clone()),
                o => opt(o, "sha256"),
            })
            .collect(),
        releases: v.arr("releases").iter().map(release).collect(),
        caps: v.strs("caps"),
        histogram,
        top_reviews: v
            .arr("top_reviews")
            .iter()
            .filter_map(crate::rating::Review::from_json)
            .collect(),
        app,
    })
}

fn release(r: &Value) -> Release {
    let approval = r
        .get("approval")
        .and_then(|a| Some((opt(a, "payload")?, opt(a, "signature")?)));
    Release {
        id: r.u64("id").unwrap_or(0),
        uid: r
            .u64("uid")
            .and_then(|u| u32::try_from(u).ok())
            .unwrap_or(0),
        code: r.u64("code").unwrap_or(0),
        version: r.text("version"),
        format: r.text("format"),
        sha256: r.text("sha256"),
        size: r.u64("size").unwrap_or(0),
        notes: r.text("notes"),
        licence: r.text("licence"),
        vendor: r.text("vendor"),
        caps: r.strs("caps"),
        system_caps: r.strs("approved_system_caps"),
        download: r.text("download"),
        approval,
        compat: r.get("compat").and_then(|c| {
            Some(Compat {
                grade: opt(c, "grade")?,
                issues: c.strs("issues"),
                tested_build: c.text("tested_build"),
                tested_at: c.text("tested_at"),
                device: c.text("device"),
            })
        }),
    }
}

pub fn parse_categories(body: &[u8]) -> Option<Vec<Category>> {
    match json::parse(body)? {
        Value::Arr(a) => Some(
            a.iter()
                .filter_map(|c| {
                    Some(Category {
                        slug: opt(c, "slug")?,
                        name: c.text("name"),
                        game: c.str("kind") == Some("game"),
                    })
                })
                .collect(),
        ),
        _ => None,
    }
}

pub fn parse_featured(body: &[u8]) -> Option<Featured> {
    let v = json::parse(body)?;
    Some(Featured {
        banners: v
            .arr("banners")
            .iter()
            .map(|b| Banner {
                title: b.text("title"),
                app_id: b.text("app_id"),
                image: b.text("image"),
            })
            .collect(),
        collections: v
            .arr("collections")
            .iter()
            .map(|c| {
                let apps = c
                    .arr("apps")
                    .iter()
                    .filter_map(|a| match a {
                        Value::Str(s) => Some(s.clone()),
                        o => opt(o, "id"),
                    })
                    .collect();
                (c.text("name"), apps)
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &[u8] = include_bytes!("../tests/data/index.json");
    const APP: &[u8] = include_bytes!("../tests/data/neodebug.json");

    #[test]
    fn live_index() {
        let apps = parse_index(INDEX).unwrap();
        assert_eq!(apps.len(), 1);
        let a = &apps[0];
        assert_eq!(
            (a.id.as_str(), a.platform, a.game, a.uid, a.rating, a.size),
            (
                "neodebug",
                Platform::S60,
                false,
                Some(0xE000_8A68),
                None,
                1_390_632
            )
        );
        assert_eq!(a.icon, None);
        assert_eq!(a.format, "sis");
    }

    #[test]
    fn live_detail() {
        let d = parse_detail(APP, "hy").unwrap();
        assert_eq!(d.developer, "NeoStore");
        assert_eq!(d.app.developer, "NeoStore");
        assert!(d.description.starts_with("A debugging utility"));
        let r = d.release().unwrap();
        assert_eq!(r.caps, ["NetworkServices"]);
        assert_eq!(r.download, alloc::format!("/dl/{}", d.app.sha256));
        let (p, s) = r.approval.as_ref().unwrap();
        assert!(p.starts_with("eyJyZWxlYXNlX2lkIjox") && s.len() == 88);
        assert_eq!(d.histogram, [0; 5]);
        assert_eq!((d.app.grade.as_ref(), r.compat.as_ref()), (None, None));
    }

    #[test]
    fn grades() {
        let apps =
            parse_index(br#"[{"id":"a","grade":"B"},{"id":"b","grade":null},{"id":"c"}]"#).unwrap();
        let g: Vec<_> = apps.iter().map(|a| a.grade.as_deref()).collect();
        assert_eq!(g, [Some("B"), None, None]);
        let d = parse_detail(
            br#"{"id":"a","grade":"B","releases":[{"code":1,"compat":{"grade":"B","issues":["No sound","Slow menus"],"tested_build":"2026-12-16-quokkabat","tested_at":"2026-12-16","device":"Pixel 3a XL"}},{"code":0,"compat":null}]}"#,
            "en",
        )
        .unwrap();
        let c = d.release().unwrap().compat.as_ref().unwrap();
        assert_eq!(c.grade, "B");
        assert_eq!(c.issues, ["No sound", "Slow menus"]);
        assert_eq!(
            (
                c.tested_build.as_str(),
                c.tested_at.as_str(),
                c.device.as_str()
            ),
            ("2026-12-16-quokkabat", "2026-12-16", "Pixel 3a XL")
        );
        assert_eq!(d.releases[1].compat, None);
    }

    #[test]
    fn categories_and_featured() {
        let c = parse_categories(
            br#"[{"slug":"arcade","name":"Arcade","kind":"game"},{"slug":"tools","name":"Tools","kind":"app"}]"#,
        )
        .unwrap();
        assert_eq!((c[0].game, c[1].name.as_str()), (true, "Tools"));
        let f = parse_featured(
            br#"{"banners":[{"slug":"b","title":"Classic games","app_id":"fb","image":"ab"}],"collections":[{"slug":"new","name":"New","apps":[{"id":"tasks"}]}]}"#,
        )
        .unwrap();
        assert_eq!(f.banners[0].app_id, "fb");
        assert_eq!(
            f.collections[0],
            ("New".into(), alloc::vec!["tasks".into()])
        );
        assert_eq!(
            parse_featured(br#"{"banners":[],"collections":[]}"#),
            Some(Featured::default())
        );
    }
}
