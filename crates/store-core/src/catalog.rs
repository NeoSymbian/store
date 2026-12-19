// SPDX-License-Identifier: Apache-2.0
//! The catalogue's views over the index (all local, so they work offline): Discover's rows, the Apps and Games tabs
//! with category chips and the filter sheet, search, and the Updates tab (NEOINST's LIST × the index, by UID).

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::model::{Platform, Summary};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Only {
    #[default]
    All,
    Neo,
    Classic,
}

/// The Apps/Games lists' filter (the `filter` board), plus the settings' "Show Classic S60 apps".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    /// `Some(true)` games, `Some(false)` apps, `None` both (search).
    pub games: Option<bool>,
    /// A category slug; `None` = all.
    pub category: Option<String>,
    pub only: Only,
    /// Stars at least (0 = any).
    pub min_rating: f32,
    pub hide_classic: bool,
}

impl Filter {
    pub fn keeps(&self, a: &Summary) -> bool {
        self.games.is_none_or(|g| a.game == g)
            && self.category.as_ref().is_none_or(|c| *c == a.category)
            && match self.only {
                Only::All => !(self.hide_classic && a.classic()),
                Only::Neo => a.platform == Platform::Neo,
                Only::Classic => a.classic(),
            }
            && (self.min_rating <= 0.0 || a.rating.is_some_and(|r| r >= self.min_rating))
    }

    /// The indices of the apps it keeps, best rated first (then by name): "Sorted by rating".
    pub fn apply(&self, index: &[Summary]) -> Vec<usize> {
        let mut v: Vec<usize> = (0..index.len())
            .filter(|&i| self.keeps(&index[i]))
            .collect();
        v.sort_by(|&a, &b| by_rating(&index[a], &index[b]));
        v
    }
}

fn by_rating(a: &Summary, b: &Summary) -> Ordering {
    let r = |s: &Summary| s.rating.unwrap_or(-1.0);
    r(b).partial_cmp(&r(a))
        .unwrap_or(Ordering::Equal)
        .then(b.rating_count.cmp(&a.rating_count))
        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
}

/// Discover's rows: "New for NeoSymbian" (index order, the server's newest first), "Classic S60 apps" and
/// "Top rated", at most `n` each.
pub fn discover(index: &[Summary], n: usize, hide_classic: bool) -> [Vec<usize>; 3] {
    let neo = (0..index.len())
        .filter(|&i| index[i].platform == Platform::Neo)
        .take(n)
        .collect();
    let classic = if hide_classic {
        Vec::new()
    } else {
        (0..index.len())
            .filter(|&i| index[i].classic())
            .take(n)
            .collect()
    };
    let mut top: Vec<usize> = (0..index.len())
        .filter(|&i| index[i].rating.is_some() && !(hide_classic && index[i].classic()))
        .collect();
    top.sort_by(|&a, &b| by_rating(&index[a], &index[b]));
    top.truncate(n);
    [neo, classic, top]
}

/// Search in names, developers, summaries and categories, case-insensitive: names that start with the query first,
/// then other name matches, then the rest, each by rating.
pub fn search(index: &[Summary], query: &str, filter: &Filter) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let rank = |a: &Summary| {
        let name = a.name.to_lowercase();
        if name.starts_with(&q) {
            Some(0)
        } else if name.contains(&q) {
            Some(1)
        } else if [&a.developer, &a.summary, &a.category]
            .iter()
            .any(|f| f.to_lowercase().contains(&q))
        {
            Some(2)
        } else {
            None
        }
    };
    let mut hits: Vec<(u8, usize)> = (0..index.len())
        .filter(|&i| filter.keeps(&index[i]))
        .filter_map(|i| Some((rank(&index[i])?, i)))
        .collect();
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(by_rating(&index[a.1], &index[b.1])));
    hits.into_iter().map(|(_, i)| i).collect()
}

/// Recent searches: the newest first, no repeats, at most `max`.
pub fn remember(recent: &mut Vec<String>, query: &str, max: usize) {
    let q = query.trim();
    if q.is_empty() {
        return;
    }
    recent.retain(|r| !r.eq_ignore_ascii_case(q));
    recent.insert(0, q.into());
    recent.truncate(max);
}

/// One line of NEOINST's LIST.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Installed {
    pub uid: u32,
    pub name: String,
    pub version: String,
    /// `b'Z'` for a built-in app's ROM copy (no update installed).
    pub drive: u8,
    pub size: u64,
    /// Installed from the store (else side-loaded).
    pub store: bool,
    /// The build code (`YYMMDDHHMM`) of an `.npk` or a ROM copy, if LIST gave one (inst-ipc 1.1).
    pub code: Option<u64>,
    /// A built-in app (NS18): Update and Remove updates, never Uninstall.
    pub system: bool,
}

impl Installed {
    /// A built-in app with an update on C: (Remove updates applies).
    pub fn updated(&self) -> bool {
        self.system && self.drive != b'Z'
    }

    /// The index's `a` is newer: by code when both have one, else by version.
    pub fn older_than(&self, a: &Summary) -> bool {
        match self.code {
            Some(code) if a.code != 0 => a.code > code,
            _ => crate::version_cmp(&a.version, &self.version) == Ordering::Greater,
        }
    }
}

/// inst-ipc LIST's reply: `uid=… name=… version=… drive=… size=… source=…` per line, then `key=value` fields (1.1:
/// `code`, `system`; others are skipped). The name may hold spaces, so the first fields are split at the known
/// ` key=` markers, in this order.
pub fn parse_list(text: &str) -> Vec<Installed> {
    const KEYS: [&str; 5] = [" name=", " version=", " drive=", " size=", " source="];
    text.lines()
        .filter_map(|line| {
            let rest = line.trim_end().strip_prefix("uid=")?;
            let mut parts = [""; 6];
            let mut cur = rest;
            for (i, k) in KEYS.iter().enumerate() {
                let at = cur.find(k)?;
                parts[i] = &cur[..at];
                cur = &cur[at + k.len()..];
            }
            let mut more = cur.split(' ');
            parts[5] = more.next()?;
            let mut p = Installed {
                uid: u32::from_str_radix(parts[0], 16).ok()?,
                name: parts[1].into(),
                version: parts[2].into(),
                drive: *parts[3].as_bytes().first()?,
                size: parts[4].parse().ok()?,
                store: parts[5] == "store",
                ..Installed::default()
            };
            for (k, v) in more.filter_map(|f| f.split_once('=')) {
                match k {
                    "code" => p.code = v.parse().ok(),
                    "system" => p.system = v == "1",
                    _ => {}
                }
            }
            // inst-ipc 1.0 (an ST13 NEOINST) lists ROM stubs without `system=1`
            p.system |= parts[5] == "rom";
            Some(p)
        })
        .collect()
}

/// The index entry for a UID: a side-loaded package that is in the catalogue (NS17 "Get it from NeoStore"), or what
/// an installed app is.
pub fn by_uid(index: &[Summary], uid: u32) -> Option<usize> {
    index.iter().position(|a| a.uid == Some(uid))
}

/// Updates: `(installed, index)` pairs where the index has a newer build of an installed package ([`Installed::older_than`]).
pub fn updates(installed: &[Installed], index: &[Summary]) -> Vec<(usize, usize)> {
    installed
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            let j = by_uid(index, p.uid)?;
            p.older_than(&index[j]).then_some((i, j))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    pub fn app(
        id: &str,
        name: &str,
        rating: Option<f32>,
        s60: bool,
        game: bool,
        cat: &str,
    ) -> Summary {
        Summary {
            id: id.into(),
            name: name.into(),
            rating,
            rating_count: 10,
            platform: if s60 { Platform::S60 } else { Platform::Neo },
            game,
            category: cat.into(),
            version: "1.0".into(),
            ..Summary::default()
        }
    }

    fn sample() -> Vec<Summary> {
        vec![
            app("tasks", "Tasks", Some(4.7), false, false, "productivity"),
            app("xplore", "X-plore", Some(4.6), true, false, "tools"),
            app("fb", "Frozen Bubble", Some(4.8), true, true, "puzzle"),
            app("weather", "Weather", Some(4.4), false, false, "tools"),
            app("2048", "2048", Some(4.6), false, true, "puzzle"),
            app("new", "Unrated", None, false, false, "tools"),
        ]
    }

    #[test]
    fn filters_and_sorts() {
        let idx = sample();
        let apps = Filter {
            games: Some(false),
            ..Filter::default()
        };
        assert_eq!(apps.apply(&idx), [0, 1, 3, 5]);
        let tools = Filter {
            category: Some("tools".into()),
            only: Only::Neo,
            ..apps.clone()
        };
        assert_eq!(tools.apply(&idx), [3, 5]);
        let good = Filter {
            min_rating: 4.5,
            ..apps.clone()
        };
        assert_eq!(good.apply(&idx), [0, 1]);
        let no_classic = Filter {
            hide_classic: true,
            ..Filter::default()
        };
        assert_eq!(no_classic.apply(&idx), [0, 4, 3, 5]);
        assert_eq!(
            Filter {
                only: Only::Classic,
                ..Filter::default()
            }
            .apply(&idx),
            [2, 1]
        );
    }

    #[test]
    fn discover_rows() {
        let idx = sample();
        let [neo, classic, top] = discover(&idx, 3, false);
        assert_eq!(
            (neo, classic, top),
            (vec![0, 3, 4], vec![1, 2], vec![2, 0, 4])
        );
        let [_, classic, top] = discover(&idx, 3, true);
        assert_eq!((classic, top), (vec![], vec![0, 4, 3]));
    }

    #[test]
    fn searches() {
        let mut idx = sample();
        idx[3].summary = "Forecasts with bubble charts".into();
        let all = Filter::default();
        assert_eq!(search(&idx, " BUB", &all), [2, 3]);
        assert_eq!(search(&idx, "x", &all), [1]);
        assert!(search(&idx, "  ", &all).is_empty());
        let only_neo = Filter {
            only: Only::Neo,
            ..all
        };
        assert_eq!(search(&idx, "bubble", &only_neo), [3]);
        let mut recent = vec!["ssh".into(), "frozen".into()];
        remember(&mut recent, "Frozen", 3);
        remember(&mut recent, "file manager", 3);
        remember(&mut recent, "", 3);
        assert_eq!(recent, ["file manager", "Frozen", "ssh"]);
    }

    #[test]
    fn list_and_updates() {
        let text = "uid=e0008a68 name=Neo Debug version=0.1.0 drive=C size=1390632 source=store\n\
                    uid=10205f2a name=X-plore version=1.64.0 drive=E size=900000 source=sideload\n\
                    garbage line\n";
        let l = parse_list(text);
        assert_eq!(l.len(), 2);
        assert_eq!(
            l[0],
            Installed {
                uid: 0xE000_8A68,
                name: "Neo Debug".into(),
                version: "0.1.0".into(),
                drive: b'C',
                size: 1_390_632,
                store: true,
                ..Installed::default()
            }
        );
        assert!(!l[1].store);
        let mut idx = sample();
        idx[0].uid = Some(0xE000_8A68);
        idx[0].version = "0.1.1".into();
        idx[1].uid = Some(0x1020_5F2A);
        idx[1].version = "1.64".into();
        assert_eq!(updates(&l, &idx), [(0, 0)]);
        assert_eq!(by_uid(&idx, 0x1020_5F2A), Some(1));
        assert_eq!(by_uid(&idx, 7), None);
    }

    #[test]
    fn system_apps_by_code() {
        // inst-ipc 1.1: a ROM copy, a built-in app's update, an unknown field
        let text = "uid=e0008001 name=clock version=0.2.412 drive=Z size=0 source=rom code=2612161530 system=1\n\
                    uid=e0006001 name=Files version=0.3.9 drive=C size=2048 source=store code=2612180900 system=1 \
                    later=x\n";
        let l = parse_list(text);
        assert_eq!(l.len(), 2);
        assert_eq!(
            (l[0].code, l[0].system, l[0].store),
            (Some(2612161530), true, false)
        );
        assert!(!l[0].updated() && l[1].updated());
        assert_eq!((l[1].code, l[1].size), (Some(2612180900), 2048));
        let mut idx = sample();
        idx[0].uid = Some(0xE000_8001);
        idx[1].uid = Some(0xE000_6001);
        // the same build is no update though its version is higher; a newer code is one though its version is lower
        idx[0].version = "0.2.999".into();
        idx[0].code = 2612161530;
        idx[1].version = "0.3.1".into();
        idx[1].code = 2612190000;
        assert_eq!(updates(&l, &idx), [(1, 1)]);
        // no code on one side: the versions decide
        idx[1].code = 0;
        idx[0].code = 0;
        assert_eq!(updates(&l, &idx), [(0, 0)]);
        // inst-ipc 1.0: a ROM stub without `system=1` is still a built-in app
        let old = parse_list("uid=e0008001 name=clock version=0.2.412 drive=Z size=0 source=rom\n");
        assert!(old[0].system && !old[0].updated() && old[0].code.is_none());
    }
}
