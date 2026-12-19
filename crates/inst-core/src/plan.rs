// SPDX-License-Identifier: Apache-2.0
//! The install plan and its rules (NS07, store.md "The phone"): where each file goes, which capabilities its EXEs and
//! DLLs may have, and what an installed package or the ROM already owns.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::approval::Approval;
use crate::e32hdr;
use crate::fs::Fs;
use crate::record::{Record, list};
use crate::rom::rom_stub;
use crate::{CAP_NAMES, Install, Kind, Meta, Op, RUN_UNINSTALL, Result, Source, USER_CAPS};

/// AppArc's registration import folder and the startup list's: the two shared `\private` folders a package may use.
const SHARED_PRIVATE: [&str; 2] = [
    "\\private\\10003a3f\\import\\apps\\",
    "\\private\\101f875a\\import\\",
];
/// NeoSymbian's own UID block (the ROM's EXEs, NEOINST's records folder): no package EXE may take one of its SIDs.
const ROM_SIDS: core::ops::RangeInclusive<u32> = 0xE000_0000..=0xE0FF_FFFF;

/// A file to install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copy {
    /// [`crate::Item::index`].
    pub index: usize,
    /// The final path, with its drive.
    pub path: String,
    pub sha1: Option<[u8; 20]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub meta: Meta,
    pub drive: u8,
    /// Installed with the store's approval.
    pub store: bool,
    /// The store's approval record, kept in the package record (NS16).
    pub approval: Option<String>,
    /// The capabilities the package's EXEs and DLLs may have: granted user ones + approved system ones.
    pub caps: u64,
    pub copies: Vec<Copy>,
    /// `C:\sys\hash\<name>` entries to write (the SHA-1 of `copies[i]`): for `\sys\bin` files off C:, which the
    /// loader checks.
    pub hash_files: Vec<(String, usize)>,
    /// FileRun items to run after installing: item index, SIS flags (the installed path, if any, is in `copies`).
    pub runs: Vec<(usize, u32)>,
    /// FileText items to show before installing: item index, SIS flags.
    pub texts: Vec<(usize, u32)>,
    /// FileRun entries to keep for uninstall: path, flags.
    pub uninstall_runs: Vec<(String, u32)>,
    pub nulls: Vec<String>,
    /// The SIDs of the package's EXEs.
    pub sids: Vec<u32>,
    /// The installed version of this UID (upgrade, patch).
    pub old: Option<Record>,
    /// The `.npk`'s build code, kept in the record (0: none).
    pub code: u64,
    /// Why it can't be installed; empty = it can.
    pub problems: Vec<Problem>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Outside the folders a package may write, `..`, another drive, or not a file path.
    BadTarget(String),
    /// Two items install the same file.
    Duplicate(String),
    /// A file in `\sys\bin` that isn't a valid E32 image.
    NotE32(String),
    /// An EXE or DLL with capabilities that weren't granted.
    Caps { path: String, missing: u64 },
    /// A side-loaded EXE or DLL with a vendor ID.
    Vid(String),
    /// Another package owns this file.
    Owned { path: String, owner: u32 },
    /// The ROM has this `\sys\bin` name.
    Eclipses(String),
    /// Another package's EXE has this SID.
    SidTaken { sid: u32, owner: u32 },
    /// An EXE with a SID in NeoSymbian's block, or a side-loaded one with a SID in Symbian's protected range (below
    /// 0x80000000: system servers, signed apps), which would get that process's `\private` folder.
    SidReserved(u32),
    /// Another vendor installed this UID.
    Vendor(String),
    /// Older than the installed version.
    Downgrade,
    /// A patch or partial upgrade with nothing installed to patch.
    NoBase,
    /// A patch that would replace the installed package's file.
    PatchOverwrites(String),
    /// The ROM has this package (a system app): only a store-approved `.npk` signed by a system key may update it.
    SystemOnly,
    /// A system app's update goes on C: only.
    SystemDrive,
    /// A system app's update must have a higher code than the ROM's and the installed update's.
    NotNewer,
    /// The package needs a newer neoui protocol (`[requires] protocol`, `MAJOR.MINOR`) than the shell's.
    Protocol(String),
}

/// `[requires] protocol` (`MAJOR.MINOR`, a further `.patch` ignored) against the shell's: `Problem::Protocol` when it
/// needs a newer one, or can't be read.
pub fn check_protocol(want: &str, shell: (u8, u8)) -> Option<Problem> {
    let mut v = want.split('.').map(str::parse::<u8>);
    match (v.next(), v.next()) {
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) <= shell => None,
        _ => Some(Problem::Protocol(want.into())),
    }
}

/// What NEOINST knows of an `.npk` beyond [`Meta`] (NS18): its build code, and whether its developer key (the
/// `META/SIGNATURE` key) is one of the system keys built into NEOINST.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemUpdate {
    pub code: u64,
    pub system_key: bool,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::BadTarget(p) => write!(f, "not allowed to install {p}"),
            Problem::Duplicate(p) => write!(f, "{p} is in the package twice"),
            Problem::NotE32(p) => write!(f, "{p} is not a Symbian executable"),
            Problem::Caps { path, missing } => {
                write!(f, "{path} needs capabilities not granted:")?;
                for (i, n) in CAP_NAMES
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| missing >> i & 1 != 0)
                {
                    write!(
                        f,
                        "{}{n}",
                        if missing & ((1 << i) - 1) == 0 {
                            " "
                        } else {
                            ","
                        }
                    )?;
                }
                if missing >> CAP_NAMES.len() != 0 {
                    write!(f, " (unknown {:x})", missing >> CAP_NAMES.len())?;
                }
                Ok(())
            }
            Problem::Vid(p) => write!(f, "{p} has a vendor ID: only the store can install it"),
            Problem::Owned { path, owner } => write!(f, "{path} belongs to package {owner:08x}"),
            Problem::Eclipses(p) => write!(f, "{p} would replace a built-in file"),
            Problem::SidTaken { sid, owner } => {
                write!(f, "SID {sid:08x} belongs to package {owner:08x}")
            }
            Problem::SidReserved(s) => write!(f, "SID {s:08x} is reserved"),
            Problem::Vendor(v) => write!(f, "this UID is installed by another vendor: {v}"),
            Problem::Downgrade => f.write_str("a newer version is installed"),
            Problem::NoBase => f.write_str("the package it updates is not installed"),
            Problem::PatchOverwrites(p) => write!(f, "the patch would replace {p}"),
            Problem::SystemOnly => {
                f.write_str("a built-in app: only NeoStore's system updates replace it")
            }
            Problem::SystemDrive => {
                f.write_str("built-in apps update on the phone's memory (C:) only")
            }
            Problem::NotNewer => f.write_str("this build of the built-in app is not newer"),
            Problem::Protocol(p) => write!(f, "needs a newer system (protocol {p})"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    SysBin,
    Resource,
    Private(u32),
    /// AppArc import or startup list.
    Shared,
    /// Outside `\sys`, `\resource`, `\private`: allowed for FileNull only.
    Public,
}

/// `X:\path` with the drive resolved (`!:` = `drive`; else `drive` or C:), checked for escapes; and its folder class.
fn resolve(target: &str, drive: u8) -> Option<(String, Class)> {
    let (d, rest) = target.split_at_checked(2)?;
    let d = match d.as_bytes() {
        b"!:" => drive,
        [l, b':'] if l.to_ascii_uppercase() == drive || l.eq_ignore_ascii_case(&b'C') => {
            l.to_ascii_uppercase()
        }
        _ => return None,
    };
    let parts: Vec<&str> = rest.strip_prefix('\\')?.split('\\').collect();
    let bad = |p: &&str| {
        p.is_empty()
            || p.trim_end_matches(['.', ' ']).is_empty()
            || p.chars().any(|c| c.is_control() || "/:*?\"<>|".contains(c))
    };
    if parts.iter().any(bad) {
        return None;
    }
    let path = format!("{}:{rest}", d as char);
    let low = rest.to_ascii_lowercase();
    let class = match parts[0].to_ascii_lowercase().as_str() {
        "sys" if parts.len() == 3 && parts[1].eq_ignore_ascii_case("bin") => Class::SysBin,
        "sys" => return None,
        "resource" if parts.len() > 1 => Class::Resource,
        "private"
            if SHARED_PRIVATE
                .iter()
                .any(|s| low.starts_with(s) && low.len() > s.len()) =>
        {
            Class::Shared
        }
        "private" if parts.len() > 2 && parts[1].len() == 8 => {
            Class::Private(u32::from_str_radix(parts[1], 16).ok()?)
        }
        "private" | "resource" => return None,
        _ => Class::Public,
    };
    Some((path, class))
}

/// The drive-less, lower-case form two paths are compared in (the loader and resource lookups search every drive).
fn owner_key(path: &str) -> String {
    path[2..].to_ascii_lowercase()
}

/// Plans installing `src` on `drive` (b'C' or b'E'): `granted` = the user capabilities the user agreed to,
/// `approval` = the store's verified approval (`None`: a side-load), `force` = allow a downgrade.
pub fn plan(
    src: &mut dyn Source,
    fs: &mut dyn Fs,
    drive: u8,
    granted: u64,
    approval: Option<&Approval>,
    force: bool,
) -> Result<Plan> {
    plan_system(src, fs, drive, granted, approval, force, None)
}

/// [`plan`] for an `.npk` (`system`: its code and whether a system key signed it). A package the ROM has (a ROM stub,
/// NS18) is a system app: an update may replace the stub's `Z:\sys\bin` files only if it is a store-approved `.npk`
/// signed by a system key, goes on C:, has a higher code than the ROM and the installed update, and its EXEs stay
/// within the stub's capabilities.
pub fn plan_system(
    src: &mut dyn Source,
    fs: &mut dyn Fs,
    drive: u8,
    granted: u64,
    approval: Option<&Approval>,
    force: bool,
    system: Option<SystemUpdate>,
) -> Result<Plan> {
    let drive = drive.to_ascii_uppercase();
    let meta = src.meta().clone();
    let items = src.items().to_vec();
    let records = list(fs)?;
    let old = records.iter().find(|r| r.uid == meta.uid).cloned();
    let stub = rom_stub(fs, meta.uid)?;
    // a system update: the ROM has the package, and the store and a system key vouch for this build
    let sys = stub.as_ref().and_then(|s| {
        system
            .filter(|u| u.system_key && approval.is_some() && meta.kind == Kind::Npk)
            .map(|u| (s, u))
    });
    let mut system_problems = Vec::new();
    match (&stub, sys) {
        (Some(_), None) => system_problems.push(Problem::SystemOnly),
        (Some(_), Some((s, u))) => {
            if drive != b'C' {
                system_problems.push(Problem::SystemDrive);
            }
            if u.code <= old.as_ref().map_or(0, |o| o.code).max(s.code) {
                system_problems.push(Problem::NotNewer);
            }
        }
        (None, _) => {}
    }
    let mut p = Plan {
        // a system update's EXEs may have the ROM's capabilities, no more (the stub's ceiling)
        caps: match sys {
            Some((s, _)) => s.caps,
            None => (granted & USER_CAPS) | approval.map_or(0, |a| a.system_caps & !USER_CAPS),
        },
        code: system.map_or(0, |u| u.code),
        meta,
        drive,
        store: approval.is_some(),
        approval: approval.map(|a| a.record.clone()),
        copies: Vec::new(),
        hash_files: Vec::new(),
        runs: Vec::new(),
        texts: Vec::new(),
        uninstall_runs: Vec::new(),
        nulls: Vec::new(),
        sids: Vec::new(),
        old,
        problems: system_problems,
    };
    let problems = &mut p.problems;
    match (&p.old, p.meta.install) {
        (None, Install::Patch | Install::Partial) => problems.push(Problem::NoBase),
        (Some(o), _) if !o.vendor.eq_ignore_ascii_case(&p.meta.vendor) => {
            problems.push(Problem::Vendor(o.vendor.clone()))
        }
        (Some(o), Install::New | Install::Partial) if p.meta.version < o.version && !force => {
            problems.push(Problem::Downgrade)
        }
        _ => {}
    }
    let mut owners = BTreeMap::new();
    let mut sid_owners = BTreeMap::new();
    for r in records.iter().filter(|r| r.uid != p.meta.uid) {
        owners.extend(r.files.iter().map(|(f, _)| (owner_key(f), r.uid)));
        sid_owners.extend(r.sids.iter().map(|s| (*s, r.uid)));
    }

    // Pass 1: resolve targets, read the `\sys\bin` headers (their SIDs own `\private` folders).
    let mut files = Vec::new();
    for it in &items {
        match it.op {
            Op::Text { flags } => p.texts.push((it.index, flags)),
            Op::Run { flags } => p.runs.push((it.index, flags)),
            _ => {}
        }
        if it.target.is_empty() || matches!(it.op, Op::Text { .. }) {
            continue;
        }
        let Some((path, class)) = resolve(&it.target, drive) else {
            problems.push(Problem::BadTarget(it.target.clone()));
            continue;
        };
        if it.op == Op::Null {
            match class {
                Class::Public | Class::Private(_) => files.push((it, path, class)),
                _ => problems.push(Problem::BadTarget(path)),
            }
            continue;
        }
        if class == Class::SysBin {
            let name = &path[path.rfind('\\').unwrap() + 1..];
            if fs.exists(&format!("Z:\\sys\\bin\\{name}")) && !sys.is_some_and(|(s, _)| s.has(name))
            {
                problems.push(Problem::Eclipses(path.clone()));
            }
            let Some(h) = e32hdr::parse(&src.read(it.index)?) else {
                problems.push(Problem::NotE32(path));
                continue;
            };
            let missing = h.caps & !p.caps;
            if missing != 0 {
                problems.push(Problem::Caps {
                    path: path.clone(),
                    missing,
                });
            }
            if approval.is_none() && h.vid != 0 {
                problems.push(Problem::Vid(path.clone()));
            }
            if h.is_exe() {
                if let Some(&owner) = sid_owners.get(&h.sid) {
                    problems.push(Problem::SidTaken { sid: h.sid, owner });
                } else if approval.is_none() && (ROM_SIDS.contains(&h.sid) || h.sid < 0x8000_0000) {
                    // reserved for side-loads only: a store-approved package (reviewed, signed by the store key)
                    // may use NeoSymbian's block, e.g. NeoDebug's 0xE0008A67; a SID an installed package owns is
                    // refused above either way
                    problems.push(Problem::SidReserved(h.sid));
                }
                p.sids.push(h.sid);
            }
            if path.as_bytes()[0] != b'C' {
                p.hash_files
                    .push((format!("C:\\sys\\hash\\{name}"), p.copies.len()));
            }
        }
        if class == Class::Public {
            problems.push(Problem::BadTarget(path));
            continue;
        }
        p.copies.push(Copy {
            index: it.index,
            path: path.clone(),
            sha1: it.sha1,
        });
        files.push((it, path, class));
    }

    // Pass 2: private folders, ownership, duplicates.
    let own_sids: BTreeSet<u32> = p
        .sids
        .iter()
        .chain(p.old.iter().flat_map(|o| &o.sids))
        .copied()
        .collect();
    let old_files: BTreeSet<String> = p
        .old
        .iter()
        .flat_map(|o| &o.files)
        .map(|(f, _)| owner_key(f))
        .collect();
    let mut seen = BTreeSet::new();
    for (it, path, class) in files {
        let key = owner_key(&path);
        if matches!(class, Class::Private(sid) if !own_sids.contains(&sid)) {
            problems.push(Problem::BadTarget(path));
        } else if let Some(&owner) = owners.get(&key) {
            problems.push(Problem::Owned { path, owner });
        } else if !seen.insert(key.clone()) {
            problems.push(Problem::Duplicate(path));
        } else if p.meta.install == Install::Patch && it.op != Op::Null && old_files.contains(&key)
        {
            problems.push(Problem::PatchOverwrites(path));
        } else if it.op == Op::Null {
            p.nulls.push(path);
        } else if let Op::Run { flags } = it.op
            && flags & RUN_UNINSTALL != 0
        {
            p.uninstall_runs.push((path, flags));
        }
    }
    p.problems.sort_by_key(|x| x.to_string());
    p.problems.dedup();
    Ok(p)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Item, Kind};
    use alloc::vec;

    #[test]
    fn protocol() {
        let shell = (1, 25);
        for ok in ["1.25", "1.24", "0.99", "1.25.7"] {
            assert_eq!(check_protocol(ok, shell), None, "{ok}");
        }
        for bad in ["1.26", "2.0", "2.1", "1", "", "x.1", "1.x", "1.256"] {
            assert_eq!(
                check_protocol(bad, shell),
                Some(Problem::Protocol(bad.into())),
                "{bad}"
            );
        }
    }

    #[test]
    fn targets() {
        let ok = |t: &str| resolve(t, b'E').map(|(p, _)| p);
        assert_eq!(
            ok("!:\\sys\\bin\\a.exe").as_deref(),
            Some("E:\\sys\\bin\\a.exe")
        );
        assert_eq!(
            ok("c:\\Resource\\apps\\a.mif").as_deref(),
            Some("C:\\Resource\\apps\\a.mif")
        );
        assert_eq!(
            ok("e:\\private\\10003a3f\\import\\apps\\a_reg.rsc").as_deref(),
            Some("E:\\private\\10003a3f\\import\\apps\\a_reg.rsc")
        );
        for bad in [
            "d:\\sys\\bin\\a.exe",
            "!:\\sys\\bin\\..\\..\\x",
            "!:\\sys\\bin\\sub\\a.exe",
            "!:\\sys\\hash\\a.exe",
            "!:\\sys\\bin\\",
            "!:\\resource\\..\\sys\\bin\\a.exe",
            "!:\\private\\e1000001",
            "!:\\private\\10003a3f\\import\\apps\\",
            "!:\\private\\zzzzzzzz\\x",
            "!:sys\\bin\\a.exe",
            "!:\\sys/bin\\a.exe",
            "!:\\resource\\a:b",
            "!:\\resource\\. .",
            "a.exe",
        ] {
            assert_eq!(ok(bad), None, "{bad}");
        }
        assert!(matches!(
            resolve("!:\\private\\E1000001\\x.ini", b'E'),
            Some((_, Class::Private(0xE100_0001)))
        ));
        assert!(matches!(
            resolve("c:\\data\\x.txt", b'E'),
            Some((_, Class::Public))
        ));
    }

    pub(crate) struct Pkg {
        pub meta: Meta,
        pub items: Vec<Item>,
        pub data: Vec<Vec<u8>>,
    }

    impl Source for Pkg {
        fn meta(&self) -> &Meta {
            &self.meta
        }
        fn items(&self) -> &[Item] {
            &self.items
        }
        fn read(&mut self, index: usize) -> Result<Vec<u8>> {
            self.data
                .get(index)
                .cloned()
                .ok_or(crate::Error::Source(-1))
        }
    }

    pub(crate) fn pkg(uid: u32, version: u16, files: &[(&str, Op, Vec<u8>)]) -> Pkg {
        Pkg {
            meta: Meta {
                uid,
                name: format!("App {uid:x}"),
                vendor: "Vendor".into(),
                version: (version, 0, 0),
                install: Install::New,
                shutdown_apps: vec![],
                non_removable: false,
                kind: Kind::Sis,
            },
            items: files
                .iter()
                .enumerate()
                .map(|(i, (t, op, d))| Item {
                    target: t.to_string(),
                    op: *op,
                    sha1: Some(crate::sha1(d)),
                    index: i,
                })
                .collect(),
            data: files.iter().map(|f| f.2.clone()).collect(),
        }
    }

    pub(crate) fn exe(sid: u32, caps: u64) -> Vec<u8> {
        e32hdr::image(e32hdr::UID1_EXE, sid, 0, caps)
    }

    pub(crate) fn approval(caps: u64) -> Approval {
        Approval {
            release_id: 1,
            app_id: "a".into(),
            uid: 0,
            system_caps: caps,
            record: "{}".into(),
        }
    }

    #[test]
    fn reserved_sids_are_for_side_loads() {
        let mut fs = crate::MemFs::new();
        let mut a = pkg(
            0xE000_8A68,
            1,
            &[("!:\\sys\\bin\\d.exe", Op::Install, exe(0xE000_8A67, 0))],
        );
        let pl = plan(&mut a, &mut fs, b'C', 0, None, false).unwrap();
        assert_eq!(pl.problems, [Problem::SidReserved(0xE000_8A67)]);
        let pl = plan(&mut a, &mut fs, b'C', 0, Some(&approval(0)), false).unwrap();
        assert_eq!(pl.problems, []);
    }

    #[test]
    fn caps_rules() {
        let mut fs = crate::MemFs::new();
        const NET: u64 = 1 << 13;
        const ALLFILES: u64 = 1 << 11;
        let mut a = pkg(
            0xE100_0001,
            1,
            &[(
                "!:\\sys\\bin\\a.exe",
                Op::Install,
                exe(0xE100_0001, NET | ALLFILES),
            )],
        );
        // side-load: no system caps even if asked, user caps only when granted
        let pl = plan(&mut a, &mut fs, b'C', USER_CAPS, None, false).unwrap();
        assert_eq!(
            pl.problems,
            [Problem::Caps {
                path: "C:\\sys\\bin\\a.exe".into(),
                missing: ALLFILES
            }]
        );
        assert!(pl.problems[0].to_string().ends_with(" AllFiles"));
        let pl = plan(&mut a, &mut fs, b'C', 0, Some(&approval(ALLFILES)), false).unwrap();
        assert_eq!(
            pl.problems,
            [Problem::Caps {
                path: "C:\\sys\\bin\\a.exe".into(),
                missing: NET
            }]
        );
        // store approval of a user cap doesn't replace consent; of the system one does
        let pl = plan(
            &mut a,
            &mut fs,
            b'C',
            0,
            Some(&approval(ALLFILES | NET)),
            false,
        )
        .unwrap();
        assert_eq!(pl.problems.len(), 1);
        let pl = plan(&mut a, &mut fs, b'C', NET, Some(&approval(ALLFILES)), false).unwrap();
        assert_eq!(pl.problems, []);
        assert_eq!(pl.caps, NET | ALLFILES);
        // granted bits outside the user set are ignored
        let pl = plan(&mut a, &mut fs, b'C', NET | ALLFILES, None, false).unwrap();
        assert_eq!(pl.caps, NET);
        // E: gets a \sys\hash entry
        let pl = plan(&mut a, &mut fs, b'E', NET, Some(&approval(ALLFILES)), false).unwrap();
        assert_eq!(pl.hash_files, [("C:\\sys\\hash\\a.exe".into(), 0)]);
    }

    #[test]
    fn target_escape_and_private_folders() {
        let mut fs = crate::MemFs::new();
        fs.put("Z:\\sys\\bin\\euser.dll", b"rom");
        let mut a = pkg(
            0xE100_0001,
            1,
            &[
                ("!:\\sys\\bin\\a.exe", Op::Install, exe(0xE100_0001, 0)),
                ("!:\\private\\e1000001\\ok.ini", Op::Install, b"x".to_vec()),
                (
                    "!:\\private\\e1000002\\theirs.ini",
                    Op::Install,
                    b"x".to_vec(),
                ),
                (
                    "!:\\resource\\..\\sys\\bin\\b.exe",
                    Op::Install,
                    b"x".to_vec(),
                ),
                ("c:\\data\\x.txt", Op::Install, b"x".to_vec()),
                ("c:\\data\\made.txt", Op::Null, vec![]),
                ("!:\\sys\\bin\\euser.dll", Op::Install, exe(0xE100_0003, 0)),
                ("!:\\sys\\bin\\notes.txt", Op::Install, b"text".to_vec()),
                ("!:\\private\\e1000001\\OK.ini", Op::Install, b"y".to_vec()),
                ("!:\\sys\\bin\\c.exe", Op::Install, exe(0xE000_2001, 0)),
            ],
        );
        let pl = plan(&mut a, &mut fs, b'C', 0, None, false).unwrap();
        let mut want = vec![
            Problem::BadTarget("C:\\private\\e1000002\\theirs.ini".into()),
            Problem::BadTarget("!:\\resource\\..\\sys\\bin\\b.exe".into()),
            Problem::BadTarget("C:\\data\\x.txt".into()),
            Problem::Eclipses("C:\\sys\\bin\\euser.dll".into()),
            Problem::NotE32("C:\\sys\\bin\\notes.txt".into()),
            Problem::Duplicate("C:\\private\\e1000001\\OK.ini".into()),
            Problem::SidReserved(0xE000_2001),
        ];
        want.sort_by_key(|x| x.to_string());
        assert_eq!(pl.problems, want);
        assert_eq!(pl.nulls, ["C:\\data\\made.txt"]);
    }
}
