// SPDX-License-Identifier: Apache-2.0
//! ROM stubs (NS18, docs apps/store-system-apps.md): what the ROM holds of each system package, written by build's
//! `build_rust_exe.py` (npk=) as `Z:\private\e0009002\rom\<uid>.toml`. A store update may replace exactly the files a
//! stub lists, with at most its capabilities, and only with a higher code ([`crate::plan_system`]); at boot an update
//! no newer than the ROM is dropped ([`crate::reconcile`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::Fs;
use crate::{Error, Result, cap_bit};

/// NEOINST's ROM folder (its SID 0xE0009002).
pub const ROM_STUBS: &str = "Z:\\private\\e0009002\\rom\\";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RomStub {
    pub key: String,
    pub uid: u32,
    pub version: (u16, u16, u32),
    /// The build's code (YYMMDDHHMM of the app repo's commit): an update must be above it.
    pub code: u64,
    /// The capability ceiling: the union of the ROM EXEs' capabilities.
    pub caps: u64,
    /// The `\sys\bin` names the ROM copy has (upper case), e.g. `NEOFILES.EXE`.
    pub files: Vec<String>,
}

impl RomStub {
    pub fn path(uid: u32) -> String {
        format!("{ROM_STUBS}{uid:08x}.toml")
    }

    /// Parses the stub's TOML subset: `key = value` lines (basic strings, integers, string arrays) and `[[file]]`
    /// tables with a `target`.
    pub fn parse(text: &str) -> Result<RomStub> {
        let mut s = RomStub {
            key: String::new(),
            uid: 0,
            version: (0, 0, 0),
            code: 0,
            caps: 0,
            files: Vec::new(),
        };
        let mut in_file = false;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[file]]" {
                in_file = true;
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(Error::Corrupt)?;
            let (k, v) = (k.trim(), v.trim());
            match (in_file, k) {
                (false, "format") if v != "1" => return Err(Error::Corrupt),
                (false, "key") => s.key = string(v)?,
                (false, "uid") => {
                    s.uid = number(v)
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or(Error::Corrupt)?
                }
                (false, "version") => s.version = version(&string(v)?).ok_or(Error::Corrupt)?,
                (false, "code") => s.code = number(v).ok_or(Error::Corrupt)?,
                (false, "caps") => {
                    let list = v
                        .strip_prefix('[')
                        .and_then(|v| v.strip_suffix(']'))
                        .ok_or(Error::Corrupt)?;
                    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                        s.caps |= cap_bit(&string(name)?).ok_or(Error::Corrupt)?;
                    }
                }
                (true, "target") => {
                    let t = string(v)?;
                    let name = t
                        .get(..11)
                        .filter(|p| p.eq_ignore_ascii_case("Z:\\sys\\bin\\"))
                        .map(|_| &t[11..])
                        .filter(|n| !n.is_empty() && !n.contains('\\'))
                        .ok_or(Error::Corrupt)?;
                    s.files.push(name.to_ascii_uppercase());
                }
                _ => {}
            }
        }
        if s.uid == 0 || s.code == 0 || s.files.is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(s)
    }

    /// The ROM lists `name` (a `\sys\bin` file name, any case).
    pub fn has(&self, name: &str) -> bool {
        self.files.iter().any(|f| f.eq_ignore_ascii_case(name))
    }

    /// inst-ipc LIST's line for the ROM copy of a system package with no update installed.
    pub fn list_line(&self) -> String {
        let (ma, mi, b) = self.version;
        format!(
            "uid={:08x} name={} version={ma}.{mi}.{b} drive=Z size=0 source=rom code={} system=1",
            self.uid, self.key, self.code
        )
    }
}

fn string(v: &str) -> Result<String> {
    let inner = v
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or(Error::Corrupt)?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                _ => return Err(Error::Corrupt),
            },
            '"' => return Err(Error::Corrupt),
            c => out.push(c),
        }
    }
    Ok(out)
}

fn number(v: &str) -> Option<u64> {
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

fn version(v: &str) -> Option<(u16, u16, u32)> {
    let mut it = v.split('.');
    let r = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    );
    it.next().is_none().then_some(r)
}

/// The ROM stub of `uid`, if the ROM has that system package.
pub fn rom_stub(fs: &mut dyn Fs, uid: u32) -> Result<Option<RomStub>> {
    let path = RomStub::path(uid);
    if !fs.exists(&path) {
        return Ok(None);
    }
    let data = fs.read(&path)?;
    RomStub::parse(core::str::from_utf8(&data).map_err(|_| Error::Corrupt)?).map(Some)
}

/// Every ROM stub (LIST shows them as `source=rom`).
pub fn rom_stubs(fs: &mut dyn Fs) -> Result<Vec<RomStub>> {
    let names = match fs.list_dir(ROM_STUBS) {
        Err(Error::Fs(-12)) | Err(Error::Fs(-1)) => return Ok(Vec::new()), // a ROM without system packages
        r => r?,
    };
    let mut out = Vec::new();
    for n in names {
        if let Some(uid) = n
            .strip_suffix(".toml")
            .filter(|h| h.len() == 8)
            .and_then(|h| u32::from_str_radix(h, 16).ok())
        {
            out.extend(rom_stub(fs, uid)?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::tests::{approval, exe, pkg};
    use crate::{
        Kind, MemFs, Op, Problem, SystemUpdate, apply, plan_system, read_record, reconcile,
        remove_update,
    };
    use alloc::vec;

    /// build_rust_exe.py's stub for Clock (the format build#90 writes and npk-pack's rom_stub matches).
    const CLOCK: &str = "format = 1\nkey = \"clock\"\nuid = 0xE0008001\nversion = \"0.2.412\"\ncode = 2612161530\n\
        caps = [\"ReadUserData\", \"WriteUserData\"]\n\n[[file]]\ntarget = \"Z:\\\\sys\\\\bin\\\\NEOCLOCK.EXE\"\n\
        sha256 = \"b528191f6089e4b56a222483bbedee3f5420ca76d7c99b975f2f10b411dfa18d\"\n";
    const UID: u32 = 0xE000_8001;
    const RUD: u64 = 1 << 15;
    const WUD: u64 = 1 << 16;

    fn rom() -> MemFs {
        let mut fs = MemFs::new();
        fs.put(&RomStub::path(UID), CLOCK.as_bytes());
        fs.put("Z:\\sys\\bin\\NEOCLOCK.EXE", b"rom");
        fs.put("Z:\\sys\\bin\\euser.dll", b"rom");
        fs
    }

    fn update(caps: u64, also: Option<(&str, Vec<u8>)>) -> crate::plan::tests::Pkg {
        let mut files = vec![("!:\\sys\\bin\\NEOCLOCK.EXE", Op::Install, exe(UID, caps))];
        files.extend(also.iter().map(|(t, d)| (*t, Op::Install, d.clone())));
        let mut p = pkg(UID, 0, &files);
        p.meta.kind = Kind::Npk;
        p
    }

    /// what, approval, drive, system info, the EXE's capabilities, the problems wanted
    type Case<'a> = (
        &'a str,
        Option<&'a crate::Approval>,
        u8,
        Option<SystemUpdate>,
        u64,
        Vec<Problem>,
    );

    const NEW: SystemUpdate = SystemUpdate {
        code: 2612170900,
        system_key: true,
    };

    #[test]
    fn parses_the_build_stub() {
        let s = RomStub::parse(CLOCK).unwrap();
        assert_eq!(
            (s.key.as_str(), s.uid, s.version, s.code),
            ("clock", UID, (0, 2, 412), 2612161530)
        );
        assert_eq!(s.caps, RUD | WUD);
        assert!(s.has("neoclock.exe") && !s.has("NEOCAL.EXE"));
        assert_eq!(
            s.list_line(),
            "uid=e0008001 name=clock version=0.2.412 drive=Z size=0 source=rom code=2612161530 system=1"
        );
        for bad in [
            "format = 2\n",
            "uid = 0x1\ncode = 1\n",
            &CLOCK.replace("Z:\\\\sys", "C:\\\\sys"),
        ] {
            assert!(RomStub::parse(bad).is_err(), "{bad}");
        }
        let mut fs = rom();
        assert_eq!(rom_stubs(&mut fs).unwrap(), [s]);
        assert_eq!(rom_stubs(&mut MemFs::new()).unwrap(), []);
    }

    #[test]
    fn a_system_update_replaces_the_rom_copy() {
        let mut fs = rom();
        let stub = "uid=e0008001 name=clock version=0.2.412 drive=Z size=0 source=rom code=2612161530 system=1\n";
        assert_eq!(crate::list_text(&mut fs).unwrap(), stub);
        let mut p = update(RUD | WUD, None);
        let pl = plan_system(
            &mut p,
            &mut fs,
            b'C',
            0,
            Some(&approval(0)),
            false,
            Some(NEW),
        )
        .unwrap();
        assert_eq!(pl.problems, []);
        assert_eq!((pl.caps, pl.code), (RUD | WUD, NEW.code));
        let rec = apply(&pl, &mut p, &mut fs, &mut |_, _| {}).unwrap();
        assert_eq!(read_record(&mut fs, UID).unwrap().code, NEW.code);
        assert!(fs.exists("C:\\sys\\bin\\NEOCLOCK.EXE") && rec.store);
        // LIST shows the update in place of the stub
        let line = crate::list_text(&mut fs).unwrap();
        assert!(
            line.starts_with("uid=e0008001 ")
                && line.ends_with(" drive=C size=156 source=store code=2612170900 system=1\n")
                && line.lines().count() == 1,
            "{line}"
        );
        // the same build again is not newer than what is installed
        let pl = plan_system(
            &mut p,
            &mut fs,
            b'C',
            0,
            Some(&approval(0)),
            false,
            Some(NEW),
        )
        .unwrap();
        assert_eq!(pl.problems, [Problem::NotNewer]);
    }

    #[test]
    fn each_condition_alone_refuses() {
        let a = approval(0);
        let cases: [Case; 7] = [
            // 1 + 3: no system key, no approval, a SIS
            (
                "side-loaded",
                None,
                b'C',
                Some(NEW),
                RUD,
                vec![
                    Problem::SystemOnly,
                    Problem::Eclipses("C:\\sys\\bin\\NEOCLOCK.EXE".into()),
                ],
            ),
            (
                "not a system key",
                Some(&a),
                b'C',
                Some(SystemUpdate {
                    system_key: false,
                    ..NEW
                }),
                RUD,
                vec![
                    Problem::SystemOnly,
                    Problem::Eclipses("C:\\sys\\bin\\NEOCLOCK.EXE".into()),
                ],
            ),
            (
                "no system info",
                Some(&a),
                b'C',
                None,
                RUD,
                vec![
                    Problem::SystemOnly,
                    Problem::Eclipses("C:\\sys\\bin\\NEOCLOCK.EXE".into()),
                ],
            ),
            // 4: the ROM's own build, or older
            (
                "not newer",
                Some(&a),
                b'C',
                Some(SystemUpdate {
                    code: 2612161530,
                    ..NEW
                }),
                RUD,
                vec![Problem::NotNewer],
            ),
            // 5: more than the ROM copy's capabilities
            (
                "over the ceiling",
                Some(&a),
                b'C',
                Some(NEW),
                RUD | 1 << 11,
                vec![Problem::Caps {
                    path: "C:\\sys\\bin\\NEOCLOCK.EXE".into(),
                    missing: 1 << 11,
                }],
            ),
            // 6: C: only
            (
                "memory card",
                Some(&a),
                b'E',
                Some(NEW),
                RUD,
                vec![Problem::SystemDrive],
            ),
            ("fine", Some(&a), b'C', Some(NEW), RUD, vec![]),
        ];
        for (what, appr, drive, sys, caps, want) in cases {
            let mut fs = rom();
            let mut p = update(caps, None);
            let pl = plan_system(&mut p, &mut fs, drive, 0, appr, false, sys).unwrap();
            if want.first() == Some(&Problem::SystemOnly) {
                // refused as a system update; the usual side-load problems may come with it
                assert!(
                    want.iter().all(|w| pl.problems.contains(w)),
                    "{what}: {:?}",
                    pl.problems
                );
            } else {
                assert_eq!(pl.problems, want, "{what}");
            }
        }
        // a SIS can't be a system update either
        let mut fs = rom();
        let mut p = update(RUD, None);
        p.meta.kind = Kind::Sis;
        let pl = plan_system(&mut p, &mut fs, b'C', 0, Some(&a), false, Some(NEW)).unwrap();
        assert!(pl.problems.contains(&Problem::SystemOnly));
        // 2: a ROM file the stub doesn't list stays built in
        let mut p = update(RUD, Some(("!:\\sys\\bin\\euser.dll", exe(0, 0))));
        let pl = plan_system(&mut p, &mut fs, b'C', 0, Some(&a), false, Some(NEW)).unwrap();
        assert_eq!(
            pl.problems,
            [Problem::Eclipses("C:\\sys\\bin\\euser.dll".into())]
        );
    }

    #[test]
    fn remove_updates_and_reconcile_keep_the_data() {
        let mut fs = rom();
        let mut p = update(RUD, None);
        p.items.push(crate::Item {
            target: "C:\\private\\e0008001\\alarms.dat".into(),
            op: Op::Null,
            sha1: None,
            index: 9,
        });
        let pl = plan_system(
            &mut p,
            &mut fs,
            b'C',
            0,
            Some(&approval(0)),
            false,
            Some(NEW),
        )
        .unwrap();
        apply(&pl, &mut p, &mut fs, &mut |_, _| {}).unwrap();
        fs.put("C:\\private\\e0008001\\alarms.dat", b"7:00");
        // an old client's Uninstall would delete its data: refused, the update stays
        assert_eq!(
            crate::uninstall(&mut fs, UID, &mut |_, _| {}).map(|_| ()),
            Err(crate::Error::Refused)
        );
        assert!(fs.exists("C:\\sys\\bin\\NEOCLOCK.EXE"));
        remove_update(&mut fs, UID, &mut |_, _| {}).unwrap();
        assert!(
            !fs.exists("C:\\sys\\bin\\NEOCLOCK.EXE")
                && fs.exists("C:\\private\\e0008001\\alarms.dat")
        );
        assert_eq!(read_record(&mut fs, UID), Err(crate::Error::NotFound));
        // not a system app: Remove updates is an uninstall's job
        assert_eq!(
            remove_update(&mut fs, 0xE100_0001, &mut |_, _| {}).map(|_| ()),
            Err(crate::Error::Refused)
        );

        // a newer ROM (flashed over an older update) drops the update at boot; a newer update stays
        let pl = plan_system(
            &mut p,
            &mut fs,
            b'C',
            0,
            Some(&approval(0)),
            false,
            Some(NEW),
        )
        .unwrap();
        apply(&pl, &mut p, &mut fs, &mut |_, _| {}).unwrap();
        assert_eq!(reconcile(&mut fs).unwrap(), []);
        fs.put(
            &RomStub::path(UID),
            CLOCK.replace("2612161530", "2612180000").as_bytes(),
        );
        assert_eq!(reconcile(&mut fs).unwrap(), [UID]);
        assert!(
            !fs.exists("C:\\sys\\bin\\NEOCLOCK.EXE")
                && fs.exists("C:\\private\\e0008001\\alarms.dat")
        );
    }
}
