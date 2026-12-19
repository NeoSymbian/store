// SPDX-License-Identifier: Apache-2.0
//! Package records: one text file per package, `C:\private\e0009002\packages\<uid hex>`, `key=value` lines. The
//! record is what NEOINST trusts about what is installed; its rename into place commits an install (see `txn`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use crate::fs::Fs;
use crate::{Error, Kind, Result, e32hdr, hex, unhex};

pub(crate) const PACKAGES: &str = "C:\\private\\e0009002\\packages\\";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub uid: u32,
    pub name: String,
    pub vendor: String,
    pub version: (u16, u16, u32),
    pub kind: Kind,
    /// Installed with the store's approval (else a side-load).
    pub store: bool,
    /// The capabilities granted: the user's consent plus the store-approved system ones.
    pub caps: u64,
    /// The drive the user chose.
    pub drive: u8,
    /// Bytes installed.
    pub size: u64,
    pub non_removable: bool,
    /// The SIDs of the package's EXEs: their `\private\<sid>\` folders belong to it.
    pub sids: Vec<u32>,
    /// Every installed file (with its drive) and its SHA-1, `\sys\hash` entries included.
    pub files: Vec<(String, [u8; 20])>,
    /// FileRun entries to run before uninstalling: installed path, SIS flags.
    pub runs: Vec<(String, u32)>,
    /// FileNull entries: files the app makes, deleted on uninstall.
    pub nulls: Vec<String>,
    /// The store's detached approval record ([`crate::Approval::record`], one line), kept so a side-load of the same
    /// bytes is still a store install (NS16).
    pub approval: Option<String>,
    /// An `.npk`'s build code (0: none). A system package's update must be above the ROM's and the installed one.
    pub code: u64,
}

impl Record {
    pub fn path(uid: u32) -> String {
        format!("{PACKAGES}{uid:08x}")
    }

    pub fn to_text(&self) -> String {
        let clean = |s: &str| s.replace(['\n', '\r'], " ");
        let (ma, mi, b) = self.version;
        let mut t = format!(
            "uid={:08x}\nname={}\nvendor={}\nversion={ma}.{mi}.{b}\nkind={}\nsource={}\ncaps={:x}\ndrive={}\nsize={}\nremovable={}\n",
            self.uid,
            clean(&self.name),
            clean(&self.vendor),
            if self.kind == Kind::Npk { "npk" } else { "sis" },
            if self.store { "store" } else { "sideload" },
            self.caps,
            self.drive as char,
            self.size,
            u8::from(!self.non_removable),
        );
        for s in &self.sids {
            let _ = writeln!(t, "sid={s:08x}");
        }
        for (p, h) in &self.files {
            let _ = writeln!(t, "file={} {p}", hex(h));
        }
        for (p, f) in &self.runs {
            let _ = writeln!(t, "run={f:x} {p}");
        }
        for p in &self.nulls {
            let _ = writeln!(t, "null={p}");
        }
        if let Some(a) = &self.approval {
            let _ = writeln!(t, "approval={}", a.replace(['\n', '\r'], " "));
        }
        if self.code != 0 {
            let _ = writeln!(t, "code={}", self.code);
        }
        t
    }

    pub fn parse(text: &str) -> Result<Record> {
        let mut r = Record {
            uid: 0,
            name: String::new(),
            vendor: String::new(),
            version: (0, 0, 0),
            kind: Kind::Sis,
            store: false,
            caps: 0,
            drive: b'C',
            size: 0,
            non_removable: false,
            sids: Vec::new(),
            files: Vec::new(),
            runs: Vec::new(),
            nulls: Vec::new(),
            approval: None,
            code: 0,
        };
        for line in text.lines() {
            line.split_once('=')
                .and_then(|(k, v)| field(&mut r, k, v))
                .ok_or(Error::Corrupt)?;
        }
        if r.uid == 0 {
            Err(Error::Corrupt)
        } else {
            Ok(r)
        }
    }

    /// inst-ipc LIST's line for this package; `system`: the ROM has it, this is a system app's update (NS18).
    pub fn list_line(&self, system: bool) -> String {
        let (ma, mi, b) = self.version;
        let mut line = format!(
            "uid={:08x} name={} version={ma}.{mi}.{b} drive={} size={} source={}",
            self.uid,
            self.name.replace(['\n', '\r'], " "),
            self.drive as char,
            self.size,
            if self.store { "store" } else { "sideload" }
        );
        if self.code != 0 {
            let _ = write!(line, " code={}", self.code);
        }
        if system {
            line += " system=1";
        }
        line
    }
}

fn field(r: &mut Record, k: &str, v: &str) -> Option<()> {
    let hexnum = |v: &str| u64::from_str_radix(v, 16).ok();
    match k {
        "uid" => r.uid = u32::try_from(hexnum(v)?).ok()?,
        "name" => r.name = v.to_string(),
        "vendor" => r.vendor = v.to_string(),
        "version" => r.version = parse_version(v)?,
        "kind" => r.kind = if v == "npk" { Kind::Npk } else { Kind::Sis },
        "source" => r.store = v == "store",
        "caps" => r.caps = hexnum(v)?,
        "drive" => r.drive = *v.as_bytes().first()?,
        "size" => r.size = v.parse().ok()?,
        "removable" => r.non_removable = v == "0",
        "sid" => r.sids.push(u32::try_from(hexnum(v)?).ok()?),
        "file" => {
            let (h, p) = v.split_once(' ')?;
            r.files.push((p.to_string(), unhex(h)?));
        }
        "run" => {
            let (f, p) = v.split_once(' ')?;
            r.runs
                .push((p.to_string(), u32::try_from(hexnum(f)?).ok()?));
        }
        "null" => r.nulls.push(v.to_string()),
        "approval" => r.approval = Some(v.to_string()),
        "code" => r.code = v.parse().ok()?,
        _ => {}
    }
    Some(())
}

fn parse_version(v: &str) -> Option<(u16, u16, u32)> {
    let mut it = v.split('.');
    let r = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    );
    it.next().is_none().then_some(r)
}

/// The record of an installed package.
pub fn read_record(fs: &mut dyn Fs, uid: u32) -> Result<Record> {
    let data = fs.read(&Record::path(uid)).map_err(|e| {
        if e == Error::Fs(-1) {
            Error::NotFound
        } else {
            e
        }
    })?;
    Record::parse(core::str::from_utf8(&data).map_err(|_| Error::Corrupt)?)
}

/// LIST's reply: a line per installed package, then one per system app with no update on C: (its ROM stub, NS18).
pub fn list_text(fs: &mut dyn Fs) -> Result<String> {
    let records = list(fs)?;
    let stubs = crate::rom::rom_stubs(fs)?;
    let mut out = String::new();
    for r in &records {
        out += &r.list_line(stubs.iter().any(|s| s.uid == r.uid));
        out.push('\n');
    }
    for s in stubs
        .iter()
        .filter(|s| !records.iter().any(|r| r.uid == s.uid))
    {
        out += &s.list_line();
        out.push('\n');
    }
    Ok(out)
}

/// Every installed package.
pub fn list(fs: &mut dyn Fs) -> Result<Vec<Record>> {
    let names = match fs.list_dir(PACKAGES) {
        Err(Error::Fs(-12)) => return Ok(Vec::new()), // KErrPathNotFound: nothing installed yet
        r => r?,
    };
    let mut out = Vec::new();
    for n in names {
        // only `<8 hex digits>`: skips nothing of ours, but a stray file can't break LIST
        if let Some(uid) = (n.len() == 8)
            .then(|| u32::from_str_radix(&n, 16).ok())
            .flatten()
        {
            out.push(read_record(fs, uid)?);
        }
    }
    Ok(out)
}

/// SISREG's `IsSidPresent`: an installed package has an EXE with this SID.
pub fn sid_present(fs: &mut dyn Fs, sid: u32) -> Result<bool> {
    Ok(list(fs)?.iter().any(|r| r.sids.contains(&sid)))
}

/// SISREG's `SidToFileName`: the installed EXE with this SID, on `drive` if given (b'A'..=b'Z').
// shortcut: reads the candidate EXEs whole for their headers (records keep no SID per file); add `sid=<sid> <path>`
// to the record if AppArc's scans get slow
pub fn sid_file(fs: &mut dyn Fs, sid: u32, drive: Option<u8>) -> Result<Option<String>> {
    for r in list(fs)?.into_iter().filter(|r| r.sids.contains(&sid)) {
        for (path, _) in &r.files {
            let low = path.to_ascii_lowercase();
            let exe = low.get(1..).is_some_and(|p| p.starts_with(":\\sys\\bin\\"))
                && low.ends_with(".exe");
            if !exe || drive.is_some_and(|d| !path.as_bytes()[0].eq_ignore_ascii_case(&d)) {
                continue;
            }
            let h = fs.read(path).ok().and_then(|d| e32hdr::parse(&d));
            if h.is_some_and(|h| h.is_exe() && h.sid == sid) {
                return Ok(Some(path.clone()));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::fs::MemFs;
    use alloc::vec;

    pub(crate) fn record() -> Record {
        Record {
            uid: 0xE100_0001,
            name: "X-plore\nPro".into(),
            vendor: "Lonely Cat".into(),
            version: (1, 58, 7),
            kind: Kind::Sis,
            store: true,
            caps: 1 << 13 | 1 << 11,
            drive: b'E',
            size: 1234,
            non_removable: false,
            sids: vec![0xE100_0001],
            files: vec![("E:\\sys\\bin\\x.exe".into(), [9; 20])],
            runs: vec![("E:\\sys\\bin\\x.exe".into(), 4)],
            nulls: vec!["C:\\private\\e1000001\\x.ini".into()],
            approval: Some(r#"{"payload":"eyJ9","signature":"AA=="}"#.into()),
            code: 2612161530,
        }
    }

    #[test]
    fn round_trip_and_list() {
        let r = record();
        let back = Record::parse(&r.to_text()).unwrap();
        assert_eq!(
            back,
            Record {
                name: "X-plore Pro".into(),
                ..r.clone()
            }
        );
        let mut fs = MemFs::new();
        assert_eq!(list(&mut fs), Ok(vec![]));
        fs.put(&Record::path(r.uid), r.to_text().as_bytes());
        fs.put("C:\\private\\e0009002\\packages\\junk.txt", b"x");
        assert_eq!(
            list(&mut fs)
                .unwrap()
                .iter()
                .map(|r| r.list_line(false))
                .collect::<Vec<_>>(),
            [
                "uid=e1000001 name=X-plore Pro version=1.58.7 drive=E size=1234 source=store code=2612161530"
            ]
        );
        let sis = Record {
            code: 0,
            ..r.clone()
        };
        assert_eq!(
            sis.list_line(true),
            "uid=e1000001 name=X-plore Pro version=1.58.7 drive=E size=1234 source=store system=1"
        );
        assert_eq!(read_record(&mut fs, 5), Err(Error::NotFound));
        assert_eq!(Record::parse("uid=zz\n"), Err(Error::Corrupt));
    }

    #[test]
    fn sids_to_files() {
        let exe = |sid| e32hdr::image(e32hdr::UID1_EXE, sid, 0, 0);
        let mut fs = MemFs::new();
        let r = Record {
            sids: vec![0xE100_0001, 0xE100_0002],
            files: vec![
                ("E:\\resource\\apps\\a.exe".into(), [0; 20]),
                ("E:\\sys\\bin\\a.dll".into(), [0; 20]),
                ("E:\\sys\\bin\\a.exe".into(), [0; 20]),
                ("E:\\sys\\bin\\b.EXE".into(), [0; 20]),
            ],
            ..record()
        };
        fs.put("E:\\resource\\apps\\a.exe", &exe(0xE100_0002));
        fs.put("E:\\sys\\bin\\a.dll", &exe(0xE100_0002));
        fs.put("E:\\sys\\bin\\a.exe", &exe(0xE100_0001));
        fs.put("E:\\sys\\bin\\b.EXE", &exe(0xE100_0002));
        assert_eq!(sid_present(&mut fs, 0xE100_0002), Ok(false));
        fs.put(&Record::path(r.uid), r.to_text().as_bytes());
        assert_eq!(sid_present(&mut fs, 0xE100_0002), Ok(true));
        assert_eq!(sid_present(&mut fs, 0xE100_0003), Ok(false));
        assert_eq!(
            sid_file(&mut fs, 0xE100_0002, None),
            Ok(Some("E:\\sys\\bin\\b.EXE".into()))
        );
        assert_eq!(
            sid_file(&mut fs, 0xE100_0001, Some(b'e')),
            Ok(Some("E:\\sys\\bin\\a.exe".into()))
        );
        assert_eq!(sid_file(&mut fs, 0xE100_0001, Some(b'C')), Ok(None));
        assert_eq!(sid_file(&mut fs, 0xE100_0003, None), Ok(None));
    }
}
