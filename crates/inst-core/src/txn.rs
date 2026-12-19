// SPDX-License-Identifier: Apache-2.0
//! Installing and uninstalling safely across power cuts.
//!
//! Install: stage every new file (and the new record) on its own drive under `<d>:\private\e0009002\stage\<uid>\`;
//! write the journal (`journal.tmp`, renamed to `journal`); then for each target, move what is there to
//! `<d>:\private\e0009002\backup\<uid>\` and the staged file into place, all same-drive renames. The package record
//! is the journal's last move: **its rename into place is the commit point**. Then the journal is deleted and the
//! stage and backup folders swept. Uninstall is the same with nothing staged: every file goes to backup, the record
//! last.
//!
//! [`recover`] at start: no journal = nothing to undo. A journal whose last move is done = committed, finish (only the
//! sweep was left). Otherwise undo every move in reverse: the old state exactly. Rolling forward after the commit
//! point costs nothing (there is nothing left but cleanup) and everything before it can be undone from the backups;
//! the record, the one file NEOINST trusts, switches in one rename. Undo is idempotent, so a cut during recovery is
//! recovered again. One job at a time: NEOINST serialises them.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use inst_ipc::phase;

use crate::fs::Fs;
use crate::plan::Plan;
use crate::record::{Record, read_record};
use crate::{Error, Install, Result, Source, sha1};

const JOURNAL: &str = "C:\\private\\e0009002\\journal";
const JOURNAL_TMP: &str = "C:\\private\\e0009002\\journal.tmp";

fn work(drive: u8, what: &str) -> String {
    format!("{}:\\private\\e0009002\\{what}\\", drive as char)
}

fn work_uid(drive: u8, what: &str, uid: u32) -> String {
    format!("{}{uid:08x}\\", work(drive, what))
}

fn drive_of(p: &str) -> u8 {
    p.as_bytes()[0].to_ascii_uppercase()
}

fn parent(p: &str) -> &str {
    &p[..p.rfind('\\').map_or(0, |i| i + 1)]
}

/// One step of a job: `target` to `backup` (if it existed), then `staged` to `target` (if any).
#[derive(Debug)]
struct Move {
    target: String,
    backup: Option<String>,
    staged: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// No job was interrupted.
    Clean,
    /// A job of this UID was interrupted before its commit point and undone.
    RolledBack(u32),
    /// A job of this UID was interrupted after its commit point and finished.
    Finished(u32),
}

/// Installs a plan without problems from the same `src`. `progress(phase, percent)` takes inst-ipc's phases.
/// Returns the new record. On an error, the old state is back (or [`recover`] brings it back after a power cut).
pub fn apply(
    plan: &Plan,
    src: &mut dyn Source,
    fs: &mut dyn Fs,
    progress: &mut dyn FnMut(u8, u8),
) -> Result<Record> {
    if !plan.problems.is_empty() {
        return Err(Error::Refused);
    }
    if fs.exists(JOURNAL) {
        return Err(Error::Busy);
    }
    let uid = plan.meta.uid;
    let mut staged = Vec::new();
    let rec = match stage(plan, src, fs, progress, &mut staged) {
        Ok(rec) => rec,
        Err(e) => {
            for (t, _) in &staged {
                let _ = fs.rmdir_all(&work_uid(drive_of(t), "stage", uid));
            }
            return Err(e);
        }
    };
    let new: BTreeSet<String> = rec
        .files
        .iter()
        .map(|(p, _)| p.to_ascii_lowercase())
        .collect();
    let removed = match &plan.old {
        Some(o) if plan.meta.install == Install::New => {
            o.files.iter().map(|(p, _)| p.clone()).collect()
        }
        _ => Vec::new(),
    };
    let record = staged.pop().expect("the record is staged last");
    let moves = staged
        .into_iter()
        .map(|(t, s)| (t, Some(s)))
        .chain(
            removed
                .into_iter()
                .filter(|p| !new.contains(&p.to_ascii_lowercase()))
                .map(|p| (p, None)),
        )
        .chain([(record.0, Some(record.1))]);
    commit(fs, uid, moves.collect(), progress)?;
    Ok(rec)
}

/// Uninstalls a package. Run its [`Record::runs`] first ([`read_record`]); FileNull files are deleted too. A system
/// app's update (the ROM has its uid) is refused: [`remove_update`] keeps its data (NS18).
pub fn uninstall(fs: &mut dyn Fs, uid: u32, progress: &mut dyn FnMut(u8, u8)) -> Result<Record> {
    if fs.exists(JOURNAL) {
        return Err(Error::Busy);
    }
    if crate::rom::rom_stub(fs, uid)?.is_some() {
        return Err(Error::Refused);
    }
    let rec = read_record(fs, uid)?;
    if rec.non_removable {
        return Err(Error::Refused);
    }
    let files = rec
        .files
        .iter()
        .map(|(p, _)| p.clone())
        .chain(rec.nulls.iter().cloned());
    let moves = files
        .chain([Record::path(uid)])
        .map(|p| (p, None))
        .collect();
    commit(fs, uid, moves, progress)?;
    Ok(rec)
}

/// "Remove updates" (NS18): deletes a system app's update from C:, so the ROM copy runs again. Its data stays: the
/// app's FileNull files and `\private` folder belong to the ROM copy as much as to the update.
pub fn remove_update(
    fs: &mut dyn Fs,
    uid: u32,
    progress: &mut dyn FnMut(u8, u8),
) -> Result<Record> {
    if fs.exists(JOURNAL) {
        return Err(Error::Busy);
    }
    if crate::rom::rom_stub(fs, uid)?.is_none() {
        return Err(Error::Refused); // not a system app: that is an uninstall
    }
    let rec = read_record(fs, uid)?;
    let moves = rec
        .files
        .iter()
        .map(|(p, _)| p.clone())
        .chain([Record::path(uid)])
        .map(|p| (p, None))
        .collect();
    commit(fs, uid, moves, progress)?;
    Ok(rec)
}

/// At boot, after [`recover`] and before SYSSTART starts the apps (NS18): drops every system app update that is not
/// newer than its ROM copy (the phone was flashed with a newer image), keeping its data. Returns their UIDs.
pub fn reconcile(fs: &mut dyn Fs) -> Result<Vec<u32>> {
    let mut dropped = Vec::new();
    for rec in crate::record::list(fs)? {
        if crate::rom::rom_stub(fs, rec.uid)?.is_some_and(|s| rec.code <= s.code) {
            remove_update(fs, rec.uid, &mut |_, _| {})?;
            dropped.push(rec.uid);
        }
    }
    Ok(dropped)
}

/// Finishes or undoes an interrupted job, then sweeps the stage and backup folders of `drives` (every drive NEOINST
/// installs to). Run it before any other job.
pub fn recover(fs: &mut dyn Fs, drives: &[u8]) -> Result<Recovery> {
    if fs.exists(JOURNAL_TMP) {
        fs.delete(JOURNAL_TMP)?;
    }
    let mut out = Recovery::Clean;
    if fs.exists(JOURNAL) {
        let (uid, moves) = parse_journal(&fs.read(JOURNAL)?).ok_or(Error::Corrupt)?;
        out = if moves.last().is_some_and(|m| done(fs, m)) {
            Recovery::Finished(uid)
        } else {
            undo_all(fs, &moves)?;
            Recovery::RolledBack(uid)
        };
        fs.delete(JOURNAL)?;
    }
    for d in drives {
        fs.rmdir_all(&work(*d, "stage"))?;
        fs.rmdir_all(&work(*d, "backup"))?;
    }
    Ok(out)
}

/// Stages every copy, `\sys\hash` entry and the new record, pushing `(target, staged)` (the record last); returns
/// the new record.
fn stage(
    plan: &Plan,
    src: &mut dyn Source,
    fs: &mut dyn Fs,
    progress: &mut dyn FnMut(u8, u8),
    staged: &mut Vec<(String, String)>,
) -> Result<Record> {
    let uid = plan.meta.uid;
    let mut put = |fs: &mut dyn Fs, target: &str, data: &[u8]| -> Result<()> {
        let dir = work_uid(drive_of(target), "stage", uid);
        fs.mkdir_all(&dir)?;
        let s = format!("{dir}{}", staged.len());
        // in `staged` before writing, so a failed write's folder is swept too
        staged.push((target.to_string(), s));
        fs.write_new(&staged.last().unwrap().1, data)
    };
    let mut files = Vec::new();
    let mut size = 0;
    for (i, c) in plan.copies.iter().enumerate() {
        let data = src.read(c.index)?;
        let h = sha1(&data);
        if c.sha1.is_some_and(|e| e != h) {
            return Err(Error::Hash(c.index));
        }
        put(fs, &c.path, &data)?;
        files.push((c.path.clone(), h));
        size += data.len() as u64;
        progress(phase::STAGING, (i * 100 / plan.copies.len()) as u8);
    }
    for (path, i) in &plan.hash_files {
        let h = files[*i].1;
        put(fs, path, &h)?;
        files.push((path.clone(), sha1(&h)));
    }
    let m = &plan.meta;
    let mut rec = Record {
        uid,
        name: m.name.clone(),
        vendor: m.vendor.clone(),
        version: m.version,
        kind: m.kind,
        store: plan.store,
        caps: plan.caps,
        drive: plan.drive,
        size,
        non_removable: m.non_removable,
        sids: plan.sids.clone(),
        files,
        runs: plan.uninstall_runs.clone(),
        nulls: plan.nulls.clone(),
        approval: plan.approval.clone(),
        code: plan.code,
    };
    if let Some(o) = &plan.old {
        let lower = |v: &[String]| {
            v.iter()
                .map(|p| p.to_ascii_lowercase())
                .collect::<BTreeSet<_>>()
        };
        let nulls = lower(&rec.nulls);
        rec.nulls.extend(
            o.nulls
                .iter()
                .filter(|p| !nulls.contains(&p.to_ascii_lowercase()))
                .cloned(),
        );
        if m.install != Install::New {
            let new = lower(&rec.files.iter().map(|f| f.0.clone()).collect::<Vec<_>>());
            let kept = o
                .files
                .iter()
                .filter(|(p, _)| !new.contains(&p.to_ascii_lowercase()))
                .cloned();
            rec.files = kept.chain(rec.files).collect();
            rec.sids
                .extend(o.sids.iter().filter(|s| !plan.sids.contains(s)));
            rec.runs.extend(o.runs.iter().cloned());
            // shortcut: records keep no per-file sizes, so a partial upgrade counts replaced files twice
            rec.size += o.size;
            rec.caps |= o.caps;
            if m.install == Install::Patch {
                (rec.name, rec.version, rec.store) = (o.name.clone(), o.version, o.store);
                rec.approval.clone_from(&o.approval);
            }
        }
    }
    put(fs, &Record::path(uid), rec.to_text().as_bytes())?;
    Ok(rec)
}

/// Writes the journal and makes the moves; `(target, staged)` pairs, the record last.
fn commit(
    fs: &mut dyn Fs,
    uid: u32,
    steps: Vec<(String, Option<String>)>,
    progress: &mut dyn FnMut(u8, u8),
) -> Result<()> {
    let mut moves = Vec::new();
    let mut journal = format!("uid={uid:08x}\n");
    for (target, staged) in steps {
        let backup = if fs.exists(&target) {
            let dir = work_uid(drive_of(&target), "backup", uid);
            fs.mkdir_all(&dir)?;
            Some(format!("{dir}{}", moves.len()))
        } else if staged.is_none() {
            continue; // removing a file that is already gone
        } else {
            None
        };
        if staged.is_some() {
            fs.mkdir_all(parent(&target))?;
        }
        let _ = writeln!(
            journal,
            "m={target}|{}|{}",
            backup.as_deref().unwrap_or("-"),
            staged.as_deref().unwrap_or("-")
        );
        moves.push(Move {
            target,
            backup,
            staged,
        });
    }
    fs.mkdir_all(parent(JOURNAL))?;
    if fs.exists(JOURNAL_TMP) {
        fs.delete(JOURNAL_TMP)?;
    }
    fs.write_new(JOURNAL_TMP, journal.as_bytes())?;
    fs.rename(JOURNAL_TMP, JOURNAL)?;

    let n = moves.len();
    for (i, m) in moves.iter().enumerate() {
        if let Err(e) = do_move(fs, m) {
            progress(phase::ROLLING_BACK, 0);
            if undo_all(fs, &moves).is_ok() && fs.delete(JOURNAL).is_ok() {
                sweep(fs, uid, &moves);
            }
            return Err(e);
        }
        progress(phase::COPYING, ((i + 1) * 100 / n) as u8);
    }
    // committed: the rest is cleanup, which `recover` redoes if it is cut short
    if fs.delete(JOURNAL).is_ok() {
        sweep(fs, uid, &moves);
    }
    progress(phase::DONE, 100);
    Ok(())
}

fn sweep(fs: &mut dyn Fs, uid: u32, moves: &[Move]) {
    let drives: BTreeSet<u8> = moves.iter().map(|m| drive_of(&m.target)).collect();
    for d in drives {
        let _ = fs.rmdir_all(&work_uid(d, "stage", uid));
        let _ = fs.rmdir_all(&work_uid(d, "backup", uid));
    }
}

fn do_move(fs: &mut dyn Fs, m: &Move) -> Result<()> {
    if let Some(b) = &m.backup {
        fs.rename(&m.target, b)?;
    }
    if let Some(s) = &m.staged {
        fs.rename(s, &m.target)?;
    }
    Ok(())
}

fn done(fs: &mut dyn Fs, m: &Move) -> bool {
    let backed_up = m.backup.as_ref().is_none_or(|b| fs.exists(b));
    backed_up && (m.staged.is_none() || fs.exists(&m.target))
}

fn undo_all(fs: &mut dyn Fs, moves: &[Move]) -> Result<()> {
    for m in moves.iter().rev() {
        match &m.backup {
            Some(b) if fs.exists(b) => {
                if fs.exists(&m.target) {
                    fs.delete(&m.target)?;
                }
                fs.rename(b, &m.target)?;
            }
            Some(_) => {} // never moved, or already put back
            None if m.staged.is_some() && fs.exists(&m.target) => fs.delete(&m.target)?,
            None => {}
        }
    }
    Ok(())
}

fn parse_journal(data: &[u8]) -> Option<(u32, Vec<Move>)> {
    let mut lines = core::str::from_utf8(data).ok()?.lines();
    let uid = u32::from_str_radix(lines.next()?.strip_prefix("uid=")?, 16).ok()?;
    let opt = |s: &str| (s != "-").then(|| s.to_string());
    let moves = lines.map(|l| {
        let mut f = l.strip_prefix("m=")?.split('|');
        let m = Move {
            target: f.next()?.to_string(),
            backup: opt(f.next()?),
            staged: opt(f.next()?),
        };
        f.next().is_none().then_some(m)
    });
    Some((uid, moves.collect::<Option<Vec<_>>>()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::MemFs;
    use crate::plan::tests::{Pkg, exe, pkg};
    use crate::plan::{Problem, plan};
    use crate::{Install, Op, RUN_UNINSTALL, USER_CAPS, list};
    use alloc::collections::BTreeMap;
    use alloc::vec;

    const UID: u32 = 0xE100_0001;

    /// What a user or the loader sees: every file outside NEOINST's stage, backup and journal.
    fn visible(fs: &MemFs) -> BTreeMap<String, Vec<u8>> {
        let ours = |p: &str| {
            p.get(2..).is_some_and(|r| {
                r.starts_with("\\private\\e0009002\\stage\\")
                    || r.starts_with("\\private\\e0009002\\backup\\")
                    || r.starts_with("\\private\\e0009002\\journal")
            })
        };
        fs.files
            .iter()
            .filter(|(p, _)| !ours(p))
            .map(|(p, d)| (p.clone(), d.clone()))
            .collect()
    }

    fn leftovers(fs: &MemFs) -> Vec<String> {
        fs.files
            .keys()
            .filter(|p| p.contains("\\private\\e0009002\\") && !p.contains("\\packages\\"))
            .cloned()
            .collect()
    }

    fn install(fs: &mut MemFs, p: &mut Pkg, drive: u8) -> Result<Record> {
        let pl = plan(p, fs, drive, USER_CAPS, None, false)?;
        apply(&pl, p, fs, &mut |_, _| {})
    }

    fn v1() -> Pkg {
        pkg(
            UID,
            1,
            &[
                ("!:\\sys\\bin\\app.exe", Op::Install, exe(UID, 1 << 13)),
                (
                    "!:\\resource\\apps\\app.mif",
                    Op::Install,
                    b"icon1".to_vec(),
                ),
                (
                    "!:\\private\\e1000001\\old.ini",
                    Op::Install,
                    b"old".to_vec(),
                ),
                (
                    "!:\\private\\10003a3f\\import\\apps\\app_reg.rsc",
                    Op::Install,
                    b"reg".to_vec(),
                ),
                (
                    "!:\\sys\\bin\\bye.exe",
                    Op::Run {
                        flags: RUN_UNINSTALL,
                    },
                    exe(0xE100_0002, 0),
                ),
                ("", Op::Text { flags: 0 }, b"hello".to_vec()),
                ("c:\\private\\e1000001\\made.dat", Op::Null, vec![]),
            ],
        )
    }

    fn v2() -> Pkg {
        pkg(
            UID,
            2,
            &[
                ("!:\\sys\\bin\\app.exe", Op::Install, exe(UID, 1 << 14)),
                (
                    "!:\\resource\\apps\\app.mif",
                    Op::Install,
                    b"icon2".to_vec(),
                ),
                (
                    "!:\\private\\e1000001\\new.ini",
                    Op::Install,
                    b"new".to_vec(),
                ),
            ],
        )
    }

    #[test]
    fn store_install_keeps_the_approval() {
        let mut fs = MemFs::new();
        let a = crate::Approval {
            release_id: 1,
            app_id: "a".into(),
            uid: UID,
            system_caps: 0,
            record: r#"{"payload":"eyJ9","signature":"AA=="}"#.into(),
        };
        let mut p = v2();
        let pl = plan(&mut p, &mut fs, b'C', USER_CAPS, Some(&a), false).unwrap();
        let r = apply(&pl, &mut p, &mut fs, &mut |_, _| {}).unwrap();
        assert!(r.store);
        let back = crate::read_record(&mut fs, UID).unwrap();
        assert_eq!(back.approval.as_deref(), Some(a.record.as_str()));
    }

    #[test]
    fn install_upgrade_uninstall() {
        let mut fs = MemFs::new();
        let r = install(&mut fs, &mut v1(), b'E').unwrap();
        assert!(leftovers(&fs).is_empty(), "{:?}", leftovers(&fs));
        assert_eq!(fs.files["e:\\resource\\apps\\app.mif"], b"icon1");
        assert_eq!(fs.files["c:\\sys\\hash\\app.exe"], sha1(&exe(UID, 1 << 13)));
        assert_eq!(r.runs, [("E:\\sys\\bin\\bye.exe".into(), RUN_UNINSTALL)]);
        assert_eq!(r.nulls, ["C:\\private\\e1000001\\made.dat"]);
        assert_eq!(r.sids, [UID, 0xE100_0002]);
        assert_eq!(list(&mut fs).unwrap(), [r]);

        // SA over v1 on another drive: v1's files go, v2's come
        fs.put("C:\\private\\e1000001\\made.dat", b"runtime");
        let r2 = install(&mut fs, &mut v2(), b'C').unwrap();
        let mut names: Vec<_> = visible(&fs).into_keys().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "c:\\private\\e0009002\\packages\\e1000001",
                "c:\\private\\e1000001\\made.dat",
                "c:\\private\\e1000001\\new.ini",
                "c:\\resource\\apps\\app.mif",
                "c:\\sys\\bin\\app.exe",
            ]
        );
        assert_eq!(r2.nulls, ["C:\\private\\e1000001\\made.dat"]);
        // a downgrade is refused unless forced
        assert_eq!(
            plan(&mut v1(), &mut fs, b'C', USER_CAPS, None, false)
                .unwrap()
                .problems,
            [Problem::Downgrade]
        );
        assert!(
            plan(&mut v1(), &mut fs, b'C', USER_CAPS, None, true)
                .unwrap()
                .problems
                .is_empty()
        );

        uninstall(&mut fs, UID, &mut |_, _| {}).unwrap();
        assert!(fs.files.is_empty(), "{:?}", fs.files.keys());
        assert_eq!(
            uninstall(&mut fs, UID, &mut |_, _| {}),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn patch_and_partial_upgrade() {
        let mut fs = MemFs::new();
        let mut sp = pkg(
            UID,
            1,
            &[(
                "!:\\private\\e1000001\\extra.dat",
                Op::Install,
                b"x".to_vec(),
            )],
        );
        sp.meta.install = Install::Patch;
        assert_eq!(
            plan(&mut sp, &mut fs, b'C', 0, None, false)
                .unwrap()
                .problems,
            [
                Problem::BadTarget("C:\\private\\e1000001\\extra.dat".into()),
                Problem::NoBase
            ]
        );
        install(&mut fs, &mut v1(), b'C').unwrap();
        let r = install(&mut fs, &mut sp, b'C').unwrap();
        assert_eq!(r.version, (1, 0, 0));
        assert!(
            r.files.iter().any(|f| f.0.ends_with("old.ini"))
                && r.files.iter().any(|f| f.0.ends_with("extra.dat"))
        );
        // a patch never replaces the base's files
        let mut bad = pkg(
            UID,
            1,
            &[("!:\\resource\\apps\\app.mif", Op::Install, b"evil".to_vec())],
        );
        bad.meta.install = Install::Patch;
        let pl = plan(&mut bad, &mut fs, b'C', 0, None, false).unwrap();
        assert_eq!(
            pl.problems,
            [Problem::PatchOverwrites(
                "C:\\resource\\apps\\app.mif".into()
            )]
        );
        // PU replaces and adds, keeps the rest
        let mut pu = v2();
        pu.meta.install = Install::Partial;
        let r = install(&mut fs, &mut pu, b'C').unwrap();
        assert_eq!(r.version, (2, 0, 0));
        assert_eq!(fs.files["c:\\resource\\apps\\app.mif"], b"icon2");
        assert!(fs.files.contains_key("c:\\private\\e1000001\\old.ini"));
        assert!(fs.files.contains_key("c:\\private\\e1000001\\extra.dat"));
        uninstall(&mut fs, UID, &mut |_, _| {}).unwrap();
        assert!(fs.files.is_empty(), "{:?}", fs.files.keys());
    }

    #[test]
    fn clashes_with_other_packages() {
        let mut fs = MemFs::new();
        install(&mut fs, &mut v1(), b'E').unwrap();
        // the same \sys\bin name on another drive, the same SID, another vendor's UID
        let mut b = pkg(
            0xE100_0005,
            1,
            &[("!:\\sys\\bin\\app.exe", Op::Install, exe(UID, 0))],
        );
        let pl = plan(&mut b, &mut fs, b'C', 0, None, false).unwrap();
        assert_eq!(
            pl.problems,
            [
                Problem::Owned {
                    path: "C:\\sys\\bin\\app.exe".into(),
                    owner: UID
                },
                Problem::SidTaken {
                    sid: UID,
                    owner: UID
                },
            ]
        );
        // a side-loaded EXE may not take a protected SID (a system server's private folder)
        let mut d = pkg(
            0xE100_0006,
            1,
            &[("!:\\sys\\bin\\d.exe", Op::Install, exe(0x1000_3A3F, 0))],
        );
        let pl = plan(&mut d, &mut fs, b'C', 0, None, false).unwrap();
        assert_eq!(pl.problems, [Problem::SidReserved(0x1000_3A3F)]);
        let mut c = v2();
        c.meta.vendor = "Someone else".into();
        let pl = plan(&mut c, &mut fs, b'E', USER_CAPS, None, false).unwrap();
        assert_eq!(pl.problems, [Problem::Vendor("Vendor".into())]);
        assert_eq!(
            apply(&pl, &mut c, &mut fs, &mut |_, _| {}),
            Err(Error::Refused)
        );
    }

    #[test]
    fn bad_hash_leaves_nothing() {
        let mut fs = MemFs::new();
        let mut p = v1();
        p.items[1].sha1 = Some([0; 20]);
        assert_eq!(install(&mut fs, &mut p, b'E'), Err(Error::Hash(1)));
        assert!(fs.files.is_empty(), "{:?}", fs.files.keys());
    }

    /// Cuts the power at every change of `job`, then at every change of the first recovery: the visible files are
    /// always exactly `before` or exactly `after`.
    fn power_cuts(start: &MemFs, job: &dyn Fn(&mut MemFs) -> Result<Record>) {
        let before = visible(start);
        let mut full = start.clone();
        job(&mut full).unwrap();
        let after = visible(&full);
        assert_ne!(before, after);
        let (mut old, mut new) = (0, 0);
        for n in 0..full.ops - start.ops {
            let mut fs = start.clone();
            fs.fail_at = Some(start.ops + n);
            // Ok when the cut only hit the cleanup after the commit point
            let ok = job(&mut fs).is_ok();
            if ok {
                assert_eq!(visible(&fs), after, "cut {n}");
            }
            // and a second cut during recovery
            for m in 0.. {
                let mut again = fs.clone();
                again.fail_at = Some(fs.ops + m);
                let cut = recover(&mut again, b"CE").is_err();
                again.fail_at = None;
                recover(&mut again, b"CE").unwrap();
                let v = visible(&again);
                assert!(
                    v == after || (v == before && !ok),
                    "cut {n}/{m}: {:?}",
                    v.keys()
                );
                if v == before {
                    old += 1
                } else {
                    new += 1
                }
                assert!(
                    leftovers(&again).is_empty(),
                    "cut {n}/{m}: {:?}",
                    leftovers(&again)
                );
                if !cut {
                    break;
                }
            }
        }
        assert!(old > 0 && new > 0, "{old} rolled back, {new} finished");
    }

    #[test]
    fn power_cut_install() {
        let mut fs = MemFs::new();
        power_cuts(&fs, &|fs| install(fs, &mut v1(), b'E'));
        install(&mut fs, &mut v1(), b'E').unwrap();
        fs.put("C:\\private\\e1000001\\made.dat", b"runtime");
        power_cuts(&fs, &|fs| install(fs, &mut v2(), b'E'));
        // the same package again: old and new record are equal, the files too
        let mut same = fs.clone();
        install(&mut same, &mut v1(), b'E').unwrap();
        assert_eq!(visible(&same), visible(&fs));
    }

    #[test]
    fn power_cut_uninstall() {
        let mut fs = MemFs::new();
        install(&mut fs, &mut v1(), b'E').unwrap();
        fs.put("C:\\private\\e1000001\\made.dat", b"runtime");
        power_cuts(&fs, &|fs| uninstall(fs, UID, &mut |_, _| {}));
    }

    #[test]
    fn a_journal_blocks_jobs_until_recovered() {
        let mut fs = MemFs::new();
        fs.put(
            JOURNAL,
            b"uid=e1000001\nm=C:\\x|-|C:\\private\\e0009002\\stage\\e1000001\\0\n",
        );
        fs.put("C:\\x", b"half-installed");
        assert_eq!(install(&mut fs, &mut v1(), b'E'), Err(Error::Busy));
        assert_eq!(uninstall(&mut fs, UID, &mut |_, _| {}), Err(Error::Busy));
        assert_eq!(recover(&mut fs, b"CE"), Ok(Recovery::Finished(UID)));
        install(&mut fs, &mut v1(), b'E').unwrap();
        assert_eq!(recover(&mut fs, b"CE"), Ok(Recovery::Clean));
        fs.put(JOURNAL, b"garbage");
        assert_eq!(recover(&mut fs, b"CE"), Err(Error::Corrupt));
    }
}
