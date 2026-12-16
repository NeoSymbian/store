// SPDX-License-Identifier: Apache-2.0
//! SISREG.EXE (0xE0009003, docs apps/store.md ST9, NS21): `!SisRegistryServer`, the read side of the 2010 SIS registry
//! for the 2010 `sisregistryclient.dll` (built from its own sources by build), answered from NEOINST's package
//! records. AppArc's SID checker asks `IsSidPresent`/`SidToFileName` before it lists an app on a drive that is neither
//! the system drive nor the ROM; old programs (fshell's `swi`) list packages and open entries. Writes, trust and
//! certificates get `KErrNotSupported`: NEOINST is the only writer.
#![no_std]
extern crate alloc;

// NEOINST's file-system adapter; only its reads are used here (a ROM EXE: AllFiles reads the records and \sys\bin)
#[path = "../../inst/src/efs.rs"]
mod efs;

use alloc::vec::Vec;
use core::ops::ControlFlow;
use e32::ipc::TVersion;
use e32::server::{self, Message, Server, Service};
use e32::{dprintln, fs, rt};
use efs::Efs;
use inst_core::swreg::{self, Stream};
use inst_core::{Fs, Record};

/// The 2010 server's name (appinstall `sisregistryclientserver.h` `KSisRegistryName`).
const NAME: &str = "!SisRegistryServer";

/// `Swi::TSisRegistryMessages` as built with `SYMBIAN_UNIVERSAL_INSTALL_FRAMEWORK` (defined by our variant .hrh,
/// `Symbian_OS_tb102sf.hrh`): `ERemoveDrive` is left out, so from 19 on these are one lower than the legacy server's.
/// "out" = the reply's slot; a list reply that doesn't fit completes `KErrOverflow` with the size it needs there.
mod op {
    // session
    /// 0: the SID (`TPckgC<TUid>`). 1: out `TPckgBuf<TBool>`.
    pub const IS_SID_PRESENT: i32 = 23;
    /// 0: the SID. 1: out (desc16) the EXE's full name. 2: a drive number (0 = A:), or -1 for any drive.
    pub const SID_TO_FILE_NAME: i32 = 24;
    /// 0: out, the UIDs (count, then each).
    pub const INSTALLED_UIDS: i32 = 33;
    /// 0: out, the packages (count, then `CSisRegistryPackage`s).
    pub const INSTALLED_PACKAGES: i32 = 34;
    /// 0: the SID. 1: out, the package whose EXE has it.
    pub const SID_TO_PACKAGE: i32 = 35;
    /// 0: the UID. 1: out `TBool`.
    pub const UID_INSTALLED: i32 = 36;
    /// 0: out, the packages the user may remove.
    pub const REMOVABLE_PACKAGES: i32 = 257;
    // opening an entry (a subsession: its handle goes back in slot 3, later requests carry it there)
    /// 0: the UID.
    pub const OPEN_UID: i32 = 0;
    /// 0: an externalized `CSisRegistryPackage` (its UID is what counts).
    pub const OPEN_PACKAGE: i32 = 1;
    /// 0: the package name, 1: the unique vendor name (desc16).
    pub const OPEN_NAMES: i32 = 2;
    pub const CLOSE: i32 = 3;
    // an entry's facts: 0 is out unless said otherwise
    pub const VERSION: i32 = 5;
    pub const LANGUAGE: i32 = 6;
    pub const UNIQUE_VENDOR: i32 = 7;
    pub const LOCALIZED_VENDOR: i32 = 8;
    pub const PACKAGE_NAME: i32 = 9;
    pub const IN_ROM: i32 = 10;
    /// 0: the key (int). 1: out `TInt`, `KErrNotFound` for a key the package doesn't have.
    pub const PROPERTY: i32 = 12;
    pub const SELECTED_DRIVE: i32 = 13;
    pub const INSTALLED_DRIVES: i32 = 14;
    pub const UID: i32 = 41;
    pub const UID_PRESENT: i32 = 43;
    pub const AUGMENTATION: i32 = 44;
    pub const SIDS: i32 = 45;
    /// 0: the mode (`TPckgC<TStubExtractionMode>`: 0 count, 1 files). 1: out, the count or the next files.
    pub const FILES: i32 = 46;
    pub const PACKAGE_AUGMENTATIONS: i32 = 48;
    pub const PRE_INSTALLED: i32 = 50;
    pub const SIZE: i32 = 51;
    pub const PACKAGE: i32 = 52;
    pub const AUGMENTATIONS_NUMBER: i32 = 53;
    /// out `TBool`: removable (the 2010 server answers `IsRemovable` despite the name).
    pub const NON_REMOVABLE: i32 = 54;
}

const KERR_NOT_FOUND: i32 = -1;
const KERR_NOT_SUPPORTED: i32 = -5;
const KERR_ARGUMENT: i32 = -6;
const KERR_OVERFLOW: i32 = -9;
const KERR_BAD_HANDLE: i32 = -8;
const KERR_COULD_NOT_CONNECT: i32 = -34;
/// `ELangEnglish`: the 2010 server's default when a package has no language (records keep none).
const ELANG_ENGLISH: i32 = 1;

struct Reg {
    fs: Efs,
}

/// One open `RSisRegistryEntry`: the package and how far `FilesL` has got.
struct Entry {
    handle: i32,
    uid: u32,
    files_from: usize,
}

#[derive(Default)]
struct Session {
    entries: Vec<Entry>,
    next: i32,
}

fn uid_arg(msg: &Message, slot: usize) -> Result<u32, i32> {
    let mut b = [0u8; 4];
    match msg.read8(slot, &mut b, 0)? {
        4 => Ok(u32::from_le_bytes(b)),
        _ => Err(KERR_ARGUMENT),
    }
}

fn int(msg: &Message, slot: usize, v: i32) -> Result<(), i32> {
    msg.write8(slot, &v.to_le_bytes(), 0)
}

/// `SisRegistryUtil::SendData*`: the bytes, or the size they need and `KErrOverflow` (the client retries bigger).
fn send(msg: &Message, slot: usize, bytes: &[u8]) -> Result<(), i32> {
    if msg.des_max_len(slot)? < bytes.len() {
        int(msg, slot, bytes.len() as i32)?;
        return Err(KERR_OVERFLOW);
    }
    msg.write8(slot, bytes, 0)
}

fn text(msg: &Message, slot: usize, s: &str) -> Result<(), i32> {
    msg.write16(slot, &s.encode_utf16().collect::<Vec<_>>(), 0)
}

impl Reg {
    fn records(&mut self) -> Result<Vec<Record>, i32> {
        inst_core::list(&mut self.fs)
            .map(swreg::sis)
            .map_err(|e| e.code())
    }

    fn record(&mut self, uid: u32) -> Result<Record, i32> {
        self.records()?
            .into_iter()
            .find(|r| r.uid == uid)
            .ok_or(KERR_NOT_FOUND)
    }

    fn is_sid_present(&mut self, msg: &Message) -> Result<(), i32> {
        let present =
            inst_core::sid_present(&mut self.fs, uid_arg(msg, 0)?).map_err(|e| e.code())?;
        int(msg, 1, present.into())
    }

    fn sid_to_file_name(&mut self, msg: &Message) -> Result<(), i32> {
        let drive = match msg.int(2) {
            -1 => None,
            d @ 0..=25 => Some(b'A' + d as u8),
            _ => return Err(KERR_ARGUMENT),
        };
        let path = inst_core::sid_file(&mut self.fs, uid_arg(msg, 0)?, drive)
            .map_err(|e| e.code())?
            .ok_or(KERR_NOT_FOUND)?;
        text(msg, 1, &path)
    }

    fn open(&mut self, s: &mut Session, msg: &Message) -> Result<(), i32> {
        let uid = match msg.function() {
            op::OPEN_UID => self.record(uid_arg(msg, 0)?)?.uid,
            op::OPEN_PACKAGE => {
                let pkg = msg.read8_vec(0)?;
                let uid =
                    u32::from_le_bytes(pkg.get(..4).ok_or(KERR_ARGUMENT)?.try_into().unwrap());
                self.record(uid)?.uid
            }
            _ => {
                let (name, vendor) = (
                    swreg::text(&msg.read16_vec(0)?),
                    swreg::text(&msg.read16_vec(1)?),
                );
                swreg::by_names(&self.records()?, &name, &vendor)
                    .ok_or(KERR_NOT_FOUND)?
                    .uid
            }
        };
        s.next += 1;
        int(msg, 3, s.next)?;
        s.entries.push(Entry {
            handle: s.next,
            uid,
            files_from: 0,
        });
        Ok(())
    }

    fn entry(&mut self, s: &mut Session, msg: &Message) -> Result<(), i32> {
        let handle = msg.int(3);
        let i = s
            .entries
            .iter()
            .position(|e| e.handle == handle)
            .ok_or(KERR_BAD_HANDLE)?;
        if msg.function() == op::CLOSE {
            s.entries.swap_remove(i);
            return Ok(());
        }
        let e = &mut s.entries[i];
        // the record as it is now: an uninstall since the open shows as KErrNotFound, as in the 2010 server
        let r = self.record(e.uid)?;
        match msg.function() {
            op::VERSION => msg.write8(0, &swreg::version(&r), 0),
            op::LANGUAGE => int(msg, 0, ELANG_ENGLISH),
            op::UNIQUE_VENDOR | op::LOCALIZED_VENDOR => text(msg, 0, &r.vendor),
            op::PACKAGE_NAME => text(msg, 0, &r.name),
            op::IN_ROM | op::AUGMENTATION | op::PRE_INSTALLED => int(msg, 0, 0),
            // SIS properties aren't kept in the records
            op::PROPERTY => int(msg, 1, KERR_NOT_FOUND),
            op::SELECTED_DRIVE => int(msg, 0, r.drive.to_ascii_uppercase().into()),
            op::INSTALLED_DRIVES => int(msg, 0, swreg::drives(&r) as i32),
            op::UID => int(msg, 0, r.uid as i32),
            op::UID_PRESENT => {
                let present = swreg::files(&r).iter().all(|f| self.fs.exists(f));
                int(msg, 0, present.into())
            }
            op::SIDS => send(msg, 0, &swreg::uids(r.sids.clone(), false)),
            op::FILES => {
                let mut mode = [0u8; 4];
                msg.read8(0, &mut mode, 0)?;
                let files = swreg::files(&r);
                if u32::from_le_bytes(mode) == 0 {
                    e.files_from = 0;
                    return int(msg, 1, files.len() as i32);
                }
                let (page, next) = swreg::files_page(&files, e.files_from, msg.des_max_len(1)?);
                msg.write8(1, &page, 0)?;
                e.files_from = next;
                Ok(())
            }
            op::PACKAGE_AUGMENTATIONS => send(msg, 0, &swreg::packages([].iter())),
            op::AUGMENTATIONS_NUMBER => int(msg, 0, 0),
            op::SIZE => msg.write8(0, &(r.size as i64).to_le_bytes(), 0),
            op::PACKAGE => {
                let mut s = Stream::default();
                swreg::package(&mut s, &r);
                send(msg, 0, &s.0)
            }
            op::NON_REMOVABLE => int(msg, 0, (!r.non_removable).into()),
            _ => Err(KERR_NOT_SUPPORTED),
        }
    }
}

impl Service for Reg {
    type Session = Session;

    fn connect(&mut self, v: TVersion) -> Result<Session, i32> {
        // the 2010 server takes exactly 1.0.0
        match (v.major, v.minor, v.build) {
            (1, 0, 0) => Ok(Session::default()),
            _ => Err(KERR_COULD_NOT_CONNECT),
        }
    }

    fn message(&mut self, s: &mut Session, msg: Message) {
        let r = match msg.function() {
            op::IS_SID_PRESENT => self.is_sid_present(&msg),
            op::SID_TO_FILE_NAME => self.sid_to_file_name(&msg),
            op::INSTALLED_UIDS => match self.records() {
                Ok(rs) => send(
                    &msg,
                    0,
                    &swreg::uids(rs.iter().map(|r| r.uid).collect(), true),
                ),
                Err(e) => Err(e),
            },
            op::INSTALLED_PACKAGES => self
                .records()
                .and_then(|rs| send(&msg, 0, &swreg::packages(rs.iter()))),
            op::REMOVABLE_PACKAGES => self.records().and_then(|rs| {
                let rs: Vec<_> = rs.into_iter().filter(|r| !r.non_removable).collect();
                send(&msg, 0, &swreg::packages(rs.iter()))
            }),
            op::SID_TO_PACKAGE => uid_arg(&msg, 0).and_then(|sid| {
                let rs = self.records()?;
                let r = rs
                    .iter()
                    .find(|r| r.sids.contains(&sid))
                    .ok_or(KERR_NOT_FOUND)?;
                let mut out = Stream::default();
                swreg::package(&mut out, r);
                send(&msg, 1, &out.0)
            }),
            op::UID_INSTALLED => uid_arg(&msg, 0)
                .and_then(|uid| Ok(self.records()?.iter().any(|r| r.uid == uid)))
                .and_then(|yes| int(&msg, 1, yes.into())),
            op::OPEN_UID | op::OPEN_PACKAGE | op::OPEN_NAMES => self.open(s, &msg),
            op::CLOSE
            | op::VERSION
            | op::LANGUAGE
            | op::UNIQUE_VENDOR
            | op::LOCALIZED_VENDOR
            | op::PACKAGE_NAME
            | op::IN_ROM
            | op::PROPERTY
            | op::SELECTED_DRIVE
            | op::INSTALLED_DRIVES
            | op::UID
            | op::UID_PRESENT
            | op::AUGMENTATION
            | op::SIDS
            | op::FILES
            | op::PACKAGE_AUGMENTATIONS
            | op::PRE_INSTALLED
            | op::SIZE
            | op::PACKAGE
            | op::AUGMENTATIONS_NUMBER
            | op::NON_REMOVABLE => self.entry(s, &msg),
            _ => Err(KERR_NOT_SUPPORTED),
        };
        msg.complete(r.err().unwrap_or(0));
    }

    fn disconnect(&mut self, _: Session) -> ControlFlow<()> {
        ControlFlow::Continue(())
    }
}

fn main() -> i32 {
    let server = match Server::create(NAME) {
        Ok(s) => s,
        Err(e) => {
            dprintln!("sisregsrv: {} taken ({}): exiting", NAME, e);
            return 0;
        }
    };
    let mut reg = Reg {
        fs: match fs::Fs::connect() {
            Ok(f) => Efs(f),
            Err(e) => return e,
        },
    };
    // the client (build's sisregistryclient.dll) starts this EXE on demand and waits for the rendezvous
    e32::process::rendezvous(0);
    // resident once started: AppArc asks on every scan
    match rt::block_on(server::serve(&server, &mut reg)) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

e32::main!(main);
