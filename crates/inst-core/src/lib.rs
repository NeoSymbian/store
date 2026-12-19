// SPDX-License-Identifier: Apache-2.0
//! NEOINST's model (docs apps/store.md ST6): the install plan, the capability rules (NS07), the journal and the package
//! records, over a small file-system trait so it is tested on the host. Independent of the package format: NEOINST
//! adapts a SIS (crates/sis) or an `.npk` into a [`Source`].
//!
//! The flow: [`recover`] once at NEOINST's start; then [`plan`] (VERIFY shows its problems), [`apply`] (INSTALL);
//! [`read_record`] + the caller runs [`Record::runs`] + [`uninstall`] (UNINSTALL); [`list_text`] (LIST).
#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub mod approval;
pub mod e32hdr;
pub mod fs;
mod npksrc;
mod plan;
mod record;
pub mod rom;
pub mod swreg;
mod txn;

pub use approval::{
    APPROVALS, Approval, check_record, find_approval, sha256, verify_approval, verify_index,
};
pub use fs::{Fs, MemFs};
pub use npksrc::{NpkSource, SYSTEM_KEYS};
pub use plan::{Copy, Plan, Problem, SystemUpdate, check_protocol, plan, plan_system};
pub use record::{Record, list, list_text, read_record, sid_file, sid_present};
pub use rom::{ROM_STUBS, RomStub, rom_stub, rom_stubs};
pub use txn::{Recovery, apply, reconcile, recover, remove_update, uninstall};

/// What a package says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub uid: u32,
    pub name: String,
    pub vendor: String,
    /// Major, minor, build.
    pub version: (u16, u16, u32),
    pub install: Install,
    /// UIDs of apps to close before the files change (SIS `ShutdownApps`); the caller does that.
    pub shutdown_apps: Vec<u32>,
    pub non_removable: bool,
    pub kind: Kind,
}

/// The install type. A `New` over an installed UID is an upgrade (SIS SA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Install {
    /// SIS SA: replaces every file of the installed version.
    New,
    /// SIS SP: adds files to an installed package, never replaces its files.
    Patch,
    /// SIS PU: replaces and adds files, keeps the rest of the installed version.
    Partial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Sis,
    Npk,
}

/// One file of the package, with its install action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// `!:\sys\bin\x.exe` (`!:` = the drive the user chose) or `C:\…`; empty for a file that isn't installed.
    pub target: String,
    pub op: Op,
    /// The package's own SHA-1 of the data, checked while staging.
    pub sha1: Option<[u8; 20]>,
    /// The data's index for [`Source::read`].
    pub index: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Install,
    /// SIS FileRun: installed (if it has a target) and run; flags are SIS's ([`RUN_INSTALL`], [`RUN_UNINSTALL`]).
    Run {
        flags: u32,
    },
    /// SIS FileText: shown to the user, not installed.
    Text {
        flags: u32,
    },
    /// SIS FileNull: a file the app makes at run time, deleted on uninstall.
    Null,
}

/// SIS `EInstFileRunOptionInstall` (RI): run while installing.
pub const RUN_INSTALL: u32 = 1 << 1;
/// SIS `EInstFileRunOptionUninstall` (RR): run before uninstalling.
pub const RUN_UNINSTALL: u32 = 1 << 2;

/// A package being installed.
pub trait Source {
    fn meta(&self) -> &Meta;
    fn items(&self) -> &[Item];
    /// The data of `Item::index`.
    fn read(&mut self, index: usize) -> Result<Vec<u8>>;
}

/// Capability bit numbers (kernel `e32capability.h`), in a `u64` of the header's two words (word 1 << 32).
pub const CAP_NAMES: [&str; 20] = [
    "TCB",
    "CommDD",
    "PowerMgmt",
    "MultimediaDD",
    "ReadDeviceData",
    "WriteDeviceData",
    "DRM",
    "TrustedUI",
    "ProtServ",
    "DiskAdmin",
    "NetworkControl",
    "AllFiles",
    "SwEvent",
    "NetworkServices",
    "LocalServices",
    "ReadUserData",
    "WriteUserData",
    "Location",
    "SurroundingsDD",
    "UserEnvironment",
];

/// NS07's user-grantable set: NetworkServices, LocalServices, ReadUserData, WriteUserData, Location, UserEnvironment.
pub const USER_CAPS: u64 = 1 << 13 | 1 << 14 | 1 << 15 | 1 << 16 | 1 << 17 | 1 << 19;

/// The capability bit of a name in [`CAP_NAMES`].
pub fn cap_bit(name: &str) -> Option<u64> {
    CAP_NAMES.iter().position(|n| *n == name).map(|i| 1 << i)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A file-system error (a Symbian error code).
    Fs(i32),
    /// The package reader's error (a Symbian error code).
    Source(i32),
    /// The data of this item index doesn't match its SHA-1.
    Hash(usize),
    /// A journal, record or approval that can't be parsed.
    Corrupt,
    /// The plan has problems, or the package is non-removable.
    Refused,
    /// A journal exists: run [`recover`] first.
    Busy,
    NotFound,
    /// The approval's signature doesn't verify with any store key.
    Signature,
    /// The approval is for another UID or package digest.
    Mismatch,
}

impl Error {
    /// The Symbian error code to complete an IPC message with.
    pub fn code(&self) -> i32 {
        match *self {
            Error::Fs(c) | Error::Source(c) => c,
            Error::Hash(_) | Error::Corrupt => -20, // KErrCorrupt
            Error::Refused | Error::Signature | Error::Mismatch => -46, // KErrPermissionDenied
            Error::Busy => -14,                     // KErrInUse
            Error::NotFound => -1,                  // KErrNotFound
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// The SHA-1 of `data` (item checks and `\sys\hash` entries).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    sha1::Sha1::digest(data).into()
}

/// A FileText note as one VERIFY `text=` line: decoded as SWI's text dialog did (a UTF-16 LE or BE or a UTF-8
/// byte-order mark, else one byte per character) with its newlines written as `\n`.
pub fn text_line(data: &[u8]) -> String {
    let utf16 = |be: bool| {
        let units = data[2..].as_chunks::<2>().0.iter().map(|c| {
            if be {
                u16::from_be_bytes(*c)
            } else {
                u16::from_le_bytes(*c)
            }
        });
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
    };
    let text = match data {
        [0xFF, 0xFE, _, ..] => utf16(false),
        [0xFE, 0xFF, _, ..] => utf16(true),
        [0xEF, 0xBB, 0xBF, _, ..] => String::from_utf8_lossy(&data[3..]).into_owned(),
        _ => data.iter().map(|b| char::from(*b)).collect(),
    };
    text.replace("\r\n", "\n").replace(['\r', '\n'], "\\n")
}

/// Lower-case hex, as in the approval folder's names.
pub fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    let mut digits = s.chars().map(|c| c.to_digit(16));
    for o in &mut out {
        *o = (digits.next()?? << 4 | digits.next()??) as u8;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_lines() {
        use super::text_line;
        assert_eq!(text_line(b"Hi\r\nthere\n\xe9"), "Hi\\nthere\\n\u{e9}");
        assert_eq!(text_line(b"\xff\xfeH\0i\0\n\0"), "Hi\\n");
        assert_eq!(text_line(b"\xfe\xff\0H\0i"), "Hi");
        assert_eq!(text_line("\u{feff}\u{444}\r".as_bytes()), "\u{444}\\n");
        assert_eq!(text_line(b""), "");
    }
}
