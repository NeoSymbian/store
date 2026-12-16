// SPDX-License-Identifier: Apache-2.0
//! NEOINST's model (docs apps/store.md ST6): the install plan, the capability rules (NS07), the journal and the package
//! records, over a small file-system trait so it is tested on the host. Independent of the package format: NEOINST
//! adapts a SIS (crates/sis) or an `.npk` into a [`Source`].
//!
//! The flow: [`recover`] once at NEOINST's start; then [`plan`] (VERIFY shows its problems), [`apply`] (INSTALL);
//! [`read_record`] + the caller runs [`Record::runs`] + [`uninstall`] (UNINSTALL); [`list`] (LIST).
#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub mod approval;
pub mod e32hdr;
pub mod fs;
mod plan;
mod record;
mod txn;

pub use approval::{Approval, verify_approval, verify_index};
pub use fs::{Fs, MemFs};
pub use plan::{Copy, Plan, Problem, plan};
pub use record::{Record, list, read_record};
pub use txn::{Recovery, apply, recover, uninstall};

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

pub(crate) fn hex(bytes: &[u8]) -> String {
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
