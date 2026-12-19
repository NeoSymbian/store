// SPDX-License-Identifier: Apache-2.0
//! inst-ipc 1.1: how NEOSTORE, Files, Settings and INSTCLI talk to NEOINST.EXE (0xE0009002), the only writer of
//! `\sys\bin` (docs apps/store.md, "inst-ipc 1.0"). Text replies are `key=value` lines, UTF-8.
#![no_std]

/// The server's name (`RSessionBase::CreateSession`).
pub const NAME: &str = "NeoInst";
/// Major, minor, build: a client with another major is refused.
pub const VERSION: (u8, u8, u16) = (1, 1, 0);
/// NEOINST's SID: neoui accepts `REGISTER`/`UNREGISTER` only from it (ST4).
pub const SID: u32 = 0xE000_9002;

/// The opcodes (`RMessage2::Function`).
pub mod op {
    /// 0: package path (desc8, UTF-8). 1: reply buffer (desc8): the package summary as `key=value` lines
    /// (`uid`, `name`, `vendor`, `version`, `kind` sis|npk, `code` (an `.npk`'s build code), `caps`, `signer` store|sideload (store: a valid store
    /// approval record was found for these bytes), `sha256` (hex), `languages` (the package's Symbian language codes,
    /// comma-separated, in package order), one `text=` line per FileText note in the phone's language (its newlines
    /// written as `\n`), and one `problem=` line per reason it can't be installed). Completes with the summary's
    /// length, or `KErrOverflow` (-9) with nothing written when the buffer is too small; retry with a bigger one.
    pub const VERIFY: i32 = 1;
    /// 0: package path. 1: drive letter (int, b'C' or b'E'). 2: granted capabilities (int, a TCapabilitySet bit
    /// mask the user agreed to). 3: flags (int, [`super::flag`]). Completes with a job id (> 0) or an error.
    pub const INSTALL: i32 = 2;
    /// 0: job id. Async: completes on the next change with `phase << 8 | percent` ([`super::phase`]), or the
    /// job's error (< 0) when it failed. `phase::DONE` ends the job.
    pub const WATCH: i32 = 3;
    /// 0: package UID (int). Completes with a job id.
    pub const UNINSTALL: i32 = 4;
    /// 0: reply buffer (desc8): one line per installed package, `uid=… name=… version=… drive=… size=… source=…`
    /// separated by `\n`, then (1.1) ` code=<YYMMDDHHMM>` for an `.npk` build and ` system=1` for a system app (NS18).
    /// A system app with no update on C: is listed from its ROM stub, `drive=Z size=0 source=rom code=… system=1`.
    /// Readers ignore `key=value` fields they don't know after `source`. Completes with the length or `KErrOverflow`
    /// like VERIFY.
    pub const LIST: i32 = 5;
    /// 0: job id. Stops a job that hasn't started copying; a copying job finishes or rolls back.
    pub const CANCEL: i32 = 6;
    /// 0: package UID (int), a system app's (NS18). Removes its update from C: (its private data stays), so the
    /// ROM copy runs again; the app is closed first. Completes with a job id; the job fails with `KErrNotFound`
    /// when the ROM has no such app or no update is installed.
    pub const REMOVE_UPDATE: i32 = 7;
}

/// INSTALL flags.
pub mod flag {
    /// Install even without the store's approval (a side-load): user capabilities only (NS07). Without it INSTALL
    /// needs a valid approval record for the package's sha256 (else `KErrPermissionDenied`, -46); with it a valid
    /// record still makes it a store install.
    pub const ALLOW_SIDELOAD: u32 = 1;
    /// Bits 8-15: the install language, its index in VERIFY's `languages=` + 1; 0 = the phone's language.
    pub const LANGUAGE_SHIFT: u32 = 8;
}

/// WATCH phases.
pub mod phase {
    pub const VERIFYING: u8 = 1;
    pub const STAGING: u8 = 2;
    pub const COPYING: u8 = 3;
    pub const REGISTERING: u8 = 4;
    pub const DONE: u8 = 5;
    pub const ROLLING_BACK: u8 = 6;
}
