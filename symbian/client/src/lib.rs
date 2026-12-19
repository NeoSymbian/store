// SPDX-License-Identifier: Apache-2.0
//! The inst-ipc 1.1 client ([`inst_ipc`]): NEOSTORE, Files, Settings and INSTCLI reach NEOINST.EXE through it. It
//! talks only to the server whose secure ID is NEOINST's, and starts NEOINST when it isn't running.
#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec;
use e32::ipc::{Session, TIpcArgs, TVersion};
use e32::process::Process;
use e32::sys::{TPtr8, TPtrC8};
use inst_ipc::{NAME, SID, VERSION, op};

const KERR_NOT_FOUND: i32 = -1;
const KERR_OVERFLOW: i32 = -9;
/// The largest text reply asked for (LIST of every installed package).
const REPLY_MAX: usize = 256 * 1024;

pub struct Client(Session);

impl Client {
    /// Connects to NEOINST, starting it first if no server has its name (the shell starts it at boot; an image
    /// without the shell doesn't).
    pub fn connect() -> Result<Self, i32> {
        let (major, minor, build) = VERSION;
        let v = TVersion {
            major,
            minor,
            build,
        };
        match Session::connect_checked(NAME, v, SID) {
            Err(KERR_NOT_FOUND) => {}
            r => return r.map(Self),
        }
        let p = Process::spawn("neoinst", "")?;
        p.resume();
        // shortcut: polls for the server's name (no rendezvous wait in e32 yet), up to 5 s
        for _ in 0..50 {
            e32::time::sleep(100_000);
            match Session::connect_checked(NAME, v, SID) {
                Err(KERR_NOT_FOUND) => {}
                r => return r.map(Self),
            }
        }
        Err(KERR_NOT_FOUND)
    }

    /// The package's summary (`key=value` lines), or why it can't be read.
    pub fn verify(&self, path: &str) -> Result<String, i32> {
        self.text(op::VERIFY, Some(path))
    }

    /// Starts installing `path` on `drive` (b'C' or b'E') with the capabilities the user granted; returns the job.
    pub fn install(
        &self,
        path: &str,
        drive: u8,
        granted_caps: u32,
        flags: u32,
    ) -> Result<i32, i32> {
        let p = TPtrC8::new(path.as_bytes());
        let mut args = TIpcArgs::new();
        args.desc8(0, &p)
            .int(1, i32::from(drive))
            .int(2, granted_caps as i32)
            .int(3, flags as i32);
        self.0.send_receive(op::INSTALL, &args)
    }

    /// Waits for job `job`'s next change: `phase << 8 | percent`, or its error.
    pub fn watch(&self, job: i32) -> Result<i32, i32> {
        let mut args = TIpcArgs::new();
        args.int(0, job);
        self.0.send_receive(op::WATCH, &args)
    }

    /// Starts removing package `uid`; returns the job.
    pub fn uninstall(&self, uid: u32) -> Result<i32, i32> {
        let mut args = TIpcArgs::new();
        args.int(0, uid as i32);
        self.0.send_receive(op::UNINSTALL, &args)
    }

    /// Starts removing system app `uid`'s update (NS18): the ROM copy runs again; returns the job.
    pub fn remove_update(&self, uid: u32) -> Result<i32, i32> {
        let mut args = TIpcArgs::new();
        args.int(0, uid as i32);
        self.0.send_receive(op::REMOVE_UPDATE, &args)
    }

    /// The installed packages, one line each.
    pub fn list(&self) -> Result<String, i32> {
        self.text(op::LIST, None)
    }

    pub fn cancel(&self, job: i32) -> Result<(), i32> {
        let mut args = TIpcArgs::new();
        args.int(0, job);
        self.0.send_receive(op::CANCEL, &args).map(drop)
    }

    /// A request with an optional path in slot 0 and a text reply in the next slot, retried with a bigger buffer on
    /// `KErrOverflow`.
    fn text(&self, function: i32, path: Option<&str>) -> Result<String, i32> {
        let p = TPtrC8::new(path.unwrap_or("").as_bytes());
        let slot = usize::from(path.is_some());
        let mut size = 2048;
        loop {
            let mut buf = vec![0u8; size];
            let r = {
                let mut out = TPtr8::new(&mut buf);
                let mut args = TIpcArgs::new();
                if path.is_some() {
                    args.desc8(0, &p);
                }
                args.des8(slot, &mut out);
                self.0.send_receive(function, &args).map(|_| out.len())
            };
            match r {
                Ok(n) => {
                    buf.truncate(n);
                    return String::from_utf8(buf).map_err(|_| -6);
                }
                Err(KERR_OVERFLOW) if size < REPLY_MAX => size *= 4,
                Err(e) => return Err(e),
            }
        }
    }
}
