// SPDX-License-Identifier: Apache-2.0
//! SISREGSRV.EXE (0xE0009003, docs apps/store.md "ST7 contracts"): `!SisRegistryServer`, the part of the 2010 SIS
//! registry that AppArc's SID checker asks before it lists an app registered on a drive that is neither the system
//! drive nor the ROM (appsupport `aplappregfinder.cpp`; SWI's `swisidchecker` ECOM plug-in, through
//! `sisregistryclient.dll`): `IsSidPresent` and `SidToFileName`, answered from NEOINST's package records. Every other
//! request gets `KErrNotSupported` (until ST9).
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

/// The 2010 server's name (appinstall `sisregistryclientserver.h` `KSisRegistryName`).
const NAME: &str = "!SisRegistryServer";

/// `Swi::TSisRegistryMessages` as built with `SYMBIAN_UNIVERSAL_INSTALL_FRAMEWORK` (defined by our variant .hrh,
/// `Symbian_OS_tb102sf.hrh`): `ERemoveDrive` is left out, so these are one lower than the legacy server's.
mod op {
    /// 0: the SID (`TPckgC<TUid>`, desc8, 4 bytes). 1: out `TPckgBuf<TBool>` (desc8, 4 bytes).
    pub const IS_SID_PRESENT: i32 = 23;
    /// 0: the SID. 1: out (desc16): the EXE's full name. 2: a drive number (0 = A:), or -1 for any drive.
    /// `KErrNotFound` when no installed EXE has that SID (on that drive).
    pub const SID_TO_FILE_NAME: i32 = 24;
}

const KERR_NOT_FOUND: i32 = -1;
const KERR_NOT_SUPPORTED: i32 = -5;
const KERR_ARGUMENT: i32 = -6;
const KERR_COULD_NOT_CONNECT: i32 = -34;

struct Reg {
    fs: Efs,
}

fn sid(msg: &Message) -> Result<u32, i32> {
    let mut b = [0u8; 4];
    match msg.read8(0, &mut b, 0)? {
        4 => Ok(u32::from_le_bytes(b)),
        _ => Err(KERR_ARGUMENT),
    }
}

impl Reg {
    fn is_sid_present(&mut self, msg: &Message) -> Result<(), i32> {
        let present = inst_core::sid_present(&mut self.fs, sid(msg)?).map_err(|e| e.code())?;
        msg.write8(1, &u32::from(present).to_le_bytes(), 0)
    }

    fn sid_to_file_name(&mut self, msg: &Message) -> Result<(), i32> {
        let drive = match msg.int(2) {
            -1 => None,
            d @ 0..=25 => Some(b'A' + d as u8),
            _ => return Err(KERR_ARGUMENT),
        };
        let path = inst_core::sid_file(&mut self.fs, sid(msg)?, drive)
            .map_err(|e| e.code())?
            .ok_or(KERR_NOT_FOUND)?;
        msg.write16(1, &path.encode_utf16().collect::<Vec<_>>(), 0)
    }
}

impl Service for Reg {
    type Session = ();

    fn connect(&mut self, v: TVersion) -> Result<(), i32> {
        // the 2010 server takes exactly 1.0.0
        match (v.major, v.minor, v.build) {
            (1, 0, 0) => Ok(()),
            _ => Err(KERR_COULD_NOT_CONNECT),
        }
    }

    fn message(&mut self, _: &mut (), msg: Message) {
        let r = match msg.function() {
            op::IS_SID_PRESENT => self.is_sid_present(&msg),
            op::SID_TO_FILE_NAME => self.sid_to_file_name(&msg),
            _ => Err(KERR_NOT_SUPPORTED),
        };
        msg.complete(r.err().unwrap_or(0));
    }

    fn disconnect(&mut self, _: ()) -> ControlFlow<()> {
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
