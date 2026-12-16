// SPDX-License-Identifier: Apache-2.0
//! INSTCLI.EXE (0xE0009005): NEOINST from fshell until NEOSTORE and Files bring the screens (docs apps/store.md ST6).
//!
//! ```text
//! instcli verify PATH
//! instcli install [-d e] [-s] PATH     -d: the drive (default C), -s: allow a side-load (user capabilities only)
//! instcli list
//! instcli uninstall UID                UID in hex (0x… or bare)
//! instcli remove-update UID            a system app back to its ROM copy (NS18)
//! ```
//! It grants every user capability (NS07) the package asks for: the consent screen comes with ST7/ST10.
//! Exit status 0 on success, the Symbian error otherwise, 2 for bad usage.
#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use e32::dprintln;
use inst_client::Client;
use inst_ipc::{flag, phase};

/// NS07's user-grantable capabilities: NetworkServices 13, LocalServices 14, ReadUserData 15, WriteUserData 16,
/// Location 17, UserEnvironment 19.
const USER_CAPS: u32 = (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 17) | (1 << 19);

fn main() -> i32 {
    let line = command_line();
    let args: Vec<&str> = line.split_whitespace().collect();
    match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            dprintln!("instcli: failed ({})", e);
            e
        }
    }
}

fn run(args: &[&str]) -> Result<(), i32> {
    let usage = || {
        dprintln!(
            "usage: instcli verify PATH | install [-d e] [-s] PATH | list | uninstall UID | remove-update UID"
        );
        Err(2)
    };
    let Some((&cmd, rest)) = args.split_first() else {
        return usage();
    };
    let c = Client::connect()?;
    match cmd {
        "verify" => {
            let [path] = rest else { return usage() };
            print(&c.verify(path)?);
        }
        "list" => print(&c.list()?),
        "install" => {
            let (mut drive, mut flags, mut path) = (b'C', 0, None);
            let mut it = rest.iter();
            while let Some(&a) = it.next() {
                match a {
                    "-d" => match it.next().and_then(|d| d.bytes().next()) {
                        Some(d) => drive = d.to_ascii_uppercase(),
                        None => return usage(),
                    },
                    "-s" => flags |= flag::ALLOW_SIDELOAD,
                    p => path = Some(p),
                }
            }
            let Some(path) = path else { return usage() };
            follow(&c, c.install(path, drive, USER_CAPS, flags)?)?;
        }
        "uninstall" | "remove-update" => {
            let [uid] = rest else { return usage() };
            let hex = uid.trim_start_matches("0x").trim_start_matches("0X");
            let Ok(uid) = u32::from_str_radix(hex, 16) else {
                return usage();
            };
            let job = if cmd == "uninstall" {
                c.uninstall(uid)?
            } else {
                c.remove_update(uid)?
            };
            follow(&c, job)?;
        }
        _ => return usage(),
    }
    Ok(())
}

/// Prints job `job`'s phases until it ends.
fn follow(c: &Client, job: i32) -> Result<(), i32> {
    loop {
        let s = c.watch(job)?;
        let (ph, pct) = ((s >> 8) as u8, s & 0xff);
        dprintln!("instcli: job {} phase {} {}%", job, ph, pct);
        if ph == phase::DONE {
            dprintln!("instcli: done");
            return Ok(());
        }
    }
}

/// Short lines: the debug monitor faults on long writes.
fn print(text: &str) {
    for l in text.lines() {
        dprintln!("{}", l);
    }
}

/// The process's command line (UTF-16 in the kernel).
/// shortcut: raw exec calls here; move into e32 (`process::command_line`) with its next pin bump.
fn command_line() -> String {
    use e32::sys::execs::slow;
    use e32::sys::swi::exec4;
    use e32::sys::{KCURRENT_PROCESS_HANDLE, TPtr8};
    // SAFETY: plain handle argument.
    let len = unsafe {
        exec4::<{ slow::PROCESS_COMMAND_LINE_LENGTH }>(KCURRENT_PROCESS_HANDLE as u32, 0, 0, 0)
    };
    let len = (len as i32).clamp(0, 4096) as usize;
    let mut units = alloc::vec![0u16; len];
    // SAFETY: the byte view covers exactly `units`, which outlives the call; the kernel writes at most its length.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(units.as_mut_ptr().cast::<u8>(), len * 2) };
    let mut des = TPtr8::new(bytes);
    // SAFETY: `des` describes `bytes`; handle + descriptor, as `RProcess::CommandLine`.
    unsafe {
        exec4::<{ slow::PROCESS_COMMAND_LINE }>(
            KCURRENT_PROCESS_HANDLE as u32,
            &mut des as *mut TPtr8 as u32,
            0,
            0,
        )
    };
    let n = des.len() / 2;
    String::from_utf16_lossy(&units[..n])
}

e32::main!(main);
