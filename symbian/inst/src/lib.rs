// SPDX-License-Identifier: Apache-2.0
//! NEOINST.EXE (0xE0009002, docs apps/store.md ST6): the resident installer server, the only writer of `\sys\bin`,
//! `\resource` and the package records. Serves inst-ipc 1.0 (`inst_ipc`): VERIFY and LIST to anyone, INSTALL and
//! UNINSTALL only to the trusted apps (NEOSTORE, Files, Settings, INSTCLI), which ask the user first.
#![no_std]
extern crate alloc;

mod efs;
mod sissrc;
mod ui;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::ControlFlow;
use core::pin::pin;
use e32::ipc::TVersion;
use e32::rt::{self, Either};
use e32::server::{self, Message, Server, Service};
use e32::{dprintln, fs};
use efs::Efs;
use inst_core::{Approval, Error, Recovery, Source};
use inst_ipc::{flag, op, phase};
use neoui_proto::ipc::AppEvent;
use sissrc::SisSource;

const KERR_NOT_SUPPORTED: i32 = -5;
const KERR_ARGUMENT: i32 = -6;
const KERR_PERMISSION_DENIED: i32 = -46;
/// The largest package read into memory.
// shortcut: the whole package is read into RAM; stream it from the file once packages pass a few MB (ST7)
const PACKAGE_MAX: usize = 64 << 20;

/// Who may install and uninstall: NEOSTORE, INSTCLI, Files, Settings (NEOSET).
// shortcut: INSTCLI is a ROM EXE any process can spawn, so a command line can install side-loads without a prompt;
// drop it from this list once Files and NEOSTORE ask the user (ST7/ST10)
const TRUSTED: [u32; 4] = [0xE000_9001, 0xE000_9005, 0xE000_6001, 0xE000_2007];

struct Inst {
    fs: Efs,
    next_job: i32,
    /// Finished jobs: job, `phase << 8 | percent` or the error, until WATCH takes it.
    done: Vec<(i32, i32)>,
}

impl Inst {
    /// The package in `language` (its index + 1, 0 = the phone's), its sha256 and the store's approval of it.
    fn source(
        &mut self,
        path: &str,
        language: usize,
    ) -> Result<(SisSource, [u8; 32], Option<Approval>), Error> {
        let data = inst_core::fs::Fs::read(&mut self.fs, path)?;
        if data.len() > PACKAGE_MAX {
            return Err(Error::Source(-4)); // KErrNoMemory
        }
        // by content, not name: STOREGET's downloads are `<sha256>.pkg`
        // shortcut: SIS only until ST5 adds .npk
        if data.get(..4) != Some(&sis::SIS_UID1.to_le_bytes()[..]) {
            return Err(Error::Source(KERR_NOT_SUPPORTED));
        }
        let installed: Vec<_> = inst_core::list(&mut self.fs)?
            .iter()
            .map(|r| (r.uid, r.version))
            .collect();
        let sha = inst_core::sha256(&data);
        let src = SisSource::new(data, &installed, language)?;
        let approval = inst_core::find_approval(&mut self.fs, src.meta().uid, &sha);
        Ok((src, sha, approval))
    }

    /// VERIFY's `key=value` summary: what it is, what it needs, and why it can't install.
    fn verify(&mut self, path: &str) -> Result<String, Error> {
        let (mut src, sha, approval) = self.source(path, 0)?;
        let p = inst_core::plan(
            &mut src,
            &mut self.fs,
            b'C',
            inst_core::USER_CAPS,
            approval.as_ref(),
            false,
        )?;
        let m = src.meta();
        let (ma, mi, b) = m.version;
        let mut out = format!(
            "uid={:08x}\nname={}\nvendor={}\nversion={ma}.{mi}.{b}\nkind=sis\nfiles={}\n",
            m.uid,
            m.name,
            m.vendor,
            p.copies.len()
        );
        if let Some(old) = &p.old {
            let (ma, mi, b) = old.version;
            out += &format!("installed={ma}.{mi}.{b}\n");
        }
        let caps = inst_core::CAP_NAMES
            .iter()
            .enumerate()
            .filter(|(i, _)| p.caps & (1 << i) != 0)
            .map(|(_, n)| *n)
            .collect::<Vec<_>>()
            .join(",");
        out += &format!("caps={caps}\n");
        let languages: Vec<String> = src.languages.iter().map(|l| format!("{l}")).collect();
        out += &format!(
            "signer={}\nsha256={}\nsize={}\nlanguages={}\n",
            if approval.is_some() {
                "store"
            } else {
                "sideload"
            },
            inst_core::hex(&sha),
            src.size(),
            languages.join(",")
        );
        for (index, _) in &p.texts {
            out += &format!("text={}\n", inst_core::text_line(&src.read(*index)?));
        }
        for problem in &p.problems {
            out += &format!("problem={problem}\n");
        }
        Ok(out)
    }

    fn install(&mut self, path: &str, drive: u8, granted: u64, flags: u32) -> Result<(), Error> {
        let language = (flags >> flag::LANGUAGE_SHIFT & 0xFF) as usize;
        let (mut src, _, approval) = self.source(path, language)?;
        if approval.is_none() && flags & flag::ALLOW_SIDELOAD == 0 {
            dprintln!("neoinst: {}: no store approval", path);
            return Err(Error::Signature);
        }
        let plan = inst_core::plan(
            &mut src,
            &mut self.fs,
            drive,
            granted,
            approval.as_ref(),
            false,
        )?;
        for problem in &plan.problems {
            dprintln!("neoinst: {}: {}", path, problem);
        }
        // shortcut: FileRun EXEs aren't started (FileText notes are VERIFY's `text=`; the caller shows them)
        let rec = inst_core::apply(&plan, &mut src, &mut self.fs, &mut |_, _| {})?;
        dprintln!(
            "neoinst: installed {:08x} {} on {}:",
            rec.uid,
            rec.name,
            rec.drive as char
        );
        Ok(())
    }

    fn uninstall(&mut self, uid: u32) -> Result<(), Error> {
        let rec = inst_core::uninstall(&mut self.fs, uid, &mut |_, _| {})?;
        dprintln!("neoinst: removed {:08x} {}", rec.uid, rec.name);
        Ok(())
    }

    fn list(&mut self) -> Result<String, Error> {
        let mut out = String::new();
        for r in inst_core::list(&mut self.fs)? {
            out += &r.list_line();
            out.push('\n');
        }
        Ok(out)
    }

    /// Runs a job to its end (jobs are synchronous; WATCH then reports the result).
    // shortcut: a job blocks the server until it ends; other clients wait. Move jobs to a step loop if that hurts
    fn job(&mut self, r: Result<(), Error>) -> i32 {
        self.next_job += 1;
        let status = match r {
            Ok(()) => i32::from(phase::DONE) << 8 | 100,
            Err(e) => e.code(),
        };
        self.done.push((self.next_job, status));
        if self.done.len() > 16 {
            self.done.remove(0);
        }
        self.next_job
    }
}

fn path_arg(msg: &Message, param: usize) -> Result<String, i32> {
    String::from_utf8(msg.read8_vec(param)?).map_err(|_| KERR_ARGUMENT)
}

fn reply_text(msg: Message, param: usize, r: Result<String, Error>) {
    let code = match r {
        Ok(text) => match msg.write8(param, text.as_bytes(), 0) {
            Ok(()) => 0,
            Err(e) => e,
        },
        Err(e) => e.code(),
    };
    msg.complete(code);
}

impl Service for Inst {
    /// The client's secure ID.
    type Session = u32;

    fn connect(&mut self, _: TVersion) -> Result<u32, i32> {
        Ok(0)
    }

    fn connect_from(&mut self, v: TVersion, sid: u32) -> Result<u32, i32> {
        if v.major != inst_ipc::VERSION.0 {
            return Err(KERR_NOT_SUPPORTED);
        }
        Ok(sid)
    }

    fn message(&mut self, sid: &mut u32, msg: Message) {
        let trusted = TRUSTED.contains(sid);
        match msg.function() {
            op::VERIFY => match path_arg(&msg, 0) {
                Ok(p) => {
                    let r = self.verify(&p);
                    reply_text(msg, 1, r)
                }
                Err(e) => msg.complete(e),
            },
            op::LIST => {
                let r = self.list();
                reply_text(msg, 0, r)
            }
            op::INSTALL | op::UNINSTALL if !trusted => {
                dprintln!("neoinst: {:08x} may not install or remove", sid);
                msg.complete(KERR_PERMISSION_DENIED)
            }
            op::INSTALL => match path_arg(&msg, 0) {
                Ok(p) => {
                    let drive = (msg.int(1) as u8).to_ascii_uppercase();
                    if drive != b'C' && drive != b'E' {
                        return msg.complete(KERR_ARGUMENT);
                    }
                    let r =
                        self.install(&p, drive, u64::from(msg.int(2) as u32), msg.int(3) as u32);
                    let job = self.job(r);
                    msg.complete(job)
                }
                Err(e) => msg.complete(e),
            },
            op::UNINSTALL => {
                let r = self.uninstall(msg.int(0) as u32);
                let job = self.job(r);
                msg.complete(job)
            }
            op::WATCH => {
                let job = msg.int(0);
                match self.done.iter().position(|(j, _)| *j == job) {
                    Some(i) => {
                        let (_, status) = self.done.remove(i);
                        msg.complete(status)
                    }
                    None => msg.complete(-1), // KErrNotFound
                }
            }
            // jobs end before INSTALL returns: nothing left to cancel
            op::CANCEL => msg.complete(-1),
            _ => msg.complete(KERR_NOT_SUPPORTED),
        }
    }

    fn disconnect(&mut self, _: u32) -> ControlFlow<()> {
        ControlFlow::Continue(())
    }
}

fn main() -> i32 {
    let server = match Server::create(inst_ipc::NAME) {
        Ok(s) => s,
        Err(e) => {
            dprintln!("neoinst: {} taken ({}): exiting", inst_ipc::NAME, e);
            return 0;
        }
    };
    let mut inst = Inst {
        fs: match fs::Fs::connect() {
            Ok(f) => Efs(f),
            Err(e) => return e,
        },
        next_job: 0,
        done: Vec::new(),
    };
    // an interrupted job is finished or undone before any other: C: holds the journal
    match inst_core::recover(&mut inst.fs, b"C") {
        Ok(Recovery::Clean) => {}
        Ok(r) => dprintln!("neoinst: recovered {:?}", r),
        Err(e) => dprintln!("neoinst: recovery failed ({})", e.code()),
    }
    // the memory card's stage folders; no card is fine
    let _ = inst_core::recover(&mut inst.fs, b"E");
    e32::process::rendezvous(0);
    let Ok(ui) = ui::connect() else {
        // a test image without the shell
        return serve(&server, &mut inst);
    };
    rt::block_on(async {
        let mut receive = pin!(server.receive());
        let mut event = pin!(ui::next_event(ui.clone()));
        loop {
            match rt::select(receive.as_mut(), event.as_mut()).await {
                Either::Left(Ok(msg)) => {
                    receive.set(server.receive());
                    let _ = server::dispatch(&mut inst, msg);
                }
                Either::Left(Err(e)) => {
                    dprintln!("neoinst: receive failed ({})", e);
                    receive.set(server.receive());
                }
                Either::Right(Ok(AppEvent::Quit)) => return 0,
                Either::Right(Ok(_)) => event.set(ui::next_event(ui.clone())),
                Either::Right(Err(e)) => {
                    dprintln!("neoinst: the UI server went away ({}): exiting", e);
                    return e;
                }
            }
        }
    })
}

fn serve(server: &Server, inst: &mut Inst) -> i32 {
    rt::block_on(async {
        loop {
            match server.receive().await {
                Ok(msg) => {
                    let _ = server::dispatch(inst, msg);
                }
                Err(e) => dprintln!("neoinst: receive failed ({})", e),
            }
        }
    })
}

e32::main!(main);
