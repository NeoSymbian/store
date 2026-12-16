// SPDX-License-Identifier: Apache-2.0
//! The install flow every install goes through (NS17): a store download or a package opened from Files. NEOINST's
//! VERIFY summary decides which sheets come up (`sideload` or `sideload-instore` for a file NeoStore didn't sign,
//! `sis-options` for a SIS's languages and texts, `consent` for capabilities), the user's answers make INSTALL's
//! arguments, and WATCH drives `installing` to `installed` or `install-error`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use inst_ipc::{flag, phase};

/// Who signed the package, as VERIFY says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Signer {
    /// A valid store approval is on the phone (the sidecar, or NEOINST's record of these bytes).
    Store,
    /// Not from NeoStore: user capabilities only (NS07).
    Sideload,
    /// Nobody (an unsigned SIS).
    #[default]
    None,
}

/// VERIFY's `key=value` summary (inst-ipc 1.0, ST7 contracts).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verified {
    pub uid: u32,
    pub name: String,
    pub vendor: String,
    pub version: String,
    /// `sis` or `npk`.
    pub kind: String,
    pub caps: Vec<String>,
    pub signer: Signer,
    pub size: u64,
    pub sha256: String,
    /// The version already installed, if any.
    pub installed: Option<String>,
    /// The package's FileText notes, shown before it installs.
    pub texts: Vec<String>,
    /// The package's language codes; more than one asks which.
    pub languages: Vec<String>,
    /// Why it can't be installed; any one stops the flow.
    pub problems: Vec<String>,
}

impl Verified {
    pub fn parse(text: &str) -> Self {
        let mut v = Verified::default();
        for line in text.lines() {
            let Some((k, val)) = line.split_once('=') else {
                continue;
            };
            let list = || {
                val.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            };
            match k {
                "uid" => v.uid = u32::from_str_radix(val, 16).unwrap_or(0),
                "name" => v.name = val.into(),
                "vendor" => v.vendor = val.into(),
                "version" => v.version = val.into(),
                "kind" => v.kind = val.into(),
                "caps" => v.caps = list(),
                "signer" => {
                    v.signer = match val {
                        "store" => Signer::Store,
                        "sideload" => Signer::Sideload,
                        _ => Signer::None,
                    }
                }
                "size" => v.size = val.parse().unwrap_or(0),
                "sha256" => v.sha256 = val.into(),
                "installed" => v.installed = Some(val.into()),
                "text" => v.texts.push(val.replace("\\n", "\n")),
                "languages" => v.languages = list(),
                "problem" => v.problems.push(val.into()),
                _ => {}
            }
        }
        v
    }

    pub fn sis(&self) -> bool {
        self.kind != "npk"
    }

    /// The capabilities it asks for that a user may grant (NS07), as a TCapabilitySet mask.
    pub fn user_caps(&self) -> u32 {
        let all = self
            .caps
            .iter()
            .filter_map(|c| inst_core::cap_bit(c))
            .fold(0u64, |m, b| m | b);
        (all & inst_core::USER_CAPS) as u32
    }

    /// The capabilities it asks for that only store review grants.
    pub fn system_caps(&self) -> Vec<&str> {
        self.caps
            .iter()
            .filter(|c| inst_core::cap_bit(c).is_none_or(|b| b & inst_core::USER_CAPS == 0))
            .map(String::as_str)
            .collect()
    }
}

/// A sheet the user answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sheet {
    /// `sideload`/`sideload-sis`: "Not from NeoStore", the drive, user capabilities only.
    Sideload,
    /// `sideload-instore`: the same UID is in the catalogue; Get it from NeoStore is the main button.
    InStore,
    /// `sis-options`: language, drive, the package's text.
    Options,
    /// `consent`: what it will be able to do.
    Consent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The store is downloading it (STOREGET's WATCH): bytes done and total.
    Downloading {
        done: u64,
        total: u64,
    },
    /// NEOINST's VERIFY is running.
    Verifying,
    Ask(Sheet),
    Installing {
        phase: u8,
        percent: u8,
    },
    Done,
    /// `code` is the Symbian error; `text` what the user reads.
    Failed {
        code: i32,
        text: String,
    },
    Cancelled,
}

/// INSTALL's arguments (inst-ipc `op::INSTALL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Install {
    pub drive: u8,
    pub caps: u32,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    /// The package's path, for VERIFY and INSTALL.
    pub path: String,
    /// Started from the store (a download), else from a file.
    pub from_store: bool,
    pub verified: Option<Verified>,
    /// The catalogue's id for this UID, when a side-loaded file is in it.
    pub in_store: Option<String>,
    pub step: Step,
    /// b'C' or b'E'.
    pub drive: u8,
    /// An index in `languages` (0 = the first; with one language or none it isn't sent).
    pub language: usize,
    queue: Vec<Sheet>,
}

impl Flow {
    /// A store install: the download comes first.
    pub fn download(path: String, drive: u8) -> Self {
        Self::new(path, true, drive, Step::Downloading { done: 0, total: 0 })
    }

    /// A package opened from Files (or Install from file): VERIFY comes first.
    pub fn file(path: String, drive: u8) -> Self {
        Self::new(path, false, drive, Step::Verifying)
    }

    fn new(path: String, from_store: bool, drive: u8, step: Step) -> Self {
        Flow {
            path,
            from_store,
            verified: None,
            in_store: None,
            step,
            drive,
            language: 0,
            queue: Vec::new(),
        }
    }

    /// STOREGET's progress.
    pub fn progress(&mut self, done: u64, total: u64) {
        if matches!(self.step, Step::Downloading { .. }) {
            self.step = Step::Downloading { done, total };
        }
    }

    /// The download is in place at `path`: VERIFY next.
    pub fn downloaded(&mut self, path: String) {
        self.path = path;
        self.step = Step::Verifying;
    }

    /// VERIFY's answer; `in_store` is the catalogue's id for its UID ([`crate::catalog::by_uid`]). Returns INSTALL's
    /// arguments when no sheet needs an answer.
    pub fn verified(&mut self, summary: &str, in_store: Option<String>) -> Option<Install> {
        let v = Verified::parse(summary);
        if let Some(p) = v.problems.first() {
            self.step = Step::Failed {
                code: -46,
                text: crate::text::problem(p),
            };
            self.verified = Some(v);
            return None;
        }
        let store = v.signer == Signer::Store;
        let mut q = Vec::new();
        if !store {
            q.push(if in_store.is_some() && !self.from_store {
                Sheet::InStore
            } else {
                Sheet::Sideload
            });
        }
        if v.sis() && (v.languages.len() > 1 || !v.texts.is_empty()) {
            q.push(Sheet::Options);
        }
        // a side-load's sheet already lists its capabilities
        if store && v.user_caps() != 0 {
            q.push(Sheet::Consent);
        }
        q.reverse();
        self.queue = q;
        self.in_store = in_store;
        self.verified = Some(v);
        self.next()
    }

    /// VERIFY or the download failed.
    pub fn failed(&mut self, code: i32) {
        self.step = Step::Failed {
            code,
            text: crate::text::error(code),
        };
    }

    /// The sheet's main button (Install, Continue, Install anyway): the next sheet, or INSTALL's arguments.
    pub fn confirm(&mut self) -> Option<Install> {
        matches!(self.step, Step::Ask(_)).then_some(())?;
        self.next()
    }

    pub fn cancel(&mut self) {
        self.step = Step::Cancelled;
    }

    fn next(&mut self) -> Option<Install> {
        if let Some(s) = self.queue.pop() {
            self.step = Step::Ask(s);
            return None;
        }
        let v = self.verified.as_ref()?;
        let mut flags = 0;
        if v.signer != Signer::Store {
            flags |= flag::ALLOW_SIDELOAD;
        }
        if v.languages.len() > 1 && self.language < v.languages.len() {
            // bits 8-15: the language's index in `languages=` plus 1 (0 = the phone's)
            flags |= ((self.language as u32 + 1) & 0xff) << 8;
        }
        self.step = Step::Installing {
            phase: phase::VERIFYING,
            percent: 0,
        };
        Some(Install {
            drive: self.drive,
            caps: v.user_caps(),
            flags,
        })
    }

    /// A WATCH completion: `phase << 8 | percent`, or the job's error. True once the flow has ended.
    pub fn watched(&mut self, r: Result<i32, i32>) -> bool {
        match r {
            Ok(v) if (v >> 8) as u8 == phase::DONE => self.step = Step::Done,
            Ok(v) => {
                self.step = Step::Installing {
                    phase: (v >> 8) as u8,
                    percent: (v & 0xff).min(100) as u8,
                }
            }
            Err(e) => self.failed(e),
        }
        self.ended()
    }

    pub fn ended(&self) -> bool {
        matches!(
            self.step,
            Step::Done | Step::Failed { .. } | Step::Cancelled
        )
    }

    /// The name to show: VERIFY's, else the file's.
    pub fn name(&self) -> String {
        match &self.verified {
            Some(v) if !v.name.is_empty() => v.name.clone(),
            _ => self
                .path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default()
                .to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE_SIS: &str = "uid=e0008a68\nname=NeoDebug\nvendor=NeoStore\nversion=0.1.1\nkind=sis\nfiles=4\n\
                             caps=NetworkServices\nsigner=store\nsize=1390632\n\
                             sha256=d5a90db4801600b6f8073cb396620b4d198d13453948be6de500c49afbc40643\n";

    #[test]
    fn parses_verify() {
        let v = Verified::parse(
            "uid=10205f2a\nname=Frozen Bubble\nkind=sis\ncaps=NetworkServices,ReadUserData,AllFiles\nsigner=sideload\n\
             text=Free software\\nContinue?\nlanguages=01,02\ninstalled=1.1.0\nproblem=a\nproblem=b\n",
        );
        assert_eq!(v.uid, 0x1020_5F2A);
        assert_eq!(v.texts, ["Free software\nContinue?"]);
        assert_eq!(v.languages, ["01", "02"]);
        assert_eq!(v.installed.as_deref(), Some("1.1.0"));
        assert_eq!(v.problems, ["a", "b"]);
        assert_eq!(v.user_caps(), 1 << 13 | 1 << 15);
        assert_eq!(v.system_caps(), ["AllFiles"]);
        assert_eq!(Verified::parse("caps=\n").caps, Vec::<String>::new());
    }

    #[test]
    fn store_install_asks_consent_then_installs() {
        let mut f = Flow::download("x".into(), b'C');
        f.progress(10, 100);
        assert_eq!(
            f.step,
            Step::Downloading {
                done: 10,
                total: 100
            }
        );
        f.downloaded("C:\\private\\e0009004\\dl\\d5.pkg".into());
        assert_eq!(f.verified(STORE_SIS, Some("neodebug".into())), None);
        assert_eq!(f.step, Step::Ask(Sheet::Consent));
        let i = f.confirm().unwrap();
        assert_eq!(
            i,
            Install {
                drive: b'C',
                caps: 1 << 13,
                flags: 0
            }
        );
        assert!(!f.watched(Ok(i32::from(phase::COPYING) << 8 | 40)));
        assert_eq!(
            f.step,
            Step::Installing {
                phase: phase::COPYING,
                percent: 40
            }
        );
        assert!(f.watched(Ok(i32::from(phase::DONE) << 8 | 100)));
        assert_eq!(f.step, Step::Done);
        assert_eq!(f.name(), "NeoDebug");
    }

    #[test]
    fn store_install_without_caps_goes_straight_on() {
        let mut f = Flow::download("x".into(), b'E');
        let s = STORE_SIS.replace("caps=NetworkServices", "caps=");
        assert_eq!(
            f.verified(&s, None),
            Some(Install {
                drive: b'E',
                caps: 0,
                flags: 0
            })
        );
    }

    #[test]
    fn sideloads() {
        // not in the catalogue: the sideload sheet, then a SIS's options; the drive and language come back as flags
        let mut f = Flow::file("E:\\Downloads\\fbubble.sisx".into(), b'C');
        let s = "uid=10205f2a\nname=Frozen Bubble\nkind=sis\ncaps=NetworkServices\nsigner=sideload\nlanguages=01,02\n";
        assert_eq!(f.verified(s, None), None);
        assert_eq!(f.step, Step::Ask(Sheet::Sideload));
        f.drive = b'E';
        assert_eq!(f.confirm(), None);
        assert_eq!(f.step, Step::Ask(Sheet::Options));
        f.language = 1;
        let i = f.confirm().unwrap();
        assert_eq!(
            i,
            Install {
                drive: b'E',
                caps: 1 << 13,
                flags: flag::ALLOW_SIDELOAD | 2 << 8
            }
        );
        // in the catalogue: Get it from NeoStore first
        let mut f = Flow::file("E:\\fbubble.sisx".into(), b'C');
        let s = "uid=10205f2a\nname=Frozen Bubble\nkind=sis\ncaps=\nsigner=none\n";
        assert_eq!(f.verified(s, Some("frozen-bubble".into())), None);
        assert_eq!(f.step, Step::Ask(Sheet::InStore));
        assert_eq!(f.in_store.as_deref(), Some("frozen-bubble"));
        assert_eq!(f.confirm().unwrap().flags, flag::ALLOW_SIDELOAD);
        // a file that carries the store's approval installs as a store install
        let mut f = Flow::file("E:\\neodebug.sis".into(), b'C');
        f.verified(STORE_SIS, Some("neodebug".into()));
        assert_eq!(f.step, Step::Ask(Sheet::Consent));
    }

    #[test]
    fn problems_and_errors_end_it() {
        let mut f = Flow::file("C:\\x.sis".into(), b'C');
        f.verified(
            "uid=1\nname=X\nproblem=Older than the installed version\n",
            None,
        );
        assert!(matches!(&f.step, Step::Failed { code: -46, text } if text.contains("Older")));
        assert!(f.ended());
        let mut f = Flow::download("x".into(), b'C');
        f.verified(STORE_SIS, None);
        f.confirm();
        assert!(f.watched(Err(-20)));
        assert!(matches!(&f.step, Step::Failed { code: -20, .. }));
        assert_eq!(f.confirm(), None, "nothing to confirm once it ended");
        let mut f = Flow::file("E:\\Downloads\\a.sis".into(), b'C');
        assert_eq!(f.name(), "a.sis");
        f.cancel();
        assert!(f.ended());
    }
}
