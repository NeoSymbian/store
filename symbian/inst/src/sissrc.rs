// SPDX-License-Identifier: Apache-2.0
//! A `.sis`/`.sisx` package as inst-core's [`Source`]: resolved once with this phone's [`PhoneEnv`], its files read on
//! demand.

use alloc::string::String;
use alloc::vec::Vec;
use inst_core::{Error, Install, Item, Kind, Meta, Op, Result, Source};
use sis::{FileOp, InstallType, Package, Resolved, ResolvedFile};

/// What the SIS conditions may ask about this phone.
struct PhoneEnv<'r> {
    /// Installed packages (uid, version), from NEOINST's records.
    installed: &'r [(u32, (u16, u16, u32))],
    /// The install language's Symbian code.
    language: u32,
}

/// English: the shell's other languages (hy, ru) have no S60 translations.
const ENGLISH: u32 = 1;

impl sis::Env for PhoneEnv<'_> {
    fn language(&self) -> u32 {
        self.language
    }
    // shortcut: no HAL attributes (machine UID, screen size) for conditions yet; they read as 0, as a failed HAL::Get
    fn hal(&self, _attr: u32) -> Option<i32> {
        None
    }
    fn installed(&self, uid: u32) -> Option<(u16, u16, u32)> {
        self.installed
            .iter()
            .find(|(u, _)| *u == uid)
            .map(|(_, v)| *v)
    }
    // shortcut: every user option unticked until the sis-options screen (ST7/ST10)
    fn option(&self, _index: usize) -> bool {
        false
    }
    fn supported_language(&self, lang: u32) -> bool {
        lang == ENGLISH
    }
}

pub struct SisSource {
    data: Vec<u8>,
    meta: Meta,
    /// The package's language codes, in package order (VERIFY's `languages=`).
    pub languages: Vec<u32>,
    items: Vec<Item>,
    files: Vec<ResolvedFile>,
}

fn bad(_: sis::Error) -> Error {
    Error::Source(-20) // KErrCorrupt
}

fn flatten(r: &Resolved<'_>, files: &mut Vec<ResolvedFile>) {
    files.extend(r.files.iter().cloned());
    // shortcut: an embedded package's files join its parent's record; it isn't a package of its own
    for e in &r.embedded {
        flatten(e, files);
    }
}

impl SisSource {
    /// The package file's size in bytes (VERIFY's `size=`).
    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// `installed`: (uid, version) of the installed packages. `choice`: the install language, its index in the
    /// package's languages + 1; 0 = the phone's (English, else the package's first).
    pub fn new(data: Vec<u8>, installed: &[(u32, (u16, u16, u32))], choice: usize) -> Result<Self> {
        let (meta, languages, files) = {
            let p = Package::parse(&data).map_err(bad)?;
            let info = p.info();
            let lang = match choice {
                0 => info
                    .languages
                    .iter()
                    .position(|l| *l == ENGLISH)
                    .unwrap_or(0),
                n if n <= info.languages.len() => n - 1,
                _ => return Err(Error::Source(-6)), // KErrArgument
            };
            let env = PhoneEnv {
                installed,
                language: info.languages.get(lang).copied().unwrap_or(ENGLISH),
            };
            let pick = |v: &Vec<String>| v.get(lang).or(v.first()).cloned().unwrap_or_default();
            let install = match info.install_type {
                InstallType::Application => Install::New,
                InstallType::Patch => Install::Patch,
                InstallType::PartialUpgrade => Install::Partial,
                // preinstalled packages need their files on removable media already: not supported
                _ => return Err(Error::Source(-5)), // KErrNotSupported
            };
            let v = &info.version;
            let meta = Meta {
                uid: info.uid,
                name: pick(&info.names),
                vendor: info.vendor_unique.clone(),
                version: (v.major as u16, v.minor as u16, v.build as u32),
                install,
                shutdown_apps: Vec::new(),
                non_removable: info.flags & sis::flags::NON_REMOVABLE != 0,
                kind: Kind::Sis,
            };
            let mut files = Vec::new();
            flatten(&p.resolve(&env).map_err(bad)?, &mut files);
            (meta, info.languages.clone(), files)
        };
        let items = files
            .iter()
            .enumerate()
            .map(|(index, f)| Item {
                target: f.target.clone(),
                op: match f.op {
                    FileOp::Install => Op::Install,
                    FileOp::Run => Op::Run { flags: f.options },
                    FileOp::Text => Op::Text { flags: f.options },
                    FileOp::Null => Op::Null,
                },
                sha1: f.sha1,
                index,
            })
            .collect();
        Ok(Self {
            data,
            meta,
            languages,
            items,
            files,
        })
    }
}

impl Source for SisSource {
    fn meta(&self) -> &Meta {
        &self.meta
    }
    fn items(&self) -> &[Item] {
        &self.items
    }
    fn read(&mut self, index: usize) -> Result<Vec<u8>> {
        let f = self.files.get(index).ok_or(Error::NotFound)?;
        // shortcut: parses the controller again for each file; it is small next to the file data
        let p = Package::parse(&self.data).map_err(bad)?;
        p.read_file(f).map_err(|e| match e {
            sis::Error::Hash => Error::Hash(index),
            e => bad(e),
        })
    }
}
