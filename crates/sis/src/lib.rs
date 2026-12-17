// SPDX-License-Identifier: Apache-2.0
//! The SIS v2 (Symbian 9) reader and install planner for NEOINST (docs apps/store.md NS06, ST6).
//!
//! [`Package::parse`] validates a whole package (header UIDs, contents, the compressed controller, every embedded
//! controller and every file's data framing) and keeps borrowed access to the bytes. [`Package::info`] is the
//! metadata, [`Package::resolve`] evaluates the If/ElseIf conditions against an [`Env`] and gives the files in install
//! order plus the embedded packages, and [`Package::read_file`] decompresses one file and checks its SHA-1.
//!
//! Formats and behaviour follow the 2010 appinstall sources (sisfile, swis installationplanner, expressionevaluator).
//! Signatures are kept as raw bytes and not checked: the Symbian Signed roots expired in 2012 (NS06).
#![no_std]
extern crate alloc;

mod read;
mod resolve;
#[cfg(test)]
mod tests;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use read::*;
pub use resolve::{Env, Resolved};

/// UID1 of a SIS v2 package.
pub const SIS_UID1: u32 = 0x1020_1A7A;
/// The largest controller we inflate.
pub const MAX_CONTROLLER: u64 = 4 << 20;
/// The largest file [`Package::read_file`] inflates.
pub const MAX_FILE: u64 = 64 << 20;
/// Embedded packages nest at most this deep.
pub const MAX_EMBED_DEPTH: usize = 8;
// Parse-time nesting limits (fuzz-safe stack use). The 2010 evaluator stops at 100; real packages use a handful.
const MAX_BLOCK_DEPTH: usize = 32;
const MAX_EXPR_DEPTH: usize = 64;
const MAX_DATA_UNITS: usize = 4096;
const MAX_FILES: usize = 64 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a SIS v2 package (UID1).
    NotSis,
    Malformed(&'static str),
    Unsupported(&'static str),
    /// A size, count or nesting limit.
    Limit(&'static str),
    /// A condition the 2010 evaluator rejects (type mismatch, option out of range).
    Expression(&'static str),
    /// A file's bytes do not match its SHA-1.
    Hash,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotSis => f.write_str("not a SIS v2 package"),
            Error::Malformed(what) => write!(f, "malformed SIS: {what}"),
            Error::Unsupported(what) => write!(f, "unsupported SIS feature: {what}"),
            Error::Limit(what) => write!(f, "SIS limit: {what}"),
            Error::Expression(what) => write!(f, "SIS condition: {what}"),
            Error::Hash => f.write_str("SIS file hash mismatch"),
        }
    }
}

impl core::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: i32,
    pub minor: i32,
    pub build: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallType {
    /// SA: a full installation (or an upgrade of one).
    Application,
    /// SP: an augmentation (patch) of an installed package.
    Patch,
    /// PU: a partial upgrade.
    PartialUpgrade,
    /// PA: preinstalled application (files already on the media).
    PreinstalledApp,
    /// PP: preinstalled patch.
    PreinstalledPatch,
}

/// Info install flags (2010 installtypes.h).
pub mod flags {
    pub const SHUTDOWN_APPS: u8 = 1;
    pub const NON_REMOVABLE: u8 = 2;
    pub const ROM_UPGRADE: u8 = 4;
    pub const HIDE: u8 = 8;
}

/// File operation option bits (2010 sisfieldtypes.h); `RI` = RUN_INSTALL etc.
pub mod options {
    pub const RUN_INSTALL: u32 = 1 << 1;
    pub const RUN_UNINSTALL: u32 = 1 << 2;
    pub const RUN_BY_MIME: u32 = 1 << 3;
    pub const RUN_WAIT_END: u32 = 1 << 4;
    pub const RUN_SEND_END: u32 = 1 << 5;
    pub const RUN_BEFORE_SHUTDOWN: u32 = 1 << 6;
    pub const RUN_AFTER_INSTALL: u32 = 1 << 7;
    pub const TEXT_CONTINUE: u32 = 1 << 9;
    pub const TEXT_SKIP_IF_NO: u32 = 1 << 10;
    pub const TEXT_ABORT_IF_NO: u32 = 1 << 11;
    pub const TEXT_EXIT_IF_NO: u32 = 1 << 12;
    pub const TEXT_FORCE_ABORT: u32 = 1 << 13;
    pub const VERIFY_ON_RESTORE: u32 = 1 << 15;
}

/// A target device or a dependency: the UID, an optional version range and its names per language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub uid: u32,
    pub from: Option<Version>,
    pub to: Option<Version>,
    pub names: Vec<String>,
}

/// A controller's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub uid: u32,
    pub vendor_unique: String,
    /// Package names, one per supported language (same order as `languages`).
    pub names: Vec<String>,
    pub vendor_names: Vec<String>,
    pub version: Version,
    pub install_type: InstallType,
    /// [`flags`] bits.
    pub flags: u8,
    /// Language IDs (TLanguage: 1 = English, …).
    pub languages: Vec<u32>,
    /// The user options: each option's text per language. Conditions refer to them 1-based, [`Env::option`] 0-based.
    pub options: Vec<Vec<String>>,
    pub targets: Vec<Dependency>,
    pub dependencies: Vec<Dependency>,
    /// (key, value) pairs, read by APPPROP conditions.
    pub properties: Vec<(i32, i32)>,
    /// Each signer's certificate chain (concatenated DER) as stored; informational, never trusted (NS06).
    pub certificate_chains: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOp {
    /// FF: copy to the target.
    Install,
    /// FR: run (on install and/or uninstall, see [`options`]).
    Run,
    /// FT: show the text to the user.
    Text,
    /// FN: a file the app creates, deleted on uninstall; no data.
    Null,
}

/// Where a file's bytes are: the absolute data unit and the file index in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRef {
    unit: u32,
    index: u32,
}

/// A file to process, from a FileDescription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFile {
    /// As stored: `!:` (the user's drive choice) is kept; may be empty for Text and Run.
    pub target: String,
    pub mime: String,
    pub op: FileOp,
    /// [`options`] bits.
    pub options: u32,
    /// The SHA-1 of the uncompressed bytes, when the package has one.
    pub sha1: Option<[u8; 20]>,
    /// The capabilities field (low word, high word), as makesis wrote it for executables.
    pub capabilities: Option<[u32; 2]>,
    /// The uncompressed length.
    pub length: u64,
    /// None for Null files and data-less Run entries.
    pub data: Option<DataRef>,
}

impl ResolvedFile {
    /// Some(true) if `bytes` match the package's SHA-1, None if it has none.
    pub fn sha1_ok(&self, bytes: &[u8]) -> Option<bool> {
        use sha1::Digest;
        self.sha1
            .map(|want| sha1::Sha1::digest(bytes)[..] == want[..])
    }
}

/// One stored file: its (maybe compressed) payload.
#[derive(Clone, Copy)]
struct Frame<'a> {
    compressed: &'a [u8],
}

impl Frame<'_> {
    /// (stored payload length, uncompressed length) as a FileDescription declares them.
    fn lengths(&self) -> Result<(u64, u64), Error> {
        let mut r = Reader(self.compressed);
        r.u32()?;
        let size = r.u64()?;
        Ok((r.0.len() as u64, size))
    }
}

#[derive(Debug)]
pub(crate) enum Expr {
    /// 1–8 (comparisons, And, Or) and 11 (AppProperties).
    Binary(u32, Box<Expr>, Box<Expr>),
    /// 9 (Not) and 12 (DevProperties = package(uid)).
    Unary(u32, Box<Expr>),
    /// 10 (Exists) and 13 (String).
    Text(u32, String),
    /// 14 (Option), 15 (Variable), 16 (Number).
    Int(u32, i32),
}

#[derive(Debug, Default)]
pub(crate) struct Block {
    files: Vec<ResolvedFile>,
    embedded: Vec<Controller>,
    /// Each If: the If branch, then its ElseIfs (an ELSE is an ElseIf whose condition is true).
    ifs: Vec<Vec<(Expr, Block)>>,
}

#[derive(Debug)]
pub(crate) struct Controller {
    info: Info,
    logo: Option<ResolvedFile>,
    block: Block,
}

/// A parsed SIS package; borrows the package bytes for [`Package::read_file`].
pub struct Package<'a> {
    controller: Controller,
    units: Vec<Vec<Frame<'a>>>,
}

impl<'a> Package<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Package<'a>, Error> {
        let mut header = Reader(data);
        if header.u32().map_err(|_| Error::NotSis)? != SIS_UID1 {
            return Err(Error::NotSis);
        }
        let (_uid2, uid3, _checksum) = (header.u32()?, header.u32()?, header.u32()?);
        let mut contents = header.field(CONTENTS)?;
        let (mut controller, mut payload) = (None, None);
        while !contents.is_empty() {
            match contents.any()? {
                (COMPRESSED, body) if controller.is_none() => controller = Some(body),
                (DATA, body) if payload.is_none() => payload = Some(body),
                _ => {} // ControllerCRC, DataCRC: not checked (the store's sha256 covers the bytes)
            }
        }
        let (Some(controller), Some(mut payload)) = (controller, payload) else {
            return Err(Error::Malformed("contents lack the controller or the data"));
        };
        let units = data_units(&mut payload)?;
        let controller = uncompress(controller.0, MAX_CONTROLLER)?;
        let parser = Parser { units: &units };
        let controller = parser.controller(Reader(&controller).field(CONTROLLER)?, 0, 0)?;
        if controller.info.uid == 0 || controller.info.uid != uid3 {
            return Err(Error::Malformed(
                "header and controller package UIDs differ",
            ));
        }
        Ok(Package { controller, units })
    }

    pub fn info(&self) -> &Info {
        &self.controller.info
    }

    /// The decompressed bytes of a resolved file, checked against its SHA-1 when it has one.
    pub fn read_file(&self, f: &ResolvedFile) -> Result<alloc::vec::Vec<u8>, Error> {
        let r = f.data.ok_or(Error::Malformed("file has no data"))?;
        let frame = self
            .units
            .get(r.unit as usize)
            .and_then(|u| u.get(r.index as usize))
            .ok_or(Error::Malformed("file index out of range"))?;
        let bytes = uncompress(frame.compressed, MAX_FILE)?.into_owned();
        if f.sha1_ok(&bytes) == Some(false) {
            return Err(Error::Hash);
        }
        Ok(bytes)
    }
}

/// Data: an Array of DataUnit, each an Array of FileData, each one Compressed field.
fn data_units<'a>(payload: &mut Reader<'a>) -> Result<Vec<Vec<Frame<'a>>>, Error> {
    let mut units = Vec::new();
    let mut count = 0;
    payload.array(DATA_UNIT, |mut unit| {
        if units.len() >= MAX_DATA_UNITS {
            return Err(Error::Limit("too many data units"));
        }
        let mut files = Vec::new();
        unit.array(FILE_DATA, |mut file| {
            count += 1;
            if count > MAX_FILES {
                return Err(Error::Limit("too many files"));
            }
            let frame = Frame {
                compressed: file.field(COMPRESSED)?.0,
            };
            frame.lengths()?;
            files.push(frame);
            Ok(())
        })?;
        units.push(files);
        Ok(())
    })?;
    Ok(units)
}

struct Parser<'u, 'a> {
    units: &'u [Vec<Frame<'a>>],
}

impl Parser<'_, '_> {
    /// A Controller body; `parent_unit` is the enclosing controller's absolute data unit (its own index is relative
    /// to it, as in the 2010 ProcessControllerL).
    fn controller(
        &self,
        mut r: Reader,
        parent_unit: u64,
        embed_depth: usize,
    ) -> Result<Controller, Error> {
        let mut info = info(r.field(INFO)?)?;
        r.field(SUPPORTED_OPTIONS)?
            .array(SUPPORTED_OPTION, |mut o| {
                info.options.push(o.strings()?);
                Ok(())
            })?;
        r.field(SUPPORTED_LANGUAGES)?.array(LANGUAGE, |mut l| {
            info.languages.push(l.u32()?);
            Ok(())
        })?;
        let mut pre = r.field(PREREQUISITES)?;
        info.targets = dependencies(&mut pre)?;
        info.dependencies = dependencies(&mut pre)?;
        r.field(PROPERTIES)?.array(PROPERTY, |mut p| {
            info.properties.push((p.i32()?, p.i32()?));
            Ok(())
        })?;
        let logo = r.opt(LOGO)?;
        let block = r.field(INSTALL_BLOCK)?;
        while let Some(mut chain) = r.opt(SIGNATURE_CERTIFICATE_CHAIN)? {
            chain.array(SIGNATURE, |_| Ok(()))?;
            info.certificate_chains
                .push(chain.field(CERTIFICATE_CHAIN)?.field(BLOB)?.0.to_vec());
        }
        let unit = parent_unit + u64::from(r.field(DATA_INDEX)?.u32()?);
        let unit = u32::try_from(unit)
            .ok()
            .filter(|&u| (u as usize) < self.units.len())
            .ok_or(Error::Malformed("controller data unit out of range"))?;
        let logo = match logo {
            Some(mut l) => Some(self.file(l.field(FILE_DESCRIPTION)?, unit)?),
            None => None,
        };
        let block = self.block(block, unit, 0, embed_depth)?;
        Ok(Controller { info, logo, block })
    }

    fn block(
        &self,
        mut r: Reader,
        unit: u32,
        depth: usize,
        embed_depth: usize,
    ) -> Result<Block, Error> {
        if depth > MAX_BLOCK_DEPTH {
            return Err(Error::Limit("install blocks nest too deep"));
        }
        let mut block = Block::default();
        r.array(FILE_DESCRIPTION, |f| {
            block.files.push(self.file(f, unit)?);
            Ok(())
        })?;
        r.array(CONTROLLER, |c| {
            if embed_depth >= MAX_EMBED_DEPTH {
                return Err(Error::Limit("embedded packages nest too deep"));
            }
            block
                .embedded
                .push(self.controller(c, u64::from(unit), embed_depth + 1)?);
            Ok(())
        })?;
        r.array(IF, |mut i| {
            let mut branches = Vec::new();
            branches.push((
                expr(i.field(EXPRESSION)?, 0)?,
                self.block(i.field(INSTALL_BLOCK)?, unit, depth + 1, embed_depth)?,
            ));
            i.array(ELSE_IF, |mut e| {
                branches.push((
                    expr(e.field(EXPRESSION)?, 0)?,
                    self.block(e.field(INSTALL_BLOCK)?, unit, depth + 1, embed_depth)?,
                ));
                Ok(())
            })?;
            block.ifs.push(branches);
            Ok(())
        })?;
        Ok(block)
    }

    /// A FileDescription: target, mime, [capabilities], hash, op, options, stored length, length, index.
    fn file(&self, mut r: Reader, unit: u32) -> Result<ResolvedFile, Error> {
        let target = r.string()?;
        let mime = r.string()?;
        let capabilities = match r.opt(CAPABILITIES)? {
            Some(c) if c.0.len().is_multiple_of(4) && c.0.len() <= 8 => {
                let mut words = [0u32; 2];
                for (w, b) in words.iter_mut().zip(c.0.as_chunks::<4>().0) {
                    *w = u32::from_le_bytes(*b);
                }
                Some(words)
            }
            Some(_) => return Err(Error::Malformed("capabilities field length")),
            None => None,
        };
        let mut hash = r.field(HASH)?;
        let algorithm = hash.u32()?;
        let digest = hash.field(BLOB)?.0;
        let sha1 = match (algorithm, digest.len()) {
            (1, 20) => Some(digest.try_into().map_err(|_| Error::Malformed("hash"))?),
            _ => None, // makesis writes an empty blob for FN entries
        };
        let op = match r.u32()? {
            // Some makesis builds wrote 0 (seen on language .rsc files); the 2010 installer copies every file that
            // isn't FN (installationplanner.cpp, PlanFileL), so 0 installs like 1.
            0 | 1 => FileOp::Install,
            2 => FileOp::Run,
            4 => FileOp::Text,
            8 => FileOp::Null,
            _ => return Err(Error::Unsupported("file operation")),
        };
        let options = r.u32()?;
        let lengths = (r.u64()?, r.u64()?);
        let index = r.u32()?;
        let data_less = match op {
            FileOp::Null => true,
            FileOp::Run => target.is_empty() && lengths == (0, 0),
            FileOp::Install => {
                if target.is_empty() {
                    return Err(Error::Malformed("install file without a target"));
                }
                false
            }
            FileOp::Text => false,
        };
        if data_less && lengths != (0, 0) {
            return Err(Error::Malformed("data-less file declares data"));
        }
        let data = if data_less {
            None
        } else {
            let frame = self.units[unit as usize]
                .get(index as usize)
                .ok_or(Error::Malformed("file index out of range"))?;
            if frame.lengths()? != lengths {
                return Err(Error::Malformed("file lengths do not match its data"));
            }
            Some(DataRef { unit, index })
        };
        Ok(ResolvedFile {
            target,
            mime,
            op,
            options,
            sha1,
            capabilities,
            length: lengths.1,
            data,
        })
    }
}

/// Info: uid, vendor unique name, names, vendor names, version, date-time, install type u8, flags u8.
fn info(mut r: Reader) -> Result<Info, Error> {
    let uid = r.field(UID)?.u32()?;
    let vendor_unique = r.string()?;
    let names = r.strings()?;
    let vendor_names = r.strings()?;
    let version = version(r.field(VERSION)?)?;
    r.field(DATE_TIME)?;
    let install_type = match r.u8()? {
        0 => InstallType::Application,
        1 => InstallType::Patch,
        2 => InstallType::PartialUpgrade,
        3 => InstallType::PreinstalledApp,
        4 => InstallType::PreinstalledPatch,
        _ => return Err(Error::Unsupported("install type")),
    };
    let flags = r.u8()?;
    Ok(Info {
        uid,
        vendor_unique,
        names,
        vendor_names,
        version,
        install_type,
        flags,
        languages: Vec::new(),
        options: Vec::new(),
        targets: Vec::new(),
        dependencies: Vec::new(),
        properties: Vec::new(),
        certificate_chains: Vec::new(),
    })
}

fn version(mut r: Reader) -> Result<Version, Error> {
    Ok(Version {
        major: r.i32()?,
        minor: r.i32()?,
        build: r.i32()?,
    })
}

/// An Array of Dependency: uid, [VersionRange: from, [to]], names.
fn dependencies(r: &mut Reader) -> Result<Vec<Dependency>, Error> {
    let mut out = Vec::new();
    r.array(DEPENDENCY, |mut d| {
        let uid = d.field(UID)?.u32()?;
        let (mut from, mut to) = (None, None);
        if let Some(mut range) = d.opt(VERSION_RANGE)? {
            from = Some(version(range.field(VERSION)?)?);
            if let Some(v) = range.opt(VERSION)? {
                to = Some(version(v)?);
            }
        }
        out.push(Dependency {
            uid,
            from,
            to,
            names: d.strings()?,
        });
        Ok(())
    })?;
    Ok(out)
}

/// An Expression body: operator u32, integer i32, then by operator its operands.
fn expr(mut r: Reader, depth: usize) -> Result<Expr, Error> {
    if depth > MAX_EXPR_DEPTH {
        return Err(Error::Limit("condition nests too deep"));
    }
    let op = r.u32()?;
    let int = r.i32()?;
    let sub = |r: &mut Reader| expr(r.field(EXPRESSION)?, depth + 1).map(Box::new);
    Ok(match op {
        1..=8 | 11 => Expr::Binary(op, sub(&mut r)?, sub(&mut r)?),
        9 | 12 => Expr::Unary(op, sub(&mut r)?),
        10 | 13 => Expr::Text(op, r.string()?),
        14..=16 => Expr::Int(op, int),
        _ => return Err(Error::Unsupported("condition operator")),
    })
}
