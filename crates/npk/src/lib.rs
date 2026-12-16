// SPDX-License-Identifier: Apache-2.0
//! NeoSymbian packages (`.npk`, docs `apps/store.md`, "The package format"): the manifest, the bytes
//! `META/SIGNATURE` signs, the E32 facts a manifest must repeat, and the ROM stub of a system app (NS18,
//! `apps/store-system-apps.md`). `no_std` + alloc; the `pack` feature adds the zip writer used by `npk-pack`.
//!
//! The store's Go reader (`server/internal/npk`) checks exactly what [`Package::manifest`] and [`signed_message`]
//! produce; `server/internal/npk/testdata/npk-pack.npk` is this crate's output, read by the Go tests.
#![no_std]

extern crate alloc;
#[cfg(feature = "pack")]
extern crate std;

#[cfg(feature = "pack")]
pub mod pack;
pub mod read;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use sha2::{Digest, Sha256};

/// The domain that prefixes the signed message.
pub const DOMAIN: &[u8] = b"neostore-npk-v1\0";
pub const MANIFEST: &str = "manifest.toml";
pub const SIGNATURE: &str = "META/SIGNATURE";
/// The ABI of today's phones (NS15).
pub const ABI_E32: &str = "e32-aarch32";

/// `TCapability` names in bit order (e32capability.h).
pub const CAPS: [&str; 20] = [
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

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Not an EXE image with a V-format E32 header.
    NotE32(String),
    /// A field the manifest can't hold.
    Invalid(&'static str),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::NotE32(name) => write!(f, "{name}: not an EXE with a V-format E32 header"),
            Error::Invalid(what) => f.write_str(what),
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// What `META/SIGNATURE` signs: [`DOMAIN`], sha256(manifest.toml), then for every other entry except `META/*`,
/// sorted by name bytes, `name ‖ 0x00 ‖ sha256`.
/// The zip entry of [`Package::icon`].
pub const ICON: &str = "icon.png";

pub fn signed_message(manifest: &[u8], entries: &[(String, [u8; 32])]) -> Vec<u8> {
    let mut names: Vec<&(String, [u8; 32])> = entries
        .iter()
        .filter(|(n, _)| n != MANIFEST && !n.starts_with("META/"))
        .collect();
    names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut msg = Vec::from(DOMAIN);
    msg.extend_from_slice(&sha256(manifest));
    for (name, digest) in names {
        msg.extend_from_slice(name.as_bytes());
        msg.push(0);
        msg.extend_from_slice(digest);
    }
    msg
}

/// `META/SIGNATURE`: the public key, then the Ed25519 signature of `msg`, for the key made from `seed`.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 96] {
    let pair = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed));
    let mut out = [0; 96];
    out[..32].copy_from_slice(pair.pk.as_ref());
    out[32..].copy_from_slice(pair.sk.sign(msg, None).as_ref());
    out
}

/// The domain of a build's signed upload (store server `db.UploadMessage`, ST14).
pub const UPLOAD_DOMAIN: &[u8] = b"neostore-upload-v1\0";

/// The `X-Neo-Upload` header of `POST /v1/dev/releases`: `<unix seconds>.<hex Ed25519 signature>` over the domain,
/// sha256 of the `.npk`, the channel and the time (big-endian u64), by the key that signed the package.
pub fn upload_header(seed: &[u8; 32], npk: &[u8], channel: &str, unix: u64) -> String {
    let mut msg = UPLOAD_DOMAIN.to_vec();
    msg.extend_from_slice(&sha256(npk));
    msg.extend_from_slice(channel.as_bytes());
    msg.extend_from_slice(&unix.to_be_bytes());
    format!("{unix}.{}", hex(&sign(seed, &msg)[32..]))
}

/// Checks a `META/SIGNATURE` against `msg`.
pub fn verify(signature: &[u8], msg: &[u8]) -> bool {
    let (Some(pk), Some(sig)) = (signature.get(..32), signature.get(32..)) else {
        return false;
    };
    let (Ok(pk), Ok(sig)) = (
        ed25519_compact::PublicKey::from_slice(pk),
        ed25519_compact::Signature::from_slice(sig),
    ) else {
        return false;
    };
    signature.len() == 96 && pk.verify(msg, &sig).is_ok()
}

/// The facts of an E32 EXE image a manifest's `[[exe]]` must repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E32 {
    pub uid3: u32,
    pub sid: u32,
    pub vid: u32,
    pub caps: u64,
}

impl E32 {
    pub fn read(name: &str, image: &[u8]) -> Result<E32> {
        let word = |off: usize| {
            image
                .get(off..off + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        match (word(0), word(16), word(44), word(136), word(140)) {
            (Some(0x1000_007A), Some(0x434F_5045), Some(fmt), Some(lo), Some(hi))
                if (fmt >> 24) & 0xF == 2 =>
            {
                Ok(E32 {
                    uid3: word(8).unwrap_or(0),
                    sid: word(128).unwrap_or(0),
                    vid: word(132).unwrap_or(0),
                    caps: (u64::from(hi) << 32) | u64::from(lo),
                })
            }
            _ => Err(Error::NotE32(name.into())),
        }
    }

    pub fn cap_names(&self) -> Vec<&'static str> {
        cap_names(self.caps)
    }
}

pub fn cap_names(bits: u64) -> Vec<&'static str> {
    CAPS.iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// One EXE of a package: its `\sys\bin` name (8.3, e.g. `NEOPHONE.EXE`) and image.
#[derive(Debug, Clone)]
pub struct Exe {
    pub name: String,
    pub image: Vec<u8>,
}

/// A package another one needs, at this code or newer (NS18 siblings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requires {
    pub uid: u32,
    pub code: u64,
}

/// What a package says about itself; [`Package::manifest`] writes it as `manifest.toml`.
#[derive(Debug, Clone)]
pub struct Package {
    pub key: String,
    pub uid: u32,
    pub vendor: String,
    /// `major.minor.build`.
    pub version: String,
    pub code: u64,
    pub abi: String,
    /// The English name and caption.
    pub name: String,
    pub caption: String,
    /// `Apps` or `Games`.
    pub group: String,
    /// The neoui protocol the package needs, `MAJOR.MINOR`.
    pub protocol: Option<String>,
    pub requires: Vec<Requires>,
    /// The launcher EXE (`[app] exe`); `None` for a hidden service package.
    pub app: Option<String>,
    pub resident: bool,
    pub shutdown_apps: bool,
    pub exes: Vec<Exe>,
    /// The store listing's icon, a PNG (`[app] icon`, entry [`ICON`]); the phone doesn't read it.
    pub icon: Option<Vec<u8>>,
}

/// A TOML basic string.
fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn caps_list(names: &[&str]) -> String {
    let items: Vec<String> = names.iter().map(|n| q(n)).collect();
    format!("[{}]", items.join(", "))
}

impl Package {
    fn check(&self) -> Result<Vec<E32>> {
        let key_ok = !self.key.is_empty()
            && self.key.len() <= 16
            && self.key.starts_with(|c: char| c.is_ascii_lowercase())
            && self
                .key
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.-".contains(c));
        if !key_ok {
            return Err(Error::Invalid(
                "key must be 1-16 bytes of a-z, 0-9, '.', '_' or '-', starting with a letter",
            ));
        }
        if self
            .icon
            .as_ref()
            .is_some_and(|i| !i.starts_with(b"\x89PNG\r\n\x1a\n"))
        {
            return Err(Error::Invalid("the icon must be a PNG"));
        }
        // the server's rule (internal/npk parseVersion): SIS/E32 ranges, no leading zeros
        let parts: Vec<&str> = self.version.split('.').collect();
        let fits = |(p, max): (&&str, u32)| {
            p.bytes().all(|b| b.is_ascii_digit())
                && !(p.len() > 1 && p.starts_with('0'))
                && p.parse::<u32>().is_ok_and(|n| n <= max)
        };
        if parts.len() != 3 || !parts.iter().zip([127, 99, 32767]).all(fits) {
            return Err(Error::Invalid(
                "version must be major.minor.build, at most 127.99.32767",
            ));
        }
        if self.code == 0
            || self.vendor.trim().is_empty()
            || self.name.trim().is_empty()
            || self.exes.is_empty()
        {
            return Err(Error::Invalid(
                "code, vendor, name and at least one EXE are required",
            ));
        }
        if self.vendor.len() > 128 || self.name.len() > 128 || self.caption.len() > 48 {
            return Err(Error::Invalid(
                "vendor and name at most 128 bytes, caption at most 48",
            ));
        }
        if !["", "Apps", "Games"].contains(&self.group.as_str()) {
            return Err(Error::Invalid("group must be Apps or Games"));
        }
        if let Some(p) = &self.protocol {
            let ok = p.split_once('.').is_some_and(|(a, b)| {
                !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
            });
            if !ok {
                return Err(Error::Invalid("protocol must be MAJOR.MINOR"));
            }
        }
        if let Some(app) = &self.app
            && !self.exes.iter().any(|e| e.name.eq_ignore_ascii_case(app))
        {
            return Err(Error::Invalid(
                "[app] exe must be one of the package's EXEs",
            ));
        }
        self.exes
            .iter()
            .map(|e| E32::read(&e.name, &e.image))
            .collect()
    }

    /// The zip entry of an EXE.
    pub fn entry(exe: &Exe) -> String {
        format!("sys/bin/{}", exe.name)
    }

    /// `manifest.toml`, with every `[[exe]]` taken from its E32 header (the store refuses a mismatch).
    pub fn manifest(&self) -> Result<String> {
        let heads = self.check()?;
        let mut m = String::new();
        let _ = writeln!(m, "format = 1\n\n[package]");
        let _ = writeln!(
            m,
            "key = {}\nuid = 0x{:08X}\nvendor = {}",
            q(&self.key),
            self.uid,
            q(&self.vendor)
        );
        let _ = writeln!(
            m,
            "version = {}\ncode = {}\nabi = {}",
            q(&self.version),
            self.code,
            q(&self.abi)
        );
        let _ = writeln!(
            m,
            "install = \"upgrade\"\nshutdown_apps = {}",
            self.shutdown_apps
        );
        let _ = writeln!(
            m,
            "\n[text.en]\nname = {}\ncaption = {}\ngroup = {}",
            q(&self.name),
            q(&self.caption),
            q(&self.group)
        );
        if self.protocol.is_some() || !self.requires.is_empty() {
            let _ = writeln!(m, "\n[requires]");
            if let Some(p) = &self.protocol {
                let _ = writeln!(m, "protocol = {}", q(p));
            }
            if !self.requires.is_empty() {
                let list: Vec<String> = self
                    .requires
                    .iter()
                    .map(|r| format!("{{ uid = 0x{:08X}, code = {} }}", r.uid, r.code))
                    .collect();
                let _ = writeln!(m, "packages = [{}]", list.join(", "));
            }
        }
        for (exe, head) in self.exes.iter().zip(&heads) {
            let _ = writeln!(
                m,
                "\n[[exe]]\nfile = {}\nuid3 = 0x{:08X}",
                q(&Self::entry(exe)),
                head.uid3
            );
            if head.sid != head.uid3 {
                let _ = writeln!(m, "sid = 0x{:08X}", head.sid);
            }
            let _ = writeln!(
                m,
                "vid = 0x{:08X}\ncaps = {}",
                head.vid,
                caps_list(&head.cap_names())
            );
        }
        let _ = writeln!(m, "\n[app]");
        if self.icon.is_some() {
            let _ = writeln!(m, "icon = {}", q(ICON));
        }
        match &self.app {
            Some(exe) => {
                let _ = writeln!(
                    m,
                    "exe = {}\nlauncher = true\nresident = {}\nhidden = false",
                    q(exe),
                    self.resident
                );
            }
            None => {
                let _ = writeln!(
                    m,
                    "launcher = false\nresident = {}\nhidden = true",
                    self.resident
                );
            }
        }
        for exe in &self.exes {
            let target = format!("!:\\sys\\bin\\{}", exe.name);
            let _ = writeln!(
                m,
                "\n[[file]]\nsrc = {}\ntarget = {}\nsha256 = {}",
                q(&Self::entry(exe)),
                q(&target),
                q(&hex(&sha256(&exe.image)))
            );
        }
        Ok(m)
    }

    /// The capabilities of all EXEs together: the ceiling a store update may not exceed (NS18).
    pub fn caps(&self) -> Result<u64> {
        Ok(self.check()?.iter().fold(0, |acc, h| acc | h.caps))
    }

    /// The ROM stub NEOINST reads from `Z:\private\e0009002\rom\<uid>.toml` (NS18): what the ROM holds of this
    /// package, so a store update can replace exactly these files with at most these capabilities.
    pub fn rom_stub(&self) -> Result<String> {
        let caps = self.caps()?;
        let mut m = String::new();
        let _ = writeln!(
            m,
            "format = 1\nkey = {}\nuid = 0x{:08X}",
            q(&self.key),
            self.uid
        );
        let _ = writeln!(
            m,
            "version = {}\ncode = {}\ncaps = {}",
            q(&self.version),
            self.code,
            caps_list(&cap_names(caps))
        );
        for exe in &self.exes {
            let target = format!("Z:\\sys\\bin\\{}", exe.name);
            let _ = writeln!(
                m,
                "\n[[file]]\ntarget = {}\nsha256 = {}",
                q(&target),
                q(&hex(&sha256(&exe.image)))
            );
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests;
