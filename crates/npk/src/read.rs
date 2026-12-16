// SPDX-License-Identifier: Apache-2.0
//! Reading an `.npk` on the phone (NEOINST, no_std): the zip, the developer's signature and the manifest.
//! [`read`] returns the files only when `META/SIGNATURE` verifies over all of them (store.md "Packing and signing").

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Error, MANIFEST, Result, SIGNATURE, sha256, signed_message, verify};

/// The most an `.npk` may unpack to (the store takes 64 MB packages; a zip bomb stops here).
pub const MAX_UNPACKED: usize = 256 << 20;

/// One `[[exe]]` of the manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExeDecl {
    pub file: String,
    pub uid3: u32,
    pub sid: Option<u32>,
    pub vid: u32,
    pub caps: Vec<String>,
}

/// One `[[file]]`: an entry of the zip and where it goes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileDecl {
    pub src: String,
    pub target: String,
    pub sha256: String,
    /// `install` (default) or `null` (a file the app makes, deleted on uninstall).
    pub op: String,
}

/// The manifest, as npk-pack writes it (`Package::manifest`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub key: String,
    pub uid: u32,
    pub vendor: String,
    pub version: String,
    pub code: u64,
    pub abi: String,
    pub install: String,
    pub shutdown_apps: bool,
    /// `[text.en]`.
    pub name: String,
    pub caption: String,
    pub protocol: Option<String>,
    /// `[requires] packages`: (uid, code).
    pub requires: Vec<(u32, u64)>,
    pub exes: Vec<ExeDecl>,
    /// `[app] exe`, with `resident` and `hidden`.
    pub app: Option<String>,
    pub resident: bool,
    pub hidden: bool,
    pub files: Vec<FileDecl>,
}

/// A verified `.npk`.
#[derive(Clone, Debug)]
pub struct Npk {
    pub manifest: Manifest,
    /// The developer key that signed it (`META/SIGNATURE`'s first 32 bytes).
    pub signer: [u8; 32],
    /// Every entry but `manifest.toml` and `META/*`, unpacked.
    pub entries: Vec<(String, Vec<u8>)>,
}

impl Npk {
    /// The data of a `[[file]] src`.
    pub fn entry(&self, name: &str) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d.as_slice())
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

const BAD: Error = Error::Invalid("not a valid .npk (zip)");

/// The zip's entries in central-directory order, unpacked (stored or deflate only; no zip64, no encryption).
fn unzip(zip: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let eocd = (0..zip.len().saturating_sub(21))
        .rev()
        .take(0xFFFF + 22)
        .find(|&i| u32_at(zip, i) == Some(0x0605_4b50))
        .ok_or(BAD)?;
    let count = u16_at(zip, eocd + 10).ok_or(BAD)?;
    let mut at = u32_at(zip, eocd + 16).ok_or(BAD)? as usize;
    let mut out: Vec<(String, Vec<u8>)> = Vec::with_capacity(count);
    let mut total = 0usize;
    for _ in 0..count {
        if u32_at(zip, at) != Some(0x0201_4b50) {
            return Err(BAD);
        }
        let flags = u16_at(zip, at + 8).ok_or(BAD)?;
        let method = u16_at(zip, at + 10).ok_or(BAD)?;
        let packed = u32_at(zip, at + 20).ok_or(BAD)? as usize;
        let size = u32_at(zip, at + 24).ok_or(BAD)? as usize;
        let (n, e, c) = (
            u16_at(zip, at + 28).ok_or(BAD)?,
            u16_at(zip, at + 30).ok_or(BAD)?,
            u16_at(zip, at + 32).ok_or(BAD)?,
        );
        let local = u32_at(zip, at + 42).ok_or(BAD)? as usize;
        let name = core::str::from_utf8(zip.get(at + 46..at + 46 + n).ok_or(BAD)?)
            .map_err(|_| BAD)?
            .to_string();
        at += 46 + n + e + c;
        if flags & 1 != 0 || packed == 0xFFFF_FFFF || size == 0xFFFF_FFFF || name.ends_with('/') {
            return Err(BAD);
        }
        total = total
            .checked_add(size)
            .filter(|t| *t <= MAX_UNPACKED)
            .ok_or(Error::Invalid(".npk unpacks too big"))?;
        if u32_at(zip, local) != Some(0x0403_4b50) {
            return Err(BAD);
        }
        let start = local
            + 30
            + u16_at(zip, local + 26).ok_or(BAD)?
            + u16_at(zip, local + 28).ok_or(BAD)?;
        let raw = zip
            .get(start..start.checked_add(packed).ok_or(BAD)?)
            .ok_or(BAD)?;
        let data = match method {
            0 if packed == size => raw.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(raw, size).map_err(|_| BAD)?,
            _ => return Err(Error::Invalid(".npk entries must be stored or deflated")),
        };
        if data.len() != size || out.iter().any(|(m, _)| *m == name) {
            return Err(BAD);
        }
        out.push((name, data));
    }
    Ok(out)
}

/// Unzips `zip`, checks `META/SIGNATURE` over the manifest and every entry, and parses the manifest. The caller
/// still checks the developer key ([`Npk::signer`]), the store's approval and the install rules.
pub fn read(zip: &[u8]) -> Result<Npk> {
    let mut entries = unzip(zip)?;
    if entries.first().map(|(n, _)| n.as_str()) != Some(MANIFEST) {
        return Err(Error::Invalid("manifest.toml must be the first entry"));
    }
    let manifest = entries.remove(0).1;
    let sig_at = entries
        .iter()
        .position(|(n, _)| n == SIGNATURE)
        .ok_or(Error::Invalid("no META/SIGNATURE"))?;
    let sig = entries.remove(sig_at).1;
    entries.retain(|(n, _)| !n.starts_with("META/"));
    let digests: Vec<(String, [u8; 32])> = entries
        .iter()
        .map(|(n, d)| (n.clone(), sha256(d)))
        .collect();
    if sig.len() != 96 || !verify(&sig, &signed_message(&manifest, &digests)) {
        return Err(Error::Invalid("META/SIGNATURE does not verify"));
    }
    let text = core::str::from_utf8(&manifest)
        .map_err(|_| Error::Invalid("manifest.toml is not UTF-8"))?;
    let manifest = parse_manifest(text)?;
    for f in &manifest.files {
        let data = entries.iter().find(|(n, _)| *n == f.src).map(|(_, d)| d);
        if f.op != "null"
            && data.is_none_or(|d| crate::hex(&sha256(d)) != f.sha256.to_ascii_lowercase())
        {
            return Err(Error::Invalid(
                "a [[file]] is missing or its sha256 differs",
            ));
        }
    }
    let mut signer = [0; 32];
    signer.copy_from_slice(&sig[..32]);
    Ok(Npk {
        manifest,
        signer,
        entries,
    })
}

/// A TOML value of the manifest's subset.
#[derive(Debug, PartialEq)]
enum Value {
    Str(String),
    Int(u64),
    Bool(bool),
    Strs(Vec<String>),
    /// `[{ uid = …, code = … }, …]`
    Tables(Vec<Vec<(String, Value)>>),
}

const MBAD: Error = Error::Invalid("manifest.toml: not the format npk-pack writes");

/// Parses a basic string at the start of `s`; returns it and the rest.
fn string(s: &str) -> Result<(String, &str)> {
    let mut chars = s.strip_prefix('"').ok_or(MBAD)?.char_indices();
    let mut out = String::new();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 2..])),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let hex: String = (0..4)
                        .filter_map(|_| chars.next().map(|(_, c)| c))
                        .collect();
                    out.push(
                        u32::from_str_radix(&hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or(MBAD)?,
                    );
                }
                _ => return Err(MBAD),
            },
            c => out.push(c),
        }
    }
    Err(MBAD)
}

fn scalar(s: &str) -> Result<(Value, &str)> {
    let s = s.trim_start();
    if s.starts_with('"') {
        let (v, rest) = string(s)?;
        return Ok((Value::Str(v), rest));
    }
    let end = s.find([',', '}', ']', ' ']).unwrap_or(s.len());
    let (word, rest) = s.split_at(end);
    let v = match word {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        w => Value::Int(
            match w.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(&h.replace('_', ""), 16),
                None => w.replace('_', "").parse(),
            }
            .map_err(|_| MBAD)?,
        ),
    };
    Ok((v, rest))
}

fn value(s: &str) -> Result<Value> {
    let s = s.trim();
    let Some(mut rest) = s.strip_prefix('[') else {
        let (v, rest) = scalar(s)?;
        return if rest.trim().is_empty() {
            Ok(v)
        } else {
            Err(MBAD)
        };
    };
    let (mut strs, mut tables) = (Vec::new(), Vec::new());
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix(']') {
            if !r.trim().is_empty() || (!strs.is_empty() && !tables.is_empty()) {
                return Err(MBAD);
            }
            return Ok(if tables.is_empty() {
                Value::Strs(strs)
            } else {
                Value::Tables(tables)
            });
        }
        if let Some(r) = rest.strip_prefix('{') {
            let mut table = Vec::new();
            rest = r;
            loop {
                rest = rest.trim_start();
                if let Some(r) = rest.strip_prefix('}') {
                    rest = r;
                    break;
                }
                let (k, r) = rest.split_once('=').ok_or(MBAD)?;
                let (v, r) = scalar(r)?;
                table.push((k.trim().to_string(), v));
                rest = r.trim_start().strip_prefix(',').unwrap_or(r);
            }
            tables.push(table);
        } else {
            let (v, r) = scalar(rest)?;
            let Value::Str(v) = v else { return Err(MBAD) };
            strs.push(v);
            rest = r;
        }
        rest = rest.trim_start();
        rest = rest.strip_prefix(',').unwrap_or(rest);
    }
}

fn str_of(v: Value) -> Result<String> {
    match v {
        Value::Str(s) => Ok(s),
        _ => Err(MBAD),
    }
}

fn int_of(v: Value) -> Result<u64> {
    match v {
        Value::Int(n) => Ok(n),
        _ => Err(MBAD),
    }
}

fn u32_of(v: Value) -> Result<u32> {
    u32::try_from(int_of(v)?).map_err(|_| MBAD)
}

fn bool_of(v: Value) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => Err(MBAD),
    }
}

/// Parses the manifest subset npk-pack writes: `[package]`, `[text.en]`, `[requires]`, `[app]`, `[[exe]]`,
/// `[[file]]`; one `key = value` per line.
// shortcut: npk-pack's layout only (no multi-line values, no dotted keys); a third party's .npk (ST5) may need a fuller
// TOML reader
pub fn parse_manifest(text: &str) -> Result<Manifest> {
    let mut m = Manifest {
        install: "new".into(),
        ..Default::default()
    };
    let mut section = String::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
            match name {
                "exe" => m.exes.push(ExeDecl::default()),
                "file" => m.files.push(FileDecl {
                    op: "install".into(),
                    ..Default::default()
                }),
                _ => return Err(MBAD),
            }
            section = name.to_string();
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.to_string();
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(MBAD)?;
        let (k, v) = (k.trim(), value(v)?);
        match (section.as_str(), k) {
            ("", "format") => {
                if v != Value::Int(1) {
                    return Err(Error::Invalid("unknown manifest format"));
                }
            }
            ("package", "key") => m.key = str_of(v)?,
            ("package", "uid") => m.uid = u32_of(v)?,
            ("package", "vendor") => m.vendor = str_of(v)?,
            ("package", "version") => m.version = str_of(v)?,
            ("package", "code") => m.code = int_of(v)?,
            ("package", "abi") => m.abi = str_of(v)?,
            ("package", "install") => m.install = str_of(v)?,
            ("package", "shutdown_apps") => m.shutdown_apps = bool_of(v)?,
            ("text.en", "name") => m.name = str_of(v)?,
            ("text.en", "caption") => m.caption = str_of(v)?,
            ("requires", "protocol") => m.protocol = Some(str_of(v)?),
            ("requires", "packages") => {
                let Value::Tables(tables) = v else {
                    return Err(MBAD);
                };
                for t in tables {
                    let (mut uid, mut code) = (None, None);
                    for (k, v) in t {
                        match k.as_str() {
                            "uid" => uid = Some(u32_of(v)?),
                            "code" => code = Some(int_of(v)?),
                            _ => {}
                        }
                    }
                    m.requires.push((uid.ok_or(MBAD)?, code.ok_or(MBAD)?));
                }
            }
            ("app", "exe") => m.app = Some(str_of(v)?),
            ("app", "resident") => m.resident = bool_of(v)?,
            ("app", "hidden") => m.hidden = bool_of(v)?,
            ("exe", k) => {
                let e = m.exes.last_mut().ok_or(MBAD)?;
                match k {
                    "file" => e.file = str_of(v)?,
                    "uid3" => e.uid3 = u32_of(v)?,
                    "sid" => e.sid = Some(u32_of(v)?),
                    "vid" => e.vid = u32_of(v)?,
                    "caps" => {
                        let Value::Strs(c) = v else { return Err(MBAD) };
                        e.caps = c;
                    }
                    _ => {}
                }
            }
            ("file", k) => {
                let f = m.files.last_mut().ok_or(MBAD)?;
                match k {
                    "src" => f.src = str_of(v)?,
                    "target" => f.target = str_of(v)?,
                    "sha256" => f.sha256 = str_of(v)?,
                    "op" => f.op = str_of(v)?,
                    _ => {}
                }
            }
            _ => {} // fields NEOINST doesn't use (group, launcher, other languages, devices)
        }
    }
    if m.key.is_empty() || m.uid == 0 || m.code == 0 || m.version.is_empty() || m.name.is_empty() {
        return Err(Error::Invalid(
            "manifest.toml lacks [package] key, uid, version, code or [text.en] name",
        ));
    }
    Ok(m)
}
