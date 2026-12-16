// SPDX-License-Identifier: Apache-2.0
//! The file operations NEOINST needs. Paths are full Symbian paths (`C:\sys\bin\x.exe`), case-insensitive; a directory
//! path ends with `\`. NEOINST implements this over e32's file server; [`MemFs`] is the tests' one.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Error, Result};

const NOT_FOUND: Error = Error::Fs(-1); // KErrNotFound
const EXISTS: Error = Error::Fs(-11); // KErrAlreadyExists
const PATH_NOT_FOUND: Error = Error::Fs(-12); // KErrPathNotFound
const NOT_READY: Error = Error::Fs(-18); // KErrNotReady: the injected power cut

pub trait Fs {
    fn read(&mut self, path: &str) -> Result<Vec<u8>>;
    /// Creates a file; fails if it exists or its folder doesn't. A power cut may leave part of it.
    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<()>;
    /// Renames a file on the same drive; fails if `to` exists. Atomic.
    fn rename(&mut self, from: &str, to: &str) -> Result<()>;
    fn delete(&mut self, path: &str) -> Result<()>;
    fn mkdir_all(&mut self, dir: &str) -> Result<()>;
    /// Deletes a folder and everything in it; Ok if it doesn't exist.
    fn rmdir_all(&mut self, dir: &str) -> Result<()>;
    fn exists(&mut self, path: &str) -> bool;
    /// The names of the files in a folder.
    fn list_dir(&mut self, dir: &str) -> Result<Vec<String>>;
}

/// An in-memory [`Fs`] with drives C:, E: and Z: that can cut the power: with `fail_at = Some(n)` the n-th change
/// (0-based) fails, a `write_new` leaving half its data, and every operation after it fails until `fail_at` is
/// cleared.
#[derive(Clone, Debug, Default)]
pub struct MemFs {
    pub files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    pub fail_at: Option<usize>,
    /// Changes made so far.
    pub ops: usize,
}

fn key(p: &str) -> String {
    p.to_ascii_lowercase()
}

fn parent(p: &str) -> &str {
    &p[..p.rfind('\\').map_or(0, |i| i + 1)]
}

impl MemFs {
    pub fn new() -> Self {
        let dirs = ["c:\\", "e:\\", "z:\\"]
            .iter()
            .map(|d| d.to_string())
            .collect();
        MemFs {
            dirs,
            ..Default::default()
        }
    }

    fn dead(&self) -> bool {
        self.fail_at.is_some_and(|f| self.ops > f)
    }

    /// Counts a change; Err if the power is cut at it or before.
    fn change(&mut self) -> Result<()> {
        if self.dead() {
            return Err(NOT_READY);
        }
        self.ops += 1;
        if self.dead() { Err(NOT_READY) } else { Ok(()) }
    }

    /// Writes a file, making its folders (test setup).
    pub fn put(&mut self, path: &str, data: &[u8]) {
        let p = key(path);
        self.mkdirs(parent(&p));
        self.files.insert(p, data.to_vec());
    }

    fn mkdirs(&mut self, mut d: &str) {
        while !d.is_empty() {
            self.dirs.insert(d.to_string());
            d = parent(&d[..d.len() - 1]);
        }
    }
}

impl Fs for MemFs {
    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        if self.dead() {
            return Err(NOT_READY);
        }
        self.files.get(&key(path)).cloned().ok_or(NOT_FOUND)
    }

    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let p = key(path);
        if self.dead() {
            return Err(NOT_READY);
        }
        if self.files.contains_key(&p) {
            return Err(EXISTS);
        }
        if !self.dirs.contains(parent(&p)) {
            return Err(PATH_NOT_FOUND);
        }
        let r = self.change();
        let n = if r.is_ok() {
            data.len()
        } else {
            data.len() / 2
        };
        self.files.insert(p, data[..n].to_vec());
        r
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (f, t) = (key(from), key(to));
        if self.dead() {
            return Err(NOT_READY);
        }
        if self.files.contains_key(&t) {
            return Err(EXISTS);
        }
        if !self.files.contains_key(&f) {
            return Err(NOT_FOUND);
        }
        assert_eq!(
            f.as_bytes()[0],
            t.as_bytes()[0],
            "rename across drives: {from} -> {to}"
        );
        if !self.dirs.contains(parent(&t)) {
            return Err(PATH_NOT_FOUND);
        }
        self.change()?;
        let d = self.files.remove(&f).unwrap();
        self.files.insert(t, d);
        Ok(())
    }

    fn delete(&mut self, path: &str) -> Result<()> {
        let p = key(path);
        if self.dead() {
            return Err(NOT_READY);
        }
        if !self.files.contains_key(&p) {
            return Err(NOT_FOUND);
        }
        self.change()?;
        self.files.remove(&p);
        Ok(())
    }

    fn mkdir_all(&mut self, dir: &str) -> Result<()> {
        let d = key(dir);
        if self.dead() {
            return Err(NOT_READY);
        }
        if !self.dirs.contains(&d) {
            self.change()?;
            self.mkdirs(&d);
        }
        Ok(())
    }

    fn rmdir_all(&mut self, dir: &str) -> Result<()> {
        let d = key(dir);
        if self.dead() {
            return Err(NOT_READY);
        }
        if self.dirs.contains(&d) {
            self.change()?;
            self.files.retain(|p, _| !p.starts_with(&d));
            self.dirs.retain(|p| !p.starts_with(&d));
        }
        Ok(())
    }

    fn exists(&mut self, path: &str) -> bool {
        self.files.contains_key(&key(path))
    }

    fn list_dir(&mut self, dir: &str) -> Result<Vec<String>> {
        let d = key(dir);
        if self.dead() {
            return Err(NOT_READY);
        }
        if !self.dirs.contains(&d) {
            return Err(PATH_NOT_FOUND);
        }
        let names = self
            .files
            .keys()
            .filter_map(|p| p.strip_prefix(d.as_str()).filter(|n| !n.contains('\\')));
        Ok(names.map(String::from).collect())
    }
}
