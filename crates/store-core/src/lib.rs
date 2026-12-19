// SPDX-License-Identifier: Apache-2.0
//! NEOSTORE's model (docs apps/store.md ST7, NS17), no_std + alloc and tested on the host: the API's JSON
//! ([`model`]), the offline index cache ([`cache`]), search, filters and Updates ([`catalog`]), the install flow
//! that every install goes through, from the store or from Files ([`flow`]), the app's settings ([`settings`]), and
//! ratings with the device key (ST8, [`rating`]) and reports on apps (ST21, [`report`]).
#![no_std]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub mod cache;
pub mod catalog;
pub mod flow;
pub mod json;
pub mod model;
pub mod rating;
pub mod report;
pub mod settings;
pub mod text;

pub use model::{Category, Compat, Detail, Featured, Platform, Release, Summary};

/// NEOSTORE's UID (and SID): its private folder is `C:\private\e0009001\`.
pub const UID: u32 = 0xE000_9001;
/// The store's origin; STOREGET fetches only under it (storeget-ipc `ORIGIN`).
pub const ORIGIN: &str = "https://store.neosymbian.org/";

/// How other apps open NEOSTORE (ST7 contracts, NS17).
///
/// shortcut: these mirror neoui-proto `open::store`, which lands in neoui on another lane; use neoui-proto's once the
/// pin has them.
pub mod open {
    pub const KEY: &str = "store";
    /// Install a package: the arg is its path (`by_path`; NEOINST reads it with AllFiles).
    pub const INSTALL: u16 = 1;
    /// An app's page: the arg is a store id (`neodebug`) or `uid:<8 hex>`.
    pub const APP: u16 = 2;
    /// Installed apps.
    pub const LIBRARY: u16 = 3;
}

/// What an `APP` page's arg names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppRef {
    Id(String),
    Uid(u32),
}

impl AppRef {
    pub fn parse(arg: &str) -> Option<Self> {
        let arg = arg.trim();
        match arg.strip_prefix("uid:") {
            Some(h) if h.len() == 8 => u32::from_str_radix(h, 16).ok().map(AppRef::Uid),
            Some(_) => None,
            None if !arg.is_empty()
                && arg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') =>
            {
                Some(AppRef::Id(arg.into()))
            }
            None => None,
        }
    }
}

/// Standard base64 (with padding, as Go writes it) to bytes; `None` on anything else.
pub fn base64(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let s = s.trim().as_bytes();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for (n, q) in s.chunks(4).enumerate() {
        let last = n == s.len() / 4 - 1;
        let pad = q.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut acc = 0;
        for &c in &q[..4 - pad] {
            acc = acc << 6 | val(c)?;
        }
        acc <<= 6 * pad as u32;
        let b = acc.to_be_bytes();
        out.extend_from_slice(&b[1..4 - pad]);
    }
    Some(out)
}

/// Compares two version strings (`1.2.0`, `1.58`, `1.2.0-beta`): number by number, a missing part is 0, and a
/// pre-release (`-…`) is older than the same version without it.
pub fn version_cmp(a: &str, b: &str) -> core::cmp::Ordering {
    fn split(v: &str) -> (Vec<u64>, bool) {
        let (main, pre) = match v.split_once('-') {
            Some((m, _)) => (m, true),
            None => (v, false),
        };
        let nums = main
            .split('.')
            .map(|p| {
                p.bytes().take_while(u8::is_ascii_digit).fold(0u64, |n, d| {
                    n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
                })
            })
            .collect();
        (nums, pre)
    }
    let ((na, pa), (nb, pb)) = (split(a.trim()), split(b.trim()));
    let len = na.len().max(nb.len());
    let get = |v: &Vec<u64>, i| v.get(i).copied().unwrap_or(0);
    (0..len)
        .map(|i| get(&na, i).cmp(&get(&nb, i)))
        .find(|o| o.is_ne())
        .unwrap_or_else(|| pb.cmp(&pa))
}

/// Lower-case hex of bytes.
pub fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Is `s` a sha256 in lower-case hex (as the API writes them)?
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cmp::Ordering::*;

    #[test]
    fn app_refs() {
        assert_eq!(
            AppRef::parse("neodebug"),
            Some(AppRef::Id("neodebug".into()))
        );
        assert_eq!(
            AppRef::parse("uid:e0008a68"),
            Some(AppRef::Uid(0xE000_8A68))
        );
        assert_eq!(AppRef::parse("uid:12"), None);
        assert_eq!(AppRef::parse("../x"), None);
        assert_eq!(AppRef::parse(""), None);
    }

    #[test]
    fn base64_decodes() {
        assert_eq!(base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64("aGk=").unwrap(), b"hi");
        assert_eq!(base64("YWJj").unwrap(), b"abc");
        assert!(base64("aGk").is_none());
        assert!(base64("a=Gk").is_none());
        assert!(base64("aG!k").is_none());
        assert_eq!(base64("").unwrap(), b"");
    }

    #[test]
    fn versions() {
        assert_eq!(version_cmp("1.64.0", "1.58"), Greater);
        assert_eq!(version_cmp("1.2", "1.2.0"), Equal);
        assert_eq!(version_cmp("1.2.0-beta", "1.2.0"), Less);
        assert_eq!(version_cmp("0.9.2", "1.0.0"), Less);
        assert_eq!(version_cmp("1.10", "1.9"), Greater);
    }
}
