// SPDX-License-Identifier: Apache-2.0
//! The 2010 SIS registry's replies (docs apps/store.md ST9, NS21), as SISREG sends them to the 2010
//! `sisregistryclient.dll`: estor streams (little-endian integers, `TCardinality` lengths, 16-bit text in the Standard
//! Unicode Compression Scheme), the shapes appinstall's `arrayutils.inl` and `CSisRegistryPackage` read.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Kind, Record};

/// Writes what an estor `RWriteStream` would.
#[derive(Default)]
pub struct Stream(pub Vec<u8>);

impl Stream {
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// `TCardinality::ExternalizeL`: 1, 2 or 4 bytes.
    fn cardinality(&mut self, n: usize) {
        if n <= 0x7f {
            self.0.push((n << 1) as u8);
        } else if n <= 0x3fff {
            self.0
                .extend_from_slice(&(((n << 2) + 1) as u16).to_le_bytes());
        } else {
            self.0
                .extend_from_slice(&(((n << 3) + 3) as u32).to_le_bytes());
        }
    }

    /// `operator<<(RWriteStream&, const TDesC16&)`: the length in UTF-16 units (a 16-bit `TDesHeader`), then the text
    /// compressed with SCSU. Only the scheme's single-byte mode in its default windows: the bytes that decode as
    /// themselves, and SQU + the UTF-16 unit for everything else (`TUnicodeExpander::HandleSByteL` reads both).
    pub fn des16(&mut self, s: &str) -> &mut Self {
        let units: Vec<u16> = s.encode_utf16().collect();
        self.cardinality(units.len() << 1);
        for u in units {
            match u {
                0 | 9 | 10 | 13 | 0x20..=0x7f => self.0.push(u as u8),
                _ => {
                    self.0.push(0x0e); // SQU
                    self.0.extend_from_slice(&u.to_be_bytes());
                }
            }
        }
        self
    }
}

/// The packages the registry lists: NEOINST's SIS records (`.npk` packages are not SIS packages).
pub fn sis(records: Vec<Record>) -> Vec<Record> {
    records
        .into_iter()
        .filter(|r| r.kind == Kind::Sis)
        .collect()
}

/// `CSisRegistryPackage::ExternalizeL`: UID, name, vendor, index (0: the base package, never an augmentation here).
pub fn package(s: &mut Stream, r: &Record) {
    s.i32(r.uid as i32).des16(&r.name).des16(&r.vendor).i32(0);
}

/// `ExternalizePointerArrayL` of packages (`InstalledPackages`, `RemovablePackages`).
pub fn packages<'a>(records: impl ExactSizeIterator<Item = &'a Record>) -> Vec<u8> {
    let mut s = Stream::default();
    s.i32(records.len() as i32);
    for r in records {
        package(&mut s, r);
    }
    s.0
}

/// `ExternalizeArrayL` of UIDs (`InstalledUids` in unsigned order, as the 2010 server sorts them; `Sids`).
pub fn uids(mut v: Vec<u32>, sort: bool) -> Vec<u8> {
    if sort {
        v.sort_unstable();
        v.dedup();
    }
    let mut s = Stream::default();
    s.i32(v.len() as i32);
    for u in v {
        s.i32(u as i32);
    }
    s.0
}

/// The files `RSisRegistryEntry::FilesL` lists: the package's own, without SWI's `\sys\hash` entries.
pub fn files(r: &Record) -> Vec<&str> {
    r.files
        .iter()
        .map(|(p, _)| p.as_str())
        .filter(|p| {
            !p.get(1..)
                .is_some_and(|p| p.to_ascii_lowercase().starts_with(":\\sys\\hash\\"))
        })
        .collect()
}

/// One `EGetFiles` reply: `ExternalizePointerArrayL` of the files from `from` on that fit in `max` bytes (at least
/// one, so the client's loop always moves), and where the next reply starts.
pub fn files_page(files: &[&str], from: usize, max: usize) -> (Vec<u8>, usize) {
    let mut body = Stream::default();
    let mut next = from;
    for f in &files[from.min(files.len())..] {
        let at = body.0.len();
        body.des16(f);
        if 4 + body.0.len() > max && next > from {
            body.0.truncate(at);
            break;
        }
        next += 1;
    }
    let mut s = Stream::default();
    s.i32((next - from) as i32);
    s.0.extend_from_slice(&body.0);
    (s.0, next)
}

/// `TVersion` as `TPckg` copies it: `TInt8` major, `TInt8` minor, `TInt16` build.
pub fn version(r: &Record) -> [u8; 4] {
    let (major, minor, build) = r.version;
    let b = (build as u16).to_le_bytes();
    [major as u8, minor as u8, b[0], b[1]]
}

/// `InstalledDrivesL`: bit n for drive n (A: = 0) holding one of the package's files.
pub fn drives(r: &Record) -> u32 {
    r.files
        .iter()
        .fold(0, |m, (p, _)| match p.as_bytes().first() {
            Some(d) if d.is_ascii_alphabetic() => m | 1 << (d.to_ascii_uppercase() - b'A'),
            _ => m,
        })
}

/// `Open(session, name, vendor)`: the package with this name and vendor (the 2010 server compares them exactly).
pub fn by_names<'a>(records: &'a [Record], name: &str, vendor: &str) -> Option<&'a Record> {
    records
        .iter()
        .find(|r| r.name == name && r.vendor == vendor)
}

/// UTF-16 from a client descriptor, as a `String` (unpaired surrogates become U+FFFD).
pub fn text(units: &[u16]) -> String {
    char::decode_utf16(units.iter().copied())
        .map(|c| c.unwrap_or('\u{fffd}'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::record;
    use alloc::vec;

    #[test]
    fn des16_is_estor_scsu() {
        let mut s = Stream::default();
        s.des16("X-plore");
        assert_eq!(s.0, b"\x1cX-plore"); // 7 units: header 14, cardinality byte 28
        let mut s = Stream::default();
        s.des16("Ա\u{1}"); // Armenian capital Ayb, a control character
        assert_eq!(s.0, [8, 0x0e, 0x05, 0x31, 0x0e, 0x00, 0x01]);
        // 2-byte cardinality from 128 units
        let mut s = Stream::default();
        s.des16(&"a".repeat(200));
        assert_eq!(&s.0[..2], &((400u16 << 2) + 1).to_le_bytes());
        assert_eq!(s.0.len(), 202);
    }

    #[test]
    fn package_layout() {
        let mut r = record();
        r.name = "Xplore".into();
        r.vendor = "LCG".into();
        let b = packages([r].iter());
        let mut want = vec![1, 0, 0, 0, 0x01, 0x00, 0x00, 0xe1, 24];
        want.extend_from_slice(b"Xplore");
        want.push(12);
        want.extend_from_slice(b"LCG");
        want.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(b, want);
    }

    #[test]
    fn uids_sorted_unsigned() {
        assert_eq!(
            uids(vec![0xE000_0001, 0x2000_0000, 0xE000_0001], true),
            [2, 0, 0, 0, 0, 0, 0, 0x20, 1, 0, 0, 0xe0]
        );
    }

    #[test]
    fn files_skip_hashes_and_page() {
        let mut r = record();
        r.files = vec![
            ("E:\\sys\\bin\\x.exe".into(), [0; 20]),
            ("C:\\sys\\hash\\x.exe".into(), [0; 20]),
            ("E:\\resource\\apps\\x.rsc".into(), [0; 20]),
        ];
        let f = files(&r);
        assert_eq!(f, ["E:\\sys\\bin\\x.exe", "E:\\resource\\apps\\x.rsc"]);
        assert_eq!(drives(&r), 1 << 2 | 1 << 4);
        let (all, next) = files_page(&f, 0, 2048);
        assert_eq!((all[0], next), (2, 2));
        // a page that holds one file, then the rest
        let (one, next) = files_page(&f, 0, 4 + 1 + 16);
        assert_eq!((one[0], one.len(), next), (1, 4 + 1 + 16, 1));
        let (rest, next) = files_page(&f, next, 4 + 1 + 16);
        assert_eq!((rest[0], next), (1, 2));
        // never an empty page while files are left
        assert_eq!(files_page(&f, 0, 4).1, 1);
    }

    #[test]
    fn version_and_names() {
        let mut r = record();
        r.version = (2, 15, 300);
        assert_eq!(version(&r), [2, 15, 44, 1]);
        let rs = [r.clone()];
        assert!(by_names(&rs, &r.name, &r.vendor).is_some());
        assert!(by_names(&rs, &r.name, "Other").is_none());
        assert_eq!(text(&"Ա-x".encode_utf16().collect::<Vec<_>>()), "Ա-x");
    }
}
