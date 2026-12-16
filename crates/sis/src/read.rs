// SPDX-License-Identifier: Apache-2.0
//! The SIS field reader: typed fields (u32 type, 31- or 63-bit length, body, padding to 4) and arrays (Array field,
//! the element type once, then length + body per element). Every length is checked against the bytes left.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

// Field types (2010 sisfieldtypes.h TFieldType).
pub(crate) const STRING: u32 = 1;
pub(crate) const ARRAY: u32 = 2;
pub(crate) const COMPRESSED: u32 = 3;
pub(crate) const VERSION: u32 = 4;
pub(crate) const VERSION_RANGE: u32 = 5;
pub(crate) const DATE_TIME: u32 = 8;
pub(crate) const UID: u32 = 9;
pub(crate) const LANGUAGE: u32 = 11;
pub(crate) const CONTENTS: u32 = 12;
pub(crate) const CONTROLLER: u32 = 13;
pub(crate) const INFO: u32 = 14;
pub(crate) const SUPPORTED_LANGUAGES: u32 = 15;
pub(crate) const SUPPORTED_OPTIONS: u32 = 16;
pub(crate) const PREREQUISITES: u32 = 17;
pub(crate) const DEPENDENCY: u32 = 18;
pub(crate) const PROPERTIES: u32 = 19;
pub(crate) const PROPERTY: u32 = 20;
pub(crate) const CERTIFICATE_CHAIN: u32 = 22;
pub(crate) const LOGO: u32 = 23;
pub(crate) const FILE_DESCRIPTION: u32 = 24;
pub(crate) const HASH: u32 = 25;
pub(crate) const IF: u32 = 26;
pub(crate) const ELSE_IF: u32 = 27;
pub(crate) const INSTALL_BLOCK: u32 = 28;
pub(crate) const EXPRESSION: u32 = 29;
pub(crate) const DATA: u32 = 30;
pub(crate) const DATA_UNIT: u32 = 31;
pub(crate) const FILE_DATA: u32 = 32;
pub(crate) const SUPPORTED_OPTION: u32 = 33;
pub(crate) const SIGNATURE: u32 = 36;
pub(crate) const BLOB: u32 = 37;
pub(crate) const SIGNATURE_CERTIFICATE_CHAIN: u32 = 39;
pub(crate) const DATA_INDEX: u32 = 40;
pub(crate) const CAPABILITIES: u32 = 41;

const MALFORMED: Error = Error::Malformed("truncated or malformed field");

#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(MALFORMED);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn i32(&mut self) -> Result<i32, Error> {
        Ok(self.u32()? as i32)
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from(self.u32()?) | u64::from(self.u32()?) << 32)
    }

    /// A length-prefixed body; the padding after it is skipped (and may be missing at the very end).
    pub fn body(&mut self) -> Result<&'a [u8], Error> {
        let low = self.u32()?;
        let len = if low & 0x8000_0000 != 0 {
            u64::from(low & 0x7fff_ffff) | u64::from(self.u32()?) << 31
        } else {
            u64::from(low)
        };
        let len = usize::try_from(len).map_err(|_| MALFORMED)?;
        let body = self.bytes(len)?;
        let pad = (4 - len % 4) % 4;
        self.0 = &self.0[pad.min(self.0.len())..];
        Ok(body)
    }

    pub fn peek(&self) -> Option<u32> {
        let mut r = *self;
        r.u32().ok()
    }

    pub fn any(&mut self) -> Result<(u32, Reader<'a>), Error> {
        let kind = self.u32()?;
        Ok((kind, Reader(self.body()?)))
    }

    pub fn field(&mut self, kind: u32) -> Result<Reader<'a>, Error> {
        match self.any()? {
            (k, body) if k == kind => Ok(body),
            _ => Err(Error::Malformed("unexpected field type")),
        }
    }

    pub fn opt(&mut self, kind: u32) -> Result<Option<Reader<'a>>, Error> {
        if self.peek() == Some(kind) {
            self.field(kind).map(Some)
        } else {
            Ok(None)
        }
    }

    /// An Array field of `kind` elements: `visit` gets each element's body.
    pub fn array(
        &mut self,
        kind: u32,
        mut visit: impl FnMut(Reader<'a>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut array = self.field(ARRAY)?;
        if array.u32()? != kind {
            return Err(Error::Malformed("unexpected array element type"));
        }
        while !array.is_empty() {
            visit(Reader(array.body()?))?;
        }
        Ok(())
    }

    /// A String field: UTF-16LE (unpaired surrogates become U+FFFD).
    pub fn string(&mut self) -> Result<String, Error> {
        utf16(self.field(STRING)?.0)
    }

    /// An Array of String fields.
    pub fn strings(&mut self) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        self.array(STRING, |s| {
            out.push(utf16(s.0)?);
            Ok(())
        })?;
        Ok(out)
    }
}

fn utf16(raw: &[u8]) -> Result<String, Error> {
    let (units, rest) = raw.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(Error::Malformed("odd-length string"));
    }
    let units = units.iter().map(|c| u16::from_le_bytes(*c));
    Ok(char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

/// A Compressed field's body: algorithm u32 (0 stored, 1 zlib), uncompressed length u64, then the bytes. Fails if
/// the result is longer than `max` or not exactly the declared length.
pub(crate) fn uncompress(body: &[u8], max: u64) -> Result<Cow<'_, [u8]>, Error> {
    let mut r = Reader(body);
    let algorithm = r.u32()?;
    let size = r.u64()?;
    if size > max {
        return Err(Error::Limit("uncompressed field too large"));
    }
    let size = size as usize; // <= max, which fits usize
    let plain = match algorithm {
        0 => Cow::Borrowed(r.0),
        // The limit stops a zip bomb at the declared size; a longer stream is an error.
        1 => Cow::Owned(
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(r.0, size)
                .map_err(|_| Error::Malformed("bad zlib stream or longer than declared"))?,
        ),
        _ => return Err(Error::Unsupported("compression algorithm")),
    };
    if plain.len() != size {
        return Err(Error::Malformed(
            "uncompressed length does not match its header",
        ));
    }
    Ok(plain)
}
