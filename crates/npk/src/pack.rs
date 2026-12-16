// SPDX-License-Identifier: Apache-2.0
//! Writing an `.npk`: `manifest.toml` first and stored, the files deflated, `META/SIGNATURE` last and stored, every
//! timestamp fixed, so the same build gives the same bytes.

use crate::{ICON, MANIFEST, Package, Result, SIGNATURE, sha256, sign, signed_message};
use alloc::string::String;
use alloc::vec::Vec;
use std::io::{Cursor, Write};
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

fn zip_error(_: impl core::fmt::Debug) -> crate::Error {
    crate::Error::Invalid("the zip writer failed")
}

impl Package {
    /// The signed `.npk`, for the developer key made from `seed`.
    pub fn pack(&self, seed: &[u8; 32]) -> Result<Vec<u8>> {
        let manifest = self.manifest()?;
        let mut entries: Vec<(String, [u8; 32])> = self
            .exes
            .iter()
            .map(|e| (Self::entry(e), sha256(&e.image)))
            .collect();
        if let Some(icon) = &self.icon {
            entries.push((ICON.into(), sha256(icon)));
        }
        let signature = sign(seed, &signed_message(manifest.as_bytes(), &entries));

        let fixed = zip::DateTime::default();
        let stored = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .last_modified_time(fixed);
        let deflated = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(fixed);
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(MANIFEST, stored).map_err(zip_error)?;
        zip.write_all(manifest.as_bytes()).map_err(zip_error)?;
        for exe in &self.exes {
            zip.start_file(Self::entry(exe), deflated)
                .map_err(zip_error)?;
            zip.write_all(&exe.image).map_err(zip_error)?;
        }
        if let Some(icon) = &self.icon {
            zip.start_file(ICON, stored).map_err(zip_error)?; // a PNG is already compressed
            zip.write_all(icon).map_err(zip_error)?;
        }
        zip.start_file(SIGNATURE, stored).map_err(zip_error)?;
        zip.write_all(&signature).map_err(zip_error)?;
        Ok(zip.finish().map_err(zip_error)?.into_inner())
    }
}
