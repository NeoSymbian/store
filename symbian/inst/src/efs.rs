// SPDX-License-Identifier: Apache-2.0
//! inst-core's [`inst_core::fs::Fs`] over the file server: NEOINST holds TCB and AllFiles (a ROM EXE), so it may write
//! `\sys\bin`, `\resource` and any `\private` folder.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use e32::fs::{self, File, mode};
use inst_core::{Error, Result};

const KERR_ALREADY_EXISTS: i32 = -11;
const KERR_NOT_FOUND: i32 = -1;
const KERR_PATH_NOT_FOUND: i32 = -12;

pub struct Efs(pub fs::Fs);

fn err(e: i32) -> Error {
    Error::Fs(e)
}

impl inst_core::fs::Fs for Efs {
    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let f = File::open(&self.0, path, mode::READ | mode::SHARE_READERS_ONLY).map_err(err)?;
        let size = usize::try_from(f.size().map_err(err)?).map_err(|_| Error::Corrupt)?;
        let mut data = vec![0u8; size];
        let mut at = 0;
        while at < size {
            let n = f.read_at64(at as u64, &mut data[at..]).map_err(err)?;
            if n == 0 {
                break;
            }
            at += n;
        }
        data.truncate(at);
        Ok(data)
    }

    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let f = File::create(&self.0, path, mode::WRITE | mode::SHARE_EXCLUSIVE).map_err(err)?;
        f.write(data).map_err(err)?;
        f.flush().map_err(err)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.0.rename(from, to).map_err(err)
    }

    fn delete(&mut self, path: &str) -> Result<()> {
        self.0.delete(path).map_err(err)
    }

    fn mkdir_all(&mut self, dir: &str) -> Result<()> {
        // `X:\a\b\`: make `X:\a\`, then `X:\a\b\`
        for (i, _) in dir.match_indices('\\').skip(1) {
            match self.0.mkdir(&dir[..=i]) {
                Ok(()) | Err(KERR_ALREADY_EXISTS) => {}
                Err(e) => return Err(err(e)),
            }
        }
        Ok(())
    }

    fn rmdir_all(&mut self, dir: &str) -> Result<()> {
        let entries = match self.0.read_dir(dir) {
            Ok(e) => e,
            Err(KERR_NOT_FOUND | KERR_PATH_NOT_FOUND) => return Ok(()),
            Err(e) => return Err(err(e)),
        };
        for e in entries {
            let mut p = String::from(dir);
            p.push_str(&e.name);
            if e.is_dir() {
                p.push('\\');
                self.rmdir_all(&p)?;
            } else {
                self.0.delete(&p).map_err(err)?;
            }
        }
        match self.0.rmdir(dir) {
            Ok(()) | Err(KERR_NOT_FOUND | KERR_PATH_NOT_FOUND) => Ok(()),
            Err(e) => Err(err(e)),
        }
    }

    fn exists(&mut self, path: &str) -> bool {
        self.0.entry(path).is_ok()
    }

    fn list_dir(&mut self, dir: &str) -> Result<Vec<String>> {
        let entries = self.0.read_dir(dir).map_err(err)?;
        Ok(entries
            .into_iter()
            .filter(|e| !e.is_dir())
            .map(|e| e.name)
            .collect())
    }
}
