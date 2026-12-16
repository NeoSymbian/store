// SPDX-License-Identifier: Apache-2.0
//! An `.npk` as a [`Source`] (NS18 system packages; ST5's third-party `.npk`s will reuse it): [`npk::read::read`]
//! has verified the zip and the developer's signature; this maps the manifest to [`Meta`] and [`Item`]s.

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::{Error, Install, Item, Kind, Meta, Op, Result, Source, SystemUpdate};

/// The system developer's keys (NS18): an `.npk` signed by one of these may update a system app the ROM has
/// (`plan_system`). The current key and a slot for rotation, like [`crate::approval::STORE_KEYS`].
// The key's private half lives only on atlas (/DATA/dev/build/private/neosys.key, ST16).
pub const SYSTEM_KEYS: &[[u8; 32]] = &[[
    0xdb, 0x29, 0xb4, 0xa6, 0xd9, 0x51, 0xea, 0x3d, 0x50, 0x20, 0xbe, 0x8f, 0x5d, 0xa6, 0x64, 0x35,
    0x91, 0xb4, 0x1b, 0xdb, 0x54, 0xfe, 0x13, 0xf0, 0x93, 0xeb, 0x80, 0x25, 0x16, 0xf8, 0x0d, 0x93,
]];

pub struct NpkSource {
    pub npk: npk::read::Npk,
    meta: Meta,
    items: Vec<Item>,
}

impl NpkSource {
    /// Reads and verifies `data` (an `.npk`).
    pub fn new(data: &[u8]) -> Result<NpkSource> {
        let npk = npk::read::read(data).map_err(|_| Error::Corrupt)?;
        let m = &npk.manifest;
        let mut v = m.version.split('.').map(str::parse::<u32>);
        let version = match (v.next(), v.next(), v.next(), v.next()) {
            (Some(Ok(a)), Some(Ok(b)), Some(Ok(c)), None) => (
                u16::try_from(a).map_err(|_| Error::Corrupt)?,
                u16::try_from(b).map_err(|_| Error::Corrupt)?,
                c,
            ),
            _ => return Err(Error::Corrupt),
        };
        let meta = Meta {
            uid: m.uid,
            name: m.name.clone(),
            vendor: m.vendor.clone(),
            version,
            // an .npk is always the whole package ("new" or "upgrade": the store publishes no patches)
            install: Install::New,
            // shutdown_apps: the package's own EXEs close while their files change (SYSSTART restarts a resident one)
            shutdown_apps: if m.shutdown_apps {
                m.exes.iter().map(|e| e.uid3).collect()
            } else {
                Vec::new()
            },
            non_removable: false,
            kind: Kind::Npk,
        };
        let items = m
            .files
            .iter()
            .enumerate()
            .map(|(index, f)| Item {
                target: f.target.to_string(),
                op: if f.op == "null" {
                    Op::Null
                } else {
                    Op::Install
                },
                sha1: None, // read() checked every entry's sha256 against the signed manifest
                index,
            })
            .collect();
        Ok(NpkSource { npk, meta, items })
    }

    /// The bytes the package installs (VERIFY's `size=`).
    pub fn size(&self) -> usize {
        let files = self.npk.manifest.files.iter();
        files
            .filter_map(|f| self.npk.entry(&f.src))
            .map(<[u8]>::len)
            .sum()
    }

    /// What [`crate::plan_system`] needs: the build's code, and whether `keys` (NEOINST passes [`SYSTEM_KEYS`])
    /// holds the developer key that signed it.
    pub fn system_update(&self, keys: &[[u8; 32]]) -> SystemUpdate {
        SystemUpdate {
            code: self.npk.manifest.code,
            system_key: keys.contains(&self.npk.signer),
        }
    }
}

impl Source for NpkSource {
    fn meta(&self) -> &Meta {
        &self.meta
    }
    fn items(&self) -> &[Item] {
        &self.items
    }
    fn read(&mut self, index: usize) -> Result<Vec<u8>> {
        let f = self
            .npk
            .manifest
            .files
            .get(index)
            .ok_or(Error::Source(-1))?;
        self.npk
            .entry(&f.src)
            .map(<[u8]>::to_vec)
            .ok_or(Error::Source(-1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom::RomStub;
    use crate::{Fs, MemFs, apply, plan_system, read_record};
    use alloc::vec;

    fn clock(code: u64, caps: u64) -> npk::Package {
        let mut img = crate::e32hdr::image(crate::e32hdr::UID1_EXE, 0xE000_8001, 0, caps);
        img[8..12].copy_from_slice(&0xE000_8001u32.to_le_bytes()); // uid3, which npk checks against [[exe]]
        npk::Package {
            key: "clock".into(),
            uid: 0xE000_8001,
            vendor: "NeoSymbian".into(),
            version: "0.1.36".into(),
            code,
            abi: npk::ABI_E32.into(),
            name: "Clock".into(),
            caption: "Alarms".into(),
            group: "Apps".into(),
            protocol: None,
            requires: vec![],
            app: Some("NEOCLOCK.EXE".into()),
            resident: false,
            shutdown_apps: true,
            exes: vec![npk::Exe {
                name: "NEOCLOCK.EXE".into(),
                image: img,
            }],
            icon: None,
        }
    }

    #[test]
    fn a_signed_build_updates_the_rom_app() {
        const WUD: u64 = 1 << 5; // WriteDeviceData
        let seed = [0x33; 32];
        let key: [u8; 32] = npk::sign(&seed, b"")[..32].try_into().unwrap();
        let rom = clock(2612161530, WUD);
        let mut fs = MemFs::new();
        fs.put(
            &RomStub::path(0xE000_8001),
            rom.rom_stub().unwrap().as_bytes(),
        );
        fs.put("Z:\\sys\\bin\\NEOCLOCK.EXE", &rom.exes[0].image);

        let mut src = NpkSource::new(&clock(2612170900, WUD).pack(&seed).unwrap()).unwrap();
        assert_eq!(src.meta().shutdown_apps, [0xE000_8001]);
        let appr = crate::plan::tests::approval(0);
        let none = src.system_update(SYSTEM_KEYS);
        // signed by a key NEOINST doesn't hold: refused
        let pl = plan_system(&mut src, &mut fs, b'C', 0, Some(&appr), false, Some(none)).unwrap();
        assert!(pl.problems.contains(&crate::Problem::SystemOnly));
        // the system key: installs on C:, eclipsing the ROM copy
        let sys = src.system_update(&[key]);
        let pl = plan_system(&mut src, &mut fs, b'C', 0, Some(&appr), false, Some(sys)).unwrap();
        assert_eq!(pl.problems, []);
        apply(&pl, &mut src, &mut fs, &mut |_, _| {}).unwrap();
        assert_eq!(
            fs.read("C:\\sys\\bin\\NEOCLOCK.EXE").unwrap(),
            clock(0, WUD).exes[0].image
        );
        assert_eq!(read_record(&mut fs, 0xE000_8001).unwrap().code, 2612170900);
        // a build asking for more than the ROM copy has: refused
        let mut src =
            NpkSource::new(&clock(2612180000, WUD | 1 << 11).pack(&seed).unwrap()).unwrap();
        let more = src.system_update(&[key]);
        let pl = plan_system(&mut src, &mut fs, b'C', 0, Some(&appr), false, Some(more)).unwrap();
        assert!(
            matches!(
                pl.problems[..],
                [crate::Problem::Caps { missing: 0x800, .. }]
            ),
            "{:?}",
            pl.problems
        );
        assert!(NpkSource::new(b"not a zip").is_err());
    }
}
