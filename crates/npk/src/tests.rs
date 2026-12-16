// SPDX-License-Identifier: Apache-2.0

use super::*;
use alloc::string::ToString;
use alloc::vec;

pub(crate) const NETWORK_SERVICES: u64 = 1 << 13;
pub(crate) const READ_USER_DATA: u64 = 1 << 15;

/// A minimal V-format E32 EXE header, like the Go tests' `npktest.E32`.
pub(crate) fn e32(uid3: u32, sid: u32, caps: u64, size: usize) -> Vec<u8> {
    let mut h = vec![0u8; size.max(156)];
    for (off, v) in [
        (0, 0x1000_007A),
        (8, uid3),
        (16, 0x434F_5045),
        (44, 0x0200_0028),
        (128, sid),
        (132, 0),
        (136, caps as u32),
        (140, (caps >> 32) as u32),
    ] {
        h[off..off + 4].copy_from_slice(&u32::to_le_bytes(v));
    }
    h
}

pub(crate) fn phone() -> Package {
    Package {
        key: "phone".into(),
        uid: 0xE000_5001,
        vendor: "NeoSymbian".into(),
        version: "0.1.0".into(),
        code: 2_612_161_530,
        abi: ABI_E32.into(),
        name: "Phone".into(),
        caption: "Phone".into(),
        group: "Apps".into(),
        protocol: Some("1.19".into()),
        requires: vec![Requires {
            uid: 0xE000_5002,
            code: 2_612_161_530,
        }],
        app: Some("NEOPHONE.EXE".into()),
        resident: true,
        shutdown_apps: true,
        exes: vec![Exe {
            name: "NEOPHONE.EXE".into(),
            image: e32(
                0xE000_5001,
                0xE000_5001,
                NETWORK_SERVICES | READ_USER_DATA,
                700,
            ),
        }],
    }
}

#[test]
fn manifest_repeats_the_header() {
    let m = phone().manifest().unwrap();
    for want in [
        "key = \"phone\"",
        "uid = 0xE0005001",
        "code = 2612161530",
        "protocol = \"1.19\"",
        "packages = [{ uid = 0xE0005002, code = 2612161530 }]",
        "caps = [\"NetworkServices\", \"ReadUserData\"]",
        "target = \"!:\\\\sys\\\\bin\\\\NEOPHONE.EXE\"",
        "exe = \"NEOPHONE.EXE\"",
        "resident = true",
    ] {
        assert!(m.contains(want), "{want} missing from\n{m}");
    }
    assert!(m.starts_with("format = 1\n"));
    assert!(!m.contains("sid ="), "sid = uid3 is left out");
}

#[test]
fn rom_stub_names_files_and_the_ceiling() {
    let p = phone();
    let stub = p.rom_stub().unwrap();
    let digest = hex(&sha256(&p.exes[0].image));
    assert!(
        stub.contains("target = \"Z:\\\\sys\\\\bin\\\\NEOPHONE.EXE\""),
        "{stub}"
    );
    assert!(stub.contains(&digest));
    assert!(stub.contains("caps = [\"NetworkServices\", \"ReadUserData\"]"));
    assert_eq!(p.caps().unwrap(), NETWORK_SERVICES | READ_USER_DATA);
}

#[test]
fn refuses_what_the_store_would() {
    type Spoil = fn(&mut Package);
    let cases: [(&str, Spoil); 11] = [
        ("group", |p| p.group = "tools".into()),
        ("caption", |p| p.caption = "x".repeat(49)),
        ("key", |p| p.key = "Phone".into()),
        ("version", |p| p.version = "1.0".into()),
        ("version build", |p| p.version = "0.4.32768".into()),
        ("version leading zero", |p| p.version = "0.04.1".into()),
        ("version sha", |p| p.version = "0.4.1+abc1234".into()),
        ("protocol", |p| p.protocol = Some("1.x".into())),
        ("app", |p| p.app = Some("OTHER.EXE".into())),
        ("code", |p| p.code = 0),
        ("e32", |p| p.exes[0].image.truncate(100)),
    ];
    for (what, spoil) in cases {
        let mut p = phone();
        spoil(&mut p);
        assert!(p.manifest().is_err(), "{what} accepted");
    }
    let mut p = phone();
    p.exes[0].image[16] = 0;
    assert_eq!(p.manifest(), Err(Error::NotE32("NEOPHONE.EXE".to_string())));
}

#[test]
fn signed_message_sorts_and_skips_meta() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    let msg = signed_message(
        b"m",
        &[
            ("sys/bin/B.EXE".into(), b),
            ("META/SIGNATURE".into(), a),
            ("sys/bin/A.EXE".into(), a),
        ],
    );
    let mut want = Vec::from(DOMAIN);
    want.extend_from_slice(&sha256(b"m"));
    want.extend_from_slice(b"sys/bin/A.EXE\0");
    want.extend_from_slice(&a);
    want.extend_from_slice(b"sys/bin/B.EXE\0");
    want.extend_from_slice(&b);
    assert_eq!(msg, want);
    let sig = sign(&[7; 32], &msg);
    assert!(verify(&sig, &msg));
    assert!(!verify(&sig, b"other"));
    assert!(!verify(&sig[..95], &msg));
}

#[cfg(feature = "pack")]
mod packed {
    use super::*;
    use std::io::{Cursor, Read};

    fn entries(npk: &[u8]) -> Vec<(String, zip::CompressionMethod, Vec<u8>)> {
        let mut z = zip::ZipArchive::new(Cursor::new(npk)).unwrap();
        (0..z.len())
            .map(|i| {
                let mut f = z.by_index(i).unwrap();
                let mut data = Vec::new();
                f.read_to_end(&mut data).unwrap();
                (f.name().unwrap().to_string(), f.compression(), data)
            })
            .collect()
    }

    #[test]
    fn round_trip() {
        let p = phone();
        let npk = p.pack(&[0x11; 32]).unwrap();
        assert_eq!(npk, p.pack(&[0x11; 32]).unwrap(), "packing is reproducible");
        let e = entries(&npk);
        assert_eq!(e.len(), 3);
        assert_eq!(
            (e[0].0.as_str(), e[0].1),
            (MANIFEST, zip::CompressionMethod::Stored)
        );
        assert_eq!(e[1].0, "sys/bin/NEOPHONE.EXE");
        assert_eq!(e[1].2, p.exes[0].image);
        assert_eq!(
            (e[2].0.as_str(), e[2].1),
            (SIGNATURE, zip::CompressionMethod::Stored)
        );
        let msg = signed_message(&e[0].2, &[(e[1].0.clone(), sha256(&e[1].2))]);
        assert!(verify(&e[2].2, &msg));
        // A changed EXE no longer matches the signature.
        assert!(!verify(
            &e[2].2,
            &signed_message(&e[0].2, &[(e[1].0.clone(), sha256(b"x"))])
        ));
    }
}

#[test]
fn upload_header_matches_the_server() {
    // the same vector as the store server's db TestUploadMessageVector: seed 0x11 x 32, npk b"npk", dev, 1700000000
    let header = upload_header(&[0x11; 32], b"npk", "dev", 1_700_000_000);
    // Ed25519 is deterministic: the Go test checks this very header
    assert_eq!(
        header,
        "1700000000.fe5070c576d0b06fe83a3d99d1eb76faa09db64aaaf9524df8fb708d648ecb54e21f682b7260c9ab9da97bea448fb77d42bdf8f8550e4b970e2db21c76cb6d04"
    );
    let (unix, sig) = header.split_once('.').unwrap();
    assert_eq!(unix, "1700000000");
    assert_eq!(sig.len(), 128);
    let mut msg = UPLOAD_DOMAIN.to_vec();
    msg.extend_from_slice(&sha256(b"npk"));
    msg.extend_from_slice(b"dev");
    msg.extend_from_slice(&1_700_000_000u64.to_be_bytes());
    let pk = &sign(&[0x11; 32], b"")[..32];
    let mut both = pk.to_vec();
    both.extend((0..64).map(|i| u8::from_str_radix(&sig[i * 2..i * 2 + 2], 16).unwrap()));
    assert!(verify(&both, &msg));
}
