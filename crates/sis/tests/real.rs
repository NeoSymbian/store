// SPDX-License-Identifier: Apache-2.0
//! Real packages (X-plore, Frozen Bubble from tests/sis.lock): the files they install with an English device must
//! be the ones legacy's tools/sis.py unpacks into the ROM (tests/expected/*.txt, generated once with sis.py), and
//! every file must inflate to its declared length and SHA-1. Skipped when the cache is empty: run ./fetch-sis.sh.

use std::path::PathBuf;

use sis::{Env, FileOp, Package};

struct English;

impl Env for English {
    fn language(&self) -> u32 {
        1
    }
    fn hal(&self, _: u32) -> Option<i32> {
        None
    }
    fn installed(&self, _: u32) -> Option<(u16, u16, u32)> {
        None
    }
    fn option(&self, _: usize) -> bool {
        false
    }
    fn supported_language(&self, lang: u32) -> bool {
        lang == 1
    }
}

fn check(name: &str) {
    let dir = std::env::var_os("SIS_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".sis-cache"));
    let Ok(data) = std::fs::read(dir.join(format!("{name}.sis"))) else {
        eprintln!(
            "note: {name}.sis not in {}, skipped (run crates/sis/fetch-sis.sh)",
            dir.display()
        );
        return;
    };
    let pkg = Package::parse(&data).unwrap();
    let r = pkg.resolve(&English).unwrap();
    let installs: Vec<&str> = r
        .files
        .iter()
        .filter(|f| f.op == FileOp::Install)
        .map(|f| f.target.as_str())
        .collect();
    let expected = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/expected/{name}.txt")),
    )
    .unwrap();
    assert_eq!(
        installs,
        expected
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect::<Vec<_>>(),
        "{name}"
    );
    assert!(r.embedded.is_empty());
    for f in &r.files {
        let bytes = pkg.read_file(f).unwrap();
        assert_eq!(bytes.len() as u64, f.length, "{}", f.target);
        assert_eq!(f.sha1_ok(&bytes), Some(true), "{}", f.target);
    }
    let i = pkg.info();
    eprintln!(
        "{name}: uid {:#x} {:?} v{:?} {:?}, {} files, {} cert chains",
        i.uid,
        i.names,
        i.version,
        i.install_type,
        r.files.len(),
        i.certificate_chains.len()
    );
}

#[test]
fn xplore() {
    check("xplore");
}

#[test]
fn frozenbubble() {
    check("frozenbubble");
}
