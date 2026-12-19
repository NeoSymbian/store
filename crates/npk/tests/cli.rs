// SPDX-License-Identifier: Apache-2.0
//! npk-pack as NeoSymbian/publish-action runs it: a build's `<key>.args` file, then `--version` and `--code` stamped
//! after it (the last value wins) and the seed read from stdin (`--seed /dev/stdin`), so it is never on disk or argv.

use std::io::Write;
use std::process::{Command, Stdio};

/// A minimal V-format E32 EXE header (the crate tests' `e32`).
fn e32(uid3: u32) -> Vec<u8> {
    let mut h = vec![0u8; 156];
    for (off, v) in [
        (0, 0x1000_007A),
        (8, uid3),
        (16, 0x434F_5045),
        (44, 0x0200_0028),
        (128, uid3),
        (136, 1 << 13),
    ] {
        h[off..off + 4].copy_from_slice(&u32::to_le_bytes(v));
    }
    h
}

#[test]
fn stamps_over_the_args_and_reads_the_seed_from_stdin() {
    let dir = std::env::temp_dir().join(format!("npk-pack-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hello.exe"), e32(0xE100_0001)).unwrap();
    let args = "--key\nhello\n--uid\n0xE1000001\n--version\n0.3.0\n--code\n1\n--name\nHello\n--app\nHELLO.EXE\n\
                --exe\nHELLO.EXE=hello.exe\n";
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_npk-pack"));
    cmd.current_dir(&dir).args(args.lines());
    cmd.args(["--version", "0.3.42", "--code", "2612191530"]);
    cmd.args(["--seed", "/dev/stdin", "--out", "out"]);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let seed = [0x22u8; 32];
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(hex.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(&hex),
        "never prints the seed"
    );

    let npk =
        npk::read::read(&std::fs::read(dir.join("out/hello-2612191530.npk")).unwrap()).unwrap();
    assert_eq!(
        (npk.manifest.version.as_str(), npk.manifest.code),
        ("0.3.42", 2_612_191_530)
    );
    assert_eq!(npk.signer[..], npk::sign(&seed, b"")[..32]);
    std::fs::remove_dir_all(&dir).unwrap();
}
