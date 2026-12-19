// SPDX-License-Identifier: Apache-2.0
//! npk-pack: builds a signed `.npk` and its ROM stub from built EXE images (NS18, build's `npk=` lines).
//!
//! npk-pack --key phone --uid 0xE0005001 --version 0.1.0 --code 2612161530 --name Phone
//!          [--caption Phone] [--group Apps] [--vendor NeoSymbian] [--protocol 1.19] [--icon icon.png]
//!          [--requires 0xE0005002:2612161530]... [--app NEOPHONE.EXE] [--resident]
//!          --exe NEOPHONE.EXE=out/NEOPHONE.EXE [--exe ...] --seed KEYFILE --out DIR
//!
//! KEYFILE holds the developer key's 32-byte seed as 64 hex digits; `--seed /dev/stdin` takes it from a pipe, so CI
//! (NeoSymbian/publish-action) never writes it to disk or argv. A flag given twice keeps its last value: CI stamps
//! `--version` and `--code` after a build's `<key>.args`. Writes DIR/<key>-<code>.npk and
//! DIR/<key>.rom.toml (the stub that goes to `Z:\private\e0009002\rom\<uid>.toml`).
//!
//! npk-pack sign-upload FILE.npk --channel dev --seed KEYFILE [--time UNIX]
//!
//! prints the `X-Neo-Upload` header value for `POST /v1/dev/releases` (build's `neo publish`, ST16).
//!
//! npk-pack keygen --out KEYFILE
//!
//! writes a new seed (mode 0600, refuses an existing file) and prints only its public key in hex.

use npk::{ABI_E32, Exe, Package, Requires};
use std::path::PathBuf;
use std::process::ExitCode;

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => text.parse().ok(),
    }
}

fn seed(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let text = text.trim();
    let mut out = [0u8; 32];
    if text.len() != 64 {
        return Err(format!("{path}: want the 32-byte seed as 64 hex digits"));
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("{path}: not hex"))?;
    }
    Ok(out)
}

fn sign_upload(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let file = args
        .next()
        .ok_or("sign-upload FILE.npk --channel dev --seed KEYFILE [--time UNIX]")?;
    let (mut channel, mut key_file, mut time) = (None, None, None);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--channel" => channel = Some(value),
            "--seed" => key_file = Some(value),
            "--time" => time = Some(value.parse().map_err(|_| format!("bad --time {value}"))?),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    let (Some(channel), Some(key_file)) = (channel, key_file) else {
        return Err("--channel and --seed are required".into());
    };
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    let npk = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
    let unix = time.unwrap_or_else(now);
    println!(
        "{}",
        npk::upload_header(&seed(&key_file)?, &npk, &channel, unix)
    );
    Ok(())
}

fn keygen(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let (Some(flag), Some(path), None) = (args.next(), args.next(), args.next()) else {
        return Err("keygen --out KEYFILE".into());
    };
    if flag != "--out" {
        return Err("keygen --out KEYFILE".into());
    }
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(format!("{hex}\n").as_bytes()))
        .map_err(|e| format!("{path}: {e}"))?;
    let public: String = npk::sign(&seed, b"")[..32]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("{public}");
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("sign-upload") {
        args.next();
        return sign_upload(args);
    }
    if args.peek().map(String::as_str) == Some("keygen") {
        args.next();
        return keygen(args);
    }
    let mut pkg = Package {
        key: String::new(),
        uid: 0,
        vendor: "NeoSymbian".into(),
        version: String::new(),
        code: 0,
        abi: ABI_E32.into(),
        name: String::new(),
        caption: String::new(),
        group: "Apps".into(),
        protocol: None,
        requires: Vec::new(),
        app: None,
        resident: false,
        shutdown_apps: true,
        exes: Vec::new(),
        icon: None,
    };
    let (mut key_file, mut out) = (None, None);
    while let Some(flag) = args.next() {
        if flag == "--resident" {
            pkg.resident = true;
            continue;
        }
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("{flag} {value}: bad value");
        match flag.as_str() {
            "--key" => pkg.key = value,
            "--uid" => {
                pkg.uid = number(&value)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(bad)?
            }
            "--version" => pkg.version = value,
            "--code" => pkg.code = number(&value).ok_or_else(bad)?,
            "--name" => pkg.name = value,
            "--caption" => pkg.caption = value,
            "--group" => pkg.group = value,
            "--vendor" => pkg.vendor = value,
            "--protocol" => pkg.protocol = Some(value),
            "--app" => pkg.app = Some(value),
            "--requires" => {
                let (uid, code) = value.split_once(':').ok_or_else(bad)?;
                let uid = number(uid)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(bad)?;
                pkg.requires.push(Requires {
                    uid,
                    code: number(code).ok_or_else(bad)?,
                });
            }
            "--exe" => {
                let (name, path) = value.split_once('=').ok_or_else(bad)?;
                let image = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                pkg.exes.push(Exe {
                    name: name.to_ascii_uppercase(),
                    image,
                });
            }
            "--icon" => {
                pkg.icon = Some(std::fs::read(&value).map_err(|e| format!("{value}: {e}"))?)
            }
            "--seed" => key_file = Some(value),
            "--out" => out = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    if pkg.caption.is_empty() {
        pkg.caption = pkg.name.clone();
    }
    let (Some(key_file), Some(out)) = (key_file, out) else {
        return Err("--seed and --out are required".into());
    };
    let npk = pkg.pack(&seed(&key_file)?).map_err(|e| e.to_string())?;
    let stub = pkg.rom_stub().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let npk_path = out.join(format!("{}-{}.npk", pkg.key, pkg.code));
    let stub_path = out.join(format!("{}.rom.toml", pkg.key));
    std::fs::write(&npk_path, npk).map_err(|e| format!("{}: {e}", npk_path.display()))?;
    std::fs::write(&stub_path, stub).map_err(|e| format!("{}: {e}", stub_path.display()))?;
    println!("{}\n{}", npk_path.display(), stub_path.display());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("npk-pack: {e}");
            ExitCode::FAILURE
        }
    }
}
