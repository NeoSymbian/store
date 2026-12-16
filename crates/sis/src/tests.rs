// SPDX-License-Identifier: Apache-2.0
//! Hand-built SIS packages: a small builder for the format, then parse, resolve and read tests.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::read::*;
use crate::*;

// --- the builder ---

fn pad(mut v: Vec<u8>) -> Vec<u8> {
    v.resize(v.len().next_multiple_of(4), 0);
    v
}

/// Length + body + padding (an array element).
fn elem(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(body);
    pad(v)
}

fn field(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut v = kind.to_le_bytes().to_vec();
    v.extend(elem(body));
    v
}

fn array(kind: u32, items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = kind.to_le_bytes().to_vec();
    for i in items {
        body.extend(elem(i));
    }
    field(ARRAY, &body)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn string(s: &str) -> Vec<u8> {
    field(STRING, &utf16(s))
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn compressed(data: &[u8], zlib: bool) -> Vec<u8> {
    let payload = if zlib {
        miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
    } else {
        data.to_vec()
    };
    cat(&[
        &u32::from(zlib).to_le_bytes(),
        &(data.len() as u64).to_le_bytes(),
        &payload,
    ])
}

fn sha1(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    sha1::Sha1::digest(data).into()
}

// Expressions (a field each).
fn ex(op: u32, int: i32, rest: &[u8]) -> Vec<u8> {
    field(
        EXPRESSION,
        &cat(&[&op.to_le_bytes(), &int.to_le_bytes(), rest]),
    )
}
fn num(n: i32) -> Vec<u8> {
    ex(16, n, &[])
}
fn var(n: i32) -> Vec<u8> {
    ex(15, n, &[])
}
fn opt(n: i32) -> Vec<u8> {
    ex(14, n, &[])
}
fn text(s: &str) -> Vec<u8> {
    ex(13, 0, &string(s))
}
fn exists(s: &str) -> Vec<u8> {
    ex(10, 0, &string(s))
}
fn bin(op: u32, l: Vec<u8>, r: Vec<u8>) -> Vec<u8> {
    ex(op, 0, &cat(&[&l, &r]))
}
fn un(op: u32, l: Vec<u8>) -> Vec<u8> {
    ex(op, 0, &l)
}

/// A package under construction: data units of stored file payloads.
#[derive(Default)]
struct Pkg {
    units: Vec<Vec<Vec<u8>>>,
}

struct File {
    target: &'static str,
    op: u32,
    options: u32,
    index: u32,
    stored: u64,
    size: u64,
    hash: Vec<u8>,
}

impl Pkg {
    /// Adds a file's bytes to `unit` (created on demand) and describes it as an Install file.
    fn add(&mut self, unit: usize, target: &'static str, data: &[u8], zlib: bool) -> File {
        while self.units.len() <= unit {
            self.units.push(Vec::new());
        }
        let c = compressed(data, zlib);
        self.units[unit].push(c.clone());
        File {
            target,
            op: 1,
            options: 0,
            index: self.units[unit].len() as u32 - 1,
            stored: c.len() as u64 - 12,
            size: data.len() as u64,
            hash: sha1(data).to_vec(),
        }
    }

    fn build(&self, uid3: u32, controller: &[u8], zlib: bool) -> Vec<u8> {
        let ctl = compressed(&field(CONTROLLER, controller), zlib);
        let units: Vec<Vec<u8>> = self
            .units
            .iter()
            .map(|files| {
                let files: Vec<Vec<u8>> = files.iter().map(|c| field(COMPRESSED, c)).collect();
                array(FILE_DATA, &files)
            })
            .collect();
        let contents = cat(&[
            &field(34, &[0, 0]),
            &field(35, &[0, 0]),
            &field(COMPRESSED, &ctl),
            &field(DATA, &array(DATA_UNIT, &units)),
        ]);
        cat(&[
            &SIS_UID1.to_le_bytes(),
            &0u32.to_le_bytes(),
            &uid3.to_le_bytes(),
            &0u32.to_le_bytes(),
            &field(CONTENTS, &contents),
        ])
    }
}

fn desc(f: &File) -> Vec<u8> {
    cat(&[
        &string(f.target),
        &string("application/octet-stream"),
        &field(CAPABILITIES, &[0x00, 0x60, 0x00, 0x00]),
        &field(HASH, &cat(&[&1u32.to_le_bytes(), &field(BLOB, &f.hash)])),
        &f.op.to_le_bytes(),
        &f.options.to_le_bytes(),
        &f.stored.to_le_bytes(),
        &f.size.to_le_bytes(),
        &f.index.to_le_bytes(),
    ])
}

fn null_file(target: &'static str) -> Vec<u8> {
    desc(&File {
        target,
        op: 8,
        options: 0,
        index: 0,
        stored: 0,
        size: 0,
        hash: Vec::new(),
    })
}

fn block(files: &[Vec<u8>], embedded: &[Vec<u8>], ifs: &[Vec<u8>]) -> Vec<u8> {
    cat(&[
        &array(FILE_DESCRIPTION, files),
        &array(CONTROLLER, embedded),
        &array(IF, ifs),
    ])
}

fn if_(cond: Vec<u8>, then: Vec<u8>, elses: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let elses: Vec<Vec<u8>> = elses
        .iter()
        .map(|(c, b)| cat(&[c, &field(INSTALL_BLOCK, b)]))
        .collect();
    cat(&[&cond, &field(INSTALL_BLOCK, &then), &array(ELSE_IF, &elses)])
}

fn controller(uid: u32, install_block: &[u8], data_index: u32) -> Vec<u8> {
    let version = cat(&[
        &1i32.to_le_bytes(),
        &2i32.to_le_bytes(),
        &3i32.to_le_bytes(),
    ]);
    let info = cat(&[
        &field(UID, &uid.to_le_bytes()),
        &string("Vendor"),
        &array(STRING, &[utf16("Test"), utf16("Teszt")]),
        &array(STRING, &[utf16("Vendor Ltd")]),
        &field(VERSION, &version),
        &field(DATE_TIME, &[0; 16]),
        &[0, flags::SHUTDOWN_APPS | flags::NON_REMOVABLE],
    ]);
    let range = field(VERSION_RANGE, &field(VERSION, &version));
    let dependency = cat(&[
        &field(UID, &0x101f_7961u32.to_le_bytes()),
        &range,
        &array(STRING, &[utf16("S60")]),
    ]);
    let options = array(
        SUPPORTED_OPTION,
        &[
            array(STRING, &[utf16("Extra")]),
            array(STRING, &[utf16("More")]),
        ],
    );
    cat(&[
        &field(INFO, &info),
        &field(SUPPORTED_OPTIONS, &options),
        &field(
            SUPPORTED_LANGUAGES,
            &array(
                LANGUAGE,
                &[1u32.to_le_bytes().to_vec(), 17u32.to_le_bytes().to_vec()],
            ),
        ),
        &field(
            PREREQUISITES,
            &cat(&[&array(DEPENDENCY, &[dependency]), &array(DEPENDENCY, &[])]),
        ),
        &field(
            PROPERTIES,
            &array(
                PROPERTY,
                &[cat(&[&5i32.to_le_bytes(), &42i32.to_le_bytes()])],
            ),
        ),
        &field(INSTALL_BLOCK, install_block),
        &field(
            SIGNATURE_CERTIFICATE_CHAIN,
            &cat(&[
                &array(SIGNATURE, &[]),
                &field(CERTIFICATE_CHAIN, &field(BLOB, b"DER")),
            ]),
        ),
        &field(DATA_INDEX, &data_index.to_le_bytes()),
    ])
}

const PKG: u32 = 0xA000_0001;

/// One stored and one zlib file, a Null file, a zlib controller.
fn simple() -> Vec<u8> {
    let mut p = Pkg::default();
    let a = p.add(0, "!:\\sys\\bin\\a.exe", b"hello", false);
    let b = p.add(0, "c:\\data\\b.txt", &[7u8; 5000], true);
    p.build(
        PKG,
        &controller(
            PKG,
            &block(
                &[desc(&a), desc(&b), null_file("c:\\data\\log.txt")],
                &[],
                &[],
            ),
            0,
        ),
        true,
    )
}

// --- the environment ---

#[derive(Default)]
struct TestEnv {
    language: u32,
    hal: Vec<(u32, i32)>,
    installed: Vec<(u32, (u16, u16, u32))>,
    options: Vec<bool>,
    languages: Vec<u32>,
    files: Vec<&'static str>,
    properties: Vec<(u32, i32, i32)>,
}

impl Env for TestEnv {
    fn language(&self) -> u32 {
        self.language
    }
    fn hal(&self, attr: u32) -> Option<i32> {
        self.hal.iter().find(|h| h.0 == attr).map(|h| h.1)
    }
    fn installed(&self, uid: u32) -> Option<(u16, u16, u32)> {
        self.installed.iter().find(|i| i.0 == uid).map(|i| i.1)
    }
    fn option(&self, index: usize) -> bool {
        self.options[index]
    }
    fn supported_language(&self, lang: u32) -> bool {
        self.languages.contains(&lang)
    }
    fn exists(&self, path: &str) -> bool {
        self.files.contains(&path)
    }
    fn property(&self, uid: u32, key: i32) -> Option<i32> {
        self.properties
            .iter()
            .find(|p| p.0 == uid && p.1 == key)
            .map(|p| p.2)
    }
}

fn targets(r: &Resolved) -> Vec<String> {
    r.files.iter().map(|f| f.target.clone()).collect()
}

// --- tests ---

#[test]
fn parses_info() {
    let data = simple();
    let p = Package::parse(&data).unwrap();
    let i = p.info();
    assert_eq!(i.uid, PKG);
    assert_eq!(i.vendor_unique, "Vendor");
    assert_eq!(i.names, ["Test", "Teszt"]);
    assert_eq!(i.vendor_names, ["Vendor Ltd"]);
    assert_eq!(
        i.version,
        Version {
            major: 1,
            minor: 2,
            build: 3
        }
    );
    assert_eq!(i.install_type, InstallType::Application);
    assert_eq!(i.flags, flags::SHUTDOWN_APPS | flags::NON_REMOVABLE);
    assert_eq!(i.languages, [1, 17]);
    assert_eq!(
        i.options,
        [vec![String::from("Extra")], vec![String::from("More")]]
    );
    assert_eq!(i.targets.len(), 1);
    assert_eq!(i.targets[0].uid, 0x101f_7961);
    assert_eq!(i.targets[0].from, Some(i.version));
    assert_eq!(i.targets[0].to, None);
    assert_eq!(i.targets[0].names, ["S60"]);
    assert!(i.dependencies.is_empty());
    assert_eq!(i.properties, [(5, 42)]);
    assert_eq!(i.certificate_chains, [b"DER".to_vec()]);
}

#[test]
fn resolves_and_reads_stored_and_compressed_files() {
    let data = simple();
    let p = Package::parse(&data).unwrap();
    let r = p.resolve(&TestEnv::default()).unwrap();
    assert_eq!(
        targets(&r),
        [
            "!:\\sys\\bin\\a.exe",
            "c:\\data\\b.txt",
            "c:\\data\\log.txt"
        ]
    );
    let [a, b, n] = &r.files[..] else { panic!() };
    assert_eq!(
        (a.op, a.length, a.capabilities),
        (FileOp::Install, 5, Some([0x6000, 0]))
    );
    assert_eq!(a.sha1, Some(sha1(b"hello")));
    assert_eq!(p.read_file(a).unwrap(), b"hello");
    assert_eq!(p.read_file(b).unwrap(), [7u8; 5000]);
    assert_eq!((n.op, n.data, n.sha1), (FileOp::Null, None, None));
    assert!(p.read_file(n).is_err());
}

#[test]
fn hash_mismatch_is_an_error() {
    let mut p = Pkg::default();
    let mut a = p.add(0, "!:\\a", b"hello", true);
    a.hash = sha1(b"other").to_vec();
    let data = p.build(
        PKG,
        &controller(PKG, &block(&[desc(&a)], &[], &[]), 0),
        false,
    );
    let pkg = Package::parse(&data).unwrap();
    let r = pkg.resolve(&TestEnv::default()).unwrap();
    assert_eq!(pkg.read_file(&r.files[0]), Err(Error::Hash));
}

/// Whether a package whose only file sits under `if cond` installs it.
fn picks(cond: Vec<u8>, env: &TestEnv) -> Result<bool, Error> {
    let mut p = Pkg::default();
    let yes = desc(&p.add(0, "!:\\yes", b"y", false));
    let data = p.build(
        PKG,
        &controller(
            PKG,
            &block(&[], &[], &[if_(cond, block(&[yes], &[], &[]), &[])]),
            0,
        ),
        false,
    );
    let pkg = Package::parse(&data).unwrap();
    Ok(!pkg.resolve(env)?.files.is_empty())
}

#[test]
fn comparisons() {
    let env = TestEnv::default();
    for (op, l, r, want) in [
        (1, 2, 2, true),
        (1, 2, 3, false),
        (2, 2, 3, true),
        (3, 3, 2, true),
        (3, 2, 2, false),
        (4, 2, 3, true),
        (5, 2, 2, true),
        (5, 1, 2, false),
        (6, 2, 2, true),
        (6, 3, 2, false),
    ] {
        assert_eq!(
            picks(bin(op, num(l), num(r)), &env),
            Ok(want),
            "op {op} {l} {r}"
        );
    }
    assert_eq!(picks(bin(1, text("a"), text("a")), &env), Ok(true));
    assert_eq!(picks(bin(2, text("a"), text("b")), &env), Ok(true));
    assert_eq!(
        picks(bin(1, text("a"), num(1)), &env),
        Err(Error::Expression("operand type mismatch"))
    );
    assert!(picks(bin(3, text("a"), text("b")), &env).is_err());
    assert!(
        picks(text("a"), &env).is_err(),
        "a string is not a truth value"
    );
}

#[test]
fn logic() {
    let env = TestEnv::default();
    assert_eq!(picks(bin(7, num(1), num(2)), &env), Ok(true));
    assert_eq!(picks(bin(7, num(1), num(0)), &env), Ok(false));
    assert_eq!(picks(bin(8, num(0), num(5)), &env), Ok(true));
    assert_eq!(picks(bin(8, num(0), num(0)), &env), Ok(false));
    // Or stops at a true left side; And does not.
    assert_eq!(picks(bin(8, num(1), text("x")), &env), Ok(true));
    assert!(picks(bin(7, num(0), text("x")), &env).is_err());
    assert_eq!(picks(un(9, num(0)), &env), Ok(true));
    assert_eq!(picks(un(9, num(3)), &env), Ok(false));
}

#[test]
fn variables_options_and_numbers() {
    let env = TestEnv {
        language: 17,
        hal: vec![(0, 0x101f_b3dd)],
        options: vec![false, true],
        ..TestEnv::default()
    };
    assert_eq!(picks(bin(1, var(0x1000), num(17)), &env), Ok(true)); // LANGUAGE
    assert_eq!(picks(bin(1, var(0), num(0x101f_b3dd)), &env), Ok(true)); // MANUFACTURER-style HAL attribute
    assert_eq!(picks(bin(1, var(5), num(0)), &env), Ok(true)); // an unknown HAL attribute reads 0
    assert_eq!(picks(bin(1, var(0x1001), num(0)), &env), Ok(true)); // RemoteInstall
    assert_eq!(picks(opt(1), &env), Ok(false));
    assert_eq!(picks(opt(2), &env), Ok(true));
    assert_eq!(
        picks(opt(3), &env),
        Err(Error::Expression("option out of range"))
    );
    assert!(picks(opt(0), &env).is_err());
    assert_eq!(picks(num(0), &env), Ok(false));
}

#[test]
fn functions() {
    let env = TestEnv {
        installed: vec![(0x2000_0001, (2, 5, 10))],
        languages: vec![1, 93],
        files: vec!["z:\\system\\install\\Series60v5.0.sis"],
        properties: vec![(0x2000_0001, 7, 99)],
        ..TestEnv::default()
    };
    assert_eq!(
        picks(exists("z:\\system\\install\\Series60v5.0.sis"), &env),
        Ok(true)
    );
    assert_eq!(
        picks(exists("z:\\system\\install\\Series60v3.0.sis"), &env),
        Ok(false)
    );
    assert_eq!(
        picks(exists("\\sys\\install\\supportedlanguage\\?93"), &env),
        Ok(true)
    );
    assert_eq!(
        picks(exists("\\sys\\install\\supportedlanguage\\?2"), &env),
        Ok(false)
    );
    assert_eq!(
        picks(exists("\\sys\\install\\supportedlanguage\\?x"), &env),
        Ok(false)
    );
    let version = |s: &str| {
        picks(
            exists(&alloc::format!("\\sys\\install\\pkgversion\\?{s}")),
            &env,
        )
    };
    assert_eq!(version("0x20000001,GE,2,5,10"), Ok(true));
    assert_eq!(version("0x20000001,GT,2,5,10"), Ok(false));
    assert_eq!(version("0x20000001,LT,2,6,0"), Ok(true));
    assert_eq!(version("0x20000001,ET,2,5,10"), Ok(true));
    assert_eq!(version("0x20000001,NE,2,5,10"), Ok(false));
    assert_eq!(version("0x20000001,LE,1,0,0"), Ok(false));
    assert_eq!(version("0x20000002,GE,0,0,0"), Ok(false), "not installed");
    assert_eq!(version("0x2000001,GE,0,0,0"), Ok(false), "malformed uid");
    assert_eq!(
        version("0x20000001,GE,200,0,0"),
        Ok(false),
        "major out of range"
    );
    // DevProperties = package(uid)
    assert_eq!(picks(un(12, num(0x2000_0001)), &env), Ok(true));
    assert_eq!(picks(un(12, num(0x2000_0002)), &env), Ok(false));
    // AppProperties: this package's own properties first, then the installed one's, else 0.
    assert_eq!(
        picks(bin(1, bin(11, num(PKG as i32), num(5)), num(42)), &env),
        Ok(true)
    );
    assert_eq!(
        picks(bin(1, bin(11, num(0x2000_0001), num(7)), num(99)), &env),
        Ok(true)
    );
    assert_eq!(
        picks(bin(1, bin(11, num(0x2000_0003), num(7)), num(0)), &env),
        Ok(true)
    );
}

#[test]
fn else_if_and_else() {
    let mut p = Pkg::default();
    let f = |p: &mut Pkg, t| desc(&p.add(0, t, t.as_bytes(), false));
    let (r1, r2, other, after) = (
        f(&mut p, "!:\\a.r01"),
        f(&mut p, "!:\\a.r02"),
        f(&mut p, "!:\\a.rsc"),
        f(&mut p, "!:\\after"),
    );
    let lang = |n| bin(1, var(0x1000), num(n));
    let langs = if_(
        lang(1),
        block(&[r1], &[], &[]),
        &[
            (lang(2), block(&[r2], &[], &[])),
            (num(1), block(&[other], &[], &[])),
        ],
    );
    let data = p.build(
        PKG,
        &controller(
            PKG,
            &block(
                &[],
                &[],
                &[langs, if_(num(1), block(&[after], &[], &[]), &[])],
            ),
            0,
        ),
        false,
    );
    let pkg = Package::parse(&data).unwrap();
    for (language, want) in [(1, "!:\\a.r01"), (2, "!:\\a.r02"), (3, "!:\\a.rsc")] {
        let r = pkg
            .resolve(&TestEnv {
                language,
                ..TestEnv::default()
            })
            .unwrap();
        assert_eq!(targets(&r), [want, "!:\\after"]);
    }
}

#[test]
fn embedded_packages() {
    let mut p = Pkg::default();
    let top = desc(&p.add(0, "!:\\top", b"top", false));
    let mid = desc(&p.add(1, "!:\\mid", b"mid", true));
    let leaf = desc(&p.add(2, "!:\\leaf", b"leaf", false));
    // Data indices are relative to the enclosing controller's unit: 0 -> 0+1 -> 1+1.
    let leaf = controller(0xA000_0003, &block(&[leaf], &[], &[]), 1);
    let mid = controller(0xA000_0002, &block(&[mid], &[leaf], &[]), 1);
    let skipped = controller(0xA000_0004, &block(&[], &[], &[]), 2);
    let gated = if_(num(0), block(&[], &[skipped], &[]), &[]);
    let data = p.build(
        PKG,
        &controller(PKG, &block(&[top], &[mid], &[gated]), 0),
        false,
    );
    let pkg = Package::parse(&data).unwrap();
    let r = pkg.resolve(&TestEnv::default()).unwrap();
    assert_eq!(targets(&r), ["!:\\top"]);
    let [m] = &r.embedded[..] else {
        panic!("one embedded package expected")
    };
    assert_eq!(
        (m.info.uid, targets(m)),
        (0xA000_0002, vec![String::from("!:\\mid")])
    );
    assert_eq!(pkg.read_file(&m.files[0]).unwrap(), b"mid");
    let [l] = &m.embedded[..] else { panic!() };
    assert_eq!(l.info.uid, 0xA000_0003);
    assert_eq!(pkg.read_file(&l.files[0]).unwrap(), b"leaf");
}

#[test]
fn embedding_depth_is_limited() {
    let build = |depth: usize| {
        let mut p = Pkg::default();
        p.units.push(Vec::new());
        let mut c = controller(1, &block(&[], &[], &[]), 0);
        for _ in 0..depth {
            c = controller(1, &block(&[], &[c], &[]), 0);
        }
        p.build(1, &c, false)
    };
    assert!(Package::parse(&build(MAX_EMBED_DEPTH)).is_ok());
    assert_eq!(
        Package::parse(&build(MAX_EMBED_DEPTH + 1)).err(),
        Some(Error::Limit("embedded packages nest too deep"))
    );
}

#[test]
fn condition_depth_is_limited() {
    let mut cond = num(1);
    for _ in 0..200 {
        cond = un(9, cond);
    }
    let mut p = Pkg::default();
    p.units.push(Vec::new());
    let data = p.build(
        PKG,
        &controller(
            PKG,
            &block(&[], &[], &[if_(cond, block(&[], &[], &[]), &[])]),
            0,
        ),
        false,
    );
    assert_eq!(
        Package::parse(&data).err(),
        Some(Error::Limit("condition nests too deep"))
    );
}

#[test]
fn bad_input() {
    let data = simple();
    // Every truncation fails cleanly (no panic, no success).
    for n in 0..data.len() {
        assert!(Package::parse(&data[..n]).is_err(), "prefix {n}");
    }
    // Every single-byte change either fails or still parses; never panics.
    for i in 0..data.len() {
        let mut d = data.clone();
        d[i] ^= 0xA5;
        if let Ok(p) = Package::parse(&d)
            && let Ok(r) = p.resolve(&TestEnv::default())
        {
            r.files.iter().for_each(|f| drop(p.read_file(f)));
        }
    }
    assert_eq!(
        Package::parse(b"garbage garbage garbage").err(),
        Some(Error::NotSis)
    );
    let mut wrong_uid = data.clone();
    wrong_uid[8] ^= 1;
    assert!(Package::parse(&wrong_uid).is_err());
}

#[test]
fn file_index_and_lengths_are_checked() {
    let mut p = Pkg::default();
    let mut a = p.add(0, "!:\\a", b"hello", false);
    a.index = 1;
    let data = p.build(
        PKG,
        &controller(PKG, &block(&[desc(&a)], &[], &[]), 0),
        false,
    );
    assert_eq!(
        Package::parse(&data).err(),
        Some(Error::Malformed("file index out of range"))
    );
    a.index = 0;
    a.size = 6;
    let data = p.build(
        PKG,
        &controller(PKG, &block(&[desc(&a)], &[], &[]), 0),
        false,
    );
    assert_eq!(
        Package::parse(&data).err(),
        Some(Error::Malformed("file lengths do not match its data"))
    );
    let data = p.build(PKG, &controller(PKG, &block(&[], &[], &[]), 1), false);
    assert_eq!(
        Package::parse(&data).err(),
        Some(Error::Malformed("controller data unit out of range"))
    );
}

#[test]
fn decompression_is_bounded() {
    // A zlib stream that inflates past its declared size, and one that declares more than MAX_FILE.
    let bomb = miniz_oxide::deflate::compress_to_vec_zlib(&vec![0u8; 1 << 20], 9);
    let short = cat(&[&1u32.to_le_bytes(), &16u64.to_le_bytes(), &bomb]);
    assert!(uncompress(&short, MAX_FILE).is_err());
    let huge = cat(&[&1u32.to_le_bytes(), &(MAX_FILE + 1).to_le_bytes(), &bomb]);
    assert_eq!(
        uncompress(&huge, MAX_FILE).err(),
        Some(Error::Limit("uncompressed field too large"))
    );
    let stored = cat(&[&0u32.to_le_bytes(), &4u64.to_le_bytes(), b"abc"]);
    assert!(uncompress(&stored, MAX_FILE).is_err());
}

/// Writes hand-built packages as fuzz seeds: `SIS_FUZZ_SEEDS=fuzz/corpus/parse cargo test -p sis seeds`.
#[test]
fn seeds() {
    extern crate std;
    let Some(dir) = std::env::var_os("SIS_FUZZ_SEEDS") else {
        return;
    };
    let mut p = Pkg::default();
    let a = desc(&p.add(0, "!:\\a.r01", b"one", true));
    let b = desc(&p.add(0, "!:\\a.rsc", b"other", false));
    let e = desc(&p.add(1, "!:\\e", b"embedded", false));
    let cond = bin(
        7,
        bin(1, var(0x1000), num(1)),
        un(
            9,
            exists("\\sys\\install\\pkgversion\\?0x20000001,GE,1,0,0"),
        ),
    );
    let ifs = if_(
        cond,
        block(&[a], &[], &[]),
        &[(opt(1), block(&[b], &[], &[]))],
    );
    let embedded = controller(0xA000_0002, &block(&[e], &[], &[]), 1);
    let rich = p.build(
        PKG,
        &controller(PKG, &block(&[], &[embedded], &[ifs]), 0),
        true,
    );
    let dir = std::path::PathBuf::from(dir);
    std::fs::write(dir.join("simple"), simple()).unwrap();
    std::fs::write(dir.join("rich"), &rich).unwrap();
    let r = Package::parse(&rich).unwrap();
    assert_eq!(
        r.resolve(&TestEnv {
            language: 1,
            options: vec![true, false],
            ..TestEnv::default()
        })
        .unwrap()
        .files
        .len(),
        1
    );
}

#[test]
fn operation_zero_installs() {
    let mut p = Pkg::default();
    let mut a = p.add(0, "!:\\resource\\apps\\a.r01", b"text", false);
    a.op = 0;
    let data = p.build(
        PKG,
        &controller(PKG, &block(&[desc(&a)], &[], &[]), 0),
        false,
    );
    let p = Package::parse(&data).unwrap();
    let r = p.resolve(&TestEnv::default()).unwrap();
    assert_eq!(r.files[0].op, FileOp::Install);
    assert_eq!(p.read_file(&r.files[0]).unwrap(), b"text");
}
