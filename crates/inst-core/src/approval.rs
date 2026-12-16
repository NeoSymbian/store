// SPDX-License-Identifier: Apache-2.0
//! The store's signatures (server `internal/catalog/release.go`, README "Releases"): the detached SIS approval
//! (Ed25519 over [`DOMAIN`] + the JSON payload) and the index's `X-Neo-Sig` (Ed25519 over the raw body). The caller
//! decodes the base64; these take raw bytes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::Fs;
use crate::record::read_record;
use crate::{Error, Result, cap_bit, hex, unhex};

pub const DOMAIN: &[u8] = b"neostore-sis-approval-v1\0";

/// Where NEOSTORE leaves a release's detached record for NEOINST, as `<sha256 hex>.json` (store.md "ST7 contracts").
pub const APPROVALS: &str = "C:\\private\\e0009001\\approvals\\";

/// The store's public keys: the current one and a second slot for rotation (store.md, "Packing and signing"). The
/// first is store.neosymbian.org's (the API pod's `/signing/store.pub`, 2026-12-16).
pub const STORE_KEYS: &[[u8; 32]] = &[hex32(
    "79c50ac9302667e32f45461006a76fec7d017bc74f6665159e4c813a62978c95",
)];

const fn hex32(s: &str) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not lowercase hex"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// A verified approval: what NEOINST uses of the store's signed record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub release_id: u64,
    pub app_id: String,
    pub uid: u32,
    /// The system capabilities store review approved (NS07), as cap bits.
    pub system_caps: u64,
    /// The detached record, `{"payload":"<base64>","signature":"<base64>"}`: NEOINST keeps it in the package record
    /// (NS16).
    pub record: String,
}

/// Verifies `sig` over the payload with [`STORE_KEYS`], then that it is for this package (`uid`, and `sha256` of the
/// package file).
pub fn verify_approval(
    payload: &[u8],
    sig: &[u8],
    uid: u32,
    sha256: &[u8; 32],
) -> Result<Approval> {
    verify_with(STORE_KEYS, payload, sig, uid, sha256)
}

/// Checks a detached record as the store serves it (`/v1/apps/{id}`'s `approval`:
/// `{"payload":"<base64>","signature":"<base64>"}`) for this package.
pub fn check_record(record: &[u8], uid: u32, sha256: &[u8; 32]) -> Result<Approval> {
    check_record_with(STORE_KEYS, record, uid, sha256)
}

/// The store's approval of this package: NEOSTORE's copy in [`APPROVALS`], else the one kept with the installed
/// package (a side-load of the same bytes, NS16). `None`: a side-load.
pub fn find_approval(fs: &mut dyn Fs, uid: u32, sha256: &[u8; 32]) -> Option<Approval> {
    find_with(STORE_KEYS, fs, uid, sha256)
}

fn check_record_with(
    keys: &[[u8; 32]],
    record: &[u8],
    uid: u32,
    sha256: &[u8; 32],
) -> Result<Approval> {
    let (mut payload, mut sig) = (None, None);
    for (key, value) in json::object(record).ok_or(Error::Corrupt)? {
        match (key.as_str(), value) {
            ("payload", json::Value::Str(s)) => payload = unbase64(&s),
            ("signature", json::Value::Str(s)) => sig = unbase64(&s),
            _ => {}
        }
    }
    verify_with(
        keys,
        &payload.ok_or(Error::Corrupt)?,
        &sig.ok_or(Error::Corrupt)?,
        uid,
        sha256,
    )
}

fn find_with(keys: &[[u8; 32]], fs: &mut dyn Fs, uid: u32, sha256: &[u8; 32]) -> Option<Approval> {
    let sidecar = fs.read(&format!("{APPROVALS}{}.json", hex(sha256))).ok();
    let kept = read_record(fs, uid).ok().and_then(|r| r.approval);
    sidecar
        .into_iter()
        .chain(kept.map(String::into_bytes))
        .find_map(|r| check_record_with(keys, &r, uid, sha256).ok())
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (Go's `encoding/json` for `[]byte`).
fn base64(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            s.push(if i <= c.len() {
                BASE64[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_suffix("==").or(s.strip_suffix('=')).unwrap_or(s);
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        acc = (acc << 6 | BASE64.iter().position(|b| *b == c)? as u32) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Verifies the index's `X-Neo-Sig` over the exact body bytes.
pub fn verify_index(body: &[u8], sig: &[u8]) -> bool {
    verify_sig(STORE_KEYS, body, sig)
}

/// The SHA-256 of a package file.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

fn verify_sig(keys: &[[u8; 32]], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = ed25519_compact::Signature::from_slice(sig) else {
        return false;
    };
    keys.iter().any(|k| {
        ed25519_compact::PublicKey::new(*k)
            .verify(msg, &sig)
            .is_ok()
    })
}

pub(crate) fn verify_with(
    keys: &[[u8; 32]],
    payload: &[u8],
    sig: &[u8],
    uid: u32,
    sha256: &[u8; 32],
) -> Result<Approval> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(payload);
    if !verify_sig(keys, &msg, sig) {
        return Err(Error::Signature);
    }
    let mut a = Approval {
        release_id: 0,
        app_id: String::new(),
        uid: 0,
        system_caps: 0,
        record: format!(
            r#"{{"payload":"{}","signature":"{}"}}"#,
            base64(payload),
            base64(sig)
        ),
    };
    let mut digest = None;
    for (key, value) in json::object(payload).ok_or(Error::Corrupt)? {
        match (key.as_str(), value) {
            ("release_id", json::Value::Num(n)) => a.release_id = n,
            ("app_id", json::Value::Str(s)) => a.app_id = s,
            ("uid", json::Value::Num(n)) => a.uid = u32::try_from(n).map_err(|_| Error::Corrupt)?,
            ("sha256", json::Value::Str(s)) => digest = unhex::<32>(&s),
            ("approved_system_caps", json::Value::Arr(names)) => {
                for n in names {
                    a.system_caps |= cap_bit(&n).ok_or(Error::Corrupt)?;
                }
            }
            _ => {}
        }
    }
    if a.uid != uid || digest.as_ref() != Some(sha256) {
        return Err(Error::Mismatch);
    }
    Ok(a)
}

/// Just enough JSON for the approval record: one flat object of strings, unsigned integers and string arrays.
mod json {
    use alloc::string::String;
    use alloc::vec::Vec;

    pub enum Value {
        Str(String),
        Num(u64),
        Arr(Vec<String>),
    }

    struct P<'a> {
        s: &'a [u8],
        i: usize,
    }

    impl P<'_> {
        fn ws(&mut self) {
            while self.s.get(self.i).is_some_and(|c| c.is_ascii_whitespace()) {
                self.i += 1;
            }
        }
        fn eat(&mut self, c: u8) -> Option<()> {
            self.ws();
            (self.s.get(self.i) == Some(&c)).then(|| self.i += 1)
        }
        fn peek(&mut self) -> Option<u8> {
            self.ws();
            self.s.get(self.i).copied()
        }
        fn hex4(&mut self) -> Option<u32> {
            let h = core::str::from_utf8(self.s.get(self.i..self.i + 4)?).ok()?;
            self.i += 4;
            h.chars().try_fold(0, |a, c| Some(a << 4 | c.to_digit(16)?))
        }
        fn string(&mut self) -> Option<String> {
            self.eat(b'"')?;
            let mut out = String::new();
            loop {
                let start = self.i;
                while !matches!(self.s.get(self.i)?, b'"' | b'\\') {
                    self.i += 1;
                }
                out.push_str(core::str::from_utf8(&self.s[start..self.i]).ok()?);
                self.i += 1;
                if self.s[self.i - 1] == b'"' {
                    return Some(out);
                }
                let e = *self.s.get(self.i)?;
                self.i += 1;
                out.push(match e {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let hi = self.hex4()?;
                        let c = if (0xD800..0xDC00).contains(&hi) {
                            (self.s.get(self.i..self.i + 2)? == b"\\u").then_some(())?;
                            self.i += 2;
                            let lo = self.hex4()?;
                            0x10000
                                + ((hi - 0xD800) << 10)
                                + lo.checked_sub(0xDC00).filter(|l| *l < 0x400)?
                        } else {
                            hi
                        };
                        char::from_u32(c)?
                    }
                    _ => return None,
                });
            }
        }
        fn value(&mut self) -> Option<Value> {
            match self.peek()? {
                b'"' => self.string().map(Value::Str),
                b'[' => {
                    self.i += 1;
                    let mut v = Vec::new();
                    if self.eat(b']').is_none() {
                        loop {
                            v.push(self.string()?);
                            if self.eat(b']').is_some() {
                                break;
                            }
                            self.eat(b',')?;
                        }
                    }
                    Some(Value::Arr(v))
                }
                b'0'..=b'9' => {
                    let start = self.i;
                    while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                        self.i += 1;
                    }
                    core::str::from_utf8(&self.s[start..self.i])
                        .ok()?
                        .parse()
                        .ok()
                        .map(Value::Num)
                }
                _ => None,
            }
        }
    }

    pub fn object(s: &[u8]) -> Option<Vec<(String, Value)>> {
        let mut p = P { s, i: 0 };
        let mut out = Vec::new();
        p.eat(b'{')?;
        if p.eat(b'}').is_none() {
            loop {
                let k = p.string()?;
                p.eat(b':')?;
                out.push((k, p.value()?));
                if p.eat(b'}').is_some() {
                    break;
                }
                p.eat(b',')?;
            }
        }
        p.ws();
        (p.i == s.len()).then_some(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    /// The live index (store.neosymbian.org/v1/index, 2026-12-16) and its `X-Neo-Sig` verify with the built-in key.
    #[test]
    fn live_index_verifies() {
        let body = include_bytes!("../tests/data/index-2026-12-16.json");
        let sig = "6674b2f496a4daf54b831114616e514ce7b49047ffb5657f5c930275f26ebe1c\
                   3acec42f3b3f777b57a52a24b5fdfea39e91d8fb1d19b084c28a46d41e170401";
        let sig: Vec<u8> = (0..64)
            .map(|i| u8::from_str_radix(&sig[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert!(verify_index(body, &sig));
        assert!(!verify_index(&body[1..], &sig));
    }

    pub(crate) fn key() -> KeyPair {
        KeyPair::from_seed(Seed::new([7; 32]))
    }

    pub(crate) fn sign(payload: &[u8]) -> Vec<u8> {
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(payload);
        key().sk.sign(msg, None).to_vec()
    }

    // As Go's json.Marshal writes it (release.go ApprovalRecord); `<` escaped as Go does.
    pub(crate) fn payload(uid: u32, sha: &[u8; 32], caps: &str) -> Vec<u8> {
        alloc::format!(
            r#"{{"release_id":12,"app_id":"x-plore","uid":{uid},"vendor":"Lonely Cat \u003cGames\u003e \u00e9\ud83d\ude00","version":"1.2.3","code":10203,"format":"sis","sha256":"{}","size":4,"approved_system_caps":[{caps}]}}"#,
            crate::hex(sha)
        )
        .into_bytes()
    }

    /// An `.npk` approval exactly as the Go server signs it (store server `catalog.SignApproval`, 2026-12-16): the
    /// format is `npk` and the record carries `abi`, which this reader ignores.
    #[test]
    fn go_npk_approval_verifies() {
        let payload = br#"{"release_id":31,"app_id":"npk-tasks","uid":3774873620,"vendor":"Test Vendor","version":"1.0.0","code":3,"format":"npk","abi":"e32-aarch32","sha256":"5d41402abc4b2a76b9719d911017c592ae2d6d1f5bd2c8c4e6a4b1e3e0c4f9a1","size":1234,"approved_system_caps":["ReadDeviceData"]}"#;
        let sig = unhex::<64>("0aace768bb19b5121ebe01839a40b93bebe4afe8d58fbc2479ffdb31aa9eb73c6a28ff49c18bdd38e1db54fd1d8a815152071aa05fc826653a5d2dddd6e25a01").unwrap();
        let sha = unhex::<32>("5d41402abc4b2a76b9719d911017c592ae2d6d1f5bd2c8c4e6a4b1e3e0c4f9a1")
            .unwrap();
        let a = verify_with(&[*key().pk], payload, &sig, 0xE100_0014, &sha).unwrap();
        assert_eq!(
            (a.release_id, a.app_id.as_str(), a.system_caps),
            (31, "npk-tasks", 1 << 4)
        );
    }

    #[test]
    fn approval_verifies_and_checks_the_package() {
        let keys = [*key().pk];
        let sha = sha256(b"pkg!");
        let p = payload(0xE100_0001, &sha, r#""ReadDeviceData","AllFiles""#);
        let a = verify_with(&keys, &p, &sign(&p), 0xE100_0001, &sha).unwrap();
        assert_eq!(
            check_record_with(&keys, a.record.as_bytes(), 0xE100_0001, &sha),
            Ok(a.clone())
        );
        assert_eq!(a.release_id, 12);
        assert_eq!(a.app_id, "x-plore");
        assert_eq!(a.system_caps, 1 << 4 | 1 << 11);
        // another package, another UID, a bad signature, no keys
        assert_eq!(
            verify_with(&keys, &p, &sign(&p), 0xE100_0001, &sha256(b"x")),
            Err(Error::Mismatch)
        );
        assert_eq!(
            verify_with(&keys, &p, &sign(&p), 0xE100_0002, &sha),
            Err(Error::Mismatch)
        );
        let mut bad = sign(&p);
        bad[0] ^= 1;
        assert_eq!(
            verify_with(&keys, &p, &bad, 0xE100_0001, &sha),
            Err(Error::Signature)
        );
        assert_eq!(
            verify_approval(&p, &sign(&p), 0xE100_0001, &sha),
            Err(Error::Signature)
        );
        // no domain prefix: not an approval
        let raw = key().sk.sign(&p, None).to_vec();
        assert_eq!(
            verify_with(&keys, &p, &raw, 0xE100_0001, &sha),
            Err(Error::Signature)
        );
        // an unknown capability name
        let p = payload(0xE100_0001, &sha, r#""Root""#);
        assert_eq!(
            verify_with(&keys, &p, &sign(&p), 0xE100_0001, &sha),
            Err(Error::Corrupt)
        );
    }

    /// NeoDebug 0.1.1's record as `/v1/apps/neodebug` served it (2026-12-16), with the store's key.
    #[test]
    fn live_record_checks() {
        let rec = include_bytes!("../tests/data/approval-neodebug-0.1.1.json");
        let sha = unhex::<32>("d5a90db4801600b6f8073cb396620b4d198d13453948be6de500c49afbc40643")
            .unwrap();
        let a = check_record(rec, 0xE000_8A68, &sha).unwrap();
        assert_eq!(
            (a.release_id, a.app_id.as_str(), a.system_caps),
            (1, "neodebug", 0)
        );
        // the kept copy is the record itself, and checks again
        assert_eq!(a.record.as_bytes(), rec);
        assert_eq!(check_record(a.record.as_bytes(), 0xE000_8A68, &sha), Ok(a));
        let mut other = sha;
        other[31] ^= 1;
        assert_eq!(check_record(rec, 0xE000_8A68, &other), Err(Error::Mismatch));
        assert_eq!(check_record(rec, 0xE000_8A69, &sha), Err(Error::Mismatch));
    }

    #[test]
    fn record_garbage() {
        let sha = sha256(b"pkg!");
        let p = payload(0xE100_0001, &sha, "");
        let good = alloc::format!(
            r#"{{"payload":"{}","signature":"{}"}}"#,
            base64(&p),
            base64(&sign(&p))
        );
        let keys = [*key().pk];
        assert!(check_record_with(&keys, good.as_bytes(), 0xE100_0001, &sha).is_ok());
        for bad in [
            "",
            "{",
            r#"{"payload":"eyJ9"}"#,
            r#"{"payload":"e$J9","signature":"AA=="}"#,
            r#"{"payload":"eyJ9x","signature":"AA=="}"#,
            r#"{"payload":1,"signature":"AA=="}"#,
            "[]",
        ] {
            assert_eq!(
                check_record_with(&keys, bad.as_bytes(), 0xE100_0001, &sha),
                Err(Error::Corrupt),
                "{bad}"
            );
        }
        // valid base64 but not the signed bytes
        let swapped = good.replace(&base64(&p)[..4], "AAAA");
        assert_eq!(
            check_record_with(&keys, swapped.as_bytes(), 0xE100_0001, &sha),
            Err(Error::Signature)
        );
    }

    #[test]
    fn base64_round_trip() {
        for n in 0..8 {
            let d: Vec<u8> = (0..n).map(|i| (i * 77 + 3) as u8).collect();
            assert_eq!(unbase64(&base64(&d)), Some(d));
        }
        assert_eq!(base64(b"hi!?"), "aGkhPw==");
    }

    #[test]
    fn find_sidecar_then_kept_record() {
        use crate::fs::MemFs;
        use crate::record::{Record, tests::record};
        let keys = [*key().pk];
        let sha = sha256(b"pkg!");
        let p = payload(0xE100_0001, &sha, "");
        let good = verify_with(&keys, &p, &sign(&p), 0xE100_0001, &sha).unwrap();
        let mut fs = MemFs::new();
        assert_eq!(find_with(&keys, &mut fs, 0xE100_0001, &sha), None);
        let sidecar = alloc::format!("{APPROVALS}{}.json", hex(&sha));
        // a broken sidecar is no approval
        fs.put(&sidecar, b"{}");
        assert_eq!(find_with(&keys, &mut fs, 0xE100_0001, &sha), None);
        fs.put(&sidecar, good.record.as_bytes());
        assert_eq!(
            find_with(&keys, &mut fs, 0xE100_0001, &sha),
            Some(good.clone())
        );
        // NEOSTORE's copy gone: the installed package's copy still approves the same bytes, not others
        fs.files.clear();
        let mut r = record();
        r.approval = Some(good.record.clone());
        fs.put(&Record::path(r.uid), r.to_text().as_bytes());
        assert_eq!(find_with(&keys, &mut fs, 0xE100_0001, &sha), Some(good));
        assert_eq!(
            find_with(&keys, &mut fs, 0xE100_0001, &sha256(b"other")),
            None
        );
    }

    #[test]
    fn index_signature() {
        let keys = [*key().pk];
        let body = br#"{"apps":[]}"#;
        let sig = key().sk.sign(body, None);
        assert!(verify_sig(&keys, body, sig.as_ref()));
        assert!(!verify_sig(&keys, b"{}", sig.as_ref()));
        assert!(!verify_index(body, sig.as_ref()));
    }

    #[test]
    fn json_rejects_garbage() {
        for s in [
            &b"{"[..],
            b"{\"a\":1,}",
            b"{\"a\":-1}",
            b"{\"a\":\"\\x\"}",
            b"{} x",
            b"{\"a\":\"\\ud800\"}",
        ] {
            assert!(json::object(s).is_none(), "{:?}", core::str::from_utf8(s));
        }
        let v = json::object(br#" { "a" : [ ] , "b":"\u00e9\ud83d\ude00\n" } "#).unwrap();
        assert!(matches!(&v[1].1, json::Value::Str(s) if s == "\u{e9}\u{1F600}\n"));
    }
}
