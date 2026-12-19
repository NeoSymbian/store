// SPDX-License-Identifier: Apache-2.0
//! The offline copy of the index (docs store.md "The pipeline" 1): the last body whose `X-Neo-Sig` verified, kept in
//! NEOSTORE's private folder with its signature, so Discover works without a network ([`offline`] board). The copy
//! is checked again when it is read: a file changed on the card is ignored.

use alloc::vec::Vec;

use crate::model::{Summary, parse_index};

pub const DIR: &str = "C:\\private\\e0009001\\";
pub const INDEX: &str = "C:\\private\\e0009001\\index.json";
/// The raw 64-byte Ed25519 signature (not base64).
pub const SIG: &str = "C:\\private\\e0009001\\index.sig";
/// Development updates' index (`channel=dev`) and its signature, kept apart so switching shows the right one offline.
pub const INDEX_DEV: &str = "C:\\private\\e0009001\\index-dev.json";
pub const SIG_DEV: &str = "C:\\private\\e0009001\\index-dev.sig";

/// The cached index's files, `(index, signature)`, for Development updates on or off.
pub fn paths(dev: bool) -> (&'static str, &'static str) {
    if dev {
        (INDEX_DEV, SIG_DEV)
    } else {
        (INDEX, SIG)
    }
}

/// The phone API's query for the index and an app's page: `?channel=dev` with Development updates, and the shell's
/// protocol (`MAJOR.MINOR`) when known, so the server leaves out releases this phone can't run.
pub fn query(dev: bool, protocol: Option<(u8, u8)>) -> alloc::string::String {
    let mut q = alloc::string::String::new();
    if dev {
        q += "channel=dev";
    }
    if let Some((major, minor)) = protocol {
        if !q.is_empty() {
            q.push('&');
        }
        q += &alloc::format!("protocol={major}.{minor}");
    }
    if !q.is_empty() {
        q.insert(0, '?');
    }
    q
}
/// The store's approval records, one per package by its sha256 ([`approval_path`]).
pub const APPROVALS: &str = "C:\\private\\e0009001\\approvals\\";

/// An index fresh from STOREGET: `sig_b64` is the `x-neo-sig` header. The apps when the signature holds; then the
/// caller writes `body` to [`INDEX`] and the returned signature to [`SIG`].
pub fn accept(body: &[u8], sig_b64: &str) -> Option<(Vec<Summary>, Vec<u8>)> {
    let sig = crate::base64(sig_b64)?;
    inst_core::verify_index(body, &sig).then_some(())?;
    Some((parse_index(body)?, sig))
}

/// The cached index, read back from [`INDEX`] and [`SIG`].
pub fn load(body: &[u8], sig: &[u8]) -> Option<Vec<Summary>> {
    inst_core::verify_index(body, sig).then_some(())?;
    parse_index(body)
}

/// Where NEOINST looks for a package's approval (ST7 contracts): `C:\private\e0009001\approvals\<sha256>.json`.
pub fn approval_path(sha256: &str) -> Option<alloc::string::String> {
    crate::is_sha256(sha256).then(|| alloc::format!("{APPROVALS}{sha256}.json"))
}

/// The record's file content: the release's `approval` object exactly as the server sends it
/// (`{"payload":"<base64>","signature":"<base64>"}`; base64 has nothing JSON escapes, so this is byte for byte what
/// Go's `json.Marshal` wrote).
pub fn approval_json(payload: &str, signature: &str) -> alloc::string::String {
    alloc::format!(
        "{{\"payload\":{},\"signature\":{}}}",
        crate::json::quote(payload),
        crate::json::quote(signature)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = include_bytes!("../tests/data/index.json");
    const SIG_B64: &str = include_str!("../tests/data/index.sig.b64");

    #[test]
    fn channel_paths_and_query() {
        assert_eq!(paths(false), (INDEX, SIG));
        assert_eq!(paths(true), (INDEX_DEV, SIG_DEV));
        assert_eq!(query(false, None), "");
        assert_eq!(query(true, None), "?channel=dev");
        assert_eq!(query(false, Some((1, 25))), "?protocol=1.25");
        assert_eq!(query(true, Some((1, 25))), "?channel=dev&protocol=1.25");
    }

    #[test]
    fn live_index_is_accepted_and_reloads() {
        let (apps, sig) = accept(BODY, SIG_B64).unwrap();
        assert_eq!(apps[0].id, "neodebug");
        assert_eq!(sig.len(), 64);
        assert_eq!(load(BODY, &sig).unwrap(), apps);
        // a changed body or signature is refused
        let mut body = BODY.to_vec();
        body[10] ^= 1;
        assert!(accept(&body, SIG_B64).is_none());
        assert!(load(&body, &sig).is_none());
        assert!(accept(BODY, "AAAA").is_none());
    }

    #[test]
    fn approval_file_is_the_object_as_received() {
        let app = include_bytes!("../tests/data/neodebug.json");
        let d = crate::model::parse_detail(app, "en").unwrap();
        let r = d.release().unwrap();
        let (p, s) = r.approval.as_ref().unwrap();
        let text = core::str::from_utf8(app).unwrap();
        let file = approval_json(p, s);
        assert!(text.contains(&file), "the same bytes as the API's");
        assert_eq!(
            approval_path(&r.sha256).unwrap(),
            "C:\\private\\e0009001\\approvals\\d5a90db4801600b6f8073cb396620b4d198d13453948be6de500c49afbc40643.json"
        );
        assert!(approval_path("../x").is_none());
        // and it carries a valid store approval for this package
        let payload = crate::base64(p).unwrap();
        let sig = crate::base64(s).unwrap();
        let mut sha = [0u8; 32];
        for (i, b) in sha.iter_mut().enumerate() {
            *b = u8::from_str_radix(&r.sha256[2 * i..2 * i + 2], 16).unwrap();
        }
        let a = inst_core::verify_approval(&payload, &sig, r.uid, &sha).unwrap();
        assert_eq!(a.app_id, "neodebug");
    }
}
