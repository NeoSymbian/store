// SPDX-License-Identifier: Apache-2.0
//! The fields NEOINST checks in an E32 image header (`E32ImageHeaderV`, kernel `f32image.h`; build's
//! `emitter/e32image.py` writes it): the UIDs and the `SSecurityInfo` at offset 128.

/// `KExecutableImageUidValue`: uid1 of an EXE.
pub const UID1_EXE: u32 = 0x1000_007A;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E32Info {
    pub uid1: u32,
    pub uid2: u32,
    pub uid3: u32,
    pub sid: u32,
    pub vid: u32,
    /// The two capability words, word 1 << 32.
    pub caps: u64,
}

impl E32Info {
    pub fn is_exe(&self) -> bool {
        self.uid1 == UID1_EXE
    }
}

/// Reads a V-format header (every image since Symbian 9); `None` for anything else.
pub fn parse(data: &[u8]) -> Option<E32Info> {
    let word = |off: usize| Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?));
    // iSignature 'EPOC' at 16; iFlags at 44, header format in bits 24-27: 2 = V (has iS).
    if word(16)? != 0x434F_5045 || (word(44)? >> 24) & 0xF != 2 {
        return None;
    }
    Some(E32Info {
        uid1: word(0)?,
        uid2: word(4)?,
        uid3: word(8)?,
        sid: word(128)?,
        vid: word(132)?,
        caps: u64::from(word(140)?) << 32 | u64::from(word(136)?),
    })
}

#[cfg(test)]
pub(crate) fn image(uid1: u32, sid: u32, vid: u32, caps: u64) -> alloc::vec::Vec<u8> {
    let mut h = alloc::vec![0u8; 156];
    for (off, v) in [
        (0, uid1),
        (8, sid),
        (16, 0x434F_5045),
        (44, 0x0200_0028),
        (128, sid),
        (132, vid),
        (136, caps as u32),
        (140, (caps >> 32) as u32),
    ] {
        h[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_security_info() {
        let i = parse(&image(UID1_EXE, 0xE100_0001, 7, 1 << 13 | 1 << 33)).unwrap();
        assert_eq!(
            (i.uid3, i.sid, i.vid, i.caps),
            (0xE100_0001, 0xE100_0001, 7, 1 << 13 | 1 << 33)
        );
        assert!(i.is_exe());
        let mut j = image(UID1_EXE, 1, 0, 0);
        j[47] = 1; // format J: no security info
        assert_eq!(parse(&j), None);
        assert_eq!(parse(&j[..100]), None);
        assert_eq!(parse(b"not an image"), None);
    }
}
