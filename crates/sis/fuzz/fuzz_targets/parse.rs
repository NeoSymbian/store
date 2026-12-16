// SPDX-License-Identifier: Apache-2.0
//! Parse, resolve and read every file of arbitrary bytes: must never panic, hang or allocate without bound.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sis::{Env, Package};

struct Yes(bool);

impl Env for Yes {
    fn language(&self) -> u32 {
        1
    }
    fn hal(&self, attr: u32) -> Option<i32> {
        self.0.then_some(attr as i32)
    }
    fn installed(&self, uid: u32) -> Option<(u16, u16, u32)> {
        self.0.then_some((1, 0, uid))
    }
    fn option(&self, _: usize) -> bool {
        self.0
    }
    fn supported_language(&self, _: u32) -> bool {
        self.0
    }
    fn exists(&self, _: &str) -> bool {
        self.0
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(pkg) = Package::parse(data) else {
        return;
    };
    let _ = pkg.info();
    for env in [Yes(false), Yes(true)] {
        if let Ok(r) = pkg.resolve(&env) {
            for f in &r.files {
                let _ = pkg.read_file(f);
            }
        }
    }
});
