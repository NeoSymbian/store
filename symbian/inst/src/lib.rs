// SPDX-License-Identifier: Apache-2.0
//! NEOINST.EXE (0xE0009002, docs apps/store.md ST6): the resident installer server, the only writer of `\sys\bin`,
//! `\resource` and the package records. Serves inst-ipc 1.0 (`inst_ipc`).
#![no_std]
extern crate alloc;

fn main() -> i32 {
    0
}
e32::main!(main);
