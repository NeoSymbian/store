// SPDX-License-Identifier: GPL-3.0-only
//! NEOSTORE's screens (Slint, no_std): the generated component [`StoreApp`] and its globals (`Store`, `Theme`, `Kit`,
//! `Scroll`, `KeyboardFocus`), and the rows and pages made from store-core's model ([`view`]). NEOSTORE.EXE
//! (symbian/store) and the host snapshot tests drive the same UI.
#![no_std]

extern crate alloc;

pub mod view;

slint::include_modules!();
