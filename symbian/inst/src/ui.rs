// SPDX-License-Identifier: Apache-2.0
//! NEOINST's link to the UI server: a service of the shell (protocol 1.19) keeps a session open, or the shell's
//! `keep_resident` waits for it, and leaves on `Quit`.
// shortcut: no progress card in the shade yet; NEOSTORE/Files show WATCH's progress themselves (ST7/ST10)

use alloc::rc::Rc;
use e32::ipc::{Session, TIpcArgs, TVersion};
use e32::sys::TPtr8;
use neoui_proto::ipc::{self as proto, AppEvent};

pub fn connect() -> Result<Rc<Session>, i32> {
    let (major, minor) = proto::VERSION;
    Session::connect(
        proto::SERVER,
        TVersion {
            major,
            minor,
            build: 0,
        },
    )
    .map(Rc::new)
}

pub async fn next_event(session: Rc<Session>) -> Result<AppEvent, i32> {
    let mut ev = [0u8; proto::EVENT_LEN];
    {
        let mut des = TPtr8::new(&mut ev);
        let mut args = TIpcArgs::new();
        args.des8(0, &mut des);
        session.send(proto::NEXT_EVENT, &args).await?;
    }
    AppEvent::decode(&ev).ok_or(-6) // KErrArgument
}
