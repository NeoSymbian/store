// SPDX-License-Identifier: Apache-2.0
//! NEOINST's link to the UI server: a service of the shell (protocol 1.19) keeps a session open, or the shell's
//! `keep_resident` waits for it, and leaves on `Quit`.
// shortcut: no progress card in the shade yet; NEOSTORE/Files show WATCH's progress themselves (ST7/ST10)

use alloc::rc::Rc;
use e32::ipc::{Session, TIpcArgs, TVersion};
use e32::sys::{TPtr8, TPtrC8};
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

/// The shell's protocol version (`SHELL_VERSION`, 1.22+); `(1, 21)` for an older shell, which can't answer it.
pub fn shell_version(session: &Session) -> (u8, u8) {
    session
        .send_receive(proto::SHELL_VERSION, &TIpcArgs::new())
        .ok()
        .and_then(proto::ShellVersion::decode)
        .map_or((1, 21), |v| (v.major, v.minor))
}

/// neoui 1.25 `SETTINGS_ACTION` 15/16 (store ST13); the constants are local until the neoui-proto pin has them.
pub const ACTION_UPDATE_HOLD: i32 = 15;
pub const ACTION_UPDATE_RELEASE: i32 = 16;

/// `ACTION_UPDATE_HOLD`/`RELEASE` for the app with secure ID `sid`: 0, or the shell's error (`KErrInUse` while
/// the app is still running).
pub fn update(session: &Session, action: i32, sid: u32) -> Result<i32, i32> {
    let b = sid.to_le_bytes();
    let req = TPtrC8::new(&b);
    let mut args = TIpcArgs::new();
    args.int(0, action).desc8(1, &req);
    session.send_receive(proto::SETTINGS_ACTION, &args)
}
