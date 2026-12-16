// SPDX-License-Identifier: Apache-2.0
//! The words the screens show for numbers, capabilities and errors (English; the UI's @tr strings cover the rest).

use alloc::format;
use alloc::string::{String, ToString};

/// `1.4 MB`, `0.8 MB`, `860 KB`, `12 B`.
pub fn size(bytes: u64) -> String {
    if bytes >= 100_000 {
        let tenths = (bytes + 50_000) / 100_000;
        if tenths >= 100_000 {
            format!("{} GB", (tenths + 5_000) / 10_000)
        } else if tenths >= 10_000 {
            let t = (tenths + 500) / 1000;
            format!("{}.{} GB", t / 10, t % 10)
        } else {
            format!("{}.{} MB", tenths / 10, tenths % 10)
        }
    } else if bytes >= 1000 {
        format!("{} KB", bytes.div_ceil(1000))
    } else {
        format!("{bytes} B")
    }
}

/// `4.7`.
pub fn rating(r: f32) -> String {
    let t = (r * 10.0 + 0.5) as u32;
    format!("{}.{}", t / 10, t % 10)
}

/// `860`, `1.2k`, `31k`.
pub fn count(n: u64) -> String {
    match n {
        0..1000 => n.to_string(),
        1000..10_000 => {
            let t = (n + 50) / 100;
            format!("{}.{}k", t / 10, t % 10)
        }
        _ => format!("{}k", (n + 500) / 1000),
    }
}

/// What a capability lets an app do (the `consent` and `about` boards).
pub fn cap(name: &str) -> &'static str {
    match name {
        "NetworkServices" => "Use the internet (Wi-Fi, mobile data)",
        "LocalServices" => "Use Bluetooth and USB",
        "ReadUserData" => "Read your contacts and calendar",
        "WriteUserData" => "Change your contacts and calendar",
        "Location" => "Know where the phone is",
        "UserEnvironment" => "Use the camera and the microphone",
        "ReadDeviceData" => "Read the phone's settings (store review)",
        "WriteDeviceData" => "Change the phone's settings (store review)",
        "AllFiles" => "Read every file on the phone (store review)",
        "TCB" => "Change the system's own files (store review)",
        _ => "A system capability (store review)",
    }
}

/// `C: Phone memory` / `E: Mass memory`.
pub fn drive(d: u8) -> &'static str {
    if d == b'E' {
        "E: Mass memory"
    } else {
        "C: Phone memory"
    }
}

/// What failed, for `install-error`; "Nothing was changed" holds because NEOINST rolls back (ST6).
pub fn error(code: i32) -> String {
    if let Some(status) = storeget_status(code) {
        return format!("The store answered HTTP {status}. Try again later.");
    }
    let why = match code {
        -46 => "The package isn't signed for this phone, or the store's approval doesn't match it.",
        -20 => "The package signature doesn't match the store index (sha256 mismatch).",
        -26 => "There isn't enough free space on the drive.",
        -14 => "Another install is running. Try again when it ends.",
        -1 | -12 => "The package file isn't there any more.",
        -3 => "The install was cancelled.",
        -5 => "This kind of package can't be installed yet.",
        -18 | -21 => "The drive isn't ready. Check the memory card.",
        -33 | -34 | -36 | -191 | -5120..=-5100 => {
            "The connection failed. Check Wi-Fi or mobile data."
        }
        _ => return format!("Error {code}. Nothing was changed on the phone."),
    };
    format!("{why} Nothing was changed on the phone.")
}

fn storeget_status(code: i32) -> Option<i32> {
    (code <= -1100 && code > -1600).then_some(-1000 - code)
}

/// A VERIFY `problem=` line as the error's text.
pub fn problem(p: &str) -> String {
    let mut s = String::from("It can't be installed: ");
    s.push_str(p);
    if !p.ends_with('.') {
        s.push('.');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(size(1_390_632), "1.4 MB");
        assert_eq!(size(800_000), "0.8 MB");
        assert_eq!(size(860_000 / 10), "86 KB");
        assert_eq!(size(12), "12 B");
        assert_eq!(size(21_000_000_000), "21 GB");
        assert_eq!(size(5_140_000_000), "5.1 GB");
        assert_eq!(rating(4.66), "4.7");
        assert_eq!(rating(4.0), "4.0");
        assert_eq!(count(860), "860");
        assert_eq!(count(1234), "1.2k");
        assert_eq!(count(31_400), "31k");
    }

    #[test]
    fn errors() {
        assert!(error(-20).contains("sha256 mismatch"));
        assert!(error(-1404).contains("HTTP 404"));
        assert!(error(-99).starts_with("Error -99"));
        assert_eq!(problem("Older"), "It can't be installed: Older.");
    }
}
