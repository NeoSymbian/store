// SPDX-License-Identifier: Apache-2.0
//! NEOSTORE's own settings (the `settings` board) and its recent searches, as `key=value` lines in
//! `C:\private\e0009001\settings.txt`.

use alloc::string::String;
use alloc::vec::Vec;

pub const PATH: &str = "C:\\private\\e0009001\\settings.txt";
/// How many recent searches are kept.
pub const RECENT: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Update apps automatically (over Wi-Fi, while charging).
    pub auto_update: bool,
    /// Use mobile data (else Wi-Fi only).
    pub mobile_data: bool,
    /// Where new apps go: b'C' or b'E'.
    pub drive: u8,
    pub show_classic: bool,
    /// Development updates (NS18): the Dev channel's builds of the built-in apps.
    pub dev: bool,
    pub recent: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_update: true,
            mobile_data: false,
            drive: b'C',
            show_classic: true,
            dev: false,
            recent: Vec::new(),
        }
    }
}

impl Settings {
    /// Unknown keys and bad values keep their defaults.
    pub fn parse(text: &str) -> Self {
        let mut s = Settings::default();
        for (k, v) in text.lines().filter_map(|l| l.split_once('=')) {
            let on = v == "1";
            match k {
                "auto_update" => s.auto_update = on,
                "mobile_data" => s.mobile_data = on,
                "drive" if v == "C" || v == "E" => s.drive = v.as_bytes()[0],
                "show_classic" => s.show_classic = on,
                "dev" => s.dev = on,
                "recent" if !v.is_empty() => s.recent.push(v.into()),
                _ => {}
            }
        }
        s.recent.truncate(RECENT);
        s
    }

    pub fn to_text(&self) -> String {
        let b = |on: bool| if on { '1' } else { '0' };
        let mut out = alloc::format!(
            "auto_update={}\nmobile_data={}\ndrive={}\nshow_classic={}\ndev={}\n",
            b(self.auto_update),
            b(self.mobile_data),
            self.drive as char,
            b(self.show_classic),
            b(self.dev)
        );
        for r in &self.recent {
            out.push_str("recent=");
            out.push_str(&r.replace(['\n', '\r'], " "));
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = Settings {
            auto_update: false,
            mobile_data: true,
            drive: b'E',
            show_classic: false,
            dev: true,
            recent: alloc::vec!["frozen".into(), "file\nmanager".into()],
        };
        let back = Settings::parse(&s.to_text());
        assert_eq!(back.recent, ["frozen", "file manager"]);
        assert_eq!(
            (
                back.auto_update,
                back.mobile_data,
                back.drive,
                back.show_classic,
                back.dev
            ),
            (false, true, b'E', false, true)
        );
        assert_eq!(Settings::parse("drive=Z\nnoise\n"), Settings::default());
    }
}
