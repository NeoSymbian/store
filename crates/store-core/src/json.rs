// SPDX-License-Identifier: Apache-2.0
//! A small JSON reader for the store API's replies (no_std + alloc): objects keep their key order, numbers are `f64`
//! (every number the API sends fits: ids, uids, sizes and codes are below 2^53).

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

/// Nesting deeper than this is refused (the API nests four levels).
const DEPTH: usize = 32;

impl Value {
    /// The value of `key` in an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    /// A string field, `""` when it is missing or null.
    pub fn text(&self, key: &str) -> String {
        self.str(key).map(String::from).unwrap_or_default()
    }
    pub fn num(&self, key: &str) -> Option<f64> {
        match self.get(key)? {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }
    /// A whole non-negative number field.
    pub fn u64(&self, key: &str) -> Option<u64> {
        self.num(key)
            .filter(|n| *n >= 0.0 && *n <= 9.007_199_254_740_992e15 && *n == (*n as u64) as f64)
            .map(|n| n as u64)
    }
    pub fn arr(&self, key: &str) -> &[Value] {
        match self.get(key) {
            Some(Value::Arr(a)) => a,
            _ => &[],
        }
    }
    /// The strings of an array field.
    pub fn strs(&self, key: &str) -> Vec<String> {
        self.arr(key)
            .iter()
            .filter_map(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect()
    }
}

/// Parses one JSON document (whitespace around it allowed).
pub fn parse(s: &[u8]) -> Option<Value> {
    let mut p = P { s, i: 0 };
    let v = p.value(0)?;
    p.ws();
    (p.i == s.len()).then_some(v)
}

/// A JSON string literal for `s` (for writing the approval record and the settings).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&alloc::format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl P<'_> {
    fn ws(&mut self) {
        while self.s.get(self.i).is_some_and(|c| b" \t\r\n".contains(c)) {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.s.get(self.i).copied()
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        (self.peek()? == c).then(|| self.i += 1)
    }
    fn lit(&mut self, word: &[u8], v: Value) -> Option<Value> {
        (self.s.get(self.i..self.i + word.len())? == word).then(|| {
            self.i += word.len();
            v
        })
    }
    fn hex4(&mut self) -> Option<u32> {
        let h = core::str::from_utf8(self.s.get(self.i..self.i + 4)?).ok()?;
        self.i += 4;
        u32::from_str_radix(h, 16).ok()
    }
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    let ch = match e {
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
                                let lo = self.hex4()?.checked_sub(0xDC00).filter(|l| *l < 0x400)?;
                                0x10000 + ((hi - 0xD800) << 10) + lo
                            } else {
                                hi
                            };
                            char::from_u32(c)?
                        }
                        _ => return None,
                    };
                    let mut b = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                }
                c if c < 0x20 => return None,
                c => out.push(c),
            }
        }
    }
    fn number(&mut self) -> Option<Value> {
        let start = self.i;
        while self
            .s
            .get(self.i)
            .is_some_and(|c| c.is_ascii_digit() || b"+-.eE".contains(c))
        {
            self.i += 1;
        }
        let t = core::str::from_utf8(&self.s[start..self.i]).ok()?;
        // JSON has no leading '+', '.' or empty numbers; Rust's parser would take some of them
        let body = t.strip_prefix('-').unwrap_or(t);
        if !body.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        t.parse().ok().map(Value::Num)
    }
    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > DEPTH {
            return None;
        }
        match self.peek()? {
            b'"' => self.string().map(Value::Str),
            b'n' => self.lit(b"null", Value::Null),
            b't' => self.lit(b"true", Value::Bool(true)),
            b'f' => self.lit(b"false", Value::Bool(false)),
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                if self.eat(b']').is_none() {
                    loop {
                        v.push(self.value(depth + 1)?);
                        if self.eat(b']').is_some() {
                            break;
                        }
                        self.eat(b',')?;
                    }
                }
                Some(Value::Arr(v))
            }
            b'{' => {
                self.i += 1;
                let mut o = Vec::new();
                if self.eat(b'}').is_none() {
                    loop {
                        let k = self.string()?;
                        self.eat(b':')?;
                        o.push((k, self.value(depth + 1)?));
                        if self.eat(b'}').is_some() {
                            break;
                        }
                        self.eat(b',')?;
                    }
                }
                Some(Value::Obj(o))
            }
            _ => self.number(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        let v = parse(br#" {"a":[1,-2.5,true,null],"b":{"c":"\u00e9\ud83d\ude00\n"},"d":1e3} "#)
            .unwrap();
        assert_eq!(
            v.arr("a"),
            &[
                Value::Num(1.0),
                Value::Num(-2.5),
                Value::Bool(true),
                Value::Null
            ]
        );
        assert_eq!(v.get("b").unwrap().str("c"), Some("\u{e9}\u{1F600}\n"));
        assert_eq!(v.u64("d"), Some(1000));
        assert_eq!(v.text("missing"), "");
    }

    #[test]
    fn rejects_garbage() {
        for s in [
            &b"{"[..],
            b"{\"a\":1,}",
            b"[1 2]",
            b"{} x",
            b"\"\\ud800\"",
            b"+1",
            b".5",
            b"nul",
            b"\"a\nb\"",
        ] {
            assert!(parse(s).is_none(), "{:?}", core::str::from_utf8(s));
        }
        let deep = alloc::format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert!(parse(deep.as_bytes()).is_none());
    }

    #[test]
    fn quote_round_trips() {
        let s = "a\"b\\c\nd\u{1}é";
        assert_eq!(parse(quote(s).as_bytes()), Some(Value::Str(s.into())));
    }
}
