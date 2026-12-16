// SPDX-License-Identifier: Apache-2.0
//! Conditions and the install order, as the 2010 installation planner (ProcessInstallBlockL) and expression evaluator
//! do them: a block's files, then its Ifs (the first true branch, recursively), then its embedded packages.

use alloc::vec::Vec;

use crate::{Block, Controller, Error, Expr, Info, Package, ResolvedFile};

/// What conditions ask about the device and the user's choices.
pub trait Env {
    /// The install language the user picked (LANGUAGE, variable 0x1000).
    fn language(&self) -> u32;
    /// A HAL attribute (variables 0..0xFFF); None reads as 0, as HAL::Get errors do.
    fn hal(&self, attr: u32) -> Option<i32>;
    /// The installed version of package `uid` (package(uid), VERSION(uid, …)). When upgrading a package, NEOINST
    /// should answer None for the packages it embedded (the 2010 rule for package()).
    fn installed(&self, uid: u32) -> Option<(u16, u16, u32)>;
    /// The user's choice for option `index` (0-based into [`Info::options`]).
    fn option(&self, index: usize) -> bool;
    /// SUPPORTED_LANGUAGE(lang): the device supports this language.
    fn supported_language(&self, lang: u32) -> bool;
    /// exists("path"): a file on the device, e.g. `z:\system\install\Series60v5.0.sis`.
    fn exists(&self, _path: &str) -> bool {
        false
    }
    /// APPPROP(uid, key) of an installed package (this package's own properties are answered here).
    fn property(&self, _uid: u32, _key: i32) -> Option<i32> {
        None
    }
}

/// A package's files in install order and its embedded packages (in order, each resolved the same way).
#[derive(Debug)]
pub struct Resolved<'p> {
    pub info: &'p Info,
    /// The logo first (when it has a target), then the install blocks' files.
    pub files: Vec<ResolvedFile>,
    pub embedded: Vec<Resolved<'p>>,
}

impl Package<'_> {
    pub fn resolve<'p>(&'p self, env: &dyn Env) -> Result<Resolved<'p>, Error> {
        resolve(&self.controller, env)
    }
}

fn resolve<'p>(c: &'p Controller, env: &dyn Env) -> Result<Resolved<'p>, Error> {
    let mut out = Resolved {
        info: &c.info,
        files: Vec::new(),
        embedded: Vec::new(),
    };
    if let Some(logo) = c.logo.as_ref().filter(|l| !l.target.is_empty()) {
        out.files.push(logo.clone());
    }
    walk(&c.block, &Eval { info: &c.info, env }, &mut out)?;
    Ok(out)
}

fn walk<'p>(block: &'p Block, ev: &Eval, out: &mut Resolved<'p>) -> Result<(), Error> {
    out.files.extend(block.files.iter().cloned());
    for branches in &block.ifs {
        for (condition, body) in branches {
            if ev.truth(condition)? {
                walk(body, ev, out)?;
                break;
            }
        }
    }
    for c in &block.embedded {
        out.embedded.push(resolve(c, ev.env)?);
    }
    Ok(())
}

#[derive(PartialEq)]
enum Value<'e> {
    Int(i32),
    Str(&'e str),
}

struct Eval<'a> {
    info: &'a Info,
    env: &'a dyn Env,
}

const TYPE: Error = Error::Expression("operand type mismatch");
const VERSION_PREFIX: &str = "\\sys\\install\\pkgversion\\?";
const LANGUAGE_PREFIX: &str = "\\sys\\install\\supportedlanguage\\?";

impl Eval<'_> {
    fn truth(&self, e: &Expr) -> Result<bool, Error> {
        Ok(self.int(e)? != 0)
    }

    fn int(&self, e: &Expr) -> Result<i32, Error> {
        match self.eval(e)? {
            Value::Int(v) => Ok(v),
            Value::Str(_) => Err(TYPE),
        }
    }

    fn eval<'e>(&self, e: &'e Expr) -> Result<Value<'e>, Error> {
        let int = |b: bool| Ok(Value::Int(i32::from(b)));
        match e {
            Expr::Binary(op @ 1..=6, l, r) => match (self.eval(l)?, self.eval(r)?) {
                (Value::Int(a), Value::Int(b)) => int(match op {
                    1 => a == b,
                    2 => a != b,
                    3 => a > b,
                    4 => a < b,
                    5 => a >= b,
                    _ => a <= b,
                }),
                (a @ Value::Str(_), b @ Value::Str(_)) if *op <= 2 => int((a == b) == (*op == 1)),
                _ => Err(TYPE),
            },
            // And evaluates both sides (as in 2010), Or stops at a true left side.
            Expr::Binary(7, l, r) => {
                let (a, b) = (self.truth(l)?, self.truth(r)?);
                int(a && b)
            }
            Expr::Binary(8, l, r) => int(self.truth(l)? || self.truth(r)?),
            Expr::Binary(_, uid, key) => {
                let (uid, key) = (self.int(uid)? as u32, self.int(key)?);
                let own = (uid == self.info.uid)
                    .then(|| self.info.properties.iter().find(|p| p.0 == key))
                    .flatten();
                Ok(Value::Int(
                    own.map(|p| p.1)
                        .or_else(|| self.env.property(uid, key))
                        .unwrap_or(0),
                ))
            }
            Expr::Unary(9, l) => int(self.int(l)? == 0),
            Expr::Unary(_, uid) => int(self.env.installed(self.int(uid)? as u32).is_some()),
            Expr::Text(13, s) => Ok(Value::Str(s)),
            Expr::Text(_, s) => int(if let Some(args) = s.strip_prefix(VERSION_PREFIX) {
                self.version(args)
            } else if let Some(lang) = s.strip_prefix(LANGUAGE_PREFIX) {
                lang.parse().is_ok_and(|l| self.env.supported_language(l))
            } else {
                self.env.exists(s)
            }),
            Expr::Int(14, n) => {
                let n = usize::try_from(*n)
                    .ok()
                    .filter(|n| (1..=self.info.options.len()).contains(n));
                int(self
                    .env
                    .option(n.ok_or(Error::Expression("option out of range"))? - 1))
            }
            Expr::Int(15, 0x1000) => Ok(Value::Int(self.env.language() as i32)),
            Expr::Int(15, v @ 0..0x1000) => Ok(Value::Int(self.env.hal(*v as u32).unwrap_or(0))),
            Expr::Int(15, _) => Ok(Value::Int(0)), // 0x1001 RemoteInstall (deprecated) and unknown variables
            Expr::Int(_, n) => Ok(Value::Int(*n)),
        }
    }

    /// VERSION(0xUID,OP,major,minor,build): false when malformed or not installed, as in 2010.
    fn version(&self, args: &str) -> bool {
        let mut parts = args.splitn(5, ',');
        let (Some(uid), Some(op), Some(major), Some(minor), Some(build)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let uid = match uid.strip_prefix("0x").or_else(|| uid.strip_prefix("0X")) {
            Some(hex) if hex.len() == 8 => u32::from_str_radix(hex, 16).ok(),
            _ => None,
        };
        let want = (
            major.parse::<i64>(),
            minor.parse::<i64>(),
            build.parse::<i64>(),
        );
        let (Some(uid), (Ok(major), Ok(minor), Ok(build))) = (uid, want) else {
            return false;
        };
        // shortcut: no `*` wildcard components (TCheckedVersion's -1); upgrade if a real package uses them.
        if !((0..=127).contains(&major)
            && (0..=99).contains(&minor)
            && (0..=32767).contains(&build))
        {
            return false;
        }
        let Some((a, b, c)) = self.env.installed(uid) else {
            return false;
        };
        let have = (i64::from(a), i64::from(b), i64::from(c));
        let want = (major, minor, build);
        match op {
            "ET" => have == want,
            "NE" => have != want,
            "LT" => have < want,
            "LE" => have <= want,
            "GT" => have > want,
            "GE" => have >= want,
            _ => false,
        }
    }
}
