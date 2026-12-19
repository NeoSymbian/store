// SPDX-License-Identifier: GPL-3.0-only
//! NEOSTORE's two worker threads: `fetch` does STOREGET's GETs (the index, app pages, icons, screenshots), `inst` the
//! install pipeline (STOREGET's DOWNLOAD and WATCH, NEOINST's VERIFY, INSTALL, UNINSTALL, LIST). Both clients block,
//! and the UI thread must keep drawing, so each worker owns its sessions and the UI thread polls [`Worker::take`]
//! while one is busy.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use e32::ipc::{Session, TIpcArgs, TVersion};
use e32::process::Process;
use e32::sync::{Mutex, Semaphore};
use e32::sys::{TPtr8, TPtrC8};
use inst_client::Client;
use storeget_ipc::{FINISHED, MAX_REPLY, NAME, ORIGIN, SID, VERSION, op};

const STACK: i32 = 32 << 10;
const KERR_NOT_FOUND: i32 = -1;
const KERR_OVERFLOW: i32 = -9;
const KERR_SERVER_TERMINATED: i32 = -15;
const KERR_DIED: i32 = -13;
/// The largest body asked for (a 200-app index is ~60 KB; a screenshot at 360 px wide ~600 KB).
const BODY_MAX: usize = 4 << 20;

/// What a GET is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tag {
    Index,
    Featured,
    /// `/v1/apps/{id}`
    Detail(String),
    /// An app's icon, by app id.
    Icon(String),
    /// An app's screenshot: the app id and its place.
    Shot(String, usize),
    /// A page of an app's reviews (ST8), by its path.
    Reviews(String),
}

pub enum Job {
    Get {
        path: String,
        tag: Tag,
    },
    Download {
        sha256: String,
    },
    Verify(String),
    Install {
        path: String,
        drive: u8,
        caps: u32,
        flags: u32,
    },
    Uninstall(u32),
    List,
    /// A signed rating's JSON to `ORIGIN + path` (storeget-ipc 1.1 POST).
    Post {
        path: String,
        body: String,
    },
    /// A signed app report's JSON to `ORIGIN + path`, with the reply (storeget-ipc 1.2 POST_REPLY, ST21).
    Report {
        path: String,
        body: String,
    },
}

pub struct Got {
    pub body: Vec<u8>,
    /// The `x-neo-sig` header ("" when absent).
    pub sig: String,
    /// The server's `Date` ("" when absent): the clock ratings are signed with.
    pub date: String,
}

pub enum Done {
    Got(Tag, Result<Got, i32>),
    /// STOREGET's progress: bytes done, total.
    Progress(u64, u64),
    /// The package's sha256 and the verified file's path (a cancelled download's error may come after the next
    /// one started: the sha256 tells them apart).
    Downloaded(String, Result<String, i32>),
    Verified(Result<String, i32>),
    /// An INSTALL's or UNINSTALL's WATCH: `phase << 8 | percent`, or the job's error. An error or phase DONE ends it.
    Watched(Result<i32, i32>),
    Listed(Result<String, i32>),
    Posted(Result<(), i32>),
    /// The report's reply body (its tracker), or the error.
    Reported(Result<Vec<u8>, i32>),
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    done: Vec<Done>,
    busy: bool,
    started: bool,
    /// The running download's STOREGET job (0: none), for Cancel.
    download: i32,
}

pub struct Worker {
    q: Mutex<Queue>,
    wake: Semaphore,
}

impl Worker {
    pub fn new() -> Result<&'static Worker, i32> {
        Ok(Box::leak(Box::new(Worker {
            q: Mutex::new(Queue::default())?,
            wake: Semaphore::new(0)?,
        })))
    }

    pub fn post(&'static self, job: Job) {
        let start = {
            let mut q = self.q.lock();
            q.jobs.push_back(job);
            !core::mem::replace(&mut q.started, true)
        };
        if start {
            let r = e32::thread::spawn_with_stack(STACK, move || {
                let mut s = Sessions::default();
                loop {
                    self.wake.wait();
                    loop {
                        let job = {
                            let mut q = self.q.lock();
                            let j = q.jobs.pop_front();
                            q.busy = j.is_some();
                            j
                        };
                        let Some(job) = job else { break };
                        self.run(&mut s, job);
                    }
                }
            });
            if r.is_err() {
                let mut q = self.q.lock();
                q.started = false;
                // nothing will run them: each queued job fails now
                let jobs: Vec<Job> = q.jobs.drain(..).collect();
                q.done.extend(jobs.into_iter().map(|j| failed(j, -4)));
            }
        }
        self.wake.signal();
    }

    pub fn busy(&self) -> bool {
        let q = self.q.lock();
        q.busy || !q.jobs.is_empty() || !q.done.is_empty()
    }

    pub fn take(&self) -> Vec<Done> {
        core::mem::take(&mut self.q.lock().done)
    }

    /// Drop the queued GETs for icons and screenshots (the page they were for is gone).
    pub fn forget_images(&self) {
        self.q.lock().jobs.retain(|j| {
            !matches!(
                j,
                Job::Get {
                    tag: Tag::Icon(_) | Tag::Shot(..),
                    ..
                }
            )
        });
    }

    /// Stop the running download: its WATCH then completes with the error and the worker reports it.
    pub fn cancel_download(&self) {
        let job = self.q.lock().download;
        if job > 0
            && let Ok(g) = Get::connect()
        {
            let _ = g.cancel(job);
        }
    }

    fn push(&self, d: Done) {
        self.q.lock().done.push(d);
    }

    fn run(&self, s: &mut Sessions, job: Job) {
        match job {
            Job::Get { path, tag } => {
                let r = s.get().and_then(|g| g.get(&path));
                s.check(&r);
                self.push(Done::Got(tag, r));
            }
            Job::Download { sha256 } => {
                let r = self.download(s, &sha256);
                s.check(&r);
                self.q.lock().download = 0;
                self.push(Done::Downloaded(sha256, r));
            }
            Job::Verify(path) => {
                let r = s.inst().and_then(|c| c.verify(&path));
                s.check(&r);
                self.push(Done::Verified(r));
            }
            Job::Install {
                path,
                drive,
                caps,
                flags,
            } => {
                let r = s.inst().and_then(|c| c.install(&path, drive, caps, flags));
                self.follow(s, r);
            }
            Job::Uninstall(uid) => {
                let r = s.inst().and_then(|c| c.uninstall(uid));
                self.follow(s, r);
            }
            Job::List => {
                let r = s.inst().and_then(Client::list);
                s.check(&r);
                self.push(Done::Listed(r));
            }
            Job::Post { path, body } => {
                let r = s.get().and_then(|g| g.post(&path, &body));
                s.check(&r);
                self.push(Done::Posted(r));
            }
            Job::Report { path, body } => {
                let r = s.get().and_then(|g| g.post_reply(&path, &body));
                s.check(&r);
                self.push(Done::Reported(r));
            }
        }
    }

    fn download(&self, s: &mut Sessions, sha256: &str) -> Result<String, i32> {
        let g = s.get()?;
        let job = g.download(sha256)?;
        self.q.lock().download = job;
        loop {
            let (r, text) = g.watch(job);
            let (mut done, mut total, mut path) = (0, 0, None);
            for (k, v) in text.lines().filter_map(|l| l.split_once('=')) {
                match k {
                    "done" => done = v.parse().unwrap_or(0),
                    "total" => total = v.parse().unwrap_or(0),
                    "path" if !v.is_empty() => path = Some(String::from(v)),
                    _ => {}
                }
            }
            match r? {
                FINISHED => return path.ok_or(KERR_NOT_FOUND),
                _ => self.push(Done::Progress(done, total)),
            }
        }
    }

    /// NEOINST's WATCH until the job ends, each change reported.
    fn follow(&self, s: &mut Sessions, job: Result<i32, i32>) {
        let job = match job {
            Ok(j) => j,
            Err(e) => {
                s.check::<()>(&Err(e));
                self.push(Done::Watched(Err(e)));
                return;
            }
        };
        loop {
            let r = s.inst().and_then(|c| c.watch(job));
            s.check(&r);
            let end = r.is_err() || r.is_ok_and(|v| (v >> 8) as u8 == inst_ipc::phase::DONE);
            self.push(Done::Watched(r));
            if end {
                return;
            }
        }
    }
}

fn failed(job: Job, e: i32) -> Done {
    match job {
        Job::Get { tag, .. } => Done::Got(tag, Err(e)),
        Job::Download { sha256 } => Done::Downloaded(sha256, Err(e)),
        Job::Verify(_) => Done::Verified(Err(e)),
        Job::Install { .. } | Job::Uninstall(_) => Done::Watched(Err(e)),
        Job::List => Done::Listed(Err(e)),
        Job::Post { .. } => Done::Posted(Err(e)),
        Job::Report { .. } => Done::Reported(Err(e)),
    }
}

/// A worker's sessions, opened on first use and again after the server went away.
#[derive(Default)]
struct Sessions {
    get: Option<Get>,
    inst: Option<Client>,
}

impl Sessions {
    fn get(&mut self) -> Result<&Get, i32> {
        if self.get.is_none() {
            self.get = Some(Get::connect()?);
        }
        Ok(self.get.as_ref().unwrap())
    }

    fn inst(&mut self) -> Result<&Client, i32> {
        if self.inst.is_none() {
            self.inst = Some(Client::connect()?);
        }
        Ok(self.inst.as_ref().unwrap())
    }

    /// A server that died is reconnected (and restarted) by the next job.
    fn check<T>(&mut self, r: &Result<T, i32>) {
        if matches!(r, Err(KERR_SERVER_TERMINATED | KERR_DIED)) {
            *self = Sessions::default();
        }
    }
}

/// storeget-ipc 1.2's client (only NEOSTORE may use STOREGET, so it lives here).
pub struct Get(Session);

impl Get {
    /// Connects to STOREGET, starting it if no server has its name.
    pub fn connect() -> Result<Self, i32> {
        let (major, minor, build) = VERSION;
        let v = TVersion {
            major,
            minor,
            build,
        };
        match Session::connect_checked(NAME, v, SID) {
            Err(KERR_NOT_FOUND) => {}
            r => return r.map(Self),
        }
        let p = Process::spawn("storeget", "")?;
        p.resume();
        // shortcut: polls for the server's name (no rendezvous wait in e32 yet), up to 5 s, as inst-client does
        for _ in 0..50 {
            e32::time::sleep(100_000);
            match Session::connect_checked(NAME, v, SID) {
                Err(KERR_NOT_FOUND) => {}
                r => return r.map(Self),
            }
        }
        Err(KERR_NOT_FOUND)
    }

    /// GET `ORIGIN + path`: the body and its signature header, retried once with the size STOREGET asks for.
    pub fn get(&self, path: &str) -> Result<Got, i32> {
        let url = alloc::format!("{ORIGIN}{path}");
        let u = TPtrC8::new(url.as_bytes());
        let mut size = 64 << 10;
        loop {
            let mut body = vec![0u8; size];
            let mut head = [0u8; 512];
            let (r, hn) = {
                let mut b = TPtr8::new(&mut body);
                let mut h = TPtr8::new(&mut head);
                let mut args = TIpcArgs::new();
                args.desc8(0, &u).des8(1, &mut b).des8(2, &mut h);
                let r = self.0.send_receive(op::GET, &args).map(|_| b.len());
                (r, h.len())
            };
            let head = core::str::from_utf8(&head[..hn]).unwrap_or("");
            match r {
                Ok(n) => {
                    body.truncate(n);
                    let sig = header(head, "x-neo-sig").unwrap_or("").into();
                    let date = header(head, "date").unwrap_or("").into();
                    return Ok(Got { body, sig, date });
                }
                Err(KERR_OVERFLOW) if size < BODY_MAX => {
                    let need = header(head, "need").and_then(|n| n.parse::<usize>().ok());
                    size = need.unwrap_or(size * 4).clamp(size + 1, BODY_MAX);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// POST `body` (JSON) to `ORIGIN + path`: 0 for a 2xx reply, else the HTTP status as `http_error`.
    pub fn post(&self, path: &str, body: &str) -> Result<(), i32> {
        let url = alloc::format!("{ORIGIN}{path}");
        let (u, b) = (TPtrC8::new(url.as_bytes()), TPtrC8::new(body.as_bytes()));
        let mut args = TIpcArgs::new();
        args.desc8(0, &u).desc8(1, &b);
        self.0.send_receive(op::POST, &args).map(drop)
    }

    /// POST `body` (JSON) to `ORIGIN + path` and read the reply (at most [`MAX_REPLY`] bytes): its body for a 2xx
    /// reply, else the HTTP status as `http_error`. An older STOREGET (1.1) answers `KErrNotSupported`.
    pub fn post_reply(&self, path: &str, body: &str) -> Result<Vec<u8>, i32> {
        let url = alloc::format!("{ORIGIN}{path}");
        let (u, b) = (TPtrC8::new(url.as_bytes()), TPtrC8::new(body.as_bytes()));
        // on the heap: the worker's stack is 32 KB
        let mut reply = vec![0u8; MAX_REPLY];
        let n = {
            let mut o = TPtr8::new(&mut reply);
            let mut args = TIpcArgs::new();
            args.desc8(0, &u).desc8(1, &b).des8(2, &mut o);
            self.0.send_receive(op::POST_REPLY, &args)?;
            o.len()
        };
        reply.truncate(n);
        Ok(reply)
    }

    /// Start downloading `/dl/{sha256}`: the job id.
    pub fn download(&self, sha256: &str) -> Result<i32, i32> {
        let url = alloc::format!("{ORIGIN}dl/{sha256}");
        let (u, s) = (TPtrC8::new(url.as_bytes()), TPtrC8::new(sha256.as_bytes()));
        let mut args = TIpcArgs::new();
        args.desc8(0, &u).desc8(1, &s);
        self.0.send_receive(op::DOWNLOAD, &args)
    }

    /// The job's next change: 0 running, [`FINISHED`], or its error; with its `done=…` lines.
    pub fn watch(&self, job: i32) -> (Result<i32, i32>, String) {
        let mut out = [0u8; 512];
        let (r, n) = {
            let mut o = TPtr8::new(&mut out);
            let mut args = TIpcArgs::new();
            args.int(0, job).des8(1, &mut o);
            let r = self.0.send_receive(op::WATCH, &args);
            (r, o.len())
        };
        (r, String::from_utf8_lossy(&out[..n]).into_owned())
    }

    pub fn cancel(&self, job: i32) -> Result<(), i32> {
        let mut args = TIpcArgs::new();
        args.int(0, job);
        self.0.send_receive(op::CANCEL, &args).map(drop)
    }
}

/// A `name: value` line's value (names lower-case).
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}
