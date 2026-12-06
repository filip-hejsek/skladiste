//! Downloads, and the worker that does them: [`download_all`] runs a
//! worker per connection, several at once, and moves files between
//! mirrors.
//!
//! A download worker serves one origin (scheme, host and port) over one
//! connection, which the supervisor opened: fd 0 is that TCP connection,
//! fd 1 a socket to the supervisor, and the origin is an argument. With
//! a second argument `custom-roots`, the supervisor first sends the root
//! certificates on the socket (a `CERT` frame each, in DER, then an empty
//! `DONE`); otherwise the worker uses the built-in ones. No filesystem
//! access, no ioctls, and no other host can be reached.
//!
//! The worker handles a queue: the supervisor sends `ITEM`s (a path each,
//! what continues a file that an earlier connection began, and the
//! version the file is wanted only if it isn't) and the worker answers
//! each, in order, with `START` (what the response head says), the body
//! in `CHUNK`s and `END` (how the request ended: [`http::End`]); for a
//! file that didn't change, only `END`. It makes one request at a time over the connection,
//! which is kept open in between. Each direction of the socket flows one
//! way, and the worker never asks the supervisor for anything.
//!
//! A worker lives as long as its connection: when the server closes it,
//! or after a response that ends it, the worker says so in the `END` of
//! the request under way, if there is one, and exits after a final empty
//! `DONE`, as it does when its input ends. The supervisor connects again
//! and starts a new worker for the files that got no result, continuing
//! the one that was cut off.

use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::CertificateDer;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::http::{self, End, Origin, Resume, Start, Timing, Url};
use crate::jobs::{both, par_map_iter};
use crate::worker::{
    self, BUF_SIZE, CHUNK, DONE, ERROR, MAX_CHUNK, MAX_ERROR, WorkerError, Workers, read_error,
    read_header, sanitize, write_frame,
};

const CERT: u8 = 5;
const ITEM: u8 = 6;
const START: u8 = 7;
const END: u8 = 8;

/// Largest root certificate the worker accepts.
const MAX_CERT: usize = 64 << 10;
/// Largest `ITEM` the worker accepts (a URL is at most 8 KiB).
const MAX_ITEM: usize = 16 << 10;
/// Largest `START` or `END` the supervisor accepts.
const MAX_MESSAGE: usize = MAX_ERROR;

/// Timeout for connecting, and for each read and write once connected.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Files a worker has been sent and not yet answered, at most. With two,
/// the worker has the next file at hand when it finishes one, so there is
/// no round trip per file, and both always fit in the socket's buffer, so
/// sending them never blocks. The second is sent only when the first is
/// about to end ([`Job::ending`]).
const WINDOW: usize = 2;

/// How soon a body must be expected to end, in seconds, for its worker
/// to be sent the next file: more than a round trip between supervisor
/// and worker, and short, as the file is then tied to this connection
/// although another might be free sooner.
const LEAD: f64 = 0.02;

/// How many downloads run at once, and where. Each download is a
/// connection with a worker of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parallel {
    /// Connections at once, at most, in all.
    pub downloads: NonZeroUsize,
    /// Mirrors that a file may go to: the first ones among its URLs that
    /// neither failed it nor were given up. The files of a repo are
    /// shared by that many of its mirrors.
    pub mirrors: NonZeroUsize,
    /// Connections to one origin at once, at most.
    pub per_origin: NonZeroUsize,
    /// Of the connections at once, how many take the smallest files first
    /// (the others the largest), while the smallest file left is one whose
    /// wait for a response takes a good share of its time: its waits then
    /// overlap the large files' bodies: at least a fifth, at the wait and
    /// rate the connection measured. Once one of them finds it isn't,
    /// every connection takes the largest first, so that the files left
    /// for the end are small ones.
    pub small: usize,
}

impl Parallel {
    /// `downloads` at once, spread over that many mirrors where there are
    /// as many, else with more connections to each; all but one take the
    /// smallest files first.
    pub fn new(downloads: NonZeroUsize) -> Self {
        Parallel {
            downloads,
            mirrors: downloads,
            per_origin: downloads,
            small: downloads.get() - 1,
        }
    }
}

impl Default for Parallel {
    /// Five downloads at once, as pacman's `ParallelDownloads` in Arch's
    /// default configuration.
    fn default() -> Self {
        Parallel::new(NonZeroUsize::new(5).unwrap())
    }
}

/// Connections to an origin that may end without progress before the
/// origin is given up.
const MAX_STRIKES: u32 = 3;

/// Longest `Last-Modified` value kept from a worker.
const MAX_LAST_MODIFIED: usize = 100;

/// Longest `ETag` value kept from a worker.
const MAX_ETAG: usize = 256;

/// One request to a worker.
#[derive(Serialize, Deserialize)]
struct Item {
    /// Path and query.
    path: String,
    /// To continue a file instead of fetching it from the beginning.
    resume: Option<Resume>,
    /// If the server sends the whole file where the rest was asked for
    /// (it has another version of it now): take that from the beginning
    /// instead of failing the request.
    restart: bool,
    /// A validator: ask for the file only if the server has another
    /// version.
    unless: Option<String>,
}

/// Where the body of a download goes.
pub trait Sink: Send {
    /// More of the body.
    fn write(&mut self, data: &[u8]) -> Result<()>;

    /// The download starts again from the beginning: drop what was
    /// written.
    fn restart(&mut self) -> Result<()>;
}

impl Sink for Vec<u8> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.extend_from_slice(data);
        Ok(())
    }

    fn restart(&mut self) -> Result<()> {
        self.clear();
        Ok(())
    }
}

/// A file to download.
pub struct Request<S> {
    /// Where the file is, in order of preference: mirrors that have the
    /// same file. At least one.
    pub urls: Vec<Url>,
    /// The download fails if the file is larger. Also taken as its size
    /// where downloads are scheduled by size ([`Parallel::small`]), so it
    /// should be the size where that is known.
    pub max_size: u64,
    /// What to do when the file is to be continued after its connection
    /// broke, and the server has another version of it by then: download
    /// that one from the beginning, or fail. Failing suits a file whose
    /// content is known beforehand (e.g. by a hash), as another version
    /// can't be the one wanted.
    pub restart_if_changed: bool,
    /// A version of the file that the caller has: if the file is
    /// requested from that URL and the server there still has that
    /// version, the download ends without a body, as
    /// [`Downloaded::not_modified`].
    pub unless: Option<Unless>,
    pub sink: S,
}

/// A version of a file at a URL, for [`Request::unless`]. A validator
/// means something only to the server that gave it, so the file is asked
/// for only if it changed only where it is downloaded from that URL.
#[derive(Debug, Clone)]
pub struct Unless {
    /// One of the request's URLs.
    pub url: Url,
    /// [`Downloaded::validator`] of an earlier download from there.
    pub validator: String,
}

/// A finished download.
#[derive(Debug)]
pub struct Downloaded {
    /// Where it came from: one of the request's URLs.
    pub url: Url,
    /// Size of the body, counted by the supervisor.
    pub size: u64,
    /// The server's `Last-Modified` header, if it sent one, with control
    /// characters escaped. Untrusted: for information only.
    pub last_modified: Option<String>,
    /// The server's `ETag` header, likewise.
    pub etag: Option<String>,
    /// A value that only this version of the file has, if the server gave
    /// one (see [`http::Start::validator`]), for [`Request::unless`]: at
    /// most 256 printable ASCII characters. Untrusted like the headers it
    /// comes from.
    pub validator: Option<String>,
    /// The server still has the version [`Request::unless`] named, so
    /// there is no body, and nothing else here applies.
    pub not_modified: bool,
    /// From sending the last request for it to the first bytes of the
    /// response, as the worker measured it ([`Timing::wait`]). Untrusted:
    /// for information only.
    pub wait: Option<Duration>,
}

/// A file being downloaded, on the supervisor's side.
struct Job<S> {
    /// Position among the requests.
    index: usize,
    /// The file on each of its mirrors, in order of preference: the
    /// mirror (an index into [`Stage::mirrors`]) and the URL there.
    urls: Vec<(usize, Url)>,
    /// The mirror it is downloaded from now: an index into `urls`.
    at: usize,
    /// Mirrors that failed the file for good, and why.
    failures: Vec<(usize, anyhow::Error)>,
    max_size: u64,
    restart_if_changed: bool,
    unless: Option<Unless>,
    sink: S,
    /// Bytes of the file in the sink.
    received: u64,
    /// The most bytes any connection to this mirror brought the file to.
    /// Only more than that is progress, so starting again from the
    /// beginning isn't.
    most: u64,
    /// From the response that started the file in the sink: its length,
    /// what continues it, and headers to report.
    length: Option<u64>,
    validator: Option<String>,
    last_modified: Option<String>,
    etag: Option<String>,
    /// Whether the request sent last asked for the rest of the file.
    resuming: bool,
    /// Whether the request sent last asked for the file only if it
    /// changed.
    conditional: bool,
    /// Whether the worker has started the body for that request.
    started: bool,
    /// When it did, and `received` then.
    started_at: Option<(Instant, u64)>,
}

impl<S: Sink> Job<S> {
    fn new(index: usize, request: Request<S>, urls: Vec<(usize, Url)>) -> Self {
        Job {
            index,
            urls,
            at: 0,
            failures: Vec::new(),
            max_size: request.max_size,
            restart_if_changed: request.restart_if_changed,
            unless: request.unless,
            sink: request.sink,
            received: 0,
            most: 0,
            length: None,
            validator: None,
            last_modified: None,
            etag: None,
            resuming: false,
            conditional: false,
            started: false,
            started_at: None,
        }
    }

    /// The file's URL on the mirror it is downloaded from.
    fn url(&self) -> &Url {
        &self.urls[self.at].1
    }

    /// The next request for this file: for the rest of it, if there is
    /// something to continue with, else for the file only if it isn't the
    /// version the caller has, as long as no other version was started.
    fn item(&mut self) -> Item {
        let resume = match &self.validator {
            Some(validator) if self.received > 0 => Some(Resume {
                offset: self.received,
                validator: validator.clone(),
                length: self.length,
            }),
            _ => None,
        };
        let unless = self
            .unless
            .as_ref()
            .filter(|u| self.most == 0 && u.url == *self.url())
            .map(|u| u.validator.clone());
        self.resuming = resume.is_some();
        self.conditional = unless.is_some();
        self.started = false;
        self.started_at = None;
        Item {
            path: self.url().path.clone(),
            resume,
            restart: self.restart_if_changed,
            unless,
        }
    }

    /// The worker starts a body.
    fn start(&mut self, start: Start) -> Result<()> {
        ensure!(!self.started, "worker started a file twice");
        self.started = true;
        if start.continued {
            ensure!(
                self.resuming,
                "worker continued a file that it was to fetch from the beginning"
            );
            self.started_at = Some((Instant::now(), self.received));
            return Ok(());
        }
        // From the beginning: the first request, one that had nothing to
        // continue with, the server has another version now, or the file
        // comes from another mirror.
        if self.received > 0 {
            self.sink.restart().context("starting the file again")?;
            self.received = 0;
        }
        if let Some(length) = start.length
            && length > self.max_size
        {
            return Err(TooLarge(self.max_size).into());
        }
        // The validator goes into a request head later.
        if let Some(v) = &start.validator {
            ensure!(http::is_validator(v), "worker sent a bad validator");
        }
        let keep = |value: Option<String>, max| {
            value
                .filter(|v| v.len() <= max)
                .map(|v| sanitize(&v, false))
        };
        self.started_at = Some((Instant::now(), self.received));
        self.length = start.length;
        self.validator = start.validator;
        self.last_modified = keep(start.last_modified, MAX_LAST_MODIFIED);
        self.etag = keep(start.etag, MAX_ETAG);
        Ok(())
    }

    /// More of the body. Returns whether the file got further than ever
    /// before on this mirror.
    fn data(&mut self, data: &[u8]) -> Result<bool> {
        ensure!(self.started, "worker sent data outside of a file");
        self.received += data.len() as u64;
        if self.received > self.max_size {
            return Err(TooLarge(self.max_size).into());
        }
        self.sink.write(data).context("writing download")?;
        let progress = self.received > self.most;
        self.most = self.most.max(self.received);
        Ok(progress)
    }

    /// Whether the body is expected to end within [`LEAD`] at the rate it
    /// has come so far, so that the worker should have the next file.
    /// Not before: requests aren't pipelined, so the worker can't use it
    /// sooner, and a file sent to a slow connection early could wait there
    /// while others are free (and end the download alone). Bodies of
    /// unknown length always count as ending.
    fn ending(&self) -> bool {
        let Some((at, from)) = self.started_at else {
            return false;
        };
        let Some(length) = self.length else {
            return true;
        };
        let left = length.saturating_sub(self.received) as f64;
        if left == 0.0 {
            return true;
        }
        let rate = (self.received - from) as f64 / at.elapsed().as_secs_f64();
        left <= rate * LEAD
    }

    /// The body is complete.
    fn finish(self) -> Result<(usize, S, Downloaded)> {
        ensure!(self.started, "worker ended a file that it didn't start");
        if let Some(length) = self.length {
            ensure!(
                self.received == length,
                "worker sent {} bytes of a file of {length}",
                self.received
            );
        }
        let downloaded = Downloaded {
            url: self.url().clone(),
            size: self.received,
            last_modified: self.last_modified,
            etag: self.etag,
            validator: self.validator,
            not_modified: false,
            wait: None,
        };
        Ok((self.index, self.sink, downloaded))
    }

    /// The server still has the version the caller has.
    fn not_modified(self) -> Result<(usize, S, Downloaded)> {
        ensure!(
            self.conditional && !self.started,
            "worker said that a file didn't change where it wasn't asked"
        );
        let downloaded = Downloaded {
            url: self.url().clone(),
            size: 0,
            last_modified: None,
            etag: None,
            validator: None,
            not_modified: true,
            wait: None,
        };
        Ok((self.index, self.sink, downloaded))
    }

    /// Positions in `urls` of the mirrors that may take the file now: the
    /// first `at_once` ([`Parallel::mirrors`]) that neither failed it nor
    /// were given up.
    fn eligible<'a>(
        &'a self,
        mirrors: &'a [Mirror],
        at_once: NonZeroUsize,
    ) -> impl Iterator<Item = usize> + 'a {
        (0..self.urls.len())
            .filter(|&at| {
                let m = self.urls[at].0;
                !mirrors[m].given_up && !self.failures.iter().any(|&(f, _)| f == m)
            })
            .take(at_once.get())
    }

    /// Download the file from the mirror at `at` in `urls` from now on.
    /// What continues it on one mirror doesn't on another, so there it
    /// starts again, and only getting further than on that mirror before
    /// is progress.
    fn move_to(&mut self, at: usize) {
        if self.urls[at].0 != self.urls[self.at].0 {
            self.validator = None;
            self.most = 0;
        }
        self.at = at;
    }
}

/// A file is larger than allowed. The mirror is given up: what it serves
/// isn't the file asked for.
#[derive(Debug)]
struct TooLarge(u64);

impl fmt::Display for TooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file is larger than {} bytes", self.0)
    }
}

impl std::error::Error for TooLarge {}

/// An origin that files are downloaded from: a mirror, or the only
/// server of a file.
struct Mirror {
    origin: Origin,
    /// Threads that serve it now, each over a connection of its own.
    threads: usize,
    /// Threads to start for it, for connections that moved here from
    /// slower mirrors.
    incoming: usize,
    /// How fast it serves files, measured in this run.
    speed: Speed,
    /// Mirrors that connections moved to from this one. None moves back
    /// from those, so that noise in the measurements can't make
    /// connections move back and forth.
    moved_to: Vec<usize>,
    /// Connections that ended without progress, in this run. Not reset by
    /// connections that get somewhere in between.
    strikes: u32,
    /// Whether it was given up: no file is downloaded from it any more.
    given_up: bool,
    /// Why, until a file that no mirror is left for takes it for its
    /// error.
    why: Option<anyhow::Error>,
}

/// A running average of a mirror's measurements (an exponentially
/// weighted moving average, so that it follows changes).
#[derive(Clone, Copy, Debug, Default)]
struct Average {
    value: f64,
    samples: u32,
}

impl Average {
    /// Weight of a new sample.
    const WEIGHT: f64 = 0.25;

    fn add(&mut self, sample: f64) {
        self.value = match self.samples {
            0 => sample,
            _ => self.value + (sample - self.value) * Self::WEIGHT,
        };
        self.samples = self.samples.saturating_add(1);
    }
}

/// The least of a mirror's last [`Least::LEN`] measurements: of waits,
/// the part without queueing, which is in every mirror's waits alike.
#[derive(Clone, Copy, Debug, Default)]
struct Least {
    recent: [f64; Least::LEN],
    samples: u32,
}

impl Least {
    const LEN: usize = 10;

    fn add(&mut self, sample: f64) {
        self.recent[self.samples as usize % Self::LEN] = sample;
        self.samples = self.samples.saturating_add(1);
    }

    fn value(&self) -> f64 {
        let n = (self.samples as usize).min(Self::LEN);
        self.recent[..n]
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min)
    }
}

/// Samples of each kind before a mirror's speed is taken as known.
const MIN_SAMPLES: u32 = 5;

/// A connection moves only if it saves at least this share of the time
/// a file takes where it is: moving pays when files take mostly waiting,
/// and not when their bodies take most of the time (a mirror's waits
/// then hardly matter, and moving would only shift its bandwidth).
const MOVE_SHARE: f64 = 0.2;

/// Nor if it saves less than this, in seconds: differences that small
/// are noise, and don't repay a new connection.
const MOVE_MIN_GAIN: f64 = 0.001;

/// How fast a mirror serves files, in seconds, over its kept connections.
#[derive(Clone, Copy, Debug, Default)]
struct Speed {
    /// From sending a request to the first bytes of its response
    /// ([`Timing::wait`]): a round trip, and the server's time to answer.
    /// What a move saves: the gap between files over a connection is
    /// this and the worker's time to send the next request, which is the
    /// same on any mirror. The least of the recent ones, since time in
    /// queues on the way (behind other connections' bodies) is in every
    /// mirror's waits and isn't saved by moving: while large files
    /// queued on a fast link, averages of mirrors 8 and 9.5 ms away
    /// measured 12-26 ms.
    wait: Least,
    /// From the end of a file to the end of the next one over a
    /// connection, as the supervisor sees them: the time a file takes,
    /// of the recent ones. The wait is what workers say, which a worker
    /// that a server took over could make up; this isn't, so a mirror
    /// must also be faster by it to have connections move to it.
    seen: Average,
    /// From opening a connection to the start of its first file.
    setup: Average,
}

impl Speed {
    fn known(&self) -> bool {
        self.wait.samples >= MIN_SAMPLES
            && self.seen.samples >= MIN_SAMPLES
            && self.setup.samples >= 1
    }

    /// Add what a worker measured of a file, and `seen`, the time since
    /// the last file's end over the connection, if there was one.
    fn add(&mut self, timing: Option<Timing>, seen: Option<Duration>) {
        if let Some(seen) = seen {
            self.seen.add(seen.as_secs_f64());
        }
        if let Some(timing) = timing {
            self.wait.add(timing.wait.as_secs_f64());
        }
    }
}

/// Whether a connection should move from a mirror where it waits `here`
/// seconds for each file and a file takes `per_file` to one where it
/// waits `there`, with `setup` seconds to open a connection, while
/// `left` files are left for each connection: if the wait it saves is a
/// good share of a file's time ([`MOVE_SHARE`]), and the files left
/// repay the new connection twice over.
fn worth_moving(here: f64, there: f64, per_file: f64, setup: f64, left: f64) -> bool {
    let saved = here - there;
    saved > MOVE_MIN_GAIN && saved >= MOVE_SHARE * per_file && left * saved > 2.0 * setup
}

/// Whether a file of `size` bytes is small, over a connection that waits
/// `wait` seconds for a response and then gets `rate` bytes a second: if
/// the wait is at least [`MOVE_SHARE`] of the file's time, as for
/// moving connections. Such files are worth taking alongside large ones
/// ([`Parallel::small`]).
fn is_small(size: u64, wait: f64, rate: f64) -> bool {
    wait >= MOVE_SHARE * (wait + size as f64 / rate)
}

/// What a thread that takes the smallest files first measures of them,
/// to tell when they stop being small ([`is_small`]): over all its
/// connections.
#[derive(Clone, Copy, Debug, Default)]
struct Pace {
    /// Waits for a response, as in [`Speed::wait`].
    wait: Least,
    /// Bytes and seconds of bodies, from the first bytes to the end, as
    /// the supervisor sees them. Their ratio is the rate, weighted by
    /// bytes, so that bodies too short to time don't skew it.
    bytes: Average,
    body: Average,
}

impl Pace {
    /// Whether a file of `size` bytes is small, or not known not to be.
    fn small(&self, size: u64) -> bool {
        if self.wait.samples < MIN_SAMPLES
            || self.body.samples < MIN_SAMPLES
            || self.body.value <= 0.0
        {
            return true;
        }
        is_small(size, self.wait.value(), self.bytes.value / self.body.value)
    }
}

/// The download stage's state, shared by its threads.
struct Stage<S> {
    /// Files that no thread has, by their position among the requests.
    pool: Vec<Job<S>>,
    mirrors: Vec<Mirror>,
    parallel: Parallel,
    /// Threads serving a mirror, in all.
    running: usize,
    /// Of those, the ones that take the smallest files first.
    small_running: usize,
    /// Whether no file left is small ([`Parallel::small`]): then every
    /// thread takes the largest first.
    small_done: bool,
    /// The first failure of the stage itself.
    error: Option<anyhow::Error>,
}

impl<S: Sink> Stage<S> {
    /// The first file in the pool that `mirror` may take, moved to it;
    /// for a thread that takes the smallest first (`pace`), the last one
    /// while it is small by what the thread measured. If it isn't, no
    /// thread takes the smallest first any more.
    fn take(&mut self, mirror: usize, pace: Option<&Pace>) -> Option<Job<S>> {
        let find = |(i, job): (usize, &Job<S>)| {
            let at = job
                .eligible(&self.mirrors, self.parallel.mirrors)
                .find(|&at| job.urls[at].0 == mirror)?;
            Some((i, at))
        };
        let mut found = None;
        if let Some(pace) = pace
            && !self.small_done
        {
            let (i, at) = self.pool.iter().enumerate().rev().find_map(find)?;
            if pace.small(self.pool[i].max_size) {
                found = Some((i, at));
            } else {
                self.small_done = true;
            }
        }
        let (i, at) = match found {
            Some(found) => found,
            None => self.pool.iter().enumerate().find_map(find)?,
        };
        let mut job = self.pool.remove(i);
        job.move_to(at);
        Some(job)
    }

    /// Return a file to the pool, in its place.
    fn put_back(&mut self, job: Job<S>) {
        let i = self.pool.partition_point(|j| j.index < job.index);
        self.pool.insert(i, job);
    }

    /// Return a file that its mirror failed for good, for `why`.
    fn failed_on_mirror(&mut self, mut job: Job<S>, why: anyhow::Error) {
        let mirror = job.urls[job.at].0;
        if job
            .eligible(&self.mirrors, self.parallel.mirrors)
            .any(|at| job.urls[at].0 != mirror)
        {
            warn(&format!("{why:#} (trying another mirror)"));
        }
        job.failures.push((mirror, why));
        self.put_back(job);
    }

    /// Give up `mirror` for `why`, unless another of its threads did. Its
    /// files go to other mirrors, if they have any left.
    fn give_up(&mut self, mirror: usize, why: anyhow::Error) {
        if self.mirrors[mirror].given_up {
            return;
        }
        self.mirrors[mirror].given_up = true;
        let elsewhere = self.pool.iter().any(|job| {
            job.urls.iter().any(|&(m, _)| m == mirror)
                && job
                    .eligible(&self.mirrors, self.parallel.mirrors)
                    .next()
                    .is_some()
        });
        if elsewhere {
            warn(&format!("{why:#} (trying other mirrors)"));
        }
        self.mirrors[mirror].why = Some(why);
    }

    /// Fail the stage with `e`, unless it has failed already.
    fn fail(&mut self, e: anyhow::Error, failed: &AtomicBool) {
        self.error.get_or_insert(e);
        failed.store(true, Ordering::Relaxed);
    }

    /// The error for a file in the pool that no mirror is left for, if
    /// there is one: why its mirrors failed it.
    fn stranded(&mut self) -> Option<anyhow::Error> {
        let i = self.pool.iter().position(|job| {
            job.eligible(&self.mirrors, self.parallel.mirrors)
                .next()
                .is_none()
        })?;
        let job = &mut self.pool[i];
        let mut causes = Vec::new();
        for &(m, _) in &job.urls {
            if let Some(k) = job.failures.iter().position(|&(f, _)| f == m) {
                causes.push(job.failures.swap_remove(k).1);
            } else if let Some(why) = self.mirrors[m].why.take() {
                causes.push(why);
            }
        }
        let url = job.urls[0].1.clone();
        Some(match causes.len() {
            0 => anyhow::anyhow!("downloading {url}: no mirror is left"),
            1 => causes.pop().unwrap(),
            _ => {
                let causes: Vec<String> = causes.iter().map(|e| format!("{e:#}")).collect();
                anyhow::anyhow!(
                    "downloading {}: every mirror failed: {}",
                    url.file_name(),
                    causes.join("; ")
                )
            }
        })
    }

    /// The mirror to start another thread for, if one may have it, with
    /// the first file for it, moved out of the pool: of the mirrors that
    /// files in the pool may go to and that have fewer than
    /// [`Parallel::per_origin`] threads, the one with fewest, and of
    /// those, the one that the first file wanting one prefers. So threads
    /// are spread over the mirrors before any gets a second one.
    ///
    /// Threads reserved by [`Stage::move_from`] come first.
    ///
    /// Also says whether the thread is to take the smallest files first,
    /// so that [`Parallel::small`] of them do.
    fn next_start(&mut self) -> Option<(usize, Job<S>, bool)> {
        let large = self.running - self.small_running;
        let small = large
            >= self
                .parallel
                .downloads
                .get()
                .saturating_sub(self.parallel.small);
        for m in 0..self.mirrors.len() {
            if self.mirrors[m].incoming > 0 {
                self.mirrors[m].incoming -= 1;
                if self.usable(m)
                    && let Some(job) = self.take(m, small.then_some(&Pace::default()))
                {
                    return Some((m, job, small));
                }
                // Gone, or nothing is left for it.
                self.mirrors[m].incoming = 0;
            }
        }
        let mut best: Option<usize> = None;
        for job in &self.pool {
            for at in job.eligible(&self.mirrors, self.parallel.mirrors) {
                let m = job.urls[at].0;
                let threads = self.mirrors[m].threads;
                if self.has_room(m) && best.is_none_or(|b| threads < self.mirrors[b].threads) {
                    best = Some(m);
                }
            }
        }
        let m = best?;
        Some((m, self.take(m, small.then_some(&Pace::default()))?, small))
    }

    /// Whether `mirror` may get more connections: not given up, nor about
    /// to be (at its strikes).
    fn usable(&self, mirror: usize) -> bool {
        let m = &self.mirrors[mirror];
        !m.given_up && m.strikes < MAX_STRIKES
    }

    /// Whether `mirror` may get another thread, counting those reserved.
    fn has_room(&self, mirror: usize) -> bool {
        let m = &self.mirrors[mirror];
        self.usable(mirror) && m.threads + m.incoming < self.parallel.per_origin.get()
    }

    /// How many connections moves may bring a mirror to: half of the
    /// downloads at once and one more, but not all of them, so that
    /// moving doesn't put every download on one mirror.
    fn move_cap(&self) -> usize {
        let n = self.parallel.downloads.get();
        if n == 1 { 1 } else { (n / 2 + 1).min(n - 1) }
    }

    /// Whether a thread of `mirror` that is about to take a file from the
    /// pool should end instead, so that a connection to a mirror that
    /// answers sooner takes its place; if so, the place is reserved there.
    /// See [`worth_moving`]. Only mirrors whose speed is known are
    /// compared, only those whose files also end sooner as this process
    /// sees them ([`Speed::seen`]), that a file in the pool may go to,
    /// that have fewer connections than [`Stage::move_cap`], and not those
    /// that connections moved from to this one.
    fn move_from(&mut self, mirror: usize) -> bool {
        let here = &self.mirrors[mirror].speed;
        if !here.known() || self.pool.is_empty() {
            return false;
        }
        let left = self.pool.len() as f64 / self.running.max(1) as f64;
        let cap = self.move_cap();
        // The one that waits least, of those whose files also end sooner
        // as the supervisor sees them.
        let mut best: Option<usize> = None;
        for job in &self.pool {
            for at in job.eligible(&self.mirrors, self.parallel.mirrors) {
                let m = job.urls[at].0;
                let to = &self.mirrors[m];
                if m == mirror
                    || !to.speed.known()
                    || to.speed.seen.value >= here.seen.value
                    || !self.has_room(m)
                    || to.threads + to.incoming >= cap
                    || to.moved_to.contains(&mirror)
                {
                    continue;
                }
                if best.is_none_or(|b| to.speed.wait.value() < self.mirrors[b].speed.wait.value()) {
                    best = Some(m);
                }
            }
        }
        let Some(to) = best else {
            return false;
        };
        let there = &self.mirrors[to].speed;
        if !worth_moving(
            here.wait.value(),
            there.wait.value(),
            here.seen.value,
            there.setup.value,
            left,
        ) {
            return false;
        }
        self.mirrors[to].incoming += 1;
        if !self.mirrors[mirror].moved_to.contains(&to) {
            self.mirrors[mirror].moved_to.push(to);
        }
        true
    }
}

/// [`Stage`] with what its threads wait on.
struct Shared<S> {
    stage: Mutex<Stage<S>>,
    /// Signalled when a thread ends or returns a file to the pool.
    changed: Condvar,
}

impl<S> Shared<S> {
    fn lock(&self) -> MutexGuard<'_, Stage<S>> {
        // A thread that panicked is joined later, which resumes the panic.
        self.stage.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Print a warning about the downloads.
fn warn(message: &str) {
    // Not eprintln!, which panics if writing fails.
    let _ = writeln!(io::stderr().lock(), "warning: {message}");
}

/// How a worker's connection ended, short of an error.
enum Ended {
    /// Every file is done.
    Finished,
    /// The thread ends so that a connection to a faster mirror takes its
    /// place ([`Stage::move_from`]); the files it had are done.
    Moved,
    /// Something failed elsewhere, so nothing more is downloaded.
    Stopped,
    /// The connection is over and files are left: whether it got
    /// anywhere, and why it ended.
    Closed { progress: bool, reason: String },
    /// The mirror is to be given up, for this reason: it couldn't be
    /// reached, served something that isn't the file, or its worker
    /// failed.
    GaveUp(anyhow::Error),
}

/// Context of an error after which the worker has exited or is about to,
/// so that its exit status and what it wrote to stderr can explain the
/// error. After any other error the worker is killed.
#[derive(Debug)]
struct Gone;

impl fmt::Display for Gone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("reading from worker")
    }
}

fn gone(e: io::Error) -> anyhow::Error {
    anyhow::Error::new(e).context(Gone)
}

/// Download `requests` in workers, and call `done` with each one's
/// index, sink and result when it is complete.
///
/// How many downloads run at once is [`Workers::set_downloads`]: up to
/// [`Parallel::downloads`] connections in all, each with a worker of its
/// own, over which it downloads files one after another. They are
/// spread over the mirrors that files may go to before an origin
/// (scheme, host and port) gets a second one, up to
/// [`Parallel::per_origin`] each. A file goes to the first free
/// connection of the first [`Parallel::mirrors`] among its URLs that
/// haven't failed it, in the order of `requests`: so the mirrors of a
/// repo share its files, and a file that fails on one (e.g. `404`) goes
/// to the next. The connections are opened here and handed to the
/// workers, which have no network access of their own. When a
/// connection ends before its files are done, a new one continues,
/// also in the middle of a file where the server allows. A mirror is
/// given up when it can't be reached, when its connections keep ending
/// without progress, when it serves more than a file may have, or when
/// its worker fails; its files go to the other mirrors. This fails
/// when a file has no mirror left. Redirects are not followed.
///
/// `done` runs on the thread that serves the file's origin, which
/// downloads nothing meanwhile.
///
/// `failed` is shared with whatever else works on the same task: once
/// it is set, here or elsewhere, no more downloads start, and the
/// ones under way are finished. This returns an error only for
/// failures of its own.
pub fn download_all<S: Sink>(
    workers: &Workers,
    requests: Vec<Request<S>>,
    failed: &AtomicBool,
    done: impl Fn(usize, S, Downloaded) -> Result<()> + Sync,
) -> Result<()> {
    let mut mirrors: Vec<Mirror> = Vec::new();
    let mut pool = Vec::new();
    for (index, request) in requests.into_iter().enumerate() {
        ensure!(!request.urls.is_empty(), "a download has no URL");
        // It goes into a request head.
        if let Some(Unless { url, validator }) = &request.unless {
            ensure!(
                http::is_validator(validator),
                "downloading {url}: bad validator {validator:?}"
            );
        }
        let mut urls = Vec::new();
        for url in &request.urls {
            let m = match mirrors.iter().position(|m| m.origin == url.origin) {
                Some(m) => m,
                None => {
                    mirrors.push(Mirror {
                        origin: url.origin.clone(),
                        threads: 0,
                        incoming: 0,
                        speed: Speed::default(),
                        moved_to: Vec::new(),
                        strikes: 0,
                        given_up: false,
                        why: None,
                    });
                    mirrors.len() - 1
                }
            };
            urls.push((m, url.clone()));
        }
        pool.push(Job::new(index, request, urls));
    }
    let shared = Shared {
        stage: Mutex::new(Stage {
            pool,
            mirrors,
            parallel: workers.downloads(),
            running: 0,
            small_running: 0,
            small_done: false,
            error: None,
        }),
        changed: Condvar::new(),
    };
    let (shared, done) = (&shared, &done);
    std::thread::scope(|s| {
        let mut stage = shared.lock();
        loop {
            let stopping = failed.load(Ordering::Relaxed);
            if !stopping {
                if let Some(e) = stage.stranded() {
                    stage.fail(e, failed);
                    continue;
                }
                while stage.running < stage.parallel.downloads.get() {
                    let Some((m, job, small)) = stage.next_start() else {
                        break;
                    };
                    stage.mirrors[m].threads += 1;
                    stage.running += 1;
                    stage.small_running += usize::from(small);
                    s.spawn(move || run_mirror(workers, shared, m, job, small, failed, done));
                }
            }
            if stage.running == 0 && (stopping || stage.pool.is_empty()) {
                break;
            }
            stage = shared
                .changed
                .wait(stage)
                .unwrap_or_else(PoisonError::into_inner);
        }
    });
    let error = shared.lock().error.take();
    error.map_or(Ok(()), Err)
}

/// Download `url` in a worker into `sink`, failing if it is longer
/// than `max_size`. See [`download_all`].
pub fn download<S: Sink>(
    workers: &Workers,
    url: &Url,
    sink: S,
    max_size: u64,
) -> Result<(S, Downloaded)> {
    let request = Request {
        urls: vec![url.clone()],
        max_size,
        restart_if_changed: true,
        unless: None,
        sink,
    };
    let result = Mutex::new(None);
    let failed = AtomicBool::new(false);
    download_all(workers, vec![request], &failed, |_, sink, downloaded| {
        *result.lock().unwrap() = Some((sink, downloaded));
        Ok(())
    })?;
    let result = result.into_inner().unwrap();
    result.with_context(|| format!("downloading {url} didn't finish"))
}

/// A thread that serves `mirror` (an index into [`Stage::mirrors`]),
/// starting with `first`: see [`serve_mirror`]. When it ends, the files
/// it has go back to the pool, and the mirror is given up if it is to be.
fn run_mirror<S: Sink>(
    workers: &Workers,
    shared: &Shared<S>,
    mirror: usize,
    first: Job<S>,
    small: bool,
    failed: &AtomicBool,
    done: &impl Fn(usize, S, Downloaded) -> Result<()>,
) {
    let mut mine = VecDeque::from([first]);
    let exit = std::panic::catch_unwind(AssertUnwindSafe(|| {
        serve_mirror(workers, shared, mirror, &mut mine, small, failed, done)
    }));
    let mut stage = shared.lock();
    for job in mine {
        stage.put_back(job);
    }
    stage.mirrors[mirror].threads -= 1;
    stage.running -= 1;
    stage.small_running -= usize::from(small);
    let panic = match exit {
        Ok(Ok(None)) => None,
        Ok(Ok(Some(why))) => {
            stage.give_up(mirror, why);
            None
        }
        Ok(Err(e)) => {
            stage.fail(e, failed);
            None
        }
        Err(panic) => {
            failed.store(true, Ordering::Relaxed);
            Some(panic)
        }
    };
    drop(stage);
    shared.changed.notify_all();
    if let Some(panic) = panic {
        std::panic::resume_unwind(panic);
    }
}

/// Download files from `mirror` in order, over one connection and over
/// further ones while they make progress: those in `mine`, and then
/// those it may take from the pool. Returns when there are none, or with
/// the reason to give the mirror up. Files that are left stay in `mine`.
///
/// Other threads may serve the same mirror; strikes count for all of
/// them, and none connects again once it is given up or has had
/// [`MAX_STRIKES`].
fn serve_mirror<S: Sink>(
    workers: &Workers,
    shared: &Shared<S>,
    mirror: usize,
    mine: &mut VecDeque<Job<S>>,
    small: bool,
    failed: &AtomicBool,
    done: &impl Fn(usize, S, Downloaded) -> Result<()>,
) -> Result<Option<anyhow::Error>> {
    let origin = shared.lock().mirrors[mirror].origin.clone();
    let mut pace = Pace::default();
    while !failed.load(Ordering::Relaxed) {
        {
            let mut stage = shared.lock();
            let m = &stage.mirrors[mirror];
            if m.given_up || m.strikes >= MAX_STRIKES {
                break;
            }
            // A connection is opened only for a file.
            if mine.is_empty() {
                match stage.take(mirror, small.then_some(&pace)) {
                    Some(job) => mine.push_back(job),
                    None => break,
                }
            }
        }
        let small = small.then_some(&mut pace);
        match connection(workers, &origin, shared, mirror, mine, small, failed, done)? {
            Ended::Finished | Ended::Stopped | Ended::Moved => break,
            Ended::Closed { progress: true, .. } => {}
            Ended::Closed {
                progress: false,
                reason,
            } => {
                let strikes = {
                    let mut stage = shared.lock();
                    stage.mirrors[mirror].strikes += 1;
                    stage.mirrors[mirror].strikes
                };
                if strikes >= MAX_STRIKES {
                    let url = mine.front().context("no file is left")?.url();
                    return Ok(Some(anyhow::anyhow!(
                        "downloading {url}: {reason} (giving up on {origin} \
                         after {MAX_STRIKES} connections that got nothing)"
                    )));
                }
                std::thread::sleep(workers.retry_delay() * (1 << (strikes - 1)));
            }
            Ended::GaveUp(why) => return Ok(Some(why)),
        }
    }
    Ok(None)
}

/// Open a connection to `origin` (`mirror`) and run a worker on it for
/// the files in `mine`, and those it takes from the pool, until there
/// are none or the connection ends. Files left are in `mine` then.
#[allow(clippy::too_many_arguments)]
fn connection<S: Sink>(
    workers: &Workers,
    origin: &Origin,
    shared: &Shared<S>,
    mirror: usize,
    mine: &mut VecDeque<Job<S>>,
    small: Option<&mut Pace>,
    failed: &AtomicBool,
    done: &impl Fn(usize, S, Downloaded) -> Result<()>,
) -> Result<Ended> {
    let first = mine.front().context("no file to download")?;
    let opened = Instant::now();
    let conn = match http::connect(origin, TIMEOUT) {
        Ok(conn) => conn,
        Err(e) => {
            let e = e.context(format!("downloading {}", first.url()));
            return Ok(Ended::GaveUp(e));
        }
    };
    let (ours, theirs) = worker::stream_socket()?;
    let custom = workers.root_certs().custom().filter(|_| origin.tls);
    let name = origin.to_string();
    let mut args = vec![&*name];
    if custom.is_some() {
        args.push("custom-roots");
    }
    let worker = workers.spawn(&download_worker::KIND, conn.into(), theirs, &[], &args)?;
    let sock = File::from(ours);
    // The worker reads all certificates before it writes anything but
    // an error, which then explains a failure to send them.
    let sent = custom.map_or(Ok(()), |certs| send_certs(&sock, certs));
    let mut window = VecDeque::new();
    let result = serve(
        &sock,
        opened,
        shared,
        mirror,
        mine,
        &mut window,
        small,
        failed,
        done,
    )
    .and_then(|ended| {
        sent?;
        Ok(ended)
    });
    // Files that got no result are requested again, in their order.
    while let Some(job) = window.pop_back() {
        mine.push_front(job);
    }
    let result = match result {
        // Dropped, which kills it: it may be in the middle of a file.
        Ok(Ended::Stopped) => return Ok(Ended::Stopped),
        Ok(ended) => worker.finish(Ok(ended)),
        Err(e) if e.is::<Gone>() || e.is::<WorkerError>() => worker
            .finish(Err(e))
            .with_context(|| format!("downloading from {origin}")),
        // The worker is killed.
        Err(e) if e.is::<TooLarge>() => return Ok(Ended::GaveUp(e)),
        Err(e) => return Err(e),
    };
    // What the worker did, or how it exited, is up to its server.
    Ok(result.unwrap_or_else(Ended::GaveUp))
}

/// Supervisor side of a download worker: send it the files in `mine` and
/// then those that `mirror` may take from the pool, keeping at most
/// [`WINDOW`] of them in `window`, unanswered, and handle what it sends
/// back, until there are no files left, the worker's connection ends or
/// `failed` says to stop. Files that got no result stay in `window`; one
/// that the server can't continue goes to the front of `mine`, and one
/// that it fails for good back to the pool, for other mirrors.
///
/// This thread is the only one that deals with the worker: it blocks
/// reading the worker's output, and may block in `done`, which stalls the
/// worker in turn. Sending never blocks.
///
/// It measures the mirror's [`Speed`] (`opened` is when the connection
/// was opened), and before it takes a file from the pool, it asks whether
/// the connection should move to a faster mirror instead: then it
/// finishes the files it has and returns [`Ended::Moved`]. The worker
/// times each response ([`Timing`]); the times this thread takes itself
/// are those at which it reads the worker's messages, so a `done` that
/// takes long makes them longer.
#[allow(clippy::too_many_arguments)]
fn serve<S: Sink>(
    sock: &File,
    opened: Instant,
    shared: &Shared<S>,
    mirror: usize,
    mine: &mut VecDeque<Job<S>>,
    window: &mut VecDeque<Job<S>>,
    mut small: Option<&mut Pace>,
    failed: &AtomicBool,
    done: &impl Fn(usize, S, Downloaded) -> Result<()>,
) -> Result<Ended> {
    let mut output = BufReader::with_capacity(BUF_SIZE, sock);
    let mut input = sock;
    let mut buf = Vec::new();
    // Whether this connection completed a file, got further with one, or
    // got a final answer for one.
    let mut progress = false;
    let mut reason = None;
    // Whether the worker takes more files.
    let mut open = true;
    // Whether this connection is to make way for a faster one.
    let mut moving = false;
    // When the last file over this connection ended.
    let mut last_end: Option<Instant> = None;
    // Results beyond the files sent are a reason to kill the worker.
    let unasked = "worker sent a result for a file that it wasn't sent";
    loop {
        let stopping = failed.load(Ordering::Relaxed);
        // A download under way is finished and kept even then.
        if stopping && !window.front().is_some_and(|job| job.started) {
            return Ok(Ended::Stopped);
        }
        while open
            && !stopping
            && !moving
            && window.len() < WINDOW
            && window.front().is_none_or(Job::ending)
        {
            let next = mine.pop_front().or_else(|| {
                let mut stage = shared.lock();
                moving = stage.move_from(mirror);
                if moving {
                    None
                } else {
                    stage.take(mirror, small.as_deref())
                }
            });
            let Some(mut job) = next else {
                break;
            };
            let item = serde_json::to_vec(&job.item())?;
            // Fails if the worker has exited; what it sent explains why.
            open = write_frame(&mut input, ITEM, &item).is_ok();
            window.push_back(job);
        }
        if window.is_empty() {
            break;
        }
        let (tag, len) = read_header(&mut output).map_err(gone)?;
        let downloading = |job: &Job<S>| format!("downloading {}", job.url());
        match tag {
            START => {
                let start: Start = message(&mut output, len)?;
                let job = window.front_mut().context(unasked)?;
                job.start(start).with_context(|| downloading(job))?;
                if last_end.is_none() {
                    let speed = &mut shared.lock().mirrors[mirror].speed;
                    speed.setup.add(opened.elapsed().as_secs_f64());
                }
            }
            CHUNK if len <= MAX_CHUNK => {
                buf.resize(len, 0);
                output.read_exact(&mut buf).map_err(gone)?;
                let job = window.front_mut().context(unasked)?;
                progress |= job.data(&buf).with_context(|| downloading(job))?;
            }
            END => {
                let (end, timing): (End, Option<Timing>) = message(&mut output, len)?;
                let mut job = window.pop_front().context(unasked)?;
                let now = Instant::now();
                let previous = last_end.replace(now);
                if matches!(end, End::Done | End::NotModified) {
                    let speed = &mut shared.lock().mirrors[mirror].speed;
                    speed.add(timing, previous.map(|p| now - p));
                }
                if let Some(pace) = small.as_deref_mut()
                    && matches!(end, End::Done)
                {
                    if let Some(timing) = timing {
                        pace.wait.add(timing.wait.as_secs_f64());
                    }
                    if let Some((at, from)) = job.started_at {
                        pace.bytes.add(job.received.saturating_sub(from) as f64);
                        pace.body.add((now - at).as_secs_f64());
                    }
                }
                // Reasons can contain text from the server.
                let context = downloading(&job);
                match end {
                    End::Done => {
                        let (index, sink, mut downloaded) = job.finish().context(context)?;
                        downloaded.wait = timing.map(|t| t.wait);
                        done(index, sink, downloaded)?;
                        progress = true;
                    }
                    End::NotModified => {
                        let (index, sink, mut downloaded) = job.not_modified().context(context)?;
                        downloaded.wait = timing.map(|t| t.wait);
                        done(index, sink, downloaded)?;
                        progress = true;
                    }
                    End::Closed(why) => {
                        // The worker exits now. The file is continued
                        // over the next connection.
                        reason = Some(sanitize(&why, false));
                        open = false;
                        job.started = false;
                        window.push_front(job);
                    }
                    End::Unresumable(why) => {
                        ensure!(
                            job.resuming,
                            "{context}: worker couldn't continue a file that it wasn't to continue"
                        );
                        // Fetched again from the beginning, after the
                        // file that the worker has already.
                        job.validator = None;
                        reason = Some(sanitize(&why, false));
                        mine.push_front(job);
                    }
                    End::Failed(why) => {
                        // Each file fails at most once per mirror, so
                        // this can't go on and on.
                        let why = anyhow::anyhow!("{context}: {}", sanitize(&why, false));
                        shared.lock().failed_on_mirror(job, why);
                        shared.changed.notify_all();
                        progress = true;
                    }
                }
            }
            DONE if len == 0 => {
                // The worker's connection is over, with files left.
                ensure!(
                    !window.front().is_some_and(|job| job.started),
                    "worker stopped in the middle of a file"
                );
                return Ok(Ended::Closed {
                    progress,
                    reason: reason.unwrap_or_else(|| "the connection ended".to_owned()),
                });
            }
            ERROR => return Err(read_error(&mut output, len)),
            _ => bail!("unexpected message {tag} ({len} bytes) from worker"),
        }
    }
    // Nothing is left: the worker exits when its input ends.
    rustix::net::shutdown(sock, rustix::net::Shutdown::Write).context("shutting down socket")?;
    match read_header(&mut output).map_err(gone)? {
        (DONE, 0) => Ok(if moving {
            Ended::Moved
        } else {
            Ended::Finished
        }),
        (ERROR, len) => Err(read_error(&mut output, len)),
        (tag, len) => bail!("unexpected message {tag} ({len} bytes) from worker"),
    }
}

/// Read a `START` or `END` of `len` bytes.
fn message<T: DeserializeOwned>(mut r: impl Read, len: usize) -> Result<T> {
    ensure!(
        len <= MAX_MESSAGE,
        "worker sent a message of {len} bytes (limit {MAX_MESSAGE})"
    );
    let mut payload = vec![0; len];
    r.read_exact(&mut payload).map_err(gone)?;
    serde_json::from_slice(&payload).context("parsing message from worker")
}

/// Send root certificates to a worker.
fn send_certs(sock: &File, certs: &[CertificateDer]) -> Result<()> {
    let mut w = BufWriter::new(sock);
    for cert in certs {
        ensure!(
            cert.len() <= MAX_CERT,
            "root certificate of {} bytes is too large (limit {MAX_CERT})",
            cert.len()
        );
        write_frame(&mut w, CERT, cert)?;
    }
    write_frame(&mut w, DONE, &[])?;
    w.flush().context("sending root certificates to worker")
}

/// Downloads that wait for a job, at most; the download stage waits when
/// there are more. Each can keep a file open.
const MAX_WAITING: usize = 64;

/// Download `requests`, and meanwhile run `job` on up to `jobs` threads:
/// on what `downloaded` makes of each finished download (if anything),
/// and on the items in `ready`, in their order. Returns the results of
/// `job` in no particular order.
///
/// Downloads start in the order of `requests`, over the connections of
/// [`download_all`]. `downloaded` is called with the index of the
/// request, on the thread of the connection that downloaded it, so the
/// next download over that connection waits for it. Finished downloads are taken
/// before items of `ready`, so that the download stage isn't held up.
///
/// Once something fails, no new downloads or jobs start; those under way
/// finish.
pub fn fetch_and_run<S: Sink, T: Send, R: Send>(
    workers: &Workers,
    jobs: NonZeroUsize,
    ready: Vec<T>,
    requests: Vec<Request<S>>,
    downloaded: impl Fn(usize, S, Downloaded) -> Result<Option<T>> + Sync,
    job: impl Fn(T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    let failed = &AtomicBool::new(false);
    let downloaded = &downloaded;
    let (tx, rx) = sync_channel(MAX_WAITING);
    let feed = Feed {
        downloads: rx,
        ready: ready.into_iter(),
    };
    let (downloads, results) = std::thread::scope(|s| {
        // Owns the sender, so the jobs end when the downloads have.
        let stage = s.spawn(move || {
            download_all(workers, requests, failed, |i, sink, download| {
                if let Some(item) = downloaded(i, sink, download)? {
                    // Fails only once the jobs have stopped for a failure.
                    let _ = tx.send(item);
                }
                Ok(())
            })
        });
        let results = par_map_iter(feed, jobs, failed, job);
        let downloads = stage
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p));
        (downloads, results)
    });
    Ok(both(downloads, results)?.1)
}

/// What the jobs of [`fetch_and_run`] work on.
struct Feed<T> {
    downloads: Receiver<T>,
    ready: std::vec::IntoIter<T>,
}

impl<T> Iterator for Feed<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        if let Ok(item) = self.downloads.try_recv() {
            return Some(item);
        }
        self.ready.next().or_else(|| self.downloads.recv().ok())
    }
}

pub(crate) mod download_worker {
    //! The worker's side (see [`KIND`]).

    use std::fs::File;
    use std::io::{self, BufReader, Read, Write};
    use std::os::fd::FromRawFd;

    use anyhow::{Context, Result, bail};

    use super::{CERT, END, ITEM, Item, MAX_CERT, MAX_ITEM, START};
    use crate::http::{Connection, Event, Origin, RootCerts};
    use crate::sandbox::{self, Policy};
    use crate::worker::{Args, CHUNK, DONE, Kind, NO_CAPS, read_header, read_payload, write_frame};

    /// Address space limit of the worker (TLS and a few buffers).
    const MAX_MEMORY: u64 = 256 << 20;

    /// The worker; see the documentation of [`super`].
    pub(crate) const KIND: Kind = Kind {
        name: "download",
        dirs: &[],
        caps: NO_CAPS,
        main,
    };

    /// Worker side of [`super::send_certs`].
    fn receive_certs(mut input: impl Read) -> Result<RootCerts> {
        let mut certs = Vec::new();
        loop {
            match read_header(&mut input).context("reading root certificates")? {
                (CERT, len) => certs.push(read_payload(&mut input, len, MAX_CERT)?.into()),
                (DONE, 0) => return RootCerts::from_der(certs),
                (tag, len) => bail!("unexpected message {tag} ({len} bytes) from supervisor"),
            }
        }
    }

    /// The worker: the origin that fd 0 is connected to is its argument; with
    /// a second argument `custom-roots`, the root certificates come first on
    /// the socket, fd 1.
    fn main(args: Args) -> Result<Vec<u8>> {
        let (origin, custom_roots) = match &args.extra[..] {
            [origin] => (origin, false),
            [origin, roots] if roots == "custom-roots" => (origin, true),
            _ => bail!("unexpected arguments {:?}", args.extra),
        };
        let origin = Origin::parse(origin)?;
        let out = args.out;
        // SAFETY: the supervisor passes the connection as fd 0.
        let net = unsafe { File::from_raw_fd(0) };
        // Items come over the socket that results go to. The fd is duplicated
        // here because confined, the worker can't do that any more.
        let input = out.get_ref().try_clone().context("duplicating socket")?;
        let policy = Policy {
            max_memory: Some(MAX_MEMORY),
            ..Policy::default()
        };
        sandbox::confine(args.layers, &policy)?;
        // One reader for all input, so nothing is lost in a buffer.
        let mut input = BufReader::new(input);
        let roots = if custom_roots {
            receive_certs(&mut input)?
        } else {
            RootCerts::default()
        };
        let mut conn = Connection::new(net, &origin, &roots)?;
        while conn.is_open() {
            let item: Item = match read_header(&mut input) {
                Ok((ITEM, len)) => {
                    serde_json::from_slice(&read_payload(&mut input, len, MAX_ITEM)?)
                        .context("parsing item")?
                }
                Ok((tag, len)) => bail!("unexpected message {tag} ({len} bytes) from supervisor"),
                // The supervisor has no more files.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("reading from supervisor"),
            };
            let end = conn
                .get(
                    &item.path,
                    item.resume.as_ref(),
                    item.restart,
                    item.unless.as_deref(),
                    &mut |event| match event {
                        // At once, so that the supervisor sees when the
                        // body starts (for its measurements of the
                        // mirror), not only once a buffer of it is full.
                        Event::Start(start) => {
                            write_frame(out, START, &serde_json::to_vec(start)?)?;
                            out.flush()
                        }
                        Event::Data(data) => write_frame(out, CHUNK, data),
                    },
                )
                .context("sending to supervisor")?;
            write_frame(out, END, &serde_json::to_vec(&(end, conn.timing()))?)?;
            // The supervisor acts on the end of a file (and reads the head of
            // a short one) while the next request is under way.
            out.flush().context("sending to supervisor")?;
        }
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;

    use super::*;

    #[test]
    fn downloads_come_before_ready_items() {
        let (tx, rx) = sync_channel(4);
        let mut feed = Feed {
            downloads: rx,
            ready: vec![1, 2].into_iter(),
        };
        tx.send(10).unwrap();
        assert_eq!(feed.next(), Some(10));
        assert_eq!(feed.next(), Some(1));
        tx.send(11).unwrap();
        assert_eq!(feed.next(), Some(11));
        assert_eq!(feed.next(), Some(2));
        // Nothing is ready: waits for the downloads, until they end.
        tx.send(12).unwrap();
        drop(tx);
        assert_eq!(feed.next(), Some(12));
        assert_eq!(feed.next(), None);
    }

    #[test]
    fn when_connections_move() {
        // 20 ms against 8 ms of waiting for a file that takes 22 ms, 50
        // ms to open a connection there: worth it for 10 files left, not
        // for 5.
        assert!(worth_moving(0.020, 0.008, 0.022, 0.050, 10.0));
        assert!(!worth_moving(0.020, 0.008, 0.022, 0.050, 5.0));
        // Files of 10 s: 15 ms less waiting isn't worth it, however many
        // are left; nor for files of 120 ms (12.5 %), but for 70 ms.
        assert!(!worth_moving(0.115, 0.100, 10.1, 0.050, 1000.0));
        assert!(!worth_moving(0.115, 0.100, 0.120, 0.050, 1000.0));
        assert!(worth_moving(0.115, 0.100, 0.070, 0.050, 1000.0));
        // Mirrors measured over fiber: 23m to n-ix, not purring.
        assert!(worth_moving(0.0129, 0.0085, 0.014, 0.1, 100.0));
        assert!(!worth_moving(0.0100, 0.0085, 0.0105, 0.1, 100.0));
        // Sooner, but by less than noise.
        assert!(!worth_moving(0.0009, 0.0001, 0.001, 0.0, 1000.0));
    }

    #[test]
    fn small_files() {
        // 20 ms of waiting at 11 MB/s: small up to 4 times the bytes
        // that the wait could have brought (880 KB).
        assert!(is_small(800_000, 0.020, 11e6));
        assert!(!is_small(1_000_000, 0.020, 11e6));
    }

    #[test]
    fn small_first_until_files_arent_small() {
        // Files of 5000 down to 1000 bytes, largest first.
        let pool = (0..5)
            .map(|i| {
                let url = Url::parse("http://a/f").unwrap();
                let request = Request {
                    urls: vec![url.clone()],
                    max_size: 5000 - 1000 * i as u64,
                    restart_if_changed: false,
                    unless: None,
                    sink: Vec::new(),
                };
                Job::new(i, request, vec![(0, url)])
            })
            .collect();
        let mut stage = Stage::<Vec<u8>> {
            pool,
            mirrors: vec![Mirror {
                origin: Origin::parse("http://a").unwrap(),
                threads: 2,
                incoming: 0,
                speed: Speed::default(),
                moved_to: Vec::new(),
                strikes: 0,
                given_up: false,
                why: None,
            }],
            parallel: Parallel::new(NonZeroUsize::new(2).unwrap()),
            running: 2,
            small_running: 1,
            small_done: false,
            error: None,
        };
        // Waits of 20 ms, and bodies at `rate` bytes a second.
        let pace = |rate: f64| {
            let mut pace = Pace::default();
            for _ in 0..MIN_SAMPLES {
                pace.wait.add(0.020);
                pace.bytes.add(rate);
                pace.body.add(1.0);
            }
            pace
        };
        let mut take = |pace: Option<&Pace>| stage.take(0, pace).unwrap().max_size;
        assert_eq!(take(None), 5000);
        // Until it is measured, the smallest is taken.
        assert_eq!(take(Some(&Pace::default())), 1000);
        // Small up to 1600 bytes at 20 KB/s.
        assert_eq!(take(Some(&pace(20e3))), 4000);
        // Then no thread takes the smallest first, whatever it measured.
        assert_eq!(take(Some(&pace(1e6))), 3000);
        assert_eq!(take(Some(&Pace::default())), 2000);
    }

    #[test]
    fn moves_spare_other_mirrors() {
        let stage = |downloads| Stage::<Vec<u8>> {
            pool: Vec::new(),
            mirrors: Vec::new(),
            parallel: Parallel::new(NonZeroUsize::new(downloads).unwrap()),
            running: 0,
            small_running: 0,
            small_done: false,
            error: None,
        };
        // Moves bring a mirror to at most half the connections and one
        // more, but not to all.
        let caps: Vec<_> = [1, 2, 3, 4, 5, 8].map(|n| stage(n).move_cap()).into();
        assert_eq!(caps, [1, 1, 2, 3, 3, 5]);
    }

    #[test]
    fn moves_need_what_the_supervisor_sees() {
        let ms = Duration::from_millis;
        // A mirror known from 5 files that waited `wait` each, and ended
        // `seen` apart.
        let mirror = |name: &str, (wait, seen)| {
            let mut speed = Speed::default();
            for _ in 0..MIN_SAMPLES {
                speed.add(Some(Timing { wait }), Some(seen));
            }
            speed.setup.add(0.05);
            Mirror {
                origin: Origin::parse(name).unwrap(),
                threads: 1,
                incoming: 0,
                speed,
                moved_to: Vec::new(),
                strikes: 0,
                given_up: false,
                why: None,
            }
        };
        let stage = |a, b| {
            let pool = (0..100)
                .map(|i| {
                    let urls = ["http://a/f", "http://b/f"].map(|u| Url::parse(u).unwrap());
                    let request = Request {
                        urls: urls.to_vec(),
                        max_size: 1000,
                        restart_if_changed: false,
                        unless: None,
                        sink: Vec::new(),
                    };
                    Job::new(i, request, urls.into_iter().enumerate().collect())
                })
                .collect();
            Stage::<Vec<u8>> {
                pool,
                mirrors: vec![mirror("http://a", a), mirror("http://b", b)],
                parallel: Parallel::new(NonZeroUsize::new(4).unwrap()),
                running: 2,
                small_running: 0,
                small_done: false,
                error: None,
            }
        };
        // b's worker says it waits 2 ms against 20: the connection to a
        // moves if b's files also end sooner, not if they end later.
        let mut s = stage((ms(20), ms(22)), (ms(2), ms(4)));
        assert!(s.move_from(0));
        assert_eq!(s.mirrors[1].incoming, 1);
        assert!(!stage((ms(20), ms(22)), (ms(2), ms(30))).move_from(0));
        // Files that take 10 s don't move for 15 ms less waiting.
        assert!(!stage((ms(115), ms(10_100)), (ms(100), ms(10_000))).move_from(0));
    }

    #[test]
    fn speed_measurements() {
        let ms = Duration::from_millis;
        let mut speed = Speed::default();
        for _ in 0..MIN_SAMPLES {
            assert!(!speed.known());
            speed.add(Some(Timing { wait: ms(10) }), Some(ms(13)));
        }
        assert!(!speed.known(), "no connection was opened");
        speed.setup.add(0.05);
        assert!(speed.known());
        // A worker that says nothing adds only what the supervisor saw.
        speed.add(None, Some(ms(13)));
        assert_eq!((speed.wait.samples, speed.seen.samples), (5, 6));
        assert!((speed.wait.value() - 0.010).abs() < 1e-9);
        // The least of the last ones.
        for wait in [30, 8, 40, 20] {
            speed.add(Some(Timing { wait: ms(wait) }), None);
        }
        assert!((speed.wait.value() - 0.008).abs() < 1e-9);
        for _ in 0..Least::LEN {
            speed.add(Some(Timing { wait: ms(25) }), None);
        }
        assert!((speed.wait.value() - 0.025).abs() < 1e-9);
        assert!((speed.seen.value - 0.013).abs() < 1e-9);
    }

    #[test]
    fn averages_follow_changes() {
        let mut a = Average::default();
        a.add(1.0);
        assert_eq!(a.value, 1.0);
        a.add(2.0);
        assert_eq!(a.value, 1.25);
        for _ in 0..50 {
            a.add(2.0);
        }
        assert!((a.value - 2.0).abs() < 1e-3);
        assert_eq!(a.samples, 52);
    }

    #[test]
    fn jobs_without_downloads() {
        // No worker is started without requests.
        let workers = Workers::new("/nonexistent");
        let jobs = NonZeroUsize::new(3).unwrap();
        let run = |fail: Option<u32>| {
            let requests: Vec<Request<Vec<u8>>> = Vec::new();
            fetch_and_run(
                &workers,
                jobs,
                (0..20).collect(),
                requests,
                |_, _, _| Ok(None),
                |n: u32| {
                    ensure!(Some(n) != fail, "job {n} failed");
                    Ok(n * 2)
                },
            )
        };
        let mut results = run(None).unwrap();
        results.sort();
        assert_eq!(results, (0..20).map(|n| n * 2).collect::<Vec<_>>());
        assert_eq!(run(Some(7)).unwrap_err().to_string(), "job 7 failed");
    }
}
