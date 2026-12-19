//! The store's only writer: what the daemon runs, and what a local store
//! runs in the client's process (see [`crate::store`]).
//!
//! A [`Server`] owns the store's directory. Its clients work through
//! [`Session`]s: everything a session adds, or is told is present, is a
//! temporary root until the session ends, so a client can upload content,
//! then add a root for it, then write its label, with a garbage
//! collection in between. Roots are kept in root sets on disk
//! (`roots/<uid>/<set>/`, see [`Session::add_roots`]); the GC
//! ([`Session::gc`]) keeps what they and the sessions' temporary roots
//! reach, while sessions go on.
//!
//! Input from sessions is untrusted (in the daemon, it comes from other
//! users), so it is checked as the supervisor checks a worker's output:
//! the server hashes every blob itself, writes objects only in canonical
//! form ([`object::encode`]) and only if everything they refer to exists,
//! and adds a root only for content that exists. A user's roots can cost
//! disk space, but can't change or remove what others use.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Timespec, Timestamps};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::{Added, Committed, NotAStore, blob_name, lock, object_name};
use crate::dir::{self, Dir, HashingWriter};
use crate::format::{DevFormat, FormatVersion, Formats};
use crate::manifest::{Content, Hash};
use crate::object::{self, Ref};

/// The name of the store manifest.
pub(crate) const MANIFEST: &str = "skl-store.json";

/// The store formats of this build.
pub(crate) const FORMATS: Formats = Formats {
    what: "the store",
    latest_stable: 0,
    migrations: &[],
    dev: Some(DevFormat {
        version: include_str!("dev-version").trim_ascii(),
        migration: None,
    }),
};

const _: () = FORMATS.check();

/// The version of the store format this skl uses.
pub fn format_version() -> FormatVersion {
    FORMATS.current()
}

/// The store manifest, `skl-store.json` in the store's directory.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreManifest {
    /// The version of the store format.
    pub version: FormatVersion,
    /// A random id given to the store when it was set up, which the
    /// client's state records so that it isn't used with another store.
    pub id: String,
}

impl StoreManifest {
    fn to_json(&self) -> Result<Vec<u8>> {
        let mut data = serde_json::to_vec_pretty(self)?;
        data.push(b'\n');
        Ok(data)
    }
}

/// The directories of a store, with their modes: `blobs/` and `objects/`
/// can be searched by anyone, so that a client that knows a hash can open
/// a blob or object, but not listed; the rest is the server's alone.
pub(crate) const SUBDIRS: [(&str, u32); 5] = [
    ("blobs", 0o711),
    ("objects", 0o711),
    ("roots", 0o700),
    ("sha256", 0o700),
    ("tmp", 0o700),
];

/// Mode of the fan-out directories in `blobs/` and `objects/`.
const FANOUT_MODE: u32 = 0o711;

/// Largest object accepted.
pub(crate) const MAX_OBJECT: u64 = 1 << 30;

/// What [`Server::migrate`] did: `from` and `to` are equal if the store
/// already had the current version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migrated {
    pub from: FormatVersion,
    pub to: FormatVersion,
}

/// A random id of 32 hex digits, for a store or a client's state.
pub(crate) fn random_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())
        .context("getting random bytes")?;
    Ok(crate::manifest::hex_encode(&bytes))
}

/// Read and check the store manifest of `dir`, if it has one: fails with
/// [`WrongVersion`](crate::format::WrongVersion) if the store isn't of the
/// version this skl uses.
fn read_manifest(dir: impl AsFd) -> Result<Option<StoreManifest>> {
    let manifest = read_manifest_unchecked(dir)?;
    if let Some(manifest) = &manifest {
        FORMATS.ensure_current(&manifest.version)?;
    }
    Ok(manifest)
}

/// Read the store manifest of `dir`, if it has one, whatever its version.
pub(crate) fn read_manifest_unchecked(dir: impl AsFd) -> Result<Option<StoreManifest>> {
    let fd = match rustix::fs::openat(
        dir,
        MANIFEST,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {MANIFEST}")),
    };
    let mut data = Vec::new();
    File::from(fd)
        .take(1 << 16)
        .read_to_end(&mut data)
        .with_context(|| format!("reading {MANIFEST}"))?;
    let manifest: StoreManifest =
        serde_json::from_slice(&data).with_context(|| format!("parsing {MANIFEST}"))?;
    Ok(Some(manifest))
}

/// Write the store manifest into `dir` (see [`dir::write_manifest`]); if
/// a concurrent init wrote it first, check that one.
fn write_manifest(dir: BorrowedFd) -> Result<()> {
    let data = StoreManifest {
        version: format_version(),
        id: random_id()?,
    }
    .to_json()?;
    if !dir::write_manifest(dir, MANIFEST, &data)? {
        read_manifest(dir)?;
    }
    Ok(())
}

/// The owner of the store's directory: the store's writer (see the module
/// documentation).
pub struct Server {
    dir: Dir,
    /// The store's id, from its manifest.
    id: String,
    /// Whether this holds the store's lock exclusively, as the GC needs.
    exclusive: bool,
    next_session: AtomicU64,
    shared: Mutex<Shared>,
    /// Held while a GC runs.
    gc_running: Mutex<()>,
}

/// What sessions share.
#[derive(Default)]
struct Shared {
    /// The temporary roots of each open session, by its id.
    sessions: HashMap<u64, Pins>,
    /// While the GC marks: what sessions pinned since it took their
    /// temporary roots, to be marked before the sweep.
    log: Option<Vec<Ref>>,
}

/// A session's temporary roots.
#[derive(Default)]
struct Pins {
    /// Everything pinned.
    all: HashSet<Ref>,
    /// What was pinned and then found present. It stays present while the
    /// session lasts, so it needn't be checked again.
    present: HashSet<Ref>,
}

/// The name of the download index's entry for `sha256`.
fn sha256_name(sha256: &[u8; 32]) -> String {
    let hex = crate::manifest::hex_encode(sha256);
    format!("sha256/{}/{}", &hex[..2], &hex[2..])
}

/// The name of a blob's or object's file.
pub(crate) fn ref_name(r: Ref) -> String {
    match r {
        Ref::Blob(h) => blob_name(&h),
        Ref::Object(h) => object_name(&h),
    }
}

fn ref_kind(r: Ref) -> &'static str {
    match r {
        Ref::Blob(_) => "blob",
        Ref::Object(_) => "object",
    }
}

impl Server {
    /// Make the directory `dir` a store and use it. `dir` must be empty or
    /// already a store of the format version this skl uses; then the parts
    /// of the layout that are missing are created. Holds the store's lock
    /// shared.
    pub fn init(dir: OwnedFd) -> Result<Server> {
        lock(&dir, false)?;
        // Emptiness is checked before the manifest: the manifest is the
        // first entry an init creates, so a concurrent init can't make a
        // directory found non-empty lack it.
        if dir::is_empty(&dir)? {
            // The manifest comes first, so an interrupted init can be
            // repeated; until the layout is complete, `open` fails.
            write_manifest(dir.as_fd())?;
        } else {
            ensure!(
                read_manifest(&dir)?.is_some(),
                "the directory isn't empty and has no {MANIFEST}, so it isn't a store"
            );
        }
        for (sub, mode) in SUBDIRS {
            dir::mkdir_exist_ok(&dir, sub, mode).with_context(|| format!("creating {sub}/"))?;
        }
        Server::open_locked(dir, false)
    }

    /// [`Server::init`] for the directory at `path`, which is created if
    /// needed (with its parents).
    pub fn init_path(path: &Path) -> Result<Server> {
        std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
        let dir = dir::open_path(path).with_context(|| format!("opening {}", path.display()))?;
        Server::init(dir).with_context(|| format!("setting up the store in {}", path.display()))
    }

    /// Use the store in the directory `dir`, which [`Server::init`] has
    /// set up. Fails with [`NotAStore`] if it hasn't, and with
    /// [`WrongVersion`](crate::format::WrongVersion) if the store isn't of
    /// the format version this skl uses. With `exclusive`, holds the
    /// store's lock exclusively, as the GC needs, and fails with [`InUse`](crate::store::InUse)
    /// if another process uses the store; otherwise holds it shared,
    /// waiting while another process holds it exclusively.
    pub fn open(dir: OwnedFd, exclusive: bool) -> Result<Server> {
        lock(&dir, exclusive)?;
        Server::open_locked(dir, exclusive)
    }

    fn open_locked(dir: OwnedFd, exclusive: bool) -> Result<Server> {
        // Emptiness first, as in `init`.
        if dir::is_empty(&dir)? {
            return Err(NotAStore::Empty.into());
        }
        let Some(manifest) = read_manifest(&dir)? else {
            return Err(NotAStore::NoManifest.into());
        };
        let dir = Dir::new(dir);
        let names = SUBDIRS.map(|(sub, _)| sub);
        if let Some(sub) = dir.missing_subdir(&names)? {
            return Err(NotAStore::NoSubdir(sub).into());
        }
        Ok(Server {
            dir,
            id: manifest.id,
            exclusive,
            next_session: AtomicU64::new(0),
            shared: Mutex::default(),
            gc_running: Mutex::new(()),
        })
    }

    /// [`Server::open`] for the directory at `path`. Fails with
    /// [`NotAStore`] also if there is no directory at `path`.
    pub fn open_path(path: &Path, exclusive: bool) -> Result<Server> {
        let dir = match dir::open_path(path) {
            Ok(dir) => Ok(dir),
            Err(Errno::NOENT) => Err(NotAStore::Missing.into()),
            Err(Errno::NOTDIR) => Err(NotAStore::NotADirectory.into()),
            Err(e) => Err(anyhow::Error::from(e)),
        };
        dir.and_then(|dir| Server::open(dir, exclusive))
            .with_context(|| format!("opening the store {}", path.display()))
    }

    /// Migrate the store in the directory `dir` to the format version this
    /// skl uses. Migrating a store of the latest stable version to a
    /// development version needs `allow_dev`: afterwards only builds of
    /// that development version can open it. Fails with
    /// [`WrongVersion`](crate::format::WrongVersion) if the store can't be
    /// migrated, and with [`InUse`](crate::store::InUse) if another process uses the store (the
    /// migration holds its lock exclusively, so a running daemon must be
    /// stopped first).
    pub fn migrate(dir: OwnedFd, allow_dev: bool) -> Result<Migrated> {
        Server::migrate_formats(dir, &FORMATS, allow_dev)
    }

    pub(crate) fn migrate_formats(
        dir: OwnedFd,
        formats: &Formats,
        allow_dev: bool,
    ) -> Result<Migrated> {
        lock(&dir, true)?;
        if dir::is_empty(&dir)? {
            return Err(NotAStore::Empty.into());
        }
        let Some(manifest) = read_manifest_unchecked(&dir)? else {
            return Err(NotAStore::NoManifest.into());
        };
        let from = manifest.version;
        let dir = Dir::new(dir);
        for step in formats.plan(&from, allow_dev)? {
            (step.migration)(dir.fd())
                .with_context(|| format!("migrating the store to format version {}", step.to))?;
            let data = StoreManifest {
                version: step.to,
                id: manifest.id.clone(),
            }
            .to_json()?;
            dir.write_replace(MANIFEST, &data, 0o644)?;
        }
        Ok(Migrated {
            from,
            to: formats.current(),
        })
    }

    /// [`Server::migrate`] for the directory at `path`.
    pub fn migrate_path(path: &Path, allow_dev: bool) -> Result<Migrated> {
        let dir = dir::open_path(path).with_context(|| format!("opening {}", path.display()))?;
        Server::migrate(dir, allow_dev)
            .with_context(|| format!("migrating the store {}", path.display()))
    }

    /// The store's directory.
    pub fn dir(&self) -> BorrowedFd<'_> {
        self.dir.fd()
    }

    /// The store's id (see [`StoreManifest::id`]).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Start a session for the user `uid`, whose root set, if any, is
    /// `set`. Fails if `set` isn't a valid set id.
    pub fn session(self: &Arc<Self>, uid: u32, set: Option<&str>) -> Result<Session> {
        if let Some(set) = set {
            check_set_id(set)?;
        }
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        self.shared
            .lock()
            .unwrap()
            .sessions
            .insert(id, Pins::default());
        Ok(Session {
            server: self.clone(),
            id,
            uid,
            set: set.map(str::to_owned),
        })
    }

    /// Pin `r` for session `session`; returns whether it was found present
    /// before (then nothing needs checking).
    fn pin(&self, session: u64, r: Ref) -> bool {
        let mut shared = self.shared.lock().unwrap();
        let Shared { sessions, log } = &mut *shared;
        let pins = sessions.get_mut(&session).expect("session is open");
        if pins.present.contains(&r) {
            return true;
        }
        if pins.all.insert(r)
            && let Some(log) = log
        {
            log.push(r);
        }
        false
    }

    /// Record that `r`, pinned by `session`, is present.
    fn set_present(&self, session: u64, r: Ref) {
        let mut shared = self.shared.lock().unwrap();
        let pins = shared.sessions.get_mut(&session).expect("session is open");
        pins.present.insert(r);
    }

    /// Make the unnamed file `file` the read-only content-addressed file
    /// `dest` unless that exists already; returns whether it didn't.
    fn publish(&self, file: &File, dest: &str) -> Result<bool> {
        rustix::fs::fchmod(file, Mode::from_raw_mode(0o444))?;
        dir::sync_unnamed(file).with_context(|| format!("writing {dest}"))?;
        // Another session may have added the same file since it was found
        // missing; linking never replaces it.
        self.link_in_dir(dest, FANOUT_MODE, || self.dir.link(file, dest))
    }

    /// Give a file the name `dest` with `link`, creating its directory
    /// (with `mode`) first; returns false if the name was taken. The GC
    /// removes fan-out directories it emptied, also between creating one
    /// and linking into it, so then this creates it again.
    fn link_in_dir(
        &self,
        dest: &str,
        mode: u32,
        link: impl Fn() -> Result<(), Errno>,
    ) -> Result<bool> {
        let (subdir, _) = dest.rsplit_once('/').unwrap();
        for _ in 0..3 {
            dir::mkdir_exist_ok(self.dir.fd(), subdir, mode)
                .with_context(|| format!("creating {subdir}"))?;
            match link() {
                Ok(()) => return Ok(true),
                Err(Errno::EXIST) => return Ok(false),
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e).with_context(|| format!("linking {dest}")),
            }
        }
        bail!("linking {dest}: its directory keeps disappearing")
    }

    /// Record that the blob `hash`, which is in the store, has the SHA-256
    /// `sha256` (`sha256/ab/cdef…`), unless that is known. The entry isn't
    /// synced: a crash may leave it empty, which names nothing (and is
    /// written again), while its name can't outlast the blob's, made
    /// before it.
    fn index_sha256(&self, sha256: &[u8; 32], hash: &Hash) -> Result<()> {
        let name = sha256_name(sha256);
        if let Some(data) = self.dir.read_file(&name)? {
            if dir::parse_id(&name, &data).is_ok() {
                return Ok(());
            }
            dir::remove_file(self.dir.fd(), &name)?;
        }
        let mut file = self.dir.unnamed_file(0o600)?;
        io::Write::write_all(&mut file, format!("{hash}\n").as_bytes())
            .with_context(|| format!("writing {name}"))?;
        self.link_in_dir(&name, 0o700, || self.dir.link(&file, &name))?;
        Ok(())
    }

    /// The directory of the root set `set` of user `uid`.
    fn set_path(uid: u32, set: &str) -> String {
        format!("roots/{uid}/{set}")
    }

    /// The root sets, by user and id.
    pub fn root_sets(&self) -> Result<Vec<RootSet>> {
        let mut sets = Vec::new();
        for (user, kind) in self.dir.typed_entries("roots")? {
            let Some(uid) = user
                .parse::<u32>()
                .ok()
                .filter(|_| kind == FileType::Directory)
            else {
                continue;
            };
            for id in self.dir.list_dir(&format!("roots/{user}"))? {
                if check_set_id(&id).is_err() {
                    continue;
                }
                let path = Server::set_path(uid, &id);
                let stat = rustix::fs::statat(self.dir.fd(), path.as_str(), AtFlags::empty())
                    .with_context(|| format!("checking {path}"))?;
                let changed = SystemTime::UNIX_EPOCH
                    + std::time::Duration::new(stat.st_mtime as u64, stat.st_mtime_nsec as u32);
                let roots = self.dir.list_dir(&path)?.len() as u64;
                sets.push(RootSet {
                    uid,
                    id,
                    changed,
                    roots,
                });
            }
        }
        sets.sort_by(|a, b| (a.uid, &a.id).cmp(&(b.uid, &b.id)));
        Ok(sets)
    }

    /// Remove the root set `set` of user `uid`, for a state directory or a
    /// user that is gone. Returns whether it was there.
    pub fn drop_root_set(&self, uid: u32, set: &str) -> Result<bool> {
        check_set_id(set)?;
        let path = Server::set_path(uid, set);
        if !self.dir.exists(&path)? {
            return Ok(false);
        }
        for name in self.dir.list_dir(&path)? {
            dir::remove_file(self.dir.fd(), &format!("{path}/{name}"))?;
        }
        match rustix::fs::unlinkat(self.dir.fd(), path.as_str(), AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(true),
            Err(e) => Err(e).with_context(|| format!("removing {path}")),
        }
    }

    /// Every root of every set: the file it is in, and what it names.
    pub(super) fn all_roots(&self) -> Result<Vec<(String, Ref)>> {
        let mut roots = Vec::new();
        for set in self.root_sets()? {
            let path = Server::set_path(set.uid, &set.id);
            for name in self.dir.list_dir(&path)? {
                if let Some(r) = parse_root(&name) {
                    roots.push((format!("{path}/{name}"), r));
                }
            }
        }
        Ok(roots)
    }

    pub(super) fn files(&self) -> &Dir {
        &self.dir
    }

    pub(super) fn exclusive(&self) -> bool {
        self.exclusive
    }

    /// Start marking for the GC: from now on, what sessions pin is logged.
    /// Returns every session's temporary roots.
    pub(super) fn start_marking(&self) -> Vec<Ref> {
        let mut shared = self.shared.lock().unwrap();
        shared.log = Some(Vec::new());
        shared
            .sessions
            .values()
            .flat_map(|p| p.all.iter().copied())
            .collect()
    }

    /// Lock what sessions share, to end marking: while held, no session
    /// pins anything.
    pub(super) fn lock_pins(&self) -> PinsGuard<'_> {
        PinsGuard(self.shared.lock().unwrap())
    }

    /// Stop logging pins (after a GC failed while marking).
    pub(super) fn stop_marking(&self) {
        self.shared.lock().unwrap().log = None;
    }

    pub(super) fn gc_lock(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        match self.gc_running.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::WouldBlock) => {
                bail!("a garbage collection of the store is already running")
            }
            Err(std::sync::TryLockError::Poisoned(e)) => Ok(e.into_inner()),
        }
    }
}

/// Holds what sessions share; see [`Server::lock_pins`].
pub(super) struct PinsGuard<'a>(std::sync::MutexGuard<'a, Shared>);

impl PinsGuard<'_> {
    /// What sessions pinned while the GC marked; logging stops.
    pub(super) fn take_log(&mut self) -> Vec<Ref> {
        self.0.log.take().unwrap_or_default()
    }
}

/// A root set (see [`Server::root_sets`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootSet {
    pub uid: u32,
    pub id: String,
    /// When roots were last added to or removed from it, or it was
    /// replaced as a whole.
    pub changed: SystemTime,
    /// How many roots it has.
    pub roots: u64,
}

/// Check the id of a root set: 1 to 64 lowercase ASCII letters, digits
/// and `-`, not starting with `-`.
pub fn check_set_id(id: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&id.len())
            && !id.starts_with('-')
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "bad root set id {id:?}"
    );
    Ok(())
}

/// The file name of root `r` in a set: `b-HASH` or `o-HASH`.
fn root_name(r: Ref) -> String {
    match r {
        Ref::Blob(h) => format!("b-{h}"),
        Ref::Object(h) => format!("o-{h}"),
    }
}

/// The root a file in a set names, if it is one.
fn parse_root(name: &str) -> Option<Ref> {
    let (kind, hash) = name.split_once('-')?;
    let hash = super::parse_hash(hash)?;
    match kind {
        "b" => Some(Ref::Blob(hash)),
        "o" => Some(Ref::Object(hash)),
        _ => None,
    }
}

/// A client's session with a [`Server`]: what it adds, or is told is
/// present, is a temporary root until the session is dropped. Its roots
/// go to the root set of its user and set id, if it has one. Safe to use
/// from several threads at once.
pub struct Session {
    server: Arc<Server>,
    id: u64,
    uid: u32,
    set: Option<String>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut shared = self.server.shared.lock().unwrap();
        shared.sessions.remove(&self.id);
    }
}

impl Session {
    pub fn server(&self) -> &Arc<Server> {
        &self.server
    }

    /// Pin `r` and tell whether it is in the store; once found, it stays
    /// until the session ends.
    fn pin_present(&self, r: Ref) -> Result<bool> {
        if self.server.pin(self.id, r) {
            return Ok(true);
        }
        // Checked after pinning: if it is here now, the GC sees the pin.
        let present = self.server.dir.exists(&ref_name(r))?;
        if present {
            self.server.set_present(self.id, r);
        }
        Ok(present)
    }

    /// Pin each of `refs`, failing if one isn't in the store: until the
    /// session ends, the GC keeps them, and for objects everything they
    /// refer to.
    pub fn pin(&self, refs: &[Ref]) -> Result<()> {
        for &r in refs {
            ensure!(
                self.pin_present(r)?,
                "{} {} isn't in the store",
                ref_kind(r),
                r.hash()
            );
        }
        Ok(())
    }

    /// Add a blob with the content `content` yields, which must be `size`
    /// bytes if given. With `sha256`, it can be found by its SHA-256 too
    /// ([`Session::find_sha256`]).
    pub fn add_blob(
        &self,
        content: &mut dyn Read,
        size: Option<u64>,
        sha256: bool,
    ) -> Result<Added> {
        let mut file = self.server.dir.unnamed_file(0o600)?;
        let mut writer = HashingWriter::new(&mut file, sha256);
        let written = io::copy(content, &mut writer).context("writing blob")?;
        if let Some(size) = size {
            ensure!(written == size, "a blob of {size} bytes had {written}");
        }
        let (hash, sha256) = writer.finish();
        let r = Ref::Blob(hash);
        let new = !self.pin_present(r)? && self.server.publish(&file, &blob_name(&hash))?;
        self.server.set_present(self.id, r);
        if let Some(sha256) = sha256 {
            self.server.index_sha256(&sha256, &hash)?;
        }
        Ok(Added {
            hash,
            size: written,
            new,
        })
    }

    /// The blob whose SHA-256 is `sha256`, if one was added with it
    /// ([`Session::add_blob`]) and is still in the store; it is pinned.
    pub fn find_sha256(&self, sha256: &[u8; 32]) -> Result<Option<Hash>> {
        let name = sha256_name(sha256);
        let Some(data) = self.server.dir.read_file(&name)? else {
            return Ok(None);
        };
        // An entry that a crash cut short names nothing.
        let Ok(hash) = dir::parse_id(&name, &data) else {
            return Ok(None);
        };
        Ok(self.pin_present(Ref::Blob(hash))?.then_some(hash))
    }

    /// Start a [`Batch`] of blobs, which get their names only when it is
    /// committed.
    pub fn batch(&self) -> Batch<'_> {
        Batch {
            session: self,
            blobs: Vec::new(),
            indexed: Vec::new(),
            staged: Vec::new(),
            hashes: HashSet::new(),
        }
    }

    /// Write the object with `body`, whose references are indexes into
    /// `refs`, in canonical form (see [`object::encode`]), and return its
    /// address. Everything it refers to must be in the store.
    pub fn add_object(&self, refs: &[Ref], body: &serde_json::Value) -> Result<Hash> {
        let data = object::encode(refs, body)?;
        ensure!(
            data.len() as u64 <= MAX_OBJECT,
            "the object is larger than {MAX_OBJECT} bytes"
        );
        // What the object refers to stays as long as the session, and then
        // as long as the object.
        let (used, _) = object::parse_header(&data)?;
        for r in used {
            ensure!(
                self.pin_present(r)?,
                "the object refers to {} {}, which isn't in the store",
                ref_kind(r),
                r.hash()
            );
        }
        let hash = object::address(&data);
        let r = Ref::Object(hash);
        if !self.pin_present(r)? {
            let mut file = self.server.dir.unnamed_file(0o600)?;
            io::Write::write_all(&mut file, &data).context("writing object")?;
            self.server.publish(&file, &object_name(&hash))?;
            self.server.set_present(self.id, r);
        }
        Ok(hash)
    }

    /// The directory of this session's root set, created if needed.
    fn set_dir(&self) -> Result<String> {
        let set = self.set.as_deref().context("the session has no root set")?;
        let dir = self.server.dir.fd();
        let user = format!("roots/{}", self.uid);
        dir::mkdir_exist_ok(dir, &user, 0o700).with_context(|| format!("creating {user}"))?;
        let path = Server::set_path(self.uid, set);
        dir::mkdir_exist_ok(dir, &path, 0o700).with_context(|| format!("creating {path}"))?;
        Ok(path)
    }

    /// Pin `refs` (see [`Session::pin`]) and create their files in the
    /// set's directory `path`.
    fn create_roots(&self, path: &str, refs: impl IntoIterator<Item = Ref>) -> Result<()> {
        for r in refs {
            ensure!(
                self.pin_present(r)?,
                "can't add a root for {} {}: it isn't in the store",
                ref_kind(r),
                r.hash()
            );
            let file = format!("{path}/{}", root_name(r));
            match self.server.dir.openat(
                &file,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                0o600,
            ) {
                Ok(_) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e).with_context(|| format!("creating {file}")),
            }
        }
        Ok(())
    }

    /// Add `refs` to the session's root set, which keeps them and what
    /// they refer to until they are removed. Each must be in the store.
    pub fn add_roots(&self, refs: &[Ref]) -> Result<()> {
        let path = self.set_dir()?;
        self.create_roots(&path, refs.iter().copied())
    }

    /// Make `refs` the session's root set, removing the roots it had that
    /// aren't among them.
    pub fn replace_roots(&self, refs: &[Ref]) -> Result<()> {
        let path = self.set_dir()?;
        let new: HashSet<Ref> = refs.iter().copied().collect();
        let mut old = HashSet::new();
        for name in self.server.dir.list_dir(&path)? {
            match parse_root(&name) {
                Some(r) => {
                    old.insert(r);
                }
                // Not a root: nothing should be there.
                None => {
                    dir::remove_file(self.server.dir.fd(), &format!("{path}/{name}"))?;
                }
            }
        }
        self.create_roots(&path, new.difference(&old).copied())?;
        for &r in old.difference(&new) {
            dir::remove_file(self.server.dir.fd(), &format!("{path}/{}", root_name(r)))?;
        }
        // The set's time is when its client last replaced it, which shows
        // that the client is still there.
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_NOW,
        };
        let times = Timestamps {
            last_access: now,
            last_modification: now,
        };
        rustix::fs::utimensat(
            self.server.dir.fd(),
            path.as_str(),
            &times,
            AtFlags::empty(),
        )
        .with_context(|| format!("touching {path}"))?;
        Ok(())
    }

    /// The path of this session's root set, if it has one.
    pub(super) fn set_path(&self) -> Option<String> {
        self.set
            .as_deref()
            .map(|set| Server::set_path(self.uid, set))
    }
}

/// Blobs added together, whose data is synced once for all of them: each
/// is written to a named file in `tmp/` and gets its name in `blobs/` only
/// in [`Batch::commit`], after a `syncfs`. Staged blobs that aren't
/// committed are removed when the batch is dropped (or by the GC, if the
/// process is killed). Until then, the blobs aren't in the store: another
/// batch adding the same content stages a copy of its own, and whichever
/// commits first adds it. Every blob is pinned in the session.
pub struct Batch<'a> {
    session: &'a Session,
    /// The content of each blob added, in order.
    blobs: Vec<Content>,
    /// The SHA-256 of the blobs added with it.
    indexed: Vec<([u8; 32], Hash)>,
    /// The name in `tmp/` and the hash and size of each staged blob.
    staged: Vec<(String, Hash, u64)>,
    /// The hashes of the staged blobs.
    hashes: HashSet<Hash>,
}

impl Batch<'_> {
    /// Stream `content` into the batch, returning its hash and size.
    /// Content that is in the store or in the batch already is dropped.
    /// With `sha256`, the blob can be found by its SHA-256 once committed
    /// (see [`Session::find_sha256`]).
    pub fn add_blob(&mut self, content: &mut dyn Read, sha256: bool) -> Result<(Hash, u64)> {
        let session = self.session;
        let dir = &session.server.dir;
        let mut file = dir.unnamed_file(0o600)?;
        let mut writer = HashingWriter::new(&mut file, sha256);
        let size = io::copy(content, &mut writer).context("writing blob")?;
        let (hash, sha256) = writer.finish();
        self.blobs.push(Content { hash, size });
        if let Some(sha256) = sha256 {
            self.indexed.push((sha256, hash));
        }
        if self.hashes.contains(&hash) || session.pin_present(Ref::Blob(hash))? {
            return Ok((hash, size));
        }
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o444))?;
        let tmp = dir.tmp_name();
        dir.link(&file, &tmp)
            .with_context(|| format!("linking {tmp}"))?;
        self.staged.push((tmp, hash, size));
        self.hashes.insert(hash);
        Ok((hash, size))
    }

    /// Sync the staged blobs' data to disk and give each its name in
    /// `blobs/`, unless another session added it meanwhile. Returns the
    /// content of each blob added, in order, and what was new.
    pub fn commit(mut self) -> Result<(Vec<Content>, Committed)> {
        let mut committed = Committed::default();
        let blobs = std::mem::take(&mut self.blobs);
        let session = self.session;
        let dir = session.server.dir.fd();
        if !self.staged.is_empty() {
            rustix::fs::syncfs(dir).context("syncing the store's filesystem")?;
        }
        // Taken off one at a time, so that on an error the rest are
        // removed when the batch is dropped.
        while let Some((tmp, hash, size)) = self.staged.pop() {
            let dest = blob_name(&hash);
            let linked = session.server.link_in_dir(&dest, FANOUT_MODE, || {
                rustix::fs::linkat(dir, &tmp, dir, &dest, AtFlags::empty())
            });
            dir::remove_file(dir, &tmp)?;
            if linked? {
                committed.blobs += 1;
                committed.bytes += size;
            }
            session.server.set_present(session.id, Ref::Blob(hash));
        }
        // After the blobs, so that an entry's blob is there.
        for (sha256, hash) in std::mem::take(&mut self.indexed) {
            session.server.index_sha256(&sha256, &hash)?;
        }
        Ok((blobs, committed))
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        for (tmp, _, _) in &self.staged {
            let _ = rustix::fs::unlinkat(self.session.server.dir.fd(), tmp, AtFlags::empty());
        }
    }
}
