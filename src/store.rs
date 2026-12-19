//! The content-addressed store of blobs (file contents) and objects (skl's
//! own records), as its clients use it.
//!
//! Layout:
//! - `skl-store.json` — the store manifest
//!   ([`StoreManifest`](server::StoreManifest)): marks the directory as a
//!   store, and records the version of the store format and the store's id
//! - `blobs/ab/cdef…` — file contents, named by BLAKE3 hash, read-only
//! - `objects/ab/cdef…` — skl's own records ([`crate::object`]), named by
//!   their address, read-only
//! - `roots/<uid>/<set>/` — the root sets: what each client's labels refer
//!   to, which the GC keeps (see [`server`])
//! - `sha256/ab/cdef…` — the download index: the BLAKE3 hash of a blob by
//!   its SHA-256, for blobs added with it
//! - `tmp/` — staging area for files being written: unnamed (`O_TMPFILE`)
//!   until complete and checked, except blobs of a batch and files that
//!   replace others (the store manifest), which get a name here before
//!   they are moved into place
//!
//! The store holds content only: what maps names to content (package
//! indexes, repos, keyrings) is a claim of the client that made it, kept
//! in the client's state ([`crate::state`]). Content is named by its hash,
//! which the store computes, so any user can add any of it and all can
//! share it.
//!
//! The store has one writer, a [`server::Server`]: the daemon, which
//! owns a store shared by a machine's users, or the client's own process
//! for a local store. A client reads blobs and objects directly from the
//! store's directory ([`Reader`]) and writes through a session of the
//! server ([`Store`]). After a crash, every name in the store has its
//! complete content, and what a name refers to is there too: a file's data
//! is synced before it gets its name, and names become durable with
//! btrfs's transactions, which keep the order in which they were made
//! (see Crashes in DECISIONS.md).

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use rustix::fs::OFlags;
use rustix::io::Errno;

use crate::daemon::protocol;
use crate::manifest::{BlobId, Content, Hash, Package};
use crate::object::{self, Object, Ref};
use crate::spec::BuildSpec;

pub mod gc;
pub mod server;

pub use crate::format::{FormatVersion, VersionProblem, WrongVersion};
pub use server::{Migrated, format_version};

/// The error when a lock is needed exclusively (by the GC or a
/// migration) but another process uses the store or the client's state
/// (found with [`anyhow::Error::downcast_ref`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InUse(pub &'static str);

impl std::fmt::Display for InUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is in use by another process", self.0)
    }
}

impl std::error::Error for InUse {}

/// Take the store's lock: a `flock` on the store's directory, held until
/// every fd of that open directory is closed. Every process that opens a
/// local store holds it shared, waiting while it is held exclusively; the
/// GC and migrations hold it exclusively, and fail with [`InUse`] rather
/// than wait. The daemon holds it exclusively while it runs.
pub(crate) fn lock(dir: impl AsFd, exclusive: bool) -> Result<()> {
    lock_dir(dir, exclusive, "the store")
}

/// [`lock`] for the directory of `what`.
pub(crate) fn lock_dir(dir: impl AsFd, exclusive: bool, what: &'static str) -> Result<()> {
    use rustix::fs::FlockOperation;
    let op = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockShared
    };
    match rustix::fs::flock(dir, op) {
        Ok(()) => Ok(()),
        Err(Errno::WOULDBLOCK) => Err(InUse(what).into()),
        Err(e) => Err(e).with_context(|| format!("locking {what}")),
    }
}

/// Result of adding one blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Added {
    pub hash: Hash,
    pub size: u64,
    /// False if an identical blob was already present.
    pub new: bool,
}

/// What committing a [`Batch`] added.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Committed {
    /// Blobs that weren't in the store.
    pub blobs: u64,
    /// Their total size.
    pub bytes: u64,
}

/// Destination for file contents found while importing a package.
///
/// Frontends write through this instead of using [`Store`] directly, so they
/// can run in a sandboxed process that has no access to the store. The sink
/// returns no hash, so a sink in another process needn't wait for the
/// receiver: the receiver hashes the content and resolves the returned ids
/// (see [`Package::resolve`](crate::manifest::Package::resolve)).
pub trait BlobSink {
    /// Add a blob of `size` bytes; `content` must yield exactly that.
    fn add_blob(&mut self, size: u64, content: &mut dyn Read) -> Result<BlobId>;
}

impl<T: BlobSink + ?Sized> BlobSink for &mut T {
    fn add_blob(&mut self, size: u64, content: &mut dyn Read) -> Result<BlobId> {
        (**self).add_blob(size, content)
    }
}

/// Why a directory isn't a store: the error of opening one (found with
/// [`anyhow::Error::downcast_ref`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAStore {
    /// There is nothing at the path.
    Missing,
    /// What is at the path isn't a directory.
    NotADirectory,
    /// The directory is empty.
    Empty,
    /// The directory isn't empty but has no store manifest (`skl-store.json`).
    NoManifest,
    /// A directory of the layout is missing (or isn't a directory).
    NoSubdir(&'static str),
}

impl std::fmt::Display for NotAStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use server::MANIFEST;
        match self {
            NotAStore::Missing => write!(f, "not a store: it doesn't exist"),
            NotAStore::NotADirectory => write!(f, "not a store: it isn't a directory"),
            NotAStore::Empty => write!(f, "not a store: it is empty"),
            NotAStore::NoManifest => write!(f, "not a store: it has no {MANIFEST}"),
            NotAStore::NoSubdir(sub) => write!(f, "not a store: it has no {sub}/ directory"),
        }
    }
}

impl std::error::Error for NotAStore {}

impl NotAStore {
    /// Whether setting up a store would make it one: that is refused for a
    /// non-empty directory without a manifest and what isn't a directory.
    pub fn can_init(self) -> bool {
        match self {
            NotAStore::Missing | NotAStore::Empty | NotAStore::NoSubdir(_) => true,
            NotAStore::NotADirectory | NotAStore::NoManifest => false,
        }
    }
}

pub(crate) fn blob_name(hash: &Hash) -> String {
    let hex = hash.to_string();
    format!("blobs/{}/{}", &hex[..2], &hex[2..])
}

pub(crate) fn object_name(hash: &Hash) -> String {
    let hex = hash.to_string();
    format!("objects/{}/{}", &hex[..2], &hex[2..])
}

/// The hash `s` names, if `s` is one in the store's form (lowercase hex).
pub(crate) fn parse_hash(s: &str) -> Option<Hash> {
    let hash: Hash = s.parse().ok()?;
    (hash.to_string() == s).then_some(hash)
}

/// Reads a store's blobs and objects from its directory, which needs no
/// more than search permission on the directories: a hash is enough to
/// open a blob or object.
pub struct Reader {
    dir: OwnedFd,
}

impl Reader {
    /// Read the store in the directory `dir`, e.g. one passed to a worker.
    pub fn from_dir(dir: OwnedFd) -> Reader {
        Reader { dir }
    }

    /// The store's directory, e.g. for passing to a worker process.
    pub fn dir(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }

    fn open(&self, name: &str) -> Result<OwnedFd, Errno> {
        rustix::fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
    }

    /// Open a blob for reading.
    pub fn open_blob(&self, hash: &Hash) -> Result<OwnedFd> {
        let name = blob_name(hash);
        self.open(&name)
            .with_context(|| format!("opening store blob {name}"))
    }

    /// Read the object with address `hash`, checking that its bytes have
    /// that address and that its references are within its header.
    pub fn read_object(&self, hash: &Hash) -> Result<Object> {
        let max = server::MAX_OBJECT;
        let fd = self
            .open(&object_name(hash))
            .with_context(|| format!("opening object {hash}"))?;
        let mut data = Vec::new();
        File::from(fd)
            .take(max + 1)
            .read_to_end(&mut data)
            .with_context(|| format!("reading object {hash}"))?;
        ensure!(
            data.len() as u64 <= max,
            "object {hash} is larger than {max} bytes"
        );
        ensure!(
            object::address(&data) == *hash,
            "object {hash} is corrupt: its content has another address"
        );
        object::decode(&data).with_context(|| format!("reading object {hash}"))
    }

    /// The package with id `id`.
    pub fn load_package(&self, id: &Hash) -> Result<Package> {
        let obj = self.read_object(id)?;
        let pkg = Package::from_object(&obj).with_context(|| format!("reading package {id}"))?;
        pkg.validate()
            .with_context(|| format!("checking package {id}"))?;
        Ok(pkg)
    }
}

/// A client's handle on a store: it reads directly ([`Reader`]) and
/// writes through a session with the store's server (see
/// [`server::Session`]), which pins everything the client adds or is told
/// is present until the handle is dropped. Safe to use from several
/// threads at once.
pub struct Store {
    reader: Reader,
    id: String,
    backend: Backend,
}

enum Backend {
    /// A store this process writes itself.
    Local(server::Session),
    /// A store the daemon writes.
    Daemon(crate::daemon::client::Pool),
}

/// Who a [`Store`]'s session is for: the root set its roots go to, if
/// any (see [`server::Server::session`]).
#[derive(Debug, Clone, Default)]
pub struct Owner {
    pub set: Option<String>,
}

impl Store {
    /// Use a local store through a session of its server, for the current
    /// user and `owner`'s root set.
    pub fn local(server: Arc<server::Server>, owner: &Owner) -> Result<Store> {
        let dir = rustix::io::fcntl_dupfd_cloexec(server.dir(), 0).context("duplicating fd")?;
        let id = server.id().to_owned();
        let uid = rustix::process::getuid().as_raw();
        let session = server.session(uid, owner.set.as_deref())?;
        Ok(Store {
            reader: Reader::from_dir(dir),
            id,
            backend: Backend::Local(session),
        })
    }

    /// Set up a local store in the directory at `path` (see
    /// [`server::Server::init_path`]) and use it.
    pub fn init_local(path: &Path, owner: &Owner) -> Result<Store> {
        Store::local(Arc::new(server::Server::init_path(path)?), owner)
    }

    /// Use the local store at `path` (see [`server::Server::open_path`]).
    pub fn open_local(path: &Path, owner: &Owner, exclusive: bool) -> Result<Store> {
        Store::local(Arc::new(server::Server::open_path(path, exclusive)?), owner)
    }

    /// Use the store the daemon listening at `socket` serves, for
    /// `owner`'s root set.
    pub fn connect(socket: &Path, owner: &Owner) -> Result<Store> {
        let (pool, dir, id) = crate::daemon::client::Pool::connect(socket, owner.set.as_deref())?;
        Ok(Store {
            reader: Reader::from_dir(dir),
            id,
            backend: Backend::Daemon(pool),
        })
    }

    /// [`Store::init_local`] without a root set, for tests and tools.
    pub fn init_path(path: &Path) -> Result<Store> {
        Store::init_local(path, &Owner::default())
    }

    /// The reading side of the store.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// The store's directory, e.g. for passing to a worker process.
    pub fn dir(&self) -> BorrowedFd<'_> {
        self.reader.dir()
    }

    /// The store's id (see [`server::StoreManifest::id`]).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Open a blob for reading.
    pub fn open_blob(&self, hash: &Hash) -> Result<OwnedFd> {
        self.reader.open_blob(hash)
    }

    /// Read an object (see [`Reader::read_object`]).
    pub fn read_object(&self, hash: &Hash) -> Result<Object> {
        self.reader.read_object(hash)
    }

    /// The package with id `id`.
    pub fn load_package(&self, id: &Hash) -> Result<Package> {
        self.reader.load_package(id)
    }

    /// Add the `size` bytes that `content` yields as a blob. Safe to call
    /// from several threads and processes at once: if the same blob is
    /// added concurrently, one of them adds it and the others report it as
    /// already present.
    pub fn add_blob(&self, content: &mut dyn Read, size: u64) -> Result<Added> {
        self.add_blob_indexed(content, size, false)
    }

    /// [`Store::add_blob`] for a download: the blob can also be found by
    /// its SHA-256 ([`Store::find_download`]), by any client of the store.
    pub fn add_download(&self, content: &mut dyn Read, size: u64) -> Result<Added> {
        self.add_blob_indexed(content, size, true)
    }

    fn add_blob_indexed(&self, content: &mut dyn Read, size: u64, sha256: bool) -> Result<Added> {
        match &self.backend {
            Backend::Local(session) => session.add_blob(content, Some(size), sha256),
            Backend::Daemon(_) => {
                let mut batch = self.batch()?;
                batch.add(size, content, sha256)?;
                let (blobs, committed) = batch.commit()?;
                let Content { hash, size } = blobs[0];
                Ok(Added {
                    hash,
                    size,
                    new: committed.blobs > 0,
                })
            }
        }
    }

    /// [`Store::add_blob`] for content in memory.
    pub fn add_bytes(&self, data: &[u8]) -> Result<Added> {
        self.add_blob(&mut { data }, data.len() as u64)
    }

    /// Start a [`Batch`] of blobs, whose data is synced together when it is
    /// committed.
    pub fn batch(&self) -> Result<Batch<'_>> {
        Ok(Batch {
            inner: match &self.backend {
                Backend::Local(session) => BatchInner::Local(session.batch()),
                Backend::Daemon(pool) => BatchInner::Daemon(pool.batch()?),
            },
            count: 0,
        })
    }

    /// Write the object with `body`, whose references are indexes into
    /// `refs`, in canonical form (see [`object::encode`]), and return its
    /// address. Everything it refers to must be in the store.
    pub fn add_object(&self, refs: &[Ref], body: &serde_json::Value) -> Result<Hash> {
        match &self.backend {
            Backend::Local(session) => session.add_object(refs, body),
            Backend::Daemon(pool) => pool.add_object(refs, body),
        }
    }

    /// Add the package manifest `pkg` as an object, after checking it, and
    /// return its address: the package's id.
    pub fn add_package(&self, pkg: &Package) -> Result<Hash> {
        pkg.validate()?;
        let (refs, body) = pkg.to_object()?;
        self.add_object(refs.as_slice(), &body)
    }

    /// Write the build spec `spec` as an object, returning its id.
    pub fn add_build_spec(&self, spec: &BuildSpec) -> Result<Hash> {
        let (refs, body) = spec.to_object()?;
        self.add_object(refs.as_slice(), &body)
    }

    /// The blob whose SHA-256 is `sha256`, if one was added as a download
    /// ([`Store::add_download`]) and is still in the store. It is kept until
    /// this handle is dropped.
    pub fn find_download(&self, sha256: &[u8; 32]) -> Result<Option<Hash>> {
        match &self.backend {
            Backend::Local(session) => session.find_sha256(sha256),
            Backend::Daemon(pool) => {
                pool.request(protocol::FIND_SHA256, &crate::manifest::hex_encode(sha256))
            }
        }
    }

    /// Keep `refs`, and what they refer to, until this handle is dropped;
    /// fails if one isn't in the store. Done before installing packages,
    /// so that a GC can't remove what is being installed.
    pub fn pin(&self, refs: &[Ref]) -> Result<()> {
        match &self.backend {
            Backend::Local(session) => session.pin(refs),
            Backend::Daemon(pool) => pool.request(protocol::PIN, &refs),
        }
    }

    /// Add `refs` to the root set of this handle's [`Owner`]: they and what
    /// they refer to are kept until they are removed. Each must be in the
    /// store.
    pub fn add_roots(&self, refs: &[Ref]) -> Result<()> {
        match &self.backend {
            Backend::Local(session) => session.add_roots(refs),
            Backend::Daemon(pool) => pool.request(protocol::ADD_ROOTS, &refs),
        }
    }

    /// Collect garbage (see [`gc`]). A local store must have been opened
    /// exclusively.
    pub fn gc(&self, options: &gc::Options) -> Result<gc::Report> {
        match &self.backend {
            Backend::Local(session) => session.gc(options),
            Backend::Daemon(pool) => pool.request(protocol::GC, options),
        }
    }

    /// The store's root sets (see [`server::Server::root_sets`]); through
    /// the daemon, only for its own user and root.
    pub fn root_sets(&self) -> Result<Vec<server::RootSet>> {
        match &self.backend {
            Backend::Local(session) => session.server().root_sets(),
            Backend::Daemon(pool) => pool.request(protocol::ROOT_SETS, &()),
        }
    }

    /// Remove the root set `id` of user `uid` (see
    /// [`server::Server::drop_root_set`]); returns whether it was there.
    pub fn drop_root_set(&self, uid: u32, id: &str) -> Result<bool> {
        match &self.backend {
            Backend::Local(session) => session.server().drop_root_set(uid, id),
            Backend::Daemon(pool) => pool.request(
                protocol::DROP_ROOT_SET,
                &protocol::SetName {
                    uid,
                    id: id.to_owned(),
                },
            ),
        }
    }
}

/// Blobs added together, whose data is synced once for all of them when
/// the batch is committed (see [`server::Batch`]). Each blob gets an id,
/// its position in the batch, which [`Batch::commit`] resolves to its
/// content.
pub struct Batch<'a> {
    inner: BatchInner<'a>,
    /// Blobs added.
    count: u64,
}

enum BatchInner<'a> {
    Local(server::Batch<'a>),
    Daemon(crate::daemon::client::Batch<'a>),
}

impl Batch<'_> {
    /// Sync the blobs' data and give them their names. Returns the content
    /// of each blob, by its id, and what was new.
    pub fn commit(self) -> Result<(Vec<Content>, Committed)> {
        match self.inner {
            BatchInner::Local(batch) => batch.commit(),
            BatchInner::Daemon(batch) => batch.commit(),
        }
    }
}

impl Batch<'_> {
    /// Add a blob of `size` bytes; with `sha256`, indexed by its SHA-256.
    fn add(&mut self, size: u64, content: &mut dyn Read, sha256: bool) -> Result<BlobId> {
        match &mut self.inner {
            BatchInner::Local(batch) => {
                let (_, written) = batch.add_blob(content, sha256)?;
                ensure!(written == size, "a blob of {size} bytes had {written}");
            }
            BatchInner::Daemon(batch) => {
                batch.add_blob(size, content, sha256)?;
            }
        }
        let id = BlobId { blob: self.count };
        self.count += 1;
        Ok(id)
    }
}

impl BlobSink for Batch<'_> {
    fn add_blob(&mut self, size: u64, content: &mut dyn Read) -> Result<BlobId> {
        self.add(size, content, false)
    }
}

/// Hash everything `reader` yields (used to identify package archives).
pub fn hash_reader(reader: impl Read) -> std::io::Result<Hash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(reader)?;
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests;
