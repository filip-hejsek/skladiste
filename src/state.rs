//! The client's state: what it names in the store, its labels.
//!
//! Everything that maps a name to content is a claim of the client that
//! made it: an index entry could map the real `bash` archive to another
//! manifest, and package code's results can't be checked by running it
//! again. So these are kept by each client, apart from the store, whose
//! content is named by its hash and can be shared (see [`crate::store`]).
//!
//! Layout:
//! - `skl-state.json` — the state manifest ([`StateManifest`]): the
//!   version of the state format, the state's id (which names its root set
//!   in the store) and the id of the store it belongs to
//! - `packages/<repo>/<key>` — each repo's package index: the id of a
//!   package (its manifest object, see [`Package`](crate::manifest::Package))
//!   by a key of the frontend's, e.g. the hash of the archive it was
//!   imported from (packages imported from files or URLs belong to their
//!   format's pseudo-repo `@FORMAT/@local`, see [`repo::LOCAL`])
//! - `synthetic/<spec>` — the id of the synthetic package that running
//!   package code made for a build spec ([`crate::spec`])
//! - `downloads/<repo>/<name>` — downloaded package archives (and their
//!   signatures), by repo and file name
//! - `repos/<repo>/config.json` — a repo's configuration (see
//!   [`crate::repo`]); its format is the frontend's
//! - `repos/<repo>/syncs/<time>` — the id of a record of each version of
//!   the repo's database that was fetched ([`SyncRecord`], an object); the
//!   database itself is a blob
//! - `keyrings/@FORMAT` — the id of the record of a format's keyring, the
//!   keys its packages are verified with (an object of the frontend's,
//!   e.g. [`crate::arch::keyring`]); created when the first is set
//! - `tmp/` — files being written, and the snapshots of
//!   [`crate::run::run_captured`]
//!
//! `<repo>` is the repo's id `@FORMAT/NAME` (see [`repo::id`]), so it is
//! two directory levels, e.g. `repos/@arch/core/`.
//!
//! The labels are the truth, and the roots in the store are derived from
//! them ([`State::roots`]): a root is added before its label is written,
//! so a crash leaves only extra roots, never a label without its root.
//! Roots whose labels were removed are dropped when the client replaces
//! its whole root set, which [`State::gc`] does before collecting the
//! store's garbage.
//!
//! An open state holds a lock on its directory (`flock`): shared, or
//! exclusive for [`State::gc`] (which replaces the root set: a process
//! adding a root and then its label meanwhile would lose the root) and
//! migrations, which then fail with [`InUse`](crate::store::InUse) if another process uses the
//! state.

use std::fs::File;
use std::io::Write;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::dir::{self, Dir};
use crate::format::{DevFormat, FormatVersion, Formats};
use crate::manifest::Hash;
use crate::object::Ref;
use crate::repo::{self, SyncRecord};
use crate::store::server::random_id;
use crate::store::{self, Owner, Store, gc, lock_dir};

/// The name of the state manifest.
const MANIFEST: &str = "skl-state.json";

/// What the state's lock and messages call it.
const WHAT: &str = "the state directory";

/// The state formats of this build.
const FORMATS: Formats = Formats {
    what: WHAT,
    latest_stable: 0,
    migrations: &[],
    dev: Some(DevFormat {
        version: include_str!("state/dev-version").trim_ascii(),
        migration: None,
    }),
};

const _: () = FORMATS.check();

/// The version of the state format this skl uses.
pub fn format_version() -> FormatVersion {
    FORMATS.current()
}

/// The state manifest, `skl-state.json` in the state's directory.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateManifest {
    /// The version of the state format.
    pub version: FormatVersion,
    /// The state's random id, which names its root set in the store.
    pub id: String,
    /// The id of the store whose content the labels name.
    pub store: String,
}

/// The directories of a state directory, see the module documentation.
const SUBDIRS: [&str; 6] = [
    "packages",
    "synthetic",
    "downloads",
    "repos",
    "keyrings",
    "tmp",
];

/// Why a directory isn't a client's state: the error of [`State::open`]
/// (found with [`anyhow::Error::downcast_ref`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAState {
    /// There is nothing at the path.
    Missing,
    /// The directory is empty.
    Empty,
    /// The directory isn't empty but has no state manifest.
    NoManifest,
    /// A directory of the layout is missing (or isn't a directory).
    NoSubdir(&'static str),
}

impl std::fmt::Display for NotAState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotAState::Missing => write!(f, "not set up: it doesn't exist"),
            NotAState::Empty => write!(f, "not set up: it is empty"),
            NotAState::NoManifest => write!(f, "not a state directory: it has no {MANIFEST}"),
            NotAState::NoSubdir(sub) => write!(f, "not set up: it has no {sub}/ directory"),
        }
    }
}

impl std::error::Error for NotAState {}

/// The state belongs to another store than the one it is used with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherStore {
    pub state: String,
    pub store: String,
}

impl std::fmt::Display for OtherStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the state directory belongs to the store {}, not to this one ({})",
            self.state, self.store
        )
    }
}

impl std::error::Error for OtherStore {}

fn read_manifest(dir: impl AsFd) -> Result<Option<StateManifest>> {
    let manifest = read_manifest_unchecked(dir)?;
    if let Some(manifest) = &manifest {
        FORMATS.ensure_current(&manifest.version)?;
    }
    Ok(manifest)
}

fn read_manifest_unchecked(dir: impl AsFd) -> Result<Option<StateManifest>> {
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
    std::io::Read::read_to_end(&mut File::from(fd), &mut data)
        .with_context(|| format!("reading {MANIFEST}"))?;
    let manifest = serde_json::from_slice(&data).with_context(|| format!("parsing {MANIFEST}"))?;
    Ok(Some(manifest))
}

fn manifest_json(manifest: &StateManifest) -> Result<Vec<u8>> {
    let mut data = serde_json::to_vec_pretty(manifest)?;
    data.push(b'\n');
    Ok(data)
}

/// `keyrings/@<format>`.
fn keyring_name(format: &str) -> Result<String> {
    repo::check_format(format)?;
    Ok(format!("keyrings/@{format}"))
}

/// `packages/<repo>/<key>`.
fn index_name(repo: &str, key: &Hash) -> Result<String> {
    repo::check_id(repo)?;
    Ok(format!("packages/{repo}/{key}"))
}

/// `downloads/<repo>/<name>`, if `name` is a plain file name.
fn download_path(repo: &str, name: &str) -> Result<String> {
    repo::check_id(repo)?;
    ensure!(
        !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\0']),
        "bad file name {name:?} for a download"
    );
    Ok(format!("downloads/{repo}/{name}"))
}

/// A client's state directory (see the module documentation).
pub struct State {
    dir: Dir,
    manifest: StateManifest,
    /// Whether this holds the state's lock exclusively.
    exclusive: bool,
}

/// What [`State::gc`] does besides collecting the store's garbage.
#[derive(Debug, Clone, Default)]
pub struct GcOptions {
    /// Keep only the latest this many sync records of each repo (by fetch
    /// time), removing older ones, so that the store can remove the
    /// databases only they refer to. `None` keeps them all.
    pub keep_syncs: Option<NonZeroUsize>,
    /// Only count what would be removed.
    pub dry_run: bool,
}

/// What [`State::gc`] removed (or would remove).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Sync records removed by [`GcOptions::keep_syncs`].
    pub syncs: u64,
    /// Leftovers removed from the state's `tmp/`.
    pub tmp: u64,
    /// What the store removed.
    pub store: gc::Report,
}

impl State {
    /// Make the directory `dir` the state of a client of the store with id
    /// `store`, with a new random id. `dir` must be empty or already a
    /// state of the format version this skl uses (of that store); then the
    /// parts of the layout that are missing are created.
    pub fn init(dir: OwnedFd, store: &str) -> Result<State> {
        lock_dir(&dir, false, WHAT)?;
        if dir::is_empty(&dir)? {
            let manifest = StateManifest {
                version: format_version(),
                id: random_id()?,
                store: store.to_owned(),
            };
            // The manifest comes first, so an interrupted init can be
            // repeated, and a concurrent one finds it.
            dir::write_manifest(dir.as_fd(), MANIFEST, &manifest_json(&manifest)?)?;
        }
        let Some(manifest) = read_manifest(&dir)? else {
            bail!("the directory isn't empty and has no {MANIFEST}, so it isn't a state directory");
        };
        ensure!(
            manifest.store == store,
            OtherStore {
                state: manifest.store,
                store: store.to_owned()
            }
        );
        for sub in SUBDIRS {
            let mode = if sub == "tmp" { 0o700 } else { 0o755 };
            dir::mkdir_exist_ok(&dir, sub, mode).with_context(|| format!("creating {sub}/"))?;
        }
        State::open_locked(dir, false)
    }

    /// [`State::init`] for the directory at `path`, which is created if
    /// needed (with its parents).
    pub fn init_path(path: &Path, store: &str) -> Result<State> {
        std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
        let dir = dir::open_path(path).with_context(|| format!("opening {}", path.display()))?;
        State::init(dir, store)
            .with_context(|| format!("setting up the state directory {}", path.display()))
    }

    /// Use the state in the directory `dir`, which [`State::init`] has set
    /// up. Fails with [`NotAState`] if it hasn't, and with
    /// [`WrongVersion`](crate::format::WrongVersion) if it isn't of the
    /// format version this skl uses. With `exclusive`, holds its lock
    /// exclusively, failing with [`InUse`](crate::store::InUse) if another process uses it;
    /// otherwise shared, waiting while another process holds it
    /// exclusively.
    pub fn open(dir: OwnedFd, exclusive: bool) -> Result<State> {
        lock_dir(&dir, exclusive, WHAT)?;
        State::open_locked(dir, exclusive)
    }

    fn open_locked(dir: OwnedFd, exclusive: bool) -> Result<State> {
        if dir::is_empty(&dir)? {
            return Err(NotAState::Empty.into());
        }
        let Some(manifest) = read_manifest(&dir)? else {
            return Err(NotAState::NoManifest.into());
        };
        store::server::check_set_id(&manifest.id)?;
        let dir = Dir::new(dir);
        if let Some(sub) = dir.missing_subdir(&SUBDIRS)? {
            return Err(NotAState::NoSubdir(sub).into());
        }
        Ok(State {
            dir,
            manifest,
            exclusive,
        })
    }

    /// [`State::open`] for the directory at `path`.
    pub fn open_path(path: &Path, exclusive: bool) -> Result<State> {
        let dir = match dir::open_path(path) {
            Ok(dir) => Ok(dir),
            Err(Errno::NOENT) => Err(NotAState::Missing.into()),
            Err(e) => Err(anyhow::Error::from(e)),
        };
        dir.and_then(|dir| State::open(dir, exclusive))
            .with_context(|| format!("opening the state directory {}", path.display()))
    }

    /// Migrate the state in the directory at `path` to the format version
    /// this skl uses (see [`crate::store::server::Server::migrate`]).
    pub fn migrate_path(path: &Path, allow_dev: bool) -> Result<store::Migrated> {
        let dir = dir::open_path(path).with_context(|| format!("opening {}", path.display()))?;
        State::migrate(dir, allow_dev)
            .with_context(|| format!("migrating the state directory {}", path.display()))
    }

    fn migrate(dir: OwnedFd, allow_dev: bool) -> Result<store::Migrated> {
        lock_dir(&dir, true, WHAT)?;
        let Some(manifest) = read_manifest_unchecked(&dir)? else {
            return Err(NotAState::NoManifest.into());
        };
        let from = manifest.version.clone();
        let dir = Dir::new(dir);
        let mut manifest = manifest;
        for step in FORMATS.plan(&from, allow_dev)? {
            (step.migration)(dir.fd()).with_context(|| {
                format!(
                    "migrating the state directory to format version {}",
                    step.to
                )
            })?;
            manifest.version = step.to;
            dir.write_replace(MANIFEST, &manifest_json(&manifest)?, 0o644)?;
        }
        Ok(store::Migrated {
            from,
            to: FORMATS.current(),
        })
    }

    /// The state's id, which names its root set.
    pub fn id(&self) -> &str {
        &self.manifest.id
    }

    /// Who a [`Store`] used with this state is for: its root set.
    pub fn owner(&self) -> Owner {
        Owner {
            set: Some(self.manifest.id.clone()),
        }
    }

    /// Fail with [`OtherStore`] unless the state belongs to `store`.
    pub fn check_store(&self, store: &Store) -> Result<()> {
        ensure!(
            self.manifest.store == store.id(),
            OtherStore {
                state: self.manifest.store.clone(),
                store: store.id().to_owned()
            }
        );
        Ok(())
    }

    /// The `tmp/` directory, for entries named by [`State::unique_name`],
    /// such as the snapshots of [`crate::run::run_captured`].
    pub(crate) fn tmp_dir(&self) -> Result<OwnedFd> {
        self.dir.tmp_dir()
    }

    /// A name unique among all processes using the state, for an entry in
    /// [`State::tmp_dir`].
    pub(crate) fn unique_name(&self) -> String {
        self.dir.unique_name()
    }

    /// Write the label `name` holding `id`, replacing what was there,
    /// after adding `roots` to the root set.
    fn write_label(&self, store: &Store, name: &str, id: &Hash, roots: &[Ref]) -> Result<()> {
        store.add_roots(roots)?;
        self.dir
            .write_replace(name, format!("{id}\n").as_bytes(), 0o644)
    }

    /// The id of the package that `repo`'s index has under `key` (e.g.
    /// the hash of the archive it was made from), if any.
    pub fn indexed_package(&self, repo: &str, key: &Hash) -> Result<Option<Hash>> {
        self.dir.read_id(&index_name(repo, key)?)
    }

    /// The keys in `repo`'s package index with the ids they hold, sorted
    /// by key.
    pub fn package_index(&self, repo: &str) -> Result<Vec<(Hash, Hash)>> {
        repo::check_id(repo)?;
        let mut keys: Vec<Hash> = self
            .dir
            .list_dir_if_exists(&format!("packages/{repo}"))?
            .iter()
            .filter_map(|n| n.parse().ok())
            .collect();
        keys.sort();
        let mut index = Vec::new();
        for key in keys {
            if let Some(id) = self.indexed_package(repo, &key)? {
                index.push((key, id));
            }
        }
        Ok(index)
    }

    /// Record the package `id` (in `store`) under `key` in `repo`'s
    /// package index, replacing what was there. Concurrent writes of the
    /// same key don't interfere; one of them wins.
    pub fn index_package(&self, store: &Store, repo: &str, key: &Hash, id: &Hash) -> Result<()> {
        let name = index_name(repo, key)?;
        self.mkdir_repo("packages", repo)?;
        self.write_label(store, &name, id, &[Ref::Object(*id)])
    }

    /// Remove `key` from `repo`'s package index. Returns whether it was
    /// there. The package stays in the store until a GC after the next
    /// [`State::gc`].
    pub fn unindex_package(&self, repo: &str, key: &Hash) -> Result<bool> {
        dir::remove_file(self.dir.fd(), &index_name(repo, key)?)
    }

    /// The id of the synthetic package recorded for the build spec
    /// `spec`, if any.
    pub fn synthetic(&self, spec: &Hash) -> Result<Option<Hash>> {
        self.dir.read_id(&format!("synthetic/{spec}"))
    }

    /// Record `id` as the synthetic package of the build spec `spec`,
    /// replacing what was recorded before. Both are kept in the store.
    pub fn save_synthetic(&self, store: &Store, spec: &Hash, id: &Hash) -> Result<()> {
        let roots = [Ref::Object(*spec), Ref::Object(*id)];
        self.write_label(store, &format!("synthetic/{spec}"), id, &roots)
    }

    /// The id of the record of package format `format`'s keyring, if one
    /// was set.
    pub fn keyring(&self, format: &str) -> Result<Option<Hash>> {
        self.dir.read_id(&keyring_name(format)?)
    }

    /// Make the object `id` the record of `format`'s keyring, replacing the
    /// one before.
    pub fn set_keyring(&self, store: &Store, format: &str, id: &Hash) -> Result<()> {
        let name = keyring_name(format)?;
        self.write_label(store, &name, id, &[Ref::Object(*id)])
    }

    /// Add the repo with id `name` with `config` (in the frontend's
    /// format). Fails if the repo exists, or is a pseudo-repo.
    pub fn add_repo(&self, name: &str, config: &impl Serialize) -> Result<()> {
        let (format, repo_name) = repo::split_id(name)?;
        repo::check_name(repo_name)?;
        let parent = format!("repos/@{format}");
        dir::mkdir_exist_ok(self.dir.fd(), &parent, 0o755)
            .with_context(|| format!("creating {parent}"))?;
        let dir = format!("repos/{name}");
        match rustix::fs::mkdirat(self.dir.fd(), &dir, Mode::from_raw_mode(0o755)) {
            Ok(()) => {}
            Err(Errno::EXIST) => bail!("repo {name} already exists"),
            Err(e) => return Err(e).with_context(|| format!("creating {dir}")),
        }
        let syncs = format!("{dir}/syncs");
        rustix::fs::mkdirat(self.dir.fd(), &syncs, Mode::from_raw_mode(0o755))
            .with_context(|| format!("creating {syncs}"))?;
        self.dir.write_replace(
            &format!("{dir}/config.json"),
            &serde_json::to_vec(config)?,
            0o644,
        )
    }

    /// Replace the configuration of repo `name`, which must exist.
    pub fn set_repo_config(&self, name: &str, config: &impl Serialize) -> Result<()> {
        repo::check_id(name)?;
        let path = format!("repos/{name}/config.json");
        ensure!(self.dir.exists(&path)?, "no repo {name}");
        self.dir
            .write_replace(&path, &serde_json::to_vec(config)?, 0o644)
    }

    /// Configuration of repo `name`, which must exist.
    pub fn repo_config<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        repo::check_id(name)?;
        self.dir
            .read_json(&format!("repos/{name}/config.json"))?
            .with_context(|| format!("no repo {name}"))
    }

    /// Ids of the configured repos of all formats, sorted.
    pub fn repos(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for namespace in self.dir.list_dir("repos")? {
            let format = namespace.strip_prefix('@').unwrap_or_default();
            if repo::check_format(format).is_err() {
                continue;
            }
            for name in self.dir.list_dir(&format!("repos/{namespace}"))? {
                if repo::check_name(&name).is_ok() {
                    ids.push(format!("{namespace}/{name}"));
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Record a sync of repo `name`: write the record as an object in
    /// `store` and its id as `syncs/<fetched>`. Fails if a record by that
    /// name exists.
    pub fn save_sync(&self, store: &Store, name: &str, record: &SyncRecord) -> Result<()> {
        repo::check_id(name)?;
        ensure!(
            record
                .fetched
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":.-".contains(&b)),
            "bad sync time {:?}",
            record.fetched
        );
        let (refs, body) = record.to_object()?;
        let id = store.add_object(refs.as_slice(), &body)?;
        store.add_roots(&[Ref::Object(id)])?;
        let dest = format!("repos/{name}/syncs/{}", record.fetched);
        self.dir
            .write_new(&dest, format!("{id}\n").as_bytes(), 0o644)
    }

    /// The latest sync of repo `name` (by fetch time), if it was synced;
    /// the record is read from `store`.
    pub fn latest_sync(&self, store: &Store, name: &str) -> Result<Option<SyncRecord>> {
        repo::check_id(name)?;
        let dir = format!("repos/{name}/syncs");
        let latest = self
            .dir
            .list_dir(&dir)?
            .into_iter()
            .filter(|n| !n.starts_with('.'))
            .max();
        let Some(file) = latest else {
            return Ok(None);
        };
        let path = format!("{dir}/{file}");
        let id = self
            .dir
            .read_id(&path)?
            .with_context(|| format!("{path} is gone"))?;
        let obj = store.read_object(&id)?;
        let record = SyncRecord::from_object(&obj).with_context(|| format!("reading {path}"))?;
        Ok(Some(record))
    }

    /// Open `downloads/<repo>/<name>`, if it exists.
    pub fn open_download(&self, repo: &str, name: &str) -> Result<Option<File>> {
        let path = download_path(repo, name)?;
        match self.dir.openat(&path, OFlags::RDONLY, 0) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening {path}")),
        }
    }

    /// The names in `downloads/<repo>/`, sorted.
    pub fn downloads(&self, repo: &str) -> Result<Vec<String>> {
        repo::check_id(repo)?;
        let mut names = self.dir.list_dir_if_exists(&format!("downloads/{repo}"))?;
        names.sort();
        Ok(names)
    }

    /// Remove `downloads/<repo>/<name>`. Returns whether it was there.
    pub fn remove_download(&self, repo: &str, name: &str) -> Result<bool> {
        dir::remove_file(self.dir.fd(), &download_path(repo, name)?)
    }

    /// Create an unnamed file in `tmp/`, which is freed when closed unless
    /// it is saved.
    pub fn tmp_file(&self) -> Result<TmpFile<'_>> {
        Ok(TmpFile {
            state: self,
            file: self.dir.unnamed_file(0o644)?,
        })
    }

    /// Create `<base>/<repo>` and its parent `<base>/@FORMAT` if needed, for
    /// the id `repo` (checked before).
    fn mkdir_repo(&self, base: &str, repo: &str) -> Result<()> {
        let path = format!("{base}/{repo}");
        let parent = path.rsplit_once('/').unwrap().0;
        for p in [parent, &path] {
            dir::mkdir_exist_ok(self.dir.fd(), p, 0o755)
                .with_context(|| format!("creating {p}"))?;
        }
        Ok(())
    }

    /// The labels in the files below `path` (package indexes and keyrings),
    /// each naming an object.
    fn label_roots(&self, path: &str, roots: &mut Vec<Ref>) -> Result<()> {
        for (name, kind) in self.dir.typed_entries(path)? {
            let file = format!("{path}/{name}");
            if kind == FileType::Directory {
                self.label_roots(&file, roots)?;
            } else if let Some(id) = self.dir.read_id(&file)? {
                roots.push(Ref::Object(id));
            }
        }
        Ok(())
    }

    /// The files of every repo's sync records, sorted by time within each
    /// repo, by repo.
    fn sync_files(&self) -> Result<Vec<Vec<String>>> {
        let mut repos = Vec::new();
        for (namespace, kind) in self.dir.typed_entries("repos")? {
            if kind != FileType::Directory {
                continue;
            }
            for (name, kind) in self.dir.typed_entries(&format!("repos/{namespace}"))? {
                let dir = format!("repos/{namespace}/{name}/syncs");
                if kind != FileType::Directory || !self.dir.exists(&dir)? {
                    continue;
                }
                // Fixed-width times: sorted by name is sorted by time.
                let mut syncs = self.dir.list_dir(&dir)?;
                syncs.sort();
                repos.push(syncs.into_iter().map(|s| format!("{dir}/{s}")).collect());
            }
        }
        Ok(repos)
    }

    /// Everything the labels name: the root set they give.
    pub fn roots(&self) -> Result<Vec<Ref>> {
        self.roots_without(&[])
    }

    /// [`State::roots`] without the labels in the files `dropped`.
    fn roots_without(&self, dropped: &[String]) -> Result<Vec<Ref>> {
        let mut roots = Vec::new();
        self.label_roots("packages", &mut roots)?;
        self.label_roots("keyrings", &mut roots)?;
        for name in self.dir.list_dir("synthetic")? {
            let file = format!("synthetic/{name}");
            let spec =
                store::parse_hash(&name).with_context(|| format!("{file} isn't named by an id"))?;
            roots.push(Ref::Object(spec));
            if let Some(id) = self.dir.read_id(&file)? {
                roots.push(Ref::Object(id));
            }
        }
        for file in self.sync_files()?.into_iter().flatten() {
            if dropped.contains(&file) {
                continue;
            }
            if let Some(id) = self.dir.read_id(&file)? {
                roots.push(Ref::Object(id));
            }
        }
        roots.sort_by_key(|r| (matches!(r, Ref::Object(_)), r.hash()));
        roots.dedup();
        Ok(roots)
    }

    /// Collect garbage: drop old sync records if asked, remove leftovers
    /// in `tmp/`, replace the state's root set in `store` with the one its
    /// labels give, and then collect the store's garbage (see
    /// [`crate::store::gc`]). The state must have been opened exclusively.
    pub fn gc(&self, store: &Store, options: &GcOptions) -> Result<GcReport> {
        ensure!(
            self.exclusive,
            "garbage collection needs the state directory opened exclusively"
        );
        self.check_store(store)?;
        let dry_run = options.dry_run;
        let mut dropped = Vec::new();
        if let Some(keep) = options.keep_syncs {
            for syncs in self.sync_files()? {
                let old = syncs.len().saturating_sub(keep.get());
                dropped.extend(syncs.into_iter().take(old));
            }
        }
        if !dry_run {
            // Labels first: if the GC is interrupted, what they kept is
            // garbage next time.
            for file in &dropped {
                dir::remove_file(self.dir.fd(), file)?;
            }
        }
        let remove_snapshot = |tmp: BorrowedFd, name: &str| {
            crate::btrfs::remove_subvolume_at(tmp, std::ffi::OsStr::new(name)).map(drop)
        };
        let tmp = self.dir.clean_tmp(
            dry_run,
            Some((crate::run::SNAPSHOT_PREFIX, &remove_snapshot)),
        )?;
        let roots = self.roots_without(&dropped)?;
        let report = store.gc(&gc::Options {
            roots: Some(roots),
            dry_run,
        })?;
        Ok(GcReport {
            syncs: dropped.len() as u64,
            tmp,
            store: report,
        })
    }
}

/// Set up a local store in the directory at `store` and a state directory
/// for it at `state` (see [`Server::init_path`](store::server::Server::init_path)
/// and [`State::init_path`]), and open both.
pub fn init_local(store: &Path, state: &Path) -> Result<(Store, State)> {
    let server = store::server::Server::init_path(store)?;
    let state = State::init_path(state, server.id())?;
    let store = Store::local(std::sync::Arc::new(server), &state.owner())?;
    Ok((store, state))
}

/// An unnamed file being written in the state's `tmp/` directory; freed
/// when dropped unless saved.
pub struct TmpFile<'a> {
    state: &'a State,
    file: File,
}

impl TmpFile<'_> {
    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// Save the file as `downloads/<repo>/<name>`, replacing any file
    /// there. Returns the open file.
    pub fn save_download(self, repo: &str, name: &str) -> Result<File> {
        let dest = download_path(repo, name)?;
        let dir = &self.state.dir;
        dir::sync_unnamed(&self.file).with_context(|| format!("writing {dest}"))?;
        self.state.mkdir_repo("downloads", repo)?;
        // Linking doesn't replace, so remove the old file first. A
        // concurrent save of the same download can link in between; then
        // replace that one.
        loop {
            dir::remove_file(dir.fd(), &dest)?;
            match dir.link(&self.file, &dest) {
                Ok(()) => return Ok(self.file),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e).with_context(|| format!("linking download to {dest}")),
            }
        }
    }

    /// Write `data` to the file.
    pub fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.file.write_all(data)
    }
}

#[cfg(test)]
mod tests;
