//! Opening directories relative to a directory fd, and the file
//! operations that the store ([`crate::store`]) and the client's state
//! ([`crate::state`]) share: files are written unnamed and get their name
//! once complete, data is synced before a file gets its name, and names
//! are never synced (see Crashes in DECISIONS.md).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::de::DeserializeOwned;

use crate::manifest::Hash;

/// Open the directory `name` in `parent` for reading, without following
/// a symlink there.
pub(crate) fn open_dir(parent: BorrowedFd, name: &OsStr) -> Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(parent, name, flags, Mode::empty())
        .with_context(|| format!("opening {}", name.display()))
}

/// Open the directory at `path` for reading.
pub(crate) fn open_path(path: &Path) -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Create the directory `path` in `dir` with `mode` unless it exists.
pub(crate) fn mkdir_exist_ok(dir: impl AsFd, path: &str, mode: u32) -> Result<(), Errno> {
    match rustix::fs::mkdirat(dir, path, Mode::from_raw_mode(mode)) {
        Err(Errno::EXIST) => Ok(()),
        r => r,
    }
}

/// Whether the directory `dir` has no entries.
pub(crate) fn is_empty(dir: impl AsFd) -> Result<bool> {
    for entry in rustix::fs::Dir::read_from(dir).context("reading the directory")? {
        let entry = entry.context("reading the directory")?;
        if ![&b"."[..], b".."].contains(&entry.file_name().to_bytes()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Write the manifest `name` with `data` into the directory `dir`, as an
/// unnamed file linked into place, so it is never seen incomplete.
/// Returns false if it exists (a concurrent init wrote it first).
pub(crate) fn write_manifest(dir: BorrowedFd, name: &str, data: &[u8]) -> Result<bool> {
    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .with_context(|| format!("creating {name}"))?;
    let mut file = File::from(fd);
    file.write_all(data)
        .and_then(|()| sync_unnamed(&file))
        .with_context(|| format!("writing {name}"))?;
    match link_unnamed(&file, dir, name) {
        Ok(()) => Ok(true),
        Err(Errno::EXIST) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("linking {name}")),
    }
}

/// Make the data of the unnamed file `file` durable, before it gets a
/// name. On btrfs this commits the file's log and flushes the disk's
/// cache (about 0.8 ms on an NVMe drive), so a batch of blobs is synced
/// with one `syncfs` instead. Only unnamed files are synced: syncing a file
/// with a name logs the name, which could make it durable before names
/// made earlier.
pub(crate) fn sync_unnamed(file: &File) -> io::Result<()> {
    file.sync_data()
}

/// Give the unnamed file `fd` the name `dest` in `dir`; fails with
/// `EEXIST` if the name is taken. Linking by the fd itself
/// (`AT_EMPTY_PATH`) needs `CAP_DAC_READ_SEARCH`, so this goes through
/// `/proc`.
pub(crate) fn link_unnamed(fd: impl AsFd, dir: impl AsFd, dest: &str) -> Result<(), Errno> {
    use std::os::fd::AsRawFd;
    let path = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    rustix::fs::linkat(rustix::fs::CWD, &path, dir, dest, AtFlags::SYMLINK_FOLLOW)
}

/// Remove the file `name` in `dir`; returns whether it was there.
pub(crate) fn remove_file(dir: impl AsFd, name: &str) -> Result<bool> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("removing {name}")),
    }
}

/// The id in `data`, the content of the file `name`: a hash and a newline.
pub(crate) fn parse_id(name: &str, data: &[u8]) -> Result<Hash> {
    std::str::from_utf8(data)
        .ok()
        .and_then(|s| s.trim_ascii_end().parse().ok())
        .with_context(|| format!("{name} doesn't hold an id"))
}

/// A directory that skl keeps files in, with a `tmp/` subdirectory for
/// files being written.
pub(crate) struct Dir {
    fd: OwnedFd,
    tmp_counter: AtomicU64,
}

impl Dir {
    pub(crate) fn new(fd: OwnedFd) -> Dir {
        Dir {
            fd,
            tmp_counter: AtomicU64::new(0),
        }
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) fn openat(&self, path: &str, flags: OFlags, mode: u32) -> Result<OwnedFd, Errno> {
        rustix::fs::openat(
            &self.fd,
            path,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(mode),
        )
    }

    /// Whether `path` exists (without following a symlink).
    pub(crate) fn exists(&self, path: &str) -> Result<bool> {
        match rustix::fs::statat(&self.fd, path, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e).with_context(|| format!("checking {path}")),
        }
    }

    /// An `O_TMPFILE` in `tmp/`: nothing is left behind if the process is
    /// killed, and nobody can open it by name while it's being written.
    pub(crate) fn unnamed_file(&self, mode: u32) -> Result<File> {
        let fd = self
            .openat("tmp", OFlags::RDWR | OFlags::TMPFILE, mode)
            .context("creating a file in tmp")?;
        Ok(File::from(fd))
    }

    /// Give the unnamed file `fd` the name `dest`; fails with `EEXIST` if
    /// the name is taken (see [`link_unnamed`]).
    pub(crate) fn link(&self, fd: impl AsFd, dest: &str) -> Result<(), Errno> {
        link_unnamed(fd, &self.fd, dest)
    }

    /// A name unique among all processes using the directory, for an
    /// entry in `tmp/`: it starts with the process id and `-`.
    pub(crate) fn unique_name(&self) -> String {
        format!(
            "{}-{}",
            std::process::id(),
            self.tmp_counter.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// A name in `tmp/` unique among all processes using the directory.
    pub(crate) fn tmp_name(&self) -> String {
        format!("tmp/{}", self.unique_name())
    }

    /// The `tmp/` directory.
    pub(crate) fn tmp_dir(&self) -> Result<OwnedFd> {
        self.openat("tmp", OFlags::RDONLY | OFlags::DIRECTORY, 0)
            .context("opening tmp")
    }

    /// Read a whole file, if it exists.
    pub(crate) fn read_file(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let fd = match self.openat(name, OFlags::RDONLY, 0) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("opening {name}")),
        };
        let mut data = Vec::new();
        File::from(fd)
            .read_to_end(&mut data)
            .with_context(|| format!("reading {name}"))?;
        Ok(Some(data))
    }

    pub(crate) fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let Some(data) = self.read_file(name)? else {
            return Ok(None);
        };
        let value = serde_json::from_slice(&data).with_context(|| format!("parsing {name}"))?;
        Ok(Some(value))
    }

    /// The id in the file `name`, if it exists.
    pub(crate) fn read_id(&self, name: &str) -> Result<Option<Hash>> {
        match self.read_file(name)? {
            Some(data) => parse_id(name, &data).map(Some),
            None => Ok(None),
        }
    }

    /// Write `name` through a named file in `tmp/`, replacing any file
    /// there. Concurrent writes of the same file don't interfere; one of
    /// them wins.
    pub(crate) fn write_replace(&self, name: &str, data: &[u8], mode: u32) -> Result<()> {
        let mut file = self.unnamed_file(mode)?;
        file.write_all(data)
            .and_then(|()| sync_unnamed(&file))
            .with_context(|| format!("writing {name}"))?;
        // Renaming needs a name, so the file gets one in `tmp/` first.
        let tmp = self.tmp_name();
        self.link(&file, &tmp)
            .with_context(|| format!("linking {tmp}"))?;
        let result = rustix::fs::renameat(&self.fd, &tmp, &self.fd, name)
            .with_context(|| format!("moving {tmp} to {name}"));
        if result.is_err() {
            let _ = rustix::fs::unlinkat(&self.fd, &tmp, AtFlags::empty());
        }
        result
    }

    /// Write `name` from an unnamed file, failing with `EEXIST` (in the
    /// error's root cause) if it exists.
    pub(crate) fn write_new(&self, name: &str, data: &[u8], mode: u32) -> Result<()> {
        let mut file = self.unnamed_file(mode)?;
        file.write_all(data)
            .and_then(|()| sync_unnamed(&file))
            .with_context(|| format!("writing {name}"))?;
        self.link(&file, name)
            .with_context(|| format!("linking {name}"))
    }

    /// Names in directory `path`, other than `.` and `..`, unsorted.
    pub(crate) fn list_dir(&self, path: &str) -> Result<Vec<String>> {
        let fd = self
            .openat(path, OFlags::RDONLY | OFlags::DIRECTORY, 0)
            .with_context(|| format!("opening {path}"))?;
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&fd).with_context(|| format!("reading {path}"))? {
            let entry = entry.with_context(|| format!("reading {path}"))?;
            let name = entry.file_name().to_string_lossy();
            if name != "." && name != ".." {
                names.push(name.into_owned());
            }
        }
        Ok(names)
    }

    /// [`Dir::list_dir`], or nothing if `path` doesn't exist.
    pub(crate) fn list_dir_if_exists(&self, path: &str) -> Result<Vec<String>> {
        if !self.exists(path)? {
            return Ok(Vec::new());
        }
        self.list_dir(path)
    }

    /// Entries of the directory `path` with their types, unsorted. An
    /// entry removed between listing and checking it is left out.
    pub(crate) fn typed_entries(&self, path: &str) -> Result<Vec<(String, FileType)>> {
        let mut entries = Vec::new();
        for name in self.list_dir(path)? {
            let full = format!("{path}/{name}");
            match rustix::fs::statat(&self.fd, full.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => entries.push((name, FileType::from_raw_mode(stat.st_mode))),
                Err(Errno::NOENT) => {}
                Err(e) => return Err(e).with_context(|| format!("checking {full}")),
            }
        }
        Ok(entries)
    }

    /// Check that each of `subdirs` is a directory; returns the first that
    /// isn't.
    pub(crate) fn missing_subdir<'a>(&self, subdirs: &[&'a str]) -> Result<Option<&'a str>> {
        for &sub in subdirs {
            match rustix::fs::statat(&self.fd, sub, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(s) if FileType::from_raw_mode(s.st_mode) == FileType::Directory => {}
                Ok(_) | Err(Errno::NOENT) => return Ok(Some(sub)),
                Err(e) => return Err(e).with_context(|| format!("checking {sub}/")),
            }
        }
        Ok(None)
    }

    /// Remove what killed processes left in `tmp/`: regular files whose
    /// name doesn't start with this process's id (see
    /// [`Dir::unique_name`]), and directories whose name starts with the
    /// prefix of `dirs`, which removes them. Anything else is left alone.
    /// Returns how many were (or, with `dry_run`, would be) removed.
    pub(crate) fn clean_tmp(&self, dry_run: bool, dirs: Option<TmpDirs>) -> Result<u64> {
        let tmp = self.tmp_dir()?;
        let ours = format!("{}-", std::process::id());
        let mut removed = 0;
        for (name, kind) in self.typed_entries("tmp")? {
            let remove = match (kind, &dirs) {
                (FileType::RegularFile, _) => !name.starts_with(&ours),
                (FileType::Directory, Some((prefix, _))) => {
                    name.starts_with(prefix) && !name[prefix.len()..].starts_with(&ours)
                }
                _ => false,
            };
            if !remove {
                continue;
            }
            if !dry_run {
                let result = match (kind, &dirs) {
                    (FileType::Directory, Some((_, remove_dir))) => remove_dir(tmp.as_fd(), &name),
                    _ => rustix::fs::unlinkat(&tmp, name.as_str(), AtFlags::empty())
                        .map_err(Into::into),
                };
                result.with_context(|| format!("removing tmp/{name}"))?;
            }
            removed += 1;
        }
        Ok(removed)
    }
}

/// Directories that [`Dir::clean_tmp`] removes: those whose name starts
/// with the prefix and then not with this process's id, removed with the
/// function.
pub(crate) type TmpDirs<'a> = (&'a str, &'a dyn Fn(BorrowedFd, &str) -> Result<()>);

/// Writes through to `inner`, hashing what was written with BLAKE3 (and
/// SHA-256 if wanted).
pub(crate) struct HashingWriter<W> {
    pub(crate) inner: W,
    pub(crate) hasher: blake3::Hasher,
    pub(crate) sha256: Option<sha2::Sha256>,
}

impl<W> HashingWriter<W> {
    pub(crate) fn new(inner: W, sha256: bool) -> Self {
        use sha2::Digest;
        HashingWriter {
            inner,
            hasher: blake3::Hasher::new(),
            sha256: sha256.then(sha2::Sha256::new),
        }
    }

    /// The BLAKE3 hash, and the SHA-256 if it was asked for.
    pub(crate) fn finish(self) -> (Hash, Option<[u8; 32]>) {
        use sha2::Digest;
        (
            self.hasher.finalize().into(),
            self.sha256.map(|h| h.finalize().into()),
        )
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use sha2::Digest;
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        if let Some(h) = &mut self.sha256 {
            h.update(&buf[..n]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
