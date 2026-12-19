//! Garbage collection: removing the blobs and objects that nothing refers
//! to.
//!
//! The roots are every root set's roots (`roots/<uid>/<set>/`, see
//! [`Session::add_roots`]) and every open session's temporary roots. From
//! them, the GC follows the references in objects' headers
//! ([`object::read_header`]), never reading a body, so it needs no
//! knowledge of any format's sections. Every blob and object that isn't
//! reached is removed. A root or reached object that is missing or can't
//! be read stops the GC before it removes anything: what such an object
//! refers to is unknown.
//!
//! Sessions go on while the GC runs. It first marks from the roots and
//! the temporary roots it found at its start, while logging what sessions
//! pin meanwhile; then, with pinning held off, it marks from the log and
//! sweeps. A session pins content before it finds it present (or links
//! it), so whatever it relies on is either marked or was removed before
//! it looked. Temporary roots that aren't in the store (yet) are kept by
//! name.
//!
//! The GC needs the store opened exclusively ([`Server::open`]), so that
//! no other process adds to it: the daemon holds the store that way, and
//! a local store only while nothing else uses it. That also makes the
//! named files in `tmp/` of other processes leftovers of processes that
//! were killed, which it removes.
//!
//! Garbage objects are removed before blobs, and each object before those
//! it refers to, so an interrupted GC never leaves an object whose
//! references are gone: an object that is there has everything it refers
//! to. Removing a blob frees only the extents no image shares: images are
//! reflinked copies, which keep their own references to the data.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::BufReader;

use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::server::{Server, Session, ref_name};
use super::{object_name, parse_hash};
use crate::manifest::Hash;
use crate::object::{self, Ref};

/// What [`Session::gc`] does besides removing unreferenced contents.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Options {
    /// The session's root set as its client's labels give it: replaces the
    /// set first ([`Session::replace_roots`]), dropping roots whose labels
    /// are gone. With [`Options::dry_run`], it is only counted as the set.
    pub roots: Option<Vec<Ref>>,
    /// Only count what would be removed.
    pub dry_run: bool,
}

/// Counts of the files in `blobs/` or `objects/`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub kept: u64,
    pub removed: u64,
    /// The size of the removed files: more than is freed if images share
    /// their extents.
    pub removed_bytes: u64,
}

/// What [`Session::gc`] removed (or would remove, with
/// [`Options::dry_run`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub objects: Counts,
    pub blobs: Counts,
    /// Entries of the download index removed with their blobs.
    pub sha256: u64,
    /// Leftovers removed from `tmp/`.
    pub tmp: u64,
}

/// What is reached from the roots.
#[derive(Default)]
struct Live {
    objects: HashSet<Hash>,
    blobs: HashSet<Hash>,
}

impl Session {
    /// Remove the blobs and objects that no root refers to, directly or
    /// through other objects, and leftovers in `tmp/` (see the module
    /// documentation). The store must have been opened exclusively. Only
    /// one GC runs at a time; another fails.
    pub fn gc(&self, options: &Options) -> Result<Report> {
        let server = &**self.server();
        ensure!(
            server.exclusive(),
            "garbage collection needs the store opened exclusively"
        );
        let _running = server.gc_lock()?;
        if let (Some(roots), false) = (&options.roots, options.dry_run) {
            self.replace_roots(roots)?;
        }
        let temporary = server.start_marking();
        let result = self.collect(options, temporary);
        if result.is_err() {
            server.stop_marking();
        }
        result
    }

    fn collect(&self, options: &Options, temporary: Vec<Ref>) -> Result<Report> {
        let server = &**self.server();
        let dry_run = options.dry_run;
        let mut roots = server.all_roots()?;
        if let (Some(new), true, Some(path)) = (&options.roots, dry_run, self.set_path()) {
            let prefix = format!("{path}/");
            roots.retain(|(file, _)| !file.starts_with(&prefix));
            roots.extend(new.iter().map(|&r| (format!("the new roots of {path}"), r)));
        }
        let mut live = Live::default();
        for (file, r) in roots {
            server.mark(&mut live, r, &file, true)?;
        }
        for r in temporary {
            server.mark(&mut live, r, "a session", false)?;
        }
        // Sessions wait from here to the end of the sweep.
        let mut pins = server.lock_pins();
        for r in pins.take_log() {
            server.mark(&mut live, r, "a session", false)?;
        }
        // The index before the blobs it names, objects before blobs: an
        // interrupted GC leaves no reference to what it removed.
        let sha256 = server.sweep_sha256(&live.blobs, dry_run)?;
        let objects = server.sweep_objects(&live.objects, dry_run)?;
        let blobs = server.sweep("blobs", &live.blobs, dry_run)?;
        let tmp = server.files().clean_tmp(dry_run, None)?;
        drop(pins);
        Ok(Report {
            objects,
            blobs,
            sha256,
            tmp,
        })
    }
}

impl Server {
    /// Mark `start` and everything it reaches. A root (`required`) must be
    /// in the store; a temporary root that isn't is kept by name, as its
    /// session may be about to add it.
    fn mark(&self, live: &mut Live, start: Ref, from: &str, required: bool) -> Result<()> {
        let files = self.files();
        let new = match start {
            Ref::Blob(h) => live.blobs.insert(h),
            Ref::Object(h) => live.objects.insert(h),
        };
        if !new {
            return Ok(());
        }
        if !files.exists(&ref_name(start))? {
            ensure!(
                !required,
                "{from} names {} {}, which isn't in the store",
                match start {
                    Ref::Blob(_) => "blob",
                    Ref::Object(_) => "object",
                },
                start.hash()
            );
            return Ok(());
        }
        let Ref::Object(start) = start else {
            return Ok(());
        };
        // Objects still to read, with what refers to them (for messages).
        let mut stack = vec![(start, from.to_owned())];
        while let Some((id, from)) = stack.pop() {
            let refs = self
                .read_header(&id)
                .with_context(|| format!("following {from}"))?;
            for r in refs {
                match r {
                    Ref::Blob(blob) => {
                        if live.blobs.insert(blob) {
                            ensure!(
                                files.exists(&ref_name(r))?,
                                "object {id} refers to blob {blob}, which isn't in the store"
                            );
                        }
                    }
                    Ref::Object(obj) => {
                        if live.objects.insert(obj) {
                            stack.push((obj, format!("object {id}")));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// The references in the header of object `id`, reading nothing of
    /// its body.
    fn read_header(&self, id: &Hash) -> Result<Vec<Ref>> {
        let name = object_name(id);
        let fd = self
            .files()
            .openat(&name, OFlags::RDONLY, 0)
            .with_context(|| format!("opening object {id}"))?;
        object::read_header(&mut BufReader::new(File::from(fd)))
            .with_context(|| format!("reading object {id}"))
    }

    /// The files in `base/ab/cdef…` (`blobs` or `objects`) whose hash
    /// isn't in `live`, with their sizes; counts the others as kept. Names
    /// that aren't a hash in the store's form are left alone.
    fn garbage(&self, base: &str, live: &HashSet<Hash>) -> Result<(Vec<(Hash, u64)>, u64)> {
        let files = self.files();
        let (mut garbage, mut kept) = (Vec::new(), 0);
        for sub in files.list_dir(base)? {
            if sub.len() != 2 || !sub.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let dir = format!("{base}/{sub}");
            for name in files.list_dir(&dir)? {
                match parse_hash(&format!("{sub}{name}")) {
                    Some(hash) if !live.contains(&hash) => {
                        let file = format!("{dir}/{name}");
                        let stat = rustix::fs::statat(
                            files.fd(),
                            file.as_str(),
                            AtFlags::SYMLINK_NOFOLLOW,
                        )
                        .with_context(|| format!("checking {file}"))?;
                        garbage.push((hash, stat.st_size as u64));
                    }
                    Some(_) => kept += 1,
                    None => {}
                }
            }
        }
        Ok((garbage, kept))
    }

    /// Remove the files in `base` whose hash isn't in `live`.
    fn sweep(&self, base: &str, live: &HashSet<Hash>, dry_run: bool) -> Result<Counts> {
        let (garbage, kept) = self.garbage(base, live)?;
        self.remove(base, &garbage, kept, dry_run)
    }

    /// Remove the files of `garbage` in `base`, in order, then the fan-out
    /// directories that are empty.
    fn remove(
        &self,
        base: &str,
        garbage: &[(Hash, u64)],
        kept: u64,
        dry_run: bool,
    ) -> Result<Counts> {
        let files = self.files();
        let mut counts = Counts {
            kept,
            ..Counts::default()
        };
        let mut emptied = HashSet::new();
        for (hash, size) in garbage {
            let hex = hash.to_string();
            let file = format!("{base}/{}/{}", &hex[..2], &hex[2..]);
            if !dry_run {
                rustix::fs::unlinkat(files.fd(), file.as_str(), AtFlags::empty())
                    .with_context(|| format!("removing {file}"))?;
                emptied.insert(format!("{base}/{}", &hex[..2]));
            }
            counts.removed += 1;
            counts.removed_bytes += size;
        }
        for dir in emptied {
            // Created again when needed.
            match rustix::fs::unlinkat(files.fd(), dir.as_str(), AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOTEMPTY) => {}
                Err(e) => return Err(e).with_context(|| format!("removing {dir}")),
            }
        }
        Ok(counts)
    }

    /// Remove the objects that aren't in `live`, each before the objects
    /// it refers to.
    fn sweep_objects(&self, live: &HashSet<Hash>, dry_run: bool) -> Result<Counts> {
        let (garbage, kept) = self.garbage("objects", live)?;
        // The garbage objects each refers to; an object that can't be read
        // refers to nothing as far as the order goes.
        let sizes: HashMap<Hash, u64> = garbage.iter().copied().collect();
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
        let mut parents: HashMap<Hash, usize> = sizes.keys().map(|&h| (h, 0)).collect();
        for &(id, _) in &garbage {
            let refs = self.read_header(&id).unwrap_or_default();
            let mut kids: Vec<Hash> = refs
                .into_iter()
                .filter_map(|r| match r {
                    Ref::Object(h) if sizes.contains_key(&h) => Some(h),
                    _ => None,
                })
                .collect();
            kids.sort();
            kids.dedup();
            for kid in &kids {
                *parents.get_mut(kid).unwrap() += 1;
            }
            children.insert(id, kids);
        }
        let mut ready: Vec<Hash> = garbage
            .iter()
            .map(|&(h, _)| h)
            .filter(|h| parents[h] == 0)
            .collect();
        let mut order = Vec::with_capacity(garbage.len());
        while let Some(id) = ready.pop() {
            order.push((id, sizes[&id]));
            for kid in &children[&id] {
                let n = parents.get_mut(kid).unwrap();
                *n -= 1;
                if *n == 0 {
                    ready.push(*kid);
                }
            }
        }
        // Content addressing rules out cycles, so this is all of them.
        debug_assert_eq!(order.len(), garbage.len());
        self.remove("objects", &order, kept, dry_run)
    }

    /// Remove the entries of the download index (`sha256/ab/cdef…`, each
    /// holding the BLAKE3 hash of a blob) whose blob isn't in `live`, or
    /// that don't hold a hash. Returns how many.
    fn sweep_sha256(&self, live: &HashSet<Hash>, dry_run: bool) -> Result<u64> {
        let files = self.files();
        let mut removed = 0;
        for sub in files.list_dir("sha256")? {
            if sub.len() != 2 || !sub.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let dir = format!("sha256/{sub}");
            let mut left = 0;
            for name in files.list_dir(&dir)? {
                let file = format!("{dir}/{name}");
                let blob = files
                    .read_file(&file)?
                    .and_then(|data| crate::dir::parse_id(&file, &data).ok());
                if blob.is_some_and(|b| live.contains(&b)) {
                    left += 1;
                    continue;
                }
                if !dry_run {
                    crate::dir::remove_file(files.fd(), &file)?;
                }
                removed += 1;
            }
            if left == 0 && !dry_run {
                match rustix::fs::unlinkat(files.fd(), dir.as_str(), AtFlags::REMOVEDIR) {
                    Ok(()) | Err(Errno::NOTEMPTY) => {}
                    Err(e) => return Err(e).with_context(|| format!("removing {dir}")),
                }
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::Path;
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::repo::SyncRecord;
    use crate::state::{self, GcOptions, State};
    use crate::store::server::ref_name;
    use crate::store::{InUse, Owner, Store};

    fn blob(store: &Store, content: &str) -> Hash {
        store.add_bytes(content.as_bytes()).unwrap().hash
    }

    fn object(store: &Store, refs: &[Ref]) -> Hash {
        let body = json!((0..refs.len()).map(|i| json!({"#": i})).collect::<Vec<_>>());
        store.add_object(refs, &body).unwrap()
    }

    fn sync(store: &Store, state: &State, db: Hash, fetched: &str) {
        let record = SyncRecord {
            hash: db,
            size: 1,
            url: "http://example.com/core.db".to_owned(),
            fetched: fetched.to_owned(),
            last_modified: None,
            etag: None,
            validator: None,
        };
        state.save_sync(store, "@arch/core", &record).unwrap();
    }

    fn has_blob(store: &Store, hash: &Hash) -> bool {
        store.open_blob(hash).is_ok()
    }

    fn has_object(store: &Store, hash: &Hash) -> bool {
        store.read_object(hash).is_ok()
    }

    /// The local store at `path` with the state in `path/state`, both
    /// opened exclusively.
    fn exclusive(path: &Path) -> (Store, State) {
        let state = State::open_path(&path.join("state"), true).unwrap();
        let store = Store::open_local(path, &state.owner(), true).unwrap();
        (store, state)
    }

    #[test]
    fn removes_what_no_label_reaches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let (kept_blobs, kept_objects, dead_blobs, dead_objects);
        {
            let (store, state) = state::init_local(path, &path.join("state")).unwrap();
            let [a, b, c, d, old_db, new_db, spec_blob] =
                ["a", "b", "c", "d", "old db", "new db", "spec"].map(|s| blob(&store, s));
            // A package, through the index, refers to `a` and an object
            // that refers to `b` (and to `a` again).
            let inner = object(&store, &[Ref::Blob(b), Ref::Blob(a)]);
            let pkg = object(&store, &[Ref::Blob(a), Ref::Object(inner)]);
            state.index_package(&store, "@arch/core", &c, &pkg).unwrap();
            // The synthetic cache keeps the spec and the package.
            let spec = object(&store, &[Ref::Blob(spec_blob)]);
            let synthetic = object(&store, &[Ref::Blob(d)]);
            state.save_synthetic(&store, &spec, &synthetic).unwrap();
            state.add_repo("@arch/core", &json!({})).unwrap();
            sync(&store, &state, old_db, "2026-01-01T00:00:00.000000Z");
            sync(&store, &state, new_db, "2026-02-01T00:00:00.000000Z");
            // Garbage: an object nothing refers to, with a blob only it
            // refers to, and `c` (an index key, not a reference); a
            // package whose label was removed, which refers to another.
            let e = blob(&store, "e");
            let garbage = object(&store, &[Ref::Blob(e), Ref::Object(pkg)]);
            let removed = object(&store, &[Ref::Object(garbage)]);
            state
                .index_package(&store, "@arch/core", &e, &removed)
                .unwrap();
            assert!(state.unindex_package("@arch/core", &e).unwrap());
            kept_blobs = vec![a, b, d, spec_blob, new_db];
            kept_objects = vec![inner, pkg, spec, synthetic];
            dead_blobs = vec![c, e, old_db];
            dead_objects = vec![garbage, removed];
            std::fs::write(path.join("tmp/123-0"), "left over").unwrap();
            std::fs::write(path.join("state/tmp/123-0"), "left over").unwrap();
            // Not exclusive.
            assert!(state.gc(&store, &GcOptions::default()).is_err());
        }

        let (store, state) = exclusive(path);
        let options = GcOptions {
            keep_syncs: NonZeroUsize::new(1),
            dry_run: true,
        };
        let dry = state.gc(&store, &options).unwrap();
        assert_eq!((dry.syncs, dry.tmp, dry.store.tmp), (1, 1, 1));
        // The objects are also the two sync records, one of them dropped.
        let report = &dry.store;
        assert_eq!((report.objects.kept, report.objects.removed), (5, 3));
        assert_eq!((report.blobs.kept, report.blobs.removed), (5, 3));
        assert_eq!(report.blobs.removed_bytes, 1 + 1 + 6);
        for b in dead_blobs.iter().chain(&kept_blobs) {
            assert!(has_blob(&store, b));
        }
        assert!(path.join("tmp/123-0").exists());

        let options = GcOptions {
            dry_run: false,
            ..options
        };
        let report = state.gc(&store, &options).unwrap();
        assert_eq!(report, dry);
        for b in &kept_blobs {
            assert!(has_blob(&store, b));
        }
        for b in &dead_blobs {
            assert!(!has_blob(&store, b));
        }
        for o in &kept_objects {
            assert!(has_object(&store, o));
        }
        for o in &dead_objects {
            assert!(!has_object(&store, o));
        }
        assert!(!path.join("tmp/123-0").exists());
        assert!(!path.join("state/tmp/123-0").exists());
        let latest = state.latest_sync(&store, "@arch/core").unwrap().unwrap();
        assert_eq!(latest.hash, kept_blobs[4]);
        let syncs = std::fs::read_dir(path.join("state/repos/@arch/core/syncs")).unwrap();
        assert_eq!(syncs.count(), 1);

        // Nothing more to remove.
        let again = state.gc(&store, &GcOptions::default()).unwrap();
        assert_eq!((again.syncs, again.store.objects.removed), (0, 0));
        assert_eq!((again.store.blobs.removed, again.tmp), (0, 0));
        let report = again.store;
        assert_eq!((report.objects.kept, report.blobs.kept), (5, 5));
    }

    #[test]
    fn missing_object_stops_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let (lost, pkg, a, garbage);
        {
            let (store, state) = state::init_local(path, &path.join("state")).unwrap();
            a = blob(&store, "a");
            lost = object(&store, &[Ref::Blob(a)]);
            pkg = object(&store, &[Ref::Object(lost)]);
            state.index_package(&store, "@arch/core", &a, &pkg).unwrap();
            garbage = blob(&store, "garbage");
        }
        std::fs::remove_file(path.join(object_name(&lost))).unwrap();

        let (store, state) = exclusive(path);
        let e = state.gc(&store, &GcOptions::default()).err().unwrap();
        assert!(format!("{e:#}").contains(&format!("object {pkg}")), "{e:#}");
        assert!(has_blob(&store, &garbage));
        assert!(has_blob(&store, &a));
    }

    #[test]
    fn sessions_and_other_sets_keep_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        Store::init_path(path).unwrap();
        let server = Arc::new(Server::open_path(path, true).unwrap());
        let owner = |set: &str| Owner {
            set: Some(set.to_owned()),
        };
        let a = Store::local(server.clone(), &owner("a")).unwrap();
        let b = Store::local(server.clone(), &owner("b")).unwrap();
        let pinned = blob(&a, "pinned");
        let rooted = blob(&b, "rooted");
        b.add_roots(&[Ref::Blob(rooted)]).unwrap();
        let obj = object(&b, &[Ref::Blob(rooted)]);
        let options = |roots: Vec<Ref>| Options {
            roots: Some(roots),
            dry_run: false,
        };
        // The pinned blob is kept while its session lasts, the rooted one
        // while it is in its set, whoever collects.
        let gc = Store::local(server.clone(), &owner("c")).unwrap();
        gc.gc(&options(vec![])).unwrap();
        assert!(has_blob(&gc, &pinned) && has_blob(&gc, &rooted) && has_object(&gc, &obj));
        drop(a);
        let report = gc.gc(&options(vec![])).unwrap();
        assert_eq!(report.blobs.removed, 1);
        assert!(!has_blob(&gc, &pinned) && has_blob(&gc, &rooted));
        // Replacing b's set drops the root; the object stays as long as
        // its session.
        b.gc(&options(vec![])).unwrap();
        assert!(has_blob(&gc, &rooted) && has_object(&gc, &obj));
        drop(b);
        let report = gc.gc(&options(vec![])).unwrap();
        assert_eq!((report.blobs.removed, report.objects.removed), (1, 1));
        // A store that isn't exclusive can't collect; nor can two at once.
        let shared = Store::init_path(&path.join("other")).unwrap();
        assert!(shared.gc(&Options::default()).is_err());
        let _running = server.gc_lock().unwrap();
        let e = gc.gc(&Options::default()).unwrap_err();
        assert!(format!("{e:#}").contains("already running"), "{e:#}");
    }

    #[test]
    fn pins_while_marking_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        Store::init_path(path).unwrap();
        let server = Arc::new(Server::open_path(path, true).unwrap());
        let a = server.session(1, None).unwrap();
        let before = a.add_blob(&mut &b"before"[..], None, false).unwrap().hash;
        // What the GC takes at its start, then what is logged.
        let temporary = server.start_marking();
        assert_eq!(temporary, [Ref::Blob(before)]);
        let during = a.add_blob(&mut &b"during"[..], None, false).unwrap().hash;
        a.add_blob(&mut &b"before"[..], None, false).unwrap();
        let log = server.lock_pins().take_log();
        assert_eq!(log, [Ref::Blob(during)]);
        // Logging stopped.
        let b = server.session(1, None).unwrap();
        b.add_blob(&mut &b"after"[..], None, false).unwrap();
        assert!(server.lock_pins().take_log().is_empty());
    }

    #[test]
    fn sessions_add_while_it_collects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        /// Counts a worker as finished when dropped, also by a panic.
        struct Finished<'a>(&'a AtomicUsize);
        impl Drop for Finished<'_> {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        Store::init_path(path).unwrap();
        let server = Arc::new(Server::open_path(path, true).unwrap());
        let finished = AtomicUsize::new(0);
        let collections = std::thread::scope(|s| {
            let collector = s.spawn(|| {
                let session = server.session(1, Some("gc")).unwrap();
                let options = Options {
                    roots: Some(vec![]),
                    dry_run: false,
                };
                let mut n = 0;
                while finished.load(Ordering::Relaxed) < 4 {
                    session.gc(&options).unwrap();
                    n += 1;
                }
                n
            });
            let workers: Vec<_> = (0..4)
                .map(|t| {
                    let (server, finished) = (&server, &finished);
                    s.spawn(move || {
                        let _finished = Finished(finished);
                        for i in 0..300 {
                            // Content that earlier, gone sessions added: garbage
                            // that a GC may be removing.
                            let session = server.session(1, None).unwrap();
                            let data = format!("blob {}", (i + t) % 10);
                            let blob = session.add_blob(&mut data.as_bytes(), None, i % 2 == 0);
                            let blob = blob.unwrap().hash;
                            let mut batch = session.batch();
                            batch
                                .add_blob(&mut format!("batch {}", i % 7).as_bytes(), false)
                                .unwrap();
                            let (batched, _) = batch.commit().unwrap();
                            let body = json!([{"#": 0}, {"#": 1}]);
                            let refs = [Ref::Blob(blob), Ref::Blob(batched[0].hash)];
                            let obj = session.add_object(&refs, &body).unwrap();
                            session.pin(&[Ref::Object(obj)]).unwrap();
                            for r in [
                                Ref::Blob(blob),
                                Ref::Blob(batched[0].hash),
                                Ref::Object(obj),
                            ] {
                                assert!(
                                    server.files().exists(&ref_name(r)).unwrap(),
                                    "{r:?} is gone"
                                );
                            }
                        }
                    })
                })
                .collect();
            let collections = collector.join().unwrap();
            for w in workers {
                w.join().unwrap();
            }
            collections
        });
        assert!(collections > 1);
        // Everything is garbage now.
        let session = server.session(1, Some("gc")).unwrap();
        let report = session.gc(&Options::default()).unwrap();
        assert_eq!((report.blobs.kept, report.objects.kept), (0, 0));
    }

    #[test]
    fn exclusive_locks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let in_use = |e: anyhow::Error| e.root_cause().downcast_ref::<InUse>().copied();
        let (_store, _state) = state::init_local(path, &path.join("state")).unwrap();
        let e = State::open_path(&path.join("state"), true).err().unwrap();
        assert_eq!(in_use(e), Some(InUse("the state directory")));
        let e = Store::open_local(path, &Owner::default(), true)
            .err()
            .unwrap();
        assert_eq!(in_use(e), Some(InUse("the store")));
    }
}
