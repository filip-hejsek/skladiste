use std::fs::File;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use anyhow::bail;

use super::server::{MANIFEST, SUBDIRS, Server, StoreManifest};
use super::*;
use crate::format::{DevFormat, Formats};

fn not_a_store(r: Result<Server>) -> NotAStore {
    *r.err().unwrap().downcast_ref::<NotAStore>().unwrap()
}

fn tmp_is_empty(root: &Path) -> bool {
    std::fs::read_dir(root.join("tmp"))
        .unwrap()
        .next()
        .is_none()
}

#[test]
fn this_dev_version_is_well_formed() {
    let FormatVersion::Dev(dev) = format_version() else {
        return;
    };
    let hex = dev.strip_prefix("dev-").unwrap();
    assert!(
        hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{dev:?}"
    );
}

#[test]
fn open_needs_init() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let open = |root: &Path| Server::open_path(root, false);
    assert_eq!(not_a_store(open(&root)), NotAStore::Missing);
    std::fs::write(&root, "").unwrap();
    assert_eq!(not_a_store(open(&root)), NotAStore::NotADirectory);
    assert!(!NotAStore::NotADirectory.can_init());
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    assert_eq!(not_a_store(open(&root)), NotAStore::Empty);
    // A directory with the layout but no manifest isn't a store.
    for (sub, _) in SUBDIRS {
        std::fs::create_dir(root.join(sub)).unwrap();
    }
    assert_eq!(not_a_store(open(&root)), NotAStore::NoManifest);
    let e = Server::init_path(&root).err().unwrap();
    assert!(format!("{e:#}").contains("isn't empty"), "{e:#}");
    assert!(!NotAStore::NoManifest.can_init());
    for (sub, _) in SUBDIRS {
        std::fs::remove_dir(root.join(sub)).unwrap();
    }
    let id = Server::init_path(&root).unwrap().id().to_owned();
    assert_eq!(open(&root).unwrap().id(), id);
    let manifest = std::fs::read(root.join(MANIFEST)).unwrap();
    let manifest: StoreManifest = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest.version, format_version());
    assert_eq!(manifest.id, id);
    assert_eq!(id.len(), 32);
    // Only the server lists blobs and objects.
    let mode = std::fs::metadata(root.join("blobs")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o711);
    let mode = std::fs::metadata(root.join("roots")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o700);
    // Missing parts of the layout are reported.
    std::fs::remove_dir(root.join("blobs")).unwrap();
    assert_eq!(not_a_store(open(&root)), NotAStore::NoSubdir("blobs"));
    Server::init_path(&root).unwrap();
    std::fs::remove_dir(root.join("tmp")).unwrap();
    std::os::unix::fs::symlink("blobs", root.join("tmp")).unwrap();
    let e = not_a_store(Server::open(File::open(&root).unwrap().into(), false));
    assert_eq!(e, NotAStore::NoSubdir("tmp"));
    // Setting up an existing store again fills in what's missing, and
    // keeps its id.
    std::fs::remove_file(root.join("tmp")).unwrap();
    assert_eq!(Server::init_path(&root).unwrap().id(), id);
    open(&root).unwrap();
}

#[test]
fn other_versions_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    Server::init_path(dir.path()).unwrap();
    for content in ["0", "1", r#""dev-000000000000""#] {
        let version: FormatVersion = serde_json::from_str(content).unwrap();
        std::fs::write(
            dir.path().join(MANIFEST),
            format!(r#"{{"version": {content}, "id": "x"}}"#),
        )
        .unwrap();
        for e in [
            Server::open_path(dir.path(), false).err().unwrap(),
            Server::init_path(dir.path()).err().unwrap(),
            Server::migrate_path(dir.path(), true).err().unwrap(),
        ] {
            let wrong = e.downcast_ref::<WrongVersion>().unwrap();
            assert_eq!(wrong.found, version, "{e:#}");
            assert_eq!(wrong.current, format_version());
            assert!(format!("{e:#}").contains("the store has format version"));
        }
    }
    std::fs::write(dir.path().join(MANIFEST), "{}").unwrap();
    let e = Server::open_path(dir.path(), false).err().unwrap();
    assert!(e.downcast_ref::<NotAStore>().is_none(), "{e:#}");
    assert!(
        format!("{e:#}").contains(&format!("parsing {MANIFEST}")),
        "{e:#}"
    );
}

fn mkdir_migration(name: &str) -> impl Fn(BorrowedFd<'_>) -> Result<()> {
    move |dir| Ok(crate::dir::mkdir_exist_ok(dir, name, 0o755)?)
}

#[test]
fn migrations() {
    let formats = Formats {
        what: "the store",
        latest_stable: 2,
        migrations: &[|dir| mkdir_migration("two")(dir)],
        dev: Some(DevFormat {
            version: "dev-x",
            migration: Some(|dir| mkdir_migration("dev")(dir)),
        }),
    };
    formats.check();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let migrate =
        |allow_dev| Server::migrate_formats(File::open(root).unwrap().into(), &formats, allow_dev);
    let manifest = || {
        let data = std::fs::read(root.join(MANIFEST)).unwrap();
        serde_json::from_slice::<StoreManifest>(&data).unwrap()
    };
    let e = migrate(false).err().unwrap();
    assert_eq!(*e.downcast_ref::<NotAStore>().unwrap(), NotAStore::Empty);
    Server::init_path(root).unwrap();
    std::fs::write(root.join(MANIFEST), r#"{"version": 1, "id": "abc"}"#).unwrap();
    // The step to the development version needs allow_dev, and nothing
    // is done without it.
    let e = migrate(false).err().unwrap();
    let wrong = e.downcast_ref::<WrongVersion>().unwrap();
    assert_eq!(
        wrong.problem,
        VersionProblem::NeedsMigration { to_dev: true }
    );
    assert!(!root.join("two").exists());
    let dev = FormatVersion::Dev("dev-x".into());
    let migrated = migrate(true).unwrap();
    assert_eq!(migrated.from, FormatVersion::Stable(1));
    assert_eq!(migrated.to, dev);
    assert!(root.join("two").is_dir() && root.join("dev").is_dir());
    assert_eq!(manifest().version, dev);
    // The id stays.
    assert_eq!(manifest().id, "abc");
    assert!(tmp_is_empty(root));
    assert_eq!(migrate(false).unwrap().from, dev);
    // A failed migration leaves the version of the last step done.
    let formats = Formats {
        dev: Some(DevFormat {
            version: "dev-y",
            migration: Some(|_| bail!("broken")),
        }),
        ..formats
    };
    std::fs::write(root.join(MANIFEST), r#"{"version": 1, "id": "abc"}"#).unwrap();
    let e = Server::migrate_formats(File::open(root).unwrap().into(), &formats, true)
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("broken"), "{e:#}");
    assert_eq!(manifest().version, FormatVersion::Stable(2));
}

#[test]
fn blobs_are_linked_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::init_path(dir.path()).unwrap();
    let a = store.add_bytes(b"hello").unwrap();
    assert!(a.new);
    assert_eq!(a.size, 5);
    let b = store.add_bytes(b"hello").unwrap();
    assert!(!b.new);
    assert_eq!(a.hash, b.hash);
    // Another session finds it present too.
    let other = Store::open_local(dir.path(), &Owner::default(), false).unwrap();
    assert!(!other.add_bytes(b"hello").unwrap().new);
    let path = dir.path().join(blob_name(&a.hash));
    assert_eq!(std::fs::read(&path).unwrap(), b"hello");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o444);
    // A blob of another size than claimed isn't added.
    assert!(store.add_blob(&mut &b"abc"[..], 4).is_err());
    assert!(tmp_is_empty(dir.path()));
}

#[test]
fn batches_name_blobs_when_committed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::init_path(dir.path()).unwrap();
    let has = |hash: &Hash| dir.path().join(blob_name(hash)).exists();
    let tmp_entries = || std::fs::read_dir(dir.path().join("tmp")).unwrap().count();
    let a = store.add_bytes(b"a").unwrap().hash;

    let add = |batch: &mut Batch, data: &[u8]| {
        batch
            .add_blob(data.len() as u64, &mut { data })
            .unwrap()
            .blob
    };
    let mut first = store.batch().unwrap();
    assert_eq!(add(&mut first, b"a"), 0);
    assert_eq!(add(&mut first, b"bb"), 1);
    assert_eq!(add(&mut first, b"bb"), 2);
    // Only "bb" is staged, once, and not in the store yet.
    assert_eq!(tmp_entries(), 1);

    let mut second = store.batch().unwrap();
    add(&mut second, b"bb");
    add(&mut second, b"ccc");
    let (blobs, committed) = first.commit().unwrap();
    assert_eq!(committed, Committed { blobs: 1, bytes: 2 });
    let b = blobs[1].hash;
    assert_eq!(blobs[0], Content { hash: a, size: 1 });
    assert_eq!(blobs[2], Content { hash: b, size: 2 });
    assert!(has(&b));
    // The first batch added "bb", so only "ccc" is new.
    let (blobs, committed) = second.commit().unwrap();
    assert_eq!(committed, Committed { blobs: 1, bytes: 3 });
    let path = dir.path().join(blob_name(&blobs[1].hash));
    assert_eq!(std::fs::read(&path).unwrap(), b"ccc");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o444);
    assert!(tmp_is_empty(dir.path()));

    // A batch that isn't committed leaves nothing.
    let mut dropped = store.batch().unwrap();
    add(&mut dropped, b"d");
    drop(dropped);
    assert!(!has(&hash_reader(&b"d"[..]).unwrap()));
    assert!(tmp_is_empty(dir.path()));
    // A blob of another size than claimed fails.
    let mut batch = store.batch().unwrap();
    assert!(batch.add_blob(2, &mut &b"abc"[..]).is_err());
}

#[test]
fn objects_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::init_path(dir.path()).unwrap();
    let blob = store.add_bytes(b"x").unwrap().hash;
    let body = serde_json::json!({"file": {"#": 0}});
    let id = store.add_object(&[Ref::Blob(blob)], &body).unwrap();
    assert_eq!(store.add_object(&[Ref::Blob(blob)], &body).unwrap(), id);
    let obj = store.read_object(&id).unwrap();
    assert_eq!(obj.refs, [Ref::Blob(blob)]);
    assert_eq!(obj.body, body);
    let path = dir.path().join(object_name(&id));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o444);
    assert!(tmp_is_empty(dir.path()));
    // What an object refers to must be in the store; unused references
    // don't count.
    let missing = hash_reader(&b"missing"[..]).unwrap();
    let e = store.add_object(&[Ref::Blob(missing)], &body).unwrap_err();
    assert!(format!("{e:#}").contains("isn't in the store"), "{e:#}");
    let e = store.add_object(&[Ref::Object(blob)], &body).unwrap_err();
    assert!(format!("{e:#}").contains("isn't in the store"), "{e:#}");
    store
        .add_object(&[Ref::Blob(blob), Ref::Blob(missing)], &body)
        .unwrap();
    // A changed object no longer has its address.
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
    let mut data = std::fs::read(&path).unwrap();
    data.push(b' ');
    std::fs::write(&path, data).unwrap();
    let e = store.read_object(&id).unwrap_err();
    assert!(format!("{e:#}").contains("corrupt"), "{e:#}");
    assert!(store.read_object(&blob).is_err());
}

#[test]
fn root_sets() {
    let dir = tempfile::tempdir().unwrap();
    let server = Arc::new(Server::init_path(dir.path()).unwrap());
    let uid = 1000;
    let a = server.session(uid, Some("abc")).unwrap();
    let b = server.session(uid, Some("def")).unwrap();
    let x = a.add_blob(&mut &b"x"[..], None, false).unwrap().hash;
    let y = a.add_blob(&mut &b"y"[..], None, false).unwrap().hash;
    let missing = hash_reader(&b"missing"[..]).unwrap();
    // Roots must be in the store.
    assert!(a.add_roots(&[Ref::Blob(missing)]).is_err());
    assert!(a.add_roots(&[Ref::Object(x)]).is_err());
    a.add_roots(&[Ref::Blob(x), Ref::Blob(y)]).unwrap();
    a.add_roots(&[Ref::Blob(x)]).unwrap();
    b.add_roots(&[Ref::Blob(x)]).unwrap();
    let sets = server.root_sets().unwrap();
    let summary: Vec<_> = sets
        .iter()
        .map(|s| (s.uid, s.id.as_str(), s.roots))
        .collect();
    assert_eq!(summary, [(uid, "abc", 2), (uid, "def", 1)]);
    a.replace_roots(&[Ref::Blob(y)]).unwrap();
    let roots = server.all_roots().unwrap();
    let names: Vec<_> = roots.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        names,
        [
            format!("roots/{uid}/abc/b-{y}"),
            format!("roots/{uid}/def/b-{x}")
        ]
    );
    assert!(server.drop_root_set(uid, "def").unwrap());
    assert!(!server.drop_root_set(uid, "def").unwrap());
    assert_eq!(server.root_sets().unwrap().len(), 1);
    // Set ids are checked; a session without one has no roots.
    assert!(server.session(uid, Some("../x")).is_err());
    assert!(server.session(uid, Some("")).is_err());
    let none = server.session(uid, None).unwrap();
    assert!(none.add_roots(&[Ref::Blob(x)]).is_err());
    // Pins fail for what isn't there.
    assert!(none.pin(&[Ref::Blob(missing)]).is_err());
    none.pin(&[Ref::Blob(x)]).unwrap();
}

#[test]
fn exclusive_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let in_use = |r: Result<Server>| {
        r.err()
            .unwrap()
            .root_cause()
            .downcast_ref::<InUse>()
            .is_some()
    };
    let shared = Server::init_path(path).unwrap();
    assert!(in_use(Server::open_path(path, true)));
    // Shared locks don't exclude each other.
    let other = Server::open_path(path, false).unwrap();
    drop(shared);
    assert!(in_use(Server::open_path(path, true)));
    drop(other);
    let exclusive = Server::open_path(path, true).unwrap();
    assert!(in_use(Server::open_path(path, true)));
    let e = Server::migrate_path(path, true).unwrap_err();
    assert!(e.root_cause().downcast_ref::<InUse>().is_some());
    drop(exclusive);
    Server::open_path(path, true).unwrap();
}

#[test]
fn downloads_are_found_by_sha256() {
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    Server::init_path(dir.path()).unwrap();
    let server = Arc::new(Server::open_path(dir.path(), true).unwrap());
    let a = server.session(1, None).unwrap();
    let sha256 = |data: &[u8]| -> [u8; 32] { sha2::Sha256::digest(data).into() };
    // Only blobs added as downloads are found.
    let plain = a.add_blob(&mut &b"plain"[..], None, false).unwrap().hash;
    assert_eq!(a.find_sha256(&sha256(b"plain")).unwrap(), None);
    let pkg = a.add_blob(&mut &b"package"[..], None, true).unwrap().hash;
    assert_eq!(a.find_sha256(&sha256(b"package")).unwrap(), Some(pkg));
    // A blob there already gets its entry too, also from a batch.
    a.add_blob(&mut &b"plain"[..], None, true).unwrap();
    assert_eq!(a.find_sha256(&sha256(b"plain")).unwrap(), Some(plain));
    let mut batch = a.batch();
    batch.add_blob(&mut &b"batched"[..], true).unwrap();
    assert_eq!(a.find_sha256(&sha256(b"batched")).unwrap(), None);
    let (blobs, _) = batch.commit().unwrap();
    assert_eq!(
        a.find_sha256(&sha256(b"batched")).unwrap(),
        Some(blobs[0].hash)
    );
    // Another session finds it, and it stays as long as that session.
    let b = server.session(1, None).unwrap();
    assert_eq!(b.find_sha256(&sha256(b"package")).unwrap(), Some(pkg));
    drop(a);
    let gc = server.session(1, Some("x")).unwrap();
    let options = gc::Options {
        roots: Some(vec![]),
        dry_run: false,
    };
    // Entries are weak: they go with their blobs.
    let report = gc.gc(&options).unwrap();
    assert_eq!((report.blobs.removed, report.sha256), (2, 2));
    assert_eq!(gc.find_sha256(&sha256(b"package")).unwrap(), Some(pkg));
    drop(b);
    drop(gc);
    let gc = server.session(1, Some("x")).unwrap();
    let report = gc.gc(&options).unwrap();
    assert_eq!((report.blobs.removed, report.sha256), (1, 1));
    assert_eq!(gc.find_sha256(&sha256(b"package")).unwrap(), None);
    // An entry cut short names nothing, and is written again.
    let entry = dir.path().join("sha256");
    assert_eq!(std::fs::read_dir(&entry).unwrap().count(), 0);
    let pkg = gc.add_blob(&mut &b"package"[..], None, true).unwrap().hash;
    let hex = crate::manifest::hex_encode(&sha256(b"package"));
    let file = entry.join(&hex[..2]).join(&hex[2..]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{pkg}\n"));
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "").unwrap();
    assert_eq!(gc.find_sha256(&sha256(b"package")).unwrap(), None);
    gc.add_blob(&mut &b"package"[..], None, true).unwrap();
    assert_eq!(gc.find_sha256(&sha256(b"package")).unwrap(), Some(pkg));
}
