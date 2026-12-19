use std::io::Read;

use super::*;
use crate::manifest::Package;
use crate::spec::BuildSpec;

fn tmp_is_empty(root: &Path) -> bool {
    std::fs::read_dir(root.join("tmp"))
        .unwrap()
        .next()
        .is_none()
}

fn setup(dir: &Path) -> (Store, State) {
    init_local(&dir.join("store"), &dir.join("state")).unwrap()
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
fn init_and_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let not_a_state = |r: Result<State>| *r.err().unwrap().downcast_ref::<NotAState>().unwrap();
    assert_eq!(
        not_a_state(State::open_path(&path, false)),
        NotAState::Missing
    );
    std::fs::create_dir(&path).unwrap();
    assert_eq!(
        not_a_state(State::open_path(&path, false)),
        NotAState::Empty
    );
    std::fs::write(path.join("x"), "").unwrap();
    assert_eq!(
        not_a_state(State::open_path(&path, false)),
        NotAState::NoManifest
    );
    assert!(State::init_path(&path, "store").is_err());
    std::fs::remove_file(path.join("x")).unwrap();
    let id = State::init_path(&path, "store").unwrap().id().to_owned();
    assert_eq!(id.len(), 32);
    // Setting it up again keeps it, but only for its store.
    assert_eq!(State::init_path(&path, "store").unwrap().id(), id);
    let e = State::init_path(&path, "other").err().unwrap();
    assert!(
        e.root_cause().downcast_ref::<OtherStore>().is_some(),
        "{e:#}"
    );
    std::fs::remove_dir(path.join("repos")).unwrap();
    assert_eq!(
        not_a_state(State::open_path(&path, false)),
        NotAState::NoSubdir("repos")
    );
    State::init_path(&path, "store").unwrap();
    // Other versions aren't opened.
    let manifest = std::fs::read_to_string(path.join(MANIFEST)).unwrap();
    let other = manifest.replace(&format_version().to_string()[1..13], "dev-000000000");
    std::fs::write(path.join(MANIFEST), other).unwrap();
    let e = State::open_path(&path, false).err().unwrap();
    let wrong = e.downcast_ref::<crate::format::WrongVersion>().unwrap();
    assert!(
        format!("{wrong}").starts_with("the state directory has format version"),
        "{wrong}"
    );
    // The state is for the store it was set up with.
    let (store, _) = init_local(&dir.path().join("store"), &dir.path().join("other")).unwrap();
    std::fs::write(path.join(MANIFEST), manifest).unwrap();
    let state = State::open_path(&path, false).unwrap();
    assert!(state.check_store(&store).is_err());
}

#[test]
fn packages_by_repo() {
    let dir = tempfile::tempdir().unwrap();
    let (store, state) = setup(dir.path());
    let hash = store.add_bytes(b"archive").unwrap().hash;
    let pkg = |version: &str| Package {
        name: "a".into(),
        version: version.into(),
        entries: vec![],
        sections: [].into(),
        overlay: None,
    };
    let (one, two) = (pkg("1-1"), pkg("2-1"));
    let (id1, id2) = (
        store.add_package(&one).unwrap(),
        store.add_package(&two).unwrap(),
    );
    assert_ne!(id1, id2);
    assert_eq!(store.load_package(&id1).unwrap(), one);
    state
        .index_package(&store, "@arch/@local", &hash, &id1)
        .unwrap();
    state
        .index_package(&store, "@arch/core", &hash, &id1)
        .unwrap();
    state
        .index_package(&store, "@arch/core", &hash, &id2)
        .unwrap();
    let load = |repo| state.indexed_package(repo, &hash).unwrap();
    assert_eq!(load("@arch/@local"), Some(id1));
    assert_eq!(load("@arch/core"), Some(id2));
    assert_eq!(load("@arch/extra"), None);
    assert_eq!(state.package_index("@arch/core").unwrap(), [(hash, id2)]);
    assert_eq!(state.package_index("@arch/extra").unwrap(), []);
    assert!(state.index_package(&store, "../x", &hash, &id1).is_err());
    let saved = dir.path().join(format!("state/packages/@arch/core/{hash}"));
    assert_eq!(std::fs::read_to_string(saved).unwrap(), format!("{id2}\n"));
    // A label's root is added first: one for content not in the store
    // fails, and writes no label.
    let missing = crate::store::hash_reader(&b"missing"[..]).unwrap();
    assert!(
        state
            .index_package(&store, "@arch/x", &hash, &missing)
            .is_err()
    );
    assert_eq!(state.indexed_package("@arch/x", &hash).unwrap(), None);
    assert!(state.unindex_package("@arch/@local", &hash).unwrap());
    assert!(!state.unindex_package("@arch/@local", &hash).unwrap());
    assert_eq!(load("@arch/@local"), None);
    assert_eq!(load("@arch/core"), Some(id2));
    assert!(state.unindex_package("../x", &hash).is_err());
    // Synthetic packages by build spec.
    let spec = BuildSpec {
        packages: vec![id1],
        runner: "test 1".into(),
        code: None,
    };
    let spec = store.add_build_spec(&spec).unwrap();
    assert_eq!(state.synthetic(&spec).unwrap(), None);
    state.save_synthetic(&store, &spec, &id2).unwrap();
    state.save_synthetic(&store, &spec, &id1).unwrap();
    assert_eq!(state.synthetic(&spec).unwrap(), Some(id1));
    // Keyrings.
    assert_eq!(state.keyring("arch").unwrap(), None);
    state.set_keyring(&store, "arch", &id2).unwrap();
    assert_eq!(state.keyring("arch").unwrap(), Some(id2));
    assert!(state.set_keyring(&store, "../x", &id2).is_err());
    // The roots the labels give.
    let mut roots = state.roots().unwrap();
    roots.sort_by_key(|r| r.hash());
    let mut expected = vec![Ref::Object(id1), Ref::Object(id2), Ref::Object(spec)];
    expected.sort_by_key(|r| r.hash());
    assert_eq!(roots, expected);
    assert!(tmp_is_empty(&dir.path().join("state")));
}

#[test]
fn repos_and_syncs() {
    let dir = tempfile::tempdir().unwrap();
    let (store, state) = setup(dir.path());
    assert!(state.repos().unwrap().is_empty());
    state.add_repo("@deb/a", &"config deb").unwrap();
    state.add_repo("@arch/b", &"config b").unwrap();
    state.add_repo("@arch/a", &"config a").unwrap();
    let e = state.add_repo("@arch/a", &"again").unwrap_err();
    assert!(e.to_string().contains("already exists"), "{e}");
    assert!(state.add_repo("../x", &"").is_err());
    assert!(state.add_repo("a", &"").is_err());
    assert!(state.add_repo("@arch/@local", &"").is_err());
    assert_eq!(state.repos().unwrap(), ["@arch/a", "@arch/b", "@deb/a"]);
    assert_eq!(state.repo_config::<String>("@arch/a").unwrap(), "config a");
    assert_eq!(state.repo_config::<String>("@deb/a").unwrap(), "config deb");
    assert!(state.repo_config::<String>("@arch/c").is_err());
    state.set_repo_config("@arch/a", &"new").unwrap();
    assert_eq!(state.repo_config::<String>("@arch/a").unwrap(), "new");
    assert!(state.set_repo_config("@arch/c", &"new").is_err());

    assert_eq!(state.latest_sync(&store, "@arch/a").unwrap(), None);
    let record = |fetched: &str| SyncRecord {
        hash: store.add_bytes(fetched.as_bytes()).unwrap().hash,
        size: 1,
        url: "http://x/a.db".into(),
        fetched: fetched.into(),
        last_modified: None,
        etag: Some("\"abc\"".to_owned()),
        validator: Some("\"abc\"".to_owned()),
    };
    let (old, new) = (
        record("2026-01-02T00:00:00.000000Z"),
        record("2026-01-10T00:00:00.000000Z"),
    );
    state.save_sync(&store, "@arch/a", &new).unwrap();
    state.save_sync(&store, "@arch/a", &old).unwrap();
    assert!(
        state.save_sync(&store, "@arch/a", &old).is_err(),
        "records aren't replaced"
    );
    assert!(
        state
            .save_sync(&store, "@arch/a", &record("../../x"))
            .is_err()
    );
    assert_eq!(state.latest_sync(&store, "@arch/a").unwrap(), Some(new));
    assert_eq!(state.latest_sync(&store, "@arch/b").unwrap(), None);
    assert_eq!(state.roots().unwrap().len(), 2);
    assert!(tmp_is_empty(&dir.path().join("state")));
}

#[test]
fn downloads_are_labels() {
    let dir = tempfile::tempdir().unwrap();
    let (store, state) = setup(dir.path());
    assert_eq!(state.downloads("@arch/core").unwrap(), [""; 0]);
    for content in [&b"old"[..], b"new"] {
        let blob = store.add_bytes(content).unwrap().hash;
        state
            .save_download(&store, "@arch/core", "a.pkg", &blob)
            .unwrap();
        let mut file = state
            .open_download(&store, "@arch/core", "a.pkg")
            .unwrap()
            .unwrap();
        let mut read = Vec::new();
        file.read_to_end(&mut read).unwrap();
        assert_eq!(read, content);
    }
    let new = store.add_bytes(b"new").unwrap().hash;
    assert_eq!(state.download("@arch/core", "a.pkg").unwrap(), Some(new));
    let sig = store.add_bytes(b"sig").unwrap().hash;
    state
        .save_download(&store, "@arch/core", "a.pkg.sig", &sig)
        .unwrap();
    assert_eq!(
        state.downloads("@arch/core").unwrap(),
        ["a.pkg", "a.pkg.sig"]
    );
    let mut roots = state.roots().unwrap();
    roots.sort_by_key(|r| r.hash());
    let mut expected = vec![Ref::Blob(new), Ref::Blob(sig)];
    expected.sort_by_key(|r| r.hash());
    assert_eq!(roots, expected);
    // A download's blob must be in the store.
    let missing = crate::store::hash_reader(&b"missing"[..]).unwrap();
    assert!(
        state
            .save_download(&store, "@arch/core", "b.pkg", &missing)
            .is_err()
    );
    assert!(
        state
            .save_download(&store, "@arch/core", "../x", &new)
            .is_err()
    );
    assert!(state.remove_download("@arch/core", "a.pkg").unwrap());
    assert!(!state.remove_download("@arch/core", "a.pkg").unwrap());
    assert!(state.remove_download("@arch/core", "../x").is_err());
    assert_eq!(state.downloads("@arch/core").unwrap(), ["a.pkg.sig"]);
    assert!(
        state
            .open_download(&store, "@arch/core", "a.pkg")
            .unwrap()
            .is_none()
    );
    assert!(tmp_is_empty(&dir.path().join("state")));
}
