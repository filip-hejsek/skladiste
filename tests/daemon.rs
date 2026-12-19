//! The daemon of a shared store, run as the `skl` binary (confined with
//! Landlock and seccomp), and used through the library as clients do.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::Digest;
use skladiste::arch;
use skladiste::install;
use skladiste::manifest::Hash;
use skladiste::object::Ref;
use skladiste::state::{GcOptions, State};
use skladiste::store::{Owner, Store, hash_reader};
use skladiste::worker::Workers;
use tar::{EntryType, Header};

const BTRFS_SUPER_MAGIC: i64 = 0x9123683e;
const SKL: &str = env!("CARGO_BIN_EXE_skl");

fn btrfs_tempdir() -> Option<tempfile::TempDir> {
    let base = env!("CARGO_TARGET_TMPDIR");
    let stat = rustix::fs::statfs(base).unwrap();
    if stat.f_type as i64 != BTRFS_SUPER_MAGIC {
        eprintln!("skipping: {base} is not on btrfs");
        return None;
    }
    Some(tempfile::tempdir_in(base).unwrap())
}

/// A daemon serving the store `dir/store` on `dir/socket`, killed when
/// dropped.
struct Daemon {
    child: Child,
    socket: PathBuf,
}

impl Daemon {
    fn start(dir: &Path, idle: Option<u64>) -> Daemon {
        let store = dir.join("store");
        let status = Command::new(SKL)
            .arg("--store")
            .arg(&store)
            .args(["daemon", "init"])
            .status()
            .unwrap();
        assert!(status.success());
        let socket = dir.join("socket");
        let mut cmd = Command::new(SKL);
        cmd.arg("--store")
            .arg(&store)
            .args(["daemon", "serve", "--listen"])
            .arg(&socket)
            .stderr(Stdio::piped());
        if let Some(idle) = idle {
            cmd.args(["--idle-timeout", &idle.to_string()]);
        }
        let mut child = cmd.spawn().unwrap();
        let start = Instant::now();
        while UnixStream::connect(&socket).is_err() {
            if let Some(status) = child.try_wait().unwrap() {
                let mut err = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut err)
                    .unwrap();
                panic!("the daemon exited with {status}: {err}");
            }
            assert!(start.elapsed() < Duration::from_secs(10), "no daemon");
            std::thread::sleep(Duration::from_millis(10));
        }
        Daemon { child, socket }
    }

    /// Fail if the daemon exited (e.g. killed by seccomp).
    fn check_alive(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            let mut err = String::new();
            self.child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            panic!("the daemon exited with {status}: {err}");
        }
    }

    /// A client with a new state directory `dir`.
    fn client(&self, dir: &Path) -> (Store, State) {
        let id = Store::connect(&self.socket, &Owner::default())
            .unwrap()
            .id()
            .to_owned();
        let state = State::init_path(dir, &id).unwrap();
        let store = Store::connect(&self.socket, &state.owner()).unwrap();
        (store, state)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn workers() -> Workers {
    Workers::new(SKL)
}

/// An Arch package with the files `files` (path and content).
fn make_package(dir: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let path = dir.join(format!("{name}-1-1-any.pkg.tar.zst"));
    let enc = zstd::Encoder::new(File::create(&path).unwrap(), 3).unwrap();
    let mut b = tar::Builder::new(enc);
    let pkginfo = format!("pkgname = {name}\npkgver = 1-1\n");
    let mut h = Header::new_gnu();
    h.set_size(pkginfo.len() as u64);
    h.set_mode(0o644);
    b.append_data(&mut h, ".PKGINFO", pkginfo.as_bytes())
        .unwrap();
    let mut dir = Header::new_ustar();
    dir.set_uid(0);
    dir.set_gid(0);
    dir.set_mtime(1);
    dir.set_entry_type(EntryType::Directory);
    dir.set_mode(0o755);
    dir.set_size(0);
    b.append_data(&mut dir, "usr/", &[][..]).unwrap();
    for (p, data) in files {
        let mut h = Header::new_ustar();
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1);
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        b.append_data(&mut h, p, *data).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap();
    path
}

/// Reads `data`, then fails.
struct Failing<'a>(&'a [u8]);

impl Read for Failing<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() {
            return Err(std::io::Error::other("broken"));
        }
        self.0.read(buf)
    }
}

fn tmp_is_empty(store: &Path) -> bool {
    fs::read_dir(store.join("tmp")).unwrap().next().is_none()
}

#[test]
fn serves_a_store() {
    let Some(tmp) = btrfs_tempdir() else { return };
    let dir = tmp.path();
    let mut daemon = Daemon::start(dir, None);
    let (store, state) = daemon.client(&dir.join("a"));

    // Blobs are shared: another client finds them present.
    let x = store.add_bytes(b"x").unwrap();
    assert!(x.new);
    assert!(!store.add_bytes(b"x").unwrap().new);
    let (other, other_state) = daemon.client(&dir.join("b"));
    assert!(!other.add_bytes(b"x").unwrap().new);
    assert_ne!(state.id(), other_state.id());
    // Clients read the store directly.
    let blob = File::from(store.open_blob(&x.hash).unwrap());
    assert_eq!(std::io::read_to_string(blob).unwrap(), "x");

    // Downloads are found by their SHA-256, by any client.
    let sha256: [u8; 32] = sha2::Sha256::digest(b"archive").into();
    assert_eq!(other.find_download(&sha256).unwrap(), None);
    let archive = store.add_download(&mut &b"archive"[..], 7).unwrap().hash;
    assert_eq!(other.find_download(&sha256).unwrap(), Some(archive));

    // Errors are answered, and the connection goes on.
    let missing = hash_reader(&b"missing"[..]).unwrap();
    let body = serde_json::json!({"#": 0});
    let e = store.add_object(&[Ref::Blob(missing)], &body).unwrap_err();
    assert!(format!("{e:#}").contains("isn't in the store"), "{e:#}");
    let e = store.pin(&[Ref::Object(missing)]).unwrap_err();
    assert!(format!("{e:#}").contains("isn't in the store"), "{e:#}");
    let obj = store.add_object(&[Ref::Blob(x.hash)], &body).unwrap();
    assert_eq!(store.read_object(&obj).unwrap().refs, [Ref::Blob(x.hash)]);

    // Batches: blobs by position; a blob that fails drops the batch, and
    // one that isn't committed leaves nothing.
    use skladiste::store::BlobSink;
    let mut batch = store.batch().unwrap();
    batch.add_blob(2, &mut &b"bb"[..]).unwrap();
    batch.add_blob(1, &mut &b"x"[..]).unwrap();
    let (blobs, committed) = batch.commit().unwrap();
    assert_eq!(blobs[1].hash, x.hash);
    assert_eq!((committed.blobs, committed.bytes), (1, 2));
    let mut batch = store.batch().unwrap();
    batch.add_blob(3, &mut &b"ccc"[..]).unwrap();
    assert!(batch.add_blob(4, &mut Failing(b"dd")).is_err());
    assert!(batch.add_blob(1, &mut &b"e"[..]).is_err());
    assert!(batch.commit().is_err());
    let mut batch = store.batch().unwrap();
    batch.add_blob(3, &mut &b"fff"[..]).unwrap();
    drop(batch);
    // A blob of another size than given, or whose content fails.
    assert!(store.add_blob(&mut &b"abc"[..], 2).is_err());
    assert!(store.add_blob(&mut &b"abc"[..], 4).is_err());
    assert!(store.add_blob(&mut &b"x"[..], 0).is_err());
    assert!(store.add_blob(&mut Failing(b"gg"), 3).is_err());
    assert!(store.open_blob(&hash_reader(&b"ab"[..]).unwrap()).is_err());
    assert!(store.add_bytes(b"after").unwrap().new);
    assert!(tmp_is_empty(&dir.join("store")));
    assert!(store.open_blob(&hash_reader(&b"ccc"[..]).unwrap()).is_err());

    // Importing and installing: the import worker streams to the daemon,
    // the install worker reflinks from the store it passed.
    let pkg = make_package(dir, "hello", &[("usr/hello", b"hello"), ("usr/x", b"x")]);
    let (manifest, stats) = arch::import(&workers(), &store, File::open(&pkg).unwrap()).unwrap();
    assert_eq!((stats.files, stats.new_blobs), (2, 1));
    let id = store.add_package(&manifest).unwrap();
    let key = hash_reader(File::open(&pkg).unwrap()).unwrap();
    state
        .index_package(&store, "@arch/@local", &key, &id)
        .unwrap();
    let parent = File::open(dir).unwrap();
    let report = install::build(&workers(), &store, &[id], parent.as_fd(), "img".as_ref()).unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(fs::read(dir.join("img/usr/hello")).unwrap(), b"hello");
    daemon.check_alive();

    // The GC: what nothing roots goes once its session is gone; another
    // client's roots stay.
    let loose = other.add_bytes(b"loose").unwrap().hash;
    let kept = other.add_bytes(b"kept").unwrap().hash;
    let other_obj = other.add_object(&[Ref::Blob(kept)], &body).unwrap();
    other_state
        .index_package(&other, "@arch/@local", &kept, &other_obj)
        .unwrap();
    drop((other, other_state));
    drop((store, state));
    let state = State::open_path(&dir.join("a"), true).unwrap();
    let store = Store::connect(&daemon.socket, &state.owner()).unwrap();
    let report = state.gc(&store, &GcOptions::default()).unwrap();
    assert!(store.open_blob(&loose).is_err());
    assert!(store.read_object(&other_obj).is_ok());
    assert!(store.load_package(&id).is_ok());
    assert!(report.store.blobs.removed >= 2, "{report:?}");
    let has = |h: &Hash| store.open_blob(h).is_ok();
    assert!(!has(&hash_reader(&b"bb"[..]).unwrap()) && has(&hash_reader(&b"hello"[..]).unwrap()));

    // Root sets: the daemon's own user may list and drop them.
    let sets = store.root_sets().unwrap();
    assert_eq!(sets.len(), 2);
    let other_set = sets.iter().find(|s| s.id != state.id()).unwrap();
    assert!(store.drop_root_set(other_set.uid, &other_set.id).unwrap());
    state.gc(&store, &GcOptions::default()).unwrap();
    assert!(store.read_object(&other_obj).is_err());
    assert!(store.load_package(&id).is_ok());
    daemon.check_alive();
}

#[test]
fn refuses_other_protocol_versions() {
    let Some(tmp) = btrfs_tempdir() else { return };
    let mut daemon = Daemon::start(tmp.path(), None);
    let mut sock = UnixStream::connect(&daemon.socket).unwrap();
    let hello = br#"{"versions":{"stable":null,"dev":"dev-000000000000"},"set":null}"#;
    let mut frame = vec![0x10];
    frame.extend_from_slice(&(hello.len() as u32).to_le_bytes());
    frame.extend_from_slice(hello);
    sock.write_all(&frame).unwrap();
    let mut answer = Vec::new();
    sock.read_to_end(&mut answer).unwrap();
    assert_eq!(answer[0], 0x13, "an error");
    let msg = String::from_utf8_lossy(&answer[5..]);
    assert!(msg.contains("no common protocol version"), "{msg}");
    // A message that isn't a hello closes the connection.
    let mut sock = UnixStream::connect(&daemon.socket).unwrap();
    sock.write_all(&[0x20, 0, 0, 0, 0]).unwrap();
    let mut answer = Vec::new();
    sock.read_to_end(&mut answer).unwrap();
    assert!(answer.is_empty());
    daemon.check_alive();
}

#[test]
fn exits_when_idle() {
    let Some(tmp) = btrfs_tempdir() else { return };
    let mut daemon = Daemon::start(tmp.path(), Some(1));
    let store = Store::connect(&daemon.socket, &Owner::default()).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    // Not while a client is connected.
    assert!(daemon.child.try_wait().unwrap().is_none());
    drop(store);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = daemon.child.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "still running");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");
}
