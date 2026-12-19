//! The daemon: the only writer of a store shared by the users of a
//! machine (planning/SHARED-STORE.md).
//!
//! It runs as a system user of its own, without root or capabilities, and
//! serves the store's [`Server`] on a Unix socket that any local user may
//! connect to ([`serve`]; the protocol is in [`protocol`], the client's
//! side in [`client`]). Each connection is a session for the user that
//! `SO_PEERCRED` gives, in a thread of its own. Its input is untrusted:
//! the server checks it as it checks any session's. Once it has opened the
//! store and its socket, the daemon confines itself: Landlock allows only
//! the store, seccomp only the system calls it makes.
//!
//! The daemon holds the store's lock exclusively, so the GC runs in it
//! while sessions go on, and no other process uses the store; migrations
//! need it stopped.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use landlock::{AccessFs, BitFlags};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::object::Ref;
use crate::sandbox::{self, Layers, Policy};
use crate::store::gc;
use crate::store::server::{Batch, Server, Session};
use protocol::*;

pub mod client;
pub mod protocol;

/// The socket a daemon listens on by default, and clients connect to.
pub const SOCKET: &str = "/run/skl/socket";

/// How the daemon runs.
#[derive(Debug, Clone)]
pub struct Options {
    /// Exit once no client has been connected for this long (with socket
    /// activation, the next connection starts it again).
    pub idle: Option<Duration>,
    layers: Layers,
}

impl Options {
    pub fn new(idle: Option<Duration>) -> Options {
        Options {
            idle,
            layers: Layers::default(),
        }
    }

    /// Don't confine the daemon with Landlock (INSECURE).
    #[cfg(feature = "insecure")]
    pub fn disable_landlock(&mut self) {
        self.layers.landlock = false;
    }

    /// Don't confine the daemon with seccomp (INSECURE).
    #[cfg(feature = "insecure")]
    pub fn disable_seccomp(&mut self) {
        self.layers.seccomp = false;
    }
}

/// The socket to listen on: the one systemd passed (socket activation:
/// `LISTEN_PID` is this process and `LISTEN_FDS` is 1), or else a new one
/// bound at `path`, which any user may connect to. A socket left at
/// `path` by a daemon that is gone is replaced.
pub fn listener(path: &Path) -> Result<OwnedFd> {
    if let Some(fd) = systemd_socket()? {
        return Ok(fd);
    }
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let addr = SocketAddrUnix::new(path).context("socket path")?;
    let sock = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .context("creating socket")?;
    match rustix::net::bind(&sock, &addr) {
        Err(rustix::io::Errno::ADDRINUSE) => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                bail!("a daemon is listening on {} already", path.display());
            }
            std::fs::remove_file(path)
                .with_context(|| format!("removing the old socket {}", path.display()))?;
            rustix::net::bind(&sock, &addr)
        }
        r => r,
    }
    .with_context(|| format!("binding {}", path.display()))?;
    rustix::fs::chmod(path, rustix::fs::Mode::from_raw_mode(0o666))
        .with_context(|| format!("setting the mode of {}", path.display()))?;
    rustix::net::listen(&sock, 128).context("listening")?;
    Ok(sock)
}

/// The listening socket systemd passed, if it did.
fn systemd_socket() -> Result<Option<OwnedFd>> {
    let pid = std::env::var("LISTEN_PID").ok();
    if pid.as_deref() != Some(&std::process::id().to_string()) {
        return Ok(None);
    }
    let fds = std::env::var("LISTEN_FDS").unwrap_or_default();
    ensure!(
        fds == "1",
        "systemd passed {fds} sockets; the daemon takes 1"
    );
    // SAFETY: systemd passed fd 3 to this process, and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(3) };
    let flags = rustix::io::fcntl_getfd(&fd).context("checking the socket from systemd")?;
    rustix::io::fcntl_setfd(&fd, flags | rustix::io::FdFlags::CLOEXEC)?;
    Ok(Some(fd))
}

/// System calls the daemon makes besides [`sandbox`]'s base set and
/// those for threads (found with `strace -f` while clients built an
/// image through it, from the download index too, and collected garbage).
const SYSCALLS: &[i64] = &[
    libc::SYS_accept4,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_sendmsg,
    libc::SYS_sendto,
    libc::SYS_getsockopt,
    libc::SYS_openat,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_lseek,
    libc::SYS_getdents64,
    libc::SYS_linkat,
    libc::SYS_unlinkat,
    libc::SYS_mkdirat,
    libc::SYS_fchmod,
    libc::SYS_fdatasync,
    libc::SYS_syncfs,
    libc::SYS_utimensat,
    libc::SYS_sched_getaffinity,
];

/// Serve `server`'s store to the clients that connect to `listener` until
/// the daemon has been idle for `options.idle`. Confines the process first;
/// it must still be single-threaded.
pub fn serve(server: Arc<Server>, listener: OwnedFd, options: &Options) -> Result<()> {
    ensure!(
        !rustix::process::geteuid().is_root(),
        "the daemon doesn't run as root: run it as a user of its own"
    );
    let admin = rustix::process::geteuid().as_raw();
    // What the server does in the store.
    let access: BitFlags<AccessFs> = AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::WriteFile
        | AccessFs::Truncate
        | AccessFs::MakeReg
        | AccessFs::MakeDir
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir
        | AccessFs::Refer;
    let policy = Policy {
        paths: vec![(server.dir(), access)],
        syscalls: SYSCALLS,
        threads: true,
        ..Policy::default()
    };
    sandbox::confine(options.layers, &policy).context("confining the daemon")?;

    let active = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(Mutex::new(Instant::now()));
    loop {
        use rustix::event::{PollFd, PollFlags, Timespec};
        let mut fds = [PollFd::new(&listener, PollFlags::IN)];
        let tick = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        let ready = match rustix::event::poll(&mut fds, options.idle.map(|_| &tick)) {
            Ok(n) => n,
            Err(rustix::io::Errno::INTR) => 0,
            Err(e) => return Err(e).context("waiting for clients"),
        };
        if ready == 0 {
            if let Some(idle) = options.idle
                && active.load(Ordering::SeqCst) == 0
                && last.lock().unwrap().elapsed() >= idle
            {
                return Ok(());
            }
            continue;
        }
        let sock = match rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC) {
            Ok(sock) => sock,
            Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
            Err(e) => {
                eprintln!("skl daemon: accepting a connection: {e}");
                continue;
            }
        };
        active.fetch_add(1, Ordering::SeqCst);
        let (server, active, last) = (server.clone(), active.clone(), last.clone());
        std::thread::spawn(move || {
            if let Err(e) = connection(&server, sock, admin) {
                eprintln!("skl daemon: {e:#}");
            }
            *last.lock().unwrap() = Instant::now();
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// A connection's streams: both halves are the same socket.
struct Streams<'a> {
    reader: BufReader<&'a File>,
    writer: BufWriter<&'a File>,
}

impl Streams<'_> {
    fn reply(&mut self, result: Result<impl Serialize>) -> Result<()> {
        match result {
            Ok(value) => write_json(&mut self.writer, REPLY, &value)?,
            Err(e) => write_frame(&mut self.writer, ERROR, format!("{e:#}").as_bytes())?,
        }
        self.writer.flush().context("writing to the client")
    }

    fn json<T: DeserializeOwned>(&mut self, len: usize) -> Result<T> {
        let data = read_payload(&mut self.reader, len, MAX_MESSAGE)?;
        serde_json::from_slice(&data).context("parsing a request")
    }
}

/// Serve one client on `sock`.
fn connection(server: &Arc<Server>, sock: OwnedFd, admin: u32) -> Result<()> {
    let uid = rustix::net::sockopt::socket_peercred(&sock)
        .context("getting the client's credentials")?
        .uid
        .as_raw();
    let file = File::from(sock);
    let mut io = Streams {
        reader: BufReader::with_capacity(CHUNK_SIZE, &file),
        writer: BufWriter::with_capacity(CHUNK_SIZE, &file),
    };
    let (tag, len) = read_header(&mut io.reader).context("reading the client's hello")?;
    ensure!(tag == HELLO, "the client sent {tag:#x} instead of a hello");
    let hello: Hello = io.json(len)?;
    let ours = Versions::ours();
    let Some(version) = ours.common(&hello.versions) else {
        let msg = format!(
            "no common protocol version: the daemon speaks {ours}, the client {}",
            hello.versions
        );
        write_frame(&mut io.writer, ERROR, msg.as_bytes())?;
        return io.writer.flush().context("writing to the client");
    };
    let session = match server.session(uid, hello.set.as_deref()) {
        Ok(session) => session,
        Err(e) => {
            write_frame(&mut io.writer, ERROR, format!("{e:#}").as_bytes())?;
            return io.writer.flush().context("writing to the client");
        }
    };
    let welcome = Welcome {
        version,
        store: server.id().to_owned(),
    };
    let mut frame = Vec::new();
    write_json(&mut frame, WELCOME, &welcome)?;
    send_with_fd(file.as_fd(), &frame, server.dir())?;
    requests(&session, &mut io, uid, admin).with_context(|| format!("serving uid {uid}"))
}

/// What a batch on a connection is: none yet, blobs being added, or a
/// failure that its `COMMIT` answers.
enum BatchState<'a> {
    None,
    Open(Batch<'a>),
    Failed(anyhow::Error),
}

/// Answer the client's requests until it closes the connection.
fn requests(session: &Session, io: &mut Streams, uid: u32, admin: u32) -> Result<()> {
    let mut batch = BatchState::None;
    loop {
        let (tag, len) = match read_header(&mut io.reader) {
            Ok(header) => header,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e).context("reading a request"),
        };
        match tag {
            BEGIN => {
                let (size, sha256) = read_begin(&mut io.reader, len)?;
                let mut blob = Chunks {
                    reader: &mut io.reader,
                    left: size,
                    remaining: 0,
                    end: None,
                };
                if let BatchState::None = batch {
                    batch = BatchState::Open(session.batch());
                }
                if let BatchState::Open(b) = &mut batch
                    && let Err(e) = b.add_blob(&mut blob, sha256)
                    && blob.end.is_none()
                {
                    batch = BatchState::Failed(e);
                }
                // What the store didn't take.
                blob.drain()?;
                match blob.end.take() {
                    None => {}
                    Some(End::Abort) => batch = BatchState::None,
                    Some(End::Bad(e)) => return Err(e),
                }
            }
            BLOB => {
                let (size, sha256) = read_begin(&mut io.reader, len)?;
                let mut blob = Chunks {
                    reader: &mut io.reader,
                    left: size,
                    remaining: 0,
                    end: None,
                };
                let result = session.add_blob(&mut blob, Some(size), sha256);
                blob.drain()?;
                match blob.end.take() {
                    None => io.reply(result)?,
                    Some(End::Abort) => {}
                    Some(End::Bad(e)) => return Err(e),
                }
            }
            ABORT => {
                ensure!(len == 0, "an ABORT of {len} bytes");
                batch = BatchState::None;
            }
            COMMIT => {
                read_payload(&mut io.reader, len, MAX_ERROR)?;
                let result = match std::mem::replace(&mut batch, BatchState::None) {
                    BatchState::None => Ok(CommitReply {
                        blobs: Vec::new(),
                        committed: Default::default(),
                    }),
                    BatchState::Open(b) => b
                        .commit()
                        .map(|(blobs, committed)| CommitReply { blobs, committed }),
                    BatchState::Failed(e) => Err(e),
                };
                io.reply(result)?;
            }
            OBJECT => {
                let object: NewObject = io.json(len)?;
                let result = session.add_object(&object.refs, &object.body);
                io.reply(result)?;
            }
            PIN => {
                let refs: Vec<Ref> = io.json(len)?;
                io.reply(session.pin(&refs))?;
            }
            ADD_ROOTS => {
                let refs: Vec<Ref> = io.json(len)?;
                io.reply(session.add_roots(&refs))?;
            }
            GC => {
                let options: gc::Options = io.json(len)?;
                io.reply(session.gc(&options))?;
            }
            FIND_SHA256 => {
                let hex: String = io.json(len)?;
                let result = crate::manifest::hex_decode(&hex)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .context("not a SHA-256")
                    .and_then(|sha256| session.find_sha256(&sha256));
                io.reply(result)?;
            }
            ROOT_SETS => {
                read_payload(&mut io.reader, len, MAX_ERROR)?;
                let result = admin_only(uid, admin).and_then(|()| session.server().root_sets());
                io.reply(result)?;
            }
            DROP_ROOT_SET => {
                let set: SetName = io.json(len)?;
                let result = admin_only(uid, admin)
                    .and_then(|()| session.server().drop_root_set(set.uid, &set.id));
                io.reply(result)?;
            }
            _ => {
                let msg = format!("unknown message {tag:#x}");
                write_frame(&mut io.writer, ERROR, msg.as_bytes())?;
                io.writer.flush()?;
                bail!("{msg}");
            }
        }
    }
}

/// The payload of a [`BEGIN`] or [`BLOB`] of `len` bytes: the blob's size
/// and whether to index it by its SHA-256.
fn read_begin(r: &mut impl Read, len: usize) -> Result<(u64, bool)> {
    ensure!(len == 9, "a blob's start of {len} bytes");
    let mut begin = [0u8; 9];
    r.read_exact(&mut begin)?;
    let flags = begin[8];
    ensure!(flags & !SHA256 == 0, "unknown flags {flags:#x}");
    let size = u64::from_le_bytes(begin[..8].try_into().unwrap());
    Ok((size, flags & SHA256 != 0))
}

/// Only the daemon's own user and root manage root sets.
fn admin_only(uid: u32, admin: u32) -> Result<()> {
    ensure!(
        uid == admin || uid == 0,
        "only root and the daemon's user (uid {admin}) manage root sets"
    );
    Ok(())
}

/// How a blob's chunks ended early.
enum End {
    /// The client dropped the batch.
    Abort,
    /// The client broke the protocol; the connection is closed.
    Bad(anyhow::Error),
}

/// Reads one blob's content from `CHUNK` frames, up to its size.
struct Chunks<'a, 'f> {
    reader: &'a mut BufReader<&'f File>,
    /// Bytes of the blob not yet read.
    left: u64,
    /// Bytes left in the current chunk.
    remaining: usize,
    end: Option<End>,
}

impl Chunks<'_, '_> {
    /// Read what is left of the blob, unless it ended.
    fn drain(&mut self) -> Result<()> {
        let mut buf = vec![0; CHUNK_SIZE];
        while self.end.is_none() {
            match self.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(_) if self.end.is_some() => return Ok(()),
                Err(e) => return Err(e).context("reading from the client"),
            }
        }
        Ok(())
    }
}

impl Read for Chunks<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.end.is_some() {
            return Err(io::Error::other("the blob ended early"));
        }
        while self.remaining == 0 {
            if self.left == 0 {
                return Ok(0);
            }
            let (tag, len) = read_header(&mut *self.reader)?;
            match tag {
                CHUNK if len <= MAX_CHUNK && len as u64 <= self.left && len > 0 => {
                    self.remaining = len;
                    self.left -= len as u64;
                }
                ABORT if len == 0 => {
                    self.end = Some(End::Abort);
                    return Err(io::Error::other("the client dropped the batch"));
                }
                _ => {
                    let e = anyhow::anyhow!(
                        "the client sent {tag:#x} of {len} bytes in a blob with {} bytes left",
                        self.left
                    );
                    let msg = e.to_string();
                    self.end = Some(End::Bad(e));
                    return Err(io::Error::other(msg));
                }
            }
        }
        let n = buf.len().min(self.remaining);
        self.reader.read_exact(&mut buf[..n])?;
        self.remaining -= n;
        Ok(n)
    }
}
