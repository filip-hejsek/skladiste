//! A client's connections to the daemon (see [`super::protocol`]).
//!
//! Each connection is a session of the daemon, whose temporary roots last
//! as long as the connection. A [`Pool`] keeps its connections open until
//! it is dropped, so what one thread added stays pinned while another
//! adds a root for it. Threads take a connection each, so parallel imports
//! don't wait for each other.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::protocol::{self, *};
use crate::format::FormatVersion;
use crate::manifest::{BlobId, Content, Hash};
use crate::object::Ref;
use crate::store::{Added, Committed};

/// A connection: a session of the daemon.
struct Conn {
    reader: BufReader<File>,
    writer: BufWriter<File>,
}

impl Conn {
    /// Connect to the daemon at `path` and say hello. Returns the store's
    /// directory and the daemon's welcome.
    fn connect(path: &Path, set: Option<&str>) -> Result<(Conn, OwnedFd, Welcome)> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("connecting to the daemon at {}", path.display()))?;
        let ours = Versions::ours();
        let hello = Hello {
            versions: ours.clone(),
            set: set.map(str::to_owned),
        };
        let mut sock = File::from(OwnedFd::from(stream));
        protocol::write_json(&mut sock, HELLO, &hello)?;
        let mut header = [0u8; 5];
        let dir = protocol::recv_with_fd(sock.as_fd(), &mut header)?;
        let len = u32::from_le_bytes(header[1..].try_into().unwrap()) as usize;
        let (welcome, dir) = match (header[0], dir) {
            (WELCOME, Some(dir)) => {
                let data = protocol::read_payload(&mut sock, len, MAX_ERROR)?;
                let welcome: Welcome =
                    serde_json::from_slice(&data).context("parsing the daemon's welcome")?;
                (welcome, dir)
            }
            (WELCOME, None) => bail!("the daemon sent no store directory"),
            (ERROR, _) => {
                let e = protocol::read_error(&mut sock, len);
                return Err(e.context(format!("the daemon at {} refused", path.display())));
            }
            (tag, _) => bail!("unexpected message {tag:#x} from the daemon"),
        };
        ensure!(
            ours_speaks(&welcome.version),
            "the daemon chose protocol version {}, which this skl doesn't speak",
            welcome.version
        );
        let reader = sock.try_clone().context("duplicating the socket")?;
        Ok((
            Conn {
                reader: BufReader::with_capacity(CHUNK_SIZE, reader),
                writer: BufWriter::with_capacity(CHUNK_SIZE, sock),
            },
            dir,
            welcome,
        ))
    }

    /// Send a request and read its answer.
    fn request<T: DeserializeOwned>(&mut self, tag: u8, value: &impl Serialize) -> Result<T> {
        protocol::write_json(&mut self.writer, tag, value)?;
        self.writer.flush().context("writing to the daemon")?;
        protocol::read_reply(&mut self.reader)
    }
}

/// Whether this build speaks protocol version `v`.
fn ours_speaks(v: &FormatVersion) -> bool {
    let ours = Versions::ours();
    match v {
        FormatVersion::Dev(d) => ours.dev.as_ref() == Some(d),
        FormatVersion::Stable(n) => ours.stable.is_some_and(|(lo, hi)| (lo..=hi).contains(n)),
    }
}

/// A client's connections to the daemon (see the module documentation).
pub struct Pool {
    path: PathBuf,
    set: Option<String>,
    store: String,
    idle: Mutex<Vec<Conn>>,
}

impl Pool {
    /// Connect to the daemon at `path`, for the root set `set`. Returns the
    /// pool, the store's directory and the store's id.
    pub fn connect(path: &Path, set: Option<&str>) -> Result<(Pool, OwnedFd, String)> {
        let (conn, dir, welcome) = Conn::connect(path, set)?;
        let pool = Pool {
            path: path.to_owned(),
            set: set.map(str::to_owned),
            store: welcome.store.clone(),
            idle: Mutex::new(vec![conn]),
        };
        Ok((pool, dir, welcome.store))
    }

    /// An idle connection, or a new one.
    fn take(&self) -> Result<Conn> {
        if let Some(conn) = self.idle.lock().unwrap().pop() {
            return Ok(conn);
        }
        let (conn, _, welcome) = Conn::connect(&self.path, self.set.as_deref())?;
        ensure!(
            welcome.store == self.store,
            "the daemon at {} serves another store now",
            self.path.display()
        );
        Ok(conn)
    }

    fn put(&self, conn: Conn) {
        self.idle.lock().unwrap().push(conn);
    }

    /// Send a request on a connection of the pool and read its answer. A
    /// connection whose answer was an error is still usable; one that
    /// failed otherwise is closed.
    pub(crate) fn request<T: DeserializeOwned>(
        &self,
        tag: u8,
        value: &impl Serialize,
    ) -> Result<T> {
        let mut conn = self.take()?;
        let result = conn.request(tag, value);
        match &result {
            Err(e) if e.downcast_ref::<Remote>().is_none() => {}
            _ => self.put(conn),
        }
        result
    }

    /// Add a blob on its own (see [`crate::store::Store::add_blob`]).
    pub fn add_blob(&self, size: u64, content: &mut dyn Read, sha256: bool) -> Result<Added> {
        let mut conn = self.take()?;
        let mut buf = vec![0; CHUNK_SIZE];
        if let Err(e) = send_blob(&mut conn.writer, BLOB, size, content, sha256, &mut buf) {
            let sent = protocol::write_frame(&mut conn.writer, ABORT, &[])
                .and_then(|()| conn.writer.flush());
            if sent.is_ok() {
                self.put(conn);
            }
            return Err(e);
        }
        let result = conn
            .writer
            .flush()
            .context("writing to the daemon")
            .and_then(|()| protocol::read_reply(&mut conn.reader));
        match &result {
            Err(e) if e.downcast_ref::<Remote>().is_none() => {}
            _ => self.put(conn),
        }
        result
    }

    /// Add an object (see [`crate::store::Store::add_object`]).
    pub fn add_object(&self, refs: &[Ref], body: &serde_json::Value) -> Result<Hash> {
        #[derive(Serialize)]
        struct Object<'a> {
            refs: &'a [Ref],
            body: &'a serde_json::Value,
        }
        self.request(OBJECT, &Object { refs, body })
    }

    /// Start a batch of blobs on a connection of its own.
    pub fn batch(&self) -> Result<Batch<'_>> {
        Ok(Batch {
            pool: self,
            conn: Some(self.take()?),
            count: 0,
            buf: vec![0; CHUNK_SIZE],
        })
    }
}

/// Send a blob of `size` bytes from `content` as `tag` ([`BEGIN`] or
/// [`BLOB`]) and [`CHUNK`]s. Fails, before the last chunk is sent, if
/// `content` doesn't yield exactly `size` bytes; then the daemon is still
/// in the blob (or was sent nothing), so an [`ABORT`] drops it.
fn send_blob(
    w: &mut impl Write,
    tag: u8,
    size: u64,
    content: &mut dyn Read,
    sha256: bool,
    buf: &mut [u8],
) -> Result<()> {
    let at_end = |content: &mut dyn Read| -> Result<()> {
        let mut extra = [0u8; 1];
        ensure!(
            content.read(&mut extra)? == 0,
            "a blob of {size} bytes had more"
        );
        Ok(())
    };
    if size == 0 {
        at_end(content)?;
    }
    let mut begin = [0u8; 9];
    begin[..8].copy_from_slice(&size.to_le_bytes());
    begin[8] = if sha256 { SHA256 } else { 0 };
    protocol::write_frame(w, tag, &begin)?;
    let mut left = size;
    while left > 0 {
        let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = match content.read(&mut buf[..want]) {
            Ok(0) => bail!("a blob of {size} bytes ended after {}", size - left),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        left -= n as u64;
        if left == 0 {
            at_end(content)?;
        }
        protocol::write_frame(w, CHUNK, &buf[..n])?;
    }
    Ok(())
}

/// Blobs streamed to the daemon (see [`crate::store::Batch`]).
pub struct Batch<'a> {
    pool: &'a Pool,
    /// `None` once the connection broke.
    conn: Option<Conn>,
    count: u64,
    buf: Vec<u8>,
}

impl Batch<'_> {
    /// Stream a blob of `size` bytes from `content`, which must yield
    /// exactly that many; with `sha256`, indexed by its SHA-256. If it
    /// doesn't, or fails, the batch is dropped (`ABORT`) and later blobs
    /// fail.
    pub fn add_blob(&mut self, size: u64, content: &mut dyn Read, sha256: bool) -> Result<BlobId> {
        let conn = self.conn.as_mut().context("the batch failed earlier")?;
        let sent = send_blob(
            &mut conn.writer,
            BEGIN,
            size,
            content,
            sha256,
            &mut self.buf,
        );
        if let Err(e) = sent {
            self.abort();
            return Err(e);
        }
        let id = BlobId { blob: self.count };
        self.count += 1;
        Ok(id)
    }

    /// Drop the batch on the daemon's side; the connection stays usable
    /// unless writing fails.
    fn abort(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            let sent = protocol::write_frame(&mut conn.writer, ABORT, &[])
                .and_then(|()| conn.writer.flush());
            if sent.is_ok() {
                self.pool.put(conn);
            }
        }
    }

    /// Commit the batch: returns the content of each blob, by its id, and
    /// what was new.
    pub fn commit(mut self) -> Result<(Vec<Content>, Committed)> {
        let mut conn = self.conn.take().context("the batch failed earlier")?;
        let result: Result<CommitReply> = conn.request(COMMIT, &());
        match &result {
            Err(e) if e.downcast_ref::<Remote>().is_none() => {}
            _ => self.pool.put(conn),
        }
        let reply = result?;
        ensure!(
            reply.blobs.len() as u64 == self.count,
            "the daemon committed {} blobs of {}",
            reply.blobs.len(),
            self.count
        );
        Ok((reply.blobs, reply.committed))
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if self.count > 0 {
            self.abort();
        } else if let Some(conn) = self.conn.take() {
            self.pool.put(conn);
        }
    }
}
