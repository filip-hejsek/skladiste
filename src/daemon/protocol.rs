//! The daemon's wire protocol, spoken over a Unix stream socket.
//!
//! A daemon and its clients can be different builds, so the protocol is
//! versioned, as the store's format is (see [`crate::format`]): stable
//! versions are numbers, and a development build speaks a development
//! version (`src/daemon/dev-version`) only with a daemon of the same one.
//! The handshake has the versions each side speaks; the highest common one
//! is used, and without one the client fails with both. The handshake's
//! own messages ([`HELLO`], [`WELCOME`], [`ERROR`]) must keep their
//! meaning in every version.
//!
//! Messages are frames: a tag byte, a little-endian `u32` length and the
//! payload, as between workers and the supervisor. An unknown tag is an
//! error, after which the daemon closes the connection.
//!
//! The client starts with [`HELLO`] ([`Hello`] as JSON); the daemon
//! answers [`WELCOME`] ([`Welcome`]), with the store's directory attached
//! (`SCM_RIGHTS`), or [`ERROR`]. Then the client sends requests:
//!
//! - [`BEGIN`] with a blob's size (`u64`) and flags (a byte; [`SHA256`]
//!   indexes the blob by its SHA-256), then [`CHUNK`]s of its raw
//!   content, exactly that many bytes: a blob of the current batch, which
//!   gets no answer. [`ABORT`], in a blob or between blobs, drops the
//!   batch, also without an answer.
//! - [`COMMIT`]: commit the batch; answered with [`Committed`].
//! - [`BLOB`] with a size and flags as [`BEGIN`], then [`CHUNK`]s: a blob
//!   on its own, synced by itself rather than with a batch's `syncfs`
//!   (which waits for every user's writes); answered with
//!   [`Added`](crate::store::Added), unless an [`ABORT`] in it drops it.
//! - [`OBJECT`] ([`NewObject`]): answered with the object's id.
//! - [`PIN`], [`ADD_ROOTS`] (a list of [`Ref`]):
//!   answered with `null`.
//! - [`GC`] ([`gc::Options`](crate::store::gc::Options)): answered with
//!   a [`gc::Report`](crate::store::gc::Report).
//! - [`FIND_SHA256`] (a SHA-256 in hex): answered with the blob that has
//!   it, if one was added with [`SHA256`], pinned.
//! - [`ROOT_SETS`] and [`DROP_ROOT_SET`] ([`SetName`]), for the daemon's
//!   own user and root only: answered with the root sets and whether the
//!   set was there.
//!
//! Every answer is [`REPLY`] (JSON) or [`ERROR`] (a message). Answers come
//! only for what the client waits on, so neither side writes while the
//! other is blocked writing; an error in a batch's blob is answered at its
//! [`COMMIT`].

use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::format::FormatVersion;
use crate::manifest::Content;
use crate::object::Ref;
use crate::store::Committed;

pub const HELLO: u8 = 0x10;
pub const WELCOME: u8 = 0x11;
pub const REPLY: u8 = 0x12;
pub const ERROR: u8 = 0x13;
pub const BEGIN: u8 = 0x20;
pub const CHUNK: u8 = 0x21;
pub const ABORT: u8 = 0x22;
pub const COMMIT: u8 = 0x23;
pub const OBJECT: u8 = 0x24;
pub const PIN: u8 = 0x25;
pub const ADD_ROOTS: u8 = 0x26;
pub const GC: u8 = 0x27;
pub const ROOT_SETS: u8 = 0x28;
pub const DROP_ROOT_SET: u8 = 0x29;
pub const FIND_SHA256: u8 = 0x2a;
pub const BLOB: u8 = 0x2b;

/// The flag of [`BEGIN`] that indexes a blob by its SHA-256.
pub const SHA256: u8 = 1;

/// Largest message other than a chunk: an object of the largest size the
/// store accepts, as JSON, with room to spare.
pub(crate) const MAX_MESSAGE: usize = (crate::store::server::MAX_OBJECT as usize) + (1 << 20);
/// Largest chunk accepted.
pub(crate) const MAX_CHUNK: usize = 1 << 20;
/// Chunk size the client sends.
pub(crate) const CHUNK_SIZE: usize = 64 << 10;
/// Largest error message accepted.
pub(crate) const MAX_ERROR: usize = 64 << 10;

/// The oldest and newest stable protocol versions this build speaks, if
/// any. A daemon keeps speaking the version before the newest for at
/// least a release.
const STABLE: Option<(u64, u64)> = None;
/// This build's development version, if it has one.
const DEV: Option<&str> = Some(include_str!("dev-version").trim_ascii());

/// The protocol versions one side speaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Versions {
    /// The range of stable versions, oldest and newest.
    pub stable: Option<(u64, u64)>,
    /// A development version.
    pub dev: Option<String>,
}

impl Versions {
    /// The versions this build speaks.
    pub fn ours() -> Versions {
        Versions {
            stable: STABLE,
            dev: DEV.map(str::to_owned),
        }
    }

    /// The version both `self` and `other` speak: the development version
    /// if they have the same, else the newest common stable one.
    pub fn common(&self, other: &Versions) -> Option<FormatVersion> {
        if let (Some(a), Some(b)) = (&self.dev, &other.dev)
            && a == b
        {
            return Some(FormatVersion::Dev(a.clone()));
        }
        let ((a_lo, a_hi), (b_lo, b_hi)) = (self.stable?, other.stable?);
        let hi = a_hi.min(b_hi);
        (hi >= a_lo.max(b_lo)).then_some(FormatVersion::Stable(hi))
    }
}

impl std::fmt::Display for Versions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.stable, &self.dev) {
            (Some((lo, hi)), Some(dev)) => write!(f, "{lo} to {hi} and {dev:?}"),
            (Some((lo, hi)), None) => write!(f, "{lo} to {hi}"),
            (None, Some(dev)) => write!(f, "{dev:?}"),
            (None, None) => write!(f, "none"),
        }
    }
}

/// The client's first message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub versions: Versions,
    /// The id of the client's root set, if it has one (its state's id).
    pub set: Option<String>,
}

/// The daemon's answer to [`Hello`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Welcome {
    /// The protocol version the connection uses.
    pub version: FormatVersion,
    /// The store's id.
    pub store: String,
}

/// An object to add: its references and its body, whose references are
/// indexes into them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewObject {
    pub refs: Vec<Ref>,
    pub body: serde_json::Value,
}

/// What [`COMMIT`] answers: the content of each blob of the batch, in
/// order, and what was new.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitReply {
    pub blobs: Vec<Content>,
    pub committed: Committed,
}

/// A root set, for [`DROP_ROOT_SET`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetName {
    pub uid: u32,
    pub id: String,
}

pub(crate) use crate::worker::{read_header, write_frame};

/// Read a payload of `len` bytes, at most `max`, growing the buffer as the
/// data comes rather than trusting the length.
pub(crate) fn read_payload(r: impl Read, len: usize, max: usize) -> Result<Vec<u8>> {
    ensure!(len <= max, "a message of {len} bytes (limit {max})");
    let mut payload = Vec::with_capacity(len.min(1 << 16));
    r.take(len as u64).read_to_end(&mut payload)?;
    if payload.len() < len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    Ok(payload)
}

/// Write a frame with `value` as JSON.
pub(crate) fn write_json(w: &mut impl Write, tag: u8, value: &impl Serialize) -> Result<()> {
    write_frame(w, tag, &serde_json::to_vec(value)?)?;
    Ok(())
}

/// An error that the other side sent, with control characters escaped.
#[derive(Debug)]
pub struct Remote(pub String);

impl std::fmt::Display for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Remote {}

/// Read an answer: the [`REPLY`]'s JSON, or the [`ERROR`]'s message as
/// a [`Remote`] error.
pub(crate) fn read_reply<T: serde::de::DeserializeOwned>(r: &mut impl Read) -> Result<T> {
    let (tag, len) = read_header(&mut *r).context("reading the daemon's answer")?;
    match tag {
        REPLY => {
            let data = read_payload(&mut *r, len, MAX_MESSAGE)?;
            serde_json::from_slice(&data).context("parsing the daemon's answer")
        }
        ERROR => Err(read_error(r, len)),
        _ => bail!("unexpected message {tag:#x} from the daemon"),
    }
}

/// Read an error message of `len` bytes.
pub(crate) fn read_error(r: &mut impl Read, len: usize) -> anyhow::Error {
    match read_payload(r, len, MAX_ERROR) {
        Ok(msg) => Remote(crate::worker::sanitize(
            &String::from_utf8_lossy(&msg),
            false,
        ))
        .into(),
        Err(e) => e.context("reading an error message from the daemon"),
    }
}

/// Send `data` on the socket `sock` with the fd `fd` attached.
pub(crate) fn send_with_fd(sock: BorrowedFd, data: &[u8], fd: BorrowedFd) -> Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    let fds = [fd];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&fds)),
        "no room for an fd"
    );
    let mut sent = sendmsg(
        sock,
        &[IoSlice::new(data)],
        &mut control,
        SendFlags::NOSIGNAL,
    )
    .context("sending to the client")?;
    // The fd went with the first bytes; the rest may need more calls.
    while sent < data.len() {
        let n = rustix::net::send(sock, &data[sent..], SendFlags::NOSIGNAL)
            .context("sending to the client")?;
        sent += n;
    }
    Ok(())
}

/// Read exactly `buf.len()` bytes from the socket `sock`, and the fd
/// attached to them, if any.
pub(crate) fn recv_with_fd(sock: BorrowedFd, buf: &mut [u8]) -> Result<Option<OwnedFd>> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        sock,
        &mut [IoSliceMut::new(buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .context("reading from the daemon")?;
    let mut fds = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = message {
            fds.extend(received);
        }
    }
    ensure!(
        !msg.flags.contains(rustix::net::ReturnFlags::CTRUNC) && fds.len() <= 1,
        "the daemon sent more than one fd"
    );
    let mut read = msg.bytes;
    while read < buf.len() {
        ensure!(
            read > 0 || buf.is_empty(),
            "the daemon closed the connection"
        );
        let n =
            rustix::io::read(sock.as_fd(), &mut buf[read..]).context("reading from the daemon")?;
        ensure!(n > 0, "the daemon closed the connection");
        read += n;
    }
    Ok(fds.pop())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_dev_version_is_well_formed() {
        let Some(dev) = DEV else { return };
        let hex = dev.strip_prefix("dev-").unwrap();
        assert!(hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn versions() {
        let v = |stable: Option<(u64, u64)>, dev: Option<&str>| Versions {
            stable,
            dev: dev.map(str::to_owned),
        };
        let a = v(Some((1, 3)), Some("dev-a"));
        assert_eq!(
            a.common(&v(None, Some("dev-a"))),
            Some(FormatVersion::Dev("dev-a".into()))
        );
        assert_eq!(
            a.common(&v(Some((2, 5)), Some("dev-b"))),
            Some(FormatVersion::Stable(3))
        );
        assert_eq!(
            a.common(&v(Some((3, 3)), None)),
            Some(FormatVersion::Stable(3))
        );
        assert_eq!(a.common(&v(Some((4, 5)), None)), None);
        assert_eq!(a.common(&v(None, Some("dev-b"))), None);
        assert_eq!(v(None, None).common(&a), None);
        assert_eq!(a.to_string(), "1 to 3 and \"dev-a\"");
        // The handshake's JSON.
        let hello = serde_json::to_string(&Hello {
            versions: v(Some((1, 2)), None),
            set: None,
        })
        .unwrap();
        assert_eq!(
            hello,
            r#"{"versions":{"stable":[1,2],"dev":null},"set":null}"#
        );
    }
}
