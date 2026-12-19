# Shared store

Design for one store shared by the users of a machine (e.g. a
system-wide store on a laptop), so that no file is stored twice. A
daemon owns the store; each user's `skl` is a client of it. The order
of work, and how far it got, is at the end.

## Goals and trust

- One store per machine; the users' images reflink from it.
- Users aren't expected to be malicious, but none can compromise the
  store's integrity: no content that doesn't match its address, no
  removing what others use, no stopping the GC.
- No confidentiality between users: what is in the store is readable by
  all of them. Secrets don't belong in the store (BUGS.md, Store).

## Split

- The daemon (`skl daemon`, a system user of its own, socket-activated,
  no root and no capabilities) is the only writer of the store: blobs,
  objects, root sets, sessions' temporary roots, the GC, migrations and
  the shared download index. It parses no package format and runs no
  workers. Its input is untrusted (clients), checked as the supervisor
  checks a worker's output; it confines itself (Landlock, seccomp)
  after opening the store.
- The client (`skl`, run by a user) does the rest: repos, keyring,
  syncs, downloads, signatures, resolving, importing in its workers,
  images and package code. What it needs to remember (labels, below) is
  in a state directory of its own.
- Single-user mode is the same split in one process: a store the user
  owns, with an in-process implementation of the daemon's interface.
  Both modes go through that interface.

## Content and claims

- Blobs and objects are content: named by their hash, which the daemon
  computes, so any user can add any of them and all can share them.
- Everything that maps a name to content is a claim and belongs to the
  client that made it: the package index (archive hash to manifest),
  the synthetic cache (build spec to overlay), keyrings, repo configs,
  sync records' names and kept downloads. A claim from one user can't
  be trusted by another (an index entry could map the real `bash`
  archive to another manifest), and the synthetic cache can't be checked
  by recomputing it at all, as package code isn't deterministic.
- So these move out of the store into the client's state, and the store
  no longer has frontends' names in its layout. The client's state
  format is the client's.

## Roots

The daemon keeps flat sets of roots; labels are only in the client.

- Root sets are per uid and named: each client state directory gets a
  random id when it is set up, so a user's state directories (e.g. test
  stores) don't replace each other's roots. Processes sharing a state
  directory coordinate by a lock of the client's.
- The client's labels are the truth; roots are derived from them. A root
  is added before its label is written, so a crash leaves only extra
  roots (garbage kept), never a label without a root. The client adds
  single roots as it goes; removing one would need to know that no other
  label names the same id (a package in two repos' indexes is one
  object), so roots of removed labels go when the client (before a GC)
  replaces its whole set with the one its labels give.
- A root must name content that exists. A root only keeps content, so a
  user's roots can cost disk space but not change or remove what others
  use.
- The daemon records when each set was last changed; an admin command
  lists sets (by uid, id, time and size) and drops them, for deleted
  state directories and deleted users, which the daemon can't detect.
- Rejected: named refs kept by the daemon (Git-like, `users/<uid>/…`).
  They are atomic and in one place, and the daemon could rewrite them
  in a hash migration, but state that isn't an id (repo configs) would
  have to become objects or opaque files in the store, every lookup
  (the package index) would go through the daemon or need per-user
  readable directories (ACLs, as the daemon owns the files), and the
  store would keep a hierarchy of the clients' names.
- Not chosen for now: the client keeping its labels as objects under one
  root per state directory, swapped atomically. One source of truth and
  hash migrations for free, but each label change rewrites an object
  (large indexes would need a tree) and it amounts to refs again.
  Revisit if keeping labels and roots in step or migrating hashes
  hurts.

## Writing

- A connection is a session. Uploads use the import worker's protocol:
  blobs streamed (`BEGIN`, `CHUNK`s) and referred to by their position
  in the stream (`BlobId`); committing a batch of them answers with
  their hashes, which resolve the positions. Objects are then sent as a
  list of references (hashes) and a body; the daemon checks that each
  reference exists (below), encodes the object canonically
  (`object::encode`) and returns its id. Clients never send hashes the
  daemon takes on trust (a reference is only checked to exist, which is
  all it claims), and can't write a non-canonical object.
- The daemon checks that every reference of an object exists: a
  reachable object that is missing stops the GC (Garbage collection in
  DECISIONS.md), which would stop it for everyone.
- Everything a session adds or is told is present is a temporary root
  until the session ends, so a client can upload, then add the root,
  then write the label, with a GC in between.
- Replies come only for what the client waits on (objects, roots, pins);
  blobs get none, so neither side writes while the other is blocked
  writing. Parallel import jobs use a connection each.
- Downloads: on request, the daemon computes SHA-256 along with BLAKE3
  and keeps a shared index from SHA-256 to blob. A client finds an Arch
  archive there by the database's `%SHA256SUM%` and verifies its
  signature with its own keyring, as builds do with kept downloads now,
  so a user doesn't download what another already has. Index entries
  are weak: the GC drops those whose blob isn't otherwise reachable, so
  a client that keeps downloads roots them.

## Reading and installing

- Clients read blobs and objects directly: their directories are mode
  0711 and the files 0444, so a hash is enough to open one, but nobody
  can list them. The daemon passes the store's directory fd in the
  handshake, so clients need no path. Reading an object checks its
  hash, as now.
- Before installing, the client pins the packages' ids in its session;
  the GC protects their closure. A blob already open stays readable if
  it is removed.
- The install worker reflinks into the user's image as now; `FICLONE`
  works across subvolumes and owners. The image must be on the store's
  filesystem (with a btrfs root, `/home` as one of its subvolumes); the
  client checks this before building.
- `skl run` takes its snapshot in the store's `tmp/`, which a client
  can't write; it moves to a temporary directory of the user's, on the
  store's filesystem (part of the client's configuration), so the user
  can mount it as they need (e.g. `nosuid,nodev`, as the snapshot holds
  an image's setuid files). btrfs's own options, such as
  `user_subvol_rm_allowed` (Changes by package code in DECISIONS.md),
  apply to the whole filesystem whatever the mount. The client removes
  leftovers there, as the GC does in `tmp/` now.

## Garbage collection

- Roots are all root sets and all sessions' temporary roots. The GC runs
  in the daemon while sessions go on: pins made while it marks are
  added to the mark before the sweep. This replaces the store's `flock`
  (Garbage collection in DECISIONS.md), whose reason, that an add
  finding a blob present leaves no trace, no longer holds when every
  add goes through the daemon; a client holding the lock could also
  keep everyone's GC from running.
- Any user may start a GC (it removes only what nobody roots); a timer
  can too. Migrations still need the store to themselves: no sessions.

## Stability

A daemon and its clients can be different builds: a package upgrade
replaces the binary while the daemon and clients run, and a user's own
build (e.g. a development build) uses the system's daemon. So these get
stable formats, versioned with migrations as the store format is now
(Store in DECISIONS.md):

- The store as clients read it: the paths and modes of `blobs/` and
  `objects/` and the object envelope (header, canonical JSON, `#`
  references). Bodies' schemas aren't part of it: a manifest belongs to
  the frontend that writes it, and a change gives new ids, not broken
  reads of old ones.
- The daemon's own files: root sets, the download index, the store
  manifest. A new daemon migrates them when no session is open.
- The wire protocol. The handshake has the range of versions each side
  speaks; the highest common one is used, and without one the client
  fails with both ranges. The daemon keeps speaking the previous version
  for at least a release. Messages are length-prefixed and typed, an
  unknown type is an error, and blob chunks are raw. Changes on a
  branch use a development version, as `src/store/dev-version` does for
  the store, so a development build speaks it only to a daemon of the
  same build (on a test store) and the latest stable version to the
  system's daemon.

What stays free to change: worker protocols (the same binary at both
ends), and the client's state between its stable versions. Client state
is versioned as the store is now; a development build whose state
version is a development one uses a state directory of its own, which
gets its own root set.

A change of hash function is a new store format version; the daemon
would keep the map from old to new ids for clients to remap their
labels when they migrate their state. Open until needed.

## Deployment

- The store in `/var/lib/skl`, owned by the daemon's user, on the same
  btrfs filesystem as the images.
- A systemd socket unit for `/run/skl/socket` (any local user may
  connect) and a service with systemd's hardening on top of skl's own;
  it exits when idle. A client's uid comes from `SO_PEERCRED` on each
  connection.

## Order of work

1. Split the store in process: content (blobs, objects, roots) and the
   client's state (labels), each with its own format version; root sets
   and temporary roots replace the `flock`. Done (Store and Garbage
   collection in DECISIONS.md): `store::server::Server` is the daemon's
   side, used in-process for a local store, which still holds the
   `flock` against other processes, whose sessions it can't see.
2. The daemon, its protocol and the systemd units; the client's choice
   between a local store and the daemon. Done (Daemon in DECISIONS.md).
3. The shared download index. Done (Downloads in DECISIONS.md): kept
   downloads are blobs, labeled in the client's state.
4. Make the store format, the daemon's files and the protocol stable
   (version 1 of each).

## Open

- Disk space: a user can fill the shared disk, and with deduplication it
  isn't clear whom a blob counts against. A first limit: the daemon
  refuses uploads below some free space.
- Other limits on what a user can make the daemon do: connections (each
  a thread), memory (a message can be as large as an object, 1 GiB).
- The directory for `skl run`'s snapshots is the state's `tmp/`, not one
  configured apart, so it can't be mounted `nosuid,nodev` on its own.
- Shared trusted imports: the daemon running the import worker (archive
  bytes in, manifest out, deterministic and sandboxed) would make the
  index from archive hash to manifest trustworthy for all users, saving
  each user's import time. Signatures would stay with the client.
- Labels maintained by an admin that users can choose to trust (repos,
  syncs, a keyring), like `/etc/pacman.conf`.
- Rejected: a store directory writable by a group, without a daemon. A
  member could replace a blob with other content under its name or
  remove others' roots; readers would have to hash every blob on use.
