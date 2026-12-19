//! `skl daemon`, which runs the daemon of a shared store and sets up its
//! store, and `skl roots`, which manages a store's root sets.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use clap::{Args, Subcommand};

use skladiste::daemon::{self, Options};
use skladiste::store::server::Server;

use super::{Place, migrate_hint, report_migrated};

#[derive(Args)]
pub(crate) struct DaemonArgs {
    #[command(subcommand)]
    command: DaemonCommand,
}

#[derive(Subcommand)]
enum DaemonCommand {
    /// Serve the store given with --store (or SKL_STORE) to the machine's
    /// users.
    ///
    /// Run it as a user of its own, which owns the store (not root). It
    /// listens on the socket systemd passes (socket activation), or else
    /// on --listen. Once it has opened the store and the socket, it
    /// confines itself with Landlock and seccomp.
    Serve {
        /// The socket to listen on, unless systemd passes one.
        #[arg(long, value_name = "PATH", default_value = daemon::SOCKET)]
        listen: PathBuf,
        /// Exit after this many seconds without clients (socket activation
        /// starts it again) [default: run until stopped].
        #[arg(long, value_name = "SECONDS")]
        idle_timeout: Option<u64>,
    },
    /// Set up the store given with --store (or SKL_STORE) for a daemon,
    /// creating the directory if needed.
    Init,
    /// Migrate the store given with --store (or SKL_STORE) to the format
    /// version this skl uses. The daemon must not be running.
    Migrate {
        /// Allow migrating to a development version.
        #[arg(long)]
        dev: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum RootsCommand {
    /// List the root sets by user and id, with the time each was last
    /// changed and its number of roots. Through a daemon, only for its own
    /// user and root.
    List,
    /// Remove a root set, e.g. of a state directory or a user that is gone,
    /// so that the GC can remove what only it kept.
    Drop {
        /// The user's id.
        uid: u32,
        /// The set's id (a state directory's id).
        id: String,
    },
}

/// Run `skl daemon`, whose store is at `store`. `insecure` turns off
/// Landlock and seccomp (only builds with the `insecure` feature).
pub(crate) fn run(
    args: DaemonArgs,
    store: Option<&Path>,
    _daemon: Option<&Path>,
    insecure: (bool, bool),
) -> Result<std::process::ExitCode> {
    let path = store.context("no store given (--store or SKL_STORE)")?;
    match args.command {
        DaemonCommand::Serve {
            listen,
            idle_timeout,
        } => {
            let server = Server::open_path(path, true).map_err(migrate_hint)?;
            let listener = daemon::listener(&listen)?;
            #[allow(unused_mut)]
            let mut options = Options::new(idle_timeout.map(Duration::from_secs));
            #[cfg(feature = "insecure")]
            {
                if insecure.0 {
                    options.disable_landlock();
                }
                if insecure.1 {
                    options.disable_seccomp();
                }
            }
            #[cfg(not(feature = "insecure"))]
            let _ = insecure;
            daemon::serve(Arc::new(server), listener, &options)?;
        }
        DaemonCommand::Init => {
            Server::init_path(path).map_err(migrate_hint)?;
        }
        DaemonCommand::Migrate { dev } => {
            let migrated = Server::migrate_path(path, dev).map_err(migrate_hint)?;
            report_migrated("the store", &migrated);
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// Run `skl roots`.
pub(crate) fn roots(command: RootsCommand, place: &Place) -> Result<()> {
    let store = place.connect(&Default::default())?;
    match command {
        RootsCommand::List => {
            for set in store.root_sets()? {
                let changed = set
                    .changed
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let changed = skladiste::repo::timestamp(
                    SystemTime::UNIX_EPOCH + Duration::from_secs(changed),
                );
                println!("{}\t{}\t{changed}\t{}", set.uid, set.id, set.roots);
            }
        }
        RootsCommand::Drop { uid, id } => {
            if !store.drop_root_set(uid, &id)? {
                anyhow::bail!("there is no root set {id} of uid {uid}");
            }
        }
    }
    Ok(())
}
