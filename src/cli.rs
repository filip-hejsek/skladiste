//! The CLI: global options and core commands, and helpers shared by
//! commands. Commands of a frontend are in submodules (e.g. [`arch`]).

use std::ffi::OsString;
use std::fs::File;
use std::num::NonZeroUsize;
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Parser, Subcommand};

use skladiste::btrfs;
use skladiste::diff::Change;
use skladiste::download::Parallel;
use skladiste::http::RootCerts;
use skladiste::jobs::default_jobs;
use skladiste::state::{GcOptions, NotAState, State};
use skladiste::store::server::Server;
use skladiste::store::{InUse, NotAStore, Store, VersionProblem, WrongVersion};
use skladiste::worker::Workers;

pub(crate) mod arch;
pub(crate) mod image;

#[derive(Parser)]
#[command(name = "skl", about = "Content-addressed package manager on btrfs")]
pub(crate) struct Cli {
    /// Store directory of a local store, which this user owns (must be on
    /// the same btrfs filesystem as images).
    #[arg(long, env = "SKL_STORE")]
    store: Option<PathBuf>,

    /// State directory: the repos, package indexes, keyrings and downloads
    /// of this client of the store [default: state/ in the store
    /// directory]. Must be on the store's filesystem for `skl run` and
    /// builds that run package code.
    #[arg(long, env = "SKL_STATE", value_name = "DIR")]
    state: Option<PathBuf>,

    /// PEM file of root certificates to check HTTPS servers against,
    /// instead of the Mozilla roots built into skl (e.g. a CA bundle such
    /// as /etc/ssl/certs/ca-certificates.crt).
    #[arg(long, env = "SKL_CA_CERTS", value_name = "FILE")]
    ca_certs: Option<PathBuf>,

    /// Number of packages to import (or repo databases to read) at once
    /// [default: number of CPUs].
    #[arg(short, long, global = true)]
    jobs: Option<NonZeroUsize>,

    /// Number of downloads at once, each over a connection of its own
    /// [default: 5].
    #[arg(long, global = true, value_name = "N")]
    parallel_downloads: Option<NonZeroUsize>,

    /// Number of a repo's mirrors that its files are spread over: the first
    /// ones of its servers that work [default: --parallel-downloads].
    #[arg(long, global = true, value_name = "N")]
    mirrors_at_once: Option<NonZeroUsize>,

    /// Number of connections to one server at once [default:
    /// --parallel-downloads].
    #[arg(long, global = true, value_name = "N")]
    connections_per_server: Option<NonZeroUsize>,

    /// Run workers without new namespaces and bubblewrap (INSECURE).
    #[cfg(feature = "insecure")]
    #[arg(long)]
    insecure_no_namespaces: bool,

    /// Run workers without Landlock (INSECURE).
    #[cfg(feature = "insecure")]
    #[arg(long)]
    insecure_no_landlock: bool,

    /// Run workers without seccomp filters (INSECURE).
    #[cfg(feature = "insecure")]
    #[arg(long)]
    insecure_no_seccomp: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Set up a store in the directory given with --store (or SKL_STORE),
    /// and the state directory, creating the directories if needed. Other
    /// commands need them set up this way. In an existing store or state
    /// directory, it creates the parts of the layout that are missing.
    Init,
    /// Migrate the store and the state directory to the format versions
    /// this skl uses.
    ///
    /// Fails if another skl process uses them. A development build of skl
    /// uses development versions of the formats: migrating to them needs
    /// --dev, and afterwards only builds of those versions can open them.
    /// Snapshot them first to keep a copy.
    Migrate {
        /// Allow migrating to a development version.
        #[arg(long)]
        dev: bool,
    },
    /// Remove file contents and records that nothing refers to.
    ///
    /// Keeps what the package indexes, the cache of package code's results,
    /// the repos' sync records and the keyrings of every state directory
    /// of the store refer to; everything else in the store is removed,
    /// including what `skl run` added (images aren't recorded yet). Images
    /// are unaffected: they hold their own copies. Needs the store and the
    /// state directory to itself: fails if another skl process uses them,
    /// and other commands wait until it's done.
    Gc {
        /// Keep only the latest N syncs of each repo, removing older
        /// repo databases.
        #[arg(long, value_name = "N")]
        keep_syncs: Option<NonZeroUsize>,
        /// Only print what would be removed.
        #[arg(short = 'n', long)]
        dry_run: bool,
    },
    /// Arch Linux packages: repos, importing, and building images.
    Arch(arch::ArchArgs),
    /// Images built from image specs.
    Image(image::ImageArgs),
    /// Manage repos of all package formats.
    Repo {
        #[command(subcommand)]
        command: RepoCommand,
    },
    /// Run a program in an image, as root, sandboxed with bubblewrap.
    ///
    /// The program sees only the image, read-write, with a read-only /proc
    /// (parts that show host-wide information hidden),
    /// basic devices in /dev, and empty tmpfs on /tmp and /run. It has no
    /// network and can't see host processes. When skl runs as root, the
    /// program keeps only the capabilities to change files' owners and
    /// permissions; otherwise it runs in a new user namespace that maps
    /// skl's uid and gid to root, and changing owners to other ids fails.
    /// The environment holds only PATH and PWD.
    ///
    /// Afterwards, prints what the program changed in the image (A added,
    /// M modified, D removed), found by comparing it with a snapshot taken
    /// before, and adds new file contents to the store. Changes to the
    /// image's root directory itself aren't shown. skl exits with the
    /// program's exit code.
    Run {
        /// The image: a subvolume made by `skl arch build`, on the same btrfs
        /// filesystem as the store.
        image: PathBuf,
        /// Program to run, searched in the image's PATH unless it contains
        /// a slash.
        program: OsString,
        /// Arguments of the program.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Subcommand)]
enum RepoCommand {
    /// List repos by id (`@FORMAT/NAME`) with the time of their latest sync.
    List,
}

/// Run the command that `cli` gives.
pub(crate) fn run(cli: Cli) -> Result<ExitCode> {
    let mut workers = Workers::new("/proc/self/exe");
    #[cfg(feature = "insecure")]
    {
        if cli.insecure_no_namespaces {
            workers.disable_namespaces();
        }
        if cli.insecure_no_landlock {
            workers.disable_landlock();
        }
        if cli.insecure_no_seccomp {
            workers.disable_seccomp();
        }
    }
    if let Some(path) = &cli.ca_certs {
        let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let roots = RootCerts::from_pem(&pem)
            .with_context(|| format!("loading root certificates from {}", path.display()))?;
        workers.set_root_certs(roots);
    }
    let mut downloads = cli
        .parallel_downloads
        .map_or_else(Parallel::default, Parallel::new);
    if let Some(n) = cli.mirrors_at_once {
        downloads.mirrors = n;
    }
    if let Some(n) = cli.connections_per_server {
        downloads.per_origin = n;
    }
    workers.set_downloads(downloads);
    let store_path = cli
        .store
        .as_deref()
        .context("no store given (--store or SKL_STORE)")?;
    let state_path = match &cli.state {
        Some(path) => path.clone(),
        None => store_path.join("state"),
    };
    let jobs = cli.jobs.unwrap_or_else(default_jobs);
    let client = || Client::open(store_path, &state_path, false);
    match cli.command {
        Command::Init => {
            let server = Server::init_path(store_path).map_err(migrate_hint)?;
            State::init_path(&state_path, server.id()).map_err(migrate_hint)?;
        }
        Command::Migrate { dev } => {
            let store = Server::migrate_path(store_path, dev).map_err(migrate_hint)?;
            report_migrated("the store", &store);
            let state = State::migrate_path(&state_path, dev).map_err(migrate_hint)?;
            report_migrated("the state directory", &state);
        }
        Command::Gc {
            keep_syncs,
            dry_run,
        } => {
            let client = Client::open(store_path, &state_path, true).map_err(|e| {
                match e.downcast_ref::<InUse>() {
                    Some(_) => anyhow!("{e:#}; try again when it's done"),
                    None => e,
                }
            })?;
            let options = GcOptions {
                keep_syncs,
                dry_run,
            };
            let report = client.state.gc(&client.store, &options)?;
            let verb = if dry_run { "would remove" } else { "removed" };
            let store = report.store;
            let (objects, blobs) = (store.objects, store.blobs);
            println!(
                "{verb} {} sync records, {} objects ({:.1} MiB), {} blobs ({:.1} MiB) and {} \
                 leftovers in tmp/; kept {} objects and {} blobs",
                report.syncs,
                objects.removed,
                mib(objects.removed_bytes),
                blobs.removed,
                mib(blobs.removed_bytes),
                report.tmp + store.tmp,
                objects.kept,
                blobs.kept,
            );
        }
        Command::Arch(args) => arch::run(args, &workers, &client()?, jobs)?,
        Command::Image(args) => image::run(args, &workers, &client()?, jobs)?,
        Command::Repo {
            command: RepoCommand::List,
        } => {
            let Client { store, state } = client()?;
            for id in state.repos()? {
                let synced = match state.latest_sync(&store, &id)? {
                    Some(record) => record.fetched,
                    None => "never synced".to_owned(),
                };
                println!("{id}\t{synced}");
            }
        }
        Command::Run {
            image,
            program,
            args,
        } => return run_in_image(&workers, &client()?, &image, &program, &args),
    }
    Ok(ExitCode::SUCCESS)
}

/// The store and this client's state.
pub(crate) struct Client {
    pub(crate) store: Store,
    pub(crate) state: State,
}

impl Client {
    /// Open the state at `state_path` and the local store at `store_path`
    /// that it belongs to, both exclusively if `exclusive`.
    fn open(store_path: &Path, state_path: &Path, exclusive: bool) -> Result<Client> {
        let state = State::open_path(state_path, exclusive).map_err(state_error)?;
        let store = Store::open_local(store_path, &state.owner(), exclusive)
            .map_err(|e| store_error(store_path, e))?;
        state.check_store(&store)?;
        Ok(Client { store, state })
    }
}

fn report_migrated(what: &str, migrated: &skladiste::store::Migrated) {
    if migrated.from == migrated.to {
        println!("{what} already has format version {}", migrated.to);
    } else {
        println!(
            "migrated {what} from format version {} to {}",
            migrated.from, migrated.to
        );
    }
}

/// The error `e` of opening the store at `path`, with hints.
fn store_error(path: &Path, e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<NotAStore>() {
        Some(not) if not.can_init() => {
            anyhow!("{} is {not}; set one up with `skl init`", path.display())
        }
        Some(not) => anyhow!("{} is {not}", path.display()),
        None => migrate_hint(e),
    }
}

/// The error `e` of opening the state directory, with hints.
fn state_error(e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<NotAState>() {
        Some(NotAState::NoManifest) => e,
        Some(_) => anyhow!("{e:#}; set it up with `skl init`"),
        None => migrate_hint(e),
    }
}

/// Suggest `skl migrate` for a store that needs it.
fn migrate_hint(e: anyhow::Error) -> anyhow::Error {
    let hint = match e.downcast_ref::<WrongVersion>().map(|w| w.problem) {
        Some(VersionProblem::NeedsMigration { to_dev: false }) => "run `skl migrate`",
        Some(VersionProblem::NeedsMigration { to_dev: true }) => {
            "to migrate it, snapshot it if you want to keep a copy, then run `skl migrate --dev`"
        }
        _ => return e,
    };
    anyhow!("{e:#}; {hint}")
}

/// `skl run`: run the program, then print what it changed.
fn run_in_image(
    workers: &Workers,
    client: &Client,
    image: &Path,
    program: &OsString,
    args: &[OsString],
) -> Result<ExitCode> {
    let dir = File::open(image).with_context(|| format!("opening {}", image.display()))?;
    ensure!(
        dir.metadata()?.is_dir(),
        "{} is not a directory",
        image.display()
    );
    let captured = skladiste::run::run_captured(
        workers,
        &client.store,
        &client.state,
        dir.as_fd(),
        program,
        args,
        &Default::default(),
    )?;
    let (mut added, mut modified, mut removed) = (0, 0, 0);
    for change in &captured.changes {
        let letter = match change {
            Change::Added(_) => {
                added += 1;
                'A'
            }
            Change::Modified(_) => {
                modified += 1;
                'M'
            }
            Change::Removed(_) => {
                removed += 1;
                'D'
            }
        };
        // Paths come from the image: escape control characters.
        eprintln!("{letter} /{}", change.path().escape_debug());
    }
    let stats = &captured.stats;
    eprintln!(
        "{added} added, {modified} modified, {removed} removed; {} new blobs ({:.1} MiB)",
        stats.new_blobs,
        mib(stats.new_bytes)
    );
    if captured.snapshot_removal == btrfs::Removal::EntryByEntry {
        eprintln!("{}", snapshot_hint());
    }
    let status = captured.status;
    let code = status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1);
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

/// What to say when the snapshot for finding changes had to be removed
/// entry by entry.
pub(crate) fn snapshot_hint() -> String {
    format!(
        "hint: without root, skl had to remove the snapshot it took entry by entry, which is \
         slow for large images; mounting the filesystem with {0} (e.g. `mount -o \
         remount,{0} MOUNTPOINT`) lets it remove the snapshot at once. Note that the option \
         lets any user remove a subvolume whose root directory they can write to, with all \
         its contents.",
        btrfs::USER_RM_OPTION
    )
}

pub(crate) fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}
