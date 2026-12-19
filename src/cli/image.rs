//! `skl image`: commands for images built from image specs.

use std::fs::File;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand};
use rustix::fs::{Mode, OFlags};

use skladiste::arch::{self, scripts};
use skladiste::image::{self, Outcome, RunStep, Spec, Step};
use skladiste::worker::Workers;

use super::arch::{Get, get_packages, open_output, report_built};
use super::{Client, mib};

#[derive(Args)]
pub(crate) struct ImageArgs {
    #[command(subcommand)]
    command: ImageCommand,
}

#[derive(Subcommand)]
enum ImageCommand {
    /// Create a new image subvolume from an image spec.
    ///
    /// The spec is a TOML file. `[arch]` has `repos` (as `skl arch build
    /// --repo` takes them) and `packages`, installed with their
    /// dependencies. Each `[[files]]` entry has `dest` (a path in the
    /// image), `from` (a file, relative to the spec's directory), and
    /// optionally `mode`, `owner` and `group` (numeric, default 0); a file
    /// without `mode` must have mode 0644 or 0755. The files become one
    /// package, installed with the others; their parent directories are
    /// owned by root, with mode 0755. `run` is a shell command, run with
    /// /bin/sh from the image after the packages' install scripts and
    /// hooks, as `skl run` runs programs. As in any TOML file, `run` must
    /// come before the tables, or it belongs to the table above it.
    ///
    /// What package code and `run` change is kept in the store and
    /// installed instead of running them again when the same packages
    /// (and command) are built again, unless --rerun.
    ///
    /// The spec format is temporary: it will be replaced by a different
    /// one, without compatibility.
    Build {
        /// The image spec.
        spec: PathBuf,
        /// Path of the new subvolume (must not exist).
        #[arg(short, long)]
        output: PathBuf,
        /// Download the databases of the repos first, as `skl arch sync`
        /// does.
        #[arg(long)]
        sync: bool,
        /// Download packages that aren't in the store yet.
        #[arg(long)]
        fetch: bool,
        /// Run the packages' install scripts and hooks, and the spec's
        /// `run`, even if an earlier build ran them.
        #[arg(long)]
        rerun: bool,
    },
}

/// Run `skl image`.
pub(crate) fn run(
    args: ImageArgs,
    workers: &Workers,
    client: &Client,
    jobs: NonZeroUsize,
) -> Result<()> {
    let Client { store, state } = client;
    match args.command {
        ImageCommand::Build {
            spec: spec_path,
            output,
            sync,
            fetch,
            rerun,
        } => {
            let text = std::fs::read_to_string(&spec_path)
                .with_context(|| format!("reading {}", spec_path.display()))?;
            let spec =
                Spec::parse(&text).with_context(|| format!("reading {}", spec_path.display()))?;
            let mut arch_table = arch::SpecTable::default();
            for (format, table) in spec.formats {
                match format.as_str() {
                    arch::SECTION => {
                        arch_table = table
                            .try_into()
                            .with_context(|| format!("[{format}] in {}", spec_path.display()))?;
                    }
                    _ => bail!(
                        "{}: [{format}] isn't a package format or a key of image specs",
                        spec_path.display()
                    ),
                }
            }
            let (parent, name) = open_output(&output)?;
            let mut packages = if arch_table.packages.is_empty() {
                Vec::new()
            } else {
                let get = Get { sync, fetch };
                let repos = &arch_table.repos;
                get_packages(workers, client, repos, &arch_table.packages, get, jobs)?
            };
            if !spec.files.is_empty() {
                let dir = spec_dir(&spec_path)?;
                let open = |path: &Path| -> Result<File> {
                    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
                    Ok(rustix::fs::openat(&dir, path, flags, Mode::empty())?.into())
                };
                let files = image::files_package(store, &spec.files, &open)?;
                packages.push(store.add_package(&files)?);
            }
            let run_step = spec.run.as_deref().map(|command| RunStep { command });
            let then: Vec<&dyn Step> = run_step.iter().map(|s| s as &dyn Step).collect();
            let built = scripts::build(
                workers,
                store,
                state,
                &packages,
                &then,
                parent.as_fd(),
                name,
                rerun,
            )
            .with_context(|| format!("building {}", output.display()))?;
            report_built(&output, &built, "--rerun");
            match built.then.first() {
                None => {}
                Some(Outcome::Reused(id)) => eprintln!(
                    "installed what run changed in an earlier build ({id}); use --rerun to run \
                     it again"
                ),
                Some(Outcome::Ran(ran)) => {
                    let (added, modified, removed) = ran.changes;
                    eprintln!(
                        "ran run: {added} added, {modified} modified, {removed} removed; {} new \
                         blobs ({:.1} MiB)",
                        ran.stats.new_blobs,
                        mib(ran.stats.new_bytes)
                    );
                    if ran.snapshot_removal == skladiste::btrfs::Removal::EntryByEntry {
                        eprintln!("{}", super::snapshot_hint());
                    }
                    if !ran.status.success() {
                        bail!(
                            "run failed ({}); its changes are in {}, but a build of the same \
                             spec will run it again",
                            ran.status,
                            output.display()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// The directory of the spec at `path`, opened.
fn spec_dir(path: &Path) -> Result<OwnedFd> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    rustix::fs::open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}", dir.display()))
}
