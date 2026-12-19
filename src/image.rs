//! Images built from packages and steps of code, and image specs.
//!
//! [`build`] installs an ordered list of packages, then runs steps of code
//! in the image ([`Step`]): each in one [`run::run_captured`], whose
//! changes become a synthetic package, an overlay. Each step's result is
//! recorded for its build spec ([`crate::spec`]): the packages installed
//! before it, including the overlays of earlier steps, and the step's
//! runner and code. A build reuses the results of the longest prefix of
//! steps that have one, installing them with the packages, and runs only
//! the steps after it.
//!
//! An image spec ([`Spec`]) is a TOML file that says what goes into an
//! image: packages of frontends (a table per format, such as `[arch]`,
//! which the frontend reads), local files that become one native package
//! ([`files_package`]), and a shell command that runs last
//! ([`RunStep`]). The spec format is temporary and will be replaced
//! (planning/DECISIONS.md, Image specs).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::btrfs;
use crate::diff::{self, Change};
use crate::dir::open_dir;
use crate::install;
use crate::manifest::{Content, Entry, EntryKind, Hash, Package, Section, normalize_path};
use crate::run::{self, Options};
use crate::spec::BuildSpec;
use crate::state::State;
use crate::store::Store;
use crate::worker::{ImportStats, Workers};

/// Code that runs in an image as a step of its build.
pub trait Step {
    /// The name for the way the step runs ([`BuildSpec::runner`]).
    fn runner(&self) -> &str;
    /// The code, if the packages don't determine it ([`BuildSpec::code`]).
    fn code(&self) -> Option<&str>;
    /// Run the step in the image whose root is `image`, and save what it
    /// changed as a synthetic package (see [`capture`]).
    fn run(
        &self,
        workers: &Workers,
        store: &Store,
        state: &State,
        image: BorrowedFd,
    ) -> Result<Ran>;
}

/// What running a step did.
#[derive(Debug)]
pub struct Ran {
    /// The synthetic package made from the changes.
    pub synthetic: Hash,
    /// The program's exit status: if it failed, the synthetic package
    /// isn't recorded for reuse.
    pub status: ExitStatus,
    /// Entries added, modified and removed.
    pub changes: (usize, usize, usize),
    /// New file contents added to the store.
    pub stats: ImportStats,
    pub snapshot_removal: btrfs::Removal,
}

/// What became of a step in [`build`].
#[derive(Debug)]
pub enum Outcome {
    /// The synthetic package of an earlier build with the same build spec
    /// was installed.
    Reused(Hash),
    /// The step ran.
    Ran(Box<Ran>),
}

/// What [`build`] did.
#[derive(Debug)]
pub struct Built {
    pub report: install::Report,
    /// One for each step, in order.
    pub steps: Vec<Outcome>,
}

/// Build a new image named `name` in the directory `parent`: install the
/// packages with ids `packages`, in that order, then run `steps` in order.
/// The longest prefix of steps whose build specs have a recorded
/// synthetic package in `state` is installed with the packages instead of
/// running, unless `rerun`. A step that runs is recorded for reuse if it
/// succeeded; the steps after a failed one still run.
#[allow(clippy::too_many_arguments)]
pub fn build(
    workers: &Workers,
    store: &Store,
    state: &State,
    packages: &[Hash],
    steps: &[&dyn Step],
    parent: BorrowedFd,
    name: &OsStr,
    rerun: bool,
) -> Result<Built> {
    let mut ids = packages.to_vec();
    let mut outcomes = Vec::new();
    if !rerun {
        for step in steps {
            let Some(synthetic) = state.synthetic(&add_spec(store, &ids, *step)?)? else {
                break;
            };
            ids.push(synthetic);
            outcomes.push(Outcome::Reused(synthetic));
        }
    }
    let report = install::build(workers, store, &ids, parent, name)?;
    if outcomes.len() < steps.len() {
        let image = open_dir(parent, name).context("opening the new image")?;
        for step in &steps[outcomes.len()..] {
            let spec = add_spec(store, &ids, *step)?;
            let ran = step.run(workers, store, state, image.as_fd())?;
            if ran.status.success() {
                state.save_synthetic(store, &spec, &ran.synthetic)?;
            }
            ids.push(ran.synthetic);
            outcomes.push(Outcome::Ran(Box::new(ran)));
        }
    }
    Ok(Built {
        report,
        steps: outcomes,
    })
}

/// Save the build spec of `step` after the packages `ids`.
fn add_spec(store: &Store, ids: &[Hash], step: &dyn Step) -> Result<Hash> {
    store.add_build_spec(&BuildSpec {
        packages: ids.to_vec(),
        runner: step.runner().to_owned(),
        code: step.code().map(str::to_owned),
    })
}

/// [`run::run_captured`] `program` with `args` in `image`, and save what
/// it changed as a synthetic package: `synthetic` (its name, version and
/// sections), with the changes as its entries and overlay.
#[allow(clippy::too_many_arguments)]
pub fn capture(
    workers: &Workers,
    store: &Store,
    state: &State,
    image: BorrowedFd,
    program: &OsStr,
    args: &[OsString],
    options: &Options,
    synthetic: Synthetic,
) -> Result<Ran> {
    let captured = run::run_captured(workers, store, state, image, program, args, options)?;
    let mut counts = (0, 0, 0);
    for change in &captured.changes {
        match change {
            Change::Added(_) => counts.0 += 1,
            Change::Modified(_) => counts.1 += 1,
            Change::Removed(_) => counts.2 += 1,
        }
    }
    let (entries, overlay) = diff::overlay(captured.changes);
    let name = synthetic.name;
    let synthetic = Package {
        name: name.clone(),
        version: String::new(),
        entries,
        sections: synthetic.sections,
        overlay: Some(overlay),
    };
    let synthetic = store
        .add_package(&synthetic)
        .with_context(|| format!("saving what {name} changed"))?;
    Ok(Ran {
        synthetic,
        status: captured.status,
        changes: counts,
        stats: captured.stats,
        snapshot_removal: captured.snapshot_removal,
    })
}

/// What [`capture`] needs to make a synthetic package, besides the
/// changes. Its version is empty.
pub struct Synthetic {
    pub name: String,
    pub sections: BTreeMap<String, Section>,
}

/// An image spec, as read from TOML.
#[derive(Debug, Deserialize)]
pub struct Spec {
    /// Local files, which become one native package.
    #[serde(default)]
    pub files: Vec<FileSpec>,
    /// A shell command that runs in the image last ([`RunStep`]).
    pub run: Option<String>,
    /// The tables of package formats, by the format's name (e.g. `arch`),
    /// for their frontends to read.
    #[serde(flatten)]
    pub formats: BTreeMap<String, toml::Table>,
}

/// A file of an image spec's files package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    /// The absolute path in the image.
    pub dest: String,
    /// The file it is copied from, relative to the spec's directory.
    pub from: PathBuf,
    /// The permission bits; without them, the source's mode is taken if
    /// it is 0644 or 0755.
    pub mode: Option<u32>,
    /// The numeric owner and group [default: 0].
    #[serde(default)]
    pub owner: u32,
    #[serde(default)]
    pub group: u32,
}

impl Spec {
    /// Parse the spec in `text`.
    pub fn parse(text: &str) -> Result<Spec> {
        Ok(toml::from_str(text)?)
    }
}

/// The name of the native package made from an image spec's files.
pub const FILES_NAME: &str = "@image/files";

/// The mtime of the entries of [`files_package`].
pub const FILES_MTIME: i64 = 0;

/// Add the contents of `files` to `store`, opening each source with
/// `open`, and return their package (not saved), named [`FILES_NAME`].
/// Parent directories are added, owned by root with mode 0755. A file
/// without a mode in its spec must have mode 0644 or 0755, so that a
/// checkout's umask or a deliberate mode isn't taken silently. Mtimes are
/// [`FILES_MTIME`], so the package depends only on the spec and the
/// files' contents.
pub fn files_package(
    store: &Store,
    files: &[FileSpec],
    open: &dyn Fn(&Path) -> Result<File>,
) -> Result<Package> {
    let mut entries = BTreeMap::new();
    for spec in files {
        let dest = &spec.dest;
        let entry = file_entry(store, spec, open).with_context(|| format!("file {dest}"))?;
        let path = entry.path.clone();
        ensure!(
            entries.insert(path, entry).is_none(),
            "{dest} is listed twice"
        );
    }
    let mut dirs = BTreeSet::new();
    for path in entries.keys() {
        let mut parent = path.as_str();
        while let Some((p, _)) = parent.rsplit_once('/') {
            parent = p;
            if entries.contains_key(parent) {
                bail!("/{parent} is a file, but /{path} is beneath it");
            }
            dirs.insert(parent.to_owned());
        }
    }
    entries.extend(dirs.into_iter().map(|path| {
        let entry = Entry {
            path: path.clone(),
            kind: EntryKind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: FILES_MTIME,
            xattrs: BTreeMap::new(),
        };
        (path, entry)
    }));
    let pkg = Package {
        name: FILES_NAME.to_owned(),
        version: String::new(),
        entries: entries.into_values().collect(),
        sections: BTreeMap::new(),
        overlay: None,
    };
    pkg.validate()?;
    Ok(pkg)
}

/// The entry of the file `spec`, whose content is added to `store`.
fn file_entry(
    store: &Store,
    spec: &FileSpec,
    open: &dyn Fn(&Path) -> Result<File>,
) -> Result<Entry> {
    ensure!(spec.dest.starts_with('/'), "the path isn't absolute");
    let path = normalize_path(&spec.dest)?;
    ensure!(!path.is_empty(), "the path is the image's root");
    let from = spec.from.display();
    let mut file = open(&spec.from).with_context(|| format!("opening {from}"))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading the metadata of {from}"))?;
    ensure!(meta.is_file(), "{from} isn't a regular file");
    let mode = match spec.mode {
        Some(mode) => {
            ensure!(mode & !0o7777 == 0, "invalid mode {mode:o}");
            mode
        }
        None => {
            let mode = meta.permissions().mode() & 0o7777;
            ensure!(
                mode == 0o644 || mode == 0o755,
                "{from} has mode {mode:04o}; give the mode in the spec (only 0644 and 0755 are \
                 taken from files)"
            );
            mode
        }
    };
    let added = store
        .add_blob(&mut file, meta.len())
        .with_context(|| format!("adding {from} to the store"))?;
    Ok(Entry {
        path,
        kind: EntryKind::File(Content {
            hash: added.hash,
            size: added.size,
        }),
        mode,
        uid: spec.owner,
        gid: spec.group,
        mtime: FILES_MTIME,
        xattrs: BTreeMap::new(),
    })
}

/// The step that runs an image spec's `run`: `/bin/sh -c COMMAND` from
/// the image, as [`run::run`] runs programs. Its output goes to skl's
/// stderr, escaped.
pub struct RunStep<'a> {
    pub command: &'a str,
}

/// The runner of [`RunStep`]: change it whenever the way it runs changes.
pub const RUN_RUNNER: &str = "image run 1";

/// The name of [`RunStep`]'s synthetic packages.
pub const RUN_NAME: &str = "@image/run";

impl Step for RunStep<'_> {
    fn runner(&self) -> &str {
        RUN_RUNNER
    }

    fn code(&self) -> Option<&str> {
        Some(self.command)
    }

    fn run(
        &self,
        workers: &Workers,
        store: &Store,
        state: &State,
        image: BorrowedFd,
    ) -> Result<Ran> {
        let options = Options {
            files: &[],
            escape_output: true,
        };
        let args = [OsString::from("-c"), OsString::from(self.command)];
        capture(
            workers,
            store,
            state,
            image,
            OsStr::new("/bin/sh"),
            &args,
            &options,
            Synthetic {
                name: RUN_NAME.to_owned(),
                sections: BTreeMap::new(),
            },
        )
        .context("running the spec's run")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let spec = Spec::parse(
            r#"
            run = "true"

            [arch]
            repos = ["core"]

            [[files]]
            dest = "/usr/bin/x"
            from = "x"
            mode = 0o755
            owner = 1000
            "#,
        )
        .unwrap();
        assert_eq!(spec.run.as_deref(), Some("true"));
        assert_eq!(
            spec.files,
            [FileSpec {
                dest: "/usr/bin/x".into(),
                from: "x".into(),
                mode: Some(0o755),
                owner: 1000,
                group: 0,
            }]
        );
        assert_eq!(spec.formats.keys().collect::<Vec<_>>(), ["arch"]);
        // Unknown keys of files are errors, and so is a top-level key that
        // isn't a table.
        assert!(Spec::parse("[[files]]\ndest = \"/x\"\nfrom = \"x\"\nmod = 1\n").is_err());
        assert!(Spec::parse("rn = \"true\"\n").is_err());
    }

    #[test]
    fn files_package_checks() {
        use std::fs::Permissions;

        let tmp = tempfile::tempdir().unwrap();
        let store = Store::init_path(&tmp.path().join("store")).unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir(&src).unwrap();
        for (name, mode) in [("a", 0o644), ("x", 0o755), ("g", 0o664)] {
            let path = src.join(name);
            std::fs::write(&path, name).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        }
        let open = |path: &Path| Ok(File::open(src.join(path))?);
        let file = |dest: &str, from: &str| FileSpec {
            dest: dest.into(),
            from: from.into(),
            mode: None,
            owner: 1000,
            group: 100,
        };
        let pkg = files_package(
            &store,
            &[file("/usr/bin/x", "x"), file("//etc/./a", "a")],
            &open,
        )
        .unwrap();
        let entries: Vec<_> = pkg
            .entries
            .iter()
            .map(|e| (e.path.as_str(), e.mode, e.uid, e.gid))
            .collect();
        assert_eq!(
            entries,
            [
                ("etc", 0o755, 0, 0),
                ("etc/a", 0o644, 1000, 100),
                ("usr", 0o755, 0, 0),
                ("usr/bin", 0o755, 0, 0),
                ("usr/bin/x", 0o755, 1000, 100),
            ]
        );
        assert!(pkg.entries.iter().all(|e| e.mtime == FILES_MTIME));
        let fails = |files: &[FileSpec]| {
            let e = files_package(&store, files, &open).unwrap_err();
            format!("{e:#}")
        };
        // Modes other than 0644 and 0755 must be given.
        assert!(fails(&[file("/g", "g")]).contains("mode 0664"));
        let mut given = file("/g", "g");
        given.mode = Some(0o664);
        assert!(files_package(&store, &[given], &open).is_ok());
        assert!(fails(&[file("/a", "a"), file("/a/", "x")]).contains("listed twice"));
        assert!(fails(&[file("/a", "a"), file("/a/b", "x")]).contains("beneath it"));
        assert!(fails(&[file("a", "a")]).contains("isn't absolute"));
        assert!(fails(&[file("/", "a")]).contains("root"));
        assert!(fails(&[file("/a", ".")]).contains("isn't a regular file"));
        assert!(fails(&[file("/a", "missing")]).contains("missing"));
    }
}
