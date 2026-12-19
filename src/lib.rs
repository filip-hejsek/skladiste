//! skladiště: a package manager built on a content-addressed store on btrfs.

pub mod arch;
pub mod btrfs;
mod bwrap;
pub mod daemon;
pub mod diff;
mod dir;
pub mod download;
mod fds;
pub mod format;
pub mod http;
pub mod image;
pub mod install;
pub mod jobs;
pub mod manifest;
pub mod object;
pub mod repo;
pub mod resolve;
pub mod run;
mod sandbox;
pub mod spec;
pub mod state;
pub mod store;
pub mod worker;
