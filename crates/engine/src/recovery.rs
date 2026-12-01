//! PAR2 recovery data next to archives: create, verify and repair (`baler-par2`).

use std::path::{Path, PathBuf};

use baler_core::{Error, Progress, Result};
pub use baler_par2::{
    Created as RecoveryCreated, FileReport as RecoveryFileReport, FileState as RecoveryFileState,
    Redundancy, Report as RecoveryReport, par2_path_for,
};

use crate::Engine;

#[derive(Debug, Clone)]
pub struct RecoveryOptions {
    pub redundancy: Redundancy,
    /// Bytes per slice (a multiple of 4); about 2000 slices of at least 4 KiB when `None`.
    pub slice_size: Option<u64>,
    /// The index file; `<first file>.par2` when `None`. Volumes go next to it.
    pub output: Option<PathBuf>,
    /// Replace existing recovery files of the same names.
    pub overwrite: bool,
}

impl Default for RecoveryOptions {
    fn default() -> Self {
        Self {
            redundancy: Redundancy::Percent(10.0),
            slice_size: None,
            output: None,
            overwrite: false,
        }
    }
}

impl Engine {
    /// Writes PAR2 recovery data for `files` (an archive and its volumes, say): `a.7z.par2`
    /// and `a.7z.vol000+NN.par2`, which par2cmdline and other PAR2 tools also read.
    pub fn create_recovery(
        &self,
        files: &[PathBuf],
        opts: &RecoveryOptions,
        progress: &dyn Progress,
    ) -> Result<RecoveryCreated> {
        let first = files
            .first()
            .ok_or_else(|| Error::Invalid("no files to protect".into()))?;
        let index = opts.output.clone().unwrap_or_else(|| par2_path_for(first));
        let par2_opts = baler_par2::CreateOptions {
            redundancy: opts.redundancy,
            slice_size: opts.slice_size,
            overwrite: opts.overwrite,
            ..baler_par2::CreateOptions::default()
        };
        self.cancel.outcome(baler_par2::create(
            &index,
            files,
            &par2_opts,
            progress,
            &self.cancel,
        ))
    }

    /// Checks the files of the recovery set that `par2` (any of its `.par2` files) belongs
    /// to.
    pub fn verify_recovery(&self, par2: &Path, progress: &dyn Progress) -> Result<RecoveryReport> {
        self.cancel
            .outcome(baler_par2::verify(par2, progress, &self.cancel))
    }

    /// Rebuilds damaged and missing files of the recovery set that `par2` belongs to; each
    /// is checked against its MD5 before it replaces anything.
    pub fn repair(&self, par2: &Path, progress: &dyn Progress) -> Result<RecoveryReport> {
        self.cancel
            .outcome(baler_par2::repair(par2, progress, &self.cancel))
    }
}
