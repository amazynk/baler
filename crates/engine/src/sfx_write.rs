//! Writing self-extracting executables: an extractor stub (`crates/sfx-stub`, built as
//! `baler-sfx`), then the archive, then a 16-byte trailer — [`SFX_MAGIC`] and the
//! archive's offset, little-endian — through which the stub finds its payload. baler
//! itself opens the result like any self-extractor, through the executable's overlay
//! (`sfx.rs`).

use std::{
    env,
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};

use baler_core::{Error, Result, io::BUF_SIZE};

/// Ends every baler self-extractor, followed by the payload offset (`u64`, LE).
pub const SFX_MAGIC: &[u8; 8] = b"BalerSFX";

#[derive(Debug, Clone, Default)]
pub struct SfxOptions {
    /// The extractor stub to use; when `None`, [`sfx_stub_name`] (then plain `baler-sfx`)
    /// next to the running executable, or next to the file it is a symlink to. A stub built for another platform makes a
    /// self-extractor for that platform.
    pub stub: Option<PathBuf>,
}

/// `baler-sfx-<arch>-<os>[.exe]` for the running platform, e.g. `baler-sfx-x86_64-linux`.
#[must_use]
pub fn sfx_stub_name() -> String {
    format!(
        "baler-sfx-{}-{}{}",
        env::consts::ARCH,
        env::consts::OS,
        env::consts::EXE_SUFFIX
    )
}

/// The stub `opts` names, or the one installed next to this executable.
pub fn find_stub(opts: &SfxOptions) -> Result<PathBuf> {
    if let Some(stub) = &opts.stub {
        return if stub.is_file() {
            Ok(stub.clone())
        } else {
            Err(Error::NoSfxStub {
                stub: stub.display().to_string(),
                near: None,
            })
        };
    }
    let exe = env::current_exe()?;
    // The executable's own folder (FHS bin, AppImage and Flatpak `bin`, the Windows install
    // folder, a macOS bundle's `Contents/MacOS`), and the folder of what a symlink to it
    // points at (Homebrew links `baler` into its `bin` from the bundle).
    let mut dirs = vec![exe.parent().unwrap_or(Path::new(".")).to_owned()];
    if let Some(real) = fs::canonicalize(&exe)
        .ok()
        .and_then(|r| r.parent().map(Path::to_owned))
        && !dirs.contains(&real)
    {
        dirs.push(real);
    }
    let names = [
        sfx_stub_name(),
        format!("baler-sfx{}", env::consts::EXE_SUFFIX),
    ];
    dirs.iter()
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
        .ok_or_else(|| Error::NoSfxStub {
            stub: names[0].clone(),
            near: Some(exe.clone()),
        })
}

/// Writes `stub` + the archive at `archive` + trailer to `output` (atomically).
pub(crate) fn write(archive: &Path, output: &Path, stub: &Path, overwrite: bool) -> Result<()> {
    if !overwrite && fs::symlink_metadata(output).is_ok() {
        return Err(Error::Exists(output.to_owned()));
    }
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::Builder::new()
        .prefix(".baler-sfx.")
        .tempfile_in(dir)?;
    {
        let mut out = BufWriter::with_capacity(BUF_SIZE, temp.as_file());
        let offset = io::copy(&mut File::open(stub)?, &mut out)?;
        io::copy(&mut File::open(archive)?, &mut out)?;
        out.write_all(SFX_MAGIC)?;
        out.write_all(&offset.to_le_bytes())?;
        out.flush()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    temp.as_file().sync_all()?;
    if overwrite {
        temp.persist(output).map_err(|e| Error::Io(e.error))?;
    } else {
        temp.persist_noclobber(output)
            .map_err(|e| Error::Io(e.error))?;
    }
    Ok(())
}
