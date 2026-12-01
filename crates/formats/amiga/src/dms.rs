//! DMS (Disk Masher System) disk images, decoded with `xdms` into a raw ADF image.

use std::io::Read;

use baler_core::{Error, Result};

/// The largest DMS file accepted (a high-density disk image is under 2 MiB).
const MAX_INPUT: u64 = 64 << 20;

/// Unpacks a whole `.dms` file into its ADF disk image. Track checksums are verified.
pub fn unpack(src: impl Read) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    src.take(MAX_INPUT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_INPUT {
        return Err(Error::corrupt("dms", "file too large for a disk image"));
    }
    xdms::unpack_bytes(&data).map_err(|e| match e {
        xdms::Error::PasswordRequired => Error::Unsupported("encrypted DMS images".into()),
        other => Error::corrupt("dms", other),
    })
}
