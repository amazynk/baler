//! File-system metadata beyond an entry's mode and modification time: owner, extended
//! attributes (which also carry POSIX ACLs as `system.posix_acl_*`) and sparse-file layout.
//! Formats that can store it (tar's PAX records) fill it in when reading and write it when
//! creating; everything else leaves [`crate::Entry::meta`] empty.

/// Extra metadata of one entry. Every part is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    pub uname: Option<String>,
    pub gname: Option<String>,
    /// Extended attributes as `(name, value)`, names with their namespace (`user.x`,
    /// `security.selinux`, `system.posix_acl_access`, `com.apple.quarantine`).
    pub xattrs: Vec<(String, Vec<u8>)>,
    /// For a sparse file: the data regions as `(offset, length)`, ascending; everything
    /// else is a hole that reads as zeros. The entry's `size` is the full logical size.
    pub sparse: Option<Vec<(u64, u64)>>,
}

impl Meta {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Whether an xattr name is a POSIX ACL (`system.posix_acl_access`/`_default`).
#[must_use]
pub fn is_acl(name: &str) -> bool {
    name.starts_with("system.posix_acl_")
}
