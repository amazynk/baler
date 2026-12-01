//! Platform integration kept apart from the extract/create hot paths: desktop file types,
//! Mark-of-the-Web propagation and filesystem metadata (xattrs, ACLs, special bits).

pub mod filetypes;
pub mod meta;
pub mod motw;
