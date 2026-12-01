//! POSIX ACLs in the text form tar keeps them in: `SCHILY.acl.access` and
//! `SCHILY.acl.default` PAX records, as GNU tar (`--acls`), star and bsdtar write them.
//! baler's [`Meta`](baler_core::Meta) carries ACLs as the binary `system.posix_acl_access`
//! and `system.posix_acl_default` attributes Linux uses, so these are converted both ways.
//!
//! Text: entries `tag:qualifier:perms`, separated by commas or newlines, with `#` comments
//! (libacl's `acl_to_text` adds `#effective:` ones). star and bsdtar append the numeric
//! id as a fourth field (`user:alice:r--:1000`); GNU tar strips it before reading, so baler
//! writes that form. Binary: a little-endian `u32` version (2), then `(u16 tag, u16 perms,
//! u32 id)` per entry, sorted by tag and id.

use std::fmt::Write as _;

pub(crate) const ACCESS_XATTR: &str = "system.posix_acl_access";
pub(crate) const DEFAULT_XATTR: &str = "system.posix_acl_default";
pub(crate) const ACCESS_RECORD: &str = "SCHILY.acl.access";
pub(crate) const DEFAULT_RECORD: &str = "SCHILY.acl.default";

/// The record that holds an ACL attribute in text form, and the other way round.
pub(crate) const PAIRS: [(&str, &str); 2] = [
    (ACCESS_RECORD, ACCESS_XATTR),
    (DEFAULT_RECORD, DEFAULT_XATTR),
];

const VERSION: u32 = 2;
const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;
const UNDEFINED_ID: u32 = u32::MAX;
/// More entries than any real ACL has (Linux allows about 8 000 in an xattr).
const MAX_ENTRIES: usize = 8192;

/// Looks up the numeric id of a user (`group == false`) or group name.
pub(crate) type IdOf<'a> = &'a dyn Fn(bool, &str) -> Option<u32>;
/// Looks up the name of a user (`group == false`) or group id.
pub(crate) type NameOf<'a> = &'a dyn Fn(bool, u32) -> Option<String>;

/// The binary attribute for a text ACL. `None` when the text is malformed, or names a
/// user or group that neither carries its id nor exists here (no partial ACL is made: the
/// mode bits then stand in for it). A missing mask is computed, as `setfacl` does.
pub(crate) fn text_to_xattr(text: &str, id_of: IdOf<'_>) -> Option<Vec<u8>> {
    let mut entries: Vec<(u16, u16, u32)> = Vec::new();
    for raw in text.split([',', '\n']) {
        let item = raw.split('#').next().unwrap_or_default().trim();
        if item.is_empty() {
            continue;
        }
        let item = item
            .strip_prefix("default:")
            .or_else(|| item.strip_prefix("d:"))
            .unwrap_or(item);
        let mut fields = item.split(':').map(str::trim);
        let (tag, qualifier, perms) = (fields.next()?, fields.next()?, fields.next()?);
        let extra_id = fields.next();
        if fields.next().is_some() {
            return None;
        }
        let perms = parse_perms(perms)?;
        let group = match tag {
            "user" | "u" => false,
            "group" | "g" => true,
            "mask" | "m" if qualifier.is_empty() => {
                entries.push((MASK, perms, UNDEFINED_ID));
                continue;
            }
            "other" | "o" if qualifier.is_empty() => {
                entries.push((OTHER, perms, UNDEFINED_ID));
                continue;
            }
            _ => return None,
        };
        let entry = if qualifier.is_empty() {
            (
                if group { GROUP_OBJ } else { USER_OBJ },
                perms,
                UNDEFINED_ID,
            )
        } else {
            let id = extra_id
                .and_then(|i| i.parse().ok())
                .or_else(|| qualifier.parse().ok())
                .or_else(|| id_of(group, qualifier))?;
            (if group { GROUP } else { USER }, perms, id)
        };
        entries.push(entry);
        if entries.len() > MAX_ENTRIES {
            return None;
        }
    }
    entries.sort_unstable_by_key(|&(tag, _, id)| (tag, id));
    if entries
        .windows(2)
        .any(|w| (w[0].0, w[0].2) == (w[1].0, w[1].2))
    {
        return None;
    }
    let has = |tag| entries.iter().any(|e| e.0 == tag);
    if !(has(USER_OBJ) && has(GROUP_OBJ) && has(OTHER)) {
        return None;
    }
    if !has(MASK) && (has(USER) || has(GROUP)) {
        let mask = entries
            .iter()
            .filter(|e| matches!(e.0, USER | GROUP_OBJ | GROUP))
            .fold(0, |m, e| m | e.1);
        entries.push((MASK, mask, UNDEFINED_ID));
        entries.sort_unstable_by_key(|&(tag, _, id)| (tag, id));
    }
    let mut out = Vec::with_capacity(4 + entries.len() * 8);
    out.extend_from_slice(&VERSION.to_le_bytes());
    for (tag, perms, id) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&perms.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    Some(out)
}

/// The text form of a binary ACL attribute, star style (`user:alice:r--:1000`; the name is
/// the id when unknown). `None` for a malformed attribute.
pub(crate) fn xattr_to_text(bin: &[u8], name_of: NameOf<'_>) -> Option<String> {
    let (version, body) = bin.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*version) != VERSION || body.len() % 8 != 0 || body.is_empty() {
        return None;
    }
    let mut out = String::new();
    for e in body.as_chunks::<8>().0 {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perms = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if !out.is_empty() {
            out.push(',');
        }
        let p = format_perms(perms);
        match tag {
            USER_OBJ => write!(out, "user::{p}"),
            GROUP_OBJ => write!(out, "group::{p}"),
            MASK => write!(out, "mask::{p}"),
            OTHER => write!(out, "other::{p}"),
            USER | GROUP => {
                let group = tag == GROUP;
                let name = name_of(group, id)
                    .filter(|n| !n.is_empty() && !n.contains([':', ',', '\n', '#']))
                    .unwrap_or_else(|| id.to_string());
                let kind = if group { "group" } else { "user" };
                write!(out, "{kind}:{name}:{p}:{id}")
            }
            _ => return None,
        }
        .ok()?;
    }
    Some(out)
}

fn parse_perms(s: &str) -> Option<u16> {
    let mut perms = 0;
    for c in s.chars() {
        perms |= match c {
            'r' => 4,
            'w' => 2,
            'x' => 1,
            '-' => 0,
            _ => return None,
        };
    }
    Some(perms)
}

fn format_perms(p: u16) -> String {
    [(4, 'r'), (2, 'w'), (1, 'x')]
        .iter()
        .map(|&(bit, c)| if p & bit != 0 { c } else { '-' })
        .collect()
}

/// Users and groups of this system, from `/etc/passwd` and `/etc/group` (read once; empty
/// where they do not exist). Directory services (LDAP and the like) are not asked.
pub(crate) mod accounts {
    use std::sync::OnceLock;

    struct Table {
        users: Vec<(String, u32)>,
        groups: Vec<(String, u32)>,
    }

    fn table() -> &'static Table {
        static TABLE: OnceLock<Table> = OnceLock::new();
        TABLE.get_or_init(|| Table {
            users: read("/etc/passwd"),
            groups: read("/etc/group"),
        })
    }

    /// `name:x:id:...` lines.
    fn read(path: &str) -> Vec<(String, u32)> {
        if cfg!(not(unix)) {
            return Vec::new();
        }
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let mut f = line.split(':');
                let name = f.next()?;
                let id = f.nth(1)?.parse().ok()?;
                (!name.is_empty() && !name.starts_with('#')).then(|| (name.to_owned(), id))
            })
            .collect()
    }

    fn list(group: bool) -> &'static [(String, u32)] {
        let t = table();
        if group { &t.groups } else { &t.users }
    }

    pub(crate) fn id_of(group: bool, name: &str) -> Option<u32> {
        list(group).iter().find(|(n, _)| n == name).map(|e| e.1)
    }

    pub(crate) fn name_of(group: bool, id: u32) -> Option<String> {
        list(group)
            .iter()
            .find(|(_, i)| *i == id)
            .map(|e| e.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(group: bool, name: &str) -> Option<u32> {
        match (group, name) {
            (false, "alice") => Some(1000),
            (true, "staff") => Some(50),
            _ => None,
        }
    }

    fn names(group: bool, id: u32) -> Option<String> {
        match (group, id) {
            (false, 1000) => Some("alice".into()),
            (true, 50) => Some("staff".into()),
            _ => None,
        }
    }

    /// `setfacl -m u:alice:r,g:staff:rw f` as `getfattr` shows it, by hand.
    fn binary(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut out = VERSION.to_le_bytes().to_vec();
        for (tag, perms, id) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&perms.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    #[test]
    fn reads_what_tars_write() {
        let want = binary(&[
            (USER_OBJ, 6, UNDEFINED_ID),
            (USER, 4, 1000),
            (GROUP_OBJ, 4, UNDEFINED_ID),
            (GROUP, 6, 50),
            (MASK, 6, UNDEFINED_ID),
            (OTHER, 4, UNDEFINED_ID),
        ]);
        // GNU tar: libacl's `acl_to_text`, names only, comments.
        let gnu = "user::rw-\nuser:alice:r--\ngroup::r--\ngroup:staff:rw-\t#effective:rw-\n\
                   mask::rw-\nother::r--\n";
        assert_eq!(text_to_xattr(gnu, &ids).as_deref(), Some(&want[..]));
        // star and bsdtar: commas and the id as a fourth field (the name need not exist).
        let star = "user::rw-,user:bob:r--:1000,group::r--,group:staff:rw-:50,mask::rw-,other::r--";
        assert_eq!(text_to_xattr(star, &ids).as_deref(), Some(&want[..]));
        // Order does not matter, abbreviations and a missing mask are fine.
        let short = "o::r,g:staff:rw,u::rw,g::r,u:1000:r";
        assert_eq!(text_to_xattr(short, &ids).as_deref(), Some(&want[..]));
    }

    #[test]
    fn writes_star_style_text() {
        let bin = binary(&[
            (USER_OBJ, 7, UNDEFINED_ID),
            (USER, 5, 1000),
            (USER, 4, 4242),
            (GROUP_OBJ, 5, UNDEFINED_ID),
            (MASK, 5, UNDEFINED_ID),
            (OTHER, 0, UNDEFINED_ID),
        ]);
        let text = xattr_to_text(&bin, &names).unwrap();
        assert_eq!(
            text,
            "user::rwx,user:alice:r-x:1000,user:4242:r--:4242,group::r-x,mask::r-x,other::---"
        );
        // And back, on a system that knows nobody.
        assert_eq!(text_to_xattr(&text, &|_, _| None), Some(bin));
    }

    #[test]
    fn refuses_bad_input() {
        let none = |_, _: &str| None;
        for text in [
            "",
            "user::rw-",                                       // no group or other
            "user::rw-,group::r--,other::r--,user:nobody:r--", // unknown name, no id
            "user::rwz,group::r--,other::r--",
            "user::rw-,user::r--,group::r--,other::r--", // duplicate
            "mask:x:rw-,user::rw-,group::r--,other::r--",
            "user::rw-:1:2,group::r--,other::r--",
        ] {
            assert_eq!(text_to_xattr(text, &none), None, "{text:?}");
        }
        let no_names = |_, _| None;
        assert_eq!(xattr_to_text(&[2, 0, 0, 0], &no_names), None);
        assert_eq!(
            xattr_to_text(&[1, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0], &no_names),
            None
        );
        assert_eq!(xattr_to_text(&[2, 0, 0, 0, 1, 0], &no_names), None);
    }
}
