//! `baler list --json`: one JSON object per line, for scripts.

use std::{fmt::Write as _, time::UNIX_EPOCH};

use baler_core::EntryKind;
use baler_engine::{Listed, UnsafeEntry};

/// `s` as a JSON string literal.
fn string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A listed entry: `{"path", "kind", "size", "mtime", "target"?, "layers"?}`. `size` is
/// `null` when the format does not record it, and so is `mtime` (Unix seconds) without one.
pub(crate) fn listed(item: &Listed) -> String {
    let e = &item.entry;
    let (kind, target) = match (&e.kind, &item.nested) {
        (_, Some(_)) => ("archive", None),
        (EntryKind::File, _) => ("file", None),
        (EntryKind::Dir, _) => ("dir", None),
        (EntryKind::Symlink(t), _) => ("symlink", Some(t.as_str())),
        (EntryKind::Hardlink(t), _) => ("hardlink", Some(t.as_str())),
        (EntryKind::Special, _) => ("special", None),
    };
    let mut out = format!("{{\"path\":{},\"kind\":\"{kind}\"", string(e.path.as_str()));
    if item.size_known {
        let _ = write!(out, ",\"size\":{}", e.size);
    } else {
        out.push_str(",\"size\":null");
    }
    match e.mtime.map(|t| match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
    }) {
        Some(secs) => {
            let _ = write!(out, ",\"mtime\":{secs}");
        }
        None => out.push_str(",\"mtime\":null"),
    }
    if let Some(t) = target {
        let _ = write!(out, ",\"target\":{}", string(t));
    }
    if let Some(layers) = &item.nested {
        let names: Vec<String> = layers.iter().map(|l| string(l.name())).collect();
        let _ = write!(out, ",\"layers\":[{}]", names.join(","));
    }
    out.push('}');
    out
}

/// An entry extraction would skip or move: `{"path", "kind": "unsafe", "reason",
/// "refused"}`.
pub(crate) fn refused(entry: &UnsafeEntry) -> String {
    format!(
        "{{\"path\":{},\"kind\":\"unsafe\",\"reason\":{},\"refused\":{}}}",
        string(&entry.name),
        string(&entry.reason),
        entry.refused
    )
}

#[cfg(test)]
mod tests {
    use super::string;

    #[test]
    fn escapes() {
        assert_eq!(string("a\"b\\c\n\u{1}é"), "\"a\\\"b\\\\c\\n\\u0001é\"");
    }
}
