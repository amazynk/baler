//! Finding entries by name: a case-insensitive substring, or a glob (`*.txt`, `IMG_00?.jpg`)
//! when the query has `*` or `?`. Used for "filter this folder" and "search the whole
//! archive"; matching is allocation-free for ASCII names, so a 100k-entry index is searched
//! in milliseconds.

use crate::browse::{BrowseEntry, Index};

/// A compiled name query; see the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFilter {
    /// The lowercased query.
    pattern: Vec<char>,
    glob: bool,
    /// Patterns with a `/` match the whole path, others the file name.
    whole_path: bool,
}

impl NameFilter {
    /// `None` for an empty (or all-blank) query, which matches everything.
    #[must_use]
    pub fn new(query: &str) -> Option<Self> {
        let query = query.trim();
        if query.is_empty() {
            return None;
        }
        Some(Self {
            pattern: query.chars().flat_map(char::to_lowercase).collect(),
            glob: query.contains(['*', '?']),
            whole_path: query.contains('/'),
        })
    }

    /// Whether the query is a glob (anchored at both ends) rather than a substring.
    #[must_use]
    pub fn is_glob(&self) -> bool {
        self.glob
    }

    /// Whether `name` matches (case-insensitively).
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        if self.glob {
            glob(&self.pattern, name)
        } else {
            contains(&self.pattern, name)
        }
    }

    /// Whether the entry at `path` (a `/`-separated archive path) matches: its file name, or
    /// the whole path when the query has a `/`.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        if self.whole_path {
            self.matches(path)
        } else {
            self.matches(path.rsplit('/').next().unwrap_or(path))
        }
    }
}

/// Lowercase characters of `text`, without allocating.
fn lower(text: &str) -> impl Iterator<Item = char> + Clone + '_ {
    text.chars().flat_map(char::to_lowercase)
}

fn contains(pattern: &[char], text: &str) -> bool {
    if text.is_ascii() && pattern.iter().all(char::is_ascii) {
        let n = pattern.len();
        let bytes = text.as_bytes();
        return n <= bytes.len()
            && bytes.windows(n).any(|w| {
                w.iter()
                    .zip(pattern)
                    .all(|(b, &p)| char::from(b.to_ascii_lowercase()) == p)
            });
    }
    let mut start = lower(text);
    loop {
        let mut probe = start.clone();
        if pattern.iter().all(|&p| probe.next() == Some(p)) {
            return true;
        }
        if start.next().is_none() {
            return false;
        }
    }
}

/// `*` matches any run (also empty), `?` one character; everything else itself. Iterative
/// with one backtrack point, so it never recurses; ASCII names are not copied.
fn glob(pattern: &[char], text: &str) -> bool {
    if text.is_ascii() {
        let bytes = text.as_bytes();
        glob_at(pattern, bytes.len(), |i| {
            char::from(bytes[i].to_ascii_lowercase())
        })
    } else {
        let chars: Vec<char> = lower(text).collect();
        glob_at(pattern, chars.len(), |i| chars[i])
    }
}

fn glob_at(pattern: &[char], len: usize, at: impl Fn(usize) -> char) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < len {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == at(t) => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

impl Index {
    /// Every entry whose name matches `filter`, in archive order.
    pub fn search<'a>(
        &'a self,
        filter: &'a NameFilter,
    ) -> impl Iterator<Item = &'a BrowseEntry> + 'a {
        self.entries
            .iter()
            .filter(move |e| filter.matches_path(e.path.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use baler_core::{ArchivePath, EntryKind};

    use super::*;

    fn f(q: &str) -> NameFilter {
        NameFilter::new(q).unwrap()
    }

    #[test]
    fn substring_and_glob() {
        assert!(NameFilter::new("  ").is_none());
        assert!(f("PORT").matches("report.docx"));
        assert!(!f("port").matches("repo.docx"));
        assert!(f("*.TXT").matches("notes.txt"));
        assert!(!f("*.txt").matches("notes.txt.bak"));
        assert!(f("img_00?.jpg").matches("IMG_007.JPG"));
        assert!(!f("img_00?.jpg").matches("IMG_0070.JPG"));
        assert!(f("a*b*c").matches("aXXbYYc"));
        assert!(!f("a*b*c").matches("aXXbYY"));
        assert!(f("*").matches(""));
        // Case folding beyond ASCII.
        assert!(f("ÜBER").matches("über.txt"));
        assert!(f("*.TXT").matches("Ärger.txt"));
        // A `/` matches against the whole path.
        assert!(f("docs/*.md").matches_path("docs/a.md"));
        assert!(!f("*.md").matches_path("docs.md/a.txt"));
        assert!(f("*.md").matches_path("docs/a.md"));
    }

    #[test]
    fn searches_a_big_index_quickly() {
        let mut index = Index::default();
        for i in 0..100_000u32 {
            let path = format!(
                "photos/{:03}/IMG_{i:06}.{}",
                i % 500,
                ["jpg", "png", "txt"][i as usize % 3]
            );
            index.entries.push(BrowseEntry {
                path: ArchivePath::new(&path).unwrap(),
                kind: EntryKind::File,
                size: 0,
                packed: None,
                mtime: None,
                mode: None,
                crc32: None,
                encrypted: false,
                method: None,
                encryption: None,
                archive: None,
                implied: false,
                comment: None,
            });
        }
        let start = std::time::Instant::now();
        let txt = f("*.TXT");
        let hits = index.search(&txt).count();
        let some = f("img_0420");
        let substring = index.search(&some).count();
        let took = start.elapsed();
        assert_eq!(hits, 33_333);
        assert_eq!(substring, 100);
        // Two passes over 100k names; generous for unoptimised builds on a loaded machine.
        assert!(took.as_millis() < 1500, "searching took {took:?}");
        eprintln!("two searches over 100k entries: {took:?}");
    }
}
