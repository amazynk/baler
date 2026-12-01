//! Resolves edit operations into a fate for every entry, independent of the format.
//!
//! Operations apply in order, to original entries and to entries added by earlier
//! operations alike. Original entries are routed one at a time as the archive is read, so
//! streaming formats need a single pass; additions are routed after all originals, which is
//! also when conflicts with them are settled and unmatched operations reported.

use std::{collections::HashMap, path::PathBuf};

use baler_core::{ArchivePath, EntryKind, Error, Result, SourceEntry, path::nfc};

use super::Conflict;

/// One operation, with additions already gathered from disk.
#[derive(Debug)]
pub(crate) enum Change {
    Add {
        entries: Vec<SourceEntry>,
        conflict: Conflict,
    },
    Delete(ArchivePath),
    Rename {
        from: ArchivePath,
        to: ArchivePath,
    },
    /// Replaces the archive comment (`None` removes it).
    SetComment(Option<String>),
}

/// What happens to an original entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fate {
    Drop,
    Keep,
    Move(ArchivePath),
}

enum Step {
    Delete(ArchivePath),
    Rename(ArchivePath, ArchivePath),
    /// Paths added by this step, as indices into `Plan::new`.
    Add(HashMap<ArchivePath, usize>, Conflict),
}

struct New {
    source: SourceEntry,
    step: usize,
    /// Skipped, merged into an existing directory, or replaced by a later addition.
    hidden: bool,
}

pub(crate) struct Plan {
    steps: Vec<Step>,
    matched: Vec<bool>,
    new: Vec<New>,
    /// Final paths and whether a rename put them there; only kept when something is renamed.
    seen: Option<HashMap<ArchivePath, bool>>,
    /// The new archive comment, when an operation sets one (the last one wins).
    #[allow(clippy::option_option)] // unset, removed, or set
    comment: Option<Option<String>>,
}

impl Plan {
    pub(crate) fn new(changes: Vec<Change>) -> Result<Self> {
        let mut steps = Vec::with_capacity(changes.len());
        let mut new = Vec::new();
        let mut renames = false;
        let mut comment = None;
        for change in changes {
            steps.push(match change {
                Change::SetComment(text) => {
                    comment = Some(text);
                    continue;
                }
                Change::Delete(path) => Step::Delete(path),
                Change::Rename { from, to } => {
                    if within(&to, &from) {
                        return Err(Error::Invalid(format!(
                            "cannot move `{from}` into itself (`{to}`)"
                        )));
                    }
                    renames = true;
                    Step::Rename(from, to)
                }
                Change::Add { entries, conflict } => {
                    let mut map = HashMap::with_capacity(entries.len());
                    for source in entries {
                        let index = new.len();
                        if let Some(old) = map.insert(source.entry.path.clone(), index) {
                            // The same path twice in one addition: the later one wins.
                            let old: &mut New = &mut new[old];
                            old.hidden = true;
                        }
                        new.push(New {
                            source,
                            step: steps.len(),
                            hidden: false,
                        });
                    }
                    Step::Add(map, conflict)
                }
            });
        }
        Ok(Self {
            matched: vec![false; steps.len()],
            steps,
            new,
            seen: renames.then(HashMap::new),
            comment,
        })
    }

    /// The new archive comment: `Some(None)` removes it, `None` keeps the old one.
    #[allow(clippy::option_option)]
    pub(crate) fn comment(&self) -> Option<Option<&str>> {
        self.comment.as_ref().map(Option::as_deref)
    }

    /// Routes an original entry through every operation.
    pub(crate) fn original(&mut self, path: &ArchivePath, dir: bool) -> Result<Fate> {
        let Some(end) = self.route(path, dir, 0)? else {
            return Ok(Fate::Drop);
        };
        let moved = end != *path;
        self.record(&end, moved)?;
        Ok(if moved { Fate::Move(end) } else { Fate::Keep })
    }

    /// Where an existing path ends up (for hard link targets), `None` if it is removed.
    /// Has no side effects.
    pub(crate) fn trace(&self, path: &ArchivePath) -> Option<ArchivePath> {
        let mut path = path.clone();
        for step in &self.steps {
            match step {
                Step::Delete(d) if within(&path, d) => return None,
                Step::Rename(from, to) => {
                    if let Some(p) = rebase(&path, from, to) {
                        path = p;
                    }
                }
                _ => {}
            }
        }
        Some(path)
    }

    /// Call after every original entry: the entries to add, at their final paths. Fails if
    /// an operation matched nothing or a rename collided with another entry.
    pub(crate) fn finish(mut self) -> Result<Vec<SourceEntry>> {
        let mut out = Vec::new();
        for j in 0..self.new.len() {
            if self.new[j].hidden {
                continue;
            }
            let New { source, step, .. } = &self.new[j];
            let (path, dir, step) = (
                source.entry.path.clone(),
                source.entry.kind == EntryKind::Dir,
                *step,
            );
            if let Some(end) = self.route(&path, dir, step + 1)? {
                self.record(&end, end != path)?;
                let mut source = self.new[j].source.clone();
                source.entry.path = end;
                out.push(source);
            }
        }
        for (step, matched) in self.steps.iter().zip(&self.matched) {
            match step {
                Step::Delete(p) | Step::Rename(p, _) if !matched => {
                    return Err(Error::Invalid(format!("no `{p}` in the archive")));
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Applies steps `from..` to one entry; `None` once it is removed or replaced.
    fn route(&mut self, path: &ArchivePath, dir: bool, from: usize) -> Result<Option<ArchivePath>> {
        let mut path = path.clone();
        for k in from..self.steps.len() {
            match &self.steps[k] {
                Step::Delete(d) => {
                    if within(&path, d) {
                        self.matched[k] = true;
                        return Ok(None);
                    }
                }
                Step::Rename(from, to) => {
                    if let Some(p) = rebase(&path, from, to) {
                        self.matched[k] = true;
                        path = p;
                    }
                }
                Step::Add(map, conflict) => {
                    let Some(&j) = map.get(&path) else { continue };
                    let added = &mut self.new[j];
                    if added.hidden {
                        continue;
                    }
                    let added_dir = added.source.entry.kind == EntryKind::Dir;
                    if dir && added_dir {
                        // Adding a folder that exists merges into it.
                        added.hidden = true;
                        continue;
                    }
                    if dir != added_dir {
                        let what = if dir { "folder" } else { "file" };
                        return Err(Error::Invalid(format!(
                            "`{path}` already exists as a {what}"
                        )));
                    }
                    match conflict {
                        Conflict::Replace => return Ok(None),
                        Conflict::Skip => added.hidden = true,
                        Conflict::Error => {
                            return Err(Error::Exists(PathBuf::from(path.as_str())));
                        }
                    }
                }
            }
        }
        Ok(Some(path))
    }

    fn record(&mut self, path: &ArchivePath, moved: bool) -> Result<()> {
        let Some(seen) = &mut self.seen else {
            return Ok(());
        };
        match seen.insert(path.clone(), moved) {
            Some(was_moved) if was_moved || moved => Err(Error::Invalid(format!(
                "cannot move onto `{path}`: it already exists"
            ))),
            _ => Ok(()),
        }
    }
}

/// `path` is `root` or inside it. Names compare up to Unicode normalisation, so a name
/// typed in NFC matches one an archiver on macOS stored in NFD.
fn within(path: &ArchivePath, root: &ArchivePath) -> bool {
    let inside = |p: &str, r: &str| {
        p.strip_prefix(r)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let (p, r) = (path.as_str(), root.as_str());
    inside(p, r) || (!(p.is_ascii() && r.is_ascii()) && inside(&nfc(p), &nfc(r)))
}

/// `path` moved from under `from` to under `to`, if it is inside `from`.
fn rebase(path: &ArchivePath, from: &ArchivePath, to: &ArchivePath) -> Option<ArchivePath> {
    if !within(path, from) {
        return None;
    }
    let (path, from) = if path.as_str().starts_with(from.as_str()) {
        (path.clone(), from.clone())
    } else {
        (path.to_nfc().into_owned(), from.to_nfc().into_owned())
    };
    let rest = path.as_str().strip_prefix(from.as_str())?;
    if rest.is_empty() {
        return Some(to.clone());
    }
    let rest = rest.strip_prefix('/')?;
    Some(to.join(&ArchivePath::new(rest).expect("suffix of a valid path")))
}

#[cfg(test)]
mod tests {
    use baler_core::{Data, Entry};

    use super::*;

    fn p(s: &str) -> ArchivePath {
        ArchivePath::new(s).unwrap()
    }

    fn file(path: &str) -> SourceEntry {
        SourceEntry {
            entry: Entry::file(p(path), 1),
            data: Data::None,
        }
    }

    fn dir(path: &str) -> SourceEntry {
        SourceEntry {
            entry: Entry::new(p(path), EntryKind::Dir),
            data: Data::None,
        }
    }

    fn paths(added: &[SourceEntry]) -> Vec<&str> {
        added.iter().map(|s| s.entry.path.as_str()).collect()
    }

    #[test]
    fn names_match_up_to_normalisation() {
        // Stored decomposed (as macOS tools write it), named precomposed by the user.
        let mut plan = Plan::new(vec![
            Change::Delete(p("caf\u{e9}")),
            Change::Rename {
                from: p("r\u{e9}sum\u{e9}"),
                to: p("cv"),
            },
        ])
        .unwrap();
        assert_eq!(
            plan.original(&p("cafe\u{301}/menu.txt"), false).unwrap(),
            Fate::Drop
        );
        assert_eq!(
            plan.original(&p("re\u{301}sume\u{301}/a"), false).unwrap(),
            Fate::Move(p("cv/a"))
        );
        assert_eq!(plan.original(&p("cafe"), false).unwrap(), Fate::Keep);
        assert!(plan.finish().unwrap().is_empty());
    }

    #[test]
    fn delete_and_rename_trees() {
        let mut plan = Plan::new(vec![
            Change::Delete(p("a/b")),
            Change::Rename {
                from: p("a"),
                to: p("z/a"),
            },
        ])
        .unwrap();
        assert_eq!(plan.original(&p("a/b"), true).unwrap(), Fate::Drop);
        assert_eq!(plan.original(&p("a/b/c"), false).unwrap(), Fate::Drop);
        assert_eq!(
            plan.original(&p("a/bc"), false).unwrap(),
            Fate::Move(p("z/a/bc"))
        );
        assert_eq!(plan.original(&p("ab"), false).unwrap(), Fate::Keep);
        assert_eq!(plan.trace(&p("a/x")), Some(p("z/a/x")));
        assert_eq!(plan.trace(&p("a/b/x")), None);
        assert!(plan.finish().unwrap().is_empty());
    }

    #[test]
    fn unmatched_operations_fail() {
        let mut plan = Plan::new(vec![Change::Delete(p("missing"))]).unwrap();
        plan.original(&p("other"), false).unwrap();
        assert!(plan.finish().is_err());
    }

    #[test]
    fn conflicts() {
        let add = |conflict| Change::Add {
            entries: vec![dir("d"), file("d/x"), file("y")],
            conflict,
        };
        let mut plan = Plan::new(vec![add(Conflict::Skip)]).unwrap();
        assert_eq!(plan.original(&p("d"), true).unwrap(), Fate::Keep);
        assert_eq!(plan.original(&p("d/x"), false).unwrap(), Fate::Keep);
        assert_eq!(paths(&plan.finish().unwrap()), ["y"]);

        let mut plan = Plan::new(vec![add(Conflict::Replace)]).unwrap();
        assert_eq!(plan.original(&p("d/x"), false).unwrap(), Fate::Drop);
        assert_eq!(paths(&plan.finish().unwrap()), ["d", "d/x", "y"]);

        let mut plan = Plan::new(vec![add(Conflict::Error)]).unwrap();
        assert!(plan.original(&p("d"), true).is_ok());
        assert!(matches!(
            plan.original(&p("y"), false),
            Err(Error::Exists(_))
        ));

        let mut plan = Plan::new(vec![add(Conflict::Replace)]).unwrap();
        assert!(
            plan.original(&p("y"), true).is_err(),
            "a folder cannot become a file"
        );
    }

    #[test]
    fn later_operations_apply_to_additions() {
        let mut plan = Plan::new(vec![
            Change::Add {
                entries: vec![file("new")],
                conflict: Conflict::Error,
            },
            Change::Rename {
                from: p("new"),
                to: p("renamed"),
            },
        ])
        .unwrap();
        plan.original(&p("kept"), false).unwrap();
        assert_eq!(paths(&plan.finish().unwrap()), ["renamed"]);
    }

    #[test]
    fn rename_collisions_fail() {
        let mut plan = Plan::new(vec![Change::Rename {
            from: p("a"),
            to: p("b"),
        }])
        .unwrap();
        plan.original(&p("b"), false).unwrap();
        assert!(plan.original(&p("a"), false).is_err());
        assert!(
            Plan::new(vec![Change::Rename {
                from: p("a"),
                to: p("a/b")
            }])
            .is_err()
        );
    }
}
