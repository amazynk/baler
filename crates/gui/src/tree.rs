//! The sidebar tree: folders and nested archives of the open archive, loaded
//! level by level and cached.

use std::collections::{HashMap, HashSet};

use crate::backend::{Entry, EntryKind, Location};

/// A folder inside some (possibly nested) archive.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Place {
    pub loc: Location,
    /// `""` for the archive root.
    pub dir: String,
}

impl Place {
    #[must_use]
    pub fn root(loc: Location) -> Self {
        Self {
            loc,
            dir: String::new(),
        }
    }

    /// The place reached by opening `entry` from here.
    #[must_use]
    pub fn child(&self, entry: &Entry) -> Self {
        let path = self.path_of(&entry.name);
        match entry.kind {
            EntryKind::Archive => Self::root(self.loc.join(&path)),
            _ => Self {
                loc: self.loc.clone(),
                dir: path,
            },
        }
    }

    /// The path of `name` inside the innermost archive.
    #[must_use]
    pub fn path_of(&self, name: &str) -> String {
        if self.dir.is_empty() {
            name.to_owned()
        } else {
            format!("{}/{name}", self.dir)
        }
    }

    /// The folder (or archive) containing this one; `None` at the outer root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if let Some((up, _)) = self.dir.rsplit_once('/') {
            return Some(Self {
                loc: self.loc.clone(),
                dir: up.to_owned(),
            });
        }
        if !self.dir.is_empty() {
            return Some(Self::root(self.loc.clone()));
        }
        let mut loc = self.loc.clone();
        let inner = loc.nested.pop()?;
        let dir = inner.rsplit_once('/').map_or_default(|(d, _)| d.to_owned());
        Some(Self { loc, dir })
    }

    /// The label for this place: the folder or archive name.
    #[must_use]
    pub fn label(&self) -> String {
        match self.dir.rsplit_once('/') {
            Some((_, last)) => last.to_owned(),
            None if !self.dir.is_empty() => self.dir.clone(),
            None => self.loc.name(),
        }
    }

    /// Every place from the outer archive root down to this one, inclusive.
    #[must_use]
    pub fn ancestors(&self) -> Vec<Self> {
        let mut chain = vec![self.clone()];
        let mut at = self.clone();
        while let Some(up) = at.parent() {
            chain.push(up.clone());
            at = up;
        }
        chain.reverse();
        chain
    }
}

#[derive(Clone, Debug)]
pub struct Node {
    pub label: String,
    pub place: Place,
    pub is_archive: bool,
    pub expandable: bool,
}

/// One visible row of the tree.
#[derive(Clone, Debug)]
pub struct Row {
    pub node: Node,
    pub depth: usize,
    pub expanded: bool,
}

#[derive(Debug, Default)]
pub struct Tree {
    root: Option<Node>,
    children: HashMap<Place, Vec<Node>>,
    expanded: HashSet<Place>,
    rows: Vec<Row>,
}

impl Tree {
    #[must_use]
    pub fn new(root: Location) -> Self {
        let place = Place::root(root);
        let node = Node {
            label: place.label(),
            place,
            is_archive: true,
            expandable: true,
        };
        let mut tree = Self {
            root: Some(node),
            ..Self::default()
        };
        tree.flatten();
        tree
    }

    #[must_use]
    pub fn is_loaded(&self, place: &Place) -> bool {
        self.children.contains_key(place)
    }

    /// Stores the folders and archives found in `place`.
    pub fn set_children(&mut self, place: &Place, entries: &[Entry]) {
        let mut nodes: Vec<Node> = entries
            .iter()
            .filter(|e| e.kind != EntryKind::File)
            .map(|e| Node {
                label: e.name.clone(),
                place: place.child(e),
                is_archive: e.kind == EntryKind::Archive,
                expandable: e.kind == EntryKind::Archive || e.children != Some(0),
            })
            .collect();
        nodes.sort_by(|a, b| {
            a.is_archive
                .cmp(&b.is_archive)
                .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
        });
        self.children.insert(place.clone(), nodes);
        self.flatten();
    }

    /// Forgets cached children (after edits).
    pub fn invalidate(&mut self, place: &Place) {
        self.children.remove(place);
    }

    /// Expands every ancestor of `place`, and `place` itself.
    pub fn reveal(&mut self, place: &Place) {
        self.expanded.extend(place.ancestors());
        self.flatten();
    }

    pub fn set_expanded(&mut self, place: &Place, on: bool) {
        if on {
            self.expanded.insert(place.clone());
        } else {
            self.expanded.remove(place);
        }
        self.flatten();
    }

    #[must_use]
    pub fn is_expanded(&self, place: &Place) -> bool {
        self.expanded.contains(place)
    }

    /// Places on the way to `place` whose children aren't loaded yet.
    #[must_use]
    pub fn missing(&self, place: &Place) -> Vec<Place> {
        place
            .ancestors()
            .into_iter()
            .filter(|p| !self.is_loaded(p))
            .collect()
    }

    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    fn flatten(&mut self) {
        self.rows.clear();
        if let Some(root) = self.root.clone() {
            self.push(root, 0);
        }
    }

    fn push(&mut self, node: Node, depth: usize) {
        let expanded =
            self.expanded.contains(&node.place) && self.children.contains_key(&node.place);
        let kids = if expanded {
            self.children.get(&node.place).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut node = node;
        if self.children.get(&node.place).is_some_and(Vec::is_empty) {
            node.expandable = false;
        }
        self.rows.push(Row {
            node,
            depth,
            expanded,
        });
        for kid in kids {
            self.push(kid, depth + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestors_cross_archives() {
        let loc = Location::new("/b.tar.zst").join("web/site.zip");
        let p = Place {
            loc,
            dir: "assets/css".into(),
        };
        let labels: Vec<_> = p.ancestors().iter().map(Place::label).collect();
        assert_eq!(labels, ["b.tar.zst", "web", "site.zip", "assets", "css"]);
    }
}
