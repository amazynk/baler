//! The entry list model: one directory's entries, filtered, sorted and
//! selected. Rows are formatted lazily, so only visible rows cost anything;
//! a folder of 100k+ entries stays smooth.

use std::{cell::RefCell, cmp::Ordering};

use baler_gui_ui::EntryRow;
use slint::{Model, ModelNotify, ModelTracker, SharedString};

use crate::{
    backend::{Entry, EntryKind},
    format::{self, Dates},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    Name,
    Size,
    Packed,
    Ratio,
    Modified,
}

impl SortColumn {
    #[must_use]
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Size,
            2 => Self::Packed,
            3 => Self::Ratio,
            4 => Self::Modified,
            _ => Self::Name,
        }
    }

    #[must_use]
    pub fn index(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Default)]
struct State {
    entries: Vec<Entry>,
    /// Indices into `entries`, in display order, after filtering.
    view: Vec<u32>,
    /// Selection flags, indexed like `entries`.
    selected: Vec<bool>,
    /// The keyboard cursor, as a view index.
    current: Option<usize>,
    /// Where shift-selection extends from, as a view index.
    anchor: Option<usize>,
    query: String,
    sort: SortColumn,
    descending: bool,
}

#[derive(Default)]
pub struct EntryModel {
    state: RefCell<State>,
    notify: ModelNotify,
    dates: Dates,
}

impl std::fmt::Debug for EntryModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryModel")
            .field("rows", &self.state.borrow().view.len())
            .finish_non_exhaustive()
    }
}

fn kind_rank(kind: EntryKind) -> u8 {
    match kind {
        EntryKind::Dir => 0,
        EntryKind::Archive => 1,
        EntryKind::File => 2,
    }
}

fn compare(a: &Entry, b: &Entry, sort: SortColumn) -> Ordering {
    let by_name = || natural(&a.name, &b.name);
    match sort {
        SortColumn::Name => by_name(),
        SortColumn::Size => a.size.cmp(&b.size).then_with(by_name),
        SortColumn::Packed => a.packed.cmp(&b.packed).then_with(by_name),
        SortColumn::Ratio => {
            let ra = format::saving(a).unwrap_or(-1.0);
            let rb = format::saving(b).unwrap_or(-1.0);
            ra.total_cmp(&rb).then_with(by_name)
        }
        SortColumn::Modified => a.modified.cmp(&b.modified).then_with(by_name),
    }
}

/// Case-insensitive order that sorts embedded numbers by value (`img2` < `img10`).
fn natural(a: &str, b: &str) -> Ordering {
    let mut ai = a.chars().peekable();
    let mut bi = b.chars().peekable();
    loop {
        match (ai.peek().copied(), bi.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let na: String = std::iter::from_fn(|| ai.next_if(char::is_ascii_digit)).collect();
                let nb: String = std::iter::from_fn(|| bi.next_if(char::is_ascii_digit)).collect();
                let (ta, tb) = (na.trim_start_matches('0'), nb.trim_start_matches('0'));
                let ord = ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(x), Some(y)) => {
                let ord = x.to_lowercase().cmp(y.to_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
                ai.next();
                bi.next();
            }
        }
    }
}

impl State {
    fn rebuild_view(&mut self) {
        // A substring, or a glob like `*.txt`; case-insensitive (the engine's matcher).
        let filter = baler_engine::NameFilter::new(&self.query);
        let mut view: Vec<u32> = (0..self.entries.len() as u32)
            .filter(|&i| {
                filter
                    .as_ref()
                    .is_none_or(|f| f.matches(&self.entries[i as usize].name))
            })
            .collect();
        let (sort, desc, entries) = (self.sort, self.descending, &self.entries);
        view.sort_by(|&x, &y| {
            let (a, b) = (&entries[x as usize], &entries[y as usize]);
            // Folders and archives stay on top whatever the direction.
            kind_rank(a.kind).cmp(&kind_rank(b.kind)).then_with(|| {
                let ord = compare(a, b, sort);
                if desc { ord.reverse() } else { ord }
            })
        });
        self.view = view;
    }

    fn entry_at(&self, row: usize) -> Option<&Entry> {
        self.view.get(row).map(|&i| &self.entries[i as usize])
    }

    fn is_selected(&self, row: usize) -> bool {
        self.view
            .get(row)
            .is_some_and(|&i| self.selected[i as usize])
    }

    fn set_row(&mut self, row: usize, on: bool) {
        if let Some(&i) = self.view.get(row) {
            self.selected[i as usize] = on;
        }
    }
}

impl EntryModel {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the listing; keeps the query and sort, clears the selection.
    pub fn set_entries(&self, entries: Vec<Entry>) {
        {
            let mut s = self.state.borrow_mut();
            s.selected = vec![false; entries.len()];
            s.entries = entries;
            s.current = None;
            s.anchor = None;
            s.rebuild_view();
        }
        self.notify.reset();
    }

    pub fn set_query(&self, query: &str) {
        {
            let mut s = self.state.borrow_mut();
            if s.query == query {
                return;
            }
            let current = s.current.and_then(|r| s.view.get(r).copied());
            query.clone_into(&mut s.query);
            s.rebuild_view();
            // Keep the cursor on the same entry, or move it to the first match.
            s.current = current
                .and_then(|c| s.view.iter().position(|&i| i == c))
                .or(if s.view.is_empty() { None } else { Some(0) });
            s.anchor = s.current;
        }
        self.notify.reset();
    }

    pub fn query(&self) -> String {
        self.state.borrow().query.clone()
    }

    pub fn set_sort(&self, sort: SortColumn, descending: bool) {
        {
            let mut s = self.state.borrow_mut();
            let current = s.current.and_then(|r| s.view.get(r).copied());
            s.sort = sort;
            s.descending = descending;
            s.rebuild_view();
            s.current = current.and_then(|c| s.view.iter().position(|&i| i == c));
            s.anchor = s.current;
        }
        self.notify.reset();
    }

    pub fn sort(&self) -> (SortColumn, bool) {
        let s = self.state.borrow();
        (s.sort, s.descending)
    }

    /// Applies a selection change, notifying only the rows that changed.
    fn update(&self, change: impl FnOnce(&mut State)) {
        let mut s = self.state.borrow_mut();
        let before: Vec<bool> = (0..s.view.len()).map(|r| s.is_selected(r)).collect();
        let old_current = s.current;
        change(&mut s);
        let mut changed: Vec<usize> = (0..s.view.len())
            .filter(|&r| before[r] != s.is_selected(r))
            .collect();
        changed.extend(old_current);
        changed.extend(s.current);
        drop(s);
        if changed.len() > 512 {
            self.notify.reset();
        } else {
            changed.sort_unstable();
            changed.dedup();
            for r in changed {
                self.notify.row_changed(r);
            }
        }
    }

    /// A click: plain selects one, ctrl toggles, shift extends from the anchor.
    pub fn press(&self, row: usize, toggle: bool, extend: bool) {
        self.update(|s| {
            if row >= s.view.len() {
                return;
            }
            if extend {
                let anchor = s.anchor.unwrap_or(row);
                if !toggle {
                    s.selected.fill(false);
                }
                for r in anchor.min(row)..=anchor.max(row) {
                    s.set_row(r, true);
                }
            } else if toggle {
                let on = !s.is_selected(row);
                s.set_row(row, on);
                s.anchor = Some(row);
            } else {
                s.selected.fill(false);
                s.set_row(row, true);
                s.anchor = Some(row);
            }
            s.current = Some(row);
        });
    }

    /// Moves the cursor by `delta` rows; shift extends the selection.
    pub fn move_cursor(&self, delta: i64, extend: bool) {
        let row = {
            let s = self.state.borrow();
            if s.view.is_empty() {
                return;
            }
            let last = s.view.len() as i64 - 1;
            match s.current {
                None if delta < 0 => last,
                None => 0,
                Some(c) => (c as i64 + delta).clamp(0, last),
            }
        };
        self.press(row as usize, false, extend);
    }

    pub fn select_all(&self) {
        self.update(|s| {
            for i in s.view.clone() {
                s.selected[i as usize] = true;
            }
        });
    }

    /// Puts the cursor on the entry called `name`, selecting it.
    pub fn focus_name(&self, name: &str) {
        let row = {
            let s = self.state.borrow();
            s.view
                .iter()
                .position(|&i| s.entries[i as usize].name == name)
        };
        if let Some(row) = row {
            self.press(row, false, false);
        }
    }

    pub fn current_row(&self) -> Option<usize> {
        self.state.borrow().current
    }

    pub fn current(&self) -> Option<Entry> {
        let s = self.state.borrow();
        s.current.and_then(|r| s.entry_at(r)).cloned()
    }

    pub fn entry(&self, row: usize) -> Option<Entry> {
        self.state.borrow().entry_at(row).cloned()
    }

    /// Selected entries in display order.
    pub fn selected(&self) -> Vec<Entry> {
        let s = self.state.borrow();
        s.view
            .iter()
            .filter(|&&i| s.selected[i as usize])
            .map(|&i| s.entries[i as usize].clone())
            .collect()
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.state.borrow().entries.clone()
    }

    pub fn len_all(&self) -> usize {
        self.state.borrow().entries.len()
    }
}

impl Model for EntryModel {
    type Data = EntryRow;

    fn row_count(&self) -> usize {
        self.state.borrow().view.len()
    }

    fn row_data(&self, row: usize) -> Option<EntryRow> {
        let s = self.state.borrow();
        let e = s.entry_at(row)?;
        let is_dir = e.kind == EntryKind::Dir;
        let meta = match &e.path {
            // A search result: say which folder it is in (nothing for the top level).
            Some(path) => match path.rsplit_once('/') {
                Some((folder, _)) => format!("{folder} · {}", format::meta(e)),
                None => format::meta(e),
            },
            None => format::meta(e),
        };
        Some(EntryRow {
            name: e.name.as_str().into(),
            meta: meta.into(),
            kind: match e.kind {
                EntryKind::Dir => 0,
                EntryKind::File => 1,
                EntryKind::Archive => 2,
            },
            size: if is_dir {
                SharedString::new()
            } else {
                format::size(e.size).into()
            },
            packed: if is_dir {
                SharedString::new()
            } else {
                e.packed.map_or_default(format::size).into()
            },
            ratio: if is_dir {
                0.0
            } else {
                format::saving(e).unwrap_or(0.0)
            },
            ratio_text: format::ratio_text(e).into(),
            date: self.dates.short(e.modified).into(),
            selected: s.is_selected(row),
            current: s.current == Some(row),
            encrypted: e.encrypted,
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, kind: EntryKind) -> Entry {
        Entry {
            name: name.into(),
            kind,
            format: None,
            size: 1,
            packed: None,
            method: None,
            modified: None,
            mode: None,
            crc32: None,
            encrypted: false,
            children: None,
            comment: None,
            path: None,
        }
    }

    #[test]
    fn folders_first_then_natural_order() {
        let m = EntryModel::new();
        m.set_entries(vec![
            entry("img10", EntryKind::File),
            entry("img2", EntryKind::File),
            entry("z", EntryKind::Dir),
        ]);
        let names: Vec<_> = (0..m.row_count())
            .map(|r| m.entry(r).unwrap().name)
            .collect();
        assert_eq!(names, ["z", "img2", "img10"]);
    }

    #[test]
    fn filter_and_range_select() {
        let m = EntryModel::new();
        m.set_entries(
            (0..10)
                .map(|i| entry(&format!("f{i}"), EntryKind::File))
                .collect(),
        );
        m.press(2, false, false);
        m.press(5, false, true);
        assert_eq!(m.selected().len(), 4);
        m.set_query("f1");
        assert_eq!(m.row_count(), 1);
        m.set_query("F?");
        assert_eq!(m.row_count(), 10);
        m.set_query("*9");
        assert_eq!(m.row_count(), 1);
    }

    #[test]
    fn filters_a_big_folder_quickly() {
        let m = EntryModel::new();
        m.set_entries(
            (0..100_000)
                .map(|i| {
                    entry(
                        &format!("IMG_{i:06}.{}", ["jpg", "png", "txt"][i % 3]),
                        EntryKind::File,
                    )
                })
                .collect(),
        );
        let start = std::time::Instant::now();
        m.set_query("*.TXT");
        let globbed = m.row_count();
        m.set_query("img_0420");
        let substring = m.row_count();
        let took = start.elapsed();
        assert_eq!((globbed, substring), (33_333, 100));
        // Includes re-sorting the view; generous for debug builds on a loaded machine.
        assert!(took.as_millis() < 3000, "filtering took {took:?}");
        eprintln!("filtering 100k entries twice: {took:?}");
    }
}
