//! Undo of my own changes (PL1 §1, "Undo"): each local change is one group of key writes, with
//! the value before and the value I wrote. Undo writes a key back only while it still holds my
//! value; a key someone changed since is skipped, and the person is told. Undoing my page delete
//! is a Restore; undoing a Restore deletes again. Redo mirrors undo.
//!
//! The yrs undo manager is not used for these keys: its undo of a map key would bring back an
//! older value over a peer's newer one in some orders, and it can't say what it skipped.

use pdfcraft_engine::Label;
use serde_json::Value;

use crate::doc::Write;
use crate::schema::{RootName, Snapshot};

/// Part of an Undo was skipped because another editor changed it since.
pub const UNDO_SKIPPED_TEXT: &str = "Someone else changed part of this since, so that part wasn't undone.";

/// What the Edit menu calls a step with no label of its own.
pub const FALLBACK_LABEL: &str = "Live change";

/// What a content write of an undo step holds once the base moved (never a real value).
const STALE: &str = "\u{0}stale";

/// The most groups kept for Undo.
const MAX_GROUPS: usize = 200;

/// One key I wrote: `before` and `after` are JSON (null: absent).
#[derive(Clone, Debug, PartialEq)]
pub struct KeyWrite {
    pub root: RootName,
    pub id: String,
    pub key: String,
    pub before: Value,
    pub after: Value,
}

/// One undo step.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Group {
    pub writes: Vec<KeyWrite>,
    /// What the Edit menu calls it.
    pub label: Option<Label>,
}

/// What [`run`] wrote.
pub(crate) struct Ran {
    pub writes: Vec<Write>,
    pub inverse: Group,
    pub skipped: usize,
}

/// Run `g` backwards against `snap`: each key that still holds `after` goes back to `before`.
pub(crate) fn run(snap: &Snapshot, g: &Group) -> Ran {
    let mut writes = Vec::new();
    let mut inverse = Group { writes: Vec::new(), label: g.label.clone() };
    let mut skipped = 0;
    for w in g.writes.iter().rev() {
        let now = snap.root(w.root).get(&w.id).and_then(|e| e.get(&w.key)).cloned().unwrap_or(Value::Null);
        if now != w.after {
            skipped += 1;
            continue;
        }
        writes.push(Write::Key { root: w.root, id: w.id.clone(), key: w.key.clone(), value: w.before.clone() });
        inverse.writes.push(KeyWrite { root: w.root, id: w.id.clone(), key: w.key.clone(), before: w.after.clone(), after: w.before.clone() });
    }
    inverse.writes.reverse();
    Ran { writes, inverse, skipped }
}

/// My groups for Undo and Redo.
#[derive(Clone, Debug, Default)]
pub struct UndoLog {
    undo: Vec<Group>,
    redo: Vec<Group>,
}

impl UndoLog {
    /// A new change of mine: a step, and the redo stack empties.
    pub fn record(&mut self, g: Group) {
        if g.writes.is_empty() {
            return;
        }
        self.undo.push(g);
        if self.undo.len() > MAX_GROUPS {
            self.undo.remove(0);
        }
        self.redo.clear();
    }

    pub(crate) fn take(&mut self, redo: bool) -> Option<Group> {
        if redo { self.redo.pop() } else { self.undo.pop() }
    }

    /// The step `inverse` went to the other stack.
    pub(crate) fn done(&mut self, redo: bool, inverse: Group) {
        if inverse.writes.is_empty() {
            return;
        }
        if redo { self.undo.push(inverse) } else { self.redo.push(inverse) }
    }

    /// Put `g`, taken with [`Self::take`] but not run (a step that was refused), back where it was.
    pub(crate) fn put_back(&mut self, redo: bool, g: Group) {
        if redo { self.redo.push(g) } else { self.undo.push(g) }
    }

    /// After the room moved to another base file, page content steps can no longer put "the
    /// page as in the file" back (the file now holds every package): their content writes are
    /// marked so Undo and Redo skip them with the usual notice instead of doing nothing.
    pub(crate) fn content_stale(&mut self, is_content: impl Fn(&Group) -> bool) {
        for g in self.undo.iter_mut().chain(self.redo.iter_mut()).filter(|g| is_content(g)) {
            for w in g.writes.iter_mut().filter(|w| w.root == crate::schema::RootName::Pages && w.key == crate::schema::CONTENT) {
                w.after = Value::from(STALE);
            }
        }
    }

    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }

    #[must_use]
    pub fn can(&self, redo: bool) -> bool {
        if redo { !self.redo.is_empty() } else { !self.undo.is_empty() }
    }

    /// The labels of every step Undo (or Redo) can take, the next one last.
    #[must_use]
    pub fn labels(&self, redo: bool) -> Vec<Label> {
        let stack = if redo { &self.redo } else { &self.undo };
        stack.iter().map(|g| g.label.clone().unwrap_or_else(|| Label::of(FALLBACK_LABEL))).collect()
    }

    /// The label of the step Undo (or Redo) would take.
    #[must_use]
    pub fn next_label(&self, redo: bool) -> Option<Label> {
        let g = if redo { self.redo.last() } else { self.undo.last() }?;
        Some(g.label.clone().unwrap_or_else(|| Label::of(FALLBACK_LABEL)))
    }
}
