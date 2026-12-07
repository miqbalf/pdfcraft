//! Tombstones and Restore (PL1 §1, "Conflicts with annotations on deleted pages").
//!
//! Nothing is ever removed from the replica: a delete is `del: true` with the deleter's uid, and
//! Restore clears it. When a peer's delete hides work of mine (a comment I just wrote on a page
//! they deleted, a change to a comment they deleted, a reply to it), I am told, with Restore. The
//! notice is mine only: the other peers are not told about my work.

use std::collections::{BTreeSet, HashMap, VecDeque};

use serde_json::Value;

use crate::doc::Write;
use crate::schema::{DEL, DEL_BY, PAGE, RootName, Snapshot, has_tombs};
use crate::undo::KeyWrite;

/// The button on a notice that brings a deleted item back.
pub const RESTORE_LABEL: &str = "Restore";

/// How many of my latest written entries are remembered for the notices.
const RECENT_MAX: usize = 256;

/// A deleted page, annotation, form field or bookmark.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tomb {
    pub root: RootName,
    pub id: String,
}

/// Something the person should hear of, with Restore when it is about a deleted item.
#[derive(Clone, Debug, PartialEq)]
pub struct Notice {
    pub text: String,
    pub restore: Option<Tomb>,
}

/// "Bob deleted page 3; your comment is kept with it".
#[must_use]
pub fn page_kept_text(name: &str, page: usize) -> String {
    format!("{name} deleted page {page}; your comment is kept with it")
}

/// A comment I was still writing on a page a peer deleted: it was not posted (PX F6).
#[must_use]
pub fn draft_page_deleted_text(name: &str, page: usize) -> String {
    format!("{name} deleted page {page} while you were writing a comment on it; restore the page to post it")
}

/// A change of mine landed in a comment a peer deleted.
#[must_use]
pub fn annot_kept_text(name: &str) -> String {
    format!("{name} deleted this comment; your change is kept with it")
}

/// A reply of mine whose comment a peer deleted: it shows as a note of its own.
#[must_use]
pub fn reply_kept_text(name: &str) -> String {
    format!("{name} deleted the comment you replied to; your reply is kept as a note")
}

/// A change of mine landed in a form field or bookmark a peer deleted.
#[must_use]
pub fn item_kept_text(name: &str) -> String {
    format!("{name} deleted what you changed; your change is kept with it")
}

/// A field value from another editor that this file refused (PB2's `Applied::refused`).
#[must_use]
pub fn value_refused_text(field: &str, why: &str) -> String {
    format!("Another editor's value for the field {field} couldn't be shown here: {why}")
}

/// What the notices need: who is who, and what I wrote lately.
#[derive(Clone, Debug, Default)]
pub(crate) struct Tombs {
    /// Display names by uid, from the roster.
    pub names: HashMap<String, String>,
    /// My latest written entries (annotations, fields, bookmarks), newest last.
    pub recent: VecDeque<Tomb>,
    /// Tombstones already told about.
    pub told: BTreeSet<Tomb>,
}

impl Tombs {
    pub fn name(&self, uid: &str) -> String {
        self.names.get(uid).cloned().unwrap_or_else(|| uid.to_owned())
    }

    pub fn wrote(&mut self, t: Tomb) {
        if t.root == RootName::Pages || t.root == RootName::Info || t.root == RootName::Fields {
            return;
        }
        self.recent.retain(|x| *x != t);
        self.recent.push_back(t);
        while self.recent.len() > RECENT_MAX {
            self.recent.pop_front();
        }
    }

    /// The notices for the entries `changed` names that a peer just tombstoned.
    pub fn deletes(&mut self, snap: &Snapshot, changed: &BTreeSet<(RootName, String)>, me: &str) -> Vec<Notice> {
        let mut out = Vec::new();
        for (root, id) in changed {
            let t = Tomb { root: *root, id: id.clone() };
            let Some(e) = snap.root(*root).get(id) else { continue };
            let del = crate::schema::deleted(e);
            if !del {
                self.told.remove(&t);
                continue;
            }
            let by = e.get(DEL_BY).and_then(Value::as_str).unwrap_or("");
            if by == me || self.told.contains(&t) {
                continue;
            }
            let name = self.name(by);
            // Removed for good by a whole-document step (a redaction, a sanitize): said once,
            // with nothing to bring back.
            if crate::schema::purged(e) {
                if self.recent.contains(&t) {
                    out.push(Notice { text: purged_text(&name), restore: None });
                    self.told.insert(t);
                }
                continue;
            }
            match root {
                RootName::Pages => {
                    let mine = self
                        .recent
                        .iter()
                        .any(|r| r.root == RootName::Annots && snap.annots.get(&r.id).and_then(|a| a.get(PAGE)).and_then(Value::as_str) == Some(id));
                    if mine {
                        let n = snap.all_pages_in_order().iter().position(|p| p == id).map_or(0, |i| i + 1);
                        out.push(Notice { text: page_kept_text(&name, n), restore: Some(t.clone()) });
                        self.told.insert(t);
                    }
                }
                RootName::Annots => {
                    let replied = self
                        .recent
                        .iter()
                        .any(|r| r.root == RootName::Annots && snap.annots.get(&r.id).and_then(|a| a.get("irt")).and_then(Value::as_str) == Some(id));
                    if replied {
                        out.push(Notice { text: reply_kept_text(&name), restore: Some(t.clone()) });
                        self.told.insert(t);
                    } else if self.recent.contains(&t) {
                        out.push(Notice { text: annot_kept_text(&name), restore: Some(t.clone()) });
                        self.told.insert(t);
                    }
                }
                _ if self.recent.contains(&t) => {
                    out.push(Notice { text: item_kept_text(&name), restore: Some(t.clone()) });
                    self.told.insert(t);
                }
                _ => {}
            }
        }
        out
    }
}

/// Something this editor worked on was removed for good by `name`'s whole-document step.
#[must_use]
pub fn purged_text(name: &str) -> String {
    format!("{name} removed this for good, so it can't be brought back.")
}

/// The writes that bring `t` back, with their undo record; none when it is not deleted.
#[must_use]
pub(crate) fn restore_writes(snap: &Snapshot, t: &Tomb) -> Vec<(Write, KeyWrite)> {
    if !has_tombs(t.root) || !snap.is_deleted(t.root, &t.id) || snap.root(t.root).get(&t.id).is_some_and(crate::schema::purged) {
        return Vec::new();
    }
    let by = snap.root(t.root).get(&t.id).and_then(|e| e.get(DEL_BY)).cloned().unwrap_or(Value::Null);
    [(DEL, Value::Bool(true), Value::Bool(false)), (DEL_BY, by, Value::Null)]
        .into_iter()
        .map(|(key, before, after)| {
            let w = Write::Key { root: t.root, id: t.id.clone(), key: key.to_owned(), value: after.clone() };
            (w, KeyWrite { root: t.root, id: t.id.clone(), key: key.to_owned(), before, after })
        })
        .collect()
}
