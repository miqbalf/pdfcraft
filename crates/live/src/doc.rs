//! [`PdfDoc`]: the room's yrs document in the `pdfcraft/1` schema ([`crate::schema`]).
//!
//! Six root maps of entries (id -> map of key -> value). Reads are defensive: an entry that is
//! not a map is skipped, a nested map where a value belongs reads as null, so a peer's junk is
//! never a panic. Local writes are untracked: undo is PdfCraft's own log ([`crate::undo`]), which
//! undoes a key only while it still holds my value.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use craft_collab::replica::{REMOTE, UNTRACKED, integrate, to_any};
use craft_collab::yrs::types::{Event, PathSegment};
use craft_collab::yrs::{Any, DeepObservable, Doc, GetString, Map, MapPrelim, MapRef, Out, ReadTxn, Text, TextPrelim, Transact, TransactionMut};
use craft_collab::{LiveError, Replica, YReplica};
use serde_json::Value;

use crate::blob::{b64_decode, b64_encode};
use crate::schema::{CONTENT, Entry, MAX_ID_LEN, Root, RootName, Snapshot, is_text_key};

const OBSERVER: &str = "pdfcraft-live/changes";

/// What one remote update changed: an entry of a root (new, or any key of it).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PdfChange {
    pub root: RootName,
    pub id: String,
}

/// One write of a local transaction.
#[derive(Clone, Debug, PartialEq)]
pub enum Write {
    /// A new entry, its keys in key order (one call per key).
    Put { root: RootName, id: String, entry: Entry },
    /// One key of an entry (made when missing). A text key (`contents`) is spliced as a YText.
    Key { root: RootName, id: String, key: String, value: Value },
}

impl Write {
    /// An upper bound of what the write puts in an update, for the budget.
    #[must_use]
    pub fn size(&self) -> usize {
        let v = |v: &Value| serde_json::to_vec(v).map_or(usize::MAX / 4, |b| b.len());
        match self {
            Write::Put { id, entry, .. } => id.len() + entry.iter().map(|(k, x)| k.len() + v(x) + 8).sum::<usize>() + 16,
            Write::Key { id, key, value, .. } => id.len() + key.len() + v(value) + 16,
        }
    }
}

/// The room's replica.
pub struct PdfDoc {
    y: YReplica,
    roots: [MapRef; 6],
    seen: Arc<Mutex<Vec<PdfChange>>>,
    /// The whole document as plain values, kept in step with every change: each change re-reads
    /// only the entries it touched (FX3: a whole read per remote batch, and one per frame in
    /// the content step, was most of a remote apply once a room held hundreds of comments).
    view: Arc<Snapshot>,
    /// Whole-document reads since this replica was made (the view's first read), for tests.
    whole_reads: usize,
}

fn roots_of(doc: &Doc) -> [MapRef; 6] {
    RootName::ALL.map(|r| doc.get_or_insert_map(r.key()))
}

fn push_seen(sink: &Mutex<Vec<PdfChange>>, found: Vec<PdfChange>) {
    sink.lock().unwrap_or_else(PoisonError::into_inner).extend(found);
}

fn seen_in(txn: &TransactionMut, e: &Event, root: RootName) -> Vec<PdfChange> {
    let path = e.path();
    match path.front() {
        None => match e {
            Event::Map(m) => m.keys(txn).keys().filter(|k| k.len() <= MAX_ID_LEN).map(|k| PdfChange { root, id: k.to_string() }).collect(),
            _ => Vec::new(),
        },
        Some(PathSegment::Key(k)) if k.len() <= MAX_ID_LEN => vec![PdfChange { root, id: k.to_string() }],
        Some(_) => Vec::new(),
    }
}

/// A stored value as JSON. Bytes (a page's inline content package, lane PO) read as base64 text,
/// so a snapshot stays one string per package rather than a number per byte.
fn json_of(a: &Any) -> Value {
    match a {
        Any::Buffer(b) => Value::String(b64_encode(b)),
        Any::Array(items) => Value::Array(items.iter().map(json_of).collect()),
        Any::Map(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), json_of(v))).collect()),
        other => craft_collab::replica::to_json(other),
    }
}

/// A page's `content` as stored: a package's `inline` base64 text goes in as bytes.
fn content_any(v: &Value) -> Any {
    let Value::Object(m) = v else { return to_any(v) };
    let Some(bytes) = m.get(crate::content::INLINE).and_then(Value::as_str).and_then(b64_decode) else { return to_any(v) };
    let mut out: std::collections::HashMap<String, Any> = m.iter().map(|(k, x)| (k.clone(), to_any(x))).collect();
    out.insert(crate::content::INLINE.to_owned(), Any::Buffer(bytes.into()));
    Any::Map(Arc::new(out))
}

/// A value read from an entry key.
fn read_out<T: ReadTxn>(txn: &T, o: Out) -> Value {
    match o {
        Out::Any(a) => json_of(&a),
        Out::YText(t) => Value::String(t.get_string(txn)),
        _ => Value::Null,
    }
}

fn read_entry<T: ReadTxn>(txn: &T, m: &MapRef) -> Entry {
    m.iter(txn).filter(|(k, _)| k.len() <= MAX_ID_LEN).map(|(k, o)| (k.to_owned(), read_out(txn, o))).collect()
}

/// Put a JSON value under `key` of `entry`, a text key as a YText.
fn put_value(txn: &mut TransactionMut, entry: &MapRef, root: RootName, key: &str, value: &Value) {
    match value {
        Value::String(s) if is_text_key(root, key) => {
            let t = entry.insert(txn, key, TextPrelim::new(""));
            t.insert(txn, 0, s);
        }
        v if root == RootName::Pages && key == CONTENT => {
            entry.insert(txn, key, content_any(v));
        }
        v => {
            entry.insert(txn, key, to_any(v));
        }
    }
}

/// Byte offset of char `n` of `s` (its end past the last).
fn byte_of(s: &str, n: usize) -> u32 {
    u32::try_from(s.char_indices().nth(n).map_or(s.len(), |(b, _)| b)).unwrap_or(u32::MAX)
}

/// Splice `text` from what it holds to `to`: the common prefix and suffix stay, so concurrent
/// typing elsewhere in it merges.
fn splice<T: Text + GetString>(txn: &mut TransactionMut, text: &T, to: &str) {
    let from = text.get_string(txn);
    if from == to {
        return;
    }
    let a: Vec<char> = from.chars().collect();
    let b: Vec<char> = to.chars().collect();
    let pre = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..].iter().rev().zip(b[pre..].iter().rev()).take_while(|(x, y)| x == y).count();
    let start = byte_of(&from, pre);
    let end = byte_of(&from, a.len() - suf);
    if end > start {
        text.remove_range(txn, start, end - start);
    }
    let insert: String = b[pre..b.len() - suf].iter().collect();
    if !insert.is_empty() {
        text.insert(txn, start, &insert);
    }
}

impl PdfDoc {
    fn assemble(doc: Doc, client: Option<u32>) -> PdfDoc {
        let roots = roots_of(&doc);
        let seen = Arc::new(Mutex::new(Vec::new()));
        for (r, map) in RootName::ALL.into_iter().zip(&roots) {
            let sink = Arc::clone(&seen);
            map.observe_deep(OBSERVER, move |txn, events| {
                let found: Vec<PdfChange> = events.iter().flat_map(|e| seen_in(txn, e, r)).collect();
                push_seen(&sink, found);
            });
        }
        // Undo is the mapping's own log; the manager tracks nothing this crate writes.
        let y = YReplica::assemble(doc, client, |_, _| {});
        let mut d = PdfDoc { y, roots, seen, view: Arc::new(Snapshot::default()), whole_reads: 0 };
        d.view = Arc::new(d.read_whole());
        d
    }

    /// The changes since the last call; the view is brought in line with them first.
    fn settle(&mut self) -> Vec<PdfChange> {
        let seen: BTreeSet<PdfChange> = std::mem::take(&mut *self.seen.lock().unwrap_or_else(PoisonError::into_inner)).into_iter().collect();
        if !seen.is_empty() {
            let txn = self.y.doc().transact();
            let view = Arc::make_mut(&mut self.view);
            for c in &seen {
                let entry = match self.roots[RootName::ALL.iter().position(|r| *r == c.root).unwrap_or(0)].get(&txn, &c.id) {
                    Some(Out::YMap(m)) => Some(read_entry(&txn, &m)),
                    _ => None,
                };
                let root = view.root_mut(c.root);
                match entry {
                    Some(e) => {
                        root.insert(c.id.clone(), e);
                    }
                    None => {
                        root.remove(&c.id);
                    }
                }
            }
        }
        seen.into_iter().collect()
    }

    /// Every entry read from the yrs document again (what the view is kept equal to).
    fn read_whole(&mut self) -> Snapshot {
        self.whole_reads += 1;
        self.read_fresh()
    }

    /// The whole document read from the yrs document, not from the view: what
    /// [`PdfDoc::snapshot`] must always equal (tests check it).
    #[must_use]
    pub fn read_fresh(&self) -> Snapshot {
        let txn = self.y.doc().transact();
        let mut s = Snapshot::default();
        for r in RootName::ALL {
            let root: Root = self
                .map(r)
                .iter(&txn)
                .filter(|(k, _)| k.len() <= MAX_ID_LEN)
                .filter_map(|(k, o)| match o {
                    Out::YMap(m) => Some((k.to_owned(), read_entry(&txn, &m))),
                    _ => None,
                })
                .collect();
            *s.root_mut(r) = root;
        }
        s
    }

    /// How many times this replica read the whole yrs document: once when made, then never
    /// (changes re-read only their entries).
    #[must_use]
    pub fn whole_reads(&self) -> usize {
        self.whole_reads
    }

    fn map(&self, root: RootName) -> &MapRef {
        &self.roots[RootName::ALL.iter().position(|r| *r == root).unwrap_or(0)]
    }

    /// The whole document as plain values (a copy of [`PdfDoc::view`]).
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        (*self.view).clone()
    }

    /// The whole document as plain values, as kept in step with each change: no read of the
    /// yrs document and no copy.
    #[must_use]
    pub fn view(&self) -> &Snapshot {
        &self.view
    }

    /// [`PdfDoc::view`] as a handle that outlives a borrow of the replica. Drop it before the
    /// replica changes again, or that change copies the whole view.
    #[must_use]
    pub fn view_handle(&self) -> Arc<Snapshot> {
        Arc::clone(&self.view)
    }

    /// One entry.
    #[must_use]
    pub fn entry(&self, root: RootName, id: &str) -> Option<Entry> {
        let txn = self.y.doc().transact();
        match self.map(root).get(&txn, id) {
            Some(Out::YMap(m)) => Some(read_entry(&txn, &m)),
            _ => None,
        }
    }

    /// The encoded size of the whole state.
    #[must_use]
    pub fn state_bytes(&self) -> usize {
        self.y.state().len()
    }

    /// The relay-granted space, once set.
    #[must_use]
    pub fn client(&self) -> Option<u32> {
        self.y.client()
    }

    /// Run `writes` as one local, untracked transaction; its update. Nothing is written on a
    /// damaged replica or before a space was granted.
    pub fn write(&mut self, writes: &[Write]) -> Result<Vec<u8>, LiveError> {
        if self.y.damaged() {
            return Err(LiveError::Damaged);
        }
        if self.y.client().is_none() {
            return Err(LiveError::NoClient);
        }
        let update = {
            let mut txn = self.y.doc().transact_mut_with(UNTRACKED);
            for w in writes {
                self.apply_write(&mut txn, w);
            }
            txn.encode_update_v1()
        };
        self.settle();
        Ok(update)
    }

    fn apply_write(&self, txn: &mut TransactionMut, w: &Write) {
        match w {
            Write::Put { root, id, entry } => {
                let m = self.map(*root).insert(txn, id.as_str(), MapPrelim::default());
                for (k, v) in entry {
                    put_value(txn, &m, *root, k, v);
                }
            }
            Write::Key { root, id, key, value } => {
                let m = match self.map(*root).get(txn, id) {
                    Some(Out::YMap(m)) => m,
                    _ => self.map(*root).insert(txn, id.as_str(), MapPrelim::default()),
                };
                match (m.get(txn, key), value) {
                    (Some(Out::YText(t)), Value::String(s)) if is_text_key(*root, key) => splice(txn, &t, s),
                    _ => put_value(txn, &m, *root, key, value),
                }
            }
        }
    }
}

impl Replica for PdfDoc {
    type Change = PdfChange;
    type Seed = Snapshot;

    /// The seed as client 0, in one transaction: each root in [`RootName::ALL`] order, its
    /// entries in id order, each entry's keys in key order, one call per key.
    fn seeded(seed: &Snapshot) -> Result<PdfDoc, LiveError> {
        let doc = YReplica::seed_doc();
        let roots = roots_of(&doc);
        {
            let mut txn = doc.transact_mut_with(REMOTE);
            for (r, map) in RootName::ALL.into_iter().zip(&roots) {
                for (id, entry) in seed.root(r) {
                    let m = map.insert(&mut txn, id.as_str(), MapPrelim::default());
                    for (k, v) in entry {
                        put_value(&mut txn, &m, r, k, v);
                    }
                }
            }
        }
        Ok(PdfDoc::assemble(doc, None))
    }

    fn from_state(state: &[u8]) -> Result<PdfDoc, LiveError> {
        let doc = YReplica::seed_doc();
        integrate(&doc, state)?;
        Ok(PdfDoc::assemble(doc, None))
    }

    fn set_client(&mut self, space: u32) -> Result<(), LiveError> {
        if space == 0 || self.y.client() == Some(space) {
            return Ok(());
        }
        let doc = self.y.rebuilt(space)?;
        let old = std::mem::replace(self, PdfDoc::assemble(doc, Some(space)));
        self.y.carry_marks(&old.y);
        Ok(())
    }

    fn apply(&mut self, update: &[u8]) -> Result<Vec<PdfChange>, LiveError> {
        self.settle();
        let r = self.y.apply(update);
        let seen = self.settle();
        r.map(|()| seen)
    }

    fn apply_state(&mut self, update: &[u8]) -> Result<Vec<PdfChange>, LiveError> {
        self.settle();
        let r = self.y.apply_state(update);
        let seen = self.settle();
        r.map(|()| seen)
    }

    fn state(&self) -> Vec<u8> {
        self.y.state()
    }

    /// Never: undo is PdfCraft's own log ([`crate::undo`]).
    fn undo(&mut self) -> Option<Vec<u8>> {
        None
    }

    fn redo(&mut self) -> Option<Vec<u8>> {
        None
    }

    fn damaged(&self) -> bool {
        self.y.damaged()
    }

    fn needs_resync(&self) -> bool {
        self.y.needs_resync()
    }
}
