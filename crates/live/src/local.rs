//! A local edit as replica writes: the engine's object graphs before and after it are read
//! ([`crate::read`]) and compared, root by root.
//!
//! - A changed key is one write (latest wins per key).
//! - A new page, annotation, field or bookmark gets a live id minted in this peer's space
//!   (`(space << 32) | n`), written back into the engine afterwards ([`Mint`]).
//! - Something gone is a tombstone (`del`, `delBy`), never a removal.
//! - Order changes are moves: the items whose relative order held keep their order keys (a
//!   longest increasing run); every other one gets a new key between its neighbours as the
//!   replica has them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pdfcraft_annot::live::AnnotId;
use pdfcraft_cos::ObjRef;
use pdfcraft_engine::{Edit, Scope};
use pdfcraft_forms::live::FieldId;
use pdfcraft_organize::PageId;
use pdfcraft_organize::live_order::between;
use serde_json::{Value, json};

use crate::app::EDIT_TOO_LARGE_TEXT;
use crate::doc::Write;
use crate::gate::CONTENT_IN_PO_TEXT;
use crate::kind::Local;
use crate::read::read_changed;
use crate::schema::{
    CALC, CONTENT, CONTENT_BASE, CONTENT_BLANK, CONTENT_DUP, DEL, DEL_BY, DEST, Entry, FIELD, PAGE, PARENT, POS, RootName, Snapshot, TAB, VALUE,
    has_tombs, is_live_id, is_order_key, live_id,
};
use crate::tomb::Tomb;
use crate::undo::KeyWrite;

/// A live id minted for a new object of this peer's engine, to write back into it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Mint {
    pub root: RootName,
    pub at: ObjRef,
    /// The id the engine knows it by until the live id is written back.
    pub from: String,
    pub id: String,
}

/// What one local edit writes.
#[derive(Debug, Default)]
pub(crate) struct Plan {
    pub writes: Vec<Write>,
    pub undo: Vec<KeyWrite>,
    pub mints: Vec<Mint>,
    pub wrote: Vec<Tomb>,
}

/// What the planner needs from the mapping.
pub(crate) struct Ctx<'a> {
    pub space: u32,
    pub next: &'a mut u32,
    pub uid: &'a str,
    pub replica: &'a Snapshot,
    /// Ids minted earlier in this batch, not yet in the engine.
    pub minted: &'a [Mint],
    /// A whole-document step (lane P1): new pages take their content from the new base.
    pub step: bool,
}

impl Ctx<'_> {
    /// A fresh live id: never one any root of the replica holds (a file saved from an earlier
    /// room may hold ids of the same space).
    fn mint(&mut self, taken: &HashSet<String>) -> String {
        loop {
            let n = *self.next;
            *self.next = self.next.saturating_add(1);
            let id = live_id(self.space, n);
            if !taken.contains(&id) && RootName::ALL.iter().all(|r| !self.replica.root(*r).contains_key(&id)) {
                return id;
            }
            if n == u32::MAX {
                return id;
            }
        }
    }
}

/// The roots an edit of `scope` may change.
pub(crate) fn roots_for(scope: Scope) -> Vec<RootName> {
    match scope {
        Scope::Comments | Scope::Links => vec![RootName::Annots],
        Scope::Form => vec![RootName::Fields, RootName::Forms, RootName::Annots],
        Scope::Metadata => vec![RootName::Info, RootName::Outline],
        _ => RootName::ALL.to_vec(),
    }
}

fn obj_of(root: RootName, id: &str) -> Option<ObjRef> {
    match root {
        RootName::Pages => PageId::parse(id)?.obj_ref(),
        RootName::Annots => match id.parse::<AnnotId>().ok()? {
            AnnotId::Obj(r) => Some(r),
            _ => None,
        },
        RootName::Forms => match id.parse::<FieldId>().ok()? {
            FieldId::Obj(r) => Some(r),
            FieldId::Live(_) => None,
        },
        RootName::Outline => {
            let (n, g) = id.strip_prefix('o')?.split_once('.')?;
            Some(ObjRef::new(n.parse().ok()?, g.parse().ok()?))
        }
        _ => None,
    }
}

/// Ids in the order their `key` gives (`(key, id)`), entries without one left out.
fn ordered(root: &BTreeMap<String, Entry>, key: &str, filter: impl Fn(&Entry) -> bool) -> Vec<String> {
    let mut v: Vec<(&str, &str)> = root.iter().filter(|(_, e)| filter(e)).filter_map(|(id, e)| Some((e.get(key)?.as_str()?, id.as_str()))).collect();
    v.sort_unstable();
    v.into_iter().map(|(_, id)| id.to_owned()).collect()
}

/// The positions of a longest strictly increasing run of `seq` (patience sorting).
fn lis(seq: &[usize]) -> HashSet<usize> {
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; seq.len()];
    for (i, &x) in seq.iter().enumerate() {
        let at = tails.partition_point(|&t| seq[t] < x);
        prev[i] = at.checked_sub(1).map(|j| tails[j]);
        if at == tails.len() {
            tails.push(i);
        } else {
            tails[at] = i;
        }
    }
    let mut out = HashSet::new();
    let mut cur = tails.last().copied();
    while let Some(i) = cur {
        out.insert(i);
        cur = prev[i];
    }
    out
}

/// New order keys for the items of `after` (in their new order) that moved or are new; `before`
/// is the old order, `held` the key each item holds in the replica.
pub(crate) fn reorder(before: &[String], after: &[String], held: &dyn Fn(&str) -> Option<String>, space: u32) -> Vec<(String, String)> {
    let at: HashMap<&str, usize> = before.iter().enumerate().map(|(i, id)| (id.as_str(), i)).collect();
    let kept: Vec<(usize, usize)> = after.iter().enumerate().filter_map(|(i, id)| Some((i, *at.get(id.as_str())?))).collect();
    let run = lis(&kept.iter().map(|(_, b)| *b).collect::<Vec<_>>());
    let stable: HashSet<usize> =
        kept.iter().enumerate().filter(|(k, _)| run.contains(k)).map(|(_, (i, _))| *i).filter(|i| held(&after[*i]).is_some()).collect();
    let mut out = Vec::new();
    let mut lo: Option<String> = None;
    for (i, id) in after.iter().enumerate() {
        if stable.contains(&i) {
            lo = held(id);
            continue;
        }
        let hi = (i + 1..after.len()).find(|j| stable.contains(j)).and_then(|j| held(&after[j]));
        let hi = hi.filter(|h| lo.as_ref().is_none_or(|l| l < h));
        let key = between(lo.as_deref(), hi.as_deref(), space);
        lo = Some(key.clone());
        out.push((id.clone(), key));
    }
    out
}

/// Replace every string of `v` that `map` names.
fn swap_ids(v: &mut Value, map: &HashMap<String, String>) {
    match v {
        Value::String(s) => {
            if let Some(n) = map.get(s.as_str()) {
                *s = n.clone();
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| swap_ids(x, map)),
        Value::Object(m) => m.values_mut().for_each(|x| swap_ids(x, map)),
        _ => {}
    }
}

struct Ids {
    map: HashMap<RootName, HashMap<String, String>>,
}

impl Ids {
    fn of(&self, root: RootName, id: &str) -> String {
        self.map.get(&root).and_then(|m| m.get(id)).cloned().unwrap_or_else(|| id.to_owned())
    }

    fn root(&self, root: RootName) -> HashMap<String, String> {
        self.map.get(&root).cloned().unwrap_or_default()
    }

    /// An entry with every id it names in this peer's engine translated.
    fn entry(&self, root: RootName, e: &Entry) -> Entry {
        let mut e = e.clone();
        let one = |e: &mut Entry, key: &str, r: RootName| {
            if let Some(Value::String(s)) = e.get_mut(key) {
                *s = self.of(r, s);
            }
        };
        match root {
            RootName::Annots => {
                one(&mut e, PAGE, RootName::Pages);
                one(&mut e, "irt", RootName::Annots);
                one(&mut e, FIELD, RootName::Forms);
                if let Some(link) = e.get_mut("link") {
                    swap_ids(link, &self.root(RootName::Pages));
                }
            }
            RootName::Outline => {
                one(&mut e, PARENT, RootName::Outline);
                if let Some(Value::Object(d)) = e.get_mut(DEST)
                    && let Some(Value::String(p)) = d.get_mut(PAGE)
                {
                    *p = self.of(RootName::Pages, p);
                }
            }
            _ => {}
        }
        e
    }
}

/// The keys a local diff never writes as plain values.
fn skip_key(root: RootName, key: &str, e: &Entry) -> bool {
    key == DEL
        || key == DEL_BY
        || is_order_key(root, key)
        || (root == RootName::Pages && key == CONTENT)
        // A widget's appearance state follows its field's value (the `fields` root).
        || (root == RootName::Annots && key == "appearance_state" && e.get("sub").and_then(Value::as_str) == Some("Widget"))
}

struct Out<'p> {
    plan: &'p mut Plan,
    replica: &'p Snapshot,
    /// New entries, written whole once their order keys are known.
    puts: BTreeMap<(RootName, String), Entry>,
    keys: BTreeMap<(RootName, String, String), Value>,
}

impl Out<'_> {
    fn key(&mut self, root: RootName, id: &str, key: &str, value: Value) {
        if let Some(e) = self.puts.get_mut(&(root, id.to_owned())) {
            e.insert(key.to_owned(), value);
            return;
        }
        self.keys.insert((root, id.to_owned(), key.to_owned()), value);
    }

    fn finish(self, uid: &str) {
        let Out { plan, replica, puts, keys } = self;
        for ((root, id), entry) in puts {
            if has_tombs(root) {
                plan.undo.push(KeyWrite { root, id: id.clone(), key: DEL.into(), before: Value::Bool(true), after: Value::Bool(false) });
                plan.undo.push(KeyWrite { root, id: id.clone(), key: DEL_BY.into(), before: Value::from(uid), after: Value::Null });
            } else {
                for (k, v) in &entry {
                    plan.undo.push(KeyWrite { root, id: id.clone(), key: k.clone(), before: Value::Null, after: v.clone() });
                }
            }
            plan.wrote.push(Tomb { root, id: id.clone() });
            plan.writes.push(Write::Put { root, id, entry });
        }
        for ((root, id, key), value) in keys {
            let before = replica.root(root).get(&id).and_then(|e| e.get(&key)).cloned().unwrap_or(Value::Null);
            if before == value {
                continue;
            }
            plan.undo.push(KeyWrite { root, id: id.clone(), key: key.clone(), before, after: value.clone() });
            let t = Tomb { root, id: id.clone() };
            if !plan.wrote.contains(&t) {
                plan.wrote.push(t);
            }
            plan.writes.push(Write::Key { root, id, key, value });
        }
    }
}

/// The writes for one local edit. `Err` is a refusal, with the line for the person.
pub(crate) fn plan(ctx: &mut Ctx<'_>, local: &Local) -> Result<Plan, String> {
    let roots = roots_for(local.scope);
    let (b, a) = read_changed(&local.before, &local.after, &roots);
    // An annotation the edit made or changed that live editing can't carry (too large, or not
    // well formed) would stay in this engine only: refused, and put back.
    if a.unread.iter().any(|id| !b.unread.contains(id)) {
        return Err(EDIT_TOO_LARGE_TEXT.to_owned());
    }
    let mut plan = Plan::default();
    // Ids for what is new in this engine, starting from those minted earlier in the same batch
    // (not yet written back into the engine).
    let mut ids = Ids { map: HashMap::new() };
    for m in ctx.minted {
        ids.map.entry(m.root).or_default().insert(m.from.clone(), m.id.clone());
    }
    let mut taken = HashSet::new();
    for root in [RootName::Pages, RootName::Annots, RootName::Forms, RootName::Outline] {
        for id in a.root(root).keys() {
            let earlier = ids.map.get(&root).is_some_and(|m| m.contains_key(id));
            if earlier || b.root(root).contains_key(id) || ctx.replica.root(root).contains_key(id) || is_live_id(id) {
                continue;
            }
            let new = ctx.mint(&taken);
            taken.insert(new.clone());
            if let Some(at) = obj_of(root, id) {
                plan.mints.push(Mint { root, at, from: id.clone(), id: new.clone() });
            }
            ids.map.entry(root).or_default().insert(id.clone(), new);
        }
    }
    let content = if ctx.step { HashMap::new() } else { new_page_content(&b, &a, &local.edit, &ids, ctx.replica)? };
    let new_content = if ctx.step { Value::from(CONTENT_BASE) } else { Value::from(CONTENT_BLANK) };
    let mut out = Out { plan: &mut plan, replica: ctx.replica, puts: BTreeMap::new(), keys: BTreeMap::new() };
    for root in &roots {
        diff_root(&mut out, *root, &b, &a, &ids, ctx.uid, &content, &new_content);
    }
    orders(&mut out, &roots, &b, &a, &ids, ctx);
    out.finish(ctx.uid);
    Ok(plan)
}

/// The content of each new page: blank, or a duplicate of its source; any other new page brings
/// content of its own, which lane PO carries.
fn new_page_content(b: &Snapshot, a: &Snapshot, edit: &Edit, ids: &Ids, replica: &Snapshot) -> Result<HashMap<String, Value>, String> {
    let new: Vec<String> = ordered(&a.pages, POS, |_| true).into_iter().filter(|id| !b.pages.contains_key(id)).collect();
    if new.is_empty() {
        return Ok(HashMap::new());
    }
    let before = ordered(&b.pages, POS, |_| true);
    let mut out = HashMap::new();
    match edit {
        Edit::InsertBlankPage { .. } => {
            for id in new {
                out.insert(ids.of(RootName::Pages, &id), Value::from(CONTENT_BLANK));
            }
        }
        Edit::DuplicatePages { pages, .. } => {
            let mut src: Vec<usize> = pages.clone();
            src.sort_unstable();
            src.dedup();
            for (id, s) in new.iter().zip(src) {
                let Some(source) = before.get(s) else { return Err(CONTENT_IN_PO_TEXT.to_owned()) };
                // The source by its shared id (it may be a page minted earlier in this batch). A
                // source edited live lends its package itself, so the copy keeps that content.
                let src = ids.of(RootName::Pages, source);
                let value = match replica.pages.get(&src).and_then(|e| e.get(CONTENT)) {
                    Some(p) if crate::content::is_package(p) => p.clone(),
                    _ => json!({ CONTENT_DUP: src }),
                };
                out.insert(ids.of(RootName::Pages, id), value);
            }
        }
        _ => return Err(CONTENT_IN_PO_TEXT.to_owned()),
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn diff_root(
    out: &mut Out<'_>,
    root: RootName,
    b: &Snapshot,
    a: &Snapshot,
    ids: &Ids,
    uid: &str,
    content: &HashMap<String, Value>,
    new_content: &Value,
) {
    let (rb, ra) = (b.root(root), a.root(root));
    for (id, ea) in ra {
        let tid = ids.of(root, id);
        let ea = ids.entry(root, ea);
        match rb.get(id) {
            None if !out.replica.root(root).contains_key(&tid) => {
                let mut e = ea.clone();
                if has_tombs(root) {
                    e.insert(DEL.into(), Value::Bool(false));
                    e.insert(DEL_BY.into(), Value::Null);
                }
                if root == RootName::Pages {
                    e.insert(CONTENT.into(), content.get(&tid).cloned().unwrap_or_else(|| new_content.clone()));
                }
                out.puts.insert((root, tid), e);
            }
            None => {
                // Back in this engine and in the replica (a tombstone): every key, live again.
                for (k, v) in &ea {
                    if !skip_key(root, k, &ea) {
                        out.key(root, &tid, k, v.clone());
                    }
                }
                if has_tombs(root) {
                    out.key(root, &tid, DEL, Value::Bool(false));
                    out.key(root, &tid, DEL_BY, Value::Null);
                }
            }
            Some(eb) => {
                let eb = ids.entry(root, eb);
                let keys: BTreeSet<&String> = ea.keys().chain(eb.keys()).collect();
                for k in keys {
                    if skip_key(root, k, &ea) {
                        continue;
                    }
                    let (va, vb) = (ea.get(k).unwrap_or(&Value::Null), eb.get(k).unwrap_or(&Value::Null));
                    if va != vb {
                        out.key(root, &tid, k, va.clone());
                    }
                }
            }
        }
    }
    for id in rb.keys().filter(|id| !ra.contains_key(*id)) {
        if has_tombs(root) {
            if !out.replica.is_deleted(root, id) && out.replica.root(root).contains_key(id) {
                out.key(root, id, DEL, Value::Bool(true));
                out.key(root, id, DEL_BY, Value::from(uid));
            }
        } else {
            out.key(root, id, VALUE, Value::Null);
        }
    }
}

fn held_key(replica: &Snapshot, root: RootName, key: &str) -> impl Fn(&str) -> Option<String> {
    let r = replica.root(root).clone();
    let key = key.to_owned();
    move |id: &str| r.get(id).filter(|e| !crate::schema::deleted(e)).and_then(|e| e.get(&key)).and_then(Value::as_str).map(str::to_owned)
}

fn orders(out: &mut Out<'_>, roots: &[RootName], b: &Snapshot, a: &Snapshot, ids: &Ids, ctx: &Ctx<'_>) {
    let tr = |root: RootName, v: Vec<String>| -> Vec<String> { v.into_iter().map(|id| ids.of(root, &id)).collect() };
    let mut moves: Vec<(RootName, String, String, Value)> = Vec::new();
    if roots.contains(&RootName::Pages) {
        let (ob, oa) = (tr(RootName::Pages, ordered(&b.pages, POS, |_| true)), tr(RootName::Pages, ordered(&a.pages, POS, |_| true)));
        if ob != oa || oa.iter().any(|id| !ob.contains(id)) {
            let held = held_key(ctx.replica, RootName::Pages, POS);
            for (id, k) in reorder(&ob, &oa, &held, ctx.space) {
                moves.push((RootName::Pages, id, POS.into(), Value::from(k)));
            }
        }
    }
    if roots.contains(&RootName::Forms) {
        for key in [TAB, CALC] {
            let (ob, oa) = (tr(RootName::Forms, ordered(&b.forms, key, |_| true)), tr(RootName::Forms, ordered(&a.forms, key, |_| true)));
            if ob == oa {
                continue;
            }
            let held = held_key(ctx.replica, RootName::Forms, key);
            for (id, k) in reorder(&ob, &oa, &held, ctx.space) {
                moves.push((RootName::Forms, id, key.into(), Value::from(k)));
            }
            // Out of the order now.
            for (id, e) in &a.forms {
                if e.get(key).is_none_or(Value::is_null) && b.forms.get(id).and_then(|x| x.get(key)).is_some_and(|v| !v.is_null()) {
                    moves.push((RootName::Forms, ids.of(RootName::Forms, id), key.into(), Value::Null));
                }
            }
        }
    }
    if roots.contains(&RootName::Outline) {
        let parent_of = |s: &Snapshot, id: &str| -> String {
            s.outline.get(id).and_then(|e| e.get(PARENT)).and_then(Value::as_str).map(|p| ids.of(RootName::Outline, p)).unwrap_or_default()
        };
        let parents: BTreeSet<String> = a.outline.keys().map(|id| parent_of(a, id)).collect();
        let held = held_key(ctx.replica, RootName::Outline, POS);
        for p in parents {
            let kids = |s: &Snapshot| -> Vec<String> {
                tr(RootName::Outline, ordered(&s.outline, POS, |_| true))
                    .into_iter()
                    .filter(|id| {
                        let local = s.outline.keys().find(|k| ids.of(RootName::Outline, k) == *id);
                        local.is_some_and(|k| parent_of(s, k) == p)
                    })
                    .collect()
            };
            let (ob, oa) = (kids(b), kids(a));
            if ob == oa {
                continue;
            }
            for (id, k) in reorder(&ob, &oa, &held, ctx.space) {
                moves.push((RootName::Outline, id, POS.into(), Value::from(k)));
            }
        }
    }
    for (root, id, key, v) in moves {
        out.key(root, &id, &key, v);
    }
}
