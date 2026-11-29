//! Bookmarks by id (the `outline` root): read from the outline tree, and the tree rebuilt from a
//! root. A bookmark's id is its `/PCLiveId` (lowercase hex) when it has one, else `o<n>.<g>`.
//!
//! Landing keeps each item's object (found by id), makes objects for new live ids, and writes only
//! what differs, so landing what the file already holds changes nothing. A tombstoned item, and
//! every item under one, leaves the tree; its object stays for Restore. A destination on a page
//! that is deleted (or missing) is written as none (PL1 §1), and comes back with Restore.

use std::collections::{BTreeMap, HashMap, HashSet};

use pdfcraft_cos::{Dict, Document, ObjRef, Object, PdfString};
use pdfcraft_organize::live_order::seed_keys;
use serde_json::{Value, json};

use crate::schema::{COLOR, DEL, DEL_BY, DEST, Entry, OPEN, PARENT, POS, Root, STYLE, TITLE, deleted, is_live_id};

const LIVE_ID_KEY: &[u8] = b"PCLiveId";
/// The deepest tree landed (deeper items are left out).
const MAX_DEPTH: usize = 64;
/// The longest title landed.
const MAX_TITLE: usize = 32 * 1024;

fn obj_id(r: ObjRef) -> String {
    format!("o{}.{}", r.num, r.generation)
}

fn parse_obj_id(s: &str) -> Option<ObjRef> {
    let (n, g) = s.strip_prefix('o')?.split_once('.')?;
    let ok = |x: &str| !x.is_empty() && x.len() <= 10 && x.bytes().all(|b| b.is_ascii_digit());
    if !ok(n) || !ok(g) {
        return None;
    }
    let r = ObjRef::new(n.parse().ok()?, g.parse().ok()?);
    (r.num > 0).then_some(r)
}

/// The id stored on a bookmark item, else its reference.
fn item_id(doc: &Document, r: ObjRef) -> String {
    let obj = doc.get(r);
    let stored = obj.as_dict().and_then(|d| d.get(LIVE_ID_KEY)).and_then(|v| doc.resolve(v).as_string().map(PdfString::to_text));
    stored.filter(|s| is_live_id(s)).unwrap_or_else(|| obj_id(r))
}

/// Every bookmark as an entry, by id.
#[must_use]
pub fn read(doc: &Document, pages: &[(ObjRef, String)]) -> Root {
    let marks = pdfcraft_organize::bookmarks(doc);
    let ids: HashMap<Vec<usize>, String> = marks.iter().map(|b| (b.path.clone(), item_id(doc, b.obj))).collect();
    let mut siblings: HashMap<Vec<usize>, usize> = HashMap::new();
    for b in &marks {
        *siblings.entry(b.path[..b.path.len().saturating_sub(1)].to_vec()).or_default() += 1;
    }
    let mut keys: HashMap<Vec<usize>, Vec<String>> = HashMap::new();
    let mut out = Root::new();
    for b in &marks {
        let Some((last, parent_path)) = b.path.split_last() else { continue };
        let Some(id) = ids.get(&b.path).cloned() else { continue };
        let parent = if parent_path.is_empty() { String::new() } else { ids.get(parent_path).cloned().unwrap_or_default() };
        let ks = keys.entry(parent_path.to_vec()).or_insert_with(|| seed_keys(siblings.get(parent_path).copied().unwrap_or(0)));
        let pos = ks.get(*last).cloned().unwrap_or_default();
        let dest = b.page.and_then(|p| pages.get(p)).map_or(Value::Null, |(_, pid)| {
            let view = b.view.as_ref().map_or(Value::Null, |(kind, nums)| json!({"kind": String::from_utf8_lossy(kind), "nums": nums}));
            json!({"page": pid, "view": view})
        });
        let mut e = Entry::new();
        e.insert(PARENT.into(), Value::from(parent));
        e.insert(POS.into(), Value::from(pos));
        e.insert(DEL.into(), Value::Bool(false));
        e.insert(DEL_BY.into(), Value::Null);
        e.insert(TITLE.into(), Value::from(b.title.clone()));
        e.insert(STYLE.into(), json!({"bold": b.bold, "italic": b.italic}));
        e.insert(COLOR.into(), b.color.map_or(Value::Null, |c| json!(c)));
        e.insert(OPEN.into(), Value::Bool(b.open));
        e.insert(DEST.into(), dest);
        out.entry(id).or_insert(e);
    }
    out
}

/// What one item should be.
struct Want {
    title: String,
    color: Option<[f64; 3]>,
    flags: i64,
    open: bool,
    /// The page object and the view, when the destination lands.
    dest: Option<(ObjRef, Vec<Object>)>,
    /// The entry's own destination, to compare with what the file holds.
    dest_value: Value,
}

fn want_of(e: &Entry, page_of: &dyn Fn(&str) -> Option<ObjRef>) -> Want {
    let title: String = e.get(TITLE).and_then(Value::as_str).unwrap_or("").chars().take(MAX_TITLE).collect();
    let color = e.get(COLOR).and_then(Value::as_array).filter(|a| a.len() == 3).and_then(|a| {
        let c: Vec<f64> = a.iter().filter_map(Value::as_f64).filter(|x| x.is_finite()).map(|x| x.clamp(0.0, 1.0)).collect();
        (c.len() == 3).then(|| [c[0], c[1], c[2]])
    });
    let style = e.get(STYLE);
    let bold = style.and_then(|s| s.get("bold")).and_then(Value::as_bool).unwrap_or(false);
    let italic = style.and_then(|s| s.get("italic")).and_then(Value::as_bool).unwrap_or(false);
    let open = e.get(OPEN).and_then(Value::as_bool).unwrap_or(false);
    let dest_value = e.get(DEST).cloned().unwrap_or(Value::Null);
    let dest = dest_value.get("page").and_then(Value::as_str).and_then(page_of).map(|page| {
        let view = dest_value.get("view");
        let kind = view.and_then(|v| v.get("kind")).and_then(Value::as_str).filter(|k| pdfcraft_organize::view_arity(k.as_bytes()).is_some());
        let mut arr = vec![Object::Ref(page)];
        match kind {
            Some(k) => {
                arr.push(Object::name(k));
                let nums = view.and_then(|v| v.get("nums")).and_then(Value::as_array).cloned().unwrap_or_default();
                let n = pdfcraft_organize::view_arity(k.as_bytes()).unwrap_or(0);
                for i in 0..n {
                    match nums.get(i).and_then(Value::as_f64).filter(|x| x.is_finite() && x.abs() <= 1.0e7) {
                        Some(x) => arr.push(Object::Real(x)),
                        None => arr.push(Object::Null),
                    }
                }
            }
            None => arr.push(Object::name("Fit")),
        }
        (page, arr)
    });
    Want { title, color, flags: i64::from(italic) | (i64::from(bold) << 1), open, dest, dest_value }
}

/// Rebuild the outline tree from `root`. `page_of` finds a live (not deleted) page by id; `cache`
/// remembers the objects of items made or seen, by id, across lands.
pub fn land(doc: &mut Document, root: &Root, page_of: &dyn Fn(&str) -> Option<ObjRef>, cache: &mut HashMap<String, ObjRef>) -> Result<(), String> {
    let pages = crate::read::page_refs(doc);
    let current = read(doc, &pages);
    for b in pdfcraft_organize::bookmarks(doc) {
        cache.entry(item_id(doc, b.obj)).or_insert(b.obj);
    }
    // Children by parent, each list in (pos, id) order; an item is shown when it and every
    // parent up to the top are live.
    let mut kids: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for (id, e) in root {
        if deleted(e) {
            continue;
        }
        let parent = e.get(PARENT).and_then(Value::as_str).unwrap_or("");
        kids.entry(parent).or_default().push((e.get(POS).and_then(Value::as_str).unwrap_or(""), id.as_str()));
    }
    for list in kids.values_mut() {
        list.sort_unstable();
    }
    // The shown items, depth first from the top, each once.
    let mut shown: Vec<(String, String, usize)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut stack: Vec<(&str, usize)> = kids.get("").map(|l| l.iter().rev().map(|(_, id)| (*id, 0)).collect()).unwrap_or_default();
    while let Some((id, depth)) = stack.pop() {
        if depth >= MAX_DEPTH || !seen.insert(id) {
            continue;
        }
        let parent = root.get(id).and_then(|e| e.get(PARENT)).and_then(Value::as_str).unwrap_or("").to_owned();
        shown.push((id.to_owned(), parent, depth));
        if let Some(l) = kids.get(id) {
            stack.extend(l.iter().rev().map(|(_, k)| (*k, depth + 1)));
        }
    }
    let catalog = doc.root().ok_or("the file has no catalog")?;
    if shown.is_empty() {
        let has = doc.get(catalog).as_dict().is_some_and(|d| d.contains(b"Outlines"));
        if has && !current.values().all(deleted) {
            doc.update_dict(catalog, |d| {
                d.remove(b"Outlines");
            })
            .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    // The outline dictionary.
    let outlines = match doc.get(catalog).as_dict().and_then(|d| d.reference(b"Outlines")) {
        Some(r) if doc.get(r).as_dict().is_some() => r,
        _ => {
            let mut d = Dict::new();
            d.set(b"Type".to_vec(), Object::name("Outlines"));
            let r = doc.add(d);
            doc.update_dict(catalog, |d| d.set(b"Outlines".to_vec(), Object::Ref(r))).map_err(|e| e.to_string())?;
            r
        }
    };
    // Each shown item's object.
    let mut refs: HashMap<String, ObjRef> = HashMap::new();
    for (id, _, _) in &shown {
        let found = cache.get(id).copied().or_else(|| parse_obj_id(id).filter(|r| doc.get(*r).as_dict().is_some()));
        let r = match found {
            Some(r) => r,
            None if is_live_id(id) => {
                let mut d = Dict::new();
                d.set(LIVE_ID_KEY.to_vec(), Object::String(PdfString::text(id)));
                doc.add(d)
            }
            None => continue,
        };
        cache.insert(id.clone(), r);
        refs.insert(id.clone(), r);
    }
    let parent_ref = |p: &str| if p.is_empty() { Some(outlines) } else { refs.get(p).copied() };
    // Sibling links.
    let mut children: BTreeMap<ObjRef, Vec<ObjRef>> = BTreeMap::new();
    children.entry(outlines).or_default();
    for (id, parent, _) in &shown {
        if let (Some(r), Some(p)) = (refs.get(id), parent_ref(parent)) {
            children.entry(p).or_default().push(*r);
        }
    }
    for (id, parent, _) in &shown {
        let (Some(r), Some(p)) = (refs.get(id).copied(), parent_ref(parent)) else { continue };
        let Some(e) = root.get(id) else { continue };
        let want = want_of(e, page_of);
        let sibs = children.get(&p).cloned().unwrap_or_default();
        let at = sibs.iter().position(|x| *x == r).unwrap_or(0);
        let mine = children.get(&r).cloned().unwrap_or_default();
        let have = current.get(id);
        let dest_changed = have.and_then(|h| h.get(DEST)) != Some(&if want.dest.is_some() { want.dest_value.clone() } else { Value::Null });
        let mut d = doc.get(r).as_dict().cloned().unwrap_or_default();
        let before = d.clone();
        d.set(b"Title".to_vec(), Object::String(PdfString::text(&want.title)));
        if have.and_then(|h| h.get(TITLE)).and_then(Value::as_str) == Some(want.title.as_str())
            && let Some(t) = before.get(b"Title")
        {
            d.set(b"Title".to_vec(), t.clone());
        }
        link(&mut d, b"Parent", Some(p));
        link(&mut d, b"Prev", at.checked_sub(1).and_then(|i| sibs.get(i)).copied());
        link(&mut d, b"Next", sibs.get(at + 1).copied());
        link(&mut d, b"First", mine.first().copied());
        link(&mut d, b"Last", mine.last().copied());
        set_count(&mut d, mine.len(), want.open);
        let have_color = have.and_then(|h| h.get(COLOR)).cloned().unwrap_or(Value::Null);
        if have.is_none() || have_color != e.get(COLOR).cloned().unwrap_or(Value::Null) {
            match want.color {
                Some(c) => d.set(b"C".to_vec(), Object::Array(c.iter().map(|x| Object::Real(*x)).collect())),
                None => {
                    d.remove(b"C");
                }
            }
        }
        if want.flags == 0 {
            if !matches!(before.get(b"F"), Some(Object::Int(0))) {
                d.remove(b"F");
            }
        } else {
            d.set(b"F".to_vec(), Object::Int(want.flags));
        }
        if dest_changed || have.is_none() {
            d.remove(b"A");
            match want.dest {
                Some((_, arr)) => d.set(b"Dest".to_vec(), Object::Array(arr)),
                None => {
                    d.remove(b"Dest");
                }
            }
        }
        if d != before {
            doc.update_dict(r, |x| *x = d).map_err(|e| e.to_string())?;
        }
    }
    // The outline dictionary's own links.
    let top = children.get(&outlines).cloned().unwrap_or_default();
    let mut d = doc.get(outlines).as_dict().cloned().unwrap_or_default();
    let before = d.clone();
    link(&mut d, b"First", top.first().copied());
    link(&mut d, b"Last", top.last().copied());
    set_count(&mut d, top.len(), true);
    if d != before {
        doc.update_dict(outlines, |x| *x = d).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn link(d: &mut Dict, key: &[u8], to: Option<ObjRef>) {
    match to {
        Some(r) => d.set(key.to_vec(), Object::Ref(r)),
        None => {
            d.remove(key);
        }
    }
}

/// `/Count`: positive when open. A count the file holds with the right sign is kept (it counts
/// every visible descendant, not only the children).
fn set_count(d: &mut Dict, kids: usize, open: bool) {
    if kids == 0 {
        d.remove(b"Count");
        return;
    }
    if let Some(Object::Int(c)) = d.get(b"Count")
        && *c != 0
        && (*c > 0) == open
    {
        return;
    }
    let n = i64::try_from(kids).unwrap_or(i64::MAX);
    d.set(b"Count".to_vec(), Object::Int(if open { n } else { -n }));
}
