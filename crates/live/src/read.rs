//! An object graph as a [`Snapshot`]: the seed of a room, and both sides of a local edit.
//!
//! Reads never fail: what does not read is logged and left out. Order keys (`pos`, `tab`, `calc`)
//! are seeded over the current order (`live_order::seed_keys`); a local edit turns order changes
//! into moves ([`crate::local`]).

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use pdfcraft_annot::live::{self as annot, AnnotId};
use pdfcraft_cos::{Document, ObjRef, Object};
use pdfcraft_forms::live as forms;
use pdfcraft_organize::live_order::seed_keys;
use pdfcraft_organize::{Boxes, LabelStyle, PageLabelStart, PageState, Transition, TransitionSpec};
use serde_json::{Map, Value, json};

use crate::schema::{
    BOXES, CALC, CONTENT, CONTENT_BASE, CONTENTS, DEL, DEL_BY, Entry, FIELD, LABEL, PAGE, POS, ROTATE, Root, RootName, Snapshot, TAB, TRANSITION,
    VALUE,
};

/// Document-information keys that every save rewrites, so they are not shared.
const INFO_SKIP: [&str; 4] = ["CreationDate", "ModDate", "Producer", "Trapped"];
/// The most information entries read, and the longest value.
const INFO_MAX: usize = 256;
const INFO_VALUE_MAX: usize = 32 * 1024;

/// Every root of `doc`.
#[must_use]
pub fn snapshot(doc: &Document) -> Snapshot {
    read_roots(doc, &RootName::ALL)
}

/// The roots `roots` of `doc` (the others are left empty).
#[must_use]
pub fn read_roots(doc: &Document, roots: &[RootName]) -> Snapshot {
    let mut s = Snapshot::default();
    let pages = page_refs(doc);
    if roots.contains(&RootName::Pages) {
        s.pages = read_pages(doc);
    }
    if roots.contains(&RootName::Annots) {
        (s.annots, s.unread) = read_annots(doc, &pages);
    }
    if roots.contains(&RootName::Fields) {
        // Calculated fields are worked out by each peer, not shared (PX F1; `forms::derived`).
        let derived = forms::derived(doc);
        s.fields = forms::values(doc)
            .into_iter()
            .filter(|(name, _)| !derived.contains(name))
            .filter_map(|(name, v)| Some((name, one(VALUE, serde_json::to_value(v).ok()?))))
            .collect();
    }
    if roots.contains(&RootName::Forms) {
        s.forms = read_forms(doc);
    }
    if roots.contains(&RootName::Outline) {
        s.outline = crate::outline::read(doc, &pages);
    }
    if roots.contains(&RootName::Info) {
        s.info = read_info(doc);
    }
    s
}

/// Both sides of a local edit, `roots` of each, for the diff ([`crate::local`]). The annotations
/// root holds, on both sides, only the annotations the edit may have changed: those on a page
/// whose annotation list (or id) changed, and those whose object, or an object it refers to
/// directly, changed. Every other annotation reads the same on both sides, so the diff of these
/// roots is the diff of the whole ones (FX3: reading every annotation twice per local comment
/// was most of a local apply once a room held hundreds).
#[must_use]
pub fn read_changed(before: &Document, after: &Document, roots: &[RootName]) -> (Snapshot, Snapshot) {
    if !roots.contains(&RootName::Annots) {
        return (read_roots(before, roots), read_roots(after, roots));
    }
    let others: Vec<RootName> = roots.iter().copied().filter(|r| *r != RootName::Annots).collect();
    let (mut b, mut a) = (read_roots(before, &others), read_roots(after, &others));
    let (pb, pa) = (page_refs(before), page_refs(after));
    let (cb, ca) = changed_annots(before, after, &pb, &pa);
    (b.annots, b.unread) = read_annots_only(before, &pb, Some(&cb));
    (a.annots, a.unread) = read_annots_only(after, &pa, Some(&ca));
    (b, a)
}

/// Whether object `r` differs between the two graphs.
fn obj_changed(before: &Document, after: &Document, r: ObjRef) -> bool {
    let (x, y) = (before.get(r), after.get(r));
    !(Arc::ptr_eq(&x, &y) || *x == *y)
}

/// Whether the annotation `entry` (in `after`'s page list) changed: its object, or an object
/// its dictionary refers to directly (its pop-up, say).
fn annot_changed(before: &Document, after: &Document, entry: &Object) -> bool {
    let Some(r) = entry.as_ref() else { return false };
    if obj_changed(before, after, r) {
        return true;
    }
    let obj = after.get(r);
    obj.as_dict().is_some_and(|d| d.iter().any(|(_, v)| v.as_ref().is_some_and(|x| obj_changed(before, after, x))))
}

/// The (page, index) entries of each side the edit may have changed ([`read_changed`]).
type Spots = HashSet<(ObjRef, usize)>;

fn changed_annots(before: &Document, after: &Document, pb: &[(ObjRef, String)], pa: &[(ObjRef, String)]) -> (Spots, Spots) {
    let id_b: HashMap<ObjRef, &String> = pb.iter().map(|(r, id)| (*r, id)).collect();
    let id_a: HashMap<ObjRef, &String> = pa.iter().map(|(r, id)| (*r, id)).collect();
    let (mut cb, mut ca) = (Spots::new(), Spots::new());
    for (page, id) in pa {
        let list_a = annots_of(after, *page);
        let list_b = if id_b.contains_key(page) { annots_of(before, *page) } else { Vec::new() };
        if id_b.get(page) != Some(&id) || list_a != list_b {
            cb.extend((0..list_b.len()).map(|i| (*page, i)));
            ca.extend((0..list_a.len()).map(|i| (*page, i)));
            continue;
        }
        for (i, e) in list_a.iter().enumerate() {
            if annot_changed(before, after, e) {
                cb.insert((*page, i));
                ca.insert((*page, i));
            }
        }
    }
    for (page, _) in pb.iter().filter(|(p, _)| !id_a.contains_key(p)) {
        cb.extend((0..annots_of(before, *page).len()).map(|i| (*page, i)));
    }
    (cb, ca)
}

thread_local! {
    static PROPS_READ: Cell<usize> = const { Cell::new(0) };
}

/// How many annotations' props this thread has read so far, for tests.
#[doc(hidden)]
#[must_use]
pub fn annot_props_read() -> usize {
    PROPS_READ.with(Cell::get)
}

fn one(key: &str, v: Value) -> Entry {
    let mut e = Entry::new();
    e.insert(key.to_owned(), v);
    e
}

/// Each page of the tree with its id, in tree order.
pub(crate) fn page_refs(doc: &Document) -> Vec<(ObjRef, String)> {
    let refs: Vec<ObjRef> = pdfcraft_model::pages(doc).into_iter().map(|p| p.obj).collect();
    match pdfcraft_organize::read_pages(doc) {
        Ok(states) if states.len() == refs.len() => refs.into_iter().zip(states).map(|(r, s)| (r, s.id.as_str().to_owned())).collect(),
        _ => refs.into_iter().filter_map(|r| Some((r, pdfcraft_organize::page_id(doc, r).ok()?.as_str().to_owned()))).collect(),
    }
}

fn read_pages(doc: &Document) -> Root {
    let states = match pdfcraft_organize::read_pages(doc) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("pdfcraft-live: the page tree did not read: {e}");
            return Root::new();
        }
    };
    states.iter().map(|s| (s.id.as_str().to_owned(), page_entry(s))).collect()
}

/// A page's entry (content `"base"`).
pub(crate) fn page_entry(s: &PageState) -> Entry {
    let mut e = Entry::new();
    e.insert(POS.into(), Value::from(s.pos.clone()));
    e.insert(DEL.into(), Value::Bool(s.del));
    e.insert(DEL_BY.into(), Value::Null);
    e.insert(ROTATE.into(), Value::from(s.rotate));
    e.insert(BOXES.into(), boxes_json(&s.boxes));
    e.insert(LABEL.into(), s.label.as_ref().map_or(Value::Null, label_json));
    e.insert(TRANSITION.into(), s.transition.as_ref().map_or(Value::Null, transition_json));
    e.insert(CONTENT.into(), Value::from(CONTENT_BASE));
    e
}

fn rect_json(r: Option<[f64; 4]>) -> Value {
    r.map_or(Value::Null, |r| json!(r))
}

pub(crate) fn boxes_json(b: &Boxes) -> Value {
    json!({"media": b.media, "crop": rect_json(b.crop), "bleed": rect_json(b.bleed), "trim": rect_json(b.trim), "art": rect_json(b.art)})
}

fn rect_of(v: Option<&Value>) -> Option<[f64; 4]> {
    let a = v?.as_array()?;
    if a.len() != 4 {
        return None;
    }
    let mut r = [0.0; 4];
    for (o, x) in r.iter_mut().zip(a) {
        *o = x.as_f64()?;
    }
    Some(r)
}

pub(crate) fn boxes_of(v: &Value) -> Option<Boxes> {
    Some(Boxes {
        media: rect_of(v.get("media"))?,
        crop: rect_of(v.get("crop")),
        bleed: rect_of(v.get("bleed")),
        trim: rect_of(v.get("trim")),
        art: rect_of(v.get("art")),
    })
}

fn style_code(s: LabelStyle) -> &'static str {
    match s {
        LabelStyle::Decimal => "D",
        LabelStyle::UpperRoman => "R",
        LabelStyle::LowerRoman => "r",
        LabelStyle::UpperAlpha => "A",
        LabelStyle::LowerAlpha => "a",
        LabelStyle::None => "none",
    }
}

pub(crate) fn label_json(l: &PageLabelStart) -> Value {
    json!({"style": style_code(l.style), "prefix": l.prefix, "first": l.first})
}

pub(crate) fn label_of(v: &Value) -> Option<PageLabelStart> {
    let style = match v.get("style")?.as_str()? {
        "D" => LabelStyle::Decimal,
        "R" => LabelStyle::UpperRoman,
        "r" => LabelStyle::LowerRoman,
        "A" => LabelStyle::UpperAlpha,
        "a" => LabelStyle::LowerAlpha,
        "none" => LabelStyle::None,
        _ => return None,
    };
    let prefix = v.get("prefix")?.as_str()?;
    if prefix.len() > 1024 {
        return None;
    }
    Some(PageLabelStart { style, prefix: prefix.to_owned(), first: u32::try_from(v.get("first")?.as_u64()?).ok()? })
}

pub(crate) fn transition_json(t: &TransitionSpec) -> Value {
    let tr = t.transition.as_ref().map_or(Value::Null, |t| {
        json!({"style": t.style, "duration": t.duration, "horizontal": t.horizontal, "inward": t.inward, "direction": t.direction,
               "scale": t.scale, "opaque": t.opaque})
    });
    json!({"t": tr, "display": t.display})
}

fn f32_of(v: Option<&Value>) -> Option<f32> {
    v?.as_f64().filter(|x| x.is_finite() && x.abs() <= 1.0e6).map(|x| x as f32)
}

pub(crate) fn transition_of(v: &Value) -> Option<TransitionSpec> {
    let transition = match v.get("t")? {
        Value::Null => None,
        t => {
            let style = t.get("style")?.as_str()?;
            if style.len() > 64 {
                return None;
            }
            Some(Transition {
                style: style.to_owned(),
                duration: f32_of(t.get("duration"))?,
                horizontal: t.get("horizontal")?.as_bool()?,
                inward: t.get("inward")?.as_bool()?,
                direction: match t.get("direction")? {
                    Value::Null => None,
                    d => Some(u16::try_from(d.as_u64()?).ok()?),
                },
                scale: f32_of(t.get("scale"))?,
                opaque: t.get("opaque")?.as_bool()?,
            })
        }
    };
    let display = match v.get("display")? {
        Value::Null => None,
        d => Some(f32_of(Some(d))?),
    };
    Some(TransitionSpec { transition, display })
}

/// The `/Annots` entries of `page` (references and direct dictionaries).
pub(crate) fn annots_of(doc: &Document, page: ObjRef) -> Vec<Object> {
    let obj = doc.get(page);
    let list = obj.as_dict().and_then(|d| d.get(b"Annots")).map(|a| doc.resolve(a).as_array().cloned().unwrap_or_default());
    list.unwrap_or_default()
}

/// Each widget's field id, by widget object.
pub(crate) fn widget_fields(doc: &Document) -> HashMap<ObjRef, String> {
    let mut out = HashMap::new();
    for f in pdfcraft_forms::fields(doc) {
        let id = forms::field_id(doc, &f).to_string();
        for w in &f.widgets {
            out.insert(w.obj, id.clone());
        }
    }
    out
}

fn read_annots(doc: &Document, pages: &[(ObjRef, String)]) -> (Root, Vec<String>) {
    read_annots_only(doc, pages, None)
}

/// [`read_annots`], reading props only at `only` (all when `None`). Every annotation still takes
/// its id, so a copied `/NM` is told apart as in a whole read.
fn read_annots_only(doc: &Document, pages: &[(ObjRef, String)], only: Option<&Spots>) -> (Root, Vec<String>) {
    let widgets = widget_fields(doc);
    let mut out = Root::new();
    let mut unread = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (page, page_id) in pages {
        for (i, entry) in annots_of(doc, *page).iter().enumerate() {
            let Some(mut id) = annot::id_of(doc, *page, i) else { continue };
            // A popup travels with its parent's props.
            if doc.resolve(entry).as_dict().and_then(|d| d.name(b"Subtype")) == Some(&b"Popup"[..]) {
                continue;
            }
            if only.is_some_and(|o| !o.contains(&(*page, i))) {
                // Unchanged by the edit: only its id is taken, as a whole read would.
                if !seen.insert(id.to_string())
                    && let Some(r) = entry.as_ref()
                {
                    seen.insert(AnnotId::Obj(r).to_string());
                }
                continue;
            }
            PROPS_READ.with(|n| n.set(n.get() + 1));
            // Text past what live editing carries would be dropped from the props without a word:
            // the annotation is not shared at all instead (a local edit that makes one is refused).
            if too_long_text(doc, entry) {
                unread.push(id.to_string());
                continue;
            }
            let props = match annot::props_of(doc, entry) {
                Ok(p) => p,
                Err(e) => {
                    log::debug!("pdfcraft-live: annotation {id} did not read: {e}");
                    unread.push(id.to_string());
                    continue;
                }
            };
            if props.sub == "Popup" {
                continue;
            }
            // A copied `/NM` (a duplicated page) names two annotations: the later one is known
            // by its object, so a local edit mints it a new id.
            if !seen.insert(id.to_string()) {
                match entry.as_ref() {
                    Some(r) => id = AnnotId::Obj(r),
                    None => continue,
                }
                if !seen.insert(id.to_string()) {
                    continue;
                }
            }
            let Some(mut e) = annot_entry(&props) else {
                unread.push(id.to_string());
                continue;
            };
            e.insert(PAGE.into(), Value::from(page_id.clone()));
            if props.sub == "Widget"
                && let Some(field) = entry.as_ref().and_then(|r| widgets.get(&r))
            {
                e.insert(FIELD.into(), Value::from(field.clone()));
            }
            out.insert(id.to_string(), e);
        }
    }
    (out, unread)
}

/// Whether one of the annotation's text keys holds more than [`annot::MAX_TEXT_BYTES`].
fn too_long_text(doc: &Document, entry: &Object) -> bool {
    let obj = doc.resolve(entry);
    let Some(d) = obj.as_dict() else { return false };
    [&b"Contents"[..], b"T", b"Subj", b"RC"]
        .into_iter()
        .any(|k| d.get(k).is_some_and(|v| doc.resolve(v).as_string().is_some_and(|s| s.bytes.len() > annot::MAX_TEXT_BYTES)))
}

/// An annotation's props as entry keys (with `del: false`; the caller adds `page`).
pub(crate) fn annot_entry(props: &annot::AnnotProps) -> Option<Entry> {
    let Value::Object(m) = serde_json::to_value(props).ok()? else { return None };
    let mut e: Entry = m.into_iter().collect();
    e.entry(CONTENTS.into()).or_insert(Value::Null);
    e.insert(DEL.into(), Value::Bool(false));
    e.insert(DEL_BY.into(), Value::Null);
    Some(e)
}

/// The keys of an annotation entry that are not props.
pub(crate) const ANNOT_EXTRA: [&str; 4] = [PAGE, DEL, DEL_BY, FIELD];
/// The keys of a form entry that are not props.
pub(crate) const FORM_EXTRA: [&str; 4] = [DEL, DEL_BY, TAB, CALC];

/// The props an annotation entry holds; `None` when they do not read or break a bound.
pub(crate) fn annot_props(e: &Entry) -> Option<annot::AnnotProps> {
    let m: Map<String, Value> =
        e.iter().filter(|(k, v)| !ANNOT_EXTRA.contains(&k.as_str()) && !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let props: annot::AnnotProps = serde_json::from_value(Value::Object(m)).ok()?;
    props.check().ok()?;
    Some(props)
}

/// The props a form entry holds; `None` when they do not read or break a bound.
pub(crate) fn field_props(e: &Entry) -> Option<forms::FieldProps> {
    let m: Map<String, Value> =
        e.iter().filter(|(k, v)| !FORM_EXTRA.contains(&k.as_str()) && !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let props: forms::FieldProps = serde_json::from_value(Value::Object(m)).ok()?;
    props.check().ok()?;
    Some(props)
}

fn read_forms(doc: &Document) -> Root {
    let tab = forms::tab_order_ids(doc);
    let tab_keys: HashMap<String, String> = tab.iter().map(ToString::to_string).zip(seed_keys(tab.len())).collect();
    let calc = forms::calculation_order_ids(doc);
    let calc_keys: HashMap<String, String> = calc.iter().map(ToString::to_string).zip(seed_keys(calc.len())).collect();
    let mut out = Root::new();
    for f in pdfcraft_forms::fields(doc) {
        let id = forms::field_id(doc, &f).to_string();
        let props = forms::props_of(doc, &f);
        let Ok(Value::Object(m)) = serde_json::to_value(&props) else { continue };
        let mut e: Entry = m.into_iter().collect();
        e.insert(DEL.into(), Value::Bool(false));
        e.insert(DEL_BY.into(), Value::Null);
        e.insert(TAB.into(), tab_keys.get(&id).map_or(Value::Null, |k| Value::from(k.clone())));
        e.insert(CALC.into(), calc_keys.get(&id).map_or(Value::Null, |k| Value::from(k.clone())));
        out.entry(id).or_insert(e);
    }
    out
}

fn read_info(doc: &Document) -> Root {
    let info = doc.trailer().get(b"Info").map(|o| doc.resolve(o));
    let Some(dict) = info.as_deref().and_then(Object::as_dict) else { return Root::new() };
    let mut out = BTreeMap::new();
    for (k, v) in dict.iter().take(INFO_MAX) {
        let Ok(key) = std::str::from_utf8(k.as_ref()) else { continue };
        if INFO_SKIP.contains(&key) || key.len() > 127 {
            continue;
        }
        let Some(text) = doc.resolve(v).as_string().map(pdfcraft_cos::PdfString::to_text) else { continue };
        let text = text.trim().to_owned();
        if text.is_empty() || text.len() > INFO_VALUE_MAX {
            continue;
        }
        out.insert(key.to_owned(), one(VALUE, Value::from(text)));
    }
    out
}
