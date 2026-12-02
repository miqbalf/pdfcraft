//! A [`Snapshot`] into an object graph: what a remote change, a resync and the worker's save run.
//!
//! Each step writes only what differs, so landing what the file already holds changes nothing.
//! Tombstones (PL1 §1, "Conflicts with annotations on deleted pages"):
//! - a deleted page leaves the page tree, and the annotations on it are taken off with it;
//! - a bookmark to a deleted page is written with no destination ([`crate::outline`]), and so is
//!   a link annotation: `land_annots` checks the target's tombstone itself, so the link loses its
//!   `/Dest` or `/A` even while the page is still in the tree (a land of the annotation alone, or
//!   a page tree that did not land);
//! - a form field that is deleted, or whose widgets are all on deleted pages, leaves the
//!   AcroForm; its object stays, and Restore puts it back;
//! - Restore (clearing `del`) brings each back with every change made meanwhile.
//!
//! A value that does not read (a peer's junk) is skipped and logged, never a panic.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use pdfcraft_annot::live::{self as annot, AnnotId, NoImages};
use pdfcraft_cos::{Dict, Document, ObjRef, Object};
use pdfcraft_forms::FieldValue;
use pdfcraft_forms::live::{self as forms, FieldId, ScriptPolicy};
use pdfcraft_organize::{MAX_POS_LEN, OrganizeError, PageId, PageSource, PageState};
use serde_json::Value;

use crate::read::{annot_props, annots_of, boxes_of, field_props, label_of, page_refs, transition_of};
use crate::schema::{
    CALC, CONTENT, CONTENT_BLANK, CONTENT_DUP, Entry, FIELD, PAGE, POS, ROTATE, RootName, Snapshot, TAB, TRANSITION, VALUE, deleted,
};

/// The most values one land writes to the file's document information.
const MAX_INFO: usize = 256;

/// Objects found or made for ids, kept across lands (tombstoned objects are no longer in the
/// page tree or the AcroForm, so they are found here).
#[derive(Clone, Debug, Default)]
pub struct Refs {
    pub annots: HashMap<String, ObjRef>,
    pub fields: HashMap<String, ObjRef>,
    pub outline: HashMap<String, ObjRef>,
}

/// What a land did that the person should hear of, or the mapping should answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Landing {
    /// Field values the file refused (PB2's `Applied::refused`), as (name, why): shown as a note,
    /// never silently.
    pub refused: Vec<(String, String)>,
    /// Annotations whose redraw moved their rectangle away from the entry's (a hand-made props
    /// echo, PB1 open item 5): (id, the rectangle as drawn).
    pub echo: Vec<(String, [f64; 4])>,
    /// Entries skipped because they did not read or did not land, for the log.
    pub skipped: usize,
    /// Steps that did not land as a whole (the page tree), with why, for the log.
    pub failed: Vec<String>,
}

/// Land all of `snap` into `doc`.
pub fn land_all(doc: &mut Document, snap: &Snapshot, refs: &mut Refs) -> Result<Landing, String> {
    land(doc, snap, None, refs)
}

/// Land `snap` into `doc`: everything (`only` None), or the entries `only` names. A change to a
/// page lands everything when it changed which pages are in the file (a tombstone hides or shows
/// what is on it, a new page takes what waits for it); one that only moved, turned or resized
/// pages leaves every page object as it was, so only the other entries `only` names land (FX2:
/// landing every comment on each reorder was most of a remote reorder's cost).
pub fn land(doc: &mut Document, snap: &Snapshot, only: Option<&BTreeSet<(RootName, String)>>, refs: &mut Refs) -> Result<Landing, String> {
    let pages = only.is_none_or(|o| o.iter().any(|(r, _)| *r == RootName::Pages));
    let mut out = Landing::default();
    let before: HashMap<String, ObjRef> =
        if only.is_some() && pages { page_refs(doc).into_iter().map(|(r, id)| (id, r)).collect() } else { HashMap::new() };
    if pages && let Err(e) = land_pages(doc, snap) {
        out.failed.push(e);
    }
    let live: HashMap<String, ObjRef> =
        page_refs(doc).into_iter().map(|(r, id)| (id, r)).filter(|(id, _)| !snap.is_deleted(RootName::Pages, id)).collect();
    let all = only.is_none() || (pages && live != before);
    let wants = |root: RootName| -> Option<Vec<String>> {
        if all {
            return Some(snap.root(root).keys().cloned().collect());
        }
        let ids: Vec<String> = only.into_iter().flatten().filter(|(r, _)| *r == root).map(|(_, id)| id.clone()).collect();
        (!ids.is_empty()).then_some(ids)
    };
    let forms_ids = wants(RootName::Forms);
    let annot_ids = wants(RootName::Annots);
    if let Some(ids) = &forms_ids {
        land_fields(doc, snap, ids, refs, &mut out);
    }
    if let Some(ids) = &annot_ids {
        land_annots(doc, snap, ids, &live, refs, &mut out);
    }
    // A field leaves the form when it is deleted or its widgets are all on deleted pages.
    let mut placement: BTreeSet<String> = forms_ids.unwrap_or_default().into_iter().collect();
    if let Some(ids) = &annot_ids {
        placement.extend(ids.iter().filter_map(|id| snap.annots.get(id)?.get(FIELD)?.as_str().map(str::to_owned)));
    }
    place_fields(doc, snap, &placement, &live, refs);
    if all || only.is_some_and(|o| o.iter().any(|(r, _)| *r == RootName::Forms)) {
        land_orders(doc, snap);
    }
    if let Some(names) = wants(RootName::Fields) {
        land_values(doc, snap, &names, &mut out);
    }
    if all || wants(RootName::Outline).is_some() {
        let page_of = |id: &str| live.get(id).copied();
        crate::outline::land(doc, &snap.outline, &page_of, &mut refs.outline)?;
    }
    if let Some(keys) = wants(RootName::Info) {
        land_info(doc, snap, &keys, &mut out);
    }
    Ok(out)
}

// ── pages ──────────────────────────────────────────────────────────────────────────────────

/// The page states of a root, each checked on its own: one that does not read is left out.
pub(crate) fn page_states(snap: &Snapshot) -> Vec<PageState> {
    snap.pages.iter().filter_map(|(id, e)| page_state(id, e)).collect()
}

fn page_state(id: &str, e: &Entry) -> Option<PageState> {
    let id = PageId::parse(id)?;
    let pos = e.get(POS)?.as_str().filter(|p| !p.is_empty() && p.len() <= MAX_POS_LEN)?.to_owned();
    let rotate = e.get(ROTATE)?.as_i64().filter(|r| r.rem_euclid(90) == 0)?.rem_euclid(360);
    let boxes = boxes_of(e.get(crate::schema::BOXES)?)?;
    let fine = |r: [f64; 4]| r.iter().all(|x| x.is_finite() && x.abs() <= 1.0e7) && r[2] != r[0] && r[3] != r[1];
    if !fine(boxes.media) || [boxes.crop, boxes.bleed, boxes.trim, boxes.art].into_iter().flatten().any(|r| !fine(r)) {
        return None;
    }
    let label = e.get(crate::schema::LABEL).filter(|v| !v.is_null()).and_then(label_of);
    let transition = e.get(TRANSITION).filter(|v| !v.is_null()).and_then(transition_of);
    Some(PageState { id, pos, del: deleted(e), rotate, boxes, label, transition })
}

/// Pages made live: a blank page, or a duplicate of a page's base content (annotations come
/// from the `annots` root). A page with a content package starts blank; the package is
/// installed afterwards ([`crate::content`]).
struct LivePages<'a> {
    snap: &'a Snapshot,
}

impl LivePages<'_> {
    /// The content page `id` gets: a duplicate of a duplicate (or of a blank page) is followed to
    /// the page whose content it copies, since page content does not change while live.
    fn content(&self, id: &str) -> Option<Value> {
        let mut c = self.snap.pages.get(id)?.get(CONTENT)?.clone();
        for _ in 0..64 {
            let Some(src) = c.get(CONTENT_DUP).and_then(Value::as_str) else { return Some(c) };
            match self.snap.pages.get(src).and_then(|e| e.get(CONTENT)) {
                Some(Value::String(s)) if s == CONTENT_BLANK => return Some(Value::from(CONTENT_BLANK)),
                // A source edited live since: the duplicate copied its content as it was before
                // (a duplicate of a page with a package carries the package itself).
                Some(next @ Value::Object(_)) if !crate::content::is_package(next) => c = next.clone(),
                // The source's base content: copy it.
                _ => return Some(c),
            }
        }
        None
    }
}

impl PageSource for LivePages<'_> {
    fn create(&self, doc: &mut Document, state: &PageState) -> Result<ObjRef, OrganizeError> {
        match self.content(state.id.as_str()) {
            Some(Value::String(s)) if s == CONTENT_BLANK => pdfcraft_organize::BlankPages.create(doc, state),
            // A content package: a blank page now, its package installed by the live session
            // (lane PO) or the worker ([`crate::install_packages`]).
            Some(v) if crate::content::is_package(&v) => pdfcraft_organize::BlankPages.create(doc, state),
            Some(Value::Object(m)) if m.len() == 1 && m.get(CONTENT_DUP).and_then(Value::as_str).is_some() => {
                let src = m.get(CONTENT_DUP).and_then(Value::as_str).and_then(PageId::parse);
                let found = src.as_ref().and_then(|s| pdfcraft_organize::page_by_id(doc, s));
                let Some(src) = found else { return Err(OrganizeError::Invalid(format!("page {} copies a page this file lacks", state.id))) };
                let mut d: Dict = doc.get(src).as_dict().cloned().unwrap_or_default();
                // Inherited resources and boxes are pushed down by `apply_pages`; the copy's own
                // annotations come from the annotations root.
                for k in [&b"Annots"[..], b"PCLiveId", b"Parent", b"StructParents", b"B", b"Metadata"] {
                    d.remove(k);
                }
                if !d.contains(b"Resources") {
                    let page = pdfcraft_model::pages(doc).into_iter().find(|p| p.obj == src);
                    if let Some(r) = page.and_then(|p| p.dict.get(b"Resources").cloned()) {
                        d.set(b"Resources".to_vec(), r);
                    }
                }
                Ok(doc.add(d))
            }
            _ => Err(OrganizeError::Invalid(format!("page {} has content this build can't install yet", state.id))),
        }
    }
}

fn land_pages(doc: &mut Document, snap: &Snapshot) -> Result<(), String> {
    let states = page_states(snap);
    if states.is_empty() {
        return Ok(());
    }
    match pdfcraft_organize::apply_pages(doc, &states, &LivePages { snap }) {
        Ok(()) => Ok(()),
        // Every page deleted, or a page this file can't make: the tree stays as it is.
        Err(e) => {
            log::warn!("pdfcraft-live: the pages did not land: {e}");
            Err(format!("the pages did not land: {e}"))
        }
    }
}

// ── annotations ────────────────────────────────────────────────────────────────────────────

/// Each listed annotation: id -> (page, its object when it has one).
fn listed(doc: &Document) -> HashMap<String, (ObjRef, Option<ObjRef>)> {
    let mut out = HashMap::new();
    for (page, _) in page_refs(doc) {
        for (i, e) in annots_of(doc, page).iter().enumerate() {
            if let Some(id) = annot::id_of(doc, page, i) {
                out.entry(id.to_string()).or_insert((page, e.as_ref()));
            }
        }
    }
    out
}

fn land_annots(doc: &mut Document, snap: &Snapshot, ids: &[String], live: &HashMap<String, ObjRef>, refs: &mut Refs, out: &mut Landing) {
    let mut on = listed(doc);
    for (id, (_, r)) in &on {
        if let Some(r) = r {
            refs.annots.entry(id.clone()).or_insert(*r);
        }
    }
    // Parents before replies, so a reply finds its parent.
    let mut order: Vec<&String> = ids.iter().filter(|id| snap.annots.contains_key(*id)).collect();
    order.sort_by_key(|id| snap.annots.get(*id).and_then(|e| e.get("irt")).is_some_and(|v| !v.is_null()));
    for id in order {
        let Some(e) = snap.annots.get(id) else { continue };
        let Ok(aid) = id.parse::<AnnotId>() else {
            out.skipped += 1;
            continue;
        };
        let known = refs.annots.get(id).copied().or(match aid {
            AnnotId::Obj(r) if doc.get(r).as_dict().is_some() => Some(r),
            _ => None,
        });
        let page = e.get(PAGE).and_then(Value::as_str).and_then(|p| live.get(p)).copied();
        let shown = on.get(id).copied();
        let hide = deleted(e) || page.is_none();
        // Off the page it is on when it is hidden or moved to another page.
        if let Some((at, Some(r))) = shown
            && (hide || Some(at) != page)
        {
            if let Err(err) = annot::remove(doc, at, r) {
                log::debug!("pdfcraft-live: annotation {id} did not come off its page: {err}");
            }
            on.remove(id);
        }
        let Some(page) = page.filter(|_| !hide) else { continue };
        let Some(mut props) = annot_props(e) else {
            out.skipped += 1;
            continue;
        };
        // A link to a tombstoned page is written with no destination (ruling 4): an id no page
        // carries, so the upsert drops `/Dest` and `/A`. Restore lands it again with its page.
        if let Some(annot::LinkProps::Page { page: target, .. }) = &mut props.link
            && snap.is_deleted(RootName::Pages, target)
        {
            target.clear();
        }
        let existing = match known {
            Some(r) => Some(r),
            None if props.sub == "Widget" => match make_widget(doc, e, page, &props, refs) {
                Some(r) => Some(r),
                None => {
                    out.skipped += 1;
                    continue;
                }
            },
            None => None,
        };
        // A widget's appearance state is its field's value, which the values land sets.
        if props.sub == "Widget"
            && let Some(cur) = existing.and_then(|r| annot::props(doc, r).ok())
        {
            props.appearance_state = cur.appearance_state;
        }
        match annot::upsert(doc, page, existing, &props, &NoImages) {
            Ok(r) => {
                if let AnnotId::Live(n) = aid
                    && let Err(err) = annot::set_live_id(doc, r, n)
                {
                    log::debug!("pdfcraft-live: annotation {id} kept no id: {err}");
                }
                refs.annots.insert(id.clone(), r);
                if let Ok(drawn) = annot::props(doc, r)
                    && drawn.rect != props.rect
                {
                    out.echo.push((id.clone(), drawn.rect));
                }
            }
            Err(err) => {
                log::debug!("pdfcraft-live: annotation {id} did not land: {err}");
                out.skipped += 1;
            }
        }
    }
}

/// A widget for a field made live (PB2 makes fields without widgets): a kid of the field,
/// unlisted, which the annotation upsert then lists and draws.
fn make_widget(doc: &mut Document, e: &Entry, page: ObjRef, props: &annot::AnnotProps, refs: &Refs) -> Option<ObjRef> {
    let field_id = e.get(FIELD)?.as_str()?;
    let field = refs.fields.get(field_id).copied().or_else(|| forms::find_field(doc, &field_id.parse().ok()?).map(|f| f.obj))?;
    let mut d = Dict::new();
    d.set(b"Type".to_vec(), Object::name("Annot"));
    d.set(b"Subtype".to_vec(), Object::name("Widget"));
    d.set(b"Rect".to_vec(), Object::Array(props.rect.iter().map(|x| Object::Real(*x)).collect()));
    d.set(b"P".to_vec(), Object::Ref(page));
    d.set(b"Parent".to_vec(), Object::Ref(field));
    let w = doc.add(d);
    let mut kids =
        doc.get(field).as_dict().and_then(|f| f.get(b"Kids")).map(|k| doc.resolve(k).as_array().cloned().unwrap_or_default()).unwrap_or_default();
    kids.push(Object::Ref(w));
    doc.update_dict(field, |f| f.set(b"Kids".to_vec(), Object::Array(kids))).ok()?;
    Some(w)
}

// ── form fields ────────────────────────────────────────────────────────────────────────────

fn land_fields(doc: &mut Document, snap: &Snapshot, ids: &[String], refs: &mut Refs, out: &mut Landing) {
    for f in pdfcraft_forms::fields(doc) {
        refs.fields.entry(forms::field_id(doc, &f).to_string()).or_insert(f.obj);
    }
    for id in ids {
        let Some(e) = snap.forms.get(id) else { continue };
        if deleted(e) {
            continue;
        }
        let Ok(fid) = id.parse::<FieldId>() else {
            out.skipped += 1;
            continue;
        };
        let Some(props) = field_props(e) else {
            out.skipped += 1;
            continue;
        };
        // A field put back by Restore is attached before it is found.
        if let Some(r) = refs.fields.get(id).copied() {
            attach(doc, r);
        }
        match forms::upsert_field(doc, Some(&fid), &props) {
            Ok(got) => {
                if let Some(f) = forms::find_field(doc, &got) {
                    refs.fields.insert(id.clone(), f.obj);
                }
            }
            Err(err) => {
                log::debug!("pdfcraft-live: field {id} did not land: {err}");
                out.skipped += 1;
            }
        }
    }
}

/// Attach or detach each field of `ids` as its tombstone and its widgets' pages say.
fn place_fields(doc: &mut Document, snap: &Snapshot, ids: &BTreeSet<String>, live: &HashMap<String, ObjRef>, refs: &Refs) {
    if ids.is_empty() {
        return;
    }
    let mut widgets: HashMap<&str, (usize, usize)> = HashMap::new();
    for e in snap.annots.values() {
        let Some(f) = e.get(FIELD).and_then(Value::as_str) else { continue };
        let w = widgets.entry(f).or_default();
        w.0 += 1;
        let page = e.get(PAGE).and_then(Value::as_str);
        if deleted(e) || page.is_none_or(|p| !live.contains_key(p)) {
            w.1 += 1;
        }
    }
    for id in ids {
        let Some(e) = snap.forms.get(id) else { continue };
        let Some(r) = refs.fields.get(id).copied() else { continue };
        let all_gone = widgets.get(id.as_str()).is_some_and(|(n, gone)| *n > 0 && n == gone);
        if deleted(e) || all_gone {
            detach(doc, r);
        } else {
            attach(doc, r);
        }
    }
}

/// The list a field belongs to: its parent's `/Kids`, or the AcroForm's `/Fields`.
fn holder(doc: &Document, r: ObjRef) -> Option<(Option<ObjRef>, Vec<Object>)> {
    let parent = doc.get(r).as_dict().and_then(|d| d.reference(b"Parent"));
    match parent {
        Some(p) => {
            let kids = doc.get(p).as_dict().and_then(|d| d.get(b"Kids")).map(|k| doc.resolve(k).as_array().cloned().unwrap_or_default());
            Some((Some(p), kids.unwrap_or_default()))
        }
        None => {
            let af = pdfcraft_forms::acroform(doc)?;
            let fields = af.get(b"Fields").map(|f| doc.resolve(f).as_array().cloned().unwrap_or_default()).unwrap_or_default();
            Some((None, fields))
        }
    }
}

fn put_holder(doc: &mut Document, parent: Option<ObjRef>, list: Vec<Object>) {
    let r = match parent {
        Some(p) => doc.update_dict(p, |d| d.set(b"Kids".to_vec(), Object::Array(list))),
        None => {
            let Some(cat) = doc.root() else { return };
            match doc.get(cat).as_dict().and_then(|d| d.get(b"AcroForm").cloned()) {
                Some(Object::Ref(af)) => doc.update_dict(af, |d| d.set(b"Fields".to_vec(), Object::Array(list))),
                Some(Object::Dict(mut af)) => {
                    af.set(b"Fields".to_vec(), Object::Array(list));
                    doc.update_dict(cat, |d| d.set(b"AcroForm".to_vec(), Object::Dict(af)))
                }
                _ => return,
            }
        }
    };
    if let Err(e) = r {
        log::debug!("pdfcraft-live: a field list did not change: {e}");
    }
}

fn detach(doc: &mut Document, r: ObjRef) {
    let Some((parent, mut list)) = holder(doc, r) else { return };
    let n = list.len();
    list.retain(|o| o.as_ref() != Some(r));
    if list.len() != n {
        put_holder(doc, parent, list);
    }
}

fn attach(doc: &mut Document, r: ObjRef) {
    let Some((parent, mut list)) = holder(doc, r) else { return };
    if !list.iter().any(|o| o.as_ref() == Some(r)) {
        list.push(Object::Ref(r));
        put_holder(doc, parent, list);
    }
}

/// The tab and calculation orders, as id lists from the order keys.
fn land_orders(doc: &mut Document, snap: &Snapshot) {
    let ordered = |key: &str| -> Vec<FieldId> {
        let mut keyed: Vec<(&str, &str)> =
            snap.forms.iter().filter(|(_, e)| !deleted(e)).filter_map(|(id, e)| Some((e.get(key)?.as_str()?, id.as_str()))).collect();
        keyed.sort_unstable();
        keyed.into_iter().filter_map(|(_, id)| id.parse().ok()).collect()
    };
    let tab = ordered(TAB);
    if !tab.is_empty()
        && forms::tab_order_ids(doc) != tab
        && let Err(e) = forms::set_tab_order_ids(doc, &tab)
    {
        log::debug!("pdfcraft-live: the tab order did not land: {e}");
    }
    let calc = ordered(CALC);
    if forms::calculation_order_ids(doc) != calc
        && let Err(e) = forms::set_calculation_order_ids(doc, &calc)
    {
        log::debug!("pdfcraft-live: the calculation order did not land: {e}");
    }
}

fn land_values(doc: &mut Document, snap: &Snapshot, names: &[String], out: &mut Landing) {
    let mut changes: BTreeMap<String, FieldValue> = BTreeMap::new();
    for name in names {
        let Some(v) = snap.fields.get(name).and_then(|e| e.get(VALUE)) else { continue };
        match serde_json::from_value::<FieldValue>(v.clone()) {
            Ok(v) => {
                changes.insert(name.clone(), v);
            }
            Err(_) => out.skipped += 1,
        }
    }
    if changes.is_empty() {
        return;
    }
    // A calculated field's value is worked out here, never taken from a peer (PX F1): an older
    // peer may still send one, computed from its own view of the form.
    let derived = forms::derived(doc);
    changes.retain(|name, _| !derived.contains(name));
    if changes.is_empty() {
        return;
    }
    let applied = forms::set_values(doc, &changes, ScriptPolicy::FormatOnly);
    // The form's calculations follow the values that landed, on every peer and in the document
    // service's save, so concurrent fills of the fields a total reads give the same total
    // everywhere. Nothing landed, nothing recalculated: joining a room changes no value.
    if !applied.changed.is_empty()
        && let Err(e) = forms::recalculate_derived(doc)
    {
        log::debug!("pdfcraft-live: the form's calculations did not run: {e}");
    }
    for (name, why) in applied.refused {
        // A value for a field that is deleted, not here yet, or out of the form while its pages are
        // deleted is not a refusal to tell: it lands once the field is back.
        if matches!(why, pdfcraft_forms::FormError::NoSuchField(_) | pdfcraft_forms::FormError::NoForm) {
            log::debug!("pdfcraft-live: no field {name:?} for its value");
            continue;
        }
        out.refused.push((name, why.to_string()));
    }
}

fn land_info(doc: &mut Document, snap: &Snapshot, keys: &[String], out: &mut Landing) {
    for key in keys.iter().take(MAX_INFO) {
        let want = snap.info.get(key).and_then(|e| e.get(VALUE)).and_then(Value::as_str).unwrap_or("").trim();
        let have = pdfcraft_organize::info(doc, key).unwrap_or_default();
        if have.trim() == want {
            continue;
        }
        if let Err(e) = pdfcraft_organize::set_info(doc, key, want) {
            log::debug!("pdfcraft-live: information {key:?} did not land: {e}");
            out.skipped += 1;
        }
    }
}
