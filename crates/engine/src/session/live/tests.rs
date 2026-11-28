use std::sync::{Arc, Mutex};

use pdfcraft_cos::{ObjRef, Object};

use super::*;
use crate::{NewAnnotation, NoteIcon, Shape, Style, Watermark};

fn session_with(n: usize) -> (Session, DocId, Arc<Vec<u8>>) {
    let mut s = Session::new().with_clock(|| 1_700_000_000);
    let bytes = Arc::new(crate::tests::fixture(n));
    let id = s.open("live.pdf", None, bytes.clone(), None).expect("opens");
    (s, id, bytes)
}

fn note(page: usize, x: f64) -> Edit {
    let shape = Shape::Note { at: [x, 200.0], icon: NoteIcon::Comment };
    let style = Style::default_for(&shape);
    Edit::AddAnnotation(NewAnnotation { page, style, shape, contents: "note".into(), author: "Ann".into() })
}

fn undo_steps(s: &Session, id: DocId) -> usize {
    s.get(id).and_then(|d| d.editor.as_ref()).map_or(0, |e| e.undo.len())
}

fn page_refs(s: &Session, id: DocId) -> Vec<ObjRef> {
    let cos = &s.get(id).unwrap().editor.as_ref().unwrap().cos;
    pdfcraft_model::pages(cos).into_iter().map(|p| p.obj).collect()
}

/// A remote change that marks the catalog: a change the view does not show.
fn mark_catalog(e: &mut RemoteEditor<'_>) -> Result<(), EditError> {
    let root = e.cos().root().ok_or_else(|| EditError::Invalid("no catalog".into()))?;
    e.cos_mut().update_dict(root, |d| d.set(b"PCLiveTest".to_vec(), Object::Bool(true))).map_err(|e| EditError::Write(e.to_string()))
}

fn catalog_marked(s: &Session, id: DocId) -> bool {
    let cos = &s.get(id).unwrap().editor.as_ref().unwrap().cos;
    cos.root().and_then(|r| cos.get(r).as_dict().map(|d| d.contains(b"PCLiveTest"))).unwrap_or(false)
}

type Seen = Arc<Mutex<Vec<(String, Scope, bool)>>>;

/// An observer recording each report: the edit's label, its scope, and whether before and after
/// differ in the document information.
fn recording(s: &mut Session, id: DocId) -> Seen {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let observer = move |e: &Edited<'_>| {
        let info = |c: &pdfcraft_cos::Document| c.trailer().get(b"Info").map(|i| format!("{:?}", c.resolve(i)));
        log.lock().unwrap().push((e.edit.label().to_string(), e.scope, info(e.before) != info(e.after)));
    };
    s.set_edit_observer(id, Some(Box::new(observer)));
    seen
}

#[test]
fn apply_remote_adds_no_undo_step_and_appends_to_the_opened_file() {
    let (mut s, id, opened) = session_with(2);
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "Mine".into() }).unwrap();
    let seen = recording(&mut s, id);
    let before = s.get(id).unwrap().bytes.clone();
    s.apply_remote(id, &[RemoteScope::Full], mark_catalog).unwrap();
    assert_eq!(undo_steps(&s, id), 1, "only the local edit is undoable");
    assert!(seen.lock().unwrap().is_empty(), "a remote change is not reported back");
    let doc = s.get(id).unwrap();
    assert!(doc.bytes.starts_with(&opened), "the working file appends to the file as opened");
    assert_ne!(doc.bytes, before, "the working file holds the remote change");
    assert!(catalog_marked(&s, id));
}

#[test]
fn the_observer_hears_once_per_outer_apply_and_once_per_batch() {
    let (mut s, id, _) = session_with(3);
    let seen = recording(&mut s, id);
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "One".into() }).unwrap();
    let rotate = |p: usize| Edit::RotatePages { pages: vec![p], degrees: 90 };
    s.apply(id, Edit::Batch { label: "Rotate two".into(), edits: vec![rotate(0), rotate(1)] }).unwrap();
    // Neither a failed edit nor a remote change nor an ordered run is reported.
    assert!(s.apply(id, Edit::DeletePages { pages: vec![9] }).is_err());
    s.apply_remote(id, &[RemoteScope::Full], mark_catalog).unwrap();
    s.run_ordered(
        id,
        Edit::AddWatermark { pages: vec![0], settings: Watermark { text: "W".into(), ..Watermark::default() }, file: None, replace: false },
    )
    .unwrap();
    let seen = seen.lock().unwrap();
    let labels: Vec<&str> = seen.iter().map(|(l, ..)| l.as_str()).collect();
    assert_eq!(labels, ["Change Title", "Rotate two"]);
    assert_eq!((seen[0].1, seen[0].2), (Scope::Metadata, true), "the title edit, with the info before and after it");
    assert!(!seen[1].2, "the batch left the info alone");
}

/// A hook that records each call and takes one step each way.
struct Hook(Arc<Mutex<Vec<bool>>>, Label);

impl LiveUndoHook for Hook {
    fn step(&mut self, redo: bool) -> Option<Label> {
        self.0.lock().unwrap().push(redo);
        Some(self.1.clone())
    }
    fn next(&self, _redo: bool) -> Option<&Label> {
        Some(&self.1)
    }
}

#[test]
fn the_live_undo_hook_takes_undo_and_redo_and_clears_history() {
    let (mut s, id, _) = session_with(2);
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "Before live".into() }).unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    s.set_live_undo_hook(id, Some(Box::new(Hook(calls.clone(), Label::of("Live step")))));
    assert_eq!(undo_steps(&s, id), 0, "setting the hook clears the history");
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "Live".into() }).unwrap();
    assert_eq!(undo_steps(&s, id), 0, "no snapshots while live");
    let undo = crate::commands::command("edit.undo").unwrap();
    assert!(crate::commands::is_enabled(undo, &s, Some(id)), "Ctrl+Z stays enabled for the hook");
    assert_eq!(s.undo(id).unwrap(), Label::of("Live step"));
    assert_eq!(s.redo(id).unwrap(), Label::of("Live step"));
    assert_eq!(*calls.lock().unwrap(), [false, true]);
    assert_eq!(s.get(id).unwrap().info.title.as_deref(), Some("Live"), "the engine's own undo did not run");
    s.set_live_undo_hook(id, None);
    assert!(matches!(s.undo(id), Err(EditError::NothingToUndo)), "clearing the hook clears the history too");
}

#[test]
fn run_ordered_reports_exactly_the_touched_pages() {
    // A text edit on page 2.
    let (mut s, id, _) = session_with(3);
    let pages = page_refs(&s, id);
    let run = s.run_ordered(id, Edit::EditTextLine { page: 1, line: 0, text: "Changed".into() }).unwrap();
    assert_eq!(run.touched_pages, [pages[1]]);
    // A watermark over pages 1 and 3.
    let watermark = Watermark { text: "DRAFT".into(), ..Watermark::default() };
    let run = s.run_ordered(id, Edit::AddWatermark { pages: vec![0, 2], settings: watermark, file: None, replace: false }).unwrap();
    assert_eq!(run.touched_pages, [pages[0], pages[2]]);
    assert!(!Arc::ptr_eq(run.before.bytes(), run.after.bytes()) || run.before.is_modified());
    // Flattening comments that are only on page 2.
    let (mut s, id, _) = session_with(3);
    let pages = page_refs(&s, id);
    s.apply(id, note(1, 50.0)).unwrap();
    let run = s.run_ordered(id, Edit::Flatten { comments: true, fields: false }).unwrap();
    assert_eq!(run.touched_pages, [pages[1]]);
}

#[test]
fn run_ordered_refuses_what_is_not_page_content() {
    let (mut s, id, _) = session_with(2);
    let bytes = s.get(id).unwrap().bytes.clone();
    for edit in [Edit::SetInfo { key: "Title".into(), value: "x".into() }, Edit::Flatten { comments: true, fields: true }, Edit::Sanitize] {
        assert!(s.run_ordered(id, edit).is_err());
    }
    assert!(Arc::ptr_eq(&s.get(id).unwrap().bytes, &bytes), "the document is unchanged");
}

/// The variant names of `Edit`, read from its definition.
fn edit_variants() -> Vec<String> {
    let src = include_str!("../../edit.rs");
    let body = src.split("pub enum Edit {").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap_or_default();
    body.lines()
        .filter(|l| l.starts_with("    ") && !l.starts_with("     ") && l.trim_start().starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|l| l.trim().split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn live_scope_names_every_edit_variant() {
    let variants = edit_variants();
    assert!(variants.len() > 100, "the enumeration found the variants: {variants:?}");
    let classifier = include_str!("../live.rs");
    let classifier = classifier.split("pub fn live_scope").nth(1).and_then(|c| c.split("fn batch_class").next()).unwrap_or_default();
    let missing: Vec<&String> = variants.iter().filter(|v| !classifier.contains(&format!("Edit::{v}"))).collect();
    assert!(missing.is_empty(), "classify these in live_scope: {missing:?}");
}

#[test]
fn live_scope_classifies_a_sample_as_pl1_says() {
    use LiveClass::{Free, Ordered, Refused};
    let text = |page: usize| Edit::EditTextLine { page, line: 0, text: "x".into() };
    let watermark = Edit::AddWatermark { pages: vec![2, 0, 2], settings: Watermark::default(), file: None, replace: false };
    let cases = [
        (Edit::SetInfo { key: "Title".into(), value: "t".into() }, Free),
        (Edit::MovePages { pages: vec![1], to: 0 }, Free),
        (note(0, 10.0), Free),
        (Edit::SetFieldValue { name: "a".into(), value: crate::FieldValue::Text("b".into()) }, Free),
        (Edit::DeleteBookmark { path: vec![0] }, Free),
        (text(1), Ordered { pages: OrderedPages::Listed(vec![1]) }),
        (watermark, Ordered { pages: OrderedPages::Listed(vec![0, 2]) }),
        (Edit::Flatten { comments: true, fields: false }, Ordered { pages: OrderedPages::All }),
        (Edit::Flatten { comments: true, fields: true }, Refused(LiveRefusal::FlattenFields)),
        (Edit::ApplyRedactions { pages: None }, Refused(LiveRefusal::Redaction)),
        (Edit::RemoveProtection, Refused(LiveRefusal::WholeFile)),
        (Edit::Sanitize, Refused(LiveRefusal::WholeFile)),
        (Edit::Batch { label: "b".into(), edits: vec![text(3), text(1)] }, Ordered { pages: OrderedPages::Listed(vec![1, 3]) }),
        (
            Edit::Batch { label: "b".into(), edits: vec![text(0), Edit::RotatePages { pages: vec![0], degrees: 90 }] },
            Refused(LiveRefusal::MixedBatch),
        ),
        (Edit::Batch { label: "b".into(), edits: vec![note(0, 1.0), Edit::Sanitize] }, Refused(LiveRefusal::WholeFile)),
        (Edit::Batch { label: "b".into(), edits: vec![] }, Free),
    ];
    for (edit, want) in cases {
        let got = live_scope(&edit);
        assert_eq!(got, want, "{edit:?}");
        // Every content-scoped edit is ordered.
        if crate::history::scope_of(&edit) == Scope::Content {
            assert!(matches!(got, Ordered { .. }), "{edit:?}");
        }
    }
}

#[test]
fn a_panicking_or_failing_remote_change_leaves_the_document_as_it_was() {
    let (mut s, id, _) = session_with(2);
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "Mine".into() }).unwrap();
    let bytes = s.get(id).unwrap().bytes.clone();
    let generation = s.get(id).unwrap().generation;
    let panics = s.apply_remote(id, &[RemoteScope::Comments], |e| -> Result<(), EditError> {
        mark_catalog(e)?;
        panic!("hostile change")
    });
    assert!(panics.is_err());
    let fails = s.apply_remote(id, &[RemoteScope::Form], |e| {
        mark_catalog(e)?;
        Err::<(), _>(EditError::Invalid("no".into()))
    });
    assert!(fails.is_err());
    let doc = s.get(id).unwrap();
    assert!(Arc::ptr_eq(&doc.bytes, &bytes) && doc.generation == generation && !catalog_marked(&s, id));
    assert_eq!(undo_steps(&s, id), 1);
}

#[test]
fn a_panicking_observer_hook_or_remap_does_not_undo_the_change() {
    let (mut s, id, _) = session_with(2);
    s.set_edit_observer(id, Some(Box::new(|_: &Edited<'_>| panic!("observer"))));
    s.apply(id, Edit::SetInfo { key: "Title".into(), value: "Kept".into() }).unwrap();
    assert_eq!(s.get(id).unwrap().info.title.as_deref(), Some("Kept"));
    struct Panics;
    impl LiveUndoHook for Panics {
        fn step(&mut self, _: bool) -> Option<Label> {
            panic!("hook")
        }
        fn next(&self, _: bool) -> Option<&Label> {
            None
        }
    }
    s.set_live_undo_hook(id, Some(Box::new(Panics)));
    assert!(s.undo(id).is_err());
    assert_eq!(s.get(id).unwrap().info.title.as_deref(), Some("Kept"));
    s.apply_remote_with(id, &[], mark_catalog, |_| panic!("remap")).unwrap();
    assert!(catalog_marked(&s, id));
}

#[test]
fn apply_remote_with_says_where_the_annotations_went() {
    let (mut s, id, _) = session_with(2);
    s.apply(id, note(0, 10.0)).unwrap();
    s.apply(id, note(0, 60.0)).unwrap();
    let mut moved = None;
    // Someone else deleted the first note on page 1.
    s.apply_remote_with(
        id,
        &[RemoteScope::Comments],
        |e| {
            let page = pdfcraft_model::pages(e.cos())[0].obj;
            let annots = e.cos().dict(&Object::Ref(page)).and_then(|d| d.get(b"Annots").map(|a| e.cos().resolve(a)));
            let mut annots = annots.and_then(|a| a.as_array().cloned()).unwrap_or_default();
            annots.remove(0);
            e.cos_mut().update_dict(page, |d| d.set(b"Annots".to_vec(), Object::Array(annots))).map_err(|e| EditError::Write(e.to_string()))
        },
        |map| moved = Some((map.annotation(0, 0), map.annotation(0, 1), map.page(1))),
    )
    .unwrap();
    assert_eq!(moved, Some((None, Some((0, 0)), Some(1))));
    assert_eq!(s.get(id).unwrap().info.annotations.len(), 1, "the comment list was read again");
}
