//! Live field values and form design by id (PB2). Every fixture is built here, in code.

use std::collections::BTreeMap;
use std::sync::Arc;

use pdfcraft_cos::{Document, ObjRef, PdfString, SaveOptions, write_incremental};

use super::*;
use crate::{FieldEvent, ScriptResult};

/// One page with a form: a text field with Format, Keystroke and Validate scripts (`qty`), a
/// multi-line text field, a check box, a radio group that can't be turned off, a combo box with
/// export values, a multi-select list, a read-only field with a Calculate script (`total`), a field
/// with an AF sum of `qty` (`total2`), both in `/CO`, and a parent `address` with two kids.
fn form_bytes() -> Vec<u8> {
    let objs: Vec<&str> = vec![
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",                 // 1
        "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 600 800] >>", // 2
        "<< /Type /Page /Parent 2 0 R /Annots [10 0 R 11 0 R 12 0 R 14 0 R 15 0 R 16 0 R 17 0 R 18 0 R 19 0 R 21 0 R 22 0 R] >>", // 3
        "<< /Fields [10 0 R 11 0 R 12 0 R 13 0 R 16 0 R 17 0 R 18 0 R 19 0 R 20 0 R] /CO [18 0 R 19 0 R] /DA (/Helv 0 Tf 0 g) /DR << /Font << /Helv 5 0 R >> >> >>", // 4
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>", // 5
        "<< /Length 0 >>\nstream\n\nendstream",                                              // 6
        "<< /Length 0 >>\nstream\n\nendstream",                                              // 7
        "null",                                                                              // 8
        "null",                                                                              // 9
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (qty) /Rect [50 700 250 720] /P 3 0 R /AA << /F << /S /JavaScript /JS (event.value = '#' + event.value;) >> /K << /S /JavaScript /JS (event.rc = false;) >> /V << /S /JavaScript /JS (event.rc = false;) >> >> >>", // 10
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (notes) /Ff 4096 /Rect [50 600 250 680] /P 3 0 R >>", // 11
        "<< /Type /Annot /Subtype /Widget /FT /Btn /T (agree) /V /Off /AS /Off /Rect [300 700 315 715] /P 3 0 R /AP << /N << /Yes 6 0 R /Off 7 0 R >> >> >>", // 12
        "<< /FT /Btn /T (size) /Ff 49152 /V /S /Kids [14 0 R 15 0 R] >>", // 13
        "<< /Type /Annot /Subtype /Widget /Parent 13 0 R /AS /S /Rect [300 650 315 665] /P 3 0 R /AP << /N << /S 6 0 R /Off 7 0 R >> >> >>", // 14
        "<< /Type /Annot /Subtype /Widget /Parent 13 0 R /AS /Off /Rect [330 650 345 665] /P 3 0 R /AP << /N << /L 6 0 R /Off 7 0 R >> >> >>", // 15
        "<< /Type /Annot /Subtype /Widget /FT /Ch /T (country) /Ff 131072 /Opt [[(ca) (Canada)] [(fr) (France)]] /Rect [300 600 450 620] /P 3 0 R >>", // 16
        "<< /Type /Annot /Subtype /Widget /FT /Ch /T (toppings) /Ff 2097152 /Opt [(Cheese) (Ham) (Olives)] /Rect [300 500 450 580] /P 3 0 R >>", // 17
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (total) /Ff 1 /Rect [50 400 250 420] /P 3 0 R /AA << /C << /S /JavaScript /JS (event.value = 99;) >> >> >>", // 18
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (total2) /Rect [50 370 250 390] /P 3 0 R /AA << /C << /S /JavaScript /JS (AFSimple_Calculate\\(\"SUM\", new Array \\(\"qty\"\\)\\);) >> >> >>", // 19
        "<< /T (address) /Kids [21 0 R 22 0 R] >>", // 20
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (city) /Parent 20 0 R /Rect [50 300 250 320] /P 3 0 R >>", // 21
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (street) /Parent 20 0 R /Rect [50 270 250 290] /P 3 0 R >>", // 22
    ];
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

fn form() -> Document {
    Document::open(Arc::new(form_bytes())).expect("opens")
}

fn reopen(doc: &Document) -> Document {
    let bytes = write_incremental(doc, &SaveOptions::default()).expect("writes");
    Document::open(Arc::new(bytes)).expect("reopens")
}

fn id_named(doc: &Document, name: &str) -> FieldId {
    let f = fields(doc).into_iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no field {name}"));
    field_id(doc, &f)
}

fn names(doc: &Document) -> Vec<String> {
    let mut n: Vec<String> = fields(doc).into_iter().map(|f| f.name).collect();
    n.sort();
    n
}

/// Records the events it runs. Format prefixes `#`; Keystroke and Validate refuse everything, so a
/// value that went through them would be refused.
#[derive(Default)]
struct Recording {
    events: Vec<FieldEvent>,
    accept: bool,
}

impl Scripts for Recording {
    fn run(&mut self, event: FieldEvent, _: &str, _: &Field, value: &str, _: &[Field], _: &Document) -> ScriptResult {
        self.events.push(event);
        let (rc, value) = match event {
            FieldEvent::Format => (true, format!("#{value}")),
            FieldEvent::Keystroke | FieldEvent::Validate => (self.accept, value.to_string()),
            FieldEvent::Calculate => (true, value.to_string()),
        };
        ScriptResult { rc, value, value_set: false, changes: Vec::new(), message: None }
    }
}

/// A field to change and how.
type Edit<'a> = (&'a str, &'a dyn Fn(&mut FieldProps));

fn map(items: &[(&str, FieldValue)]) -> BTreeMap<String, FieldValue> {
    items.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}

#[test]
fn values_round_trip_for_every_kind() {
    let on = map(&[
        ("qty", FieldValue::Text("7".into())),
        ("notes", FieldValue::Text("line one\nline two".into())),
        ("agree", FieldValue::Text("Yes".into())),
        ("size", FieldValue::Radio(Some("L".into()))),
        ("country", FieldValue::Choice(vec!["fr".into()])),
        ("toppings", FieldValue::Choice(vec!["Ham".into(), "Olives".into()])),
    ]);
    // Off again: an unchecked box, a radio group with none selected (it can't be turned off by
    // hand, but the editing peer's reset did), an empty list.
    let off = map(&[
        ("agree", FieldValue::Check(false)),
        ("size", FieldValue::Radio(None)),
        ("toppings", FieldValue::Choice(Vec::new())),
        ("notes", FieldValue::Text(String::new())),
    ]);
    for changes in [on, off] {
        let mut a = form();
        let before = values(&a);
        let r = set_values(&mut a, &changes, ScriptPolicy::FormatOnly);
        assert!(r.refused.is_empty(), "refused: {:?}", r.refused);
        let va = values(&a);
        for (k, v) in &changes {
            assert_eq!(va.get(k), Some(v), "{k} after the write");
        }
        assert!(changes.iter().any(|(k, v)| before.get(k) != Some(v)), "the changes change something");
        // Another peer, from the same base, takes every value and ends equal, also once saved.
        let mut b = form();
        set_values(&mut b, &va, ScriptPolicy::FormatOnly);
        assert_eq!(values(&b), va);
        let mut b = reopen(&b);
        assert_eq!(values(&b), va, "values survive a save");
        // A second apply of the same values changes nothing.
        let again = set_values(&mut b, &va, ScriptPolicy::FormatOnly);
        assert!(again.changed.is_empty() && again.refused.is_empty());
        assert!(!b.is_modified(), "an equal apply leaves the file unmodified");
        // Values are JSON for the replica.
        let json = serde_json::to_string(&va).expect("serializes");
        assert_eq!(serde_json::from_str::<BTreeMap<String, FieldValue>>(&json).expect("parses"), va);
    }
}

#[test]
fn a_remote_value_runs_format_but_not_keystroke_validate_or_calculate() {
    // The fixture does calculate: a value the user enters runs Calculate and fills the AF sum.
    let mut user = form();
    let mut rec = Recording { accept: true, ..Recording::default() };
    crate::set_value_with(&mut user, "qty", &FieldValue::Text("4".into()), &mut rec).expect("user input");
    assert!(rec.events.contains(&FieldEvent::Calculate), "the fixture runs Calculate on input");
    assert_eq!(values(&user).get("total2"), Some(&FieldValue::Text("4".into())), "the fixture's AF sum calculates on input");

    let mut doc = form();
    let mut rec = Recording::default();
    let changes = map(&[("qty", FieldValue::Text("abc".into())), ("total", FieldValue::Text("12".into()))]);
    let r = set_values_with(&mut doc, &changes, ScriptPolicy::FormatOnly, &mut rec);
    assert!(r.refused.is_empty(), "a refusing Keystroke/Validate and a read-only field don't refuse a remote value: {:?}", r.refused);
    assert!(rec.events.contains(&FieldEvent::Format), "Format runs: {:?}", rec.events);
    for skipped in [FieldEvent::Keystroke, FieldEvent::Validate, FieldEvent::Calculate] {
        assert!(!rec.events.contains(&skipped), "{skipped:?} ran: {:?}", rec.events);
    }
    let v = values(&doc);
    assert_eq!(v.get("qty"), Some(&FieldValue::Text("abc".into())));
    assert_eq!(v.get("total"), Some(&FieldValue::Text("12".into())), "the calculated value arrives as a value");
    assert_eq!(v.get("total2"), Some(&FieldValue::Text(String::new())), "no AF calculation ran either");
}

#[test]
fn props_round_trip_and_an_equal_upsert_changes_nothing() {
    let base = form();
    for f in fields(&base) {
        let id = field_id(&base, &f);
        let p = props(&base, &id).expect("props");
        p.check().unwrap_or_else(|e| panic!("{}: the file's own props pass the check: {e}", f.name));
        let json = serde_json::to_string(&p).expect("serializes");
        assert_eq!(serde_json::from_str::<FieldProps>(&json).expect("parses"), p, "{}", f.name);
        let mut fresh = form();
        assert_eq!(upsert_field(&mut fresh, Some(&id), &p).expect("upsert"), id);
        assert!(!fresh.is_modified(), "{}: equal props leave the file unmodified", f.name);
        let parsed: FieldId = id.to_string().parse().expect("id parses");
        assert_eq!(parsed, id);
    }

    // Changed props on one peer, applied on another, read back the same.
    let mut a = form();
    let mut edits = Vec::new();
    let changes: [Edit; 4] = [
        ("country", &|p: &mut FieldProps| {
            p.options.push(("de".into(), "Germany".into()));
            p.tooltip = Some("Where you live".into());
            p.align = 2;
            p.size = 9.0;
        }),
        ("qty", &|p: &mut FieldProps| {
            p.max_len = Some(5);
            p.flags |= flags::REQUIRED;
            p.default = vec!["1".into()];
        }),
        ("agree", &|p: &mut FieldProps| p.exports = vec!["accepted".into()]),
        ("toppings", &|p: &mut FieldProps| p.flags &= !flags::MULTI_SELECT),
    ];
    for (name, edit) in changes {
        let id = id_named(&a, name);
        let mut p = props(&a, &id).expect("props");
        let old = p.clone();
        edit(&mut p);
        assert_ne!(p, old);
        upsert_field(&mut a, Some(&id), &p).expect("upsert");
        assert_eq!(props(&a, &id).expect("props"), p, "{name} reads back as written");
        edits.push((id, p));
    }
    let mut b = form();
    for (id, p) in &edits {
        upsert_field(&mut b, Some(id), p).expect("upsert on the other peer");
    }
    let b = reopen(&b);
    for (id, p) in &edits {
        assert_eq!(&props(&b, id).expect("props"), p, "{id} on the other peer, after a save");
    }
}

#[test]
fn a_live_field_is_made_found_by_its_live_id_and_removed() {
    let mut a = form();
    let id = FieldId::Live((7u64 << 32) | 1);
    let p = FieldProps {
        kind: FieldKind::Text,
        name: vec!["address".into(), "zip".into()],
        flags: 0,
        options: Vec::new(),
        exports: Vec::new(),
        default: Vec::new(),
        max_len: Some(5),
        align: 0,
        font: "Helv".into(),
        size: 10.0,
        tooltip: None,
    };
    assert_eq!(upsert_field(&mut a, Some(&id), &p).expect("made"), id);
    let a = reopen(&a);
    let made = find_field(&a, &id).expect("found by its live id after a save");
    assert_eq!(made.name, "address.zip");
    assert_eq!(props(&a, &id).expect("props"), p);
    let mut a = a;
    assert_eq!(upsert_field(&mut a, Some(&id), &p).expect("again"), id, "a second upsert finds it");
    assert_eq!(names(&a).iter().filter(|n| *n == "address.zip").count(), 1);
    // A name another field holds is refused.
    let taken = FieldProps { name: vec!["qty".into()], ..p.clone() };
    assert!(upsert_field(&mut a, Some(&FieldId::Live(99)), &taken).is_err());
    remove_field(&mut a, &id).expect("removed");
    assert!(find_field(&a, &id).is_none());
}

#[test]
fn a_renamed_parent_renames_its_kids_and_keeps_them() {
    let paris = map(&[("address.city", FieldValue::Text("Paris".into()))]);
    let mut a = form();
    set_values(&mut a, &paris, ScriptPolicy::FormatOnly);
    let kids = [id_named(&a, "address.city"), id_named(&a, "address.street")];
    // Peer A renames the parent itself.
    a.update_dict(ObjRef::new(20, 0), |d| d.set(b"T".to_vec(), PdfString::text("home"))).expect("rename");
    let renamed: Vec<FieldProps> = kids.iter().map(|id| props(&a, id).expect("props")).collect();
    assert!(renamed.iter().all(|p| p.name.first().map(String::as_str) == Some("home")));

    let mut b = form();
    set_values(&mut b, &paris, ScriptPolicy::FormatOnly);
    let widgets_before: Vec<Vec<ObjRef>> = kids.iter().map(|id| find_field(&b, id).expect("kid").widgets.iter().map(|w| w.obj).collect()).collect();
    for (id, p) in kids.iter().zip(&renamed) {
        upsert_field(&mut b, Some(id), p).expect("apply the kid's new name");
    }
    let b = reopen(&b);
    assert!(names(&b).contains(&"home.city".to_string()) && names(&b).contains(&"home.street".to_string()));
    assert!(!names(&b).iter().any(|n| n.starts_with("address.")), "no kid is left under the old name: {:?}", names(&b));
    for ((id, p), before) in kids.iter().zip(&renamed).zip(&widgets_before) {
        let f = find_field(&b, id).expect("the kid keeps its id");
        assert_eq!(&f.widgets.iter().map(|w| w.obj).collect::<Vec<_>>(), before, "the kid keeps its widgets");
        assert_eq!(&props(&b, id).expect("props"), p);
    }
    assert_eq!(values(&b).get("home.city"), Some(&FieldValue::Text("Paris".into())), "the kid keeps its value");
}

#[test]
fn the_calculation_and_tab_orders_apply_as_id_lists() {
    let mut a = form();
    let mut calc = calculation_order_ids(&a);
    assert!(calc.len() >= 2);
    calc.reverse();
    set_calculation_order_ids(&mut a, &calc).expect("calc order");
    assert_eq!(calculation_order_ids(&a), calc);
    let mut tabs = tab_order_ids(&a);
    assert!(tabs.len() >= 3);
    tabs.reverse();
    set_tab_order_ids(&mut a, &tabs).expect("tab order");
    assert_eq!(tab_order_ids(&a), tabs);

    let mut b = form();
    set_calculation_order_ids(&mut b, &calc).expect("calc order");
    set_tab_order_ids(&mut b, &tabs).expect("tab order");
    let mut b = reopen(&b);
    assert_eq!(calculation_order_ids(&b), calc);
    assert_eq!(tab_order_ids(&b), tabs);
    set_calculation_order_ids(&mut b, &calc).expect("again");
    set_tab_order_ids(&mut b, &tabs).expect("again");
    assert!(!b.is_modified(), "equal orders leave the file unmodified");
}

#[test]
fn hostile_props_and_ids_are_refused_without_a_change() {
    let doc = form();
    let id = id_named(&doc, "qty");
    let good = props(&doc, &id).expect("props");
    let bad: Vec<FieldProps> = vec![
        FieldProps { name: Vec::new(), ..good.clone() },
        FieldProps { name: vec!["a".into(); MAX_NAME_PARTS + 1], ..good.clone() },
        FieldProps { name: vec![" ".into()], ..good.clone() },
        FieldProps { name: vec!["a".repeat(MAX_TEXT_BYTES + 1)], ..good.clone() },
        FieldProps { size: f64::NAN, ..good.clone() },
        FieldProps { size: 1e9, ..good.clone() },
        FieldProps { size: -1.0, ..good.clone() },
        FieldProps { font: "Helv 99 Tf".into(), ..good.clone() },
        FieldProps { font: "/x".into(), ..good.clone() },
        FieldProps { align: 9, ..good.clone() },
        FieldProps { max_len: Some(u32::MAX), ..good.clone() },
        FieldProps { kind: FieldKind::Combo, ..good.clone() },
        FieldProps { options: vec![("a".into(), "a".into()); MAX_ITEMS + 1], ..good.clone() },
        FieldProps { default: vec!["x".repeat(MAX_TEXT_BYTES); 40], ..good.clone() },
        FieldProps { kind: FieldKind::Radio, flags: 0, ..good.clone() },
        FieldProps { kind: FieldKind::CheckBox, exports: vec!["Off".into()], ..good.clone() },
    ];
    for p in &bad {
        let mut d = form();
        assert!(upsert_field(&mut d, Some(&id), p).is_err(), "refused: {:?}", p.name.first().map(|n| n.len()));
        assert!(upsert_field(&mut d, Some(&FieldId::Live(5)), p).is_err());
        assert!(!d.is_modified(), "a refused upsert changes nothing");
    }
    for s in ["", "o", "o1", "o1.", "o.1", "o1.x", "o99999999999.1", "o1.70000", "g", "12345678901234567", "💥", "-1", "o-1.0"] {
        assert!(s.parse::<FieldId>().is_err(), "{s:?}");
    }
    // An object id no field has is not made.
    let mut d = form();
    assert!(upsert_field(&mut d, Some(&FieldId::Obj(ObjRef::new(4, 0))), &good).is_err());
    assert!(!d.is_modified());
}
