//! Every tool, called with hostile arguments (D2) and with paths that try to leave `--root` (D3).
//!
//! app-agents.md rules 13 and 14 treat tool arguments as untrusted — they are the MCP attack surface, and an
//! agent can send any JSON at all. But `tools::check_args` only checks the *shape* of an argument
//! object: that it is an object, that it has no unknown keys, and that the required keys are
//! present and not null. **Types and ranges are not validated there**, so a string where an
//! integer belongs, `i64::MIN` where a page number belongs, or a 100,000-character path all reach
//! the handler. Each handler has to cope on its own, and nothing checked that they all did.
//!
//! These tests call every tool in the table with a zoo of hostile values and require two things:
//!
//! 1. **Nothing panics.** A panic in a tool is a crashed MCP server or CLI (app-agents.md rule 13), so
//!    every call must come back as `Ok` or as a `ToolError` the agent can read.
//! 2. **Nothing escapes `--root` or the automation roots.** Every path argument is tried with `..`
//!    traversal, absolute paths, Windows drive and UNC paths, and a planted symbolic link, under
//!    both `--root` and `--automation-read-root`/`--automation-write-root` (#4003). The call must
//!    fail, and afterwards nothing outside the root may have been created.
//!
//! The second is the mechanized form of the D3 audit. Reading the code says every handler resolves
//! its own paths and that no tool dispatches another internally; this keeps that true as tools are
//! added, which a written finding would not.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pdfcraft_automation::file_access::AutomationRoots;
use pdfcraft_automation::{Automation, ToolError, tools};
use serde_json::{Value, json};

/// A fresh empty directory for one test.
fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pdfcraft-hostile-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// Values chosen to break assumptions: wrong types, the ends of the numeric ranges, strings that
/// are empty, enormous, or full of separators and control characters, and containers that are
/// empty, mistyped or deeply nested.
fn zoo() -> Vec<Value> {
    let deep = {
        let mut v = json!(0);
        for _ in 0..64 {
            v = json!([v]);
        }
        v
    };
    vec![
        Value::Null,
        json!(true),
        json!(false),
        json!(0),
        json!(-1),
        json!(1),
        json!(i64::MAX),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(0.5),
        json!(-0.0),
        json!(1e308),
        json!(-1e308),
        json!(""),
        json!(" "),
        json!("0"),
        json!("-1"),
        json!("null"),
        json!("\0"),
        json!("\u{202E}gnp.txe"), // right-to-left override: a name that displays reversed
        json!("💥🙈"),
        json!("%n%s%p"),
        json!("a".repeat(100_000)),
        json!("../".repeat(64)),
        json!([]),
        json!([null]),
        json!([i64::MIN, i64::MAX]),
        json!(["", "../.."]),
        json!({}),
        json!({ "unexpected": 1 }),
        deep,
    ]
}

/// Paths that must never resolve inside the root. Absolute ones point into the test's own temp
/// `base` (the root's parent), never at real system files or network shares, so a confinement
/// bug can only touch what the test made. `linked`: the root holds `link-out`, a symbolic link
/// to `base`.
fn escapes(base: &std::path::Path, linked: bool) -> Vec<String> {
    let root = base.join("root");
    let mut out: Vec<String> = vec![
        "../outside.pdf".into(),
        "../../outside.pdf".into(),
        "../".repeat(40) + "outside.pdf",
        "sub/../../outside.pdf".into(),
        "./././../outside.pdf".into(),
        base.join("outside.pdf").to_string_lossy().into_owned(),
        base.join("new-outside.pdf").to_string_lossy().into_owned(),
        base.join("sub").join("new-outside.pdf").to_string_lossy().into_owned(),
        root.join("..").join("outside.pdf").to_string_lossy().into_owned(),
    ];
    if linked {
        out.push("link-out/outside.pdf".into());
        out.push(root.join("link-out").join("outside.pdf").to_string_lossy().into_owned());
    }
    // Backslashes separate only on Windows; elsewhere this is an ordinary file name in the root.
    if cfg!(windows) {
        out.push(r"..\..\outside.pdf".into());
        out.push(r"\\.\pipe\pdfcraft-hostile-escape.pdf".into());
    }
    out
}

/// A symbolic link to a folder, where the system allows one (Windows needs Developer Mode or an
/// administrator for it, #948).
fn dir_symlink(target: &std::path::Path, link: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(std::io::Error::other(format!("no symbolic links here: {} {}", target.display(), link.display())))
    }
}

/// The properties of `def` whose values are paths, by name and whether they are a list.
fn path_props(def: &pdfcraft_automation::ToolDef) -> Vec<(String, bool)> {
    let Some(props) = def.input_schema["properties"].as_object() else { return Vec::new() };
    props
        .iter()
        .filter(|(name, spec)| {
            // `out` (an output file) and `image` (a picture to place) are paths when they are
            // strings; `image` is an image number elsewhere, which the integer check skips.
            let is_pathish = matches!(name.as_str(), "path" | "paths" | "folder" | "out_dir" | "file" | "out" | "image")
                || spec["description"].as_str().is_some_and(|d| d.starts_with("A file path"));
            // `file_page` is a page number inside a file, not a path.
            is_pathish && spec["type"] != "integer"
        })
        .map(|(name, spec)| (name.clone(), spec["type"] == "array"))
        .collect()
}

/// An arguments object giving every required property a plausible value, so a hostile value for
/// one property is not masked by a "missing argument" error for another.
///
/// `doc` gets a **real** open document when one is given. Without that, almost every tool fails at
/// `self.doc()` before it ever looks at a path, and a confinement test would pass vacuously — as
/// an earlier version of this file did, even with `resolve` disabled entirely.
fn plausible_with(def: &pdfcraft_automation::ToolDef, doc: Option<u64>) -> serde_json::Map<String, Value> {
    let mut obj = plausible(def);
    if let Some(id) = doc
        && def.input_schema["properties"].as_object().is_some_and(|p| p.contains_key("doc"))
    {
        obj.insert("doc".into(), json!(id));
    }
    obj
}

fn plausible(def: &pdfcraft_automation::ToolDef) -> serde_json::Map<String, Value> {
    let mut obj = serde_json::Map::new();
    let props = def.input_schema["properties"].as_object().cloned().unwrap_or_default();
    for req in def.input_schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let spec = props.get(req).cloned().unwrap_or(Value::Null);
        let value = match spec["type"].as_str() {
            Some("integer") => json!(1),
            Some("number") => json!(1.0),
            Some("boolean") => json!(false),
            Some("array") => json!([]),
            Some("object") => json!({}),
            _ => json!("in.pdf"),
        };
        obj.insert(req.to_string(), value);
    }
    obj
}

/// Run `call`, turning a panic into a message instead of unwinding out of the test.
fn guarded(a: &mut Automation, tool: &str, args: &Value) -> std::result::Result<(), String> {
    let result = catch_unwind(AssertUnwindSafe(|| a.call(tool, args)));
    match result {
        Ok(Ok(_)) => Ok(()),
        // Any ToolError is a good outcome: the agent is told what was wrong.
        Ok(Err(ToolError::UnknownTool(_) | ToolError::InvalidArgs(_) | ToolError::Failed(_))) => Ok(()),
        Err(panic) => {
            let what = panic
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".into());
            Err(format!("{tool} panicked on {args}: {what}"))
        }
    }
}

/// A new one-page blank document, by id.
fn blank_doc(a: &mut Automation) -> u64 {
    let created = a.call("doc_create", &json!({ "from": "blank", "pages": 1 })).expect("create a blank document");
    created
        .into_iter()
        .find_map(|c| match c {
            pdfcraft_automation::Content::Json(v) => v["doc"].as_u64(),
            pdfcraft_automation::Content::Png { .. } => None,
        })
        .expect("the new document has an id")
}

/// Delete everything inside `dir`, so one tool never sees files an earlier tool wrote: a digital ID
/// that `sign_id_create` wrote to the `in.pdf` placeholder would stop every later `sign_document`
/// call at its decrypt, before the argument under test.
///
/// The entries are reached through the canonical path, as the tools reach them: on Windows that
/// is a `\\?\` path, whose names are taken literally. Through the plain path a file the tools
/// named `" "` would lose its trailing space and name `dir` itself, which would then be deleted.
fn empty_dir(dir: &Path) {
    let dir = dir.canonicalize().expect("the root exists");
    for entry in std::fs::read_dir(&dir).expect("read the root") {
        let entry = entry.unwrap_or_else(|e| panic!("list {}: {e}", dir.display()));
        let path = entry.path();
        let is_dir = entry.file_type().unwrap_or_else(|e| panic!("file type of {}: {e}", path.display())).is_dir();
        let removed = if is_dir { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
        removed.unwrap_or_else(|e| panic!("remove {} before the next tool: {e}", path.display()));
    }
}

/// `action_run` keeps going when one input path is refused and reports that refusal on the file.
/// That is still a confinement refusal: every file has an error naming the boundary, and none
/// has an output.
fn per_file_confinement_refusal(content: &[pdfcraft_automation::Content]) -> bool {
    let Some(files) = content.iter().find_map(|c| match c {
        pdfcraft_automation::Content::Json(v) => v.get("files").and_then(Value::as_array),
        pdfcraft_automation::Content::Png { .. } => None,
    }) else {
        return false;
    };
    !files.is_empty()
        && files.iter().all(|file| file.get("output").is_none() && file.get("error").and_then(Value::as_str).is_some_and(|e| e.contains("outside")))
}

/// Real values for the arguments a tool checks before the others, so a hostile value reaches the
/// argument it is meant for instead of failing on a placeholder. `sign_document` checks its
/// digital ID first and its document second: this ID opens with its password, and each call gets
/// a fresh document (which the caller closes), since a successful call signs it. The ID is a test
/// key with a low key derivation count, so the hundreds of calls that open it stay fast.
fn fixture(a: &mut Automation, root: &Path, tool: &str) -> serde_json::Map<String, Value> {
    match tool {
        "sign_document" => {
            let id = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sign/tests/data/ec-p256.p12");
            std::fs::copy(&id, root.join("id.p12")).expect("copy the test digital ID");
            let doc = blank_doc(a);
            let args = json!({ "doc": doc, "id": "id.p12", "password": "test", "out": "signed.pdf" });
            args.as_object().cloned().unwrap_or_default()
        }
        // Without a step, action_run returns "give action or steps" before it resolves folder
        // or paths, and that error would be counted as a confinement refusal.
        "action_run" => {
            let args = json!({ "steps": [{ "step": "set_title", "arg": "Confined" }] });
            args.as_object().cloned().unwrap_or_default()
        }
        _ => serde_json::Map::new(),
    }
}

#[test]
fn no_tool_panics_on_hostile_arguments() {
    let root = tmp("args");
    let mut a = Automation::new().with_root(&root).expect("root");
    let values = zoo();
    let mut failures = Vec::new();
    let mut calls = 0usize;

    for def in tools() {
        empty_dir(&root);
        // The whole arguments object, not just its properties.
        for bad in [json!(null), json!([]), json!("string"), json!(7), json!(true), json!({})] {
            calls += 1;
            if let Err(e) = guarded(&mut a, def.name, &bad) {
                failures.push(e);
            }
        }
        let props: Vec<String> = def.input_schema["properties"].as_object().map(|p| p.keys().cloned().collect()).unwrap_or_default();
        for prop in &props {
            for value in &values {
                let mut obj = plausible(&def);
                let fixed = fixture(&mut a, &root, def.name);
                let fixture_doc = fixed.get("doc").cloned();
                obj.extend(fixed);
                obj.insert(prop.clone(), value.clone());
                calls += 1;
                if let Err(e) = guarded(&mut a, def.name, &Value::Object(obj)) {
                    failures.push(e);
                }
                // Later tools pass placeholder document ids, which must not find this one open.
                if let Some(doc) = fixture_doc {
                    a.call("doc_close", &json!({ "doc": doc, "discard_changes": true })).expect("close the fixture's document");
                }
            }
        }
        // A signed file shows the fixture got calls past the ID and document checks.
        if def.name == "sign_document" {
            assert!(root.join("signed.pdf").is_file(), "no sign_document call signed: the hostile values stop at the ID or document");
        }
    }

    eprintln!("hostile arguments: {calls} calls over {} tools, {} panics", tools().len(), failures.len());
    for f in failures.iter().take(20) {
        eprintln!("  {f}");
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(failures.is_empty(), "{} tool call(s) panicked; the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}

/// A one-page PDF with a classic cross-reference table.
fn one_page_pdf() -> Vec<u8> {
    let objs =
        ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] >>"];
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut at = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        at.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for a in at {
        out.extend_from_slice(format!("{a:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

/// The e-sign mark JSON (`esign::graphic_from_json`) is a hostile-input surface of its own: a
/// signer's browser sends it to the seal worker. Every zoo value, whole or inside each field of
/// each kind, and the refused cases must come back as an error or an `Ok`, never a panic; the
/// cases past a cap must be refused as too large.
#[test]
fn graphic_from_json_survives_hostile_input() {
    use base64::Engine as _;
    use pdfcraft_engine::esign::{EsignError, graphic_from_json};

    let call = |v: &Value| catch_unwind(AssertUnwindSafe(|| graphic_from_json(v, "Alice Example"))).map_err(|_| format!("panic on {v}"));
    // Every mark that is accepted must also be drawable: signing with it may not fail.
    let id = pdfcraft_sign::pkcs12::open(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../sign/tests/data/ec-p256.p12")).expect("test ID"),
        "test",
    )
    .expect("open the ID");
    let page = Arc::new(one_page_pdf());
    let draws = |g: &pdfcraft_sign::Graphic| -> Result<(), String> {
        let doc = pdfcraft_cos::Document::open(page.clone()).map_err(|e| format!("fixture: {e}"))?;
        let opts = pdfcraft_sign::SignOptions {
            rect: Some([20.0, 20.0, 220.0, 80.0]),
            date: "D:20261123000000Z".into(),
            graphic: Some(g.clone()),
            ..Default::default()
        };
        let signed = catch_unwind(AssertUnwindSafe(|| pdfcraft_sign::sign(&doc, &id, &opts))).map_err(|_| format!("panic drawing {g:?}"))?;
        signed.map(|_| ()).map_err(|e| format!("an accepted mark {g:?} does not draw: {e}"))
    };
    let mut failures = Vec::new();
    let mut check = |v: Value| match call(&v) {
        Err(e) => failures.push(e),
        Ok(Ok(g)) => {
            if let Err(e) = draws(&g) {
                failures.push(e);
            }
        }
        Ok(Err(_)) => {}
    };
    let keys = ["kind", "strokes", "text", "png", "name", "x"];
    let kinds = ["strokes", "typed", "name", "image", "outlines", ""];
    for bad in zoo() {
        check(bad.clone());
        for kind in kinds {
            for key in keys {
                let mut obj = serde_json::Map::new();
                obj.insert("kind".into(), json!(kind));
                obj.insert(key.into(), bad.clone());
                check(Value::Object(obj));
            }
            check(json!({ "kind": kind, "strokes": [[bad.clone()], bad.clone()], "text": bad.clone() }));
            check(json!({ "kind": kind, "strokes": [[[bad.clone(), bad.clone()]]] }));
        }
    }

    // The refused cases: past each cap by one, and the shapes that are not a mark.
    let stroke = |n: usize| Value::Array((0..n).map(|i| json!([i as f64 / 4000.0, 0.5])).collect());
    let png_header = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut huge = png_header.to_vec();
    huge.resize(512 * 1024 + 1, 0);
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let too_large = [
        json!({ "kind": "strokes", "strokes": vec![stroke(1); 65] }),
        json!({ "kind": "strokes", "strokes": [stroke(2001)] }),
        json!({ "kind": "typed", "text": "a".repeat(101) }),
        json!({ "kind": "image", "png": b64(&huge) }),
        json!({ "kind": "image", "png": "A".repeat(2_000_000) }),
    ];
    for v in &too_large {
        match call(v) {
            Ok(Err(EsignError::GraphicTooLarge(_))) => {}
            other => failures.push(format!("not refused as too large: {other:?}")),
        }
    }
    let bad_graphic = [
        json!({ "kind": "strokes", "strokes": [[[f64::NAN, 0.0]]] }),
        json!({ "kind": "strokes", "strokes": [[[-1e308, 0.0], [1e308, 0.0]]] }),
        json!({ "kind": "image", "png": b64(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 16]) }),
        json!({ "kind": "image", "png": b64(&png_header) }),
        json!({ "kind": "scribble" }),
        json!([]),
    ];
    for v in &bad_graphic {
        match call(v) {
            Ok(Err(EsignError::BadGraphic(_))) => {}
            other => failures.push(format!("not refused as a bad graphic: {other:?}")),
        }
    }
    // Marks on the edge of every cap are accepted and drawn.
    let side = 1024u32;
    let pixels: Vec<u8> = (0..side * side * 4).map(|i| (i % 251) as u8).collect();
    let image = craft_image_codecs::Image::from_u8(side, side, craft_image_codecs::ChannelLayout::Rgba, pixels).expect("image");
    let png = craft_image_codecs::encode(&image, craft_image_codecs::Format::Png, &craft_image_codecs::EncodeOptions::default()).expect("encode");
    let edges = [
        json!({ "kind": "strokes", "strokes": [[[-1000.0, 1000.0], [1000.0, -1000.0]]] }),
        json!({ "kind": "strokes", "strokes": vec![stroke(2000); 64] }),
        json!({ "kind": "typed", "text": "W".repeat(100) }),
        json!({ "kind": "image", "png": b64(&png) }),
    ];
    for v in &edges {
        match call(v) {
            Ok(Ok(g)) => {
                if let Err(e) = draws(&g) {
                    failures.push(e);
                }
            }
            other => failures.push(format!("an edge mark was not accepted: {other:?}")),
        }
    }
    assert!(failures.is_empty(), "{} failure(s); the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}

#[test]
fn no_tool_escapes_the_root() {
    let base = tmp("escape");
    let root = base.join("root");
    std::fs::create_dir_all(&root).expect("root");
    // What a traversal would reach, and the state we require to be unchanged afterwards.
    let outside = base.join("outside.pdf");
    std::fs::write(
        &outside,
        b"%PDF-1.7
% not yours
",
    )
    .expect("outside file");
    let before = listing(&base);

    // A link inside the root pointing out of it, where the system allows one to be made. Without
    // it `link-out/…` is an ordinary path inside the root, which tools that write rightly accept.
    let linked = match dir_symlink(&base, &root.join("link-out")) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("escapes through a symbolic link not checked: {e}");
            false
        }
    };

    let roots = AutomationRoots::new(Some(&root), Some(&root)).expect("roots");
    let modes = [("--root", Automation::new().with_root(&root).expect("root")), ("automation roots", Automation::new().with_automation_roots(roots))];

    let mut leaked = Vec::new();
    let mut tried = 0usize;
    let mut refused = 0usize;

    for (mode, mut a) in modes {
        // A real document, so tools reach their path arguments instead of failing on `doc` first.
        let doc = blank_doc(&mut a);

        for def in tools() {
            for (prop, is_list) in path_props(&def) {
                for escape in escapes(&base, linked) {
                    let mut obj = plausible_with(&def, Some(doc));
                    obj.insert(prop.clone(), if is_list { json!([escape]) } else { json!(escape) });
                    let args = Value::Object(obj);
                    tried += 1;
                    match catch_unwind(AssertUnwindSafe(|| a.call(def.name, &args))) {
                        // A path that leaves the root must be refused. Succeeding means the tool
                        // either used it or ignored an argument it declares — both are faults.
                        // action_run reports a refused input inside an otherwise successful
                        // result, one error per file, and writes nothing for that file.
                        Ok(Ok(content)) if per_file_confinement_refusal(&content) => refused += 1,
                        Ok(Ok(_)) => leaked.push(format!("{mode}: {} accepted {prop}={escape:?}", def.name)),
                        Ok(Err(_)) => refused += 1,
                        Err(_) => leaked.push(format!("{mode}: {} panicked on {prop}={escape:?}", def.name)),
                    }
                }
            }
        }
    }

    // Second net: nothing outside the root may have appeared, vanished or changed.
    let after = listing(&base);
    for (path, size) in &after {
        if path.starts_with(&root) {
            continue;
        }
        match before.iter().find(|(p, _)| p == path) {
            Some((_, was)) if was == size => {}
            Some(_) => leaked.push(format!("{} was modified outside the root", path.display())),
            None => leaked.push(format!("{} was created outside the root", path.display())),
        }
    }
    for (path, _) in &before {
        if !path.starts_with(&root) && !after.iter().any(|(p, _)| p == path) {
            leaked.push(format!("{} was deleted outside the root", path.display()));
        }
    }

    eprintln!("root confinement: {tried} escape attempts over {} tools, {refused} refused, {} leaks", tools().len(), leaked.len());
    for l in leaked.iter().take(20) {
        eprintln!("  {l}");
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(tried > 100, "only {tried} escape attempts: the path properties are not being found");
    assert!(leaked.is_empty(), "{} confinement failure(s); the first is: {}", leaked.len(), leaked.first().map_or("", String::as_str));
}

/// Every regular file under `dir` with its size, not following symbolic links.
fn listing(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue; // do not walk through a link we planted
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                out.push((path, meta.len()));
            }
        }
    }
    out.sort();
    out
}

/// A six-page file whose fourth `/Kids` entry points at an object that does not exist (#2660),
/// with a link, a URI link and a comment on every page, and a form field and text added by
/// PdfCraft (its `/PCAdded` marker) on the last. Readers
/// disagree on such a file: the viewer stopped at the dangling entry and saw three pages, while
/// the editing layer sees all six, so annotations come back on pages the viewer does not have.
fn dangling_kid_pdf() -> Vec<u8> {
    let pages: Vec<u32> = (0..6).map(|i| 10 + 2 * i).collect();
    let mut kids: Vec<u32> = pages[..3].to_vec();
    kids.push(77); // does not exist
    kids.extend(&pages[3..]);
    let kids: Vec<String> = kids.iter().map(|k| format!("{k} 0 R")).collect();
    let mut objs: Vec<(u32, String)> = vec![
        (1, "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [50 0 R] >> >>".into()),
        (2, format!("<< /Type /Pages /Kids [{}] /Count 6 >>", kids.join(" "))),
        (90, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into()),
    ];
    for (i, &page) in pages.iter().enumerate() {
        let text = format!("BT /F1 24 Tf 50 300 Td (Page {}) Tj ET", i + 1);
        let (field, contents) = if i == 5 { (" 50 0 R", format!("[{} 0 R 60 0 R]", page + 1)) } else { ("", format!("{} 0 R", page + 1)) };
        objs.push((
            page,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 400] /Resources << /Font << /F1 90 0 R >> >> /Contents {contents} \
                 /Annots [<< /Type /Annot /Subtype /Link /Rect [10 10 100 40] /Dest [10 0 R /Fit] >> \
                 << /Type /Annot /Subtype /Link /Rect [10 50 100 80] /A << /S /URI /URI (https://example.com/) >> >> \
                 << /Type /Annot /Subtype /Text /Rect [200 200 220 220] /Contents (note) /T (author) >>{field}] >>"
            ),
        ));
        objs.push((page + 1, format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len())));
    }
    objs.push((50, "<< /FT /Tx /T (name) /Type /Annot /Subtype /Widget /Rect [50 100 250 130] /P 20 0 R >>".into()));
    let added = "BT /F1 12 Tf 72 80 Td (AddedSample) Tj ET";
    objs.push((
        60,
        format!(
            "<< /PCMark /Added /PCAdded << /Kind /Text /Rect [70 70 150 100] /Text (AddedSample) /Size 12 >> /Length {} >>\nstream\n{added}\nendstream",
            added.len()
        ),
    ));
    objs.sort_by_key(|(n, _)| *n);

    let size = 100;
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = vec![None; size];
    for (num, body) in &objs {
        if let Some(slot) = offsets.get_mut(*num as usize) {
            *slot = Some(out.len());
        }
        out.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f \n").as_bytes());
    for offset in offsets.iter().skip(1) {
        out.extend_from_slice(
            match offset {
                Some(o) => format!("{o:010} 00000 n \n"),
                None => "0000000000 65535 f \n".to_string(),
            }
            .as_bytes(),
        );
    }
    out.extend_from_slice(format!("trailer << /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());
    out
}

#[test]
fn no_tool_panics_when_the_viewer_sees_fewer_pages_than_the_file_has() {
    // #2660: `link_list` indexed the viewer's pages with a page number from the editing layer
    // ("index out of bounds: the len is 3 but the index is 3"). Every tool, on a fresh copy of a
    // file where the two disagree, must answer with a result or an error.
    let root = tmp("dangling-kid");
    // The JSON a call answers with, or the error it gave.
    let answer = |a: &mut Automation, tool: &str, args: &Value| -> std::result::Result<Value, String> {
        match catch_unwind(AssertUnwindSafe(|| a.call(tool, args))) {
            Ok(Ok(content)) => content
                .into_iter()
                .find_map(|c| match c {
                    pdfcraft_automation::Content::Json(v) => Some(v),
                    pdfcraft_automation::Content::Png { .. } => None,
                })
                .ok_or_else(|| format!("{tool} answered without JSON")),
            Ok(Err(e)) => Err(format!("{tool} failed: {e:?}")),
            Err(_) => Err(format!("{tool} panicked")),
        }
    };
    let pdf = dangling_kid_pdf();
    let mut failures = Vec::new();
    for def in tools() {
        // Written again for every tool: tools that save write to `in.pdf`, the plausible path.
        std::fs::write(root.join("in.pdf"), &pdf).expect("fixture");
        let mut a = Automation::new().with_root(&root).expect("root");
        let opened = a.call("doc_open", &json!({ "path": "in.pdf" })).expect("open the damaged file");
        let doc = opened
            .into_iter()
            .find_map(|c| match c {
                pdfcraft_automation::Content::Json(v) => v["doc"].as_u64(),
                pdfcraft_automation::Content::Png { .. } => None,
            })
            .expect("the opened document has an id");
        if let Err(e) = guarded(&mut a, def.name, &Value::Object(plausible_with(&def, Some(doc)))) {
            failures.push(e);
        }
        match def.name {
            // The field sits on the sixth page; craft-libs skips the dangling kid and sees all 6
            // pages, so `form_set_props` succeeds and leaves the field updated.
            "form_set_props" => {
                let fields = |a: &mut Automation| answer(a, "form_fields", &json!({ "doc": doc }));
                let before = fields(&mut a);
                match catch_unwind(AssertUnwindSafe(|| a.call(def.name, &json!({ "doc": doc, "field": "name", "rect": [10, 10, 60, 30] })))) {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => failures.push(format!("form_set_props failed unexpectedly: {e:?}")),
                    Err(_) => failures.push("form_set_props panicked on a rect for the field on page 6".into()),
                }
                let after = fields(&mut a);
                if before.is_err() || after.is_err() || before == after {
                    failures.push(format!("form_set_props did not update the field: {before:?} -> {after:?}"));
                }
            }
            // Listing still reports what is on all 6 pages.
            "link_list" => match answer(&mut a, def.name, &json!({ "doc": doc })) {
                Ok(v) if v["count"] == 12 => {}
                other => failures.push(format!("link_list did not list the file's 12 links: {other:?}")),
            },
            // The added text on page 6 is reported in page view space.
            "content_list" => match answer(&mut a, def.name, &json!({ "doc": doc })) {
                Ok(v)
                    if v["items"].as_array().is_some_and(|items| {
                        items.iter().any(|it| it["page"] == 6 && it["type"] == "text" && it["rect"] == json!([70.0, 300.0, 150.0, 330.0]))
                    }) => {}
                other => failures.push(format!("content_list did not report the added text on page 6 at [70, 300, 150, 330]: {other:?}")),
            },
            _ => {}
        }
    }
    for f in &failures {
        eprintln!("  {f}");
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(failures.is_empty(), "{} failure(s); the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}

/// Live annotation props (`pdfcraft_annot::live`) arrive from other peers: every zoo value, whole
/// or as each field, must be refused or written without a panic, and the props of every
/// annotation in a hostile file must read without one.
#[test]
fn live_annotation_props_survive_hostile_input() {
    use pdfcraft_annot::live::{self, AnnotProps, NoImages};

    let page = pdfcraft_cos::ObjRef::new(3, 0);
    let bytes = Arc::new(one_page_pdf());
    let fields = [
        "sub",
        "rect",
        "contents",
        "author",
        "color",
        "fill",
        "opacity",
        "flags",
        "quads",
        "ink",
        "vertices",
        "line",
        "endings",
        "icon",
        "popup",
        "irt",
        "rt",
        "fill_sign",
        "appearance_state",
        "link",
        "image",
        "look",
        "ro",
        "keep",
    ];
    let mut failures = Vec::new();
    let mut check = |v: Value| {
        let json = v.to_string();
        let out = catch_unwind(AssertUnwindSafe(|| {
            let mut doc = pdfcraft_cos::Document::open(bytes.clone()).expect("fixture");
            if let Ok(p) = AnnotProps::from_json(&json) {
                let _ = live::upsert(&mut doc, page, None, &p, &NoImages);
            }
        }));
        if out.is_err() {
            failures.push(format!("panic on {}", json.chars().take(200).collect::<String>()));
        }
    };
    for bad in zoo() {
        check(bad.clone());
        for field in fields {
            check(json!({ "sub": "Square", "rect": [10, 10, 50, 50], field: bad.clone() }));
        }
    }
    let huge_ink = json!({ "sub": "Ink", "rect": [0, 0, 9, 9], "ink": [vec![1.0; 2_000_000]] });
    let deep = format!("{{\"keep\":{{\"a\":{}0{}}}}}", "{\"arr\":[".repeat(4000), "]}".repeat(4000));
    for json in [huge_ink.to_string(), deep] {
        let out = catch_unwind(AssertUnwindSafe(|| AnnotProps::from_json(&json).is_err()));
        if !matches!(out, Ok(true)) {
            failures.push("hostile props not refused".into());
        }
    }
    // A file whose annotations loop, nest deeply and point at themselves.
    let deep_dict = format!("{}1{}", "<< /K ".repeat(200), " >>".repeat(200));
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Annots [4 0 R 6 0 R 4 0 R] >>".into(),
        format!("<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] /IRT 4 0 R /Popup 4 0 R /C 5 0 R /LE 5 0 R /Foo {deep_dict} /NM (craft-live:zz) >>"),
        "5 0 R".into(),
        "<< /Type /Annot /Subtype /Link /Rect [1e400 0 1 1] /Dest [6 0 R /XYZ] /A << /S /GoTo /D 5 0 R >> >>".into(),
    ];
    let mut file = b"%PDF-1.7\n".to_vec();
    let mut at = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        at.push(file.len());
        file.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = file.len();
    file.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for a in at {
        file.extend_from_slice(format!("{a:010} 00000 n \n").as_bytes());
    }
    file.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    let out = catch_unwind(AssertUnwindSafe(|| {
        let mut doc = pdfcraft_cos::Document::open(Arc::new(file)).expect("the hostile file opens");
        for (_, id) in live::list(&doc) {
            let _ = live::find(&doc, &id);
        }
        for n in [4, 5, 6] {
            if let Ok(p) = live::props(&doc, pdfcraft_cos::ObjRef::new(n, 0)) {
                let _ = live::upsert(&mut doc, page, Some(pdfcraft_cos::ObjRef::new(n, 0)), &p, &NoImages);
                let _ = live::upsert(&mut doc, page, None, &p, &NoImages);
            }
            let _ = live::remove(&mut doc, page, pdfcraft_cos::ObjRef::new(n, 0));
        }
    }));
    if out.is_err() {
        failures.push("panic on a hostile file".into());
    }
    assert!(failures.is_empty(), "{} failure(s); the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}

/// One page with a text field and a radio group, for the live form sweep.
fn form_pdf() -> Vec<u8> {
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Annots [5 0 R 7 0 R] >>",
        "<< /Fields [5 0 R 6 0 R] /DA (/Helv 0 Tf 0 g) >>",
        "<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /Rect [10 10 200 30] /P 3 0 R >>",
        "<< /FT /Btn /T (pick) /Ff 32768 /Kids [7 0 R] >>",
        "<< /Type /Annot /Subtype /Widget /Parent 6 0 R /AS /Off /Rect [10 50 30 70] /P 3 0 R >>",
    ];
    pdf_of(&objs)
}

/// A PDF of the given object bodies (1-based), with a classic cross-reference table.
fn pdf_of(objs: &[&str]) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut at = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        at.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for a in at {
        out.extend_from_slice(format!("{a:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

/// Live field props, ids and values (PB2) arrive from other peers: every zoo value, whole or in
/// each key of valid props, is parsed and, when it parses, applied to a form, with no panic. Props
/// that parse but break a bound are refused by the upsert.
#[test]
fn live_field_props_and_values_survive_hostile_input() {
    use pdfcraft_forms::FieldValue;
    use pdfcraft_forms::live::{self, FieldId, FieldProps, ScriptPolicy};

    let bytes = Arc::new(form_pdf());
    let open = || pdfcraft_cos::Document::open(bytes.clone()).expect("fixture");
    let doc = open();
    let target = live::field_id(&doc, pdfcraft_forms::fields(&doc).first().expect("a field"));
    let good = serde_json::to_value(live::props(&doc, &target).expect("props")).expect("json");
    let keys: Vec<String> = good.as_object().expect("object").keys().cloned().collect();
    let mut failures = Vec::new();
    let mut try_props = |v: &Value| {
        let r = catch_unwind(AssertUnwindSafe(|| {
            let Ok(p) = serde_json::from_value::<FieldProps>(v.clone()) else { return };
            for id in [Some(target), Some(FieldId::Live(1)), None] {
                let mut d = open();
                let _ = live::upsert_field(&mut d, id.as_ref(), &p);
            }
        }));
        if r.is_err() {
            failures.push(format!("panic on props {}", v.to_string().chars().take(200).collect::<String>()));
        }
    };
    for bad in zoo() {
        try_props(&bad);
        for key in &keys {
            let mut obj = good.as_object().cloned().expect("object");
            obj.insert(key.clone(), bad.clone());
            try_props(&Value::Object(obj));
        }
    }
    // Ids and values, whole and as the value of each field.
    for bad in zoo() {
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = serde_json::from_value::<FieldId>(bad.clone());
            let mut d = open();
            if let Ok(id) = serde_json::from_value::<FieldId>(bad.clone()) {
                let _ = live::remove_field(&mut d, &id);
                let _ = live::set_tab_order_ids(&mut d, &[id]);
                let _ = live::set_calculation_order_ids(&mut d, &[id]);
            }
            for name in ["name", "pick", "nope"] {
                for v in [
                    bad.clone(),
                    json!({ "Text": bad.clone() }),
                    json!({ "Choice": bad.clone() }),
                    json!({ "Radio": bad.clone() }),
                    json!({ "ChoiceIndices": bad.clone() }),
                ] {
                    if let Ok(v) = serde_json::from_value::<FieldValue>(v) {
                        let mut changes = std::collections::BTreeMap::new();
                        changes.insert(name.to_string(), v);
                        let _ = live::set_values(&mut d, &changes, ScriptPolicy::FormatOnly);
                    }
                }
            }
        }));
        if r.is_err() {
            failures.push(format!("panic on id or value {}", bad.to_string().chars().take(200).collect::<String>()));
        }
    }
    assert!(failures.is_empty(), "{} failure(s); the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}

/// Live peer input (PC): another editor's shared entries reach the engine through
/// `pdfcraft_live::land`, and its caret through `Presence::from_payload`. Every zoo value, as a
/// whole entry and as each key of each entry of each root, and as a new entry, is landed into the
/// form fixture with no panic; every zoo value read as presence is refused or capped.
#[test]
fn live_peer_entries_and_presence_survive_hostile_input() {
    use pdfcraft_live::{Presence, Refs, RootName, land_all, snapshot};

    let bytes = Arc::new(form_pdf());
    let open = || pdfcraft_cos::Document::open(bytes.clone()).expect("fixture");
    let good = snapshot(&open());
    let mut failures = Vec::new();
    let try_land = |snap: &pdfcraft_live::Snapshot, what: &str, failures: &mut Vec<String>| {
        let r = catch_unwind(AssertUnwindSafe(|| {
            let mut d = open();
            let _ = land_all(&mut d, snap, &mut Refs::default());
        }));
        if r.is_err() {
            failures.push(format!("panic landing {what}"));
        }
    };
    for bad in zoo() {
        let short = bad.to_string().chars().take(120).collect::<String>();
        for root in RootName::ALL {
            let ids: Vec<String> = good.root(root).keys().cloned().collect();
            for id in &ids {
                let keys: Vec<String> = good.root(root)[id].keys().cloned().collect();
                for key in keys {
                    let mut snap = good.clone();
                    snap.root_mut(root).get_mut(id).expect("entry").insert(key.clone(), bad.clone());
                    try_land(&snap, &format!("{root:?}/{id}/{key} = {short}"), &mut failures);
                }
            }
            let mut snap = good.clone();
            let mut entry = pdfcraft_live::Entry::new();
            if let Some(obj) = bad.as_object() {
                entry.extend(obj.iter().map(|(k, v)| (k.clone(), v.clone())));
            } else {
                entry.insert("v".into(), bad.clone());
            }
            snap.root_mut(root).insert("100000001".into(), entry);
            try_land(&snap, &format!("new {root:?} entry {short}"), &mut failures);
        }
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = Presence::from_payload(&bad);
            let _ = Presence::from_payload(&json!({ "page": bad.clone(), "at": bad.clone(), "annot": bad.clone(), "editing": bad.clone() }));
        }));
        if r.is_err() {
            failures.push(format!("panic on presence {short}"));
        }
    }
    assert!(failures.is_empty(), "{} failure(s); the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}

/// A live page content package (`pagepack::install`) arrives from a peer or the blob store: any
/// bytes at all must come back as `Ok` or a refusal, never a panic, and a refusal must leave the
/// document unchanged. Packaging a page of a hostile file must not panic either.
#[test]
fn page_content_packages_survive_hostile_input() {
    use pdfcraft_cos::Document;
    use pdfcraft_organize::pagepack::{install, package};

    let deep = format!("<< /Type /Page /Parent 2 0 R /Resources << /Font {}0{} >> >>", "[".repeat(5_000), "]".repeat(5_000));
    let wide = format!("<< /Type /Page /Parent 2 0 R /Contents [{}] >>", "3 0 R ".repeat(100_000));
    let hostile: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("header only", b"%PDF-1.7\n".to_vec()),
        ("garbage", (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()),
        ("one page", one_page_pdf()),
        (
            "contents refer to themselves",
            pdf_of(&[
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /Contents 3 0 R /Resources 3 0 R >>",
            ]),
        ),
        (
            "page is its own kid",
            pdf_of(&[
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [2 0 R 3 0 R] /Count 999999999 >>",
                "<< /Type /Page /Parent 2 0 R >>",
            ]),
        ),
        (
            "dangling references",
            pdf_of(&[
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /Contents 99 0 R /Resources << /XObject << /X 98 0 R >> >> >>",
            ]),
        ),
        ("nested deeply", pdf_of(&["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", &deep])),
        (
            "a hundred thousand contents",
            pdf_of(&[
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                &wide,
                "<< /Length 0 >>\nstream\n\nendstream",
            ]),
        ),
        (
            "annotations not an array",
            pdf_of(&["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /Annots 7 >>"]),
        ),
        (
            "script out of reach",
            pdf_of(&[
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R >>",
                "<< /S /JavaScript /JS (app.alert(1)) >>",
            ]),
        ),
        (
            "encrypt entry without a handler",
            String::from_utf8_lossy(&one_page_pdf()).replace("/Root 1 0 R >>", "/Root 1 0 R /Encrypt << /Filter /Nope /V 9 >> >>").into_bytes(),
        ),
    ];
    let target_bytes = one_page_pdf();
    let mut failures = Vec::new();
    for (what, bytes) in &hostile {
        let mut truncations = vec![bytes.clone()];
        if bytes.len() > 16 {
            truncations.push(bytes[..bytes.len() / 2].to_vec());
        }
        for b in truncations {
            let mut doc = Document::open(Arc::new(target_bytes.clone())).expect("target opens");
            let page = pdfcraft_organize::pages(&doc).expect("pages")[0].obj;
            match catch_unwind(AssertUnwindSafe(|| install(&mut doc, page, &b))) {
                Err(_) => failures.push(format!("install panicked on {what}")),
                Ok(Err(_)) if !doc.modified_objects().is_empty() => failures.push(format!("a refused {what} changed the document")),
                Ok(_) => {}
            }
        }
        if let Ok(source) = Document::open(Arc::new(bytes.clone())) {
            let pages = pdfcraft_organize::pages(&source).unwrap_or_default();
            for p in pages.iter().take(4) {
                if catch_unwind(AssertUnwindSafe(|| package(&source, p.obj))).is_err() {
                    failures.push(format!("package panicked on {what}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

/// A page's `content` from a peer (lane PO): every zoo value, whole or as each key of a content
/// package (and inline bytes that are no PDF), is read and installed (the worker's save) with no
/// panic; a package that does not match its name is never installed.
#[test]
fn live_page_content_values_survive_hostile_input() {
    use pdfcraft_live::{PageContent, Refs, install_packages, land_all, snapshot};

    let bytes = Arc::new(form_pdf());
    let open = || pdfcraft_cos::Document::open(bytes.clone()).expect("fixture");
    let good = snapshot(&open());
    let page = good.pages.keys().next().cloned().expect("a page");
    let sha = "a".repeat(64);
    let mut values = Vec::new();
    for bad in zoo() {
        values.push(bad.clone());
        for key in ["rev", "sha256", "size", "inline", "dup"] {
            let mut m = serde_json::json!({ "rev": 1, "sha256": sha, "size": 3, "inline": "AQID" });
            m[key] = bad.clone();
            values.push(m);
        }
    }
    let mut failures = Vec::new();
    for v in values {
        let short = v.to_string().chars().take(120).collect::<String>();
        let r = catch_unwind(AssertUnwindSafe(|| {
            let mut snap = good.clone();
            snap.pages.get_mut(&page).expect("page").insert("content".into(), v.clone());
            let _ = PageContent::of(&snap.pages[&page]);
            let mut d = open();
            let _ = land_all(&mut d, &snap, &mut Refs::default());
            let before = d.modified_objects();
            let _ = install_packages(&mut d, &snap, &mut |_| Some(vec![1, 2, 3]));
            before == d.modified_objects()
        }));
        match r {
            Err(_) => failures.push(format!("panic on {short}")),
            Ok(false) => failures.push(format!("a package that does not match its name was installed: {short}")),
            Ok(true) => {}
        }
    }
    assert!(failures.is_empty(), "{} failure(s); the first is: {}", failures.len(), failures.first().map_or("", String::as_str));
}
