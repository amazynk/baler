//! Compiles the Slint UI with its translations bundled in (`@tr` strings, from
//! `crates/gui/translations/<lang>/LC_MESSAGES/baler-gui-ui.po`, parsed by Slint's pure-Rust
//! `rspolib`; no gettext), and turns the same `.po` files into a table for the strings the
//! Rust side shows (errors, status text), written to `$OUT_DIR/catalog.rs`.

use std::{collections::BTreeMap, fmt::Write as _, fs, path::Path};

const TRANSLATIONS: &str = "../translations";

fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations(TRANSLATIONS)
        // One flat catalogue shared with the Rust side: no per-component context.
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("../ui/app.slint", config).expect("compile the Slint UI");
    write_catalog();
}

/// `pub static CATALOGS: &[(&str, &[(&str, &[&str])])]`: per language folder, its
/// translated entries sorted by msgid, each with its forms (one, or one per plural form).
fn write_catalog() {
    println!("cargo:rerun-if-changed={TRANSLATIONS}");
    let mut languages: Vec<(String, BTreeMap<String, Vec<String>>)> = Vec::new();
    let mut dirs: Vec<_> = fs::read_dir(TRANSLATIONS)
        .expect("read the translations folder")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(fs::DirEntry::file_name);
    for dir in dirs {
        let po = dir.path().join("LC_MESSAGES").join("baler-gui-ui.po");
        if !po.exists() {
            continue;
        }
        println!("cargo:rerun-if-changed={}", po.display());
        let text = fs::read_to_string(&po).expect("read a .po file");
        let lang = dir.file_name().to_string_lossy().into_owned();
        languages.push((lang, parse_po(&text, &po)));
    }
    let mut out = String::from("pub static CATALOGS: &[(&str, &[Entry])] = &[\n");
    for (lang, entries) in &languages {
        let _ = writeln!(out, "    ({lang:?}, &[");
        for (id, forms) in entries {
            let _ = writeln!(out, "        ({id:?}, &{forms:?}),");
        }
        out.push_str("    ]),\n");
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("catalog.rs");
    fs::write(dest, out).expect("write catalog.rs");
}

/// The translated entries of a `.po` file: msgid to its non-empty msgstr forms. Fuzzy and
/// untranslated entries are left out (the English text is shown for them).
fn parse_po(text: &str, path: &Path) -> BTreeMap<String, Vec<String>> {
    #[derive(Default)]
    struct Item {
        id: String,
        forms: BTreeMap<usize, String>,
        fuzzy: bool,
    }
    let mut out = BTreeMap::new();
    let mut item = Item::default();
    // What a continuation line ("...") appends to.
    let mut target: Option<(&str, usize)> = None;
    let mut flush = |item: &mut Item| {
        let done = std::mem::take(item);
        let forms: Vec<String> = done.forms.into_values().collect();
        if !done.id.is_empty()
            && !done.fuzzy
            && !forms.is_empty()
            && forms.iter().all(|f| !f.is_empty())
        {
            out.insert(done.id, forms);
        }
    };
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();

        if line.starts_with("#,") && line.contains("fuzzy") {
            if !item.id.is_empty() || !item.forms.is_empty() {
                flush(&mut item);
            }
            item.fuzzy = true;
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('"') {
            let value = unquote(line).unwrap_or_else(|| bad_line(path, n, line));
            match target {
                Some(("id", _)) => item.id.push_str(&value),
                Some(("str", i)) => item.forms.entry(i).or_default().push_str(&value),
                _ => {}
            }
            continue;
        }
        let (key, rest) = line
            .split_once(' ')
            .unwrap_or_else(|| bad_line(path, n, line));
        let value = unquote(rest.trim()).unwrap_or_else(|| bad_line(path, n, line));
        match key {
            "msgctxt" => {
                if !item.id.is_empty() || !item.forms.is_empty() {
                    flush(&mut item);
                }
                target = Some(("ctx", 0));
            }
            "msgid" => {
                if !item.id.is_empty() || !item.forms.is_empty() {
                    flush(&mut item);
                }
                item.id = value;
                target = Some(("id", 0));
            }
            "msgid_plural" => target = Some(("plural", 0)),
            "msgstr" => {
                item.forms.insert(0, value);
                target = Some(("str", 0));
            }
            k if k.starts_with("msgstr[") => {
                let i: usize = k[7..k.len() - 1]
                    .parse()
                    .unwrap_or_else(|_| bad_line(path, n, line));
                item.forms.insert(i, value);
                target = Some(("str", i));
            }
            _ => bad_line(path, n, line),
        }
    }
    flush(&mut item);
    out
}

fn bad_line(path: &Path, n: usize, line: &str) -> ! {
    panic!("{}:{}: can't parse `{line}`", path.display(), n + 1)
}

/// A `.po` string literal's value.
fn unquote(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Some(out)
}
