//! Translations. The `.slint` files use `@tr(...)`, bundled at build time by Slint; strings
//! made on the Rust side (status text, errors, labels built from data) go through [`t!`] and
//! [`tn!`], which look them up in a table generated from the same `.po` files
//! (`crates/gui/translations/<lang>/LC_MESSAGES/baler-gui-ui.po`). No gettext, nothing read at
//! run time.
//!
//! The language follows the system locale (as Slint does: an exact match first, then the
//! language part), unless Settings picks one. `scripts/i18n.py` extracts the strings and
//! checks that every catalogue is complete.

use std::{
    borrow::Cow,
    fmt::{Display, Write as _},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use baler_gui_ui::catalog::CATALOGS;

/// Languages shipped, as `(folder, name in that language)`. English is the source text.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("de", "Deutsch"),
    ("es", "Español"),
    ("fr", "Français"),
    ("it", "Italiano"),
    ("ja", "日本語"),
    ("nl", "Nederlands"),
    ("pl", "Polski"),
    ("pt-BR", "Português (Brasil)"),
    ("zh-CN", "简体中文"),
];

/// Index into `CATALOGS` plus one; 0 for English. `usize::MAX` until first resolved.
static CURRENT: AtomicUsize = AtomicUsize::new(usize::MAX);

fn catalog_index(code: &str) -> Option<usize> {
    CATALOGS.iter().position(|(lang, _)| *lang == code)
}

/// The shipped language for a locale such as `de-AT`, `pt_BR.UTF-8` or `zh-Hans-CN`:
/// an exact match, else the language part alone (the rule Slint applies too).
#[must_use]
pub fn match_locale(locale: &str) -> Option<&'static str> {
    let locale = locale.split(['.', '@']).next().unwrap_or(locale);
    let norm = |s: &str| s.replace('_', "-").to_ascii_lowercase();
    let wanted = norm(locale);
    let base = |s: &str| s.split(['-', '_']).next().unwrap_or(s).to_ascii_lowercase();
    LANGUAGES
        .iter()
        .find(|(code, _)| norm(code) == wanted)
        .or_else(|| {
            LANGUAGES
                .iter()
                .find(|(code, _)| base(code) == base(locale))
        })
        .map(|(code, _)| *code)
}

/// The language the system asks for, if it is one baler ships.
#[must_use]
pub fn system_language() -> Option<&'static str> {
    sys_locale::get_locale().as_deref().and_then(match_locale)
}

/// Selects `code` (a folder from [`LANGUAGES`], `en`), or the system language for `""`.
/// Call once a window exists, so Slint's bundled strings switch too.
pub fn set_language(code: &str) {
    let resolved = if code.is_empty() {
        system_language().unwrap_or("")
    } else {
        code
    };
    CURRENT.store(catalog_index(resolved).map_or(0, |i| i + 1), Relaxed);
    // Errors only before the first component exists, or for English with no bundle; both
    // leave the source text, which is right.
    let _ = slint::select_bundled_translation(resolved);
}

/// The system font that draws the current language, where the bundled fonts cannot
/// (`Theme.script-font`); `""` to keep them. Only macOS's fonts are known here.
#[must_use]
pub fn script_font() -> &'static str {
    if !cfg!(target_os = "macos") {
        return "";
    }
    match current() {
        "ja" => "Hiragino Sans",
        "zh-CN" => "PingFang SC",
        _ => "",
    }
}

/// The current language's folder name, or `""` for English.
#[must_use]
pub fn current() -> &'static str {
    match current_index() {
        0 => "",
        i => CATALOGS[i - 1].0,
    }
}

#[cfg(test)]
thread_local! {
    /// Tests pick a language per thread, so they don't change it under each other.
    static TEST_LANGUAGE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Shows text in `code` (a folder from [`LANGUAGES`], `en` or `""` for English) on this
/// thread only.
#[cfg(test)]
pub(crate) fn set_test_language(code: &str) {
    TEST_LANGUAGE.set(Some(catalog_index(code).map_or(0, |i| i + 1)));
}

fn current_index() -> usize {
    #[cfg(test)]
    if let Some(i) = TEST_LANGUAGE.get() {
        return i;
    }
    match CURRENT.load(Relaxed) {
        // Unit tests compare English text whatever the machine's locale.
        usize::MAX if cfg!(test) => 0,
        usize::MAX => {
            // Not set yet: follow the system, as Slint does on its own.
            let i = system_language()
                .and_then(catalog_index)
                .map_or(0, |i| i + 1);
            CURRENT.store(i, Relaxed);
            i
        }
        i => i,
    }
}

fn lookup(msgid: &str) -> Option<&'static [&'static str]> {
    let entries = CATALOGS.get(current_index().checked_sub(1)?)?.1;
    entries
        .binary_search_by(|(id, _)| (*id).cmp(msgid))
        .ok()
        .map(|i| entries[i].1)
}

/// `msgid` in the current language.
#[must_use]
pub fn tr(msgid: &'static str) -> Cow<'static, str> {
    match lookup(msgid).and_then(|forms| forms.first()) {
        Some(s) => Cow::Borrowed(s),
        None => Cow::Borrowed(msgid),
    }
}

/// Like [`tr`], for text that is only known at run time but was marked with [`n!`]
/// elsewhere (e.g. data passed through the backend); unknown text comes back unchanged.
#[must_use]
pub fn tr_str(msgid: &str) -> String {
    lookup(msgid)
        .and_then(|forms| forms.first())
        .map_or_else(|| msgid.to_owned(), |s| (*s).to_owned())
}

/// The plural form for `n`: `one` or `many` in English, the language's rule otherwise.
#[must_use]
pub fn trn(one: &'static str, many: &'static str, n: u64) -> Cow<'static, str> {
    let index = plural_index(current(), n);
    match lookup(one).and_then(|forms| forms.get(index).or(forms.last())) {
        Some(s) => Cow::Borrowed(s),
        None if n == 1 => Cow::Borrowed(one),
        None => Cow::Borrowed(many),
    }
}

/// gettext plural rules (the `Plural-Forms` headers of the `.po` files).
#[must_use]
pub fn plural_index(lang: &str, n: u64) -> usize {
    match lang {
        "ja" | "zh-CN" => 0,
        "fr" | "pt-BR" => usize::from(n > 1),
        "pl" => {
            if n == 1 {
                0
            } else if (2..=4).contains(&(n % 10)) && !(12..=14).contains(&(n % 100)) {
                1
            } else {
                2
            }
        }
        _ => usize::from(n != 1),
    }
}

/// Fills `{}` placeholders in order, and `{0}`, `{1}` ... by position (translations may
/// reorder them). `{{` and `}}` are literal braces.
#[must_use]
pub fn fill(template: &str, args: &[&dyn Display]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut next = 0;
    let mut chars = template.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '{' if chars.peek().map(|&(_, c)| c) == Some('{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek().map(|&(_, c)| c) == Some('}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let rest = &template[i + 1..];
                let Some(end) = rest.find('}') else {
                    out.push(c);
                    continue;
                };
                let inner = &rest[..end];
                let index = if inner.is_empty() {
                    next += 1;
                    Some(next - 1)
                } else {
                    inner.parse::<usize>().ok()
                };
                match index.and_then(|i| args.get(i)) {
                    Some(arg) => {
                        let _ = write!(out, "{arg}");
                    }
                    None => out.push_str(&template[i..=i + 1 + end]),
                }
                for _ in 0..=end {
                    chars.next();
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// A backend error in words for the UI. Details that come from the engine itself (why a
/// file is damaged, an I/O error) stay as the engine wrote them, in English.
#[must_use]
pub fn error(e: &crate::backend::BackendError) -> String {
    use crate::backend::BackendError as E;
    match e {
        E::Cancelled => crate::t!("Cancelled"),
        E::PasswordRequired { wrong: false } => crate::t!("A password is needed"),
        E::PasswordRequired { wrong: true } => crate::t!("That password is wrong"),
        E::NotFound(what) => crate::t!("Not found: {}", what),
        E::Unsupported(what) => crate::t!("Not supported: {}", what),
        E::Failed(why) => why.clone(),
    }
}

/// Marks a string literal for extraction where it can't be translated yet (a `const`
/// table); translate it with [`tr`] where it is shown.
#[macro_export]
macro_rules! n {
    ($msgid:literal) => {
        $msgid
    };
}

/// `t!("Opening {}…", name)`: the translated text with its placeholders filled; without
/// arguments, the translated text as a `String`.
#[macro_export]
macro_rules! t {
    ($msgid:literal) => {
        $crate::i18n::tr($msgid).into_owned()
    };
    ($msgid:literal, $($arg:expr),+ $(,)?) => {
        $crate::i18n::fill(&$crate::i18n::tr($msgid), &[$(&$arg as &dyn ::std::fmt::Display),+])
    };
}

/// `tn!("{} item", "{} items", n, count)`: the plural form for `n`, filled with the
/// arguments that follow.
#[macro_export]
macro_rules! tn {
    ($one:literal, $many:literal, $n:expr $(, $arg:expr)* $(,)?) => {
        $crate::i18n::fill(
            &$crate::i18n::trn($one, $many, $n),
            &[$(&$arg as &dyn ::std::fmt::Display),*],
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_placeholders() {
        assert_eq!(fill("Opening {}…", &[&"a.zip"]), "Opening a.zip…");
        assert_eq!(fill("{1} then {0}", &[&1, &2]), "2 then 1");
        assert_eq!(fill("{} of {}", &[&3, &"x"]), "3 of x");
        assert_eq!(fill("{{literal}} {}", &[&5]), "{literal} 5");
        assert_eq!(fill("missing {}", &[]), "missing {}");
    }

    #[test]
    fn matches_locales() {
        assert_eq!(match_locale("de-AT"), Some("de"));
        assert_eq!(match_locale("pt_BR.UTF-8"), Some("pt-BR"));
        assert_eq!(match_locale("pt-PT"), Some("pt-BR"));
        assert_eq!(match_locale("zh-Hans-CN"), Some("zh-CN"));
        assert_eq!(match_locale("ja-JP"), Some("ja"));
        assert_eq!(match_locale("en-US"), None);
        assert_eq!(match_locale("C"), None);
    }

    #[test]
    fn plural_rules() {
        assert_eq!(plural_index("", 1), 0);
        assert_eq!(plural_index("de", 2), 1);
        assert_eq!(plural_index("fr", 0), 0);
        assert_eq!(plural_index("pl", 1), 0);
        assert_eq!(plural_index("pl", 3), 1);
        assert_eq!(plural_index("pl", 13), 2);
        assert_eq!(plural_index("pl", 22), 1);
        assert_eq!(plural_index("pl", 5), 2);
        assert_eq!(plural_index("ja", 5), 0);
    }

    #[test]
    fn every_language_has_a_catalogue() {
        for (code, _) in LANGUAGES {
            assert!(catalog_index(code).is_some(), "no catalogue for {code}");
        }
        // Sorted, for binary search.
        for (lang, entries) in CATALOGS {
            assert!(
                entries.windows(2).all(|w| w[0].0 < w[1].0),
                "{lang} is not sorted"
            );
        }
    }
}
