//! WCAG 2.1 contrast of every colour theme and accent palette in `palette.rs`: text tokens
//! need 4.5:1 (AA, normal text) against every surface they are drawn on, in both light and
//! dark variants of every colour theme; non-text marks (`faint`, the focus ring, Discord mark)
//! need 3:1.

use baler_gui::{
    palette::{Hex, accents, surfaces},
    settings::{Accent, ColorTheme},
};

fn channel(v: u8) -> f64 {
    let v = f64::from(v) / 255.0;
    if v <= 0.040_45 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn luminance(hex: Hex) -> f64 {
    let (r, g, b) = hex.rgb();
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

fn ratio(a: Hex, b: Hex) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

#[test]
fn text_tokens_meet_wcag_aa() {
    let mut failures = Vec::new();
    for theme in ColorTheme::ALL {
        let (light, dark) = surfaces(theme);
        for (mode, s) in [("light", light), ("dark", dark)] {
            let bg_list = [
                ("bg", s.bg),
                ("surface", s.surface),
                ("surface2", s.surface2),
                ("chrome", s.chrome),
                ("raised", s.raised),
                ("hover", s.hover),
            ];
            let fg_list = [
                ("text", s.text),
                ("text2", s.text2),
                ("muted", s.muted),
                ("hint", s.hint),
                ("arc", s.arc),
                ("dir", s.dir),
                ("ok", s.ok),
                ("bad", s.bad),
                ("key", s.key),
                ("str", s.str_col),
            ];
            for (fg_name, fg) in fg_list {
                for (bg_name, bg) in bg_list {
                    let r = ratio(fg, bg);
                    if r < 4.5 {
                        failures.push(format!(
                            "{theme:?} {mode}: {fg_name} on {bg_name} is {r:.2}:1"
                        ));
                    }
                }
            }
            for (fg_name, fg, bg_name, bg) in [
                ("ok", s.ok, "ok-soft", s.ok_soft),
                ("bad", s.bad, "bad-soft", s.bad_soft),
                ("arc", s.arc, "arc-soft", s.arc_soft),
                ("dir", s.dir, "dir-soft", s.dir_soft),
            ] {
                let r = ratio(fg, bg);
                if r < 4.5 {
                    failures.push(format!(
                        "{theme:?} {mode}: {fg_name} on {bg_name} is {r:.2}:1"
                    ));
                }
            }
            for (bg_name, bg) in bg_list {
                let r = ratio(s.faint, bg);
                if r < 3.0 {
                    failures.push(format!(
                        "{theme:?} {mode}: faint on {bg_name} is {r:.2}:1 (marks need 3:1)"
                    ));
                }
                let rd = ratio(s.discord, bg);
                if rd < 3.0 {
                    failures.push(format!(
                        "{theme:?} {mode}: discord on {bg_name} is {rd:.2}:1 (marks need 3:1)"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn accent_pairs_meet_wcag_aa() {
    let white = Hex(0xFF_FFFF);
    let mut failures = Vec::new();
    for accent in Accent::ALL {
        let (light_a, dark_a) = accents(accent);
        for (mode, a) in [("light", light_a), ("dark", dark_a)] {
            let on_btn = ratio(white, a.color);
            if on_btn < 4.5 {
                failures.push(format!(
                    "{accent:?} {mode}: white on accent is {on_btn:.2}:1"
                ));
            }
            let on_soft = ratio(a.text, a.soft);
            if on_soft < 4.5 {
                failures.push(format!(
                    "{accent:?} {mode}: accent-text on accent-soft is {on_soft:.2}:1"
                ));
            }
            for theme in ColorTheme::ALL {
                let (light_s, dark_s) = surfaces(theme);
                let s = if mode == "light" { light_s } else { dark_s };
                for (bg_name, bg) in [
                    ("surface", s.surface),
                    ("surface2", s.surface2),
                    ("raised", s.raised),
                ] {
                    let rt = ratio(a.text, bg);
                    if rt < 4.5 {
                        failures.push(format!(
                            "{accent:?} on {theme:?} {mode}: accent-text on {bg_name} is {rt:.2}:1"
                        ));
                    }
                    let rr = ratio(a.focus_ring, bg);
                    if rr < 3.0 {
                        failures.push(format!(
                            "{accent:?} on {theme:?} {mode}: focus-ring on {bg_name} is {rr:.2}:1"
                        ));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
