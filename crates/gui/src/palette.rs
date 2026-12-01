//! Curated colour themes and accent palettes for Baler.
//!
//! Every [`ColorTheme`] defines a paired light and dark [`SurfaceSpec`] so "Follow system"
//! transitions seamlessly between daytime and nighttime variants of the chosen theme.
//! All tokens are checked for WCAG 2.1 AA contrast in `tests/contrast.rs`.

use baler_gui_ui::{AccentTokens, SurfaceTokens};
use slint::Color;

use crate::settings::{Accent, ColorTheme};

/// RGB hex triple (`0xRRGGBB`) with optional alpha.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hex(pub u32);

impl Hex {
    #[must_use]
    pub const fn to_color(self) -> Color {
        Color::from_rgb_u8(
            ((self.0 >> 16) & 0xFF) as u8,
            ((self.0 >> 8) & 0xFF) as u8,
            (self.0 & 0xFF) as u8,
        )
    }

    #[must_use]
    pub const fn with_alpha(self, alpha: u8) -> Color {
        Color::from_argb_u8(
            alpha,
            ((self.0 >> 16) & 0xFF) as u8,
            ((self.0 >> 8) & 0xFF) as u8,
            (self.0 & 0xFF) as u8,
        )
    }

    #[must_use]
    pub const fn rgb(self) -> (u8, u8, u8) {
        (
            ((self.0 >> 16) & 0xFF) as u8,
            ((self.0 >> 8) & 0xFF) as u8,
            (self.0 & 0xFF) as u8,
        )
    }
}

/// All surface, text, entry-kind and status colours for one theme in either light or dark mode.
#[derive(Clone, Copy, Debug)]
pub struct SurfaceSpec {
    pub bg: Hex,
    pub surface: Hex,
    pub surface2: Hex,
    pub chrome: Hex,
    pub raised: Hex,
    pub border: Hex,
    pub border2: Hex,
    pub text: Hex,
    pub text2: Hex,
    pub muted: Hex,
    pub hint: Hex,
    pub faint: Hex,
    pub hover: Hex,
    pub arc: Hex,
    pub arc_soft: Hex,
    pub dir: Hex,
    pub dir_soft: Hex,
    pub file_soft: Hex,
    pub ok: Hex,
    pub ok_soft: Hex,
    pub bad: Hex,
    pub bad_soft: Hex,
    pub danger: Hex,
    pub bar2: Hex,
    pub key: Hex,
    pub str_col: Hex,
    pub discord: Hex,
}

impl SurfaceSpec {
    #[must_use]
    pub fn to_slint(self) -> SurfaceTokens {
        SurfaceTokens {
            bg: self.bg.to_color(),
            surface: self.surface.to_color(),
            surface2: self.surface2.to_color(),
            chrome: self.chrome.to_color(),
            raised: self.raised.to_color(),
            border: self.border.to_color(),
            border2: self.border2.to_color(),
            text: self.text.to_color(),
            text2: self.text2.to_color(),
            muted: self.muted.to_color(),
            hint: self.hint.to_color(),
            faint: self.faint.to_color(),
            hover: self.hover.to_color(),
            arc: self.arc.to_color(),
            arc_soft: self.arc_soft.to_color(),
            dir: self.dir.to_color(),
            dir_soft: self.dir_soft.to_color(),
            file_soft: self.file_soft.to_color(),
            ok: self.ok.to_color(),
            ok_soft: self.ok_soft.to_color(),
            bad: self.bad.to_color(),
            bad_soft: self.bad_soft.to_color(),
            danger: self.danger.to_color(),
            bar2: self.bar2.to_color(),
            key: self.key.to_color(),
            str_col: self.str_col.to_color(),
            discord: self.discord.to_color(),
        }
    }
}

/// Accent colours for one swatch in either light or dark mode.
#[derive(Clone, Copy, Debug)]
pub struct AccentSpec {
    pub color: Hex,
    pub hover: Hex,
    pub soft: Hex,
    pub focus_ring: Hex,
    pub focus_halo_alpha: u8,
    pub text: Hex,
}

impl AccentSpec {
    #[must_use]
    pub fn to_slint(self) -> AccentTokens {
        AccentTokens {
            color: self.color.to_color(),
            hover: self.hover.to_color(),
            soft: self.soft.to_color(),
            focus_ring: self.focus_ring.to_color(),
            focus_halo: self.focus_ring.with_alpha(self.focus_halo_alpha),
            text: self.text.to_color(),
        }
    }
}

/// Returns `(light, dark)` surface specifications for `theme`.
#[must_use]
pub const fn surfaces(theme: ColorTheme) -> (SurfaceSpec, SurfaceSpec) {
    match theme {
        ColorTheme::Default => (DEFAULT_LIGHT, DEFAULT_DARK),
        ColorTheme::Midnight => (MIDNIGHT_LIGHT, MIDNIGHT_DARK),
        ColorTheme::Nord => (NORD_LIGHT, NORD_DARK),
        ColorTheme::Warm => (WARM_LIGHT, WARM_DARK),
        ColorTheme::Forest => (FOREST_LIGHT, FOREST_DARK),
        ColorTheme::Rose => (ROSE_LIGHT, ROSE_DARK),
    }
}

/// Returns `(light, dark)` accent specifications for `accent`.
#[must_use]
#[allow(clippy::too_many_lines)] // data table of six paired accents
pub const fn accents(accent: Accent) -> (AccentSpec, AccentSpec) {
    match accent {
        Accent::Indigo => (
            AccentSpec {
                color: Hex(0x3D_5AE0),
                hover: Hex(0x33_4ECF),
                soft: Hex(0xEC_EFFD),
                focus_ring: Hex(0x3D_5AE0),
                focus_halo_alpha: 0x47,
                text: Hex(0x2F_47C4),
            },
            AccentSpec {
                color: Hex(0x4D_68EE),
                hover: Hex(0x5B_75F5),
                soft: Hex(0x23_2A4D),
                focus_ring: Hex(0x73_89FF),
                focus_halo_alpha: 0x66,
                text: Hex(0xB4_C0FF),
            },
        ),
        Accent::Lime => (
            AccentSpec {
                color: Hex(0x2A_7A43),
                hover: Hex(0x23_6B39),
                soft: Hex(0xE6_F3EA),
                focus_ring: Hex(0x2A_7A43),
                focus_halo_alpha: 0x4D,
                text: Hex(0x1F_6335),
            },
            AccentSpec {
                color: Hex(0x2B_7F46),
                hover: Hex(0x32_8F50),
                soft: Hex(0x17_301F),
                focus_ring: Hex(0x4C_B872),
                focus_halo_alpha: 0x66,
                text: Hex(0x8F_DDA9),
            },
        ),
        Accent::Teal => (
            AccentSpec {
                color: Hex(0x0F_766E),
                hover: Hex(0x0B_615A),
                soft: Hex(0xE2_F4F2),
                focus_ring: Hex(0x0F_766E),
                focus_halo_alpha: 0x4A,
                text: Hex(0x0C_5E58),
            },
            AccentSpec {
                color: Hex(0x0E_7C74),
                hover: Hex(0x12_8E85),
                soft: Hex(0x14_3230),
                focus_ring: Hex(0x3C_C5BA),
                focus_halo_alpha: 0x66,
                text: Hex(0x88_E8DF),
            },
        ),
        Accent::Amber => (
            AccentSpec {
                color: Hex(0xA6_4B00),
                hover: Hex(0x8D_3F00),
                soft: Hex(0xFD_F0E1),
                focus_ring: Hex(0xA6_4B00),
                focus_halo_alpha: 0x4A,
                text: Hex(0x8A_3D00),
            },
            AccentSpec {
                color: Hex(0xAD_5100),
                hover: Hex(0xC2_5C04),
                soft: Hex(0x36_220F),
                focus_ring: Hex(0xF2_A04B),
                focus_halo_alpha: 0x66,
                text: Hex(0xFF_C88A),
            },
        ),
        Accent::Rose => (
            AccentSpec {
                color: Hex(0xC0_265D),
                hover: Hex(0xA6_1F4F),
                soft: Hex(0xFC_E8EF),
                focus_ring: Hex(0xC0_265D),
                focus_halo_alpha: 0x4A,
                text: Hex(0x9E_1B4B),
            },
            AccentSpec {
                color: Hex(0xC4_2B61),
                hover: Hex(0xD8_356E),
                soft: Hex(0x38_1826),
                focus_ring: Hex(0xF4_7AA6),
                focus_halo_alpha: 0x66,
                text: Hex(0xFF_B5D0),
            },
        ),
        Accent::Violet => (
            AccentSpec {
                color: Hex(0x6D_28D9),
                hover: Hex(0x5B_21B6),
                soft: Hex(0xEF_EAFE),
                focus_ring: Hex(0x6D_28D9),
                focus_halo_alpha: 0x4A,
                text: Hex(0x56_1DB3),
            },
            AccentSpec {
                color: Hex(0x73_3CE6),
                hover: Hex(0x83_50F0),
                soft: Hex(0x2A_1F47),
                focus_ring: Hex(0xA9_85FF),
                focus_halo_alpha: 0x66,
                text: Hex(0xD2_BFFF),
            },
        ),
    }
}

const DEFAULT_LIGHT: SurfaceSpec = SurfaceSpec {
    bg: Hex(0xFF_FFFF),
    surface: Hex(0xFF_FFFF),
    surface2: Hex(0xF3_F3F5),
    chrome: Hex(0xFF_FFFF),
    raised: Hex(0xFF_FFFF),
    border: Hex(0xE4_E4E7),
    border2: Hex(0xD2_D2D7),
    text: Hex(0x1D_1D1F),
    text2: Hex(0x2C_2C30),
    muted: Hex(0x62_626A),
    hint: Hex(0x6B_6B73),
    faint: Hex(0x8A_8A93),
    hover: Hex(0xF0_F0F2),
    arc: Hex(0x9A_4D00),
    arc_soft: Hex(0xFF_F1E0),
    dir: Hex(0x36_51D4),
    dir_soft: Hex(0xEE_F1FF),
    file_soft: Hex(0xF0_F0F2),
    ok: Hex(0x12_6B3D),
    ok_soft: Hex(0xEC_F8F1),
    bad: Hex(0xB3_261E),
    bad_soft: Hex(0xFD_ECEA),
    danger: Hex(0xC5_322C),
    bar2: Hex(0x8A_8A93),
    key: Hex(0x22_38A8),
    str_col: Hex(0x9A_4D00),
    discord: Hex(0x58_65F2),
};

const DEFAULT_DARK: SurfaceSpec = SurfaceSpec {
    bg: Hex(0x1C_1C1F),
    surface: Hex(0x1C_1C1F),
    surface2: Hex(0x25_2528),
    chrome: Hex(0x1C_1C1F),
    raised: Hex(0x2C_2C31),
    border: Hex(0x31_3135),
    border2: Hex(0x3E_3E44),
    text: Hex(0xF2_F2F4),
    text2: Hex(0xDE_DEE3),
    muted: Hex(0xA6_A6AF),
    hint: Hex(0x9C_9CA5),
    faint: Hex(0x7E_7E88),
    hover: Hex(0x2E_2E31),
    arc: Hex(0xF0_B45A),
    arc_soft: Hex(0x2A_2213),
    dir: Hex(0x9F_B0FF),
    dir_soft: Hex(0x1A_1F33),
    file_soft: Hex(0x2E_2E31),
    ok: Hex(0x7F_D69E),
    ok_soft: Hex(0x14_261C),
    bad: Hex(0xFF_8A80),
    bad_soft: Hex(0x2E_1513),
    danger: Hex(0xD8_443F),
    bar2: Hex(0x7E_7E88),
    key: Hex(0x9F_C7FF),
    str_col: Hex(0xF0_C987),
    discord: Hex(0x9A_A4FF),
};

const MIDNIGHT_LIGHT: SurfaceSpec = SurfaceSpec {
    bg: Hex(0xF8_FAFD),
    surface: Hex(0xF8_FAFD),
    surface2: Hex(0xED_F2F8),
    chrome: Hex(0xF8_FAFD),
    raised: Hex(0xFF_FFFF),
    border: Hex(0xD7_E1EE),
    border2: Hex(0xBF_CEE2),
    text: Hex(0x0F_172A),
    text2: Hex(0x1E_293B),
    muted: Hex(0x47_5569),
    hint: Hex(0x52_627A),
    faint: Hex(0x6E_7E96),
    hover: Hex(0xE5_ECF5),
    arc: Hex(0x93_4700),
    arc_soft: Hex(0xFF_F1E0),
    dir: Hex(0x2B_48C8),
    dir_soft: Hex(0xE6_EEFF),
    file_soft: Hex(0xE5_ECF5),
    ok: Hex(0x10_663A),
    ok_soft: Hex(0xE6_F7EE),
    bad: Hex(0xB0_231B),
    bad_soft: Hex(0xFD_EAE8),
    danger: Hex(0xC5_322C),
    bar2: Hex(0x6E_7E96),
    key: Hex(0x1D_35A8),
    str_col: Hex(0x93_4700),
    discord: Hex(0x4E_5BE6),
};

const MIDNIGHT_DARK: SurfaceSpec = SurfaceSpec {
    bg: Hex(0x0F_141E),
    surface: Hex(0x0F_141E),
    surface2: Hex(0x16_1D2B),
    chrome: Hex(0x0F_141E),
    raised: Hex(0x1D_2638),
    border: Hex(0x25_3046),
    border2: Hex(0x33_415C),
    text: Hex(0xEE_F3FA),
    text2: Hex(0xD3_DEEE),
    muted: Hex(0x9B_AAC2),
    hint: Hex(0x8F_9FB8),
    faint: Hex(0x73_84A0),
    hover: Hex(0x22_2C40),
    arc: Hex(0xF5_BD66),
    arc_soft: Hex(0x2B_2315),
    dir: Hex(0x9E_B8FF),
    dir_soft: Hex(0x18_2340),
    file_soft: Hex(0x22_2C40),
    ok: Hex(0x7C_DDA0),
    ok_soft: Hex(0x12_2920),
    bad: Hex(0xFF_9087),
    bad_soft: Hex(0x30_161A),
    danger: Hex(0xDC_4944),
    bar2: Hex(0x73_84A0),
    key: Hex(0x9A_CEFF),
    str_col: Hex(0xF4_CE8E),
    discord: Hex(0x9B_A8FF),
};

const NORD_LIGHT: SurfaceSpec = SurfaceSpec {
    bg: Hex(0xF4_F6FA),
    surface: Hex(0xF4_F6FA),
    surface2: Hex(0xE8_ECF4),
    chrome: Hex(0xF4_F6FA),
    raised: Hex(0xFB_FCFE),
    border: Hex(0xD1_D9E6),
    border2: Hex(0xBA_C5D8),
    text: Hex(0x24_2933),
    text2: Hex(0x2E_3440),
    muted: Hex(0x4C_566A),
    hint: Hex(0x55_6076),
    faint: Hex(0x6D_7991),
    hover: Hex(0xDF_E5F0),
    arc: Hex(0x8E_4500),
    arc_soft: Hex(0xFB_EFE0),
    dir: Hex(0x2D_4AA8),
    dir_soft: Hex(0xE4_ECFA),
    file_soft: Hex(0xDF_E5F0),
    ok: Hex(0x13_6438),
    ok_soft: Hex(0xE6_F5EC),
    bad: Hex(0xA9_2520),
    bad_soft: Hex(0xFA_E8E7),
    danger: Hex(0xBF_332F),
    bar2: Hex(0x6D_7991),
    key: Hex(0x22_3B8C),
    str_col: Hex(0x8E_4500),
    discord: Hex(0x4B_58E0),
};

const NORD_DARK: SurfaceSpec = SurfaceSpec {
    bg: Hex(0x24_2933),
    surface: Hex(0x24_2933),
    surface2: Hex(0x2E_3440),
    chrome: Hex(0x24_2933),
    raised: Hex(0x35_3C4A),
    border: Hex(0x43_4C5E),
    border2: Hex(0x50_5B70),
    text: Hex(0xEC_EFF4),
    text2: Hex(0xD8_DEE9),
    muted: Hex(0xB4_BDCB),
    hint: Hex(0xAA_B4C4),
    faint: Hex(0x8F_9BB0),
    hover: Hex(0x3B_4252),
    arc: Hex(0xF0_C674),
    arc_soft: Hex(0x36_2E20),
    dir: Hex(0xA3_C7FF),
    dir_soft: Hex(0x22_2E42),
    file_soft: Hex(0x3B_4252),
    ok: Hex(0x92_DEAC),
    ok_soft: Hex(0x1E_3329),
    bad: Hex(0xFF_9991),
    bad_soft: Hex(0x3B_2022),
    danger: Hex(0xD8_4C48),
    bar2: Hex(0x8F_9BB0),
    key: Hex(0xA6_D4FF),
    str_col: Hex(0xF2_CF88),
    discord: Hex(0xA8_B4FF),
};

const WARM_LIGHT: SurfaceSpec = SurfaceSpec {
    bg: Hex(0xFB_F7F0),
    surface: Hex(0xFB_F7F0),
    surface2: Hex(0xF2_EBE0),
    chrome: Hex(0xFB_F7F0),
    raised: Hex(0xFF_FDF9),
    border: Hex(0xE0_D5C5),
    border2: Hex(0xCC_BFA9),
    text: Hex(0x22_1C16),
    text2: Hex(0x35_2D24),
    muted: Hex(0x5E_5245),
    hint: Hex(0x66_594B),
    faint: Hex(0x80_7364),
    hover: Hex(0xEA_E0D2),
    arc: Hex(0x8F_4400),
    arc_soft: Hex(0xFC_ECDA),
    dir: Hex(0x2F_4AC2),
    dir_soft: Hex(0xEA_EEFA),
    file_soft: Hex(0xEA_E0D2),
    ok: Hex(0x13_6538),
    ok_soft: Hex(0xE9_F4EC),
    bad: Hex(0xAA_241C),
    bad_soft: Hex(0xFB_E8E6),
    danger: Hex(0xBF_322A),
    bar2: Hex(0x80_7364),
    key: Hex(0x21_38A0),
    str_col: Hex(0x8F_4400),
    discord: Hex(0x4E_5BE6),
};

const WARM_DARK: SurfaceSpec = SurfaceSpec {
    bg: Hex(0x1E_1A17),
    surface: Hex(0x1E_1A17),
    surface2: Hex(0x27_221E),
    chrome: Hex(0x1E_1A17),
    raised: Hex(0x30_2A25),
    border: Hex(0x3B_332D),
    border2: Hex(0x4D_433B),
    text: Hex(0xF4_EDE4),
    text2: Hex(0xDF_D5C8),
    muted: Hex(0xB0_A496),
    hint: Hex(0xA6_9A8C),
    faint: Hex(0x89_7D70),
    hover: Hex(0x33_2C27),
    arc: Hex(0xF2_B863),
    arc_soft: Hex(0x33_2718),
    dir: Hex(0xA6_B6FF),
    dir_soft: Hex(0x23_2438),
    file_soft: Hex(0x33_2C27),
    ok: Hex(0x86_DA9F),
    ok_soft: Hex(0x1B_2D20),
    bad: Hex(0xFF_9085),
    bad_soft: Hex(0x36_1B18),
    danger: Hex(0xDA_4741),
    bar2: Hex(0x89_7D70),
    key: Hex(0xA4_CBFF),
    str_col: Hex(0xF3_CC8A),
    discord: Hex(0xA4_ADFF),
};

const FOREST_LIGHT: SurfaceSpec = SurfaceSpec {
    bg: Hex(0xF6_FAF7),
    surface: Hex(0xF6_FAF7),
    surface2: Hex(0xEB_F2ED),
    chrome: Hex(0xF6_FAF7),
    raised: Hex(0xFF_FFFF),
    border: Hex(0xD2_E0D6),
    border2: Hex(0xB9_CEBF),
    text: Hex(0x14_221A),
    text2: Hex(0x22_352A),
    muted: Hex(0x46_5E50),
    hint: Hex(0x4E_6758),
    faint: Hex(0x69_8273),
    hover: Hex(0xE2_ECE5),
    arc: Hex(0x90_4600),
    arc_soft: Hex(0xFC_EFE0),
    dir: Hex(0x2B_4AC4),
    dir_soft: Hex(0xE7_EEFC),
    file_soft: Hex(0xE2_ECE5),
    ok: Hex(0x10_6436),
    ok_soft: Hex(0xE2_F5EA),
    bad: Hex(0xAC_241C),
    bad_soft: Hex(0xFC_E9E7),
    danger: Hex(0xC2_322B),
    bar2: Hex(0x69_8273),
    key: Hex(0x1F_36A4),
    str_col: Hex(0x90_4600),
    discord: Hex(0x4D_5AE5),
};

const FOREST_DARK: SurfaceSpec = SurfaceSpec {
    bg: Hex(0x14_1C18),
    surface: Hex(0x14_1C18),
    surface2: Hex(0x1B_2520),
    chrome: Hex(0x14_1C18),
    raised: Hex(0x22_2F28),
    border: Hex(0x2C_3C34),
    border2: Hex(0x3B_4F45),
    text: Hex(0xEC_F4EE),
    text2: Hex(0xD2_E0D6),
    muted: Hex(0x9C_B1A4),
    hint: Hex(0x92_A89A),
    faint: Hex(0x77_8E80),
    hover: Hex(0x26_342D),
    arc: Hex(0xF2_B961),
    arc_soft: Hex(0x2B_2416),
    dir: Hex(0xA1_B7FF),
    dir_soft: Hex(0x19_2336),
    file_soft: Hex(0x26_342D),
    ok: Hex(0x82_DC9F),
    ok_soft: Hex(0x14_2C1E),
    bad: Hex(0xFF_9086),
    bad_soft: Hex(0x30_1718),
    danger: Hex(0xDA_4741),
    bar2: Hex(0x77_8E80),
    key: Hex(0x9E_CEFF),
    str_col: Hex(0xF3_CE8D),
    discord: Hex(0x9F_AAFF),
};

const ROSE_LIGHT: SurfaceSpec = SurfaceSpec {
    bg: Hex(0xFA_F4ED),
    surface: Hex(0xFA_F4ED),
    surface2: Hex(0xF2_E9E1),
    chrome: Hex(0xFA_F4ED),
    raised: Hex(0xFF_FBF7),
    border: Hex(0xDF_D2C8),
    border2: Hex(0xCC_B9AC),
    text: Hex(0x2A_253A),
    text2: Hex(0x3E_3852),
    muted: Hex(0x5E_5774),
    hint: Hex(0x65_5E7C),
    faint: Hex(0x7D_7594),
    hover: Hex(0xEB_E0D6),
    arc: Hex(0x91_4500),
    arc_soft: Hex(0xFC_EDDC),
    dir: Hex(0x31_4AC4),
    dir_soft: Hex(0xEA_EEFA),
    file_soft: Hex(0xEB_E0D6),
    ok: Hex(0x12_6538),
    ok_soft: Hex(0xE8_F4EC),
    bad: Hex(0xAC_2224),
    bad_soft: Hex(0xFC_E7E8),
    danger: Hex(0xC2_3034),
    bar2: Hex(0x7D_7594),
    key: Hex(0x24_39A6),
    str_col: Hex(0x91_4500),
    discord: Hex(0x4F_5CE6),
};

const ROSE_DARK: SurfaceSpec = SurfaceSpec {
    bg: Hex(0x19_1724),
    surface: Hex(0x19_1724),
    surface2: Hex(0x1F_1D2E),
    chrome: Hex(0x19_1724),
    raised: Hex(0x26_233A),
    border: Hex(0x34_304D),
    border2: Hex(0x44_3F63),
    text: Hex(0xEA_E6FA),
    text2: Hex(0xD5_CFE9),
    muted: Hex(0xA8_A1C4),
    hint: Hex(0x9F_97BC),
    faint: Hex(0x86_7EA4),
    hover: Hex(0x2B_2840),
    arc: Hex(0xF4_BE70),
    arc_soft: Hex(0x30_261E),
    dir: Hex(0xA8_B8FF),
    dir_soft: Hex(0x20_2340),
    file_soft: Hex(0x2B_2840),
    ok: Hex(0x88_DCAC),
    ok_soft: Hex(0x18_2C29),
    bad: Hex(0xFF_929B),
    bad_soft: Hex(0x36_1B28),
    danger: Hex(0xDF_4B5A),
    bar2: Hex(0x86_7EA4),
    key: Hex(0xA8_D0FF),
    str_col: Hex(0xF6_CE8F),
    discord: Hex(0xA6_B0FF),
};
