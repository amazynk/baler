//! Project and publisher links shown by the CLI and GUI.
//! The browser fetches these pages. The Discord link names the product and carries no user data.

/// The publisher's website.
pub const WEBSITE: &str = "https://amazynk.com/";

/// Invite to the Amazynk / baler Discord community.
pub const DISCORD: &str = "https://amazynk.com/discord/?source=baler";

/// Zynk homepage.
pub const ZYNK: &str = "https://zynk.it/";

/// Platform download page for Zynk when it isn't installed yet.
#[cfg(target_os = "macos")]
pub const ZYNK_DOWNLOAD: &str = "https://apps.apple.com/app/id1665078215";
#[cfg(windows)]
pub const ZYNK_DOWNLOAD: &str = "https://apps.microsoft.com/store/detail/zynk/9PP9CNT87P3F";
#[cfg(not(any(target_os = "macos", windows)))]
pub const ZYNK_DOWNLOAD: &str = "https://zynk.it/download/";

/// Pagebara: PDF viewer and editor by Amazynk.
pub const PAGEBARA: &str = "https://amazynk.com/pagebara/";

/// Specular: GPU viewer for photos, camera RAW, HDR, video and audio.
pub const SPECULAR: &str = "https://amazynk.com/specular/";

/// Dozed: freezes idle Linux desktop apps (offered on Linux only).
pub const DOZED: &str = "https://amazynk.com/dozed/";

/// Whether About and menus offer Dozed (Linux-only app).
pub const DOZED_OFFERED: bool = cfg!(target_os = "linux");

/// Where to report bugs; the GUI's crash dialog opens it (the user pastes the report).
pub const ISSUES: &str = "https://github.com/amazynk/baler/issues/new";

/// Resolves an Amazynk companion app id (`"zynk"`, `"pagebara"`, `"specular"`, `"dozed"`)
/// to its plain HTTPS page.
#[must_use]
pub fn app_page(app: &str) -> Option<&'static str> {
    match app {
        "zynk" => Some(ZYNK),
        "pagebara" => Some(PAGEBARA),
        "specular" => Some(SPECULAR),
        "dozed" => Some(DOZED),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_invite_only_names_the_product() {
        assert_eq!(DISCORD, "https://amazynk.com/discord/?source=baler");
    }

    #[test]
    fn links_are_plain_https() {
        for url in [
            WEBSITE,
            ZYNK,
            ZYNK_DOWNLOAD,
            PAGEBARA,
            SPECULAR,
            DOZED,
            ISSUES,
        ] {
            assert!(url.starts_with("https://"), "{url}");
            assert!(!url.contains(['?', '#']), "{url}");
        }
        assert_eq!(app_page("zynk"), Some(ZYNK));
        assert_eq!(app_page("pagebara"), Some(PAGEBARA));
        assert_eq!(app_page("specular"), Some(SPECULAR));
        assert_eq!(app_page("dozed"), Some(DOZED));
        assert_eq!(app_page("baler"), None);
    }
}
