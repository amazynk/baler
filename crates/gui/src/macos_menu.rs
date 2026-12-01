//! Native macOS menu bar polish on top of Slint's `muda` menu bar.
//!
//! Slint 1.18 creates a minimal hardcoded macOS application menu (About / Services / Hide /
//! Quit) and puts every Slint `Menu` after it. Using safe `objc2-app-kit` calls, this module:
//! - Proxies the wired **About Baler** and **Settings… (`⌘,`)** items from the File menu into
//!   the Application menu (leaving `muda`'s originals hidden in place so `muda`'s rebuild
//!   cleanup never encounters missing items).
//! - Capitalises the app name cleanly (`Hide Baler`, `Quit Baler`) even when running as a
//!   lowercase dev binary.
//! - Attaches native SF Symbol icons (`gearshape` on Settings, etc.) to match modern macOS.
//! - Registers the **Window** and **Help** menus with `NSApplication` so macOS provides its
//!   native Help search bar and live open-window list automatically.

/// Synchronises the native macOS menu bar immediately. No-op on other platforms.
pub fn polish() {
    #[cfg(target_os = "macos")]
    imp::polish();
}

/// Schedules a short deferred [`polish`] pass so it runs right after Slint's asynchronous
/// `MudaPropertyTracker` finishes rebuilding `mainMenu`. No-op on other platforms.
pub fn schedule_sync() {
    #[cfg(target_os = "macos")]
    imp::schedule_sync();
}

#[cfg(target_os = "macos")]
mod imp {
    use std::{cell::RefCell, time::Duration};

    use objc2_app_kit::{NSApplication, NSImage, NSMenu, NSMenuItem};
    use objc2_foundation::{MainThreadMarker, NSCopying, NSString};

    use crate::t;

    thread_local! {
        static SYNC_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
    }

    /// Runs `polish()` shortly after the current UI turn so it executes after Slint's
    /// zero-delay `rebuild_menubar` timer.
    pub(super) fn schedule_sync() {
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_millis(20),
            || {
                polish();
                SYNC_TIMER.with_borrow_mut(Option::take);
            },
        );
        SYNC_TIMER.set(Some(timer));
    }

    pub(super) fn polish() {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        let Some(main_menu) = app.mainMenu() else {
            return;
        };
        let Some(app_submenu) = main_menu.itemAtIndex(0).and_then(|i| i.submenu()) else {
            return;
        };

        let about_title = t!("About Baler");
        let settings_title = t!("Settings…");

        // Idempotent: Slint creates a brand-new `app_submenu` on every rebuild, so if
        // Settings… is already present and visible in the Application menu, this menu bar
        // has already been polished.
        if !has_visible_item(&app_submenu, &settings_title) {
            polish_app_menu(mtm, &main_menu, &app_submenu, &about_title, &settings_title);
        }

        // Attach SF Symbols and register Window / Help menus with AppKit.
        let file_title = t!("File");
        let edit_title = t!("Edit");
        let archive_title = t!("Archive");
        let view_title = t!("View");
        let window_title = t!("Window");
        let help_title = t!("Help");

        let count = main_menu.numberOfItems();
        for idx in 1..count {
            let Some(item) = main_menu.itemAtIndex(idx) else {
                continue;
            };
            let Some(sub) = item.submenu() else {
                continue;
            };
            let title = item.title().to_string();
            if title == file_title {
                apply_icons(&sub, &file_icons());
            } else if title == edit_title {
                apply_icons(&sub, &edit_icons());
            } else if title == archive_title {
                apply_icons(&sub, &archive_icons());
            } else if title == view_title {
                apply_icons(&sub, &view_icons());
            } else if title == window_title {
                app.setWindowsMenu(Some(&sub));
            } else if title == help_title {
                apply_icons(&sub, &help_icons());
                app.setHelpMenu(Some(&sub));
            }
        }
    }

    fn polish_app_menu(
        mtm: MainThreadMarker,
        main_menu: &NSMenu,
        app_submenu: &NSMenu,
        about_title: &str,
        settings_title: &str,
    ) {
        // Capitalise `Hide baler` / `Quit baler` when launched as a lowercase binary.
        let n = app_submenu.numberOfItems();
        for idx in 0..n {
            let Some(item) = app_submenu.itemAtIndex(idx) else {
                continue;
            };
            let title = item.title().to_string();
            if title == "Hide baler" {
                item.setTitle(&NSString::from_str("Hide Baler"));
            } else if title == "Quit baler" {
                item.setTitle(&NSString::from_str("Quit Baler"));
            }
        }

        let file_title = t!("File");
        let Some(file_submenu) = find_submenu_index(main_menu, &file_title)
            .and_then(|i| main_menu.itemAtIndex(i))
            .and_then(|i| i.submenu())
        else {
            return;
        };

        let orig_about =
            find_item_index(&file_submenu, about_title).and_then(|i| file_submenu.itemAtIndex(i));
        let orig_settings = find_item_index(&file_submenu, settings_title)
            .and_then(|i| file_submenu.itemAtIndex(i));

        let mut insert_at = 0;

        // Replace muda's generic About panel with our wired About Baler item (leaving
        // muda's predefined About hidden in place so muda's rebuild never throws).
        if let Some(about) = orig_about {
            if let Some(default_about) = app_submenu.itemAtIndex(0)
                && !default_about.isSeparatorItem()
            {
                default_about.setHidden(true);
            }
            let proxy = about.copy();
            proxy.setHidden(false);
            app_submenu.insertItem_atIndex(&proxy, insert_at);
            insert_at += 1;
            about.setHidden(true);
        } else if app_submenu.numberOfItems() > 0 {
            // Keep default About at index 0 if the File menu had no About item.
            insert_at = 1;
        }

        if let Some(settings) = orig_settings {
            // Separator between About Baler and Settings….
            let sep = NSMenuItem::separatorItem(mtm);
            app_submenu.insertItem_atIndex(&sep, insert_at);
            insert_at += 1;

            let proxy = settings.copy();
            proxy.setHidden(false);
            set_symbol(&proxy, "gearshape");
            app_submenu.insertItem_atIndex(&proxy, insert_at);

            // Hide the original in File and clear its key equivalent so only the
            // Application menu item owns `⌘,`.
            settings.setHidden(true);
            settings.setKeyEquivalent(&NSString::from_str(""));
        }

        clean_separators(&file_submenu);
        clean_separators(app_submenu);
    }

    fn find_submenu_index(menu: &NSMenu, title: &str) -> Option<objc2_foundation::NSInteger> {
        for idx in 0..menu.numberOfItems() {
            let Some(item) = menu.itemAtIndex(idx) else {
                continue;
            };
            if item.title().to_string() == title && item.submenu().is_some() {
                return Some(idx);
            }
        }
        None
    }

    fn find_item_index(menu: &NSMenu, title: &str) -> Option<objc2_foundation::NSInteger> {
        for idx in 0..menu.numberOfItems() {
            let Some(item) = menu.itemAtIndex(idx) else {
                continue;
            };
            if item.title().to_string() == title {
                return Some(idx);
            }
        }
        None
    }

    fn has_visible_item(menu: &NSMenu, title: &str) -> bool {
        find_item_index(menu, title)
            .and_then(|i| menu.itemAtIndex(i))
            .is_some_and(|i| !i.isHidden())
    }

    /// Hides leading, trailing, and consecutive separators (never removes items owned by
    /// `muda`, so `muda`'s cleanup loop stays consistent).
    fn clean_separators(menu: &NSMenu) {
        let count = menu.numberOfItems();
        let mut prev_visible_non_sep = false;
        let mut last_visible_sep: Option<objc2_foundation::NSInteger> = None;
        for idx in 0..count {
            let Some(item) = menu.itemAtIndex(idx) else {
                continue;
            };
            if item.isSeparatorItem() {
                if prev_visible_non_sep {
                    item.setHidden(false);
                    last_visible_sep = Some(idx);
                    prev_visible_non_sep = false;
                } else {
                    item.setHidden(true);
                }
            } else if !item.isHidden() {
                prev_visible_non_sep = true;
                last_visible_sep = None;
            }
        }
        if let Some(idx) = last_visible_sep
            && let Some(trailing) = menu.itemAtIndex(idx)
        {
            trailing.setHidden(true);
        }
    }

    fn set_symbol(item: &NSMenuItem, symbol: &str) {
        let name = NSString::from_str(symbol);
        if let Some(img) = NSImage::imageWithSystemSymbolName_accessibilityDescription(&name, None)
        {
            item.setImage(Some(&img));
        }
    }

    fn apply_icons(menu: &NSMenu, pairs: &[(String, &'static str)]) {
        let count = menu.numberOfItems();
        for idx in 0..count {
            let Some(item) = menu.itemAtIndex(idx) else {
                continue;
            };
            if item.isSeparatorItem() || item.isHidden() {
                continue;
            }
            let title = item.title().to_string();
            if let Some((_, symbol)) = pairs.iter().find(|(k, _)| k == &title) {
                set_symbol(&item, symbol);
            }
        }
    }

    fn file_icons() -> Vec<(String, &'static str)> {
        vec![
            (t!("Open…"), "folder"),
            (t!("Open Recent"), "clock"),
            (t!("New Archive…"), "doc.badge.plus"),
            (t!("New Archive from Folders…"), "folder.badge.plus"),
        ]
    }

    fn edit_icons() -> Vec<(String, &'static str)> {
        vec![
            (t!("Copy"), "doc.on.doc"),
            (t!("Select All"), "checklist"),
            (t!("Rename…"), "pencil"),
            (t!("Delete"), "trash"),
            (t!("Find…"), "magnifyingglass"),
        ]
    }

    fn archive_icons() -> Vec<(String, &'static str)> {
        vec![
            (t!("Extract Here"), "arrow.down.doc"),
            (t!("Extract To…"), "folder.badge.plus"),
            (t!("Add Files…"), "plus"),
            (t!("Add Folders…"), "folder.badge.plus"),
            (t!("Test Archive"), "checkmark.shield"),
            (t!("Checksums…"), "number"),
            (t!("Send Archive with Zynk…"), "paperplane"),
            (t!("Share Link with Zynk…"), "link"),
        ]
    }

    fn view_icons() -> Vec<(String, &'static str)> {
        vec![
            (t!("Zoom In"), "plus.magnifyingglass"),
            (t!("Zoom Out"), "minus.magnifyingglass"),
        ]
    }

    fn help_icons() -> Vec<(String, &'static str)> {
        vec![
            (t!("Supported File Types…"), "list.bullet.rectangle"),
            (
                t!("Join the Amazynk! Community on Discord"),
                "bubble.left.and.bubble.right",
            ),
            ("amazynk.com".to_owned(), "globe"),
        ]
    }
}
