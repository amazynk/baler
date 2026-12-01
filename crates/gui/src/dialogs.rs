//! Native file dialogs through `rfd`: the XDG desktop portal on Linux (D-Bus
//! loaded at run time, with a zenity fallback), the system dialogs on Windows
//! and macOS. Results arrive on the UI thread.

use std::path::{Path, PathBuf};

use baler_gui_ui::FileTypeRow;
use rfd::AsyncFileDialog;

/// Additional openable extensions recognised by `baler-core` or content sniffing that are
/// not registered as Baler-owned desktop associations (format aliases, zip-based packages
/// and documents, raw disk images, split archive first volumes).
const EXTRA_OPENABLE_EXTENSIONS: &[&str] = &[
    // Format aliases & variants recognised by `Format::from_file_name`.
    "zstd",
    "tzstd",
    "lzs",
    "pma",
    "chi",
    "ipk",
    "sparseimage",
    "snap",
    // Zip-based packages, ebooks & documents that Baler opens cleanly.
    "apk",
    "aab",
    "ipa",
    "jar",
    "war",
    "ear",
    "whl",
    "xpi",
    "vsix",
    "epub",
    "docx",
    "xlsx",
    "pptx",
    "odt",
    "ods",
    "odp",
    "odg",
    // Raw disk / file-system images (sniffed by content) and split-archive first volumes.
    "img",
    "raw",
    "001",
];

/// Every single-suffix file extension Baler can open, derived from the engine's file-type
/// registry plus openable non-archive container/image extensions.
///
/// Compound extensions like `tar.gz` contribute their final suffix (`gz`) because native
/// file-dialog filters (notably macOS `UTType` and Windows patterns) match on the last dot.
pub(crate) fn supported_extensions() -> Vec<&'static str> {
    let mut exts: Vec<&'static str> = baler_engine::platform::filetypes::extensions()
        .into_iter()
        .map(|ext| ext.rsplit('.').next().unwrap_or(ext))
        .chain(EXTRA_OPENABLE_EXTENSIONS.iter().copied())
        .collect();
    exts.sort_unstable();
    exts.dedup();
    exts
}

/// Extra openable formats not in `filetypes::FILE_TYPES` (owned by other apps or detected
/// by content), shown alongside the registered types in the "Supported file types" table.
const EXTRA_FILE_TYPE_ROWS: &[(&str, &str)] = &[
    (".apk, .aab, .ipa", "Android and iOS app packages (Zip)"),
    (
        ".jar, .war, .ear, .whl, .xpi, .vsix",
        "Java, Python and extension packages (Zip)",
    ),
    (
        ".docx, .xlsx, .pptx, .epub",
        "Office documents and ebooks (Zip)",
    ),
    (".odt, .ods, .odp, .odg", "OpenDocument files (Zip)"),
    (".snap", "Ubuntu Snap package (SquashFS)"),
    (".sparseimage", "Apple sparse disk image"),
    (
        ".img, .raw",
        "Raw disk or file system image (detected by content)",
    ),
    (
        ".exe (NSIS)",
        "Nullsoft installer executable (detected by content)",
    ),
    (".001, .002, …", "Multi-part split archive volumes"),
];

/// Builds the rows for the "Supported file types" modal, filtered by `query`, returning
/// `(matching_rows, total_count)`.
pub(crate) fn supported_file_type_rows(query: &str) -> (Vec<FileTypeRow>, usize) {
    let mut all: Vec<(String, String, bool)> = baler_engine::platform::filetypes::file_types()
        .into_iter()
        .map(|ft| {
            let exts = ft
                .extensions
                .iter()
                .map(|e| format!(".{e}"))
                .collect::<Vec<_>>()
                .join(", ");
            (exts, ft.description.to_owned(), ft.writable)
        })
        .collect();
    for &(exts, desc) in EXTRA_FILE_TYPE_ROWS {
        all.push((exts.to_owned(), desc.to_owned(), false));
    }
    let total = all.len();
    let needle = query.trim().to_ascii_lowercase();
    let rows = all
        .into_iter()
        .filter(|(exts, desc, writable)| {
            if needle.is_empty() {
                return true;
            }
            let support = if *writable {
                "read & write writable"
            } else {
                "read only"
            };
            exts.to_ascii_lowercase().contains(&needle)
                || desc.to_ascii_lowercase().contains(&needle)
                || support.contains(&needle)
        })
        .map(|(exts, desc, writable)| FileTypeRow {
            extensions: exts.into(),
            description: desc.into(),
            writable,
        })
        .collect();
    (rows, total)
}

fn spawn(fut: impl std::future::Future<Output = ()> + 'static) {
    if let Err(e) = slint::spawn_local(fut) {
        eprintln!("baler: could not open a file dialog: {e}");
    }
}

fn with_start(dialog: AsyncFileDialog, start: Option<&Path>) -> AsyncFileDialog {
    match start {
        Some(dir) if dir.is_dir() => dialog.set_directory(dir),
        _ => dialog,
    }
}

/// Asks for a supported archive, disk image, package or other container to open.
pub fn pick_archive(done: impl FnOnce(Option<PathBuf>) + 'static) {
    let exts = supported_extensions();
    let dialog = AsyncFileDialog::new()
        .set_title(crate::t!("Open an archive"))
        .add_filter(crate::t!("Supported files"), &exts)
        .add_filter(crate::t!("All files"), &["*"]);
    spawn(async move { done(dialog.pick_file().await.map(|f| f.path().to_path_buf())) });
}

/// Asks for files to compress or add.
pub fn pick_files(title: &str, done: impl FnOnce(Vec<PathBuf>) + 'static) {
    let dialog = AsyncFileDialog::new().set_title(title);
    spawn(async move {
        let files = dialog.pick_files().await.unwrap_or_default();
        done(files.iter().map(|f| f.path().to_path_buf()).collect());
    });
}

/// Asks for one or more folders to compress or add.
pub fn pick_folders(title: &str, done: impl FnOnce(Vec<PathBuf>) + 'static) {
    let dialog = AsyncFileDialog::new().set_title(title);
    spawn(async move {
        let folders = dialog.pick_folders().await.unwrap_or_default();
        done(folders.iter().map(|f| f.path().to_path_buf()).collect());
    });
}

/// On macOS, opens a single native panel that lets the user choose any mix of files and folders.
#[cfg(target_os = "macos")]
pub fn pick_files_or_folders(title: &str, done: impl FnOnce(Vec<PathBuf>) + 'static) {
    let dialog = AsyncFileDialog::new().set_title(title);
    spawn(async move {
        let items = dialog.pick_files_or_folders().await.unwrap_or_default();
        done(items.iter().map(|f| f.path().to_path_buf()).collect());
    });
}

/// Asks for a destination folder.
pub fn pick_folder(
    title: &str,
    start: Option<&Path>,
    done: impl FnOnce(Option<PathBuf>) + 'static,
) {
    let dialog = with_start(AsyncFileDialog::new().set_title(title), start);
    spawn(async move { done(dialog.pick_folder().await.map(|f| f.path().to_path_buf())) });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_extensions_cover_all_types() {
        let exts = supported_extensions();
        // No dots left from compound extensions like `tar.gz`.
        assert!(exts.iter().all(|e| !e.contains('.')));
        // Core archives, legacy formats, packages, disk images, game containers, documents.
        for want in [
            "zip", "7z", "rar", "tar", "gz", "zst", "xz", "bz2", "lz4", "arj", "lha", "cab", "deb",
            "rpm", "msi", "pkg", "iso", "dmg", "vhd", "vhdx", "vmdk", "vdi", "qcow2", "squashfs",
            "ext4", "ntfs", "apfs", "wad", "pak", "mpq", "apk", "jar", "epub", "docx", "img",
            "001", "Z", "z",
        ] {
            assert!(exts.contains(&want), "missing .{want}");
        }
    }

    #[test]
    fn file_type_rows_populate_and_filter() {
        let (all, total) = supported_file_type_rows("");
        assert_eq!(all.len(), total);
        assert!(total >= 70);
        assert!(
            all.iter()
                .any(|r| r.extensions.contains(".zip") && r.writable)
        );
        assert!(
            all.iter()
                .any(|r| r.extensions.contains(".dmg") && !r.writable)
        );
        assert!(all.iter().any(|r| r.extensions.contains(".docx")));

        let (filtered, total2) = supported_file_type_rows("disk image");
        assert_eq!(total2, total);
        assert_ne!(filtered.len(), 0);
        assert!(filtered.len() < total);
        assert!(filtered.iter().any(|r| r.extensions.contains(".dmg")));

        let (by_ext, _) = supported_file_type_rows(".qcow2");
        assert_eq!(by_ext.len(), 1);
        assert!(by_ext[0].description.contains("QEMU"));
    }
}
