//! Engine errors in the UI language. Each [`baler_core::Error`] variant has a template
//! here, filled with the variant's fields; the match is exhaustive, so a new variant does
//! not compile until it has one. Free text the engine made up on the spot ([`Error::Invalid`],
//! the details inside `Corrupt` or `Unsupported`, I/O errors with a custom message) stays
//! in English.

use std::io;

use baler_core::{
    Error,
    error::{ReadOnly, UnsafeReason},
};

use crate::t;

/// `e` in words for the UI, in the current language.
#[must_use]
pub fn message(e: &Error) -> String {
    match e {
        Error::Io(io) => match io.get_ref().and_then(|i| i.downcast_ref::<Error>()) {
            // A baler error that travelled through an `io::Error`.
            Some(inner) => message(inner),
            None => io_message(io),
        },
        Error::UnsafePath { path, reason } => {
            t!(
                "Refused the unsafe name “{}”: {}",
                path,
                unsafe_reason(reason)
            )
        }
        Error::UnsafeLink {
            path,
            target,
            reason,
        } => t!(
            "Refused the unsafe link “{}” → “{}”: {}",
            path,
            target,
            unsafe_reason(reason)
        ),
        Error::Unsupported(what) => t!("{} is not supported yet", what),
        Error::Corrupt { format, detail } => t!("Damaged {} data: {}", format, detail),
        Error::Exists(path) => t!("“{}” already exists", path.display()),
        Error::TooLarge { limit } => t!(
            "The output would be larger than the {} limit",
            crate::format::size(*limit)
        ),
        Error::UnknownFormat => t!("This file isn't an archive baler can read"),
        Error::Invalid(text) => text.clone(),
        Error::Cancelled => t!("Cancelled"),
        Error::PasswordRequired { what } => t!("{} is encrypted; a password is needed", what),
        Error::WrongPassword {
            what,
            or_corrupt: false,
        } => t!("Wrong password for {}", what),
        Error::WrongPassword {
            what,
            or_corrupt: true,
        } => t!("Wrong password for {} (or the data is damaged)", what),
        Error::ReadOnly(why) => read_only(why),
        Error::NoSfxStub { stub, near: None } => t!("No self-extractor stub at “{}”", stub),
        Error::NoSfxStub {
            stub,
            near: Some(near),
        } => t!(
            "The self-extractor stub “{}” isn't installed next to “{}”",
            stub,
            near.display()
        ),
    }
}

/// Why an archive can't be edited.
#[must_use]
pub fn read_only(why: &ReadOnly) -> String {
    match why {
        ReadOnly::Split => {
            t!("Split archives (.001, .002 …) can't be changed in place. Convert it to change it")
        }
        ReadOnly::Rar => t!(
            "RAR archives are read-only: RAR's licence forbids creating them. Convert it to change it"
        ),
        ReadOnly::Format(name) => t!(
            "{} archives are read-only in baler",
            name.to_ascii_uppercase()
        ),
    }
}

/// A refusal reason from [`Error::UnsafePath`]/[`Error::UnsafeLink`]; reasons a format
/// crate worded itself stay in English.
fn unsafe_reason(reason: &str) -> String {
    let Some(reason) = UnsafeReason::parse(reason) else {
        return reason.to_owned();
    };
    match reason {
        UnsafeReason::DrivePrefix => t!("it starts with a Windows drive letter"),
        UnsafeReason::UncOrDevice => t!("it is a network or device path"),
        UnsafeReason::ParentDir => t!("it contains “..”"),
        UnsafeReason::Nul => t!("it contains a NUL character"),
        UnsafeReason::Empty => t!("the name is empty"),
        UnsafeReason::NotRelative => t!("it is not a relative path"),
        UnsafeReason::NotSingleComponent => t!("it is not a single name"),
        UnsafeReason::NotPlainName => t!("a part of it is not a plain file name"),
        UnsafeReason::AbsoluteTarget => t!("the target is an absolute path"),
        UnsafeReason::TargetEscapes => t!("the target leads out of the destination folder"),
        UnsafeReason::TargetIsRoot => t!("the target is the destination folder itself"),
    }
}

/// An operating-system error by kind; errors with their own message keep it.
fn io_message(e: &io::Error) -> String {
    use io::ErrorKind as K;
    if e.get_ref().is_some() {
        return e.to_string();
    }
    match e.kind() {
        K::NotFound => t!("File or folder not found"),
        K::PermissionDenied => t!("Permission denied"),
        K::AlreadyExists => t!("It already exists"),
        K::StorageFull => t!("The disk is full"),
        K::QuotaExceeded => t!("The disk quota is used up"),
        K::ReadOnlyFilesystem => t!("The disk is read-only"),
        K::FileTooLarge => t!("The file is too large for this file system"),
        K::InvalidFilename => t!("The name isn't allowed on this file system"),
        K::DirectoryNotEmpty => t!("The folder isn't empty"),
        K::IsADirectory => t!("It is a folder, not a file"),
        K::NotADirectory => t!("It is a file, not a folder"),
        K::UnexpectedEof => t!("The file ends too early; it may be incomplete"),
        K::InvalidData => t!("The data is invalid"),
        K::OutOfMemory => t!("Out of memory"),
        K::ResourceBusy | K::ExecutableFileBusy => t!("The file is in use"),
        K::TimedOut => t!("The operation timed out"),
        K::CrossesDevices => t!("It can't be moved to another drive"),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use baler_core::error::ErrorKind;

    use super::*;

    /// One error of each kind; exhaustive, so a new kind needs a sample (and so a check
    /// of its template below).
    fn sample(kind: ErrorKind) -> Error {
        match kind {
            ErrorKind::Io => Error::Io(io::ErrorKind::PermissionDenied.into()),
            ErrorKind::UnsafePath => Error::UnsafePath {
                path: "../x".into(),
                reason: UnsafeReason::ParentDir.as_str(),
            },
            ErrorKind::UnsafeLink => Error::UnsafeLink {
                path: "a".into(),
                target: "/etc".into(),
                reason: UnsafeReason::AbsoluteTarget.as_str(),
            },
            ErrorKind::Unsupported => Error::Unsupported("reading x".into()),
            ErrorKind::Corrupt => Error::corrupt("zip", "bad"),
            ErrorKind::Exists => Error::Exists(PathBuf::from("out")),
            ErrorKind::TooLarge => Error::TooLarge { limit: 1 << 20 },
            ErrorKind::UnknownFormat => Error::UnknownFormat,
            ErrorKind::Invalid => Error::Invalid("free text".into()),
            ErrorKind::Cancelled => Error::Cancelled,
            ErrorKind::PasswordRequired => Error::password_required("x.7z"),
            ErrorKind::WrongPassword => Error::wrong_password_or_corrupt("x.7z"),
            ErrorKind::ReadOnly => Error::ReadOnly(ReadOnly::Rar),
            ErrorKind::NoSfxStub => Error::NoSfxStub {
                stub: "baler-sfx".into(),
                near: Some(PathBuf::from("/bin/baler")),
            },
        }
    }

    #[test]
    fn every_kind_is_translated() {
        for kind in ErrorKind::ALL {
            let e = sample(kind);
            assert_eq!(e.kind(), kind);
            crate::i18n::set_test_language("en");
            let english = message(&e);
            assert_ne!(english, "");
            for (lang, _) in crate::i18n::LANGUAGES {
                crate::i18n::set_test_language(lang);
                let text = message(&e);
                // Free text has no template; everything else must read differently.
                if kind == ErrorKind::Invalid {
                    assert_eq!(text, english);
                } else {
                    assert_ne!(text, english, "{lang}: {kind:?} is not translated");
                }
            }
        }
        crate::i18n::set_test_language("en");
    }

    #[test]
    fn reasons_and_io_kinds_are_translated() {
        let reasons = [
            ReadOnly::Split,
            ReadOnly::Rar,
            ReadOnly::Format("ARJ".into()),
        ];
        let kinds = [
            io::ErrorKind::NotFound,
            io::ErrorKind::StorageFull,
            io::ErrorKind::ReadOnlyFilesystem,
            io::ErrorKind::UnexpectedEof,
        ];
        for lang in crate::i18n::LANGUAGES.iter().map(|(l, _)| *l) {
            for r in UnsafeReason::ALL {
                crate::i18n::set_test_language("en");
                let english = unsafe_reason(r.as_str());
                crate::i18n::set_test_language(lang);
                assert_ne!(unsafe_reason(r.as_str()), english, "{lang}: {r:?}");
            }
            for r in &reasons {
                crate::i18n::set_test_language("en");
                let english = read_only(r);
                crate::i18n::set_test_language(lang);
                assert_ne!(read_only(r), english, "{lang}: {r:?}");
            }
            for k in kinds {
                crate::i18n::set_test_language("en");
                let english = io_message(&k.into());
                crate::i18n::set_test_language(lang);
                assert_ne!(io_message(&k.into()), english, "{lang}: {k:?}");
            }
        }
        crate::i18n::set_test_language("en");
        // Unknown reasons and custom I/O messages stay as written.
        assert_eq!(
            unsafe_reason("rejected by the rar reader"),
            "rejected by the rar reader"
        );
        assert_eq!(
            io_message(&io::Error::other("tar: short read")),
            "tar: short read"
        );
        // Errors that travelled through an `io::Error` are unwrapped.
        let wrapped: io::Error = Error::Cancelled.into();
        assert_eq!(message(&Error::Io(wrapped)), "Cancelled");
    }
}
