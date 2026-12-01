use std::{fmt::Display, io, path::PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("refusing unsafe path `{path}`: {reason}")]
    UnsafePath { path: String, reason: &'static str },
    #[error("refusing unsafe link `{path}` -> `{target}`: {reason}")]
    UnsafeLink {
        path: String,
        target: String,
        reason: &'static str,
    },
    #[error("{0} is not supported yet")]
    Unsupported(String),
    #[error("corrupt {format} data: {detail}")]
    Corrupt {
        format: &'static str,
        detail: String,
    },
    /// The front end says how to replace or keep it (CLI flags differ per command).
    #[error("`{}` already exists", .0.display())]
    Exists(PathBuf),
    #[error("output would exceed the {limit} byte limit")]
    TooLarge { limit: u64 },
    #[error("unrecognised archive format")]
    UnknownFormat,
    #[error("{0}")]
    Invalid(String),
    #[error("cancelled")]
    Cancelled,
    /// Encrypted data and no password to decrypt it with. `what` names it, e.g.
    /// "this 7z archive" or "`docs/a.txt`".
    #[error("{what} is encrypted; a password is needed")]
    PasswordRequired { what: String },
    /// The password does not decrypt the data. Some formats cannot tell a wrong password
    /// from damaged data (`or_corrupt`).
    #[error("wrong password for {what}{}", if *.or_corrupt { " (or the data is corrupt)" } else { "" })]
    WrongPassword { what: String, or_corrupt: bool },
    /// The archive can be read but not rewritten in place.
    #[error("{0}")]
    ReadOnly(ReadOnly),
    /// `baler c --sfx` found no extractor stub: `stub` is the path given, or the file name
    /// looked for next to the executable `near`.
    #[error("no self-extractor stub {}", match .near {
        Some(near) => format!("`{stub}` next to `{}`; give one with --sfx-stub", near.display()),
        None => format!("at `{stub}`"),
    })]
    NoSfxStub { stub: String, near: Option<PathBuf> },
}

/// Why an archive cannot be edited in place ([`Error::ReadOnly`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOnly {
    /// A split set (`.001`, `.z01` ...).
    Split,
    /// RAR: there is no RAR writer (RAR's licence forbids creating them).
    Rar,
    /// A format baler reads but cannot write, by name.
    Format(String),
}

impl std::fmt::Display for ReadOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Split => f.write_str(
                "editing split archives (volumes; convert to a single file first) is not \
                 supported yet",
            ),
            Self::Rar => f.write_str(
                "editing RAR archives is not supported (RAR archives cannot be created); \
                 convert it to another format first",
            ),
            Self::Format(name) => write!(f, "editing {name} archives is not supported yet"),
        }
    }
}

/// A stable, machine-readable name for each [`Error`] variant, so front ends can show
/// their own (translated) text for it; [`Error::kind`] gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Io,
    UnsafePath,
    UnsafeLink,
    Unsupported,
    Corrupt,
    Exists,
    TooLarge,
    UnknownFormat,
    Invalid,
    Cancelled,
    PasswordRequired,
    WrongPassword,
    ReadOnly,
    NoSfxStub,
}

impl ErrorKind {
    /// Every kind, for front ends that check they handle them all.
    pub const ALL: [Self; 14] = [
        Self::Io,
        Self::UnsafePath,
        Self::UnsafeLink,
        Self::Unsupported,
        Self::Corrupt,
        Self::Exists,
        Self::TooLarge,
        Self::UnknownFormat,
        Self::Invalid,
        Self::Cancelled,
        Self::PasswordRequired,
        Self::WrongPassword,
        Self::ReadOnly,
        Self::NoSfxStub,
    ];

    /// A short kebab-case code (`unsafe-path`, `wrong-password` ...) that never changes.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::UnsafePath => "unsafe-path",
            Self::UnsafeLink => "unsafe-link",
            Self::Unsupported => "unsupported",
            Self::Corrupt => "corrupt",
            Self::Exists => "exists",
            Self::TooLarge => "too-large",
            Self::UnknownFormat => "unknown-format",
            Self::Invalid => "invalid",
            Self::Cancelled => "cancelled",
            Self::PasswordRequired => "password-required",
            Self::WrongPassword => "wrong-password",
            Self::ReadOnly => "read-only",
            Self::NoSfxStub => "no-sfx-stub",
        }
    }
}

/// Why a name or link target was refused ([`Error::UnsafePath`], [`Error::UnsafeLink`]).
/// The errors carry the English text ([`UnsafeReason::as_str`]); [`UnsafeReason::parse`]
/// turns it back into the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnsafeReason {
    DrivePrefix,
    UncOrDevice,
    ParentDir,
    Nul,
    Empty,
    NotRelative,
    NotSingleComponent,
    NotPlainName,
    AbsoluteTarget,
    TargetEscapes,
    TargetIsRoot,
}

impl UnsafeReason {
    pub const ALL: [Self; 11] = [
        Self::DrivePrefix,
        Self::UncOrDevice,
        Self::ParentDir,
        Self::Nul,
        Self::Empty,
        Self::NotRelative,
        Self::NotSingleComponent,
        Self::NotPlainName,
        Self::AbsoluteTarget,
        Self::TargetEscapes,
        Self::TargetIsRoot,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DrivePrefix => "Windows drive prefix",
            Self::UncOrDevice => "UNC or device path",
            Self::ParentDir => "contains `..`",
            Self::Nul => "contains NUL",
            Self::Empty => "empty path",
            Self::NotRelative => "not a relative path",
            Self::NotSingleComponent => "not a single component",
            Self::NotPlainName => "component is not a plain file name",
            Self::AbsoluteTarget => "absolute target",
            Self::TargetEscapes => "target escapes the extraction root",
            Self::TargetIsRoot => "target is the extraction root",
        }
    }

    /// The reason a refusal's text stands for; `None` for reasons given in other words
    /// (by a format crate).
    #[must_use]
    pub fn parse(reason: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == reason)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// The variant, as a stable machine-readable kind.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Io(_) => ErrorKind::Io,
            Self::UnsafePath { .. } => ErrorKind::UnsafePath,
            Self::UnsafeLink { .. } => ErrorKind::UnsafeLink,
            Self::Unsupported(_) => ErrorKind::Unsupported,
            Self::Corrupt { .. } => ErrorKind::Corrupt,
            Self::Exists(_) => ErrorKind::Exists,
            Self::TooLarge { .. } => ErrorKind::TooLarge,
            Self::UnknownFormat => ErrorKind::UnknownFormat,
            Self::Invalid(_) => ErrorKind::Invalid,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::PasswordRequired { .. } => ErrorKind::PasswordRequired,
            Self::WrongPassword { .. } => ErrorKind::WrongPassword,
            Self::ReadOnly(_) => ErrorKind::ReadOnly,
            Self::NoSfxStub { .. } => ErrorKind::NoSfxStub,
        }
    }

    /// For [`Error::UnsafePath`] and [`Error::UnsafeLink`]: the reason, when it is one of
    /// the core rules.
    #[must_use]
    pub fn unsafe_reason(&self) -> Option<UnsafeReason> {
        match self {
            Self::UnsafePath { reason, .. } | Self::UnsafeLink { reason, .. } => {
                UnsafeReason::parse(reason)
            }
            _ => None,
        }
    }

    pub fn corrupt(format: &'static str, detail: impl Display) -> Self {
        Self::Corrupt {
            format,
            detail: detail.to_string(),
        }
    }

    pub fn password_required(what: impl Display) -> Self {
        Self::PasswordRequired {
            what: what.to_string(),
        }
    }

    pub fn wrong_password(what: impl Display) -> Self {
        Self::WrongPassword {
            what: what.to_string(),
            or_corrupt: false,
        }
    }

    /// A check failed that a wrong password and damaged data both fail.
    pub fn wrong_password_or_corrupt(what: impl Display) -> Self {
        Self::WrongPassword {
            what: what.to_string(),
            or_corrupt: true,
        }
    }

    /// Whether this is [`Error::PasswordRequired`] or [`Error::WrongPassword`], also when it
    /// travelled inside an `io::Error`.
    #[must_use]
    pub fn is_password(&self) -> bool {
        match self {
            Self::PasswordRequired { .. } | Self::WrongPassword { .. } => true,
            Self::Io(e) => e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<Self>())
                .is_some_and(Self::is_password),
            _ => false,
        }
    }

    /// Whether this refuses an entry's name or link target ([`Error::UnsafePath`],
    /// [`Error::UnsafeLink`]): that entry can be skipped and the rest still read.
    #[must_use]
    pub fn is_unsafe_name(&self) -> bool {
        matches!(self, Self::UnsafePath { .. } | Self::UnsafeLink { .. })
    }

    pub(crate) fn unsafe_path(path: &str, reason: UnsafeReason) -> Self {
        Self::UnsafePath {
            path: path.to_owned(),
            reason: reason.as_str(),
        }
    }
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Io(e) => e,
            other => io::Error::other(other),
        }
    }
}

/// Recovers a baler error that travelled through an `io::Error` (e.g. out of a `Read` impl).
#[must_use]
pub fn from_io(err: io::Error) -> Error {
    let Some(inner) = err.get_ref() else {
        return Error::Io(err);
    };
    if !inner.is::<Error>() {
        return Error::Io(err);
    }
    match err.into_inner().expect("checked above").downcast::<Error>() {
        Ok(inner) => *inner,
        Err(other) => Error::Io(io::Error::other(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_reasons_round_trip() {
        let codes: std::collections::HashSet<_> = ErrorKind::ALL.iter().map(|k| k.code()).collect();
        assert_eq!(codes.len(), ErrorKind::ALL.len());
        for r in UnsafeReason::ALL {
            assert_eq!(UnsafeReason::parse(r.as_str()), Some(r));
        }
        assert_eq!(UnsafeReason::parse("rejected by the rar reader"), None);
        assert_eq!(Error::Cancelled.kind(), ErrorKind::Cancelled);
        let e = Error::unsafe_path("../x", UnsafeReason::ParentDir);
        assert_eq!(e.unsafe_reason(), Some(UnsafeReason::ParentDir));
        assert_eq!(e.to_string(), "refusing unsafe path `../x`: contains `..`");
        assert_eq!(
            Error::NoSfxStub {
                stub: "s".into(),
                near: None
            }
            .to_string(),
            "no self-extractor stub at `s`"
        );
        assert_eq!(
            Error::ReadOnly(ReadOnly::Format("ARJ".into())).to_string(),
            "editing ARJ archives is not supported yet"
        );
    }
}
