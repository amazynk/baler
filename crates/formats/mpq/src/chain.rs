//! Finding a patch archive's base chain beside it on disk.
//!
//! `StormLib` itself takes the chain from its caller (`SFileOpenPatchArchive`, oldest
//! first); the games build it from file names in the data directory. The names recognised
//! here are the ones their patch chains use (`StormLib`'s test suite opens real chains named
//! this way):
//!
//! * `<game>-update-[<tag>-]<build>.MPQ` (`wow-update-base-15050.MPQ`,
//!   `wow-update-enGB-16965.MPQ`, `wow-update-oldworld-13286.MPQ`,
//!   `s2-update-base-32283.MPQ`): applied in build order; early World of Warcraft updates
//!   without a tag (`wow-update-13164.MPQ`) count as `base`. The original is `base.MPQ` or
//!   `base-*.MPQ` for `base`, `locale-<tag>.MPQ` for a locale and `<tag>.MPQ` otherwise
//!   (`OldWorld.MPQ`); when no such file exists, any other archive that the patches fit.
//! * `patch.MPQ`, `patch-2.MPQ`, `patch-3.MPQ` …, and per locale `patch-enUS.MPQ`,
//!   `patch-enUS-2.MPQ` … (`patch-1` counts as `patch`): applied in that order, over
//!   `locale-<locale>.MPQ` for a locale and otherwise any other archive the patches fit.
//! * `<game>-<from>-<to>-<platform>[-…].MPQ` (Hearthstone's `hs-5314-5435-Win-final.MPQ`):
//!   each step starts at the build the one before it ends at, the first at build 0, over
//!   `base-<platform>.MPQ`.
//!
//! Names are compared without regard to case. Only regular files in the same directory are
//! considered, and only those that open as MPQ archives; an original must hold no patch
//! files. Two files for one place in the chain, a gap in a step chain, or more than one
//! original that fits make the chain ambiguous, and nothing is used. A chain is used only if
//! the patch files it can be checked with (a few of every patch archive in it, the smallest
//! first) apply with the MD5s before and after patching matching.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use baler_core::io::{Blob, BlobReader};
use baler_format_legacy::MemberIndex;

use crate::{MAX_CHAIN, Mpq, PATCH_FILE, open, open_one};

/// Directory entries looked at, at most.
const MAX_DIR_ENTRIES: usize = 20_000;
/// Originals tried when none is named by the chain's naming.
const MAX_ORIGINALS: usize = 64;
/// Patch files of each patch archive checked against the chain below it.
const SAMPLE: usize = 8;

/// The outcome of looking for a base chain.
pub(crate) enum Found {
    /// The chain (oldest first), and the archive opened over it.
    Chain(Vec<PathBuf>, Box<MemberIndex<Mpq>>),
    /// The name follows no known chain naming, or nothing beside it fits it.
    Nothing,
    /// Candidates were found but not used: what they were and why.
    Unresolved { found: Vec<PathBuf>, why: String },
}

/// The file names of `paths`, comma separated.
pub(crate) fn names(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| shown(p))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The file name of `path`, for messages.
fn shown(path: &Path) -> &str {
    file_name(path).unwrap_or("?")
}

fn file_name(p: &Path) -> Option<&str> {
    p.file_name()?.to_str()
}

/// Locale tags of Blizzard's data directories.
const LOCALES: [&str; 16] = [
    "enus", "engb", "encn", "entw", "dede", "eses", "esmx", "frfr", "itit", "kokr", "plpl", "ptbr",
    "ptpt", "ruru", "zhcn", "zhtw",
];

/// What a file name says about its place in a patch chain.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Role {
    /// A numbered patch: its chain, its place in it and the original's name.
    Numbered {
        family: String,
        order: u64,
        original: Original,
    },
    /// A step from build `from` to build `to`.
    Step {
        family: String,
        from: u64,
        to: u64,
        platform: String,
    },
    Other,
}

/// How a chain's original is named.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Original {
    /// `base.MPQ` or `base-*.MPQ`.
    Base,
    /// Exactly this (lower-case) name.
    Named(String),
    /// No naming: any archive the patches fit.
    Any,
}

fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn word(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn classify(name: &str) -> Role {
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".mpq") else {
        return Role::Other;
    };
    let parts: Vec<&str> = stem.split('-').collect();
    let locale = |s: &str| LOCALES.contains(&s);
    // <game>-update-[<tag>-]<build>
    if parts.len() >= 3
        && parts[1] == "update"
        && word(parts[0])
        && let Some(order) = number(parts[parts.len() - 1])
        && parts[2..parts.len() - 1].iter().all(|p| word(p))
    {
        let tag = match parts[2..parts.len() - 1].join("-") {
            t if t.is_empty() => "base".to_owned(),
            t => t,
        };
        let original = if tag == "base" {
            Original::Base
        } else if locale(&tag) {
            Original::Named(format!("locale-{tag}.mpq"))
        } else {
            Original::Named(format!("{tag}.mpq"))
        };
        return Role::Numbered {
            family: format!("{}-update-{tag}", parts[0]),
            order,
            original,
        };
    }
    // patch[-<locale>][-<n>]
    if parts[0] == "patch" {
        let (loc, order) = match parts[1..] {
            [] => (None, Some(1)),
            [n] if number(n).is_some() => (None, number(n)),
            [l] if locale(l) => (Some(l), Some(1)),
            [l, n] if locale(l) => (Some(l), number(n)),
            _ => (None, None),
        };
        if let Some(order) = order.filter(|&n| n > 0) {
            return Role::Numbered {
                family: loc.map_or_else(|| "patch".to_owned(), |l| format!("patch-{l}")),
                order,
                original: loc.map_or(Original::Any, |l| {
                    Original::Named(format!("locale-{l}.mpq"))
                }),
            };
        }
        return Role::Other;
    }
    // <game>-<from>-<to>-<platform>[-...]
    if parts.len() >= 4
        && word(parts[0])
        && let (Some(from), Some(to)) = (number(parts[1]), number(parts[2]))
        && from < to
        && parts[3..].iter().all(|p| word(p) && number(p).is_none())
    {
        return Role::Step {
            family: format!("{}-{}", parts[0], parts[3..].join("-")),
            from,
            to,
            platform: parts[3].to_owned(),
        };
    }
    Role::Other
}

/// Whether the lower-case `name` is the chain's original by name.
fn is_named_original(role: &Role, name: &str) -> bool {
    match role {
        Role::Numbered {
            original: Original::Base,
            ..
        } => name
            .strip_suffix(".mpq")
            .is_some_and(|stem| stem == "base" || stem.starts_with("base-")),
        Role::Numbered {
            original: Original::Named(n),
            ..
        } => name == n,
        Role::Step { platform, .. } => name == format!("base-{platform}.mpq"),
        _ => false,
    }
}

/// Looks for the base chain of the patch archive at `path`, read through `newest`.
pub(crate) fn discover(path: &Path, newest: &BlobReader) -> Found {
    let Some(own) = file_name(path) else {
        return Found::Nothing;
    };
    let role = classify(own);
    if role == Role::Other {
        return Found::Nothing;
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Found::Nothing;
    };
    // Regular files beside it (not links, which may lead elsewhere), with their roles.
    let mut files: Vec<(PathBuf, String, Role)> = Vec::new();
    for (n, entry) in entries.enumerate() {
        if n >= MAX_DIR_ENTRIES {
            return Found::Unresolved {
                found: Vec::new(),
                why: format!("more than {MAX_DIR_ENTRIES} files in its directory"),
            };
        }
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name == own {
            continue;
        }
        let r = classify(&name);
        files.push((dir.join(&name), name.to_ascii_lowercase(), r));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let links = match links(&role, &files) {
        Ok(links) => links,
        Err((found, why)) => return Found::Unresolved { found, why },
    };
    if links.len() >= MAX_CHAIN {
        return Found::Unresolved {
            found: links,
            why: format!("more than {MAX_CHAIN} patch archives"),
        };
    }
    // Originals: those named for the chain, else every other archive.
    let named: Vec<&PathBuf> = files
        .iter()
        .filter(|(_, lower, r)| *r == Role::Other && is_named_original(&role, lower))
        .map(|(p, ..)| p)
        .collect();
    let originals: Vec<&PathBuf> = if named.is_empty() {
        files
            .iter()
            .filter(|(p, _, r)| *r == Role::Other && looks_like_mpq(p))
            .map(|(p, ..)| p)
            .collect()
    } else {
        named
    };
    if originals.is_empty() {
        return if links.is_empty() {
            Found::Nothing
        } else {
            Found::Unresolved {
                found: links,
                why: "no original archive for the chain".into(),
            }
        };
    }
    if originals.len() > MAX_ORIGINALS {
        return Found::Unresolved {
            found: links,
            why: format!("more than {MAX_ORIGINALS} archives could be the original"),
        };
    }
    verify(&originals, &links, newest)
}

/// The patch archives between the original and the newest, oldest first, by name.
fn links(
    role: &Role,
    files: &[(PathBuf, String, Role)],
) -> std::result::Result<Vec<PathBuf>, (Vec<PathBuf>, String)> {
    match role {
        Role::Numbered { family, order, .. } => {
            let mut chain: Vec<(u64, &PathBuf)> = files
                .iter()
                .filter_map(|(p, _, r)| match r {
                    Role::Numbered {
                        family: f,
                        order: o,
                        ..
                    } if f == family && o <= order => Some((*o, p)),
                    _ => None,
                })
                .collect();
            chain.sort_by_key(|&(o, p)| (o, p.clone()));
            let all: Vec<PathBuf> = chain.iter().map(|(_, p)| (*p).clone()).collect();
            if let Some(w) = chain.windows(2).find(|w| w[0].0 == w[1].0) {
                return Err((
                    all,
                    format!(
                        "{} and {} are the same patch level",
                        shown(w[0].1),
                        shown(w[1].1)
                    ),
                ));
            }
            if let Some((_, p)) = chain.iter().find(|(o, _)| o == order) {
                return Err((all, format!("{} is the same patch level", shown(p))));
            }
            Ok(all)
        }
        Role::Step { family, from, .. } => {
            let steps: Vec<(u64, u64, &PathBuf)> = files
                .iter()
                .filter_map(|(p, _, r)| match r {
                    Role::Step {
                        family: f,
                        from,
                        to,
                        ..
                    } if f == family => Some((*from, *to, p)),
                    _ => None,
                })
                .collect();
            let mut chain = Vec::new();
            let mut at = *from;
            while at != 0 {
                let into: Vec<&(u64, u64, &PathBuf)> =
                    steps.iter().filter(|(_, to, _)| *to == at).collect();
                match into[..] {
                    [&(f, _, p)] if chain.len() < MAX_CHAIN => {
                        chain.push(p.clone());
                        at = f;
                    }
                    [] => {
                        chain.reverse();
                        return Err((chain, format!("no patch archive leads to build {at}")));
                    }
                    _ => {
                        let found = into.iter().map(|(.., p)| (*p).clone()).collect();
                        return Err((
                            found,
                            format!("more than one patch archive leads to build {at}"),
                        ));
                    }
                }
            }
            chain.reverse();
            Ok(chain)
        }
        Role::Other => Ok(Vec::new()),
    }
}

fn looks_like_mpq(path: &Path) -> bool {
    let mut head = [0u8; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && crate::sniff(&head)
}

fn reader(path: &Path) -> Option<BlobReader> {
    Some(Blob::from_file(fs::File::open(path).ok()?).ok()?.reader())
}

/// Whether a sample of the archive's patch files apply over the chain below it, MD5s
/// checked; `None` if it has no named patch files to check.
fn fits(index: &MemberIndex<Mpq>) -> Option<bool> {
    let mut patches: Vec<_> = index
        .members
        .iter()
        .filter(|m| m.meta.flags & PATCH_FILE != 0 && m.meta.key.is_some())
        .collect();
    if patches.is_empty() {
        return None;
    }
    patches.sort_by_key(|m| m.size);
    let mpq = &index.container;
    Some(
        patches
            .iter()
            .take(SAMPLE)
            .all(|m| mpq.patched(&mpq.src, m).is_ok()),
    )
}

/// Opens the chain over each original, keeping those every patch archive fits.
fn verify(originals: &[&PathBuf], links: &[PathBuf], newest: &BlobReader) -> Found {
    let mut found: Vec<PathBuf> = links.to_vec();
    found.extend(originals.iter().map(|p| (*p).clone()));
    let unresolved = |why: String| Found::Unresolved {
        found: found.clone(),
        why,
    };
    // Patch archives that do not open break every chain.
    for link in links {
        if reader(link).and_then(|r| open(r).ok()).is_none() {
            return unresolved(format!("{} is not a readable MPQ archive", shown(link)));
        }
    }
    let mut alive: Vec<(&PathBuf, Box<MemberIndex<Mpq>>)> = originals
        .iter()
        .filter_map(|&p| {
            let index = open(reader(p)?).ok()?;
            (!crate::has_patches(&index)).then(|| (p, Box::new(index)))
        })
        .collect();
    let steps = links
        .iter()
        .map(|p| (reader(p).expect("opened above"), false))
        .chain([(newest.clone(), true)]);
    for (step, last) in steps {
        alive = alive
            .into_iter()
            .filter_map(|(p, base)| {
                let index = open_one(step.clone(), Some(base)).ok()?;
                // A patch archive of new files only has nothing to check; the newest must.
                let fits = fits(&index).unwrap_or(!last);
                fits.then(|| (p, Box::new(index)))
            })
            .collect();
        if alive.is_empty() {
            return unresolved(
                "its patches fit none of the archives that could be the original".into(),
            );
        }
    }
    match alive.len() {
        1 => {
            let (original, index) = alive.pop().expect("one");
            let mut chain = vec![original.clone()];
            chain.extend_from_slice(links);
            Found::Chain(chain, index)
        }
        _ => unresolved(format!(
            "its patches fit more than one original: {}",
            names(&alive.iter().map(|(p, _)| (*p).clone()).collect::<Vec<_>>())
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbered(family: &str, order: u64, original: Original) -> Role {
        Role::Numbered {
            family: family.into(),
            order,
            original,
        }
    }

    #[test]
    fn names_follow_the_games() {
        assert_eq!(
            classify("wow-update-base-15050.MPQ"),
            numbered("wow-update-base", 15050, Original::Base)
        );
        // Early Cataclysm updates have no tag and belong to the same chain.
        assert_eq!(
            classify("wow-update-13164.MPQ"),
            numbered("wow-update-base", 13164, Original::Base)
        );
        assert_eq!(
            classify("wow-update-enGB-16965.MPQ"),
            numbered(
                "wow-update-engb",
                16965,
                Original::Named("locale-engb.mpq".into())
            )
        );
        assert_eq!(
            classify("wow-update-oldworld-13286.MPQ"),
            numbered(
                "wow-update-oldworld",
                13286,
                Original::Named("oldworld.mpq".into())
            )
        );
        assert_eq!(
            classify("s2-update-base-32283.mpq"),
            numbered("s2-update-base", 32283, Original::Base)
        );
        assert_eq!(classify("patch.MPQ"), numbered("patch", 1, Original::Any));
        assert_eq!(classify("patch-1.mpq"), numbered("patch", 1, Original::Any));
        assert_eq!(classify("patch-3.MPQ"), numbered("patch", 3, Original::Any));
        assert_eq!(
            classify("patch-enUS-2.MPQ"),
            numbered("patch-enus", 2, Original::Named("locale-enus.mpq".into()))
        );
        assert_eq!(
            classify("patch-enUS.MPQ"),
            numbered("patch-enus", 1, Original::Named("locale-enus.mpq".into()))
        );
        assert_eq!(
            classify("hs-5314-5435-Win-final.MPQ"),
            Role::Step {
                family: "hs-win-final".into(),
                from: 5314,
                to: 5435,
                platform: "win".into()
            }
        );
        for other in [
            "patch-base.mpq",
            "patch-0.mpq",
            "base-Win.MPQ",
            "locale-enUS.MPQ",
            "world.MPQ",
            "wow-update-base-13164.zip",
            "hs-5435-5314-Win-final.MPQ",
            "patch-enUS-2-3.MPQ",
        ] {
            assert_eq!(classify(other), Role::Other, "{other}");
        }
        let base = classify("wow-update-base-15050.MPQ");
        assert!(is_named_original(&base, "base-win.mpq"));
        assert!(is_named_original(&base, "base.mpq"));
        assert!(!is_named_original(&base, "world.mpq"));
        let hs = classify("hs-0-3604-Win-final.MPQ");
        assert!(is_named_original(&hs, "base-win.mpq"));
        assert!(!is_named_original(&hs, "base-mac.mpq"));
    }

    fn files(names: &[&str]) -> Vec<(PathBuf, String, Role)> {
        names
            .iter()
            .map(|n| (PathBuf::from(n), n.to_ascii_lowercase(), classify(n)))
            .collect()
    }

    #[test]
    fn links_in_order_and_conflicts() {
        let dir = files(&[
            "wow-update-base-14007.MPQ",
            "wow-update-13164.MPQ",
            "wow-update-base-13914.MPQ",
            "wow-update-base-15050.MPQ",
            "wow-update-enGB-13914.MPQ",
            "world.MPQ",
        ]);
        let got = links(&classify("wow-update-base-14333.MPQ"), &dir).unwrap();
        assert_eq!(
            names(&got),
            "wow-update-13164.MPQ, wow-update-base-13914.MPQ, wow-update-base-14007.MPQ"
        );
        // Two files for one level.
        let dir = files(&["wow-update-13164.MPQ", "wow-update-base-13164.MPQ"]);
        assert!(links(&classify("wow-update-base-14333.MPQ"), &dir).is_err());
        let dir = files(&["patch.MPQ", "patch-1.MPQ"]);
        assert!(links(&classify("patch-2.MPQ"), &dir).is_err());
        // Hearthstone steps follow their builds; a gap or a fork is refused.
        let dir = files(&[
            "hs-0-3604-Win-final.MPQ",
            "hs-0-5314-Win-final.MPQ",
            "hs-5314-5435-Win-final.MPQ",
            "hs-5314-5435-Mac-final.MPQ",
        ]);
        let got = links(&classify("hs-5435-5506-Win-final.MPQ"), &dir).unwrap();
        assert_eq!(
            names(&got),
            "hs-0-5314-Win-final.MPQ, hs-5314-5435-Win-final.MPQ"
        );
        assert!(links(&classify("hs-6000-6024-Win-final.MPQ"), &dir).is_err());
        let dir = files(&["hs-0-5314-Win-final.MPQ", "hs-3604-5314-Win-final.MPQ"]);
        assert!(links(&classify("hs-5314-5435-Win-final.MPQ"), &dir).is_err());
    }
}
