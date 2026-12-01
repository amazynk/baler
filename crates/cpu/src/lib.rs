//! Runtime CPU feature detection.
//!
//! This crate is the designated home for SIMD kernel dispatch: calling a
//! `#[target_feature]` function from generic code needs one `unsafe` call, and that call
//! will live here, behind a safe API, guarded by these checks. Today it only detects.

use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Features {
    pub sse42: bool,
    pub pclmulqdq: bool,
    pub avx2: bool,
    pub bmi2: bool,
    pub avx512bw: bool,
    pub avx512vbmi2: bool,
    pub neon: bool,
    pub crc: bool,
    pub sve: bool,
}

impl Features {
    /// Detected once, then cached.
    pub fn get() -> &'static Self {
        static CACHE: OnceLock<Features> = OnceLock::new();
        CACHE.get_or_init(detect)
    }

    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        [
            (self.sse42, "sse4.2"),
            (self.pclmulqdq, "pclmulqdq"),
            (self.avx2, "avx2"),
            (self.bmi2, "bmi2"),
            (self.avx512bw, "avx512bw"),
            (self.avx512vbmi2, "avx512vbmi2"),
            (self.neon, "neon"),
            (self.crc, "crc"),
            (self.sve, "sve"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }
}

#[cfg(target_arch = "x86_64")]
fn detect() -> Features {
    use std::arch::is_x86_feature_detected as has;
    Features {
        sse42: has!("sse4.2"),
        pclmulqdq: has!("pclmulqdq"),
        avx2: has!("avx2"),
        bmi2: has!("bmi2"),
        avx512bw: has!("avx512bw"),
        avx512vbmi2: has!("avx512vbmi2"),
        ..Features::default()
    }
}

#[cfg(target_arch = "aarch64")]
fn detect() -> Features {
    use std::arch::is_aarch64_feature_detected as has;
    Features {
        neon: has!("neon"),
        crc: has!("crc"),
        sve: has!("sve"),
        ..Features::default()
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn detect() -> Features {
    Features::default()
}

/// Physical cores, not counting SMT siblings: cache-heavy work such as match finding
/// slows down when two threads share a core. Falls back to the logical count.
#[must_use]
pub fn physical_cores() -> usize {
    static CACHE: OnceLock<usize> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let logical = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        smt_groups().unwrap_or(logical).clamp(1, logical)
    })
}

/// Distinct sibling groups from sysfs topology.
#[cfg(target_os = "linux")]
fn smt_groups() -> Option<usize> {
    let mut groups = std::collections::HashSet::new();
    for entry in std::fs::read_dir("/sys/devices/system/cpu").ok()?.flatten() {
        let name = entry.file_name();
        let name = name.to_str()?;
        if !name
            .strip_prefix("cpu")
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()) && !n.is_empty())
        {
            continue;
        }
        let topology = entry.path().join("topology");
        let siblings = std::fs::read_to_string(topology.join("core_cpus_list"))
            .or_else(|_| std::fs::read_to_string(topology.join("thread_siblings_list")))
            .ok()?;
        groups.insert(siblings.trim().to_owned());
    }
    (!groups.is_empty()).then_some(groups.len())
}

#[cfg(not(target_os = "linux"))]
fn smt_groups() -> Option<usize> {
    None
}
