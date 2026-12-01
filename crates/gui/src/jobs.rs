//! Long-running jobs: a cancel flag, and progress turned into the meters' label, bar,
//! speed, time left, elapsed time and sparkline (the numbers come from `meter.rs`).

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use baler_gui_ui::{Browse, Job, MainWindow};
use slint::ComponentHandle;

use crate::{
    backend::{JobContext, Progress},
    format,
    meter::{self, Meter},
    t,
};

/// How often the meters update: often enough for a smooth bar, while the speed and time
/// left (smoothed over seconds) stay calm.
pub const TICK: Duration = Duration::from_millis(250);

/// The job a window is running.
pub struct Running {
    pub cancel: Arc<AtomicBool>,
    pub started: Instant,
    pub label: String,
    /// Samples the progress into the status bar; stops when dropped.
    _timer: slint::Timer,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("label", &self.label)
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

impl Running {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// Starts tracking a job; progress shows up in `window`'s status bar (and the create
/// screen). The job reports from its thread; a timer on the UI thread samples it, so a
/// stall shows even while nothing is reported.
#[must_use]
pub fn start(label: &str, window: &MainWindow) -> (Running, JobContext) {
    let cancel = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let latest = Arc::new(Mutex::new(Progress::default()));
    let ctx = {
        let latest = Arc::clone(&latest);
        JobContext::new(Arc::clone(&cancel), move |p: &Progress| {
            let mut l = latest.lock().expect("progress lock");
            l.done = p.done;
            l.total = p.total;
            l.written = p.written;
            if l.item != p.item {
                p.item.clone_into(&mut l.item);
            }
        })
    };
    let timer = slint::Timer::default();
    {
        let weak = window.as_weak();
        let owned = label.to_owned();
        let mut meter = Meter::new();
        timer.start(slint::TimerMode::Repeated, TICK, move || {
            let Some(w) = weak.upgrade() else { return };
            let p = latest.lock().expect("progress lock").clone();
            meter.set_written(p.written);
            meter.update(started.elapsed(), p.done, p.total);
            if w.global::<Browse>().get_job().active {
                w.global::<Browse>()
                    .set_job(job_row(&owned, &meter, &p.item));
            }
        });
    }
    window
        .global::<Browse>()
        .set_job(job_row(label, &Meter::new(), ""));
    (
        Running {
            cancel,
            started,
            label: label.to_owned(),
            _timer: timer,
        },
        ctx,
    )
}

/// Clears the status bar's job.
pub fn finish(window: &MainWindow) {
    window.global::<Browse>().set_job(Job::default());
}

/// What the meters show for a job `label` measured by `meter`, working on `item` (a path
/// inside the archive or on disk, or empty).
#[must_use]
pub fn job_row(label: &str, meter: &Meter, item: &str) -> Job {
    let fraction = meter.fraction();
    let percent = fraction.map_or_default(format::percent);
    let eta = if meter.stalled() {
        t!("Stalled")
    } else {
        meter.eta().map_or_default(format::time_left)
    };
    let amount = match (meter.done(), meter.total()) {
        (0, 0) => String::new(),
        (done, 0) => format::size(done),
        (done, total) => t!("{0} of {1}", format::size(done), format::size(total)),
    };
    let rate = meter.speed().map_or_default(format::rate);
    let peak = if meter.peak() > 0.0 {
        format::rate(meter.peak())
    } else {
        String::new()
    };
    let output = if meter.written() == 0 {
        String::new()
    } else {
        let written = t!("{} written", format::size(meter.written()));
        match meter.ratio() {
            Some(r) if r < 0.995 => {
                let smaller = t!("{}% smaller", format!("{:.0}", (1.0 - r) * 100.0));
                format!("{written} · {smaller}")
            }
            _ => written,
        }
    };
    let (item_dir, item_name) = split_item(item);
    let (spark_line, spark_area) = meter::sparkline(&meter.history());
    let status = match (fraction.is_some(), eta.is_empty()) {
        (false, _) => amount.clone(),
        (true, true) => percent.clone(),
        (true, false) => t!("{0}, {1}", percent, eta),
    };
    Job {
        active: true,
        label: label.into(),
        progress: fraction.unwrap_or(0.0) as f32,
        indeterminate: fraction.is_none(),
        percent: percent.into(),
        rate: rate.into(),
        peak: peak.into(),
        eta: eta.into(),
        stalled: meter.stalled(),
        elapsed: format::clock(meter.elapsed()).into(),
        amount: amount.into(),
        output: output.into(),
        item_name: item_name.into(),
        item_dir: item_dir.into(),
        spark_line: spark_line.into(),
        spark_area: spark_area.into(),
        status: status.into(),
    }
}

/// `assets/img/banner.png` -> (`assets/img`, `banner.png`); either separator.
fn split_item(item: &str) -> (&str, &str) {
    let item = item.trim_end_matches(['/', '\\']);
    match item.rfind(['/', '\\']) {
        Some(i) => (&item[..i], &item[i + 1..]),
        None => ("", item),
    }
}

/// A meter `secs` into a job that has done `done` of `total` bytes (0: unknown) at an
/// uneven pace, like files of mixed sizes, for screenshots. `stall` adds that many seconds
/// without progress at the end.
#[must_use]
pub fn sample_meter(done: u64, total: u64, secs: f64, stall: f64) -> Meter {
    let tick = TICK.as_secs_f64();
    let steps = (secs / tick).round().max(1.0) as usize;
    let pace: Vec<f64> = (1..=steps)
        .map(|i| {
            let t = i as f64 * tick;
            let wave = 1.0 + 0.2 * (t * 0.8).sin() + 0.08 * (t * 2.3).cos();
            // A slower stretch a few seconds ago (many small files).
            let dip = if (secs - t - 5.0).abs() < 1.0 {
                0.45
            } else {
                1.0
            };
            wave * dip
        })
        .collect();
    let sum: f64 = pace.iter().sum();
    let mut meter = Meter::new();
    let mut at = 0.0;
    for (i, p) in pace.iter().enumerate() {
        at += p / sum * done as f64;
        let t = (i + 1) as f64 * tick;
        meter.update(Duration::from_secs_f64(t), at.round() as u64, total);
    }
    let mut t = steps as f64 * tick;
    while t < steps as f64 * tick + stall {
        t += tick;
        meter.update(Duration::from_secs_f64(t), done, total);
    }
    meter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows() {
        assert_eq!(
            split_item("assets/img/banner.png"),
            ("assets/img", "banner.png")
        );
        assert_eq!(split_item("C:\\x\\y.txt"), ("C:\\x", "y.txt"));
        assert_eq!(split_item("README.md"), ("", "README.md"));
        assert_eq!(split_item(""), ("", ""));

        let fresh = job_row("Testing", &Meter::new(), "");
        assert!(fresh.active && fresh.indeterminate);
        assert_eq!((fresh.rate.as_str(), fresh.eta.as_str()), ("", ""));

        let m = sample_meter(2 << 30, 3 << 30, 14.0, 0.0);
        let job = job_row("Extracting", &m, "photos/2019/IMG_0042.jpg");
        assert!(!job.indeterminate);
        assert_eq!(job.percent, "66%");
        assert!(job.amount.ends_with("of 3 GB"), "{}", job.amount);
        assert!(job.rate.ends_with("MB/s"), "{}", job.rate);
        assert!(job.eta.ends_with("left"), "{}", job.eta);
        assert_eq!(job.status, format!("66%, {}", job.eta));
        assert_eq!(job.item_name, "IMG_0042.jpg");
        assert!(job.spark_area.ends_with('Z'));
        assert_eq!(job.elapsed, "0:14");
        assert_eq!(job.output, "", "nothing written: extracting");

        let mut packing = sample_meter(1 << 30, 3 << 30, 14.0, 0.0);
        packing.set_written(384 << 20);
        let job = job_row("Compressing", &packing, "");
        assert_eq!(job.output, "384 MB written · 62% smaller");

        let unknown = job_row("Testing", &sample_meter(1 << 30, 0, 14.0, 0.0), "");
        assert!(unknown.indeterminate && unknown.percent.is_empty() && unknown.eta.is_empty());
        assert_eq!(unknown.status, unknown.amount);
        let stalled = job_row("Testing", &sample_meter(1 << 30, 3 << 30, 14.0, 3.0), "");
        assert!(stalled.stalled);
        assert_eq!(stalled.eta, "Stalled");
    }
}
