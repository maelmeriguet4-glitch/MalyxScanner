//! Peak memory of the current process.

/// Bytes used at the worst moment.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Peak {
    /// Memory the system cannot take back: this is the real cost.
    pub(crate) private: u64,
    /// What task managers display. It also counts pages of the scanned file,
    /// which the system can drop at any time.
    pub(crate) displayed: u64,
}

pub(crate) use platform::Meter;

#[cfg(target_os = "linux")]
mod platform {
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::Peak;

    /// Linux keeps the peak of the displayed memory but not of the private
    /// memory, which is therefore sampled.
    pub(crate) struct Meter(Arc<AtomicU64>);

    impl Meter {
        pub(crate) fn start() -> Self {
            let highest = Arc::new(AtomicU64::new(0));
            let shared = Arc::clone(&highest);
            thread::spawn(move || {
                loop {
                    shared.fetch_max(status("RssAnon:").unwrap_or(0), Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(2));
                }
            });
            Self(highest)
        }

        pub(crate) fn peak(&self) -> Option<Peak> {
            Some(Peak {
                private: self.0.load(Ordering::Relaxed).max(status("RssAnon:")?),
                displayed: status("VmHWM:")?,
            })
        }
    }

    fn status(field: &str) -> Option<u64> {
        let text = fs::read_to_string("/proc/self/status").ok()?;
        let line = text.lines().find(|line| line.starts_with(field))?;
        let kilobytes: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kilobytes * 1024)
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::Peak;

    /// Windows keeps both peaks itself.
    pub(crate) struct Meter;

    impl Meter {
        pub(crate) fn start() -> Self {
            Self
        }

        #[allow(unsafe_code)]
        pub(crate) fn peak(&self) -> Option<Peak> {
            let mut counters = PROCESS_MEMORY_COUNTERS::default();
            let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).ok()?;
            // SAFETY: the pointer and the size describe the same local variable.
            let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size) };
            (ok != 0).then_some(Peak {
                private: counters.PeakPagefileUsage as u64,
                displayed: counters.PeakWorkingSetSize as u64,
            })
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::Peak;

    pub(crate) struct Meter;

    impl Meter {
        pub(crate) fn start() -> Self {
            Self
        }

        pub(crate) fn peak(&self) -> Option<Peak> {
            None
        }
    }
}
