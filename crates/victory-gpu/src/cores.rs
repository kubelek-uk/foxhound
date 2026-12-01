//! Which processors our own threads run on, where a processor has two kinds
//! of cores. `cpu_sets` and `keep_on_fast_cores` are fxceless/victory-fork's
//! (`framelog.rs`, commit 0b0074e0, GPL-3.0-or-later, as this).
//!
//! Three ways to find the fast cores, the first that gives an answer wins:
//!
//! 1. `VICTORY_FAST_CORES_LIST`: logical processors named by hand, as Task
//!    Manager numbers them (`0-7`, `0,2,4,6`, `0-3,8-11`).
//! 2. The efficiency class Windows gives each processor (Intel's P and E
//!    cores).
//! 3. The processors' level 3 caches (`VICTORY_FAST_CORES_CACHE=0`: not):
//!    where every processor has the same class but the caches' groups
//!    differ, the group with the largest cache and then the highest clock.
//!    AMD's processors with Zen 5 and Zen 5c cores (Ryzen AI 300) can show
//!    one class for both kinds; each kind has a cache of its own, so the
//!    threads a frame waits for stay on one kind and do not move between the
//!    two caches. Where all groups look alike (one cache, or two equal
//!    halves of a desktop processor) nothing is asked for, as before.

/// One processor set of group 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuSet {
    /// The id `SetThreadSelectedCpuSets` takes.
    id: u32,
    /// Efficiency class (higher is faster).
    class: u8,
    /// The logical processor's number in group 0 (Task Manager's).
    lp: u8,
}

/// The system's processor sets of group 0.
fn cpu_sets() -> Vec<CpuSet> {
    use windows_sys::Win32::System::SystemInformation::{GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut bytes = 0u32;
    // SAFETY: a size query, then the call into a buffer of that size.
    unsafe { GetSystemCpuSetInformation(std::ptr::null_mut(), 0, &mut bytes, GetCurrentProcess(), 0) };
    let mut buffer = vec![0u64; (bytes as usize).div_ceil(8).max(1)];
    // SAFETY: as above; the buffer holds `bytes` bytes, aligned for the records.
    let ok = unsafe { GetSystemCpuSetInformation(buffer.as_mut_ptr().cast(), bytes, &mut bytes, GetCurrentProcess(), 0) };
    let mut sets = Vec::new();
    let mut at = 0usize;
    while ok != 0 && at + size_of::<SYSTEM_CPU_SET_INFORMATION>() <= bytes as usize {
        // SAFETY: a record inside the buffer; each says its own size.
        let info = unsafe { &*(buffer.as_ptr().cast::<u8>().add(at).cast::<SYSTEM_CPU_SET_INFORMATION>()) };
        if info.Size == 0 {
            break;
        }
        // SAFETY: the record's type is CpuSet (the only one there is).
        let set = unsafe { &info.Anonymous.CpuSet };
        if set.Group == 0 {
            sets.push(CpuSet { id: set.Id, class: set.EfficiencyClass, lp: set.LogicalProcessorIndex });
        }
        at += info.Size as usize;
    }
    sets
}

/// The level 3 caches of group 0: each one's size in bytes and the mask of
/// the logical processors that share it.
fn l3_caches() -> Vec<(u32, u64)> {
    use windows_sys::Win32::System::SystemInformation::GetLogicalProcessorInformationEx;
    // LOGICAL_PROCESSOR_RELATIONSHIP's RelationCache.
    const RELATION_CACHE: i32 = 2;
    let mut bytes = 0u32;
    // SAFETY: a size query, then the call into a buffer of that size.
    unsafe { GetLogicalProcessorInformationEx(RELATION_CACHE, std::ptr::null_mut(), &mut bytes) };
    let mut buffer = vec![0u64; (bytes as usize).div_ceil(8).max(1)];
    // SAFETY: as above; the buffer holds `bytes` bytes, aligned for the records.
    let ok = unsafe { GetLogicalProcessorInformationEx(RELATION_CACHE, buffer.as_mut_ptr().cast(), &mut bytes) };
    if ok == 0 {
        return Vec::new();
    }
    let raw: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).take(bytes as usize).collect();
    parse_l3_caches(&raw)
}

/// [`l3_caches`] from the records' bytes. A record: relationship (u32) at 0,
/// size (u32) at 4, then CACHE_RELATIONSHIP: level (u8) at 8, cache size
/// (u32) at 12, group count (u16) at 38, the first GROUP_AFFINITY at 40
/// (mask, u64) and 48 (group, u16).
fn parse_l3_caches(raw: &[u8]) -> Vec<(u32, u64)> {
    let u16_at = |at: usize| u16::from_le_bytes([raw[at], raw[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
    let mut caches = Vec::new();
    let mut at = 0usize;
    while at + 56 <= raw.len() {
        let size = u32_at(at + 4) as usize;
        if size < 56 || at + size > raw.len() {
            break;
        }
        let (relationship, level, cache_size, groups) = (u32_at(at), raw[at + 8], u32_at(at + 12), u16_at(at + 38));
        if relationship == 2 && level == 3 {
            // One GROUP_AFFINITY (16 bytes) after another; group 0's only.
            for g in 0..groups.max(1) as usize {
                let mask_at = at + 40 + g * 16;
                if mask_at + 16 > at + size {
                    break;
                }
                if u16_at(mask_at + 8) == 0 && u64_at(mask_at) != 0 {
                    caches.push((cache_size, u64_at(mask_at)));
                }
            }
        }
        at += size;
    }
    caches
}

/// Each logical processor's highest clock in MHz as Windows' power manager
/// reports it, by processor number (0 where not known).
fn max_mhz() -> Vec<u32> {
    // CallNtPowerInformation's ProcessorInformation: one PROCESSOR_POWER_INFORMATION
    // (six u32: number, max MHz, current, limit, idle states) per processor.
    #[link(name = "powrprof", kind = "raw-dylib")]
    unsafe extern "system" {
        fn CallNtPowerInformation(
            level: i32,
            input: *const core::ffi::c_void,
            input_len: u32,
            output: *mut core::ffi::c_void,
            output_len: u32,
        ) -> i32;
    }
    const PROCESSOR_INFORMATION: i32 = 11;
    const RECORD: usize = 6;
    // More records than there are processors; the call fills as many as there are.
    let mut buffer = vec![0u32; RECORD * 1024];
    // SAFETY: an output buffer of the size given; no input.
    let status = unsafe {
        CallNtPowerInformation(
            PROCESSOR_INFORMATION,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 4) as u32,
        )
    };
    let mut mhz = Vec::new();
    if status != 0 {
        return mhz;
    }
    for record in buffer.chunks_exact(RECORD) {
        let (number, max) = (record[0] as usize, record[1]);
        if max == 0 || number >= 64 {
            continue;
        }
        if mhz.len() <= number {
            mhz.resize(number + 1, 0);
        }
        mhz[number] = mhz[number].max(max);
    }
    mhz
}

/// The sets of the fastest class, if there are slower ones too.
fn fast_of(sets: &[CpuSet]) -> Vec<u32> {
    let best = sets.iter().map(|c| c.class).max().unwrap_or(0);
    let fast: Vec<u32> = sets.iter().filter(|c| c.class == best).map(|c| c.id).collect();
    if fast.len() == sets.len() { Vec::new() } else { fast }
}

/// The sets under the best level 3 caches: the largest cache first, then the
/// highest clock of its processors; every cache that ties with the best one.
/// Nothing where all caches tie (or there is one).
fn fast_by_cache(sets: &[CpuSet], caches: &[(u32, u64)], mhz: &[u32]) -> Vec<u32> {
    // (cache size, highest clock, its sets)
    let mut groups: Vec<(u32, u32, Vec<u32>)> = Vec::new();
    for &(size, mask) in caches {
        let under: Vec<&CpuSet> = sets.iter().filter(|s| s.lp < 64 && (mask >> s.lp) & 1 == 1).collect();
        if under.is_empty() {
            continue;
        }
        let top = under.iter().map(|s| mhz.get(s.lp as usize).copied().unwrap_or(0)).max().unwrap_or(0);
        groups.push((size, top, under.iter().map(|s| s.id).collect()));
    }
    let Some(best) = groups.iter().map(|g| (g.0, g.1)).max() else {
        return Vec::new();
    };
    if groups.len() < 2 || groups.iter().all(|g| (g.0, g.1) == best) {
        return Vec::new();
    }
    let fast: Vec<u32> = groups.iter().filter(|g| (g.0, g.1) == best).flat_map(|g| g.2.iter().copied()).collect();
    if fast.len() == sets.len() { Vec::new() } else { fast }
}

/// Logical processor numbers from `0-7`, `0,2,4,6` or `0-3,8-11`; `None`
/// where a part is not a number or a range of them.
fn parse_list(text: &str) -> Option<Vec<u8>> {
    let mut lps = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (from, to) = match part.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u8>().ok()?, b.trim().parse::<u8>().ok()?),
            None => {
                let n = part.parse::<u8>().ok()?;
                (n, n)
            }
        };
        if from > to {
            return None;
        }
        lps.extend(from..=to);
    }
    lps.sort_unstable();
    lps.dedup();
    if lps.is_empty() { None } else { Some(lps) }
}

/// The sets of the logical processors named in `VICTORY_FAST_CORES_LIST`.
fn fast_of_list(sets: &[CpuSet], lps: &[u8]) -> Vec<u32> {
    sets.iter().filter(|s| lps.contains(&s.lp)).map(|s| s.id).collect()
}

/// `VICTORY_FAST_CORES`: 0: no thread asks; 1: the threads a frame waits for
/// one by one; 2 (the default): the threads they share their work with too;
/// 3: those that work beside the rest as well (lists translated, descriptors
/// made): more threads by then than the fast cores run at a time, while the
/// slow ones stood idle.
fn stage() -> u32 {
    static STAGE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *STAGE.get_or_init(|| std::env::var("VICTORY_FAST_CORES").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(2))
}

/// Asks the system to run the calling thread, which a frame waits for, on
/// the fast cores only, where the processor has two kinds. That fork's submit
/// thread was found on a slow one in 1,529 looks of 24,021. (A selection of
/// processors is a preference the scheduler keeps unless nothing of it is
/// free.) The title's threads are not asked for.
pub(crate) fn keep_on_fast_cores(what: &str) {
    ask(what, 1);
}

/// [`keep_on_fast_cores`] for one of the threads a submission's preparing or
/// a landing shares its work with.
pub(crate) fn keep_helper_on_fast_cores(what: &str) {
    ask(what, 2);
}

/// [`keep_on_fast_cores`] for one of many threads whose work is ahead of what
/// a frame waits for.
pub(crate) fn keep_many_on_fast_cores(what: &str) {
    ask(what, 3);
}

/// The priority our own threads that a frame waits for, and those they share
/// their work with, run at (`VICTORY_HELPER_PRIORITY=<n>`, a thread priority
/// from -2 to 2; not given: as made, normal, the submitting thread above
/// normal). A frame's timeline in the first gameplay area (run timeline,
/// 2026-11-26) had such threads woken and not running yet for 4-11 ms of its
/// chain: the listing threads up to 5.4 ms at a time, while the title's own
/// workers held every processor.
fn helper_priority() -> Option<i32> {
    static PRIORITY: std::sync::OnceLock<Option<i32>> = std::sync::OnceLock::new();
    *PRIORITY.get_or_init(|| {
        std::env::var("VICTORY_HELPER_PRIORITY").ok().and_then(|v| v.trim().parse::<i32>().ok()).map(|p| p.clamp(-2, 2))
    })
}

/// The fast cores' set ids, found once (see the module's comment), and what
/// found them. Logged once.
fn fast_cores() -> &'static [u32] {
    static FAST: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    FAST.get_or_init(|| {
        let sets = cpu_sets();
        let lps_of = |ids: &[u32]| -> Vec<u8> { sets.iter().filter(|s| ids.contains(&s.id)).map(|s| s.lp).collect() };
        if let Ok(text) = std::env::var("VICTORY_FAST_CORES_LIST") {
            match parse_list(&text) {
                Some(lps) => {
                    let fast = fast_of_list(&sets, &lps);
                    if fast.is_empty() {
                        tracing::warn!(list = %text, of = sets.len(), "VICTORY_FAST_CORES_LIST names no processor of this PC; found on our own instead");
                    } else {
                        tracing::info!(lps = ?lps_of(&fast), of = sets.len(), "fast cores: as named (VICTORY_FAST_CORES_LIST)");
                        return fast;
                    }
                }
                None => tracing::warn!(list = %text, "VICTORY_FAST_CORES_LIST is not a list like 0-7 or 0,2,4; found on our own instead"),
            }
        }
        let fast = fast_of(&sets);
        if !fast.is_empty() {
            tracing::info!(lps = ?lps_of(&fast), of = sets.len(), "fast cores: by Windows' efficiency class");
            return fast;
        }
        let by_cache = std::env::var("VICTORY_FAST_CORES_CACHE").map(|v| v.trim() != "0").unwrap_or(true);
        let caches = if by_cache { l3_caches() } else { Vec::new() };
        let mhz = if by_cache { max_mhz() } else { Vec::new() };
        let fast = fast_by_cache(&sets, &caches, &mhz);
        // What was seen, so a report shows why (or why not).
        let seen: Vec<String> = caches
            .iter()
            .map(|&(size, mask)| {
                let lps: Vec<u8> = (0..64u8).filter(|lp| (mask >> lp) & 1 == 1).collect();
                let top = lps.iter().map(|&lp| mhz.get(lp as usize).copied().unwrap_or(0)).max().unwrap_or(0);
                format!("L3 {} MB, {} MHz, processors {:?}", size >> 20, top, lps)
            })
            .collect();
        if fast.is_empty() {
            tracing::info!(of = sets.len(), caches = ?seen, "fast cores: all processors alike, none asked for (VICTORY_FAST_CORES_LIST names them by hand)");
        } else {
            tracing::info!(lps = ?lps_of(&fast), of = sets.len(), caches = ?seen, "fast cores: by level 3 cache and clock (VICTORY_FAST_CORES_CACHE=0: not)");
        }
        fast
    })
}

fn ask(what: &str, from: u32) {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, SetThreadSelectedCpuSets};
    if let Some(priority) = helper_priority() {
        // SAFETY: this thread's own priority.
        let set = unsafe { SetThreadPriority(GetCurrentThread(), priority) } != 0;
        tracing::debug!(what, priority, set, "the thread's priority (VICTORY_HELPER_PRIORITY)");
    }
    if stage() < from {
        return;
    }
    let fast = fast_cores();
    // All alike (or nothing known): nothing to ask for.
    if fast.is_empty() {
        return;
    }
    // SAFETY: our own thread and a list of the system's own set ids.
    let ok = unsafe { SetThreadSelectedCpuSets(GetCurrentThread(), fast.as_ptr(), fast.len() as u32) };
    if ok == 0 {
        tracing::warn!(what, error = %std::io::Error::last_os_error(), "the thread could not be kept on the fast cores");
    } else {
        tracing::debug!(what, fast = fast.len(), "the thread is kept on the fast cores (VICTORY_FAST_CORES=0: not)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(id: u32, class: u8, lp: u8) -> CpuSet {
        CpuSet { id, class, lp }
    }

    #[test]
    fn the_fast_cores_are_those_of_the_best_class_if_there_is_a_worse_one() {
        assert_eq!(fast_of(&[set(256, 1, 0), set(257, 1, 1), set(258, 0, 2)]), [256, 257]);
        assert!(fast_of(&[set(256, 0, 0), set(257, 0, 1)]).is_empty());
        assert!(fast_of(&[]).is_empty());
        assert!(!cpu_sets().is_empty());
        std::thread::spawn(|| keep_on_fast_cores("test")).join().unwrap();
    }

    /// Ryzen AI 7 350's shape: 4 Zen 5 cores (8 threads) under one cache, 4
    /// Zen 5c cores under another, one efficiency class for all.
    fn two_kinds() -> Vec<CpuSet> {
        (0..16u8).map(|lp| set(256 + lp as u32, 0, lp)).collect()
    }

    #[test]
    fn with_one_class_the_cache_with_the_higher_clock_is_fast() {
        let caches = [(8 << 20, 0x00ff), (8 << 20, 0xff00)];
        let mut mhz = vec![5000; 8];
        mhz.extend([3300; 8]);
        assert_eq!(fast_by_cache(&two_kinds(), &caches, &mhz), (256..264).collect::<Vec<u32>>());
    }

    #[test]
    fn the_larger_cache_wins_before_the_clock() {
        let caches = [(32 << 20, 0x00ff), (96 << 20, 0xff00)];
        let mut mhz = vec![5700; 8];
        mhz.extend([5200; 8]);
        assert_eq!(fast_by_cache(&two_kinds(), &caches, &mhz), (264..272).collect::<Vec<u32>>());
    }

    #[test]
    fn caches_alike_or_unknown_ask_for_nothing() {
        let halves = [(32 << 20, 0x00ff), (32 << 20, 0xff00)];
        assert!(fast_by_cache(&two_kinds(), &halves, &[5000; 16]).is_empty());
        assert!(fast_by_cache(&two_kinds(), &halves, &[]).is_empty());
        assert!(fast_by_cache(&two_kinds(), &[(16 << 20, 0xffff)], &[5000; 16]).is_empty());
        assert!(fast_by_cache(&two_kinds(), &[], &[]).is_empty());
    }

    #[test]
    fn lists_by_hand() {
        assert_eq!(parse_list("0-3"), Some(vec![0, 1, 2, 3]));
        assert_eq!(parse_list(" 0,2 , 4,6 "), Some(vec![0, 2, 4, 6]));
        assert_eq!(parse_list("8-9,0-1,1"), Some(vec![0, 1, 8, 9]));
        assert_eq!(parse_list("3-1"), None);
        assert_eq!(parse_list("a"), None);
        assert_eq!(parse_list(""), None);
        assert_eq!(fast_of_list(&two_kinds(), &[0, 1, 40]), [256, 257]);
    }

    #[test]
    fn cache_records_are_read() {
        // Two records: an L2 (left out) and an L3 over processors 0-7.
        let mut raw = Vec::new();
        for (level, size, mask) in [(2u8, 1u32 << 20, 0x3u64), (3, 8 << 20, 0xff)] {
            let mut record = vec![0u8; 56];
            record[0..4].copy_from_slice(&2u32.to_le_bytes());
            record[4..8].copy_from_slice(&56u32.to_le_bytes());
            record[8] = level;
            record[12..16].copy_from_slice(&size.to_le_bytes());
            record[38..40].copy_from_slice(&1u16.to_le_bytes());
            record[40..48].copy_from_slice(&mask.to_le_bytes());
            raw.extend(record);
        }
        assert_eq!(parse_l3_caches(&raw), [(8 << 20, 0xff)]);
        assert!(!l3_caches().is_empty());
        let _ = max_mhz();
    }
}
