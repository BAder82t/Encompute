//! The bounded table of uploaded programs (INV-441).
//!
//! Like the evaluation-key cache ([`crate::keycache`]), the table has a
//! bound: at most `max_programs` programs (`ENCOMPUTE_MAX_PROGRAMS`, default
//! 256), and a program not used for `max_idle` (`ENCOMPUTE_PROGRAM_IDLE_SECS`,
//! default 24 hours, `0` = no age bound) is dropped. When an upload would
//! exceed the count, the least recently used program goes first. Using a
//! program (a job, a key upload or lookup) counts as use; listing does not.
//!
//! An evicted program is simply not loaded: every later use of its ID fails
//! with the existing "program not loaded on this evaluator" error
//! ([`crate::engine::unknown_program`]), never as another program, and its
//! client uploads it again. A job already running keeps the program it
//! started with until it finishes.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The bounds of a program table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramLimits {
    /// Most programs held (at least 1).
    pub max_programs: usize,
    /// A program unused for this long is dropped (`None`: no age bound).
    pub max_idle: Option<Duration>,
}

pub const DEFAULT_MAX_PROGRAMS: usize = 256;
pub const DEFAULT_MAX_IDLE: Duration = Duration::from_secs(24 * 3600);

impl Default for ProgramLimits {
    fn default() -> Self {
        Self {
            max_programs: DEFAULT_MAX_PROGRAMS,
            max_idle: Some(DEFAULT_MAX_IDLE),
        }
    }
}

impl ProgramLimits {
    /// From `ENCOMPUTE_MAX_PROGRAMS` and `ENCOMPUTE_PROGRAM_IDLE_SECS`.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// [`ProgramLimits::from_env`] with the environment given by `env`. A
    /// zero or unparsable count keeps the default; an unparsable idle time
    /// keeps the default and `0` removes the age bound.
    pub fn from_env_with(env: impl Fn(&str) -> Option<String>) -> Self {
        let mut l = Self::default();
        if let Some(n) = env("ENCOMPUTE_MAX_PROGRAMS")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
        {
            l.max_programs = n;
        }
        if let Some(s) =
            env("ENCOMPUTE_PROGRAM_IDLE_SECS").and_then(|v| v.trim().parse::<u64>().ok())
        {
            l.max_idle = (s > 0).then(|| Duration::from_secs(s));
        }
        l
    }

    /// No bound (a worker process, whose gateway decides what stays).
    pub fn unbounded() -> Self {
        Self {
            max_programs: usize::MAX,
            max_idle: None,
        }
    }
}

/// Counters exported as metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgramStats {
    pub loaded: u64,
    pub evictions: u64,
    pub max_programs: u64,
}

struct Entry<T> {
    value: T,
    last_used: Instant,
    seq: u64,
}

/// Programs by ID, within [`ProgramLimits`].
pub struct ProgramTable<T> {
    limits: ProgramLimits,
    entries: HashMap<String, Entry<T>>,
    seq: u64,
    evictions: u64,
}

impl<T> ProgramTable<T> {
    pub fn new(limits: ProgramLimits) -> Self {
        Self {
            limits: ProgramLimits {
                max_programs: limits.max_programs.max(1),
                ..limits
            },
            entries: HashMap::new(),
            seq: 0,
            evictions: 0,
        }
    }

    fn expired(&self, e: &Entry<T>, now: Instant) -> bool {
        self.limits
            .max_idle
            .is_some_and(|idle| now.saturating_duration_since(e.last_used) >= idle)
    }

    /// Drops what has been idle too long; returns the dropped IDs.
    pub fn sweep(&mut self, now: Instant) -> Vec<String> {
        let gone: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| self.expired(e, now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            self.entries.remove(k);
        }
        self.evictions += gone.len() as u64;
        gone
    }

    /// The program, counted as used; `None` if absent or idle too long.
    pub fn get(&mut self, id: &str, now: Instant) -> Option<&T> {
        self.sweep(now);
        self.seq += 1;
        let seq = self.seq;
        let e = self.entries.get_mut(id)?;
        e.last_used = now;
        e.seq = seq;
        Some(&e.value)
    }

    /// Adds `id` unless already held (then it only counts as used) and
    /// evicts the least recently used programs beyond the bound. Returns
    /// the IDs dropped, never `id` itself.
    pub fn insert(&mut self, id: &str, now: Instant, make: impl FnOnce() -> T) -> Vec<String> {
        let mut gone = self.sweep(now);
        // A program idle past the bound and inserted again comes back: it is
        // not reported as dropped.
        gone.retain(|g| g != id);
        if self.get(id, now).is_some() {
            return gone;
        }
        self.seq += 1;
        self.entries.insert(
            id.to_owned(),
            Entry {
                value: make(),
                last_used: now,
                seq: self.seq,
            },
        );
        while self.entries.len() > self.limits.max_programs {
            let oldest = self
                .entries
                .iter()
                .filter(|(k, _)| k.as_str() != id)
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone());
            let Some(k) = oldest else { break };
            self.entries.remove(&k);
            self.evictions += 1;
            gone.push(k);
        }
        gone
    }

    /// Whether the program is held, without counting as use or dropping
    /// idle ones.
    pub fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    /// Removes a program without counting an eviction (told by a gateway).
    pub fn remove(&mut self, id: &str) -> bool {
        self.entries.remove(id).is_some()
    }

    /// Every held program, without counting as use. Idle ones are dropped
    /// first.
    pub fn values(&mut self, now: Instant) -> Vec<&T> {
        self.sweep(now);
        self.entries.values().map(|e| &e.value).collect()
    }

    pub fn stats(&self) -> ProgramStats {
        ProgramStats {
            loaded: self.entries.len() as u64,
            evictions: self.evictions,
            max_programs: self.limits.max_programs.min(i64::MAX as usize) as u64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(max: usize, idle: Option<u64>) -> ProgramTable<u32> {
        ProgramTable::new(ProgramLimits {
            max_programs: max,
            max_idle: idle.map(Duration::from_secs),
        })
    }

    #[test]
    fn evicts_least_recently_used_first() {
        let t0 = Instant::now();
        let mut t = table(2, None);
        assert!(t.insert("a", t0, || 1).is_empty());
        assert!(t.insert("b", t0, || 2).is_empty());
        assert!(t.get("a", t0).is_some());
        assert_eq!(t.insert("c", t0, || 3), vec!["b".to_string()]);
        assert!(t.get("b", t0).is_none());
        assert_eq!(t.stats().evictions, 1);
        assert_eq!(t.stats().loaded, 2);
    }

    #[test]
    fn the_new_program_is_never_the_one_evicted() {
        let t0 = Instant::now();
        let mut t = table(1, None);
        t.insert("a", t0, || 1);
        assert_eq!(t.insert("b", t0, || 2), vec!["a".to_string()]);
        assert_eq!(t.get("b", t0), Some(&2));
    }

    #[test]
    fn re_inserting_keeps_the_first_value() {
        let t0 = Instant::now();
        let mut t = table(2, None);
        t.insert("a", t0, || 1);
        assert!(t.insert("a", t0, || 99).is_empty());
        assert_eq!(t.get("a", t0), Some(&1));
        assert_eq!(t.stats().loaded, 1);
    }

    #[test]
    fn idle_programs_are_dropped_and_use_renews() {
        let t0 = Instant::now();
        let mut t = table(8, Some(10));
        t.insert("a", t0, || 1);
        t.insert("b", t0, || 2);
        assert!(t.get("a", t0 + Duration::from_secs(9)).is_some());
        // `b` is 11 s idle, `a` 2 s.
        assert_eq!(t.sweep(t0 + Duration::from_secs(11)), vec!["b".to_string()]);
        assert!(t.get("b", t0 + Duration::from_secs(11)).is_none());
        assert!(t.get("a", t0 + Duration::from_secs(11)).is_some());
        // Past the bound `get` itself refuses.
        assert!(t.get("a", t0 + Duration::from_secs(30)).is_none());
    }

    #[test]
    fn an_idle_program_inserted_again_is_not_reported_evicted() {
        let t0 = Instant::now();
        let mut t = table(8, Some(10));
        t.insert("a", t0, || 1);
        t.insert("b", t0, || 2);
        // Both are idle past the bound: `b` is dropped, `a` comes back.
        let gone = t.insert("a", t0 + Duration::from_secs(11), || 3);
        assert_eq!(gone, vec!["b".to_string()]);
        assert_eq!(t.get("a", t0 + Duration::from_secs(11)), Some(&3));
    }

    #[test]
    fn a_zero_count_still_holds_one_program() {
        let t0 = Instant::now();
        let mut t = table(0, None);
        t.insert("a", t0, || 1);
        assert_eq!(t.get("a", t0), Some(&1));
    }

    #[test]
    fn removal_is_not_an_eviction() {
        let t0 = Instant::now();
        let mut t = table(2, None);
        t.insert("a", t0, || 1);
        assert!(t.remove("a"));
        assert!(!t.remove("a"));
        assert_eq!(t.stats().evictions, 0);
    }
}
