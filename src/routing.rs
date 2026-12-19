//! Contact plans and contact graph routing, with trust awareness.
//!
//! A [`ContactPlan`] lists scheduled contacts: who can send to whom, when, at
//! what rate, with what one-way light time. It reads and writes ION's
//! `ionrc` contact syntax ([`ContactPlan::parse_ion`],
//! [`ContactPlan::to_ion`]).
//!
//! [`ContactPlan::earliest_arrival`] is contact graph routing reduced to its
//! core: Dijkstra over the contact graph for the earliest arrival. Waiting
//! at a node is allowed, and every rule below is FIFO (arriving later never
//! lets a bundle leave earlier), so label setting gives the exact earliest
//! arrival.
//!
//! Trust enters through a *release* function: `release(node, arrival)` is
//! the earliest time `node` passes a bundle on (or, at the destination,
//! delivers it). Plain CGR releases on arrival. A boundary node that cannot
//! yet authorize the source holds the bundle until it can, so trust-aware
//! routing releases at `max(arrival, authorizable_at(node))`. With the true
//! authorization times on the contacts that actually happened, the result
//! is the optimal schedule: a lower bound for any routing policy.
//!
//! [`ContactPlan::wait_bound`] answers the wait-or-reroute question a node
//! faces when a planned contact has not started: waiting is worth it until
//! the best route that avoids the contact would arrive sooner.

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use alloc::collections::{BTreeMap, BTreeSet, BinaryHeap};
use core::cmp::Reverse;

/// A node number (the ipn scheme's node number in ION plans).
pub type NodeNum = u64;

/// One scheduled contact: `from` can transmit to `to` during
/// `[start, end)` at `rate` bytes per second, arriving `owlt` seconds after
/// transmission. Times are seconds on the plan's clock.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Contact {
    pub from: NodeNum,
    pub to: NodeNum,
    pub start: u64,
    pub end: u64,
    pub rate: u64,
    pub owlt: u64,
    /// ION's contact confidence, 0.0 to 1.0 (1.0 when not given).
    pub confidence: f32,
}

impl Contact {
    /// When a bundle of `bytes` that is ready at `t` arrives at `to` over
    /// this contact, or `None` if it cannot be sent in full before the
    /// contact ends.
    pub fn arrival(&self, t: u64, bytes: u64) -> Option<u64> {
        let depart = t.max(self.start);
        let tx = if self.rate == 0 {
            return None;
        } else {
            bytes.div_ceil(self.rate)
        };
        let done = depart.checked_add(tx)?;
        if done > self.end {
            return None;
        }
        done.checked_add(self.owlt)
    }
}

/// A route: the contacts used, in order, and the release time at the
/// destination (arrival, or later if the destination held the bundle).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub hops: Vec<usize>,
    pub delivered_at: u64,
}

/// Why an ION contact plan could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IonError {
    /// 1-based line number.
    pub line: usize,
    pub reason: &'static str,
}

/// A set of contacts.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContactPlan {
    pub contacts: Vec<Contact>,
}

impl ContactPlan {
    pub fn new(contacts: Vec<Contact>) -> Self {
        ContactPlan { contacts }
    }

    /// Read ION `ionrc` contact plan commands. `a contact <start> <end>
    /// <from> <to> <rate> [confidence]` adds a contact and `a range <start>
    /// <end> <from> <to> <owlt>` sets one-way light time; other commands
    /// and `#` comments are ignored. Times are `+N` (seconds relative to
    /// the plan start), plain seconds, or `yyyy/mm/dd-hh:mm:ss` (UTC,
    /// returned as Unix seconds). A range applies to both directions
    /// unless the reverse direction has its own range declaration.
    pub fn parse_ion(text: &str) -> Result<Self, IonError> {
        struct Range {
            start: u64,
            end: u64,
            from: NodeNum,
            to: NodeNum,
            owlt: u64,
        }
        let mut contacts = Vec::new();
        let mut ranges: Vec<Range> = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let err = |reason| IonError {
                line: i + 1,
                reason,
            };
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 2 || f[0] != "a" {
                continue;
            }
            match f[1] {
                "contact" => {
                    if f.len() < 7 {
                        return Err(err("contact needs start end from to rate"));
                    }
                    let start = ion_time(f[2]).ok_or(err("bad start time"))?;
                    let end = ion_time(f[3]).ok_or(err("bad end time"))?;
                    if end < start {
                        return Err(err("contact ends before it starts"));
                    }
                    let confidence = match f.get(7) {
                        Some(c) => c.parse::<f32>().map_err(|_| err("bad confidence"))?,
                        None => 1.0,
                    };
                    if !(0.0..=1.0).contains(&confidence) {
                        return Err(err("confidence outside 0..1"));
                    }
                    contacts.push(Contact {
                        start,
                        end,
                        from: f[4].parse().map_err(|_| err("bad from node"))?,
                        to: f[5].parse().map_err(|_| err("bad to node"))?,
                        rate: f[6].parse().map_err(|_| err("bad rate"))?,
                        owlt: 0,
                        confidence,
                    });
                }
                "range" => {
                    if f.len() < 7 {
                        return Err(err("range needs start end from to owlt"));
                    }
                    ranges.push(Range {
                        start: ion_time(f[2]).ok_or(err("bad start time"))?,
                        end: ion_time(f[3]).ok_or(err("bad end time"))?,
                        from: f[4].parse().map_err(|_| err("bad from node"))?,
                        to: f[5].parse().map_err(|_| err("bad to node"))?,
                        owlt: f[6].parse().map_err(|_| err("bad owlt"))?,
                    });
                }
                _ => {}
            }
        }
        for c in contacts.iter_mut() {
            let covers = |r: &&Range| r.start <= c.start && c.start < r.end.max(r.start + 1);
            let exact = ranges
                .iter()
                .filter(covers)
                .find(|r| r.from == c.from && r.to == c.to);
            let reverse = ranges
                .iter()
                .filter(covers)
                .find(|r| r.from == c.to && r.to == c.from);
            if let Some(r) = exact.or(reverse) {
                c.owlt = r.owlt;
            }
        }
        Ok(ContactPlan { contacts })
    }

    /// Write the plan as ION `ionrc` commands with relative (`+N`) times:
    /// one `a contact` and one `a range` per contact.
    pub fn to_ion(&self) -> String {
        let mut out = String::new();
        for c in &self.contacts {
            out.push_str(&format!(
                "a contact +{} +{} {} {} {}",
                c.start, c.end, c.from, c.to, c.rate
            ));
            if c.confidence != 1.0 {
                out.push_str(&format!(" {}", c.confidence));
            }
            out.push('\n');
            out.push_str(&format!(
                "a range +{} +{} {} {} {}\n",
                c.start, c.end, c.from, c.to, c.owlt
            ));
        }
        out
    }

    /// Earliest-arrival route from `src` (bundle ready at `t0`) to `dst`
    /// for a bundle of `bytes`, using contacts for which `usable(index)`
    /// holds, with `release(node, arrival)` the time `node` passes the
    /// bundle on (or delivers it, at `dst`). `release` must never return
    /// less than `arrival`, and must not decrease as `arrival` grows.
    pub fn earliest_arrival(
        &self,
        src: NodeNum,
        dst: NodeNum,
        t0: u64,
        bytes: u64,
        usable: impl Fn(usize) -> bool,
        release: impl Fn(NodeNum, u64) -> u64,
    ) -> Option<Route> {
        // best[node] = (release time, contact used to get there)
        let mut best: BTreeMap<NodeNum, (u64, Option<usize>)> = BTreeMap::new();
        let mut heap = BinaryHeap::new();
        let r0 = release(src, t0).max(t0);
        best.insert(src, (r0, None));
        heap.push(Reverse((r0, src)));
        let mut done = BTreeSet::new();
        let mut by_from: BTreeMap<NodeNum, Vec<usize>> = BTreeMap::new();
        for (ci, c) in self.contacts.iter().enumerate() {
            by_from.entry(c.from).or_default().push(ci);
        }
        while let Some(Reverse((t, node))) = heap.pop() {
            if !done.insert(node) {
                continue;
            }
            if node == dst {
                let mut hops = Vec::new();
                let mut at = dst;
                while let Some(&(_, Some(ci))) = best.get(&at) {
                    hops.push(ci);
                    at = self.contacts[ci].from;
                    if at == src {
                        break;
                    }
                }
                hops.reverse();
                return Some(Route {
                    hops,
                    delivered_at: t,
                });
            }
            for &ci in by_from.get(&node).map(Vec::as_slice).unwrap_or(&[]) {
                let c = &self.contacts[ci];
                if c.end <= t || !usable(ci) || done.contains(&c.to) {
                    continue;
                }
                let arrive = match c.arrival(t, bytes) {
                    Some(a) => a,
                    None => continue,
                };
                let rel = release(c.to, arrive).max(arrive);
                let better = best.get(&c.to).is_none_or(|&(b, _)| rel < b);
                if better {
                    best.insert(c.to, (rel, Some(ci)));
                    heap.push(Reverse((rel, c.to)));
                }
            }
        }
        None
    }

    /// How long past the start of contact `planned` a node holding the
    /// bundle at `t` should keep waiting for it before rerouting: the best
    /// route that avoids the contact would deliver by then. Returns the
    /// deadline (a time), or `None` if the planned contact is the only way
    /// (wait for as long as it may still come).
    #[allow(clippy::too_many_arguments)]
    pub fn wait_bound(
        &self,
        at: NodeNum,
        dst: NodeNum,
        t: u64,
        bytes: u64,
        planned: usize,
        usable: impl Fn(usize) -> bool,
        release: impl Fn(NodeNum, u64) -> u64 + Copy,
    ) -> Option<u64> {
        let via = self.earliest_arrival(at, dst, t, bytes, &usable, release)?;
        let alt =
            self.earliest_arrival(at, dst, t, bytes, |i| i != planned && usable(i), release)?;
        let slack = alt.delivered_at.saturating_sub(via.delivered_at);
        Some(self.contacts[planned].start.max(t).saturating_add(slack))
    }
}

/// Parse an ION time: `+N`, plain seconds, or `yyyy/mm/dd-hh:mm:ss`.
fn ion_time(s: &str) -> Option<u64> {
    if let Some(rel) = s.strip_prefix('+') {
        return rel.parse().ok();
    }
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    let (date, time) = s.split_once('-')?;
    let mut d = date.split('/');
    let y: i64 = d.next()?.parse().ok()?;
    let m: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    let mut tt = time.split(':');
    let hh: u64 = tt.next()?.parse().ok()?;
    let mm: u64 = tt.next()?.parse().ok()?;
    let ss: u64 = tt.next().unwrap_or("0").parse().ok()?;
    // ION writes four-digit years; anything else is refused before the
    // calendar arithmetic, which would overflow for absurd years.
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&day)
        || hh > 23
        || mm > 59
        || ss > 60
    {
        return None;
    }
    let days = days_from_civil(y, m, day);
    if days < 0 {
        return None;
    }
    Some(days as u64 * 86_400 + hh * 3_600 + mm * 60 + ss)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absurd_years_are_refused_not_overflowed() {
        // Found by the ion_plan fuzz target: a year this large overflowed
        // the calendar arithmetic (a panic under overflow checks).
        for t in [
            "2000000002000000026/12/19-02:00:00",
            "-9223372036854775808/01/01-00:00:00",
            "9223372036854775807/03/01-00:00:00",
            "1969/12/31-23:59:59",
            "10000/01/01-00:00:00",
        ] {
            assert_eq!(ion_time(t), None, "{t}");
        }
        assert_eq!(ion_time("1970/01/01-00:00:00"), Some(0));
        assert_eq!(ion_time("9999/12/31-23:59:59"), Some(253_402_300_799));
        let plan = format!(
            "a contact 0 {} 1 2 10",
            "2000000002000000026/12/19-02:00:00"
        );
        assert!(ContactPlan::parse_ion(&plan).is_err());
    }

    fn c(from: NodeNum, to: NodeNum, start: u64, end: u64) -> Contact {
        Contact {
            from,
            to,
            start,
            end,
            rate: 1_000,
            owlt: 1,
            confidence: 1.0,
        }
    }

    #[test]
    fn earliest_arrival_waits_and_chains() {
        // 1 -> 2 at [10, 20), 2 -> 3 at [50, 60); also 1 -> 3 late at [100, 110).
        let plan = ContactPlan::new(vec![c(1, 2, 10, 20), c(2, 3, 50, 60), c(1, 3, 100, 110)]);
        let r = plan
            .earliest_arrival(1, 3, 0, 1_000, |_| true, |_, t| t)
            .unwrap();
        assert_eq!(r.hops, vec![0, 1]);
        // depart 10, 1 s to send, 1 s light: 12 at node 2; depart 50: 52.
        assert_eq!(r.delivered_at, 52);
    }

    #[test]
    fn a_bundle_too_big_for_the_window_does_not_fit() {
        let plan = ContactPlan::new(vec![c(1, 2, 10, 12)]);
        assert!(plan
            .earliest_arrival(1, 2, 0, 5_000, |_| true, |_, t| t)
            .is_none());
    }

    #[test]
    fn holding_at_a_boundary_changes_the_route() {
        // Node 2 cannot authorize the source until 1,000; node 4 can at once.
        // Via 2 arrives at 52 but is held; via 4 arrives at 202.
        let plan = ContactPlan::new(vec![
            c(1, 2, 10, 20),
            c(2, 3, 50, 60),
            c(1, 4, 150, 160),
            c(4, 3, 200, 210),
        ]);
        let plain = plan
            .earliest_arrival(1, 3, 0, 1_000, |_| true, |_, t| t)
            .unwrap();
        assert_eq!(plain.hops, vec![0, 1]);
        let trust = |n: NodeNum, t: u64| if n == 2 { t.max(1_000) } else { t };
        let aware = plan
            .earliest_arrival(1, 3, 0, 1_000, |_| true, trust)
            .unwrap();
        assert_eq!(aware.hops, vec![2, 3]);
        assert_eq!(aware.delivered_at, 202);
    }

    #[test]
    fn the_wait_bound_is_the_alternatives_slack() {
        // Planned: 1 -> 3 at [100, 110) arrives 102. Alternative via 2
        // arrives 302. Waiting past the planned start is worth 200 s.
        let plan = ContactPlan::new(vec![c(1, 3, 100, 110), c(1, 2, 0, 10), c(2, 3, 300, 310)]);
        assert_eq!(
            plan.wait_bound(1, 3, 0, 1_000, 0, |_| true, |_, t| t),
            Some(300)
        );
        // With no alternative, wait for as long as it may come.
        let only = ContactPlan::new(vec![c(1, 3, 100, 110)]);
        assert_eq!(only.wait_bound(1, 3, 0, 1_000, 0, |_| true, |_, t| t), None);
    }

    #[test]
    fn ion_round_trip() {
        let text = "\
# a comment
a contact +0 +3600 1 2 100000
a contact +60 +120 2 1 5000 0.5
a range +0 +86400 1 2 2
m production 1000000
";
        let plan = ContactPlan::parse_ion(text).unwrap();
        assert_eq!(plan.contacts.len(), 2);
        assert_eq!(plan.contacts[0].owlt, 2);
        // The range applies to the reverse direction too.
        assert_eq!(plan.contacts[1].owlt, 2);
        assert_eq!(plan.contacts[1].confidence, 0.5);
        let again = ContactPlan::parse_ion(&plan.to_ion()).unwrap();
        assert_eq!(again, plan);
    }

    #[test]
    fn ion_absolute_times() {
        let plan =
            ContactPlan::parse_ion("a contact 2026/12/19-00:00:00 2026/12/19-01:00:00 1 2 10\n")
                .unwrap();
        // 2026-12-19 is 20,806 days after 1970-01-01.
        assert_eq!(plan.contacts[0].start, 20_806 * 86_400);
        assert_eq!(plan.contacts[0].end - plan.contacts[0].start, 3_600);
    }

    #[test]
    fn ion_errors_name_the_line() {
        let e = ContactPlan::parse_ion("a contact +0 +10 1 2\n").unwrap_err();
        assert_eq!(e.line, 1);
        let e = ContactPlan::parse_ion("\na contact +10 +0 1 2 5\n").unwrap_err();
        assert_eq!(e.line, 2);
        assert!(ContactPlan::parse_ion("a contact +0 +10 1 2 5 1.5\n").is_err());
    }
}
