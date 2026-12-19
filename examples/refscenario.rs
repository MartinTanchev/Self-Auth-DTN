//! The `contactplan` measurement on the CCSDS DTN Reference Scenarios.
//!
//! `contactplan` scores receiver policies on a synthetic, periodic eight-node
//! plan with one small bundle per asset every few hours. This example uses
//! the CCSDS lunar and Mars reference scenarios instead
//! (esa/ccsds-dtn-reference-scenarios, vendored under `scenarios/ccsds`):
//! contacts from flight-dynamics software with the scenario's link error
//! model applied, real link rates, and the scenario's own traffic flows.
//!
//! Real rates and volumes change the question. A rover producing 230 MB/h of
//! science cannot simply re-offer what was refused; whatever it cannot hand
//! over piles up and has to drain through later passes. So links are served
//! as capacity-limited FIFO queues, one transmitter per source (the fastest
//! usable link at each instant), and five policies are scored:
//!
//!   blind                  any foreign next hop accepts at once (insecure floor)
//!   bulletin-only          a next hop accepts only once it can authorize the
//!                          source; the source uses no other hop (oracle: it
//!                          knows exactly when, so no capacity is wasted)
//!   self-auth, any hop     the source hands data to any foreign next hop, as
//!                          on the slides; the hop verifies binding, holds, and
//!                          releases when it can authorize
//!   self-auth, agreed hop  as above, but the source only uses a hop once its
//!                          own trust store lists that hop's collective as a
//!                          peer, i.e. once the sender itself knows of the
//!                          agreement
//!   self-auth, prefer      authorization-aware: the source uses a hop it knows
//!     agreed               is agreed whenever one is reachable within
//!                          `--patience` hours, and any other hop only when none
//!                          is; the hop verifies binding and holds as above
//!
//! Delivery is measured at the boundary, as in `contactplan`: acceptance by
//! the first node of another collective. Only flows whose source has no
//! next hop inside its own collective are scored (user missions and their
//! control centres); provider-internal flows are listed as excluded.
//!
//! Two cases per scenario:
//!
//!   federation     every mission <-> infrastructure agreement lands on
//!                  `--peer-day` (slides: federation after deployment)
//!   cross-support  missions are pre-peered with every infrastructure
//!                  collective except one provider (`--late`, orange by
//!                  default), whose cross-support is agreed late (LunaNet
//!                  multi-provider case). Which provider is late decides the
//!                  outcome: run both.
//!
//! Bulletins flood over the same contacts as data: earliest arrival over the
//! time-varying graph, link delay included, bulletin size ignored. Each
//! node's trust state is the crate's real `TrustStore`, fed bulletins in
//! arrival order. On the any-hop path, every block is a real bundle accepted
//! by a real `Receiver`, and the held history is checked for promotion at
//! the end.
//!
//! Traffic is sampled into blocks: one block per flow every
//! max(interval, --sample-min), carrying everything the flow generates in
//! that span. Every ADU travels as one bundle and pays the compact per-bundle
//! overhead computed by `wire::bundle_overhead` for the chosen suite (`--suite
//! 87|65`): the key-log reference and the BIB. All policies pay it, so the
//! comparison isolates authorization. The identity material a full bundle
//! adds on first contact is reported (once per source and hop pair), not
//! queued: it is kilobytes against gigabytes. Latency is per block, from the
//! start of its span.
//!
//! Baselines that need no simulation of their own: pre-distributed keys of
//! every foreign node give the any-hop schedule but require knowing every
//! future peer's keys before deployment (impossible for federation agreed
//! later); trust-on-first-use gives the same schedule but binds whichever key
//! is presented first, so a first-contact attacker owns the identifier.
//!
//! Routing knowledge. "Prefer agreed" looks ahead over the contacts that
//! actually happen, which no source knows in advance. "Prefer (plan)" makes
//! the same decision over the planned contact plan while the actual contacts
//! carry the data: a planned agreed contact that never comes is discovered
//! only when it fails to start. "Wait bound" is prefer (plan) with a
//! deadline on that discovery: when a planned agreed contact fails to start,
//! the source waits only until `ContactPlan::wait_bound` (the best plan
//! route that avoids the missing contact would deliver by then) and then
//! takes any hop, instead of waiting out the whole planned window. `--drop`
//! removes actual contacts to exercise it.
//!
//! Two answers to "why not carry the membership with the bundle?":
//! *certificate in bundle* is the design without self-certifying
//! identifiers (the operator's signed membership rides along; a hop that
//! cannot check it yet cannot accept the bundle, so the sender waits for
//! the hop to hold the issuer's root), and *self-auth + staple* is
//! prefer agreed with the membership stapled (src: Sender::set_staple).
//! `--join-day` issues the sources' memberships late, the case stapling
//! is for. An oracle (every first hop that actually
//! happened, true authorization times, no contention, computed with the
//! library's `routing::Contact`) bounds every policy; each policy's regret
//! against it is reported for the in-window blocks.
//!
//! `--sweep` runs a grid (agreement day, suite, load) and prints CSV.
//! `--export-ion DIR` writes each scenario's actual and planned contacts as
//! ION `ionrc` contact plans and checks that they parse back unchanged.
//!
//! Not modelled: relay storage limits (peak relay holding is reported), the
//! relay-to-ground leg, receive-side contention.
//!
//! Run with:  cargo run --release --example refscenario
//!            cargo run --release --example refscenario -- lunar --case federation
//!            cargo run --release --example refscenario -- mars --peer-day 5 --contacts planned
//!
//! Options:   [lunar|mars|all]  --case federation|cross-support|all
//!            --peer-day D (10)  --contacts actual|planned (actual)
//!            --sample-min M (60)  --late orange|blue (orange)  --dir PATH
//!            --suite 87|65|fn (87; fn = FN-DSA-1024)  --load X (1.0)  --patience H (24)  --sweep
//!            --join-day J (0: day the scored sources' memberships are issued)
//!            --bulletin-share S (1: share of a contact's rate bulletins get)
//!            --revoke-day R (12: day each source is revoked, for the
//!            revocation-propagation report)
//!            --relay-cap-gb G (0: storage per node for the end-to-end
//!            report; 0 reports peaks only)
//!            --drop F (0: fraction of actual cross-collective contacts that
//!            never come; the plan still lists them)  --export-ion DIR

use self_auth_dtn::prelude::*;
use self_auth_dtn::routing::{Contact as PlanContact, ContactPlan};
use self_auth_dtn::wire::{bundle_overhead, SuiteSizes, FN1024_SIZES, PQ65_SIZES, PQ_SIZES};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};

type Sig = MockSig;
type Kem = MockKem;

const HOUR: f64 = 3600.0;
const DAY: f64 = 24.0 * HOUR;

/// Print unless the run is quiet (sweeps).
macro_rules! say {
    ($o:expr) => {
        if !$o.quiet {
            println!()
        }
    };
    ($o:expr, $($t:tt)*) => {
        if !$o.quiet {
            println!($($t)*)
        }
    };
}

const VERSION: &str = "v1.0.1";

fn seed_bytes(i: usize, tag: u8) -> [u8; 32] {
    let mut s = [tag; 32];
    s[0] = i as u8;
    s[1] = (i >> 8) as u8;
    s
}

// ---------------------------------------------------------------------------
// Minimal JSON reader (the scenario files are flat arrays of flat objects;
// this keeps the crate at one dependency).
// ---------------------------------------------------------------------------

#[allow(dead_code)] // Bool and Null are parsed but unused
#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, k: &str) -> Option<&Json> {
        match self {
            Json::Obj(v) => v.iter().find(|(kk, _)| kk == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn str(&self, k: &str) -> Option<&str> {
        match self.get(k) {
            Some(Json::Str(s)) => Some(s),
            _ => None,
        }
    }
    fn num(&self, k: &str) -> Option<f64> {
        match self.get(k) {
            Some(Json::Num(n)) => Some(*n),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&mut self) -> Option<u8> {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        self.s.get(self.i).copied()
    }

    fn eat(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", c as char, self.i))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(v));
                }
                loop {
                    let k = self.string()?;
                    self.eat(b':')?;
                    v.push((k, self.value()?));
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(v));
                        }
                        _ => return Err(format!("bad object at byte {}", self.i)),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Json::Arr(v));
                }
                loop {
                    v.push(self.value()?);
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(v));
                        }
                        _ => return Err(format!("bad array at byte {}", self.i)),
                    }
                }
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(_) => self.number(),
            None => Err("unexpected end of input".into()),
        }
    }

    fn literal(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("bad literal at byte {}", self.i))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        while self.i < self.s.len() && b"+-0123456789.eE".contains(&self.s[self.i]) {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()
            .and_then(|t| t.parse::<f64>().ok())
            .map(Json::Num)
            .ok_or_else(|| format!("bad number at byte {}", start))
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        while self.i < self.s.len() {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or_else(|| "bad escape".to_string())?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = self
                                .s
                                .get(self.i..self.i + 4)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .ok_or_else(|| format!("bad \\u escape at byte {}", self.i))?;
                            self.i += 4;
                            let ch = char::from_u32(hex).unwrap_or('\u{fffd}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                _ => out.push(c),
            }
        }
        Err("unterminated string".into())
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = JsonParser {
        s: text.as_bytes(),
        i: 0,
    };
    let v = p.value()?;
    if p.peek().is_some() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// Scenario definitions: which node belongs to which organisation. Taken from
// the scenario descriptions (Topology section), not from the data files.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Mission,
    Infrastructure,
}

struct Org {
    name: &'static str,
    role: Role,
    members: &'static [&'static str],
    /// Ground nodes where the organisation's authority issues bulletins.
    issuers: &'static [&'static str],
}

struct Spec {
    key: &'static str,
    title: &'static str,
    dir: &'static str,
    orgs: &'static [Org],
    /// The provider whose cross-support is agreed late in `cross-support`.
    cross_support_late: &'static str,
}

/// Lunar Communication v1.0.1, "Topology": red base, green rover, yellow
/// Gateway user, orange provider (lrec1, lgs1, lre1), blue provider (lrec2,
/// lgs2, lgs3, lgw, lre2).
const LUNAR: Spec = Spec {
    key: "lunar",
    title: "CCSDS lunar communication",
    dir: "lunar-communication",
    orgs: &[
        Org {
            name: "base",
            role: Role::Mission,
            members: &["lbcc", "lb"],
            issuers: &["lbcc"],
        },
        Org {
            name: "rover",
            role: Role::Mission,
            members: &["lrcc", "lrov"],
            issuers: &["lrcc"],
        },
        Org {
            name: "gateway-user",
            role: Role::Mission,
            members: &["lucc", "lgwu"],
            issuers: &["lucc"],
        },
        Org {
            name: "provider-orange",
            role: Role::Infrastructure,
            members: &["lrec1", "lgs1", "lre1"],
            issuers: &["lrec1"],
        },
        Org {
            name: "provider-blue",
            role: Role::Infrastructure,
            members: &["lrec2", "lgs2", "lgs3", "lgw", "lre2"],
            issuers: &["lrec2"],
        },
    ],
    cross_support_late: "provider-orange",
};

/// Mars Communication v1.0.1, "Topology": red and green rovers with their
/// control centres, white relay coordination centre, orange provider (mrec1,
/// mgs1, mre1), blue provider (mrec2, mgs2, mre2, mre3).
const MARS: Spec = Spec {
    key: "mars",
    title: "CCSDS Mars communication",
    dir: "mars-communication",
    orgs: &[
        Org {
            name: "rover-1",
            role: Role::Mission,
            members: &["mr1c", "mr1"],
            issuers: &["mr1c"],
        },
        Org {
            name: "rover-2",
            role: Role::Mission,
            members: &["mr2c", "mr2"],
            issuers: &["mr2c"],
        },
        Org {
            name: "relay-coordination",
            role: Role::Infrastructure,
            members: &["mrecc"],
            issuers: &["mrecc"],
        },
        Org {
            name: "provider-orange",
            role: Role::Infrastructure,
            members: &["mrec1", "mgs1", "mre1"],
            issuers: &["mrec1"],
        },
        Org {
            name: "provider-blue",
            role: Role::Infrastructure,
            members: &["mrec2", "mgs2", "mre2", "mre3"],
            issuers: &["mrec2"],
        },
    ],
    cross_support_late: "provider-orange",
};

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

struct Node {
    label: String,
    ipn: u64,
    org: usize,
}

struct Contact {
    from: usize,
    to: usize,
    start: f64,
    end: f64,
    rate: f64,
    delay: f64,
}

struct Flow {
    info: String,
    src: usize,
    dst: usize,
    start: f64,
    end: f64,
    adu: f64,
    interval: f64,
    ttl: f64,
    ttl_filled: bool,
}

struct Scenario {
    nodes: Vec<Node>,
    contacts: Vec<Contact>,
    /// The plan the sources route by (planned_contacts.csv); `contacts` is
    /// what actually happened (or the plan itself under --contacts planned).
    planned: Vec<Contact>,
    flows: Vec<Flow>,
    horizon: f64,
    notes: Vec<String>,
}

fn ipn_node(eid: &str) -> Result<u64, String> {
    eid.trim()
        .strip_prefix("ipn:")
        .and_then(|r| r.split('.').next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("not an ipn EID: {}", eid))
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))
}

type RawContact = (usize, usize, f64, f64, f64, f64);

/// Read a CCSDS contacts CSV: header row, then
/// source,destination,start,end,rate,delay,type.
fn read_contacts(
    dir: &Path,
    contacts_file: &str,
    by_label: &HashMap<String, usize>,
) -> Result<Vec<RawContact>, String> {
    let mut raw = Vec::new();
    for (ln, line) in read(&dir.join(contacts_file))?.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("source") {
            continue;
        }
        let f: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if f.len() < 7 {
            return Err(format!("{}:{}: expected 7 fields", contacts_file, ln + 1));
        }
        let idx = |l: &str| {
            by_label
                .get(l)
                .copied()
                .ok_or_else(|| format!("{}:{}: unknown node {}", contacts_file, ln + 1, l))
        };
        let num = |s: &str| {
            s.parse::<f64>()
                .map_err(|_| format!("{}:{}: bad number {}", contacts_file, ln + 1, s))
        };
        raw.push((
            idx(f[0])?,
            idx(f[1])?,
            num(f[2])?,
            num(f[3])?,
            num(f[4])?,
            num(f[5])?,
        ));
    }
    Ok(raw)
}

fn load(root: &Path, spec: &Spec, contacts_file: &str) -> Result<Scenario, String> {
    let dir = root.join(spec.dir).join(VERSION);
    let mut notes = Vec::new();

    // Nodes.
    let nodes_json = parse_json(&read(&dir.join("nodes.json"))?)?;
    let Json::Arr(items) = nodes_json else {
        return Err("nodes.json: expected an array".into());
    };
    let mut nodes = Vec::new();
    for it in &items {
        let label = it
            .str("node_label")
            .ok_or("nodes.json: node_label")?
            .trim()
            .to_string();
        let ipn = ipn_node(it.str("node_id").ok_or("nodes.json: node_id")?)?;
        let org = spec
            .orgs
            .iter()
            .position(|o| o.members.contains(&label.as_str()))
            .ok_or_else(|| {
                format!(
                    "node {} is not assigned to an organisation in the {} table",
                    label, spec.key
                )
            })?;
        nodes.push(Node { label, ipn, org });
    }
    for o in spec.orgs {
        for m in o.members.iter().chain(o.issuers.iter()) {
            if !nodes.iter().any(|n| n.label == *m) {
                return Err(format!(
                    "organisation table names {}, which nodes.json does not define",
                    m
                ));
            }
        }
    }
    let by_label: HashMap<String, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.label.clone(), i))
        .collect();
    let by_ipn: HashMap<u64, usize> = nodes.iter().enumerate().map(|(i, n)| (n.ipn, i)).collect();

    // Contacts. Header row, then source,destination,start,end,rate,delay,type.
    let raw = read_contacts(&dir, contacts_file, &by_label)?;
    let planned_raw = if dir.join("planned_contacts.csv").exists() {
        read_contacts(&dir, "planned_contacts.csv", &by_label)?
    } else {
        raw.clone()
    };
    let horizon = raw
        .iter()
        .filter(|r| r.3 >= 0.0)
        .map(|r| r.3)
        .fold(0.0, f64::max);
    if horizon <= 0.0 {
        return Err("no finite contact end; cannot infer the simulation horizon".into());
    }
    let finish = |raw: Vec<RawContact>| -> Vec<Contact> {
        raw.into_iter()
            .map(|(from, to, start, end, rate, delay)| Contact {
                from,
                to,
                start,
                end: if end < 0.0 { horizon } else { end },
                rate,
                delay,
            })
            .collect()
    };
    let contacts = finish(raw);
    let planned = finish(planned_raw);

    // Traffic.
    let traffic = parse_json(&read(&dir.join("traffic.json"))?)?;
    let Json::Arr(items) = traffic else {
        return Err("traffic.json: expected an array".into());
    };
    let known_ttls: Vec<f64> = items.iter().filter_map(|it| it.num("ttl")).collect();
    let default_ttl = known_ttls.iter().cloned().fold(0.0, f64::max);
    let mut flows = Vec::new();
    for it in &items {
        let info = it.str("info").unwrap_or("").trim().to_string();
        let src_ipn = ipn_node(it.str("src").ok_or("traffic.json: src")?)?;
        let src = *by_ipn
            .get(&src_ipn)
            .ok_or_else(|| format!("traffic.json: unknown source ipn:{}", src_ipn))?;
        let dst_ipn = ipn_node(it.str("dst").ok_or("traffic.json: dst")?)?;
        let dst = *by_ipn
            .get(&dst_ipn)
            .ok_or_else(|| format!("traffic.json: unknown destination ipn:{}", dst_ipn))?;
        let num = |k: &str| {
            it.num(k)
                .ok_or_else(|| format!("traffic.json: {} missing in '{}'", k, info))
        };
        let end = num("end_time")?;
        let (ttl, ttl_filled) = match it.num("ttl") {
            Some(t) => (t, false),
            None => {
                notes.push(format!(
                    "traffic.json entry '{}' has no ttl; using {} d, as every other flow",
                    info,
                    default_ttl / DAY
                ));
                (default_ttl, true)
            }
        };
        let (start, adu, interval) = (num("start_time")?, num("adu_size")?, num("interval")?);
        if interval <= 0.0 || ttl <= 0.0 {
            return Err(format!(
                "traffic.json: non-positive interval or ttl in '{}'",
                info
            ));
        }
        flows.push(Flow {
            info,
            src,
            dst,
            start,
            end: if end < 0.0 { horizon } else { end },
            adu,
            interval,
            ttl,
            ttl_filled,
        });
    }
    Ok(Scenario {
        nodes,
        contacts,
        planned,
        flows,
        horizon,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Bulletin flooding: earliest arrival over the time-varying contact graph.
// ---------------------------------------------------------------------------

/// Earliest arrival of a bulletin of `bytes` at every node, flooded over
/// the contacts from `sources` (node, time). Each hop transmits it at
/// `share` of the contact's rate and must finish within the contact.
fn flood(
    sc: &Scenario,
    out: &[Vec<usize>],
    sources: &[(usize, f64)],
    bytes: f64,
    share: f64,
) -> Vec<f64> {
    let key = |t: f64| (t * 1000.0).round() as u64;
    let mut arr = vec![f64::INFINITY; sc.nodes.len()];
    let mut heap = BinaryHeap::new();
    for &(v, t) in sources {
        if t < arr[v] {
            arr[v] = t;
            heap.push(Reverse((key(t), v)));
        }
    }
    while let Some(Reverse((_, u))) = heap.pop() {
        let t = arr[u];
        for &ci in &out[u] {
            let c = &sc.contacts[ci];
            if t >= c.end {
                continue;
            }
            let done = t.max(c.start) + bytes * 8.0 / (c.rate * share);
            if done > c.end {
                continue;
            }
            let a = done + c.delay;
            if a < arr[c.to] && a < sc.horizon {
                arr[c.to] = a;
                heap.push(Reverse((key(a), c.to)));
            }
        }
    }
    arr
}

fn apply_pending(rx: &mut Receiver<Kem>, pending: &mut Vec<usize>, bulletins: &[Bulletin]) {
    loop {
        pending.sort_by(|&x, &y| {
            (bulletins[x].issuer.as_str(), bulletins[x].seq)
                .cmp(&(bulletins[y].issuer.as_str(), bulletins[y].seq))
        });
        let mut progress = false;
        pending.retain(|&bi| {
            if rx.apply_bulletin::<Sig>(&bulletins[bi]).is_ok() {
                progress = true;
                false
            } else {
                true
            }
        });
        if !progress {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Plan + wait bound
// ---------------------------------------------------------------------------

/// The intervals during which source `s` holds back from non-agreed hops
/// under the plan + wait-bound policy. For every planned contact of `s`, its
/// agreed part (from when `s` knows of the agreement) starts at `a`; `s`
/// holds back from `a - patience` until the planned window ends, as prefer
/// (plan) does. The difference is a contact that fails to show (no actual
/// contact to the same hop overlaps its agreed part): `s` then waits only
/// until `ContactPlan::wait_bound`, when the best plan route avoiding it
/// would deliver, and takes any hop after that.
fn wait_intervals(
    sc: &Scenario,
    s: usize,
    known_time: &dyn Fn(usize, usize) -> f64,
    patience: f64,
    block_bytes: f64,
) -> Vec<(f64, f64)> {
    // The plan as the sender sees it: every planned first hop of `s`, then a
    // free contact from every hop to a virtual "accepted" node. A hop
    // releases (accepts) a bundle once the agreement covers it, which the
    // sender estimates by when it learns of the agreement itself.
    const ACCEPTED: u64 = u64::MAX - 1;
    let mine: Vec<&Contact> = sc.planned.iter().filter(|c| c.from == s).collect();
    let mut plan: Vec<PlanContact> = mine
        .iter()
        .map(|c| PlanContact {
            from: s as u64,
            to: c.to as u64,
            start: c.start.floor() as u64,
            end: c.end.floor() as u64,
            rate: ((c.rate / 8.0) as u64).max(1),
            owlt: c.delay.ceil() as u64,
            confidence: 1.0,
        })
        .collect();
    let mut hops: Vec<usize> = mine.iter().map(|c| c.to).collect();
    hops.sort_unstable();
    hops.dedup();
    for &h in &hops {
        plan.push(PlanContact {
            from: h as u64,
            to: ACCEPTED,
            start: 0,
            end: u64::MAX / 4,
            rate: u64::MAX / 4,
            owlt: 0,
            confidence: 1.0,
        });
    }
    let plan = ContactPlan::new(plan);
    let release = |node: u64, t: u64| -> u64 {
        if node == ACCEPTED || node == s as u64 {
            return t;
        }
        let k = known_time(s, node as usize);
        if k.is_finite() {
            t.max(k.ceil() as u64)
        } else {
            u64::MAX / 8
        }
    };
    let bytes = block_bytes.ceil() as u64;
    mine.iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let a = c.start.max(known_time(s, c.to));
            if !(a.is_finite() && a < c.end) {
                return None; // not an agreed contact: nothing to wait for
            }
            let shows = sc
                .contacts
                .iter()
                .any(|x| x.from == s && x.to == c.to && x.start < c.end && x.end > a);
            let until = if shows {
                c.end
            } else {
                // Failed to start: wait until the best plan route that
                // avoids it would deliver, never past its planned end.
                plan.wait_bound(s as u64, ACCEPTED, a as u64, bytes, i, |_| true, release)
                    .map(|t| t as f64)
                    .unwrap_or(c.end)
                    .min(c.end)
                    .max(a)
            };
            Some((a - patience, until))
        })
        .collect()
}

/// Remove a fraction `frac` of the actual cross-collective contacts, chosen
/// by a hash of each contact (same choice on every run). The plan keeps
/// them: these are planned contacts that never come.
fn drop_contacts(mut sc: Scenario, frac: f64) -> Scenario {
    if frac <= 0.0 {
        return sc;
    }
    let before = sc.contacts.len();
    let nodes = &sc.nodes;
    sc.contacts.retain(|c| {
        if nodes[c.from].org == nodes[c.to].org {
            return true;
        }
        let mut x = (c.from as u64) << 40 ^ (c.to as u64) << 20 ^ c.start.to_bits();
        // splitmix64 finaliser
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        (x >> 11) as f64 / (1u64 << 53) as f64 >= frac
    });
    let dropped = before - sc.contacts.len();
    sc.notes.push(format!(
        "--drop {}: {} actual cross-collective contacts removed (still in the plan)",
        frac, dropped
    ));
    sc
}

/// `[t0, t1)` minus a list of intervals, as sorted disjoint pieces.
fn subtract(t0: f64, t1: f64, cut: &[(f64, f64)]) -> Vec<(f64, f64)> {
    let mut pieces = vec![(t0, t1)];
    for &(a, b) in cut {
        let mut next = Vec::with_capacity(pieces.len() + 1);
        for (x, y) in pieces {
            if b <= x || a >= y {
                next.push((x, y));
                continue;
            }
            if x < a {
                next.push((x, a));
            }
            if b < y {
                next.push((b, y));
            }
        }
        pieces = next;
    }
    pieces.retain(|(x, y)| x < y);
    pieces
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Policy {
    Blind,
    BulletinOnly,
    CertInBundle,
    SelfAuthAny,
    SelfAuthAgreed,
    SelfAuthPrefer,
    SelfAuthPlan,
    SelfAuthWait,
    SelfAuthStaple,
}

const POLICIES: [Policy; 9] = [
    Policy::Blind,
    Policy::BulletinOnly,
    Policy::CertInBundle,
    Policy::SelfAuthAny,
    Policy::SelfAuthAgreed,
    Policy::SelfAuthPrefer,
    Policy::SelfAuthPlan,
    Policy::SelfAuthWait,
    Policy::SelfAuthStaple,
];

impl Policy {
    fn name(self) -> &'static str {
        match self {
            Policy::Blind => "blind",
            Policy::BulletinOnly => "bulletin-only",
            Policy::CertInBundle => "certificate in bundle",
            Policy::SelfAuthAny => "self-auth, any hop",
            Policy::SelfAuthAgreed => "self-auth, agreed hop",
            Policy::SelfAuthPrefer => "self-auth, prefer agreed",
            Policy::SelfAuthPlan => "self-auth, prefer (plan)",
            Policy::SelfAuthWait => "self-auth, wait bound",
            Policy::SelfAuthStaple => "self-auth + staple",
        }
    }
    fn short(self) -> &'static str {
        match self {
            Policy::Blind => "blind",
            Policy::BulletinOnly => "bull-only",
            Policy::CertInBundle => "cert",
            Policy::SelfAuthAny => "sa-any",
            Policy::SelfAuthAgreed => "sa-agreed",
            Policy::SelfAuthPrefer => "sa-prefer",
            Policy::SelfAuthPlan => "sa-plan",
            Policy::SelfAuthWait => "sa-wait",
            Policy::SelfAuthStaple => "sa-staple",
        }
    }
    fn holds(self) -> bool {
        matches!(
            self,
            Policy::SelfAuthAny
                | Policy::SelfAuthAgreed
                | Policy::SelfAuthPrefer
                | Policy::SelfAuthPlan
                | Policy::SelfAuthWait
                | Policy::SelfAuthStaple
        )
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fate {
    At(f64),
    Expired,
    Open, // not delivered when the plan ends, TTL not yet run out
}

/// One sampled block of a flow: everything the flow generates in
/// [created, created + step), offered as a unit.
struct Job {
    src: usize,
    dst: usize,
    created: f64,
    bytes: f64,
    deadline: f64,
    undelivered: Fate,
}

/// A stretch of time during which the source transmits on one link.
#[derive(Clone, Copy)]
struct Seg {
    t0: f64,
    t1: f64,
    rate: f64,
    delay: f64,
    relay: usize,
}

/// One transmitter per source: in every instant, use the fastest usable link.
fn single_radio(cands: &[Seg]) -> Vec<Seg> {
    let mut cuts: Vec<f64> = cands.iter().flat_map(|c| [c.t0, c.t1]).collect();
    cuts.sort_by(|a, b| a.total_cmp(b));
    cuts.dedup();
    let mut out: Vec<Seg> = Vec::new();
    for w in cuts.windows(2) {
        let (a, b) = (w[0], w[1]);
        let best = cands
            .iter()
            .filter(|c| c.t0 <= a && c.t1 >= b)
            .max_by(|x, y| x.rate.total_cmp(&y.rate).then(y.relay.cmp(&x.relay)));
        if let Some(c) = best {
            if let Some(last) = out.last_mut() {
                if last.t1 == a
                    && last.relay == c.relay
                    && last.rate == c.rate
                    && last.delay == c.delay
                {
                    last.t1 = b;
                    continue;
                }
            }
            out.push(Seg { t0: a, t1: b, ..*c });
        }
    }
    out
}

struct Served {
    peak_backlog: f64,
    /// (from, until, bytes) held at the boundary awaiting authorization.
    held: Vec<(f64, f64, f64)>,
}

/// FIFO fluid service of one source's blocks over its usable links.
/// `release(relay)` is when that relay can authorize the source (0 for
/// policies that never hold). A block is delivered when its last byte arrives
/// and every relay that took part of it can authorize the source.
fn serve(
    jobs: &[Job],
    order: &[usize],
    segs: &[Seg],
    release: &dyn Fn(usize) -> f64,
    fate: &mut [Fate],
    last_hop: &mut [Option<(usize, f64)>],
) -> Served {
    let mut q: std::collections::VecDeque<(usize, f64, f64)> = std::collections::VecDeque::new();
    let mut next = 0usize;
    let mut backlog = 0.0f64;
    let mut peak = 0.0f64;
    let mut held = Vec::new();
    for &j in order {
        fate[j] = jobs[j].undelivered;
    }
    for seg in segs {
        let bps = seg.rate / 8.0;
        let mut t = seg.t0;
        loop {
            while next < order.len() && jobs[order[next]].created <= t {
                let j = order[next];
                q.push_back((j, jobs[j].bytes, 0.0));
                backlog += jobs[j].bytes;
                peak = peak.max(backlog);
                next += 1;
            }
            while let Some(&(j, rem, _)) = q.front() {
                if jobs[j].deadline <= t {
                    backlog -= rem;
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.is_empty() {
                if next < order.len() && jobs[order[next]].created < seg.t1 {
                    t = jobs[order[next]].created;
                    continue;
                }
                break;
            }
            // Serve up to the end of the segment or the next arrival,
            // whichever is first, so the backlog is exact at every arrival.
            let until = match order.get(next) {
                Some(&j) if jobs[j].created < seg.t1 => jobs[j].created,
                _ => seg.t1,
            };
            let cap = (until - t) * bps;
            let front = q.front_mut().unwrap();
            front.2 = front.2.max(release(seg.relay));
            if front.1 <= cap {
                let (j, rem, rel) = *front;
                q.pop_front();
                backlog -= rem;
                let tf = t + rem / bps;
                let arrival = tf + seg.delay;
                let done = arrival.max(rel);
                last_hop[j] = Some((seg.relay, arrival));
                if done < jobs[j].deadline {
                    fate[j] = Fate::At(done);
                }
                if rel > arrival {
                    held.push((arrival, rel.min(jobs[j].deadline), jobs[j].bytes));
                }
                t = tf;
            } else {
                front.1 -= cap;
                backlog -= cap;
                t = until;
                if until >= seg.t1 {
                    break;
                }
            }
        }
    }
    while next < order.len() {
        backlog += jobs[order[next]].bytes;
        peak = peak.max(backlog);
        next += 1;
    }
    Served {
        peak_backlog: peak,
        held,
    }
}

/// Hindsight with contention: one source's blocks, in creation order, each
/// placed on whichever actually-happening first-hop contact gives it the
/// earliest acceptance (arrival, or later if the hop must wait to
/// authorize), on the source's single radio, sharing its time with the
/// blocks already placed. A feasible schedule that knows the future, so it
/// is not a lower bound (a block-by-block greedy is not optimal), but it
/// pays for contention where the oracle does not.
fn hindsight(
    jobs: &[Job],
    order: &[usize],
    contacts: &[&Contact],
    accept_at: &dyn Fn(usize) -> f64,
) -> Vec<(usize, Option<f64>)> {
    // Busy radio intervals, sorted and merged.
    let mut busy: Vec<(f64, f64)> = Vec::new();
    let mut out = Vec::with_capacity(order.len());
    // Fill `bytes` at `bps` into the free time of [from, to); return the
    // finish time and the pieces used, or None if it does not fit.
    let fill = |busy: &[(f64, f64)], from: f64, to: f64, bytes: f64, bps: f64| {
        let mut need = bytes / bps;
        let mut t = from;
        let mut used = Vec::new();
        let mut k = busy.partition_point(|&(_, e)| e <= t);
        while need > 0.0 && t < to {
            let gap_end = match busy.get(k) {
                Some(&(b0, b1)) if b0 <= t => {
                    t = b1;
                    k += 1;
                    continue;
                }
                Some(&(b0, _)) => b0.min(to),
                None => to,
            };
            let take = (gap_end - t).min(need);
            if take > 0.0 {
                used.push((t, t + take));
                need -= take;
                t += take;
            }
            if need > 0.0 {
                t = gap_end;
            }
        }
        (need <= 1e-9).then_some((t, used))
    };
    for &j in order {
        let jb = &jobs[j];
        let mut best: Option<(f64, Vec<(f64, f64)>)> = None;
        for c in contacts {
            if c.end <= jb.created {
                continue;
            }
            let from = c.start.max(jb.created);
            if let Some((finish, used)) = fill(&busy, from, c.end, jb.bytes, c.rate / 8.0) {
                let accepted = (finish + c.delay).max(accept_at(c.to));
                if accepted < jb.deadline && best.as_ref().is_none_or(|b| accepted < b.0) {
                    best = Some((accepted, used));
                }
            }
        }
        match best {
            Some((t, used)) => {
                busy.extend(used);
                busy.sort_by(|a, b| a.0.total_cmp(&b.0));
                let mut merged: Vec<(f64, f64)> = Vec::with_capacity(busy.len());
                for (a, b) in busy.drain(..) {
                    match merged.last_mut() {
                        Some(m) if a <= m.1 + 1e-9 => m.1 = m.1.max(b),
                        _ => merged.push((a, b)),
                    }
                }
                busy = merged;
                out.push((j, Some(t)));
            }
            None => out.push((j, None)),
        }
    }
    out
}

fn peak_of(intervals: &[(f64, f64, f64)]) -> f64 {
    let mut ev: Vec<(f64, f64)> = intervals
        .iter()
        .flat_map(|&(a, b, x)| [(a, x), (b, -x)])
        .collect();
    ev.sort_by(|x, y| x.0.total_cmp(&y.0).then(x.1.total_cmp(&y.1)));
    let (mut cur, mut peak) = (0.0f64, 0.0f64);
    for (_, d) in ev {
        cur += d;
        peak = peak.max(cur);
    }
    peak
}

struct Stats {
    latencies: Vec<f64>, // hours, delivered only
    expired: usize,
    open: usize,
}

impl Stats {
    fn new() -> Self {
        Stats {
            latencies: Vec::new(),
            expired: 0,
            open: 0,
        }
    }
    fn add(&mut self, created: f64, fate: Fate) {
        match fate {
            Fate::At(t) => self.latencies.push((t - created) / HOUR),
            Fate::Expired => self.expired += 1,
            Fate::Open => self.open += 1,
        }
    }
    fn sorted(&self) -> Vec<f64> {
        let mut v = self.latencies.clone();
        v.sort_by(|a, b| a.total_cmp(b));
        v
    }
    fn pct(&self, p: f64) -> f64 {
        let v = self.sorted();
        if v.is_empty() {
            return 0.0;
        }
        v[((v.len() - 1) as f64 * p).round() as usize]
    }
    fn mean(&self) -> f64 {
        if self.latencies.is_empty() {
            0.0
        } else {
            self.latencies.iter().sum::<f64>() / self.latencies.len() as f64
        }
    }
}

fn fmt_dur(h: f64) -> String {
    if h >= 48.0 {
        format!("{:.1} d", h / 24.0)
    } else if h >= 1.0 {
        format!("{:.1} h", h)
    } else {
        format!("{:.0} min", h * 60.0)
    }
}

fn fmt_bytes(b: f64) -> String {
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else {
        format!("{:.0} kB", b / 1e3)
    }
}

fn print_table(rows: &[(Policy, &Stats)], quiet: bool) {
    if quiet {
        return;
    }
    println!("  policy                    delivered  expired  open      mean     median        p90        max");
    for (p, s) in rows {
        println!(
            "  {:<25} {:>9}  {:>7}  {:>4}  {:>8}  {:>9}  {:>9}  {:>9}",
            p.name(),
            s.latencies.len(),
            s.expired,
            s.open,
            fmt_dur(s.mean()),
            fmt_dur(s.pct(0.5)),
            fmt_dur(s.pct(0.9)),
            fmt_dur(s.pct(1.0))
        );
    }
}

struct Opts {
    peer_day: f64,
    contacts: String,
    sample: f64,
    /// Overrides the spec's late provider in `cross-support`.
    late: Option<String>,
    /// Algorithm-suite sizes for the per-bundle overhead.
    suite: SuiteSizes,
    suite_name: &'static str,
    /// Scale factor on every flow's ADU size.
    load: f64,
    /// `prefer agreed`: how long (hours) a source waits for an agreed hop
    /// before using another.
    patience: f64,
    /// Share of a contact's rate a bulletin gets (`--bulletin-share`; 1 =
    /// sent at full rate, ahead of data).
    bulletin_share: f64,
    /// Storage per relay, bytes (`--relay-cap-gb`; 0 = report only).
    relay_cap: f64,
    /// Day a revocation of one scored source is issued (`--revoke-day`).
    revoke_day: f64,
    /// Day the scored sources' membership bulletins are issued (`--join-day`;
    /// 0 = provisioned before deployment): nodes that join late.
    join_day: f64,
    /// Fraction of actual cross-collective contacts removed (`--drop`), to
    /// test policies against planned contacts that never come.
    drop: f64,
    /// Sweep mode: print nothing, return the summary.
    quiet: bool,
}

/// One policy's summary for a sweep row.
struct Summary {
    policy: Policy,
    win_blocks: usize,
    win_delivered: usize,
    win_expired: usize,
    win_mean_h: f64,
    all_mean_h: f64,
    peak_backlog: f64,
    peak_held: f64,
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Federation,
    CrossSupport,
}

fn run(spec: &Spec, sc: &Scenario, case: Case, o: &Opts) -> Vec<Summary> {
    let n = sc.nodes.len();
    let t_peer = o.peer_day * DAY;
    let org_of = |i: usize| sc.nodes[i].org;
    let late_infra: Vec<usize> = match case {
        Case::Federation => (0..spec.orgs.len())
            .filter(|&k| spec.orgs[k].role == Role::Infrastructure)
            .collect(),
        Case::CrossSupport => {
            let want = o.late.as_deref().unwrap_or(spec.cross_support_late);
            match spec.orgs.iter().position(|g| {
                g.role == Role::Infrastructure && (g.name == want || g.name.ends_with(want))
            }) {
                Some(k) => vec![k],
                None => {
                    eprintln!(
                        "--late {}: no infrastructure collective of that name in {}",
                        want, spec.key
                    );
                    std::process::exit(2)
                }
            }
        }
    };

    say!(
        o,
        "=============================================================="
    );
    say!(
        o,
        "scenario: {} {} ({} contacts), case: {}, agreement day {}",
        spec.title,
        VERSION,
        o.contacts,
        if case == Case::Federation {
            "federation"
        } else {
            "cross-support"
        },
        o.peer_day
    );
    say!(
        o,
        "=============================================================="
    );
    for note in &sc.notes {
        say!(o, "note: {}", note);
    }

    // ---- topology and boundary sources ---------------------------------------
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (ci, c) in sc.contacts.iter().enumerate() {
        out[c.from].push(ci);
    }
    let boundary_src: Vec<bool> = (0..n)
        .map(|s| {
            let nb: HashSet<usize> = out[s].iter().map(|&ci| sc.contacts[ci].to).collect();
            !nb.is_empty() && nb.iter().all(|&r| org_of(r) != org_of(s))
        })
        .collect();

    let cross = sc
        .contacts
        .iter()
        .filter(|c| org_of(c.from) != org_of(c.to))
        .count();
    say!(
        o,
        "{} nodes in {} collectives, {:.1} days, {} directional contacts ({} cross-collective)",
        n,
        spec.orgs.len(),
        sc.horizon / DAY,
        sc.contacts.len(),
        cross
    );
    for (k, g) in spec.orgs.iter().enumerate() {
        let peering = if g.role == Role::Mission {
            "mission".to_string()
        } else if late_infra.contains(&k) {
            format!("infrastructure, agrees with missions on day {}", o.peer_day)
        } else {
            "infrastructure, pre-peered with missions".to_string()
        };
        say!(
            o,
            "  {:<19} {:<30} {}",
            g.name,
            g.members.join(" "),
            peering
        );
    }
    say!(o);

    // ---- collectives, identities, bulletins ----------------------------------
    let mut auth: Vec<Authority<Sig>> = spec
        .orgs
        .iter()
        .enumerate()
        .map(|(k, g)| Authority::<Sig>::new(g.name, &[40 + k as u8; 32]))
        .collect();
    let roots: Vec<Vec<u8>> = auth.iter().map(|a| a.root_public_key().to_vec()).collect();
    let identities: Vec<Identity<Sig>> = (0..n)
        .map(|i| {
            Identity::<Sig>::incept_with_ipn(&seed_bytes(i, 1), &seed_bytes(i, 2), sc.nodes[i].ipn)
        })
        .collect();
    let ids: Vec<NodeId> = identities.iter().map(|id| id.node_id()).collect();
    let name_of = |i: usize| SourceName::Ipn(sc.nodes[i].ipn);
    let members_of = |k: usize| -> Vec<usize> { (0..n).filter(|&i| org_of(i) == k).collect() };
    let issuers_of = |k: usize| -> Vec<usize> {
        spec.orgs[k]
            .issuers
            .iter()
            .map(|l| sc.nodes.iter().position(|x| x.label == *l).unwrap())
            .collect()
    };

    let mut bulletins: Vec<Bulletin> = Vec::new();
    let mut inject: Vec<Vec<(usize, f64)>> = Vec::new();
    let mut member_b = vec![0usize; n];
    for i in 0..n {
        member_b[i] = bulletins.len();
        bulletins.push(auth[org_of(i)].announce_member(&ids[i], Some(sc.nodes[i].ipn), &[]));
        // A node that joins late (--join-day) has its membership issued then;
        // until it is, no copy exists anywhere, stapled or flooded.
        let issued = if boundary_src[i] {
            o.join_day * DAY
        } else {
            0.0
        };
        inject.push(
            members_of(org_of(i))
                .into_iter()
                .map(|m| (m, issued))
                .collect(),
        );
    }
    // Peering, both directions. Early pairs are provisioned before deployment
    // (each side's nodes carry the grant and the peer's member list); late
    // pairs are agreed on the ground on the agreement day and must flood out.
    // Missions do not peer with each other: no scored flow needs it.
    for a in 0..spec.orgs.len() {
        for b in (a + 1)..spec.orgs.len() {
            let (ra, rb) = (spec.orgs[a].role, spec.orgs[b].role);
            if ra == Role::Mission && rb == Role::Mission {
                continue;
            }
            let late = (ra == Role::Mission && late_infra.contains(&b))
                || (rb == Role::Mission && late_infra.contains(&a));
            for (x, y) in [(a, b), (b, a)] {
                let (at, holders) = if late {
                    (t_peer, issuers_of(x))
                } else {
                    (0.0, members_of(x))
                };
                bulletins.push(auth[x].announce_peer(spec.orgs[y].name, &roots[y]));
                inject.push(holders.iter().map(|&h| (h, at)).collect());
                for m in members_of(y) {
                    let issued = if boundary_src[m] {
                        o.join_day * DAY
                    } else {
                        0.0
                    };
                    inject[member_b[m]].extend(holders.iter().map(|&h| (h, at.max(issued))));
                }
            }
        }
    }

    // ---- flood, then replay arrivals into each node's trust store ------------
    // Bulletins are traffic too: each is sent at its real size for the
    // suite (root signature, ML-KEM key in memberships) at the share of the
    // link rate --bulletin-share gives it (1 = full priority).
    let bulletin_bytes = |b: &Bulletin| -> f64 {
        let base = encode_bulletin(b).len() - b.signature.len() + o.suite.op_sig;
        (match &b.body {
            BulletinBody::Membership { kem_public_key, .. } => {
                base - kem_public_key.len() + self_auth_dtn::crypto::sizes::ML_KEM_1024_PK + 2
            }
            BulletinBody::Peering { peer_root_key, .. } => {
                base - peer_root_key.len() + o.suite.op_pk + 2
            }
            BulletinBody::Revocation { .. } => base,
        }) as f64
    };
    let arrivals: Vec<Vec<f64>> = inject
        .iter()
        .zip(&bulletins)
        .map(|(src, b)| flood(sc, &out, src, bulletin_bytes(b), o.bulletin_share))
        .collect();
    let sources: Vec<usize> = (0..n).filter(|&s| boundary_src[s]).collect();
    // auth_at[(r, s)]: first time r can authorize s.
    // known_at[(s, k)]: first time s's own trust store lists collective k as
    // a peer, i.e. when the sender itself learns of the agreement.
    let mut auth_at: HashMap<(usize, usize), f64> = HashMap::new();
    let mut known_at: HashMap<(usize, usize), f64> = HashMap::new();
    // peer_at[(r, k)]: first time r's trust store holds collective k's root
    // (own or peered): when r can check a membership bulletin k issued,
    // such as one stapled to a bundle.
    let mut peer_at: HashMap<(usize, usize), f64> = HashMap::new();
    let arrivals_at = |r: usize| -> Vec<(f64, usize)> {
        let mut ev: Vec<(f64, usize)> = (0..bulletins.len())
            .filter(|&bi| arrivals[bi][r].is_finite())
            .map(|bi| (arrivals[bi][r], bi))
            .collect();
        ev.sort_by(|x, y| x.0.total_cmp(&y.0).then(x.1.cmp(&y.1)));
        ev
    };
    for r in 0..n {
        let ev = arrivals_at(r);
        let (_, dk) = Kem::keygen(&seed_bytes(r, 3));
        let mut rx = Receiver::<Kem>::new(
            TrustStore::new(spec.orgs[org_of(r)].name, &roots[org_of(r)]),
            dk,
        );
        let mut pending = Vec::new();
        let mut k = 0;
        while k < ev.len() {
            let t = ev[k].0;
            while k < ev.len() && ev[k].0 == t {
                pending.push(ev[k].1);
                k += 1;
            }
            apply_pending(&mut rx, &mut pending, &bulletins);
            for &s in &sources {
                if org_of(s) != org_of(r)
                    && !auth_at.contains_key(&(r, s))
                    && rx.trust().authorize(&ids[s], &name_of(s)).is_ok()
                {
                    auth_at.insert((r, s), t);
                }
            }
            let peers: Vec<String> = rx.trust().peers().iter().map(|p| p.to_string()).collect();
            for (kk, g) in spec.orgs.iter().enumerate() {
                if peers.iter().any(|p| p == g.name) {
                    peer_at.entry((r, kk)).or_insert(t);
                    if boundary_src[r] {
                        known_at.entry((r, kk)).or_insert(t);
                    }
                }
            }
        }
    }
    let auth_time = |r: usize, s: usize| auth_at.get(&(r, s)).copied().unwrap_or(f64::INFINITY);
    // With the membership stapled to the bundle, r authorizes s as soon as
    // it holds s's collective's root, without waiting for the bulletin.
    // The staple exists only once the membership is issued (--join-day).
    let staple_time = |r: usize, s: usize| {
        auth_time(r, s).min(
            peer_at
                .get(&(r, org_of(s)))
                .copied()
                .unwrap_or(f64::INFINITY)
                .max(o.join_day * DAY),
        )
    };
    let known_time = |s: usize, r: usize| {
        known_at
            .get(&(s, org_of(r)))
            .copied()
            .unwrap_or(f64::INFINITY)
    };

    // ---- traffic --------------------------------------------------------------
    let mut jobs: Vec<Job> = Vec::new();
    let mut excluded: Vec<&str> = Vec::new();
    say!(
        o,
        "flows scored (every next hop of the source is in another collective)"
    );
    say!(
        o,
        "  {:<34} {:>7} {:>6} {:>7} {:>9} {:>5} {:>8}  first-hop links",
        "flow",
        "ADU B",
        "every",
        "blocks",
        "rate",
        "TTL",
        "sig/ADU"
    );
    for f in &sc.flows {
        if !boundary_src[f.src] {
            excluded.push(&f.info);
            continue;
        }
        let step = f.interval.max(o.sample);
        let adu = (f.adu * o.load).round();
        let ovh = bundle_overhead(&o.suite, 0, false, 0, adu as usize, false) as f64;
        let per_block = step / f.interval * (adu + ovh);
        let mut t = f.start;
        let mut count = 0;
        while t < f.end && t < sc.horizon {
            let expiry = t + f.ttl;
            jobs.push(Job {
                src: f.src,
                dst: f.dst,
                created: t,
                bytes: per_block,
                deadline: expiry.min(sc.horizon),
                undelivered: if expiry <= sc.horizon {
                    Fate::Expired
                } else {
                    Fate::Open
                },
            });
            count += 1;
            t += step;
        }
        let mut links: Vec<String> = out[f.src]
            .iter()
            .map(|&ci| {
                format!(
                    "{} {}",
                    sc.nodes[sc.contacts[ci].to].label,
                    rate_str(sc.contacts[ci].rate)
                )
            })
            .collect();
        links.sort();
        links.dedup();
        say!(
            o,
            "  {:<34} {:>7} {:>5}s {:>7} {:>9} {:>3} d {:>7.1}%  {}{}",
            f.info,
            adu as u64,
            f.interval,
            count,
            rate_str((adu + ovh) * 8.0 / f.interval),
            f.ttl / DAY,
            ovh / adu * 100.0,
            links.join(", "),
            if f.ttl_filled { "  (ttl filled)" } else { "" }
        );
    }
    say!(
        o,
        "  one block per flow every max(interval, {} min); rate includes the compact bundle overhead ({})",
        o.sample / 60.0,
        o.suite_name
    );
    {
        let full = bundle_overhead(&o.suite, 0, true, 12, 1, false) as f64;
        let compact = bundle_overhead(&o.suite, 0, false, 12, 1, false) as f64;
        let pairs: HashSet<(usize, usize)> = sources
            .iter()
            .flat_map(|&s| out[s].iter().map(move |&ci| (s, ci)))
            .map(|(s, ci)| (s, sc.contacts[ci].to))
            .collect();
        let total: f64 = jobs.iter().map(|j| j.bytes).sum();
        say!(
            o,
            "  first-contact identity material: +{} once per (source, hop) pair; {} pairs, {} in all, against {} of traffic",
            fmt_bytes(full - compact),
            pairs.len(),
            fmt_bytes((full - compact) * pairs.len() as f64),
            fmt_bytes(total)
        );
    }
    if !excluded.is_empty() {
        say!(
            o,
            "  excluded, no trust boundary at the first hop: {}",
            excluded.join("; ")
        );
    }
    say!(o);

    // ---- serve each source under each policy ---------------------------------
    // Largest block per source: the size the wait bound plans for.
    let mut typical_block = vec![0.0f64; n];
    for jb in &jobs {
        typical_block[jb.src] = typical_block[jb.src].max(jb.bytes);
    }
    let mut fate: HashMap<Policy, Vec<Fate>> = HashMap::new();
    let mut hop: HashMap<Policy, Vec<Option<(usize, f64)>>> = HashMap::new();
    let mut peak_src: BTreeMap<(usize, usize), f64> = BTreeMap::new(); // (source, policy idx)
    let mut peak_held: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    for (pi, &p) in POLICIES.iter().enumerate() {
        let mut fv = vec![Fate::Open; jobs.len()];
        let mut hv = vec![None; jobs.len()];
        for &s in &sources {
            let mut order: Vec<usize> = (0..jobs.len()).filter(|&j| jobs[j].src == s).collect();
            if order.is_empty() {
                continue;
            }
            order.sort_by(|&a, &b| jobs[a].created.total_cmp(&jobs[b].created).then(a.cmp(&b)));
            // Stretches during which the source knows a hop is agreed.
            let agreed: Vec<(f64, f64)> = out[s]
                .iter()
                .map(|&ci| {
                    let c = &sc.contacts[ci];
                    (c.start.max(known_time(s, c.to)), c.end)
                })
                .filter(|(a, e)| a < e)
                .collect();
            let patience = o.patience * HOUR;
            let agreed_soon = |t: f64| agreed.iter().any(|&(a, e)| a <= t + patience && e > t);
            // The same look-ahead over the contact *plan*: what a real
            // source knows. Executed on the contacts that actually happen, a
            // planned agreed contact that never comes is discovered only
            // when it fails to start (map against world).
            let agreed_plan: Vec<(f64, f64)> = sc
                .planned
                .iter()
                .filter(|c| c.from == s)
                .map(|c| (c.start.max(known_time(s, c.to)), c.end))
                .filter(|(a, e)| a < e)
                .collect();
            let agreed_soon_plan =
                |t: f64| agreed_plan.iter().any(|&(a, e)| a <= t + patience && e > t);
            // Plan + wait bound: the sender waits for each planned agreed
            // contact from `patience` before it until it starts. If it does
            // not start, the sender keeps waiting only until the library's
            // wait bound (the best plan route that avoids it would deliver by
            // then; at most the end of its window) and then takes any hop.
            // Non-agreed time is usable outside these waiting intervals.
            let blocked: Vec<(f64, f64)> = if p == Policy::SelfAuthWait {
                wait_intervals(sc, s, &known_time, patience, typical_block[s])
            } else {
                Vec::new()
            };
            let seg = |c: &Contact, t0: f64, t1: f64| Seg {
                t0,
                t1,
                rate: c.rate,
                delay: c.delay,
                relay: c.to,
            };
            let cands: Vec<Seg> = out[s]
                .iter()
                .flat_map(|&ci| {
                    let c = &sc.contacts[ci];
                    let known = c.start.max(known_time(s, c.to));
                    let mut v = Vec::new();
                    match p {
                        Policy::Blind | Policy::SelfAuthAny => v.push(seg(c, c.start, c.end)),
                        Policy::BulletinOnly => {
                            v.push(seg(c, c.start.max(auth_time(c.to, s)), c.end))
                        }
                        // No self-certifying binding: a hop that cannot
                        // check the operator's certificate yet cannot accept
                        // the bundle at all, so the sender waits as under
                        // bulletin-only, for the peering root only.
                        Policy::CertInBundle => {
                            v.push(seg(c, c.start.max(staple_time(c.to, s)), c.end))
                        }
                        Policy::SelfAuthAgreed => v.push(seg(c, known, c.end)),
                        Policy::SelfAuthPrefer | Policy::SelfAuthStaple => {
                            // The agreed part, always; the part before the
                            // sender knows of an agreement only if no agreed
                            // hop is reachable within the patience.
                            v.push(seg(c, known, c.end));
                            if c.start < known && !agreed_soon(c.start) {
                                v.push(seg(c, c.start, known.min(c.end)));
                            }
                        }
                        Policy::SelfAuthPlan => {
                            v.push(seg(c, known, c.end));
                            if c.start < known && !agreed_soon_plan(c.start) {
                                v.push(seg(c, c.start, known.min(c.end)));
                            }
                        }
                        Policy::SelfAuthWait => {
                            v.push(seg(c, known, c.end));
                            for (a, b) in subtract(c.start, known.min(c.end), &blocked) {
                                v.push(seg(c, a, b));
                            }
                        }
                    }
                    v.into_iter().filter(|g| g.t0 < g.t1)
                })
                .collect();
            let segs = single_radio(&cands);
            let release = |r: usize| match p {
                Policy::SelfAuthStaple => staple_time(r, s),
                _ if p.holds() => auth_time(r, s),
                _ => 0.0,
            };
            let served = serve(&jobs, &order, &segs, &release, &mut fv, &mut hv);
            peak_src.insert((s, pi), served.peak_backlog);
            peak_held.insert((s, pi), peak_of(&served.held));
        }
        fate.insert(p, fv);
        hop.insert(p, hv);
    }

    // In window: under any-hop transmission, the hop that took the block
    // could not yet authorize its source when it arrived.
    let in_window: Vec<bool> = (0..jobs.len())
        .map(|j| match hop[&Policy::Blind][j] {
            Some((r, a)) => auth_time(r, jobs[j].src) > a,
            None => false,
        })
        .collect();

    // Real bundles for the any-hop self-auth path. Each receiver sees its
    // bulletin arrivals and bundle arrivals interleaved in time order, so its
    // own verdict at each arrival must match the trust replay above.
    let mut real_rx: Vec<Receiver<Kem>> = (0..n)
        .map(|i| {
            let (_, dk) = Kem::keygen(&seed_bytes(i, 4));
            Receiver::new(
                TrustStore::new(spec.orgs[org_of(i)].name, &roots[org_of(i)]),
                dk,
            )
        })
        .collect();
    let mut accepted: HashMap<(usize, usize), usize> = HashMap::new();
    let mut held_pairs: HashMap<(usize, usize), usize> = HashMap::new();
    let mut held_at_accept = 0usize;
    for (r, rx) in real_rx.iter_mut().enumerate() {
        // (time, 0 = bulletin / 1 = bundle, index); bulletins first on ties.
        let mut ev: Vec<(f64, u8, usize)> = arrivals_at(r)
            .into_iter()
            .map(|(t, bi)| (t, 0, bi))
            .collect();
        for (j, h) in hop[&Policy::SelfAuthAny].iter().enumerate() {
            if let Some((rr, a)) = *h {
                if rr == r {
                    ev.push((a, 1, j));
                }
            }
        }
        ev.sort_by(|x, y| x.0.total_cmp(&y.0).then(x.1.cmp(&y.1)).then(x.2.cmp(&y.2)));
        let mut pending = Vec::new();
        for (t, kind, idx) in ev {
            if kind == 0 {
                pending.push(idx);
                apply_pending(rx, &mut pending, &bulletins);
                continue;
            }
            let s = jobs[idx].src;
            let bundle = Sender::new(&identities[s], name_of(s)).send_plain(b"block");
            assert_eq!(
                verify_binding::<Sig>(&bundle)
                    .expect("binding verifies from the bundle alone")
                    .0,
                ids[s]
            );
            let verdict = rx.accept_at::<Sig>(&bundle, t as u64).expect("accept");
            assert_eq!(
                verdict.is_authorized(),
                auth_time(r, s) <= t,
                "trust replay and receiver disagree"
            );
            if !verdict.is_authorized() {
                held_at_accept += 1;
                *held_pairs.entry((r, s)).or_default() += 1;
            }
            *accepted.entry((r, s)).or_default() += 1;
        }
    }

    // ---- revocation propagation ------------------------------------------------
    // Each scored source in turn is revoked (key compromise, effective at
    // once) on --revoke-day by its collective's issuers, the bulletin
    // flooded at its real size. A boundary hop that took the source's
    // bundles under any-hop keeps accepting them as from a member until the
    // revocation reaches it: the exposure window.
    {
        let issued = o.revoke_day * DAY;
        say!(
            o,
            "revocation issued day {:.1}: time to reach each hop that took the source's bundles, and blocks accepted as authorized in between",
            o.revoke_day
        );
        say!(
            o,
            "  {:<8} {:>6} {:>10} {:>10} {:>8}",
            "source",
            "hops",
            "slowest",
            "mean",
            "exposed"
        );
        for &victim in &sources {
            let rev = auth[org_of(victim)].revoke_effective(
                &ids[victim],
                RevocationReason::KeyCompromise,
                issued as u64,
            );
            let rev_at = flood(
                sc,
                &out,
                &issuers_of(org_of(victim))
                    .iter()
                    .map(|&h| (h, issued))
                    .collect::<Vec<_>>(),
                bulletin_bytes(&rev),
                o.bulletin_share,
            );
            let mut hops: Vec<usize> = (0..jobs.len())
                .filter(|&j| jobs[j].src == victim)
                .filter_map(|j| hop[&Policy::SelfAuthAny][j].map(|h| h.0))
                .collect();
            hops.sort_unstable();
            hops.dedup();
            if hops.is_empty() {
                continue;
            }
            let reach: Vec<f64> = hops.iter().map(|&r| rev_at[r] - issued).collect();
            let exposed = (0..jobs.len())
                .filter(|&j| jobs[j].src == victim)
                .filter(|&j| match hop[&Policy::SelfAuthAny][j] {
                    Some((r, a)) => a >= issued && a < rev_at[r] && auth_time(r, victim) <= a,
                    None => false,
                })
                .count();
            let slowest = reach.iter().cloned().fold(0.0f64, f64::max);
            let show = |h: f64| {
                if h.is_finite() {
                    fmt_dur(h / HOUR)
                } else {
                    "never".to_string()
                }
            };
            say!(
                o,
                "  {:<8} {:>6} {:>10} {:>10} {:>8}",
                sc.nodes[victim].label,
                hops.len(),
                show(slowest),
                show(reach.iter().sum::<f64>() / reach.len() as f64),
                exposed
            );
        }
        say!(o);
    }

    // ---- windows per (receiver, sender) ----------------------------------------
    say!(
        o,
        "per (receiver <- sender): first contact, when the sender knows of the agreement,"
    );
    say!(
        o,
        "when the receiver can authorize; 'lag' is the window an agreed-hop sender can use"
    );
    let mut first_contact: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    for c in &sc.contacts {
        if boundary_src[c.from] && org_of(c.to) != org_of(c.from) {
            let e = first_contact.entry((c.to, c.from)).or_insert(c.start);
            *e = e.min(c.start);
        }
    }
    let day = |t: f64| {
        if t.is_finite() {
            format!("{:.2}", t / DAY)
        } else {
            "never".to_string()
        }
    };
    say!(
        o,
        "  {:<15} {:>14} {:>12} {:>14} {:>10}",
        "pair",
        "first contact",
        "sender knows",
        "receiver auth",
        "lag"
    );
    for (&(r, s), &fc) in &first_contact {
        let (k, a) = (known_time(s, r), auth_time(r, s));
        let lag = if a.is_finite() && k.is_finite() && a > k {
            fmt_dur((a - k) / HOUR)
        } else {
            "0".to_string()
        };
        say!(
            o,
            "  {:<15} {:>14} {:>12} {:>14} {:>10}",
            format!("{} <- {}", sc.nodes[r].label, sc.nodes[s].label),
            format!("day {}", day(fc)),
            day(k),
            day(a),
            lag
        );
    }
    say!(o);

    // ---- summary ------------------------------------------------------------
    let stats = |sel: &dyn Fn(usize) -> bool, p: Policy| -> Stats {
        let mut st = Stats::new();
        for j in 0..jobs.len() {
            if sel(j) {
                st.add(jobs[j].created, fate[&p][j]);
            }
        }
        st
    };
    let all: Vec<Stats> = POLICIES.iter().map(|&p| stats(&|_| true, p)).collect();
    let win: Vec<Stats> = POLICIES
        .iter()
        .map(|&p| stats(&|j| in_window[j], p))
        .collect();
    let n_win = in_window.iter().filter(|&&w| w).count();
    say!(
        o,
        "all {} blocks, latency to acceptance at the boundary",
        jobs.len()
    );
    print_table(
        &POLICIES
            .iter()
            .zip(all.iter())
            .map(|(&p, s)| (p, s))
            .collect::<Vec<_>>(),
        o.quiet,
    );
    say!(o);
    say!(
        o,
        "the {} blocks that reached a hop not yet able to authorize the source (in window)",
        n_win
    );
    print_table(
        &POLICIES
            .iter()
            .zip(win.iter())
            .map(|(&p, s)| (p, s))
            .collect::<Vec<_>>(),
        o.quiet,
    );
    say!(o);

    // ---- oracle: the best first hop with hindsight ------------------------------
    // For each block, the earliest acceptance over every first-hop contact
    // that actually happened, with the true authorization times and no
    // contention (library routing: Contact::arrival). No policy can beat it
    // while respecting authorization, so it bounds the regret of each.
    let oracle: Vec<Option<f64>> = jobs
        .iter()
        .map(|jb| {
            out[jb.src]
                .iter()
                .filter_map(|&ci| {
                    let c = &sc.contacts[ci];
                    let pc = PlanContact {
                        from: c.from as u64,
                        to: c.to as u64,
                        start: c.start.floor() as u64,
                        end: c.end.floor() as u64,
                        rate: ((c.rate / 8.0) as u64).max(1),
                        owlt: c.delay.ceil() as u64,
                        confidence: 1.0,
                    };
                    let arrive =
                        pc.arrival(jb.created.ceil() as u64, jb.bytes.ceil() as u64)? as f64;
                    let accepted = arrive.max(auth_time(c.to, jb.src));
                    (accepted <= jb.deadline).then_some(accepted)
                })
                .min_by(|a, b| a.total_cmp(b))
        })
        .collect();
    let win_oracle: Vec<f64> = (0..jobs.len())
        .filter(|&j| in_window[j])
        .filter_map(|j| oracle[j].map(|t| (t - jobs[j].created) / HOUR))
        .collect();
    if !win_oracle.is_empty() {
        say!(
            o,
            "oracle (true contacts and authorization times, no contention): in-window mean {}, {} of {} deliverable",
            fmt_dur(win_oracle.iter().sum::<f64>() / win_oracle.len() as f64),
            win_oracle.len(),
            n_win
        );
        say!(
            o,
            "  regret vs oracle, in-window blocks       mean       p90       max"
        );
        for &p in POLICIES.iter().filter(|p| **p != Policy::Blind) {
            let mut r: Vec<f64> = (0..jobs.len())
                .filter(|&j| in_window[j])
                .filter_map(|j| match (fate[&p][j], oracle[j]) {
                    (Fate::At(a), Some(b)) => Some(((a - b) / HOUR).max(0.0)),
                    _ => None,
                })
                .collect();
            if r.is_empty() {
                continue;
            }
            r.sort_by(|a, b| a.total_cmp(b));
            say!(
                o,
                "  {:<38} {:>9} {:>9} {:>9}",
                p.name(),
                fmt_dur(r.iter().sum::<f64>() / r.len() as f64),
                fmt_dur(r[((r.len() - 1) as f64 * 0.9).round() as usize]),
                fmt_dur(*r.last().unwrap())
            );
        }
        say!(o);
    }

    // ---- hindsight with contention ------------------------------------------
    // The oracle above ignores that a source's radio is shared by all its
    // blocks. This places them on it, block by block, each on the contact
    // that accepts it earliest. The gap from the oracle is what contention
    // costs; the gap from a policy is what better routing could still win.
    let mut hs: Vec<Option<f64>> = vec![None; jobs.len()];
    for &s in &sources {
        let mut order: Vec<usize> = (0..jobs.len()).filter(|&j| jobs[j].src == s).collect();
        order.sort_by(|&a, &b| jobs[a].created.total_cmp(&jobs[b].created).then(a.cmp(&b)));
        let mine: Vec<&Contact> = out[s].iter().map(|&ci| &sc.contacts[ci]).collect();
        for (j, t) in hindsight(&jobs, &order, &mine, &|r| auth_time(r, s)) {
            hs[j] = t;
        }
    }
    let win_hs: Vec<f64> = (0..jobs.len())
        .filter(|&j| in_window[j])
        .filter_map(|j| hs[j].map(|t| (t - jobs[j].created) / HOUR))
        .collect();
    if !win_hs.is_empty() {
        say!(
            o,
            "hindsight with contention (true contacts and authorization times, shared radio): in-window mean {}, {} of {} delivered",
            fmt_dur(win_hs.iter().sum::<f64>() / win_hs.len() as f64),
            win_hs.len(),
            n_win
        );
        say!(
            o,
            "  policy minus hindsight, in-window blocks  mean       p90       min"
        );
        for &p in POLICIES.iter().filter(|p| **p != Policy::Blind) {
            let mut r: Vec<f64> = (0..jobs.len())
                .filter(|&j| in_window[j])
                .filter_map(|j| match (fate[&p][j], hs[j]) {
                    (Fate::At(a), Some(b)) => Some((a - b) / HOUR),
                    _ => None,
                })
                .collect();
            if r.is_empty() {
                continue;
            }
            r.sort_by(|a, b| a.total_cmp(b));
            let signed = |h: f64| {
                if h < 0.0 {
                    format!("-{}", fmt_dur(-h))
                } else {
                    fmt_dur(h)
                }
            };
            say!(
                o,
                "  {:<38} {:>9} {:>9} {:>9}",
                p.name(),
                signed(r.iter().sum::<f64>() / r.len() as f64),
                signed(r[((r.len() - 1) as f64 * 0.9).round() as usize]),
                signed(r[0])
            );
        }
        say!(o);
    }

    // ---- end to end: from the boundary hop to the destination ------------------
    // After the boundary hop accepts a block it still has to reach the
    // flow's destination. Each block takes the earliest route over the
    // contacts that actually happened (library routing, no contention past
    // the first hop), and every node on the way stores it from arrival to
    // departure, the boundary hop including the time it held the block for
    // authorization. Peak storage per node, and with --relay-cap-gb the
    // blocks that arrive at a node already over the cap.
    {
        let plan = ContactPlan::new(
            sc.contacts
                .iter()
                .map(|c| PlanContact {
                    from: c.from as u64,
                    to: c.to as u64,
                    start: c.start.floor() as u64,
                    end: c.end.floor() as u64,
                    rate: ((c.rate / 8.0) as u64).max(1),
                    owlt: c.delay.ceil() as u64,
                    confidence: 1.0,
                })
                .collect(),
        );
        say!(
            o,
            "end to end, in-window blocks (boundary hop to destination over actual contacts, no contention after the first hop)"
        );
        say!(
            o,
            "  {:<28} {:>9} {:>10} {:>10} {:>18}{}",
            "policy",
            "delivered",
            "mean",
            "p90",
            "peak storage",
            if o.relay_cap > 0.0 {
                "   arrivals over cap"
            } else {
                ""
            }
        );
        for p in [
            Policy::BulletinOnly,
            Policy::SelfAuthAny,
            Policy::SelfAuthPrefer,
            Policy::SelfAuthStaple,
        ] {
            let mut lat = Vec::new();
            let mut stored: Vec<Vec<(f64, f64, f64)>> = vec![Vec::new(); n];
            for j in (0..jobs.len()).filter(|&j| in_window[j]) {
                let (done, (r, arrival)) = match (fate[&p][j], hop[&p][j]) {
                    (Fate::At(d), Some(h)) => (d, h),
                    _ => continue,
                };
                let jb = &jobs[j];
                if r == jb.dst {
                    lat.push((done - jb.created) / HOUR);
                    continue;
                }
                let bytes = jb.bytes.ceil() as u64;
                let Some(route) = plan.earliest_arrival(
                    r as u64,
                    jb.dst as u64,
                    done.ceil() as u64,
                    bytes,
                    |_| true,
                    |_, t| t,
                ) else {
                    continue;
                };
                if route.delivered_at as f64 > jb.deadline {
                    continue;
                }
                lat.push((route.delivered_at as f64 - jb.created) / HOUR);
                let (mut t, mut from) = (done.ceil() as u64, arrival);
                for &ci in &route.hops {
                    let c = &plan.contacts[ci];
                    let finish = t.max(c.start) + bytes.div_ceil(c.rate);
                    stored[c.from as usize].push((from, finish as f64, jb.bytes));
                    t = finish + c.owlt;
                    from = t as f64;
                }
            }
            let (mut peak, mut at) = (0.0f64, 0usize);
            let mut over = 0usize;
            for (node, iv) in stored.iter().enumerate() {
                let pk = peak_of(iv);
                if pk > peak {
                    (peak, at) = (pk, node);
                }
                if o.relay_cap > 0.0 {
                    // Occupancy at each arrival, the arriving block included.
                    let mut ev: Vec<(f64, f64)> =
                        iv.iter().flat_map(|&(a, b, x)| [(a, x), (b, -x)]).collect();
                    ev.sort_by(|x, y| x.0.total_cmp(&y.0).then(x.1.total_cmp(&y.1)));
                    let mut cur = 0.0;
                    for (_, d) in ev {
                        cur += d;
                        if d > 0.0 && cur > o.relay_cap {
                            over += 1;
                        }
                    }
                }
            }
            lat.sort_by(|a, b| a.total_cmp(b));
            let mean = if lat.is_empty() {
                "-".to_string()
            } else {
                fmt_dur(lat.iter().sum::<f64>() / lat.len() as f64)
            };
            let p90 = lat
                .get(((lat.len().max(1) - 1) as f64 * 0.9).round() as usize)
                .map(|h| fmt_dur(*h))
                .unwrap_or_else(|| "-".into());
            say!(
                o,
                "  {:<28} {:>9} {:>10} {:>10} {:>10} at {:<5}{}",
                p.name(),
                lat.len(),
                mean,
                p90,
                fmt_bytes(peak),
                sc.nodes[at].label,
                if o.relay_cap > 0.0 {
                    format!(" {:>10}", over)
                } else {
                    String::new()
                }
            );
        }
        say!(o);
    }

    say!(
        o,
        "by source: in-window mean latency | peak backlog at the source | peak held at the boundary"
    );
    let holding: Vec<(usize, Policy)> = POLICIES
        .iter()
        .enumerate()
        .filter(|(_, p)| p.holds())
        .map(|(i, p)| (i, *p))
        .collect();
    let mut head = format!("  {:<6} {:>6}  ", "source", "blocks");
    for p in POLICIES {
        head += &format!(" {:>9}", p.short());
    }
    head += "  ";
    for p in POLICIES {
        head += &format!(" {:>9}", p.short());
    }
    head += "  ";
    for (_, p) in &holding {
        head += &format!(" {:>9}", p.short());
    }
    say!(o, "{}", head);
    for &s in &sources {
        let k = (0..jobs.len())
            .filter(|&j| jobs[j].src == s && in_window[j])
            .count();
        let mut line = format!("  {:<6} {:>6}  ", sc.nodes[s].label, k);
        for &p in &POLICIES {
            let st = stats(&|j| jobs[j].src == s && in_window[j], p);
            let cell = if k == 0 {
                "-".to_string()
            } else {
                fmt_dur(st.mean())
            };
            line += &format!(" {:>9}", cell);
        }
        line += "  ";
        for pi in 0..POLICIES.len() {
            line += &format!(
                " {:>9}",
                fmt_bytes(peak_src.get(&(s, pi)).copied().unwrap_or(0.0))
            );
        }
        line += "  ";
        for (pi, _) in &holding {
            line += &format!(
                " {:>9}",
                fmt_bytes(peak_held.get(&(s, *pi)).copied().unwrap_or(0.0))
            );
        }
        say!(o, "{}", line);
    }
    say!(o);

    for p in [
        Policy::CertInBundle,
        Policy::SelfAuthAny,
        Policy::SelfAuthAgreed,
        Policy::SelfAuthPrefer,
        Policy::SelfAuthPlan,
        Policy::SelfAuthWait,
        Policy::SelfAuthStaple,
    ] {
        let (mut earlier, mut same, mut later) = (Vec::new(), 0usize, Vec::new());
        let (mut only_sa, mut only_bo) = (0usize, 0usize);
        for (fs, fb) in fate[&p].iter().zip(fate[&Policy::BulletinOnly].iter()) {
            match (*fs, *fb) {
                (Fate::At(a), Fate::At(b)) => {
                    // One-second resolution: the fluid model's float sums
                    // differ in the last bits between policies.
                    if b - a >= 1.0 {
                        earlier.push((b - a) / HOUR)
                    } else if a - b >= 1.0 {
                        later.push((a - b) / HOUR)
                    } else {
                        same += 1
                    }
                }
                (Fate::At(_), _) => only_sa += 1,
                (_, Fate::At(_)) => only_bo += 1,
                _ => {}
            }
        }
        let summ = |v: &mut Vec<f64>| -> String {
            if v.is_empty() {
                return String::new();
            }
            v.sort_by(|a, b| a.total_cmp(b));
            format!(
                "   mean {}  median {}  max {}",
                fmt_dur(v.iter().sum::<f64>() / v.len() as f64),
                fmt_dur(v[v.len() / 2]),
                fmt_dur(*v.last().unwrap())
            )
        };
        say!(o, "{} vs bulletin-only, per block", p.name());
        say!(
            o,
            "  earlier ....... {:>6}{}",
            earlier.len(),
            summ(&mut earlier)
        );
        say!(o, "  same time ..... {:>6}", same);
        say!(
            o,
            "  later ......... {:>6}{}",
            later.len(),
            summ(&mut later)
        );
        if only_sa + only_bo > 0 {
            say!(
                o,
                "  delivered only under self-auth {}, only under bulletin-only {}",
                only_sa,
                only_bo
            );
        }
    }

    // ---- promotion check on the real receivers ---------------------------------
    // Every receiver has now seen every bulletin that reached it in the plan.
    let (mut promoted, mut pairs_ok, mut never) = (0usize, 0usize, 0usize);
    let cap = ReceiverLimits::default().max_held_per_source;
    for &(r, s) in accepted.keys() {
        if real_rx[r].authorization(&ids[s], &name_of(s)).is_ok() {
            // Only bundles accepted before authorization were held.
            let k = held_pairs.get(&(r, s)).copied().unwrap_or(0);
            let p = real_rx[r].take_promotable(&ids[s]).len();
            assert_eq!(p, k.min(cap), "held history must promote in full");
            promoted += p;
            pairs_ok += 1;
        } else {
            assert!(!auth_at.contains_key(&(r, s)));
            never += 1;
        }
    }
    say!(
        o,
        "promotion check (real receivers, any-hop path): {} bundles accepted while unauthorized; {} promotable across {} pairs{}",
        held_at_accept,
        promoted,
        pairs_ok,
        if never > 0 { format!(", {} pairs never authorized within the plan", never) } else { String::new() }
    );
    say!(o);

    // ---- latency CDF, pgfplots-ready ------------------------------------------
    say!(
        o,
        "latency CDF over the {} in-window blocks (days, fraction delivered), for pgfplots",
        n_win
    );
    for (pi, &p) in POLICIES.iter().enumerate() {
        let v = win[pi].sorted();
        let total = n_win.max(1) as f64;
        let mut pts: BTreeMap<u64, f64> = BTreeMap::new();
        for (i, h) in v.iter().enumerate() {
            pts.insert((*h / 24.0 * 10.0).round() as u64, (i + 1) as f64 / total);
        }
        let mut line: Vec<String> = vec!["(0,0)".to_string()];
        line.extend(
            pts.iter()
                .map(|(d, f)| format!("({:.1},{:.3})", *d as f64 / 10.0, f)),
        );
        say!(o, "  {}: {}", p.name(), line.join(" "));
    }
    say!(o);

    POLICIES
        .iter()
        .enumerate()
        .map(|(pi, &p)| Summary {
            policy: p,
            win_blocks: n_win,
            win_delivered: win[pi].latencies.len(),
            win_expired: win[pi].expired,
            win_mean_h: win[pi].mean(),
            all_mean_h: all[pi].mean(),
            peak_backlog: sources
                .iter()
                .map(|&s| peak_src.get(&(s, pi)).copied().unwrap_or(0.0))
                .fold(0.0, f64::max),
            peak_held: sources
                .iter()
                .map(|&s| peak_held.get(&(s, pi)).copied().unwrap_or(0.0))
                .fold(0.0, f64::max),
        })
        .collect()
}

fn rate_str(bps: f64) -> String {
    if bps >= 1e6 {
        format!("{:.0} Mbps", bps / 1e6)
    } else if bps >= 1e3 {
        format!("{:.0} kbps", bps / 1e3)
    } else {
        format!("{:.0} bps", bps)
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: refscenario [lunar|mars|all] [--case federation|cross-support|all] [--peer-day D] \
         [--contacts actual|planned] [--sample-min M] [--late orange|blue] [--dir PATH] \
         [--suite 87|65|fn] [--load X] [--patience H] [--join-day J] [--bulletin-share S] [--revoke-day R] [--relay-cap-gb G] [--drop F] [--sweep] [--export-ion DIR]"
    );
    std::process::exit(2)
}

fn main() {
    let mut which = "all".to_string();
    let mut case = "all".to_string();
    let mut opts = Opts {
        peer_day: 10.0,
        contacts: "actual".into(),
        sample: HOUR,
        late: None,
        suite: PQ_SIZES,
        suite_name: "ML-DSA-87",
        load: 1.0,
        patience: 24.0,
        join_day: 0.0,
        bulletin_share: 1.0,
        relay_cap: 0.0,
        revoke_day: 12.0,
        drop: 0.0,
        quiet: false,
    };
    let mut sweep = false;
    let mut export: Option<PathBuf> = None;
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios")
        .join("ccsds");

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let val = |i: usize| -> String { args.get(i + 1).cloned().unwrap_or_else(|| usage()) };
    let num = |i: usize| -> f64 { val(i).parse().unwrap_or_else(|_| usage()) };
    while i < args.len() {
        match args[i].as_str() {
            "--case" => {
                case = val(i);
                i += 1;
            }
            "--peer-day" => {
                opts.peer_day = num(i);
                i += 1;
            }
            "--contacts" => {
                opts.contacts = val(i);
                i += 1;
            }
            "--sample-min" => {
                opts.sample = num(i) * 60.0;
                i += 1;
            }
            "--late" => {
                opts.late = Some(val(i));
                i += 1;
            }
            "--dir" => {
                dir = PathBuf::from(val(i));
                i += 1;
            }
            "--suite" => {
                (opts.suite, opts.suite_name) = match val(i).as_str() {
                    "87" => (PQ_SIZES, "ML-DSA-87"),
                    "65" => (PQ65_SIZES, "ML-DSA-65"),
                    "fn" => (FN1024_SIZES, "FN-DSA-1024"),
                    _ => usage(),
                };
                i += 1;
            }
            "--load" => {
                opts.load = num(i);
                i += 1;
            }
            "--patience" => {
                opts.patience = num(i);
                i += 1;
            }
            "--bulletin-share" => {
                opts.bulletin_share = num(i);
                if !(opts.bulletin_share > 0.0 && opts.bulletin_share <= 1.0) {
                    usage();
                }
                i += 1;
            }
            "--relay-cap-gb" => {
                opts.relay_cap = num(i) * 1e9;
                i += 1;
            }
            "--revoke-day" => {
                opts.revoke_day = num(i);
                i += 1;
            }
            "--join-day" => {
                opts.join_day = num(i);
                i += 1;
            }
            "--drop" => {
                opts.drop = num(i);
                if !(0.0..=1.0).contains(&opts.drop) {
                    usage();
                }
                i += 1;
            }
            "--sweep" => sweep = true,
            "--export-ion" => {
                export = Some(PathBuf::from(val(i)));
                i += 1;
            }
            "-h" | "--help" => usage(),
            s if !s.starts_with('-') => which = s.to_string(),
            _ => usage(),
        }
        i += 1;
    }
    if !(opts.sample > 0.0 && opts.peer_day >= 0.0 && opts.load > 0.0 && opts.patience >= 0.0) {
        usage();
    }
    let contacts_file = match opts.contacts.as_str() {
        "actual" => "actual_contacts.csv",
        "planned" => "planned_contacts.csv",
        _ => usage(),
    };
    let specs: Vec<&Spec> = match which.as_str() {
        "lunar" => vec![&LUNAR],
        "mars" => vec![&MARS],
        "all" => vec![&LUNAR, &MARS],
        "leo" => {
            eprintln!("low-earth-orbit has a single operator: no trust boundary to measure.");
            std::process::exit(0)
        }
        _ => usage(),
    };
    let cases: Vec<Case> = match case.as_str() {
        "federation" => vec![Case::Federation],
        "cross-support" => vec![Case::CrossSupport],
        "all" => vec![Case::Federation, Case::CrossSupport],
        _ => usage(),
    };

    if let Some(out) = export {
        export_ion(&dir, &specs, &out);
        return;
    }
    if sweep {
        run_sweep(&dir, &specs, &cases, contacts_file, &opts);
        return;
    }
    println!("\"DTN Reference Scenarios\" by CCSDS, CC BY 4.0 (scenarios/ccsds/README.md)\n");
    for spec in specs {
        let sc = match load(&dir, spec, contacts_file) {
            Ok(sc) => drop_contacts(sc, opts.drop),
            Err(e) => {
                eprintln!("{}: {}", spec.key, e);
                std::process::exit(1)
            }
        };
        for &c in &cases {
            run(spec, &sc, c, &opts);
        }
    }
}

/// Sensitivity sweep: agreement day x suite x load x late provider, one CSV
/// row per policy. In-window means are over the blocks that reached a hop not
/// yet able to authorize their source.
fn run_sweep(dir: &Path, specs: &[&Spec], cases: &[Case], contacts_file: &str, base: &Opts) {
    println!(
        "scenario,case,late,peer_day,suite,load,patience_h,policy,win_blocks,win_delivered,\
         win_expired,win_mean_h,all_mean_h,peak_backlog_B,peak_held_B"
    );
    for spec in specs {
        let sc = match load(dir, spec, contacts_file) {
            Ok(sc) => drop_contacts(sc, base.drop),
            Err(e) => {
                eprintln!("{}: {}", spec.key, e);
                std::process::exit(1)
            }
        };
        for &case in cases {
            let lates: Vec<Option<String>> = match case {
                Case::Federation => vec![None],
                Case::CrossSupport => vec![Some("orange".into()), Some("blue".into())],
            };
            for late in lates {
                for peer_day in [1.0, 3.0, 5.0, 10.0, 15.0] {
                    for (suite, suite_name) in [(PQ65_SIZES, "ML-DSA-65"), (PQ_SIZES, "ML-DSA-87")]
                    {
                        for load in [0.5, 0.75, 1.0, 1.15] {
                            let o = Opts {
                                peer_day,
                                contacts: base.contacts.clone(),
                                sample: base.sample,
                                late: late.clone(),
                                suite,
                                suite_name,
                                load,
                                patience: base.patience,
                                drop: base.drop,
                                join_day: base.join_day,
                                bulletin_share: base.bulletin_share,
                                relay_cap: base.relay_cap,
                                revoke_day: base.revoke_day,
                                quiet: true,
                            };
                            for s in run(spec, &sc, case, &o) {
                                println!(
                                    "{},{},{},{},{},{},{},{},{},{},{},{:.2},{:.2},{:.0},{:.0}",
                                    spec.key,
                                    if case == Case::Federation {
                                        "federation"
                                    } else {
                                        "cross-support"
                                    },
                                    late.as_deref().unwrap_or("-"),
                                    peer_day,
                                    suite_name,
                                    load,
                                    o.patience,
                                    s.policy.short(),
                                    s.win_blocks,
                                    s.win_delivered,
                                    s.win_expired,
                                    s.win_mean_h,
                                    s.all_mean_h,
                                    s.peak_backlog,
                                    s.peak_held
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Write each scenario's actual and planned contacts as ION `ionrc` contact
/// plans (`a contact` / `a range`, relative times, rates in bytes per
/// second, one-way light time rounded to whole seconds).
fn export_ion(dir: &Path, specs: &[&Spec], out: &Path) {
    if let Err(e) = std::fs::create_dir_all(out) {
        eprintln!("{}: {}", out.display(), e);
        std::process::exit(1)
    }
    for spec in specs {
        let sc = match load(dir, spec, "actual_contacts.csv") {
            Ok(sc) => sc,
            Err(e) => {
                eprintln!("{}: {}", spec.key, e);
                std::process::exit(1)
            }
        };
        for (kind, list) in [("actual", &sc.contacts), ("planned", &sc.planned)] {
            let plan = ContactPlan::new(
                list.iter()
                    .map(|c| PlanContact {
                        from: sc.nodes[c.from].ipn,
                        to: sc.nodes[c.to].ipn,
                        start: c.start.floor() as u64,
                        end: c.end.floor() as u64,
                        rate: (c.rate / 8.0).round() as u64,
                        owlt: c.delay.round() as u64,
                        confidence: 1.0,
                    })
                    .collect(),
            );
            let text = format!(
                "# {} contacts, CCSDS DTN Reference Scenarios {} ({}), CC BY 4.0\n\
                 # exported by self-auth-dtn refscenario --export-ion\n{}",
                kind,
                VERSION,
                spec.key,
                plan.to_ion()
            );
            // What ION would read back must be what was written.
            assert_eq!(
                ContactPlan::parse_ion(&text).expect("exported plan parses"),
                plan,
                "ION export round trip"
            );
            let path = out.join(format!("{}-{}.ionrc", spec.key, kind));
            match std::fs::write(&path, text) {
                Ok(()) => println!("{} ({} contacts)", path.display(), plan.contacts.len()),
                Err(e) => {
                    eprintln!("{}: {}", path.display(), e);
                    std::process::exit(1)
                }
            }
        }
    }
}
