//! A self-auth-dtn application endpoint on a dtn7-rs node (`dtnd`), over
//! dtnd's HTTP application API.
//!
//! dtnd forwards the bundles; this program secures their payloads (self-auth
//! block, BIB, optional BCB, all inside the payload) and checks them on
//! arrival, with bulletins carried the same way.
//!
//!   dtn7_node listen --api 127.0.0.1:3001 --name b [--count N]
//!   dtn7_node send   --api 127.0.0.1:3000 --name a \
//!                    --to dtn://node2/sad --to-name b \
//!                    [--msg TEXT] [--count N] [--confidential] [--bpsec] \
//!                    [--bulletins first|last|none] [--material always|first]
//!   dtn7_node revoke --api 127.0.0.1:3000 --name a --to dtn://node2/sad \
//!                    [--effective-at DTN_SECONDS]
//!
//! --bpsec sends each bundle as a whole RFC 9171 bundle (POST /insert) with
//! its security in a BPSec block (self_auth_dtn::bpsec) instead of as a
//! payload; bulletins still travel as payloads. The listener reads both.
//! The sender registers its self-certifying EID with dtnd first: a bundle
//! agent abandons a bundle whose source is not one of its endpoints
//! (RFC 9171, section 5.2).
//!
//! All times are DTN time (seconds since 2000-01-01 UTC), the clock the
//! BPv7 creation timestamp uses.
//!
//! Common: --agent ENDPOINT (default "sad"), --lifetime SECONDS (default 3600),
//! --poll-ms MS (default 200).
//!
//! LAB PROVISIONING, NOT A DEPLOYMENT: every key (node identities, KEM keys,
//! the "lab" collective root) is derived from public labels, so any process
//! can mint any node's bulletins. It exists so two terminals can exercise
//! the protocol through a real bundle agent without a provisioning step.
//!
//! Built with `--features "dtn7 mock"` (mock crypto) or `--features "dtn7 pq"`
//! (ML-DSA-87, LM-OTS, ML-KEM-1024). Both ends must use the same build.
//!
//! Run against two real dtnd nodes by integrations/dtn7/run-local.sh.

use self_auth_dtn::bpsec::{self, Eid};
use self_auth_dtn::dtn7::{bp7_payload, Dtn7Client};
use self_auth_dtn::hash::h;
use self_auth_dtn::prelude::*;
use self_auth_dtn::rng::OsRng;
use self_auth_dtn::verify::Sender;
use std::io::Write;
use std::process::exit;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "pq")]
type Sig = MlDsa87;
#[cfg(feature = "pq")]
type Kem = MlKem1024;
#[cfg(feature = "pq")]
const SUITE: u64 = SUITE_ML_DSA_87_LMOTS_SHA384;

#[cfg(not(feature = "pq"))]
type Sig = MockSig;
#[cfg(not(feature = "pq"))]
type Kem = MockKem;
#[cfg(not(feature = "pq"))]
const SUITE: u64 = SUITE_MOCK;

const COLLECTIVE: &str = "lab";

// ---------------------------------------------------------------------------
// Lab provisioning: keys from public labels (see the module docs)
// ---------------------------------------------------------------------------

fn lab_seed(kind: &str, name: &str) -> [u8; 32] {
    let d = h(format!("self-auth-dtn lab:{kind}:{name}").as_bytes());
    let mut s = [0u8; 32];
    s.copy_from_slice(&d[..32]);
    s
}

fn lab_identity(name: &str) -> Identity<Sig> {
    Identity::incept(
        &lab_seed("sig0", name),
        &lab_seed("sig1", name),
        name.as_bytes(),
    )
}

fn lab_kem(name: &str) -> (Vec<u8>, <Kem as KemScheme>::DecapKey) {
    Kem::keygen(&lab_seed("kem", name))
}

/// A fresh authority per bulletin, so every membership carries seq 1 and a
/// revocation (seq 2) supersedes it, whichever process minted either.
fn lab_authority() -> Authority<Sig> {
    Authority::new(COLLECTIVE, &lab_seed("root", COLLECTIVE))
}

fn lab_membership(name: &str) -> Bulletin {
    let id = lab_identity(name).node_id();
    lab_authority().announce_member(&id, None, &lab_kem(name).0)
}

fn lab_revocation(name: &str, effective_at: u64) -> Bulletin {
    let id = lab_identity(name).node_id();
    let mut a = lab_authority();
    let _ = a.announce_member(&id, None, &lab_kem(name).0); // seq 1
    a.revoke_effective(&id, RevocationReason::KeyCompromise, effective_at) // seq 2
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

struct Args {
    cmd: String,
    api: String,
    lifetime: u64,
    poll_ms: u64,
    name: String,
    agent: String,
    to: String,
    to_name: String,
    msg: String,
    count: Option<u64>,
    confidential: bool,
    /// Send bundles as whole RFC 9171 bundles with the BPSec context.
    bpsec: bool,
    bulletins: String,
    /// "always" (every bundle full) or "first" (first full, then compact).
    material: String,
    effective_at: Option<u64>,
}

fn usage() -> ! {
    eprintln!(
        "usage: dtn7_node listen|send|revoke --api HOST:PORT --name NODE \
         [--agent ENDPOINT] [--lifetime S] [--poll-ms MS] [--to EID --to-name NODE] \
         [--msg TEXT] [--count N] \
         [--confidential] [--bpsec] [--bulletins first|last|none] [--material always|first] \
         [--effective-at T]"
    );
    exit(2)
}

fn parse() -> Args {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().unwrap_or_else(|| usage());
    let mut a = Args {
        cmd,
        api: "127.0.0.1:3000".into(),
        lifetime: 3600,
        poll_ms: 200,
        name: String::new(),
        agent: "sad".into(),
        to: String::new(),
        to_name: String::new(),
        msg: "hello from self-auth-dtn".into(),
        count: None,
        confidential: false,
        bpsec: false,
        bulletins: "first".into(),
        material: "always".into(),
        effective_at: None,
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--api" => a.api = val(),
            "--lifetime" => a.lifetime = val().parse().unwrap_or_else(|_| usage()),
            "--poll-ms" => a.poll_ms = val().parse().unwrap_or_else(|_| usage()),
            "--name" => a.name = val(),
            "--agent" => a.agent = val(),
            "--to" => a.to = val(),
            "--to-name" => a.to_name = val(),
            "--msg" => a.msg = val(),
            "--count" => a.count = Some(val().parse().unwrap_or_else(|_| usage())),
            "--bulletins" => a.bulletins = val(),
            "--effective-at" => a.effective_at = Some(val().parse().unwrap_or_else(|_| usage())),
            "--confidential" => a.confidential = true,
            "--bpsec" => a.bpsec = true,
            "--material" => a.material = it.next().unwrap_or_else(|| usage()),
            _ => usage(),
        }
    }
    if a.name.is_empty() {
        usage();
    }
    a
}

/// DTN time in seconds (RFC 9171, section 4.2.6), the clock bpsec::encode
/// writes into the primary block.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(bpsec::DTN_EPOCH_UNIX))
        .unwrap_or(0)
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
}

fn short(id: &NodeId) -> String {
    node_id_hex(id)[..12].to_string()
}

/// dtnd's API for this node, with the agent endpoint registered.
struct Endpoint {
    c: Dtn7Client,
    agent: String,
    lifetime: u64,
    poll: Duration,
    /// Source EIDs already registered for `--bpsec` inserts.
    hosted: Vec<String>,
}

/// Connect and register. dtnd queues bundles for a registered endpoint, so
/// a sender registers too (harmless) and a listener can start late.
fn open(a: &Args, _subscriber: bool) -> Endpoint {
    let (host, port) = match a.api.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or_else(|_| usage())),
        None => usage(),
    };
    let c = Dtn7Client::new(host, port);
    let node = c.node_id().unwrap_or_else(|e| {
        eprintln!("dtnd at {}: {e}", a.api);
        exit(1)
    });
    c.register(&a.agent).unwrap_or_else(|e| {
        eprintln!("register {}: {e}", a.agent);
        exit(1)
    });
    println!("node {node} registered endpoint {}", a.agent);
    Endpoint {
        c,
        agent: a.agent.clone(),
        lifetime: a.lifetime,
        poll: Duration::from_millis(a.poll_ms),
        hosted: Vec::new(),
    }
}

impl Endpoint {
    fn send(&mut self, dst: &str, payload: &[u8]) {
        self.c
            .send(dst, self.lifetime, payload)
            .unwrap_or_else(|e| {
                eprintln!("send to {dst}: {e}");
                exit(1)
            })
    }

    /// Poll until a bundle arrives (dtnd's HTTP API has no blocking read).
    /// Insert a self-auth bundle as a whole RFC 9171 bundle, its security
    /// in a BPSec block (`--bpsec`).
    fn insert(&mut self, dst: &str, bundle: &Bundle) {
        let eid = Eid::parse(dst).unwrap_or_else(|| {
            eprintln!("--to {dst}: not an EID dtn:... or ipn:N.S");
            exit(2)
        });
        let bytes = bpsec::encode(bundle, SUITE, &eid).unwrap_or_else(|e| {
            eprintln!("encode: {e:?}");
            exit(1)
        });
        // dtnd abandons a bundle whose source is not one of its endpoints
        // (RFC 9171, section 5.2), and the source here is the identity's
        // self-certifying EID, not the node's. This node hosts that
        // identity, so it registers the EID as its own.
        let source = bpsec::source_eid(bundle).to_string();
        if !self.hosted.contains(&source) {
            self.c.register(&source).unwrap_or_else(|e| {
                eprintln!("register {source}: {e}");
                exit(1)
            });
            self.hosted.push(source);
        }
        self.c.insert(&bytes).unwrap_or_else(|e| {
            eprintln!("insert: {e}");
            exit(1)
        })
    }

    /// The next arrival as (source, ADU). A bundle secured with the BPSec
    /// context is decoded and handed on in the payload-carriage form, so
    /// both arrive through the same checks.
    fn receive(&mut self) -> (String, Vec<u8>) {
        loop {
            match self.c.receive_raw(&self.agent) {
                Ok(Some(raw)) => {
                    if let Ok(d) = bpsec::decode(&raw) {
                        return (
                            format!("bpsec {}", Eid::self_certifying(&d.bundle.source_id))[..24]
                                .to_string(),
                            encode_bundle(&d.bundle, d.suite),
                        );
                    }
                    match bp7_payload(&raw) {
                        Ok((src, payload)) => return (src, payload),
                        Err(e) => {
                            eprintln!("receive: unreadable bundle: {e:?}");
                            exit(1)
                        }
                    }
                }
                Ok(None) => std::thread::sleep(self.poll),
                Err(e) => {
                    eprintln!("receive: {e}");
                    exit(1)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_send(a: &Args) {
    if a.to.is_empty() || (a.confidential && a.to_name.is_empty()) {
        usage();
    }
    let id = lab_identity(&a.name);
    println!("sender {} = {}", a.name, short(&id.node_id()));
    let mut ep = open(a, false);

    let ship_bulletin = |ep: &mut Endpoint| {
        let b = lab_membership(&a.name);
        ep.send(&a.to, &encode_bulletin(&b));
        println!("sent membership bulletin for {} to {}", a.name, a.to);
    };
    if a.bulletins == "first" {
        ship_bulletin(&mut ep);
    }

    // The sender learns the destination's KEM key the normal way: from a
    // membership bulletin (here minted locally, lab provisioning).
    let mut trust = TrustStore::new(COLLECTIVE, lab_authority().root_public_key());
    let dest_id = if a.confidential {
        let b = lab_membership(&a.to_name);
        trust.apply::<Sig>(&b).expect("lab bulletin");
        Some(lab_identity(&a.to_name).node_id())
    } else {
        None
    };

    let policy = match a.material.as_str() {
        "always" => MaterialPolicy::Always,
        "first" => MaterialPolicy::Periodic { burst: 1, every: 0 },
        _ => usage(),
    };
    let mut sender = Sender::with_policy(&id, SourceName::SelfCertifying, policy);
    // Receivers drop a second bundle with the same (source, time, seq). This
    // program keeps no sequence counter between runs, so it stamps the clock
    // and starts the sequence at the clock's sub-second part: two runs in
    // the same second still get different bundle IDs.
    sender.set_time(now());
    id.set_next_seq(now_nanos());
    // The self-auth lifetime matches the BP7 lifetime dtnd gives the bundle.
    sender.set_lifetime(a.lifetime);
    let n = a.count.unwrap_or(1);
    for i in 0..n {
        let text = if n == 1 {
            a.msg.clone()
        } else {
            format!("{} #{}", a.msg, i + 1)
        };
        let bundle = match &dest_id {
            None => sender.send_plain(text.as_bytes()),
            Some(dest) => {
                // Fresh encapsulation randomness from the OS for every bundle.
                sender
                    .send_confidential::<Kem, _>(&trust, dest, text.as_bytes(), &mut OsRng)
                    .unwrap_or_else(|e| {
                        eprintln!("seal: {e:?}");
                        exit(1)
                    })
            }
        };
        let adu = encode_bundle(&bundle, SUITE);
        if a.bpsec {
            ep.insert(&a.to, &bundle);
        } else {
            ep.send(&a.to, &adu);
        }
        let kind = if dest_id.is_some() {
            "confidential"
        } else {
            "plain"
        };
        println!("sent {kind} bundle {} ({} B payload ADU)", i + 1, adu.len());
    }

    if a.bulletins == "last" {
        ship_bulletin(&mut ep);
    }
}

fn cmd_revoke(a: &Args) {
    if a.to.is_empty() {
        usage();
    }
    let effective_at = a.effective_at.unwrap_or(0);
    let mut ep = open(a, false);
    ep.send(
        &a.to,
        &encode_bulletin(&lab_revocation(&a.name, effective_at)),
    );
    println!(
        "sent revocation of {} (effective_at {effective_at}) to {}",
        a.name, a.to
    );
}

#[derive(Default)]
struct Tally {
    bulletins: u64,
    bundles: u64,
    authorized: u64,
    held: u64,
    decrypted: u64,
    refused: u64,
}

fn cmd_listen(a: &Args) {
    let me = lab_identity(&a.name);
    println!("receiver {} = {}", a.name, short(&me.node_id()));
    let (_, decap) = lab_kem(&a.name);
    let mut rx = Receiver::<Kem>::new(
        TrustStore::new(COLLECTIVE, lab_authority().root_public_key()),
        decap,
    );
    let mut ep = open(a, true);
    let mut t = Tally::default();
    let mut seen = 0u64;
    loop {
        if a.count.is_some_and(|n| seen >= n) {
            break;
        }
        let (src, payload) = ep.receive();
        seen += 1;
        let at = now();
        match adu_kind(&payload) {
            Some(ADU_BULLETIN) => {
                t.bulletins += 1;
                match decode_bulletin(&payload) {
                    Err(e) => {
                        t.refused += 1;
                        println!("[{src}] bulletin malformed: {e:?}");
                    }
                    Ok(b) => match rx.apply_bulletin_at::<Sig>(&b, at) {
                        Ok(Applied::Member(id)) => println!(
                            "[{src}] bulletin: {} is a member of {}; {} held bundle(s) promoted",
                            short(&id),
                            b.issuer,
                            rx.take_promotable(&id).len()
                        ),
                        Ok(Applied::Revoked(id)) => println!(
                            "[{src}] bulletin: {} revoked; {} held bundle(s) still promotable",
                            short(&id),
                            rx.promotable_history(&id).len()
                        ),
                        Ok(other) => println!("[{src}] bulletin: {other:?}"),
                        Err(TrustError::StaleSequence { seen, got }) if seen == got => {
                            println!("[{src}] bulletin: duplicate of one already applied")
                        }
                        Err(e) => println!("[{src}] bulletin refused: {e:?}"),
                    },
                }
            }
            Some(ADU_BUNDLE) => {
                t.bundles += 1;
                let bundle = match decode_bundle(&payload) {
                    Ok((suite, _)) if suite != SUITE => {
                        t.refused += 1;
                        println!("[{src}] bundle refused: suite {suite}, this build is {SUITE}");
                        continue;
                    }
                    Ok((_, b)) => b,
                    Err(e) => {
                        t.refused += 1;
                        println!("[{src}] bundle malformed: {e:?}");
                        continue;
                    }
                };
                match rx.accept_at::<Sig>(&bundle, at) {
                    Err(VerifyError::MaterialRequired) => {
                        println!("[{src}] compact bundle: key log not held yet, pending");
                    }
                    Err(e) => {
                        t.refused += 1;
                        println!("[{src}] bundle refused: {e:?}");
                    }
                    Ok(v) => {
                        let body = match &v.payload {
                            ReceivedPayload::Plain(p) => {
                                format!("plain {:?}", String::from_utf8_lossy(p))
                            }
                            ReceivedPayload::Decrypted(p) => {
                                t.decrypted += 1;
                                format!("decrypted {:?}", String::from_utf8_lossy(p))
                            }
                            ReceivedPayload::Undecryptable => "undecryptable".into(),
                        };
                        let auth = match &v.authorization {
                            Ok(_) => {
                                t.authorized += 1;
                                "authorized".to_string()
                            }
                            Err(e) => {
                                t.held += 1;
                                format!("held ({e:?})")
                            }
                        };
                        println!(
                            "[{src}] bundle from {}: binding ok, {auth}, {body}, {} held",
                            short(&v.node_id),
                            v.held
                        );
                        for r in rx.retry_pending::<Sig>() {
                            println!(
                                "[{src}] pending compact bundle from {} now binds",
                                short(&r.node_id)
                            );
                        }
                    }
                }
            }
            _ => {
                t.refused += 1;
                println!("[{src}] not a self-auth-dtn ADU ({} B)", payload.len());
            }
        }
        std::io::stdout().flush().ok();
    }
    println!(
        "summary: bulletins={} bundles={} authorized={} held={} decrypted={} refused={}",
        t.bulletins, t.bundles, t.authorized, t.held, t.decrypted, t.refused
    );
}

fn main() {
    let a = parse();
    match a.cmd.as_str() {
        "listen" => cmd_listen(&a),
        "send" => cmd_send(&a),
        "revoke" => cmd_revoke(&a),
        _ => usage(),
    }
}
