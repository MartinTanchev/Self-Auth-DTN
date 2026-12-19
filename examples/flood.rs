//! A flood of minted identities against a receiver's holding budgets.
//!
//! Identifiers are free to mint, so an attacker on one contact can send
//! bundles from thousands of fresh identities, each with a valid binding
//! and no authorization: exactly what a receiver holds during the window.
//! This measures what share of the honest bundles held in the same window
//! survive to be promoted when their membership bulletins arrive.
//!
//!   honest   4 links x 5 nodes, one 200-byte bundle per node per second,
//!            6 seconds: 120 bundles, all unvouched until t = 100 s; and
//!            one more honest node on the attacker's own link
//!   attacker link 9, R fresh identities per honest bundle (R x 20 per s)
//!   budgets  64 KiB held overall, per-link 16 KiB (or none), optionally a
//!            token bucket per link (4 KiB/s, burst 8 KiB)
//!
//! Run with:  cargo run --release --example flood
//!
//! Mock crypto (the budgets do not depend on it); sizes are the bytes the
//! receiver charges for a held mock bundle, about 0.5 KiB each.

use self_auth_dtn::prelude::*;

type Sig = MockSig;
type Kem = MockKem;

const HONEST_LINKS: u64 = 4;
const NODES_PER_LINK: u8 = 5;
const ROUNDS: u64 = 6;
const ATTACK_LINK: LinkId = 9;
const PAYLOAD: [u8; 200] = [0x42; 200];

#[derive(Clone, Copy)]
enum Budget {
    GlobalOnly,
    PerLink,
    PerLinkRate,
}

impl Budget {
    fn name(self) -> &'static str {
        match self {
            Budget::GlobalOnly => "global only",
            Budget::PerLink => "per link",
            Budget::PerLinkRate => "per link + rate",
        }
    }

    fn limits(self) -> ReceiverLimits {
        let base = ReceiverLimits {
            max_held_bytes: 64 * 1024,
            max_held_bytes_per_source: 16 * 1024,
            max_held_per_source: 64,
            ..ReceiverLimits::default()
        };
        match self {
            Budget::GlobalOnly => ReceiverLimits {
                max_held_bytes_per_link: base.max_held_bytes,
                ..base
            },
            Budget::PerLink => ReceiverLimits {
                max_held_bytes_per_link: 16 * 1024,
                ..base
            },
            Budget::PerLinkRate => ReceiverLimits {
                max_held_bytes_per_link: 16 * 1024,
                link_rate: Some(LinkRate {
                    bytes_per_second: 4 * 1024,
                    burst_bytes: 8 * 1024,
                }),
                ..base
            },
        }
    }
}

struct Outcome {
    honest_sent: usize,
    honest_promoted: usize,
    /// The one honest node that shares the attacker's link.
    shared_sent: usize,
    shared_promoted: usize,
    attack_sent: usize,
    attack_refused: usize,
    held_at_end: usize,
}

fn run(rate: usize, budget: Budget) -> Outcome {
    let mut lab = Authority::<Sig>::new("lab", &[1u8; 32]);
    let (_, dk) = Kem::keygen(&[2u8; 32]);
    let mut rx = Receiver::<Kem>::with_limits(
        TrustStore::new("lab", lab.root_public_key()),
        dk,
        budget.limits(),
    );
    let honest: Vec<(LinkId, Identity<Sig>)> = (0..HONEST_LINKS)
        .flat_map(|l| {
            (0..NODES_PER_LINK).map(move |k| {
                let s = (l as u8) * 16 + k + 10;
                (
                    l + 1,
                    Identity::<Sig>::incept(&[s; 32], &[s ^ 0xff; 32], b""),
                )
            })
        })
        .collect();
    let shared = Identity::<Sig>::incept(&[0xc0; 32], &[0xc1; 32], b"");
    let mut out = Outcome {
        honest_sent: 0,
        honest_promoted: 0,
        shared_sent: 0,
        shared_promoted: 0,
        attack_sent: 0,
        attack_refused: 0,
        held_at_end: 0,
    };
    let mut minted = 0u64;
    for t in 0..ROUNDS {
        let mut s = Sender::new(&shared, SourceName::SelfCertifying);
        s.set_time(t);
        out.shared_sent += 1;
        let _ = rx.accept_on::<Sig>(ATTACK_LINK, &s.send_plain_with(&PAYLOAD, true), Some(t));
        for (link, id) in &honest {
            let mut s = Sender::new(id, SourceName::SelfCertifying);
            s.set_time(t);
            let b = s.send_plain_with(&PAYLOAD, true);
            out.honest_sent += 1;
            let _ = rx.accept_on::<Sig>(*link, &b, Some(t));
            // The attacker's bundles for this honest one, interleaved.
            for _ in 0..rate {
                minted += 1;
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&minted.to_be_bytes());
                seed[8] = 0xa7;
                let fake = Identity::<Sig>::incept(&seed, &[0xa8; 32], b"");
                let mut fs = Sender::new(&fake, SourceName::SelfCertifying);
                fs.set_time(t);
                out.attack_sent += 1;
                if rx
                    .accept_on::<Sig>(ATTACK_LINK, &fs.send_plain_with(&PAYLOAD, true), Some(t))
                    .is_err()
                {
                    out.attack_refused += 1;
                }
            }
        }
    }
    out.held_at_end = rx.held_bytes_on(ATTACK_LINK);
    let (ek, _) = Kem::keygen(&[3u8; 32]);
    rx.apply_bulletin_at::<Sig>(&lab.announce_member(&shared.node_id(), None, &ek), 100)
        .expect("own bulletin");
    out.shared_promoted = rx.take_promotable(&shared.node_id()).len();
    // The window closes: every honest node's membership arrives.
    for (_, id) in &honest {
        let (ek, _) = Kem::keygen(&[3u8; 32]);
        rx.apply_bulletin_at::<Sig>(&lab.announce_member(&id.node_id(), None, &ek), 100)
            .expect("own bulletin");
        out.honest_promoted += rx.take_promotable(&id.node_id()).len();
    }
    out
}

fn main() {
    println!("flood of minted identities on one link; honest bundles promoted after the window\n");
    let budgets = [Budget::GlobalOnly, Budget::PerLink, Budget::PerLinkRate];
    print!("  {:>16} {:>10}", "attack per honest", "attack");
    for b in budgets {
        print!(" {:>17}", b.name());
    }
    println!();
    for rate in [0usize, 1, 4, 16, 64] {
        let rows: Vec<Outcome> = budgets.iter().map(|&b| run(rate, b)).collect();
        print!("  {:>16} {:>10}", rate, rows[0].attack_sent);
        for o in &rows {
            print!(
                " {:>9.0}% ({:>3})",
                100.0 * o.honest_promoted as f64 / o.honest_sent as f64,
                o.honest_promoted
            );
        }
        println!();
    }
    println!();
    println!("  % (n): share (number) of the 120 honest bundles promoted at t = 100 s.");
    println!();
    println!("  the one honest node on the attacker's own link (6 bundles), promoted:");
    for rate in [0usize, 1, 4, 16, 64] {
        print!("  {:>16} {:>10}", rate, "");
        for b in budgets {
            let o = run(rate, b);
            print!(" {:>13} of {}", o.shared_promoted, o.shared_sent);
        }
        println!();
    }
    println!();
    for rate in [16usize, 64] {
        for b in budgets {
            let o = run(rate, b);
            println!(
                "  rate {:>2}, {:<16} attacker bundles refused before verification: {:>5} of {:>5}; attacker bytes held at the end: {} KiB",
                rate,
                b.name(),
                o.attack_refused,
                o.attack_sent,
                o.held_at_end / 1024
            );
        }
    }
}
