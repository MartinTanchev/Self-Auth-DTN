//! Self-auth bundles as RFC 9171 bundles with the BPSec security context:
//! round trips, a receiver accepting them, and what an agent may and may
//! not change.

#![cfg(feature = "mock")]

use self_auth_dtn::bpsec::{self, crc32c, Bp7Error, Eid};
use self_auth_dtn::crypto::SignatureScheme;
use self_auth_dtn::prelude::*;

type Sig = MockSig;

fn dst() -> Eid {
    Eid::parse("ipn:23.42").unwrap()
}

fn rx() -> (Receiver<MockKem>, Authority<Sig>, Vec<u8>) {
    let auth = Authority::<Sig>::new("lab", &[1u8; 32]);
    let (ek, dk) = MockKem::keygen(&[3u8; 32]);
    (
        Receiver::new(TrustStore::new("lab", auth.root_public_key()), dk),
        auth,
        ek,
    )
}

fn roundtrip(b: &Bundle) -> Bundle {
    let enc = bpsec::encode(b, Sig::SUITE, &dst()).unwrap();
    let d = bpsec::decode(&enc).unwrap();
    assert_eq!(d.suite, Sig::SUITE);
    assert_eq!(d.destination, dst());
    assert_eq!(&d.bundle, b);
    assert_eq!(bpsec::encode(&d.bundle, Sig::SUITE, &dst()).unwrap(), enc);
    d.bundle
}

#[test]
fn every_shape_round_trips() {
    let mut id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"meta");
    let base = id.log_ref();
    id.rotate(&[6u8; 32], &[7u8; 32]);
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    s.set_time(800_000_000);
    roundtrip(&s.send_plain_with(b"full", true));
    roundtrip(&s.send_plain_with(b"compact", false));
    roundtrip(&s.send_plain_since(b"delta", &base));
    let mut auth = Authority::<Sig>::new("lab", &[1u8; 32]);
    let (ek, _) = MockKem::keygen(&[3u8; 32]);
    s.set_staple(Some(auth.announce_member(&id.node_id(), None, &ek)));
    roundtrip(&s.send_plain_with(b"stapled", true));
    let mut named = Sender::new(&id, SourceName::Ipn(268_484_801));
    roundtrip(&named.send_plain(b"ipn-named"));
}

#[test]
fn a_receiver_accepts_plain_and_confidential() {
    let (mut rx, mut auth, ek) = rx();
    let me = Identity::<Sig>::incept(&[8u8; 32], &[9u8; 32], b"");
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let mut trust = TrustStore::new("lab", auth.root_public_key());
    trust
        .apply::<Sig>(&auth.announce_member(&me.node_id(), None, &ek))
        .unwrap();
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    let plain = roundtrip(&s.send_plain(b"hello"));
    assert_eq!(
        rx.accept::<Sig>(&plain).unwrap().payload,
        ReceivedPayload::Plain(b"hello".to_vec())
    );
    let sealed = s
        .send_confidential::<MockKem, _>(
            &trust,
            &me.node_id(),
            b"secret",
            &mut SeededRng::from_seed(&[2u8; 32]),
        )
        .unwrap();
    let enc = bpsec::encode(&sealed, Sig::SUITE, &dst()).unwrap();
    // A BCB, and no BIB: the signature is the BCB's result.
    let d = bpsec::decode(&enc).unwrap();
    assert_eq!(
        rx.accept::<Sig>(&d.bundle).unwrap().payload,
        ReceivedPayload::Decrypted(b"secret".to_vec())
    );
}

/// The primary block's extent: it starts after the 0x9f and ends where the
/// security block (`[11 or 12, 2, ...]`) begins.
fn primary_end(enc: &[u8]) -> usize {
    (1..enc.len())
        .find(|&i| {
            enc[i] == 0x85 && (enc[i + 1] == 0x0b || enc[i + 1] == 0x0c) && enc[i + 2] == 0x02
        })
        .unwrap()
}

fn fix_primary_crc(enc: &mut [u8]) {
    let end = primary_end(enc);
    enc[end - 4..end].fill(0);
    let crc = crc32c(&enc[1..end]);
    enc[end - 4..end].copy_from_slice(&crc.to_be_bytes());
}

#[test]
fn the_primary_block_crc_is_checked() {
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let b = Sender::new(&id, SourceName::SelfCertifying).send_plain(b"x");
    let mut enc = bpsec::encode(&b, Sig::SUITE, &dst()).unwrap();
    let end = primary_end(&enc);
    enc[end - 6] ^= 1;
    assert_eq!(bpsec::decode(&enc).unwrap_err(), Bp7Error::Crc);
}

#[test]
fn an_agent_cannot_redate_the_bundle() {
    // An agent that changes the creation time and fixes the CRC produces a
    // well-formed bundle whose signature no longer verifies.
    let (mut rx, _, _) = rx();
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    s.set_time(800_000_000);
    let b = s.send_plain(b"x");
    let mut redated = b.clone();
    redated.created.time += 3_600;
    let enc = bpsec::encode(&redated, Sig::SUITE, &dst()).unwrap();
    let d = bpsec::decode(&enc).unwrap();
    assert_eq!(
        rx.accept::<Sig>(&d.bundle).unwrap_err(),
        VerifyError::BibSignature
    );
}

#[test]
fn agent_extension_blocks_are_tolerated() {
    // A hop-count block (type 10) inserted before the payload, as an agent
    // forwarding the bundle would.
    let (mut rx, _, _) = rx();
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let b = Sender::new(&id, SourceName::SelfCertifying).send_plain(b"payload");
    let enc = bpsec::encode(&b, Sig::SUITE, &dst()).unwrap();
    // Payload block: [1, 1, 0, 0, h'payload'] = 85 01 01 00 00 47 'payload'.
    let at = enc.len() - 1 - (5 + 1 + 7);
    assert_eq!(&enc[at..at + 5], &[0x85, 0x01, 0x01, 0x00, 0x00]);
    let mut with_hop = enc[..at].to_vec();
    with_hop.extend_from_slice(&[0x85, 0x0a, 0x03, 0x00, 0x00, 0x43, 0x82, 0x18, 0x1e]);
    with_hop.extend_from_slice(&enc[at..]);
    let d = bpsec::decode(&with_hop).unwrap();
    assert_eq!(d.bundle, b);
    rx.accept::<Sig>(&d.bundle).unwrap();
}

#[test]
fn fragments_and_foreign_bundles_are_refused() {
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let b = Sender::new(&id, SourceName::SelfCertifying).send_plain(b"x");
    let mut enc = bpsec::encode(&b, Sig::SUITE, &dst()).unwrap();
    // Set the "is a fragment" flag (primary byte 3: flags 0x04 -> 0x05).
    assert_eq!(&enc[1..4], &[0x89, 0x07, 0x04]);
    enc[3] = 0x05;
    fix_primary_crc(&mut enc);
    assert_eq!(bpsec::decode(&enc).unwrap_err(), Bp7Error::Fragment);

    // A plain BPv7 bundle with no security block.
    let foreign = [
        0x9f, 0x88, 0x07, 0x00, 0x00, 0x82, 0x02, 0x82, 0x05, 0x02, 0x82, 0x02, 0x82, 0x09, 0x01,
        0x82, 0x01, 0x00, 0x82, 0x00, 0x00, 0x1a, 0x00, 0x36, 0xee, 0x80, 0x85, 0x01, 0x01, 0x00,
        0x00, 0x41, 0x78, 0xff,
    ];
    assert_eq!(bpsec::decode(&foreign).unwrap_err(), Bp7Error::NotSelfAuth);
}

#[test]
fn every_truncation_is_an_error() {
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let b = Sender::new(&id, SourceName::SelfCertifying).send_plain_with(b"x", true);
    let enc = bpsec::encode(&b, Sig::SUITE, &dst()).unwrap();
    for cut in 0..enc.len() {
        assert!(bpsec::decode(&enc[..cut]).is_err(), "prefix {cut}");
    }
}

#[test]
fn times_too_large_for_milliseconds_are_refused() {
    let id = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    s.set_time(u64::MAX / 100);
    assert_eq!(
        bpsec::encode(&s.send_plain(b"x"), Sig::SUITE, &dst()).unwrap_err(),
        Bp7Error::TimeOverflow
    );
}
