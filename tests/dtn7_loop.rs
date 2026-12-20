//! The dtnd HTTP client against an in-process stand-in for dtnd.
//!
//! The stand-in implements the four calls the client makes (node id,
//! register, send, endpoint) the way dtn7-rs documents them, and wraps each
//! sent payload in a real RFC 9171 bundle (with CRCs and a hop-count block)
//! before handing it back. So these tests check the client and the payload
//! carriage end to end, not agreement with a running dtnd; that is
//! `integrations/dtn7/run-local.sh`.

#![cfg(all(feature = "dtn7", feature = "mock"))]

use self_auth_dtn::dtn7::{bp7_payload, Dtn7Client};
use self_auth_dtn::prelude::*;
use self_auth_dtn::verify::Sender;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

const SOURCE: &str = "//node1/";

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
}

fn bstr(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

fn dtn_eid(out: &mut Vec<u8>, ssp: &str) {
    out.extend_from_slice(&[0x82, 0x01]);
    head(out, 3, ssp.len() as u64);
    out.extend_from_slice(ssp.as_bytes());
}

/// An RFC 9171 bundle as dtnd would hand it out: CRC-32 on the primary
/// block, a hop-count block, then the payload block with CRC-16. The CRC
/// values are placeholders; the client does not check them (dtnd has).
fn wrap(dst: &str, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0x9f];
    b.extend_from_slice(&[0x89, 0x07, 0x00, 0x02]); // 9 elements: + CRC
    let dst_ssp = dst.strip_prefix("dtn:").unwrap_or(dst);
    dtn_eid(&mut b, dst_ssp);
    dtn_eid(&mut b, SOURCE);
    dtn_eid(&mut b, SOURCE);
    b.push(0x82);
    head(&mut b, 0, 820_000_000_000);
    head(&mut b, 0, 7);
    head(&mut b, 0, 3_600_000);
    bstr(&mut b, &[0, 0, 0, 0]);
    b.extend_from_slice(&[0x85, 0x0a, 0x02, 0x00, 0x00]);
    bstr(&mut b, &[0x82, 0x18, 0x20, 0x01]);
    b.extend_from_slice(&[0x86, 0x01, 0x01, 0x00, 0x01]);
    bstr(&mut b, payload);
    bstr(&mut b, &[0, 0]);
    b.push(0xff);
    b
}

#[derive(Default)]
struct Dtnd {
    queues: Vec<(String, VecDeque<Vec<u8>>)>,
    sends: Vec<String>,
    /// Inserted bundles dropped because their source is not ours.
    abandoned: u64,
}

fn read_request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut req = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "client closed early");
        req.extend_from_slice(&buf[..n]);
        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&req[..i]).to_string();
            let len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    (k.eq_ignore_ascii_case("content-length")).then(|| v.trim().parse().ok())?
                })
                .unwrap_or(0usize);
            if req.len() >= i + 4 + len {
                let line = head.lines().next().unwrap().to_string();
                return (line, req[i + 4..i + 4 + len].to_vec());
            }
        }
    }
}

fn reply(s: &mut TcpStream, code: &str, body: &[u8]) {
    let mut r = format!(
        "HTTP/1.1 {code}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    s.write_all(&r).unwrap();
}

/// Serve forever on a fresh port; endpoints are keyed by their local name.
fn fake_dtnd(node: &'static str) -> (u16, Arc<Mutex<Dtnd>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(Dtnd::default()));
    let st = state.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (line, body) = read_request(&mut s);
            let target = line.split_whitespace().nth(1).unwrap().to_string();
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            let mut d = st.lock().unwrap();
            match path {
                "/status/nodeid" => reply(&mut s, "200 OK", node.as_bytes()),
                "/register" => {
                    if !d.queues.iter().any(|(n, _)| n == query) {
                        d.queues.push((query.to_string(), VecDeque::new()));
                    }
                    reply(
                        &mut s,
                        "200 OK",
                        format!("Registered {node}{query}").as_bytes(),
                    )
                }
                "/send" => {
                    let dst = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("dst="))
                        .unwrap()
                        .to_string();
                    d.sends.push(query.to_string());
                    // Loopback: deliver to the local endpoint the EID names.
                    let local = dst.rsplit('/').next().unwrap().to_string();
                    let bundle = wrap(&dst, &body);
                    match d.queues.iter_mut().find(|(n, _)| *n == local) {
                        Some((_, q)) => q.push_back(bundle),
                        None => panic!("send to unregistered {local}"),
                    }
                    reply(
                        &mut s,
                        "200 OK",
                        format!("Sent payload with {} bytes", body.len()).as_bytes(),
                    )
                }
                "/insert" => {
                    // A whole bundle from the application: route it to the
                    // local endpoint its destination EID names.
                    let dec = self_auth_dtn::bpsec::decode(&body).expect("a self-auth BPv7 bundle");
                    // As dtnd does (RFC 9171, section 5.2): a bundle whose
                    // source is neither dtn:none nor an endpoint of this node
                    // is abandoned, and the request still succeeds.
                    let source = self_auth_dtn::bpsec::source_eid(&dec.bundle).to_string();
                    let ours = source == node
                        || d.queues
                            .iter()
                            .any(|(n, _)| *n == source || format!("{node}{n}") == source);
                    if !ours {
                        d.abandoned += 1;
                        reply(
                            &mut s,
                            "200 OK",
                            format!("Sent {} bytes", body.len()).as_bytes(),
                        );
                        continue;
                    }
                    let local = dec
                        .destination
                        .to_string()
                        .rsplit('/')
                        .next()
                        .unwrap()
                        .to_string();
                    match d.queues.iter_mut().find(|(n, _)| *n == local) {
                        Some((_, q)) => q.push_back(body.clone()),
                        None => panic!("insert to unregistered {local}"),
                    }
                    reply(
                        &mut s,
                        "200 OK",
                        format!("Sent {} bytes", body.len()).as_bytes(),
                    )
                }
                "/endpoint" => match d.queues.iter_mut().find(|(n, _)| n == query) {
                    None => reply(&mut s, "400 Bad Request", b"No such endpoint registered!"),
                    Some((_, q)) => match q.pop_front() {
                        Some(b) => reply(&mut s, "200 OK", &b),
                        None => reply(&mut s, "200 OK", b"Nothing to receive"),
                    },
                },
                _ => reply(&mut s, "404 Not Found", b""),
            }
        }
    });
    (port, state)
}

#[test]
fn window_promotion_and_confidentiality_through_dtnd() {
    let (port, state) = fake_dtnd("dtn://node1/");
    let api = Dtn7Client::new("127.0.0.1", port);
    assert_eq!(api.node_id().unwrap(), "dtn://node1/");
    api.register("sad").unwrap();
    assert_eq!(api.receive("sad").unwrap(), None);

    let mut authority = Authority::<MockSig>::new("lab", &[1u8; 32]);
    let a = Identity::<MockSig>::incept(&[2u8; 32], &[3u8; 32], b"a");
    let (a_kem, _) = MockKem::keygen(&[4u8; 32]);
    let (b_kem, b_decap) = MockKem::keygen(&[5u8; 32]);
    let b_id = Identity::<MockSig>::incept(&[6u8; 32], &[7u8; 32], b"b").node_id();
    let b_member = authority.announce_member(&b_id, None, &b_kem);
    let mut a_trust = TrustStore::new("lab", authority.root_public_key());
    a_trust.apply::<MockSig>(&b_member).unwrap();

    let mut sender = Sender::new(&a, SourceName::SelfCertifying);
    let plain = sender.send_plain(b"before the bulletin");
    let secret = sender
        .send_confidential::<MockKem, _>(
            &a_trust,
            &b_id,
            b"for b only",
            &mut SeededRng::from_seed(&[8u8; 32]),
        )
        .unwrap();
    let a_member = authority.announce_member(&a.node_id(), None, &a_kem);

    let dst = "dtn://node1/sad";
    api.send(dst, 3600, &encode_bundle(&plain, SUITE_MOCK))
        .unwrap();
    api.send(dst, 3600, &encode_bundle(&secret, SUITE_MOCK))
        .unwrap();
    api.send(dst, 3600, &encode_bulletin(&a_member)).unwrap();
    assert_eq!(
        state.lock().unwrap().sends[0],
        "dst=dtn://node1/sad&lifetime=3600s"
    );

    let mut b =
        Receiver::<MockKem>::new(TrustStore::new("lab", authority.root_public_key()), b_decap);

    let r = api.receive("sad").unwrap().unwrap();
    assert_eq!(r.source, "dtn://node1/");
    let (_, bundle) = decode_bundle(&r.payload).unwrap();
    let v = b.accept_at::<MockSig>(&bundle, 100).unwrap();
    assert_eq!(v.node_id, a.node_id());
    assert!(!v.is_authorized(), "no bulletin yet: held");

    let r = api.receive("sad").unwrap().unwrap();
    let (_, bundle) = decode_bundle(&r.payload).unwrap();
    let v = b.accept_at::<MockSig>(&bundle, 101).unwrap();
    assert_eq!(
        v.payload,
        ReceivedPayload::Decrypted(b"for b only".to_vec())
    );

    let r = api.receive("sad").unwrap().unwrap();
    assert_eq!(adu_kind(&r.payload), Some(ADU_BULLETIN));
    b.apply_bulletin_at::<MockSig>(&decode_bulletin(&r.payload).unwrap(), 102)
        .unwrap();
    assert_eq!(
        b.take_promotable(&a.node_id()),
        vec![b"before the bulletin".to_vec(), b"for b only".to_vec()]
    );
    assert_eq!(api.receive("sad").unwrap(), None);
}

#[test]
fn large_payloads_and_tampering_survive_carriage_checks() {
    let (port, _) = fake_dtnd("dtn://node1/");
    let api = Dtn7Client::new("127.0.0.1", port);
    api.register("sad").unwrap();
    let a = Identity::<MockSig>::incept(&[2u8; 32], &[3u8; 32], b"a");
    let mut sender = Sender::new(&a, SourceName::SelfCertifying);
    let big = vec![0x5a; 70_000]; // past a 16-bit CBOR length
    let mut adu = encode_bundle(&sender.send_plain(&big), SUITE_MOCK);
    let last = adu.len() - 1;
    adu[last] ^= 1;
    api.send("dtn://node1/sad", 60, &adu).unwrap();
    let r = api.receive("sad").unwrap().unwrap();
    assert_eq!(r.payload, adu, "carriage is byte-exact");
    let mut rx = Receiver::<MockKem>::new(
        TrustStore::new(
            "lab",
            Authority::<MockSig>::new("lab", &[1u8; 32]).root_public_key(),
        ),
        MockKem::keygen(&[5u8; 32]).1,
    );
    match decode_bundle(&r.payload) {
        Err(_) => {}
        Ok((_, b)) => assert!(rx.accept_at::<MockSig>(&b, 100).is_err()),
    }
}

#[test]
fn unknown_endpoint_is_an_error() {
    let (port, _) = fake_dtnd("ipn:23.0");
    let e = Dtn7Client::new("127.0.0.1", port)
        .receive("nobody")
        .unwrap_err();
    assert!(e.to_string().contains("400"), "{e}");
}

#[test]
fn stand_in_bundles_parse_as_rfc9171() {
    let (src, p) = bp7_payload(&wrap("dtn://node2/sad", b"x")).unwrap();
    assert_eq!((src.as_str(), p.as_slice()), ("dtn://node1/", &b"x"[..]));
}

#[test]
fn bpsec_bundles_go_in_whole_and_come_out_verifiable() {
    use self_auth_dtn::bpsec::{self, Eid};
    let (port, _) = fake_dtnd("dtn://node1/");
    let api = Dtn7Client::new("127.0.0.1", port);
    api.register("sad").unwrap();
    let a = Identity::<MockSig>::incept(&[2u8; 32], &[3u8; 32], b"a");
    let b = Sender::new(&a, SourceName::SelfCertifying).send_plain(b"secured by BPSec");
    let dst = Eid::parse("dtn://node1/sad").unwrap();
    // The node hosts a's identity, so a's EID is one of its endpoints.
    api.register(&bpsec::source_eid(&b).to_string()).unwrap();
    api.insert(&bpsec::encode(&b, SUITE_MOCK, &dst).unwrap())
        .unwrap();
    let raw = api.receive_raw("sad").unwrap().unwrap();
    let d = bpsec::decode(&raw).unwrap();
    assert_eq!(d.bundle, b);
    let (_, dk) = MockKem::keygen(&[5u8; 32]);
    let mut rx = Receiver::<MockKem>::new(TrustStore::new("lab", &[0u8; 32]), dk);
    assert_eq!(
        rx.accept::<MockSig>(&d.bundle).unwrap().payload,
        ReceivedPayload::Plain(b"secured by BPSec".to_vec())
    );
    assert_eq!(api.receive_raw("sad").unwrap(), None);
}

#[test]
fn bpsec_bundle_from_an_unregistered_source_is_abandoned() {
    // What dtnd did on the first real run: the source, a self-certifying
    // EID, was not an endpoint of the node, so the bundle was dropped on
    // insert (RFC 9171, section 5.2) while the HTTP call succeeded.
    use self_auth_dtn::bpsec::{self, Eid};
    let (port, state) = fake_dtnd("dtn://node1/");
    let api = Dtn7Client::new("127.0.0.1", port);
    api.register("sad").unwrap();
    let a = Identity::<MockSig>::incept(&[2u8; 32], &[3u8; 32], b"a");
    let b = Sender::new(&a, SourceName::SelfCertifying).send_plain(b"dropped");
    let dst = Eid::parse("dtn://node1/sad").unwrap();
    api.insert(&bpsec::encode(&b, SUITE_MOCK, &dst).unwrap())
        .unwrap();
    assert_eq!(api.receive_raw("sad").unwrap(), None);
    assert_eq!(state.lock().unwrap().abandoned, 1);
}
