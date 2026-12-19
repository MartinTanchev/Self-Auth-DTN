//! Sequence leasing: a source that restarts never reuses a bundle identity,
//! with one durable write per lease block.

#![cfg(feature = "mock")]

use self_auth_dtn::prelude::*;
use std::sync::{Arc, Mutex};

fn store() -> (Arc<Mutex<Vec<u64>>>, impl FnMut(u64) + Send + 'static) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    (log, move |end| l.lock().unwrap().push(end))
}

#[test]
fn boundary_is_persisted_before_use() {
    let id = Identity::<MockSig>::incept(&[1u8; 32], &[2u8; 32], b"");
    let (log, persist) = store();
    id.set_seq_lease(10, persist);
    assert!(
        log.lock().unwrap().is_empty(),
        "nothing persisted before use"
    );
    let seqs: Vec<u64> = (0..25).map(|_| id.take_seq()).collect();
    assert_eq!(seqs, (0..25).collect::<Vec<_>>());
    // Persisted on taking 0, 10 and 20, each time the new end.
    assert_eq!(*log.lock().unwrap(), vec![10, 20, 30]);
}

#[test]
fn restart_resumes_past_every_used_number() {
    let (_, dk) = MockKem::keygen(&[9u8; 32]);
    let mut rx = Receiver::<MockKem>::new(TrustStore::new("lab", &[0u8; 32]), dk);

    // First life: 13 bundles, lease block 10, then a crash.
    let id = Identity::<MockSig>::incept(&[1u8; 32], &[2u8; 32], b"");
    let (log, persist) = store();
    id.set_seq_lease(10, persist);
    {
        let mut s = Sender::new(&id, SourceName::SelfCertifying);
        for _ in 0..13 {
            rx.accept::<MockSig>(&s.send_plain(b"x")).unwrap();
        }
    }
    let persisted = *log.lock().unwrap().last().unwrap();
    assert_eq!(persisted, 20);

    // Second life: same keys, counter lost, resumed from storage.
    let id = Identity::<MockSig>::incept(&[1u8; 32], &[2u8; 32], b"");
    let (_, persist) = store();
    id.set_seq_lease(10, persist);
    id.resume_seq(persisted);
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    let b = s.send_plain(b"after restart");
    assert_eq!(b.created.seq, 20);
    rx.accept::<MockSig>(&b)
        .expect("a fresh identity, not a duplicate");
}

#[test]
fn without_resume_a_restart_collides() {
    // The failure leasing prevents: a restarted clockless source that starts
    // from 0 again has its first bundles refused as duplicates.
    let (_, dk) = MockKem::keygen(&[9u8; 32]);
    let mut rx = Receiver::<MockKem>::new(TrustStore::new("lab", &[0u8; 32]), dk);
    let id = Identity::<MockSig>::incept(&[1u8; 32], &[2u8; 32], b"");
    rx.accept::<MockSig>(&Sender::new(&id, SourceName::SelfCertifying).send_plain(b"a"))
        .unwrap();
    let again = Identity::<MockSig>::incept(&[1u8; 32], &[2u8; 32], b"");
    let r = rx.accept::<MockSig>(&Sender::new(&again, SourceName::SelfCertifying).send_plain(b"b"));
    assert_eq!(r.unwrap_err(), VerifyError::Duplicate);
}

#[test]
fn resume_never_moves_backwards() {
    let id = Identity::<MockSig>::incept(&[1u8; 32], &[2u8; 32], b"");
    id.set_next_seq(50);
    id.resume_seq(20);
    assert_eq!(id.next_seq(), 50);
}
