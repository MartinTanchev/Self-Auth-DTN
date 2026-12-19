//! Memory and time per operation, measured on the host, to pick a board.
//!
//! For each operation a node performs (sign, verify, keygen, encapsulate,
//! the receiver's full and compact accept paths), it reports:
//!
//!   time   mean over repeated runs (host CPU; a flight or embedded CPU is
//!          slower, which this cannot tell you)
//!   heap   peak bytes allocated while the operation runs, from a counting
//!          global allocator
//!   stack  the smallest thread stack the operation completes in: each
//!          probe runs the operation in a child process, in a thread with a
//!          fixed stack size, and a stack overflow kills only the child. A
//!          binary search finds the boundary. It includes the thread's own
//!          start-up, so it is an upper bound; the platform's minimum thread
//!          stack (16 KiB on Linux, 64 KiB on Windows) is a floor, shown as
//!          "<= floor".
//!
//! Heap and stack do not depend on CPU speed, so they carry over to an
//! embedded target running the same no_std code, give or take the
//! compiler's choices. Stack figures come from an optimised build: run it
//! with --release.
//!
//! Run with:  cargo run --release --example footprint --features pq
//!            (add `fndsa` for FN-DSA-1024: --features "pq fndsa")

#[cfg(feature = "pq")]
mod measure {
    use self_auth_dtn::crypto::{ctx, LmOts, MlDsa65, MlDsa87, OneTimeScheme, SignatureScheme};
    use self_auth_dtn::kem::{KemScheme, MlKem1024};
    use self_auth_dtn::prelude::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    struct Counting;

    static CURRENT: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                let now = CURRENT.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
                PEAK.fetch_max(now, Ordering::SeqCst);
            }
            p
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) };
            CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
        }
    }

    #[global_allocator]
    static ALLOC: Counting = Counting;

    type Job = Box<dyn FnOnce() + Send>;

    /// The smallest thread stack the platform grants, whatever is asked for:
    /// a probe below it measures nothing.
    const FLOOR_KIB: usize = if cfg!(windows) { 64 } else { 16 };

    const MSG: &[u8] = b"self-auth-dtn footprint message";

    fn rotated(k: u8) -> Identity<MlDsa87> {
        let mut id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"");
        for i in 0..k {
            id.rotate(&[10 + i; 32], &[100 + i; 32]);
        }
        id
    }

    fn receiver() -> Receiver<MlKem1024> {
        let auth = Authority::<MlDsa87>::new("lab", &[6u8; 32]);
        let (_, dk) = MlKem1024::keygen(&[5u8; 32]);
        Receiver::new(TrustStore::new("lab", auth.root_public_key()), dk)
    }

    /// The operations, each as: name, and a function that prepares the
    /// inputs (not measured) and returns the measured part.
    type Prepare = fn() -> Job;

    pub const OPS: &[(&str, Prepare)] = &[
        ("ML-DSA-87 keygen", || {
            Box::new(|| {
                let _ = MlDsa87::keygen(&[0u8; 32]);
            })
        }),
        ("ML-DSA-87 sign", || {
            let (_, sk) = MlDsa87::keygen(&[0u8; 32]);
            Box::new(move || {
                let _ = MlDsa87::sign(&sk, ctx::BIB, MSG);
            })
        }),
        ("ML-DSA-87 verify", || {
            let (pk, sk) = MlDsa87::keygen(&[0u8; 32]);
            let sig = MlDsa87::sign(&sk, ctx::BIB, MSG);
            Box::new(move || assert!(MlDsa87::verify(&pk, ctx::BIB, MSG, &sig)))
        }),
        ("ML-DSA-65 sign", || {
            let (_, sk) = MlDsa65::keygen(&[0u8; 32]);
            Box::new(move || {
                let _ = MlDsa65::sign(&sk, ctx::BIB, MSG);
            })
        }),
        ("ML-DSA-65 verify", || {
            let (pk, sk) = MlDsa65::keygen(&[0u8; 32]);
            let sig = MlDsa65::sign(&sk, ctx::BIB, MSG);
            Box::new(move || assert!(MlDsa65::verify(&pk, ctx::BIB, MSG, &sig)))
        }),
        #[cfg(feature = "fndsa")]
        ("FN-DSA-1024 keygen", || {
            use self_auth_dtn::crypto::FnDsa1024;
            Box::new(|| {
                let _ = FnDsa1024::keygen(&[0u8; 32]);
            })
        }),
        #[cfg(feature = "fndsa")]
        ("FN-DSA-1024 sign", || {
            use self_auth_dtn::crypto::FnDsa1024;
            let (_, sk) = FnDsa1024::keygen(&[0u8; 32]);
            Box::new(move || {
                let _ = FnDsa1024::sign(&sk, ctx::BIB, MSG);
            })
        }),
        #[cfg(feature = "fndsa")]
        ("FN-DSA-1024 verify", || {
            use self_auth_dtn::crypto::FnDsa1024;
            let (pk, sk) = FnDsa1024::keygen(&[0u8; 32]);
            let sig = FnDsa1024::sign(&sk, ctx::BIB, MSG);
            Box::new(move || assert!(FnDsa1024::verify(&pk, ctx::BIB, MSG, &sig)))
        }),
        ("LM-OTS keygen", || {
            Box::new(|| {
                let _ = LmOts::keygen(&[3u8; 32]);
            })
        }),
        ("LM-OTS sign", || {
            let (_, sk) = LmOts::keygen(&[3u8; 32]);
            Box::new(move || {
                let _ = LmOts::sign_once(sk, ctx::EVENT, MSG);
            })
        }),
        ("LM-OTS verify", || {
            let (pk, sk) = LmOts::keygen(&[3u8; 32]);
            let sig = LmOts::sign_once(sk, ctx::EVENT, MSG);
            Box::new(move || assert!(LmOts::verify(&pk, ctx::EVENT, MSG, &sig)))
        }),
        ("ML-KEM-1024 keygen", || {
            Box::new(|| {
                let _ = MlKem1024::keygen(&[5u8; 32]);
            })
        }),
        ("ML-KEM-1024 encapsulate", || {
            let (ek, _) = MlKem1024::keygen(&[5u8; 32]);
            Box::new(move || {
                let mut rng = SeededRng::from_seed(&[7u8; 32]);
                let _ = MlKem1024::encapsulate(&ek, &mut rng);
            })
        }),
        ("ML-KEM-1024 decapsulate", || {
            let (ek, dk) = MlKem1024::keygen(&[5u8; 32]);
            let mut rng = SeededRng::from_seed(&[7u8; 32]);
            let (ct, _) = MlKem1024::encapsulate(&ek, &mut rng).unwrap();
            Box::new(move || {
                let _ = MlKem1024::decapsulate(&dk, &ct);
            })
        }),
        ("identity inception", || {
            Box::new(|| {
                let _ = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"");
            })
        }),
        ("send a bundle (sign, full)", || {
            let id = rotated(0);
            Box::new(move || {
                let _ = Sender::new(&id, SourceName::SelfCertifying).send_plain(MSG);
            })
        }),
        ("receive, full bundle, no rotations", || {
            let b = Sender::new(&rotated(0), SourceName::SelfCertifying).send_plain(MSG);
            let mut rx = receiver();
            Box::new(move || {
                rx.accept::<MlDsa87>(&b).unwrap();
            })
        }),
        ("receive, full bundle, 4 rotations", || {
            let b = Sender::new(&rotated(4), SourceName::SelfCertifying).send_plain(MSG);
            let mut rx = receiver();
            Box::new(move || {
                rx.accept::<MlDsa87>(&b).unwrap();
            })
        }),
        ("receive, compact bundle (log held)", || {
            let id = rotated(1);
            let mut rx = receiver();
            rx.accept::<MlDsa87>(&Sender::new(&id, SourceName::SelfCertifying).send_plain(b"full"))
                .unwrap();
            let c = Sender::new(&id, SourceName::SelfCertifying).send_plain_with(MSG, false);
            Box::new(move || {
                rx.accept::<MlDsa87>(&c).unwrap();
            })
        }),
    ];

    /// Run `job` in a thread with `stack` bytes of stack.
    fn in_thread(stack: usize, job: Job) -> bool {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn(job)
            .map(|h| h.join().is_ok())
            .unwrap_or(false)
    }

    /// Child mode: prepare op `i`, run it in a `stack`-byte thread, exit 0.
    pub fn probe(i: usize, stack: usize) -> ! {
        let job = (OPS[i].1)();
        std::process::exit(if in_thread(stack, job) { 0 } else { 1 })
    }

    fn fits(i: usize, stack: usize) -> bool {
        let exe = std::env::current_exe().expect("own path");
        std::process::Command::new(exe)
            .args(["--probe", &i.to_string(), &stack.to_string()])
            .stderr(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Smallest stack, in KiB, op `i` runs in; None if not even 8 MiB.
    fn stack_kib(i: usize) -> Option<usize> {
        let (mut lo, mut hi) = (1usize, 8 * 1024usize); // KiB
        if !fits(i, hi * 1024) {
            return None;
        }
        while lo < hi {
            let mid = (lo + hi) / 2;
            if fits(i, mid * 1024) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Some(hi)
    }

    fn heap_peak(i: usize) -> usize {
        let job = (OPS[i].1)();
        let base = CURRENT.load(Ordering::SeqCst);
        PEAK.store(base, Ordering::SeqCst);
        job();
        PEAK.load(Ordering::SeqCst) - base
    }

    fn time_us(i: usize) -> f64 {
        let runs = 20;
        let mut total = 0.0;
        for _ in 0..runs {
            let job = (OPS[i].1)();
            let t = Instant::now();
            job();
            total += t.elapsed().as_secs_f64();
        }
        total / runs as f64 * 1e6
    }

    pub fn report() {
        if cfg!(debug_assertions) {
            println!("note: debug build; stack figures are much larger than in --release\n");
        }
        println!(
            "  {:<38} {:>10} {:>11} {:>12}",
            "operation", "time", "peak heap", "stack (max)"
        );
        let mut worst_rx = (0usize, 0usize);
        let mut worst_tx = (0usize, 0usize);
        for (i, &(name, _)) in OPS.iter().enumerate() {
            let t = time_us(i);
            let heap = heap_peak(i);
            let stack = stack_kib(i);
            let stack = stack.map(|k| k.max(FLOOR_KIB));
            let stack_s = match stack {
                Some(k) if k <= FLOOR_KIB => format!("<= {} KiB", FLOOR_KIB),
                Some(k) => format!("{} KiB", k),
                None => "> 8 MiB".to_string(),
            };
            println!(
                "  {:<38} {:>7.0} us {:>7.1} KiB {:>12}",
                name,
                t,
                heap as f64 / 1024.0,
                stack_s
            );
            let s = stack.unwrap_or(usize::MAX / 2) * 1024;
            if name.starts_with("receive") {
                worst_rx = (worst_rx.0.max(heap), worst_rx.1.max(s));
            }
            if name.starts_with("send") || name.contains("encapsulate") {
                worst_tx = (worst_tx.0.max(heap), worst_tx.1.max(s));
            }
        }
        println!();
        println!("working memory, worst case per role (peak heap + stack):");
        println!(
            "  receiving (boundary node) ....... {:.0} KiB",
            (worst_rx.0 + worst_rx.1) as f64 / 1024.0
        );
        println!(
            "  sending (sign + encapsulate) .... {:.0} KiB",
            (worst_tx.0 + worst_tx.1) as f64 / 1024.0
        );
        println!();
        println!("  Add the receiver's retained state (ReceiverLimits) and the firmware.");
        println!("  RAM for reference: SAMD21 (Arduino Nano 33 IoT) 32 KiB, nRF52840 256 KiB,");
        println!("  RP2350 (Pico 2) 520 KiB, ESP32-S3 512 KiB, STM32H7 1 MiB.");
    }
}

#[cfg(feature = "pq")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 3 && args[0] == "--probe" {
        let i: usize = args[1].parse().expect("op index");
        let stack: usize = args[2].parse().expect("stack bytes");
        measure::probe(i, stack);
    }
    println!("self-auth-dtn footprint (ML-DSA-87 / LM-OTS / ML-KEM-1024)\n");
    measure::report();
}

#[cfg(not(feature = "pq"))]
fn main() {
    println!("This measurement needs the real backends.");
    println!("Run: cargo run --release --example footprint --features pq");
}
