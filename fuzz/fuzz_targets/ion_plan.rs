//! Arbitrary text as an ION contact plan: parsing must never panic, and
//! routing over whatever parses must not either (overflowing times, zero
//! rates, empty windows).
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::prelude::*;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(plan) = ContactPlan::parse_ion(&text) {
        let _ = ContactPlan::parse_ion(&plan.to_ion());
        if let (Some(a), Some(b)) = (plan.contacts.first(), plan.contacts.last()) {
            let hold = |n: NodeNum, t: u64| if n % 2 == 0 { t.max(1_000) } else { t };
            let _ = plan.earliest_arrival(a.from, b.to, 0, 1_024, |_| true, |_, t| t);
            let _ = plan.earliest_arrival(a.from, b.to, u64::MAX - 1, u64::MAX, |_| true, hold);
            if !plan.contacts.is_empty() {
                let _ = plan.wait_bound(a.from, b.to, 0, 1_024, 0, |_| true, hold);
            }
        }
    }
});
