//! Lock-free per-vCPU SLAT TLB-shootdown handling and cross-CPU NMI broadcast.
//!
//! Reference sources:
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.hpp`
//! - `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.cpp`
//!
//! # NMI-Safety & Ordering Contract
//!
//! - [`handle`] runs from both host NMI IDT\[2\] context (`intr::nmi::process`) and guest NMI
//!   VMEXIT context. It acquires **zero** locks and performs **zero** allocations, touching only
//!   `vcpu::curr().flush_needed.swap(false, Ordering::AcqRel)` and calling
//!   [`crate::arch::flush_slat_cache`] if and only if the flag was previously `true`.
//! - [`flush_all`] executes in strict three-phase order:
//!   1. Local SLAT cache flush via [`crate::arch::flush_slat_cache`].
//!   2. Mark every remote vCPU (`id != curr_id()`) with `flush_needed.store(true, Ordering::Release)`
//!      followed by `fence(Ordering::SeqCst)`.
//!   3. Broadcast an asynchronous `AllButSelf` NMI via [`crate::intr::nmi::send_all_but_self`].
//! - Matching reference `cache.cpp`, [`flush_all`] initiates remote NMI delivery asynchronously
//!   and does **not** wait for remote CPUs to execute [`handle`] or acknowledge completion.

use crate::vcpu::Vcpu;
use core::sync::atomic::{Ordering, fence};

/// Lock-free per-vCPU SLAT cache-flush core.
///
/// Atomically clears `cpu.flush_needed` via `swap(false, Ordering::AcqRel)` and invokes
/// `flush_local()` if and only if `flush_needed` was previously `true`.
/// Returns `true` if a local flush was triggered.
#[inline]
pub(crate) fn handle_vcpu_with<F: FnOnce()>(cpu: &Vcpu, flush_local: F) -> bool {
    if cpu.flush_needed.swap(false, Ordering::AcqRel) {
        flush_local();
        true
    } else {
        false
    }
}

/// Three-phase SLAT cache-flush broadcast core:
/// 1. `flush_local()` on the current logical processor,
/// 2. `cpu.flush_needed.store(true, Ordering::Release)` on every vCPU except `current_cpu_id()`,
/// 3. `fence(Ordering::SeqCst)` followed by `send_nmi()`.
#[inline]
pub(crate) fn flush_all_with<FL, ID, SN>(flush_local: FL, current_cpu_id: ID, send_nmi: SN)
where
    FL: FnOnce(),
    ID: FnOnce() -> usize,
    SN: FnOnce(),
{
    flush_local();

    let self_id = current_cpu_id();
    crate::vcpu::foreach_except(self_id, |cpu, _| {
        cpu.flush_needed.store(true, Ordering::Release);
    });

    fence(Ordering::SeqCst);
    send_nmi();
}

/// Services a pending SLAT cache-flush request on the current logical processor.
///
/// Strictly **lock-free** and **allocation-free** (NMI-safe). Atomically swaps
/// `vcpu::curr().flush_needed` to `false` (`Ordering::AcqRel`) and invokes
/// [`crate::arch::flush_slat_cache`] if and only if the prior value was `true`.
///
/// Mirrors `slat::cache::handle` in `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.cpp`.
///
/// # Safety
/// - Caller must execute in Ring -1 VMX root / SVM host context strictly after
///   [`crate::vcpu::init`] and [`crate::arch::init`] have completed and been published to the
///   current logical processor.
/// - Caller must uphold [`crate::vcpu::curr`] (`GS` base valid, stable, and readable at
///   `curr_cpu_id_gs_off` with an in-bounds CPU ID `< vcpu::count()`, and no concurrent CPU
///   migration invalidating `GS`).
/// - Caller must uphold [`crate::arch::flush_slat_cache`] hardware preconditions (Intel VMX root
///   at CPL 0 with all-context `INVEPT` support; or AMD SVM host with valid initialized
///   `VMCB_GADGET` and live exclusively accessible per-vCPU `Vmcb`).
#[inline]
pub unsafe fn handle() {
    // SAFETY: Caller upholds `vcpu::curr` initialization and `GS` hardware preconditions.
    let cpu = unsafe { crate::vcpu::curr() };
    handle_vcpu_with(cpu, || {
        // SAFETY: Caller upholds `arch::flush_slat_cache` Ring -1 hardware preconditions.
        unsafe {
            crate::arch::flush_slat_cache();
        }
    });
}

/// Flushes the local SLAT cache, flags every other logical processor for flush, and broadcasts
/// an asynchronous `AllButSelf` NMI.
///
/// Mirrors `slat::cache::flush_all` in
/// `reference-hyper-reV/hyperv-attachment/src/slat/hook/cache.cpp`.
///
/// Note: The remote NMI broadcast is asynchronous; this function does **not** wait for remote
/// CPUs to handle the NMI or acknowledge completion of their SLAT cache flushes.
///
/// # Safety
/// - Caller must execute in Ring -1 VMX root / SVM host context strictly after
///   [`crate::vcpu::init`], [`crate::arch::init`], and [`crate::intr::nmi::init`] have completed
///   and been published (with `vmexit::first::handle`'s 3-state `Once` `Release`/`Acquire`
///   publication edge for `APIC_INST`).
/// - Caller must uphold [`crate::arch::flush_slat_cache`] hardware preconditions on the current
///   logical processor (Intel VMX root at CPL 0 with all-context `INVEPT` support; or AMD SVM
///   host with valid initialized `VMCB_GADGET` and live exclusively accessible per-vCPU `Vmcb`).
/// - Caller must uphold [`crate::vcpu::curr_id`] (`GS` base valid, stable, and readable at
///   `curr_cpu_id_gs_off`, with no concurrent CPU migration invalidating `GS`). In production,
///   `curr_id()` should be `< vcpu::count()` (if `curr_id() >= vcpu::count()`,
///   [`crate::vcpu::foreach_except`] visits every initialized vCPU).
/// - Caller must uphold every precondition of [`crate::intr::nmi::send_all_but_self`]
///   (privilege, active APIC mode and physical base matching the stored `Controller`, live
///   aligned xAPIC MMIO mapping provenance or active x2APIC mode, same-CPU serialization across
///   ICR writes, and remote logical processors ready to service delivered NMIs).
pub unsafe fn flush_all() {
    flush_all_with(
        || {
            // SAFETY: Caller upholds `arch::flush_slat_cache` Ring -1 hardware preconditions.
            unsafe {
                crate::arch::flush_slat_cache();
            }
        },
        || {
            // SAFETY: Caller upholds `vcpu::curr_id` initialization and `GS` preconditions.
            unsafe { crate::vcpu::curr_id() }
        },
        || {
            // SAFETY: Caller upholds `intr::nmi::send_all_but_self` initialization, privilege,
            // APIC mode/mapping, serialization, and target-readiness preconditions.
            unsafe {
                crate::intr::nmi::send_all_but_self();
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intr::nmi::test_support::{SyntheticXApicPage, with_xapic_mmio};
    use crate::vcpu;
    use crate::vcpu::test_support::with_vcpu_heap;
    use apic::ICR_REG;
    use core::cell::{Cell, RefCell, UnsafeCell};
    use core::sync::atomic::{AtomicBool, AtomicUsize};
    use shared::boot_info::BootInfo;
    use std::sync::{Condvar, Mutex};

    struct SharedPayload(UnsafeCell<u64>);
    // SAFETY: Synchronized solely through `Vcpu::flush_needed` (`Release` store -> `AcqRel` swap).
    unsafe impl Sync for SharedPayload {}

    struct Rendezvous {
        state: Mutex<(usize, bool)>,
        cv: Condvar,
    }

    impl Rendezvous {
        fn new() -> Self {
            Self {
                state: Mutex::new((0, false)),
                cv: Condvar::new(),
            }
        }

        fn abort(&self) {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.1 = true;
            self.cv.notify_all();
        }

        fn arrive_and_wait(&self, target: usize) -> bool {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.0 += 1;
            if g.0 >= target {
                self.cv.notify_all();
            }
            while g.0 < target && !g.1 {
                g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            !g.1
        }
    }

    struct AbortOnDrop<'a> {
        rendezvous: &'a Rendezvous,
        armed: bool,
    }

    impl<'a> AbortOnDrop<'a> {
        fn new(rendezvous: &'a Rendezvous) -> Self {
            Self {
                rendezvous,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for AbortOnDrop<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.rendezvous.abort();
            }
        }
    }

    fn init_vcpus(cpu_count: usize) {
        let bi = BootInfo {
            curr_cpu_id_gs_off: 0x184,
            cpu_count,
            ..BootInfo::default()
        };
        assert_eq!(vcpu::init(&bi), Ok(()));
    }

    #[test]
    fn handle_flushes_if_and_only_if_flag_was_set() {
        let run = || {
            init_vcpus(3);

            let cpu = vcpu::get(1);
            let mut flush_count = 0usize;

            // Initially false: must not flush.
            assert!(!handle_vcpu_with(cpu, || flush_count += 1));
            assert_eq!(flush_count, 0);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));

            // Set flag: first handle flushes exactly once and clears flag.
            cpu.flush_needed.store(true, Ordering::Release);
            assert!(handle_vcpu_with(cpu, || flush_count += 1));
            assert_eq!(flush_count, 1);
            assert!(!cpu.flush_needed.load(Ordering::Acquire));

            // Repeated handle with cleared flag must not flush again.
            assert!(!handle_vcpu_with(cpu, || flush_count += 1));
            assert_eq!(flush_count, 1);

            // Adjacent vCPUs remain completely unaffected.
            assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
            assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no `&'static Vcpu` escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_executes_local_flush_then_remote_flags_then_nmi_in_strict_order() {
        let run = || {
            init_vcpus(4);

            for self_id in [0usize, 1, 3] {
                // Start every iteration with all flags clean.
                vcpu::foreach(|cpu, _| cpu.flush_needed.store(false, Ordering::Release));

                let events: RefCell<std::vec::Vec<&'static str>> =
                    RefCell::new(std::vec::Vec::new());

                flush_all_with(
                    || {
                        // Phase 1: Local flush must run strictly BEFORE any remote flag is set.
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must not be flagged before local flush completes"
                            );
                        });
                        events.borrow_mut().push("local_flush");
                    },
                    || {
                        // Phase 2 entry: `current_cpu_id` runs strictly AFTER local flush and
                        // BEFORE any remote flag is set.
                        assert_eq!(events.borrow().as_slice(), &["local_flush"]);
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must not be flagged before current_cpu_id completes"
                            );
                        });
                        events.borrow_mut().push("cpu_id");
                        self_id
                    },
                    || {
                        // Phase 3: NMI broadcast must run strictly AFTER local flush, AFTER
                        // `current_cpu_id`, and AFTER every remote vCPU (and NOT self_id) has
                        // been flagged.
                        assert_eq!(events.borrow().as_slice(), &["local_flush", "cpu_id"]);
                        vcpu::foreach(|cpu, id| {
                            let expected = id != self_id;
                            assert_eq!(
                                cpu.flush_needed.load(Ordering::Acquire),
                                expected,
                                "unexpected flush_needed on vCPU {id} for self_id={self_id}"
                            );
                        });
                        events.borrow_mut().push("send_nmi");
                    },
                );

                assert_eq!(
                    events.borrow().as_slice(),
                    &["local_flush", "cpu_id", "send_nmi"]
                );

                // Simulate every vCPU running `handle_vcpu_with`: each remote vCPU flushes once,
                // self_id does not flush, and a second pass flushes nobody.
                for id in 0..4 {
                    let mut flushed = 0usize;
                    let did_flush = handle_vcpu_with(vcpu::get(id), || flushed += 1);
                    assert_eq!(did_flush, id != self_id);
                    assert_eq!(flushed, usize::from(id != self_id));
                    assert!(!handle_vcpu_with(vcpu::get(id), || flushed += 1));
                    assert_eq!(flushed, usize::from(id != self_id));
                }
            }
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no `&'static Vcpu` escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_integrates_with_real_xapic_send_all_but_self_in_order() {
        let run = || {
            init_vcpus(4);

            const POISON: u32 = 0x55AA_55AA;
            let page = SyntheticXApicPage::new(POISON);
            let icr_low_off = ICR_REG.xapic() as usize;
            let icr_high_off = icr_low_off + 0x10;
            let local_flushes = Cell::new(0usize);

            let run_mmio = || {
                flush_all_with(
                    || {
                        // Before remote flagging and NMI broadcast, MMIO ICR is still poisoned
                        // and every vCPU flag is false.
                        assert_eq!(page.read_reg(icr_low_off), POISON);
                        assert_eq!(page.read_reg(icr_high_off), POISON);
                        vcpu::foreach(|cpu, _| {
                            assert!(!cpu.flush_needed.load(Ordering::Acquire));
                        });
                        local_flushes.set(local_flushes.get() + 1);
                    },
                    || 2,
                    || {
                        // Strictly BEFORE `send_all_but_self()` writes xAPIC ICR: local flush
                        // already ran once, MMIO ICR is still poisoned, and remotes 0/1/3 are
                        // flagged while self (2) remains false.
                        assert_eq!(local_flushes.get(), 1);
                        assert_eq!(page.read_reg(icr_low_off), POISON);
                        assert_eq!(page.read_reg(icr_high_off), POISON);
                        assert!(vcpu::get(0).flush_needed.load(Ordering::Acquire));
                        assert!(vcpu::get(1).flush_needed.load(Ordering::Acquire));
                        assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
                        assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
                        // SAFETY: `APIC_INST` holds a live `XApic` backed by `page`, and no
                        // concurrent `read_reg` or raw MMIO accesses occur.
                        unsafe {
                            crate::intr::nmi::send_all_but_self();
                        }
                    },
                );
            };
            // Lock hierarchy in tests: `with_vcpu_heap` outside `with_xapic_mmio`.
            // SAFETY: Serialized single-threaded test; `page` outlives `with_xapic_mmio`, no
            // workers are spawned, and `page.read_reg` runs strictly before `send_all_but_self`.
            unsafe {
                with_xapic_mmio(&page, run_mmio);
            }

            assert_eq!(local_flushes.get(), 1);
            assert!(vcpu::get(0).flush_needed.load(Ordering::Acquire));
            assert!(vcpu::get(1).flush_needed.load(Ordering::Acquire));
            assert!(!vcpu::get(2).flush_needed.load(Ordering::Acquire));
            assert!(vcpu::get(3).flush_needed.load(Ordering::Acquire));
            assert_eq!(page.read_reg(icr_high_off), 0x0000_0000);
            assert_eq!(page.read_reg(icr_low_off), 0x000C_4400);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_needed_release_acqrel_establishes_cross_thread_publication() {
        #[cfg(miri)]
        const MAX_WAIT_YIELDS: usize = 20_000;
        #[cfg(not(miri))]
        const MAX_WAIT_YIELDS: usize = 10_000_000;
        const POST_FINISH_GRACE_YIELDS: usize = 1024;

        struct SetAbortOnDrop<'a> {
            flag: &'a AtomicBool,
            armed: bool,
        }
        impl Drop for SetAbortOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    // Relaxed abort notification only on unwind; never written on the passing
                    // path so it never creates a second payload-publication edge.
                    self.flag.store(true, Ordering::Relaxed);
                }
            }
        }

        let run = || {
            init_vcpus(2);

            let payload = SharedPayload(UnsafeCell::new(0));
            let start = Rendezvous::new();
            let producer_aborted = AtomicBool::new(false);
            let producer_finished = AtomicBool::new(false);
            let observed_flushes = AtomicUsize::new(0);
            const EXPECTED_PTE: u64 = 0x0000_0001_2345_6007;

            let payload_ref = &payload;
            let start_ref = &start;
            let aborted_ref = &producer_aborted;
            let finished_ref = &producer_finished;
            let observed_ref = &observed_flushes;

            std::thread::scope(|scope| {
                let mut producer_abort = AbortOnDrop::new(start_ref);
                let mut post_start_abort = SetAbortOnDrop {
                    flag: aborted_ref,
                    armed: true,
                };

                let consumer = scope.spawn(move || {
                    let mut consumer_abort = AbortOnDrop::new(start_ref);
                    let started = start_ref.arrive_and_wait(2);
                    consumer_abort.disarm();
                    assert!(started, "producer aborted before rendezvous");

                    let remote_cpu = vcpu::get(1);
                    let mut seen_value = None;
                    let mut total_yields = 0usize;
                    let mut post_finish_yields = 0usize;
                    while seen_value.is_none() {
                        handle_vcpu_with(remote_cpu, || {
                            // SAFETY: `handle_vcpu_with` observed `flush_needed == true` via
                            // `Ordering::AcqRel`, establishing happens-before with the producer's
                            // payload write before `flush_all_with`'s `Ordering::Release` store.
                            // Neither `producer_aborted` nor `producer_finished` (`Relaxed`)
                            // creates a payload-publication edge.
                            let val = unsafe { payload_ref.0.get().read() };
                            seen_value = Some(val);
                            observed_ref.fetch_add(1, Ordering::Relaxed);
                        });
                        if seen_value.is_none() {
                            if aborted_ref.load(Ordering::Relaxed) {
                                panic!("producer unwound before publishing flush_needed");
                            }
                            if finished_ref.load(Ordering::Relaxed) {
                                post_finish_yields += 1;
                                assert!(
                                    post_finish_yields < POST_FINISH_GRACE_YIELDS,
                                    "producer returned without publishing flush_needed"
                                );
                            }
                            total_yields += 1;
                            assert!(
                                total_yields < MAX_WAIT_YIELDS,
                                "timed out waiting for flush_needed publication"
                            );
                            std::thread::yield_now();
                        }
                    }

                    // Validate payload strictly before thread join (no post-join masking).
                    assert_eq!(seen_value, Some(EXPECTED_PTE));
                    // Second immediate handle must not re-flush.
                    assert!(!handle_vcpu_with(remote_cpu, || {
                        observed_ref.fetch_add(1, Ordering::Relaxed);
                    }));
                });

                let started = start_ref.arrive_and_wait(2);
                producer_abort.disarm();
                assert!(started, "consumer aborted before rendezvous");

                // Write non-atomic payload strictly BEFORE `flush_all_with` publishes `flush_needed`.
                // SAFETY: Consumer does not read `payload` until `handle_vcpu_with` observes
                // `flush_needed == true` via `Ordering::AcqRel`.
                unsafe {
                    payload_ref.0.get().write(EXPECTED_PTE);
                }

                let mut local_flushed = false;
                let mut nmi_sent = false;
                flush_all_with(
                    || {
                        local_flushed = true;
                    },
                    || 0,
                    || {
                        nmi_sent = true;
                    },
                );
                // Relaxed completion hint so consumer fails boundedly if `flush_all_with` omitted
                // the `flush_needed` write, without creating any payload-publication edge.
                finished_ref.store(true, Ordering::Relaxed);

                // Keep `post_start_abort` armed through EVERY producer assertion and through
                // `consumer.join()` so an unwind here immediately releases the consumer.
                assert!(local_flushed);
                assert!(nmi_sent);
                assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));

                consumer.join().expect("consumer thread should not panic");
                post_start_abort.armed = false;
            });

            assert_eq!(observed_flushes.load(Ordering::Relaxed), 1);
            assert!(!vcpu::get(1).flush_needed.load(Ordering::Acquire));
        };

        // SAFETY: Serialized fixture with clean entry; scoped worker joins before `run` exits
        // (even on unwind) and no `&'static Vcpu` reference escapes.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_single_vcpu_flushes_locally_and_sets_no_flags() {
        let run = || {
            init_vcpus(1);

            let events: RefCell<std::vec::Vec<&'static str>> = RefCell::new(std::vec::Vec::new());
            flush_all_with(
                || {
                    assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                    events.borrow_mut().push("local_flush");
                },
                || {
                    assert_eq!(events.borrow().as_slice(), &["local_flush"]);
                    assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                    events.borrow_mut().push("cpu_id");
                    0
                },
                || {
                    assert_eq!(events.borrow().as_slice(), &["local_flush", "cpu_id"]);
                    assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));
                    events.borrow_mut().push("send_nmi");
                },
            );

            assert_eq!(
                events.borrow().as_slice(),
                &["local_flush", "cpu_id", "send_nmi"]
            );
            assert!(!vcpu::get(0).flush_needed.load(Ordering::Acquire));

            let mut handled = 0usize;
            assert!(!handle_vcpu_with(vcpu::get(0), || handled += 1));
            assert_eq!(handled, 0);
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_and_handle_preserve_already_set_and_already_clear_idempotence() {
        let run = || {
            init_vcpus(4);

            // Seed self (vCPU 0) AND remote vCPU 1 as already `true`, while vCPUs 2 and 3 start
            // `false`. `flush_all_with` must leave self untouched, keep already-set remotes `true`
            // (never toggle), and set remaining remotes to `true`.
            vcpu::get(0).flush_needed.store(true, Ordering::Release);
            vcpu::get(1).flush_needed.store(true, Ordering::Release);

            let local_flushes = Cell::new(0usize);
            let mut nmi_sends = 0usize;
            for pass in 0..2 {
                let expected_pre_flush = if pass == 0 {
                    [true, true, false, false]
                } else {
                    [true, true, true, true]
                };
                flush_all_with(
                    || {
                        assert_eq!(local_flushes.get(), pass);
                        for (id, &expected) in expected_pre_flush.iter().enumerate() {
                            assert_eq!(
                                vcpu::get(id).flush_needed.load(Ordering::Acquire),
                                expected,
                                "unexpected pre-flush flag on vCPU {id} for pass {pass}"
                            );
                        }
                        local_flushes.set(local_flushes.get() + 1);
                    },
                    || 0,
                    || {
                        assert_eq!(local_flushes.get(), pass + 1);
                        nmi_sends += 1;
                        assert_eq!(nmi_sends, pass + 1);
                        for id in 0..4 {
                            assert!(
                                vcpu::get(id).flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must be true on pass {pass}"
                            );
                        }
                    },
                );
            }
            assert_eq!(local_flushes.get(), 2);
            assert_eq!(nmi_sends, 2);

            // Each vCPU handles its pending flag exactly once, and repeated already-clear calls
            // remain no-ops.
            for id in 0..4 {
                let mut count = 0usize;
                assert!(handle_vcpu_with(vcpu::get(id), || count += 1));
                assert_eq!(count, 1);
                assert!(!vcpu::get(id).flush_needed.load(Ordering::Acquire));
                assert!(!handle_vcpu_with(vcpu::get(id), || count += 1));
                assert!(!handle_vcpu_with(vcpu::get(id), || count += 1));
                assert_eq!(count, 1);
                assert!(!vcpu::get(id).flush_needed.load(Ordering::Acquire));
            }
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }

    #[test]
    fn flush_all_out_of_range_self_id_preserves_foreach_except_visit_all_semantics() {
        let run = || {
            init_vcpus(3);

            // Matches actual `vcpu::foreach_except` behavior (`vcpu/mod.rs:343-355`): when
            // `self_id >= vcpu::count()`, no entry equals `self_id`, so every initialized vCPU in
            // `0..count()` is visited and flagged.
            for oob_self_id in [3usize, usize::MAX] {
                vcpu::foreach(|cpu, _| cpu.flush_needed.store(false, Ordering::Release));

                let events: RefCell<std::vec::Vec<&'static str>> =
                    RefCell::new(std::vec::Vec::new());
                flush_all_with(
                    || {
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must be false before local flush (self_id={oob_self_id})"
                            );
                        });
                        events.borrow_mut().push("local_flush");
                    },
                    || {
                        assert_eq!(events.borrow().as_slice(), &["local_flush"]);
                        vcpu::foreach(|cpu, id| {
                            assert!(
                                !cpu.flush_needed.load(Ordering::Acquire),
                                "vCPU {id} must be false before current_cpu_id (self_id={oob_self_id})"
                            );
                        });
                        events.borrow_mut().push("cpu_id");
                        oob_self_id
                    },
                    || {
                        assert_eq!(events.borrow().as_slice(), &["local_flush", "cpu_id"]);
                        for id in 0..3 {
                            assert!(
                                vcpu::get(id).flush_needed.load(Ordering::Acquire),
                                "OOB self_id={oob_self_id} must flag every vCPU (vCPU {id} unset)"
                            );
                        }
                        events.borrow_mut().push("send_nmi");
                    },
                );
                assert_eq!(
                    events.borrow().as_slice(),
                    &["local_flush", "cpu_id", "send_nmi"]
                );
            }
        };

        // SAFETY: Serialized single-threaded fixture with clean entry; no references escape.
        unsafe {
            with_vcpu_heap(run);
        }
    }
}
