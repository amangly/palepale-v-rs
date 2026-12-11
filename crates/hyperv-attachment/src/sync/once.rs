//! Three-state initialization with release/acquire completion publication.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU8, Ordering},
};
const UNINIT: u8 = 0;
const INITIALIZING: u8 = 1;
const DONE: u8 = 2;

#[cfg(test)]
use core::sync::atomic::AtomicUsize;

/// Callbacks must not recursively initialize this same Once.
/// A panicking initializer resets the state and permits a later retry.
pub struct Once {
    state: AtomicU8,
    #[cfg(test)]
    wait_spins: AtomicUsize,
}
impl Default for Once {
    fn default() -> Self {
        Self::new()
    }
}
impl Once {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(UNINIT),
            #[cfg(test)]
            wait_spins: AtomicUsize::new(0),
        }
    }
    pub fn is_completed(&self) -> bool {
        self.state.load(Ordering::Acquire) == DONE
    }
    pub fn call_once(&self, initialize: impl FnOnce()) {
        loop {
            match self.state.load(Ordering::Acquire) {
                DONE => return,
                UNINIT => {
                    if self
                        .state
                        .compare_exchange(
                            UNINIT,
                            INITIALIZING,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        let mut reset = Reset {
                            once: self,
                            armed: true,
                        };
                        initialize();
                        self.state.store(DONE, Ordering::Release);
                        reset.armed = false;
                        return;
                    }
                }
                _ => {
                    #[cfg(test)]
                    self.wait_spins.fetch_add(1, Ordering::Relaxed);
                    spin_loop();
                }
            }
        }
    }
}
struct Reset<'a> {
    once: &'a Once,
    armed: bool,
}
impl Drop for Reset<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.once.state.store(UNINIT, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::SyncCell;
    use core::sync::atomic::AtomicBool;

    struct ReleaseOnDrop<'a>(&'a AtomicBool);
    impl Drop for ReleaseOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    struct SetRelaxedOnDrop<'a>(&'a AtomicBool);
    impl Drop for SetRelaxedOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    #[test]
    fn exactly_once_publishes_nonatomic_data() {
        let once = Once::new();
        let count = AtomicUsize::new(0);
        let value = SyncCell::new([0usize; 2]);
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                let o = &once;
                let c = &count;
                let v = &value;
                let start = &start;
                s.spawn(move || {
                    start.wait();
                    o.call_once(|| {
                        c.fetch_add(1, Ordering::Relaxed);
                        // SAFETY: this sole initializer runs before any caller may return.
                        unsafe {
                            v.get().write([17, 29]);
                        }
                    });
                    // SAFETY: successful Once publication has synchronized the immutable value.
                    assert_eq!(unsafe { *v.get() }, [17, 29]);
                });
            }
        });
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert!(once.is_completed());
        once.call_once(|| panic!("second initializer"));
    }
    #[test]
    fn other_callers_wait_for_done_not_initializing() {
        let once = Once::new();
        let payload = SyncCell::new([0usize; 2]);
        let entered = AtomicBool::new(false);
        let release = AtomicBool::new(false);
        let returned = AtomicBool::new(false);
        let waiting = AtomicBool::new(false);
        let waiter_exited = AtomicBool::new(false);
        std::thread::scope(|s| {
            let _release_guard = ReleaseOnDrop(&release);
            let init = s.spawn(|| {
                let _entered_guard = SetRelaxedOnDrop(&entered);
                once.call_once(|| {
                    entered.store(true, Ordering::Relaxed);
                    while !release.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    // Written AFTER the release gate so Once Release/Acquire is the sole
                    // happens-before edge to the waiting caller's read.
                    // SAFETY: sole initializer holds INITIALIZING state until DONE is published.
                    unsafe {
                        payload.get().write([0xCAFE, 0xBABE]);
                    }
                });
            });
            while !entered.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            assert!(!once.is_completed());
            let waiter = s.spawn(|| {
                let _waiting_guard = ReleaseOnDrop(&waiting);
                let _exited_guard = SetRelaxedOnDrop(&waiter_exited);
                waiting.store(true, Ordering::Release);
                once.call_once(|| panic!("duplicate init"));
                // Read immediately after call_once returns — no joins/channels/extra HB edges.
                // SAFETY: call_once returned only after observing DONE with Acquire.
                assert_eq!(unsafe { *payload.get() }, [0xCAFE, 0xBABE]);
                returned.store(true, Ordering::Release);
            });
            while !waiting.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            while once.wait_spins.load(Ordering::Relaxed) == 0
                && !returned.load(Ordering::Acquire)
                && !waiter_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            let spins = once.wait_spins.load(Ordering::Relaxed);
            assert!(spins > 0);
            assert!(!returned.load(Ordering::Acquire));
            assert!(!once.is_completed());
            while once.wait_spins.load(Ordering::Relaxed) == spins
                && !returned.load(Ordering::Acquire)
                && !waiter_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            assert!(!returned.load(Ordering::Acquire));
            assert!(!once.is_completed());
            release.store(true, Ordering::Release);
            init.join().unwrap();
            waiter.join().unwrap();
        });
        assert!(returned.load(Ordering::Acquire));
        assert!(once.is_completed());
        // SAFETY: initialization has completed and published the immutable payload.
        assert_eq!(unsafe { *payload.get() }, [0xCAFE, 0xBABE]);
    }
    #[test]
    fn is_completed_acquire_publishes_payload() {
        let once = Once::new();
        let payload = SyncCell::new([0usize; 2]);
        let observer_ready = AtomicBool::new(false);
        let observer_done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let observer = s.spawn(|| {
                let _ready_guard = SetRelaxedOnDrop(&observer_ready);
                let _done_guard = SetRelaxedOnDrop(&observer_done);
                assert!(!once.is_completed());
                observer_ready.store(true, Ordering::Relaxed);
                while !once.is_completed() {
                    std::thread::yield_now();
                }
                // SAFETY: is_completed() observed DONE with Acquire, synchronizing with the
                // initializer's Release store of DONE after writing payload.
                assert_eq!(unsafe { *payload.get() }, [0x1234, 0x5678]);
            });
            while !observer_ready.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            once.call_once(|| {
                // SAFETY: sole initializer writes payload before publishing DONE with Release.
                unsafe {
                    payload.get().write([0x1234, 0x5678]);
                }
            });
            observer.join().unwrap();
        });
        assert!(observer_done.load(Ordering::Relaxed));
        assert!(once.is_completed());
    }
    #[test]
    fn panic_resets_and_allows_retry() {
        let once = Once::new();
        assert!(std::panic::catch_unwind(|| once.call_once(|| panic!("init failed"))).is_err());
        assert!(!once.is_completed());
        let mut calls = 0;
        once.call_once(|| calls += 1);
        once.call_once(|| calls += 1);
        assert_eq!(calls, 1);
        assert!(once.is_completed());
    }
    #[test]
    fn concurrent_panic_initializer_hands_off_partial_payload() {
        let once = Once::new();
        let payload = SyncCell::new([0usize; 2]);
        let entered = AtomicBool::new(false);
        let waiter_started = AtomicBool::new(false);
        let release_panicker = AtomicBool::new(false);
        let takeover_ran = AtomicBool::new(false);
        let waiter_exited = AtomicBool::new(false);
        std::thread::scope(|s| {
            let _release_guard = ReleaseOnDrop(&release_panicker);
            let panicker = s.spawn(|| {
                let _entered_guard = SetRelaxedOnDrop(&entered);
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    once.call_once(|| {
                        entered.store(true, Ordering::Relaxed);
                        while !release_panicker.load(Ordering::Acquire) {
                            std::thread::yield_now();
                        }
                        // Written AFTER waiter->main->panicker gates so Reset's Release store
                        // and the retry CAS's Acquire are the sole happens-before edge.
                        // SAFETY: sole initializer holds INITIALIZING state until Reset runs.
                        unsafe {
                            payload.get().write([0xBAD1, 0x0000]);
                        }
                        panic!("partial init failed");
                    });
                }))
            });
            while !entered.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            assert!(!once.is_completed());
            let waiter = s.spawn(|| {
                let _started_guard = ReleaseOnDrop(&waiter_started);
                let _exited_guard = SetRelaxedOnDrop(&waiter_exited);
                waiter_started.store(true, Ordering::Release);
                once.call_once(|| {
                    // SAFETY: Reset::drop's Release store synchronized with this retry CAS's
                    // Acquire success, granting exclusive synchronized access to payload.
                    unsafe {
                        let partial = payload.get().read();
                        assert_eq!(partial, [0xBAD1, 0x0000]);
                        payload.get().write([0x600D, 0xF00D]);
                    }
                    takeover_ran.store(true, Ordering::Relaxed);
                });
                // SAFETY: takeover initialization completed and published DONE.
                assert_eq!(unsafe { *payload.get() }, [0x600D, 0xF00D]);
            });
            while !waiter_started.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            while once.wait_spins.load(Ordering::Relaxed) == 0
                && !takeover_ran.load(Ordering::Relaxed)
                && !waiter_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            assert!(once.wait_spins.load(Ordering::Relaxed) > 0);
            assert!(!takeover_ran.load(Ordering::Relaxed));
            assert!(!once.is_completed());
            release_panicker.store(true, Ordering::Release);
            assert!(panicker.join().unwrap().is_err());
            waiter.join().unwrap();
        });
        assert!(takeover_ran.load(Ordering::Relaxed));
        assert!(once.is_completed());
        // SAFETY: takeover initialization completed and published the final payload.
        assert_eq!(unsafe { *payload.get() }, [0x600D, 0xF00D]);
    }
    #[test]
    fn send_sync_auto_traits() {
        assert_send::<Once>();
        assert_sync::<Once>();
    }
}
