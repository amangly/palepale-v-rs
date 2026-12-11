//! Test-and-test-and-set mutex from `cstd::mutex`.

use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(test)]
use core::sync::atomic::AtomicUsize;

pub struct SpinLock<T: ?Sized> {
    locked: AtomicBool,
    #[cfg(test)]
    contention_spins: AtomicUsize,
    value: UnsafeCell<T>,
}
// SAFETY: ownership of T can cross threads precisely when T is Send.
unsafe impl<T: ?Sized + Send> Send for SpinLock<T> {}
// SAFETY: acquire/release exclusion permits only one thread to access T.
unsafe impl<T: ?Sized + Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            #[cfg(test)]
            contention_spins: AtomicUsize::new(0),
            value: UnsafeCell::new(value),
        }
    }
    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}
impl<T: ?Sized> SpinLock<T> {
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| SpinLockGuard {
                lock: self,
                borrow: PhantomData,
            })
    }
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        loop {
            if let Some(guard) = self.try_lock() {
                return guard;
            }
            while self.locked.load(Ordering::Relaxed) {
                #[cfg(test)]
                self.contention_spins.fetch_add(1, Ordering::Relaxed);
                spin_loop();
            }
        }
    }
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

#[must_use = "dropping the guard releases the lock"]
pub struct SpinLockGuard<'a, T: ?Sized> {
    lock: &'a SpinLock<T>,
    borrow: PhantomData<&'a mut T>,
}
impl<T: ?Sized> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard owns the unique acquisition; shared guard borrows freeze mutation.
        unsafe { &*self.lock.value.get() }
    }
}
impl<T: ?Sized> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this unique guard borrow owns exclusive access until unlock.
        unsafe { &mut *self.lock.value.get() }
    }
}
impl<T: ?Sized> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use std::rc::Rc;

    struct SetTrueOnDrop<'a>(&'a AtomicBool);
    impl Drop for SetTrueOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    struct SyncNotSend(PhantomData<*mut ()>);
    // SAFETY: zero-sized test marker with no shared mutable state.
    unsafe impl Sync for SyncNotSend {}

    trait NotSend<A> {
        fn assert_not_send() {}
    }
    impl<T: ?Sized> NotSend<()> for T {}
    impl<T: ?Sized + Send> NotSend<u8> for T {}

    trait NotSync<A> {
        fn assert_not_sync() {}
    }
    impl<T: ?Sized> NotSync<()> for T {}
    impl<T: ?Sized + Sync> NotSync<u8> for T {}

    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    #[test]
    fn contention_and_publication() {
        let lock = SpinLock::new([0usize; 2]);
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let start = &start;
                let lock = &lock;
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..128 {
                        let mut g = lock.lock();
                        assert_eq!(g[0], g[1]);
                        g[0] += 1;
                        std::thread::yield_now();
                        g[1] += 1;
                    }
                });
            }
        });
        assert_eq!(*lock.lock(), [1024, 1024]);
        assert_eq!(lock.into_inner(), [1024, 1024]);
    }
    #[test]
    fn contended_handover_publishes_payload() {
        let lock = SpinLock::new([0usize; 2]);
        let waiter_acquired = AtomicBool::new(false);
        let waiter_exited = AtomicBool::new(false);
        std::thread::scope(|s| {
            let mut guard = lock.lock();
            guard[0] = 0xDEAD;
            let waiter = s.spawn(|| {
                let _exited = SetTrueOnDrop(&waiter_exited);
                let mut g = lock.lock();
                waiter_acquired.store(true, Ordering::Relaxed);
                assert_eq!(*g, [0x1111, 0x2222]);
                g[0] = 0x3333;
                std::thread::yield_now();
                g[1] = 0x4444;
            });
            while lock.contention_spins.load(Ordering::Relaxed) == 0
                && !waiter_acquired.load(Ordering::Relaxed)
                && !waiter_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            assert!(lock.contention_spins.load(Ordering::Relaxed) > 0);
            assert!(!waiter_acquired.load(Ordering::Relaxed));
            // Both elements written AFTER waiter is spinning in lock(); Release/Acquire on
            // SpinLock is the sole happens-before edge to the waiter's read.
            guard[0] = 0x1111;
            std::thread::yield_now();
            guard[1] = 0x2222;
            drop(guard);
            waiter.join().unwrap();
        });
        assert!(waiter_acquired.load(Ordering::Relaxed));
        assert_eq!(lock.into_inner(), [0x3333, 0x4444]);
    }
    #[test]
    fn try_lock_and_unwind_release() {
        let lock = SpinLock::new(1);
        {
            let mut guard = lock.lock();
            assert!(lock.try_lock().is_none());
            *guard = 2;
        }
        assert_eq!(*lock.try_lock().unwrap(), 2);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut g = lock.lock();
                *g = 3;
                panic!("guard unwind");
            }))
            .is_err()
        );
        assert_eq!(*lock.try_lock().unwrap(), 3);
    }
    #[test]
    fn mutable_access_and_send_guard() {
        let mut lock = SpinLock::new(0);
        *lock.get_mut() = 7;
        let guard = lock.lock();
        std::thread::scope(|s| {
            s.spawn(move || {
                assert_eq!(*guard, 7);
                drop(guard);
            })
            .join()
            .unwrap();
        });
        assert_eq!(*lock.try_lock().unwrap(), 7);
    }
    #[test]
    fn send_sync_auto_traits() {
        assert_sync::<SyncNotSend>();
        <SyncNotSend as NotSend<_>>::assert_not_send();

        assert_send::<SpinLock<u32>>();
        assert_sync::<SpinLock<u32>>();
        assert_send::<SpinLock<Cell<u32>>>();
        assert_sync::<SpinLock<Cell<u32>>>();
        assert_send::<SpinLockGuard<'static, u32>>();
        assert_sync::<SpinLockGuard<'static, u32>>();
        assert_send::<SpinLockGuard<'static, Cell<u32>>>();

        <SpinLock<Rc<u32>> as NotSend<_>>::assert_not_send();
        <SpinLock<Rc<u32>> as NotSync<_>>::assert_not_sync();
        <SpinLock<SyncNotSend> as NotSend<_>>::assert_not_send();
        <SpinLock<SyncNotSend> as NotSync<_>>::assert_not_sync();
        <SpinLockGuard<'static, Cell<u32>> as NotSync<_>>::assert_not_sync();
        <SpinLockGuard<'static, Rc<u32>> as NotSend<_>>::assert_not_send();
        <SpinLockGuard<'static, Rc<u32>> as NotSync<_>>::assert_not_sync();
        <SpinLockGuard<'static, SyncNotSend> as NotSend<_>>::assert_not_send();
        <SpinLockGuard<'static, SyncNotSend> as NotSync<_>>::assert_not_sync();
    }
}
