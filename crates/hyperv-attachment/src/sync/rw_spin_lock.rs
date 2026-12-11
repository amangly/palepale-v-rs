//! Shared/exclusive spin lock with a writer bit and a bounded reader count.

use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};
const WRITER: u32 = 1 << 31;
const READERS: u32 = WRITER - 1;

#[cfg(test)]
use core::sync::atomic::AtomicUsize;

pub struct RwSpinLock<T: ?Sized> {
    state: AtomicU32,
    #[cfg(test)]
    read_contention_spins: AtomicUsize,
    #[cfg(test)]
    write_contention_spins: AtomicUsize,
    value: UnsafeCell<T>,
}
// SAFETY: moving ownership of the protected value requires Send.
unsafe impl<T: ?Sized + Send> Send for RwSpinLock<T> {}
// SAFETY: shared readers require Sync; exclusive access may move T between threads.
unsafe impl<T: ?Sized + Send + Sync> Sync for RwSpinLock<T> {}
impl<T> RwSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            #[cfg(test)]
            read_contention_spins: AtomicUsize::new(0),
            #[cfg(test)]
            write_contention_spins: AtomicUsize::new(0),
            value: UnsafeCell::new(value),
        }
    }
    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}
impl<T: ?Sized> RwSpinLock<T> {
    pub fn try_read(&self) -> Option<ReadGuard<'_, T>> {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            if state >= READERS {
                return None;
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(ReadGuard {
                        lock: self,
                        borrow: PhantomData,
                    });
                }
                Err(actual) => state = actual,
            }
        }
    }
    pub fn read(&self) -> ReadGuard<'_, T> {
        loop {
            if let Some(g) = self.try_read() {
                return g;
            }
            #[cfg(test)]
            self.read_contention_spins.fetch_add(1, Ordering::Relaxed);
            spin_loop();
        }
    }
    pub fn try_write(&self) -> Option<WriteGuard<'_, T>> {
        self.state
            .compare_exchange(0, WRITER, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| WriteGuard {
                lock: self,
                borrow: PhantomData,
            })
    }
    pub fn write(&self) -> WriteGuard<'_, T> {
        loop {
            if let Some(g) = self.try_write() {
                return g;
            }
            while self.state.load(Ordering::Relaxed) != 0 {
                #[cfg(test)]
                self.write_contention_spins.fetch_add(1, Ordering::Relaxed);
                spin_loop();
            }
        }
    }
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

#[must_use = "dropping the guard releases its reader slot"]
pub struct ReadGuard<'a, T: ?Sized> {
    lock: &'a RwSpinLock<T>,
    borrow: PhantomData<&'a T>,
}
impl<T: ?Sized> Deref for ReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: an owned reader slot excludes writers for this reference's lifetime.
        unsafe { &*self.lock.value.get() }
    }
}
impl<T: ?Sized> Drop for ReadGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.state.fetch_sub(1, Ordering::Release);
    }
}
#[must_use = "dropping the guard releases exclusive ownership"]
pub struct WriteGuard<'a, T: ?Sized> {
    lock: &'a RwSpinLock<T>,
    borrow: PhantomData<&'a mut T>,
}
impl<T: ?Sized> Deref for WriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the writer bit excludes every other value access.
        unsafe { &*self.lock.value.get() }
    }
}
impl<T: ?Sized> DerefMut for WriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: a unique guard borrow and exclusive writer bit exclude aliases.
        unsafe { &mut *self.lock.value.get() }
    }
}
impl<T: ?Sized> Drop for WriteGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.state.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::{cell::Cell, sync::atomic::AtomicBool};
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
    fn concurrent_readers_and_exclusive_writers() {
        let lock = RwSpinLock::new([0usize; 2]);
        let readers = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let barrier = &readers;
                let l = &lock;
                s.spawn(move || {
                    let a = l.read();
                    barrier.wait();
                    assert!(l.try_write().is_none());
                    assert_eq!(a[0], a[1]);
                });
            }
        });
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let start = &start;
                let lock = &lock;
                s.spawn(move || {
                    start.wait();
                    for _ in 0..64 {
                        let mut g = lock.write();
                        g[0] += 1;
                        std::thread::yield_now();
                        g[1] += 1;
                    }
                });
            }
            for _ in 0..4 {
                let start = &start;
                let lock = &lock;
                s.spawn(move || {
                    start.wait();
                    for _ in 0..128 {
                        let g = lock.read();
                        let first = g[0];
                        std::thread::yield_now();
                        let second = g[1];
                        assert_eq!(first, second);
                    }
                });
            }
        });
        assert_eq!(*lock.read(), [256, 256]);
    }
    #[test]
    fn try_paths_never_change_writer_or_overflow_count() {
        let lock = RwSpinLock::new(0);
        {
            let _g = lock.write();
            assert!(lock.try_read().is_none());
            assert!(lock.try_write().is_none());
            assert_eq!(lock.state.load(Ordering::Relaxed), WRITER);
        }
        let r = lock.read();
        let r2 = lock.try_read().unwrap();
        assert!(lock.try_write().is_none());
        drop(r);
        assert!(lock.try_write().is_none());
        drop(r2);
        assert!(lock.try_write().is_some());

        lock.state.store(READERS - 1, Ordering::Relaxed);
        let cap_reader = lock
            .try_read()
            .expect("READERS - 1 must accept one final reader");
        assert_eq!(lock.state.load(Ordering::Relaxed), READERS);
        assert!(lock.try_read().is_none());
        assert_eq!(lock.state.load(Ordering::Relaxed), READERS);
        drop(cap_reader);
        assert_eq!(lock.state.load(Ordering::Relaxed), READERS - 1);

        lock.state.store(READERS, Ordering::Relaxed);
        assert!(lock.try_read().is_none());
        assert_eq!(lock.state.load(Ordering::Relaxed), READERS);
        lock.state.store(0, Ordering::Relaxed);
        assert!(lock.try_write().is_some());
    }
    #[test]
    fn blocking_write_waits_for_all_readers() {
        let lock = RwSpinLock::new([11usize, 11usize]);
        let writer_acquired = AtomicBool::new(false);
        let writer_exited = AtomicBool::new(false);
        std::thread::scope(|s| {
            let r1 = lock.read();
            let r2 = lock.read();
            let writer = s.spawn(|| {
                let _exited = SetTrueOnDrop(&writer_exited);
                let mut w = lock.write();
                writer_acquired.store(true, Ordering::Relaxed);
                assert_eq!(*w, [11, 11]);
                w[0] = 22;
                std::thread::yield_now();
                w[1] = 22;
            });
            while lock.write_contention_spins.load(Ordering::Relaxed) == 0
                && !writer_acquired.load(Ordering::Relaxed)
                && !writer_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            assert!(lock.write_contention_spins.load(Ordering::Relaxed) > 0);
            assert!(!writer_acquired.load(Ordering::Relaxed));
            assert_eq!(*r1, [11, 11]);
            drop(r1);

            let spins_after_first = lock.write_contention_spins.load(Ordering::Relaxed);
            while lock.write_contention_spins.load(Ordering::Relaxed) == spins_after_first
                && !writer_acquired.load(Ordering::Relaxed)
                && !writer_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            assert!(lock.write_contention_spins.load(Ordering::Relaxed) > spins_after_first);
            assert!(!writer_acquired.load(Ordering::Relaxed));
            // Read via r2 after writer is blocked so Release on drop(r2) -> Acquire on write()
            // is required for race-free handover.
            assert_eq!(*r2, [11, 11]);
            drop(r2);
            writer.join().unwrap();
        });
        assert!(writer_acquired.load(Ordering::Relaxed));
        assert_eq!(*lock.read(), [22, 22]);
    }
    #[test]
    fn blocking_read_waits_for_torn_writer_state() {
        let lock = RwSpinLock::new([0usize; 2]);
        let reader_acquired = AtomicBool::new(false);
        let reader_exited = AtomicBool::new(false);
        std::thread::scope(|s| {
            let mut w = lock.write();
            w[0] = 0xDEAD;
            let reader = s.spawn(|| {
                let _exited = SetTrueOnDrop(&reader_exited);
                let r = lock.read();
                reader_acquired.store(true, Ordering::Relaxed);
                assert_eq!(*r, [0xDEAD, 0xDEAD]);
            });
            while lock.read_contention_spins.load(Ordering::Relaxed) == 0
                && !reader_acquired.load(Ordering::Relaxed)
                && !reader_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            let spins = lock.read_contention_spins.load(Ordering::Relaxed);
            assert!(spins > 0);
            assert!(!reader_acquired.load(Ordering::Relaxed));
            while lock.read_contention_spins.load(Ordering::Relaxed) == spins
                && !reader_acquired.load(Ordering::Relaxed)
                && !reader_exited.load(Ordering::Relaxed)
            {
                std::thread::yield_now();
            }
            assert!(!reader_acquired.load(Ordering::Relaxed));
            // Complete consistent state AFTER reader is blocked so WriteGuard Release ->
            // ReadGuard Acquire is the sole happens-before edge for w[1].
            w[1] = 0xDEAD;
            drop(w);
            reader.join().unwrap();
        });
        assert!(reader_acquired.load(Ordering::Relaxed));
        assert_eq!(*lock.read(), [0xDEAD, 0xDEAD]);
    }
    #[test]
    fn writer_unwind_releases() {
        let lock = RwSpinLock::new(0);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                *lock.write() = 9;
                let _g = lock.write();
                panic!("unlock writer");
            }))
            .is_err()
        );
        assert_eq!(*lock.try_read().unwrap(), 9);
        assert!(lock.try_write().is_some());
    }
    #[test]
    fn read_guard_unwind_releases() {
        let lock = RwSpinLock::new(42);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let r = lock.read();
                assert_eq!(*r, 42);
                assert!(lock.try_write().is_none());
                panic!("unlock reader");
            }))
            .is_err()
        );
        assert_eq!(lock.state.load(Ordering::Relaxed), 0);
        assert_eq!(*lock.try_write().unwrap(), 42);
    }
    #[test]
    fn mutable_access_into_inner_and_send_guards() {
        let mut lock = RwSpinLock::new(1);
        *lock.get_mut() = 7;
        assert_eq!(*lock.read(), 7);
        let r = lock.read();
        std::thread::scope(|s| {
            s.spawn(move || {
                assert_eq!(*r, 7);
                drop(r);
            })
            .join()
            .unwrap();
        });
        let mut w = lock.write();
        *w = 13;
        std::thread::scope(|s| {
            s.spawn(move || {
                assert_eq!(*w, 13);
                *w = 19;
                drop(w);
            })
            .join()
            .unwrap();
        });
        assert_eq!(lock.into_inner(), 19);
    }
    #[test]
    fn send_sync_auto_traits() {
        assert_sync::<SyncNotSend>();
        <SyncNotSend as NotSend<_>>::assert_not_send();

        assert_send::<RwSpinLock<u32>>();
        assert_sync::<RwSpinLock<u32>>();
        assert_send::<RwSpinLock<Cell<u32>>>();
        assert_send::<ReadGuard<'static, u32>>();
        assert_sync::<ReadGuard<'static, u32>>();
        assert_send::<WriteGuard<'static, u32>>();
        assert_sync::<WriteGuard<'static, u32>>();

        <RwSpinLock<Cell<u32>> as NotSync<_>>::assert_not_sync();
        <RwSpinLock<Rc<u32>> as NotSend<_>>::assert_not_send();
        <RwSpinLock<Rc<u32>> as NotSync<_>>::assert_not_sync();
        <RwSpinLock<SyncNotSend> as NotSend<_>>::assert_not_send();
        <RwSpinLock<SyncNotSend> as NotSync<_>>::assert_not_sync();

        <ReadGuard<'static, Cell<u32>> as NotSend<_>>::assert_not_send();
        <ReadGuard<'static, Cell<u32>> as NotSync<_>>::assert_not_sync();
        <ReadGuard<'static, Rc<u32>> as NotSend<_>>::assert_not_send();
        <ReadGuard<'static, Rc<u32>> as NotSync<_>>::assert_not_sync();
        <ReadGuard<'static, SyncNotSend> as NotSend<_>>::assert_not_send();
        <ReadGuard<'static, SyncNotSend> as NotSync<_>>::assert_not_sync();

        <WriteGuard<'static, Cell<u32>> as NotSend<_>>::assert_not_send();
        <WriteGuard<'static, Cell<u32>> as NotSync<_>>::assert_not_sync();
        <WriteGuard<'static, Rc<u32>> as NotSend<_>>::assert_not_send();
        <WriteGuard<'static, Rc<u32>> as NotSync<_>>::assert_not_sync();
        <WriteGuard<'static, SyncNotSend> as NotSend<_>>::assert_not_send();
        <WriteGuard<'static, SyncNotSend> as NotSync<_>>::assert_not_sync();
    }
}
