//! Raw-only externally synchronized storage for const-initialized globals.

use core::cell::UnsafeCell;

#[repr(transparent)]
pub struct SyncCell<T>(UnsafeCell<T>);
// SAFETY: sharing this wrapper only exposes a raw pointer; dereferencing it remains unsafe.
unsafe impl<T> Sync for SyncCell<T> {}
impl<T> SyncCell<T> {
    pub const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }
    /// Access requires external exclusion, publication and the pointee's aliasing/lifetime rules.
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use std::rc::Rc;

    trait NotSend<A> {
        fn assert_not_send() {}
    }
    impl<T: ?Sized> NotSend<()> for T {}
    impl<T: ?Sized + Send> NotSend<u8> for T {}

    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    #[test]
    fn transparent_raw_storage() {
        assert_eq!(core::mem::size_of::<SyncCell<u64>>(), 8);
        assert_eq!(core::mem::align_of::<SyncCell<u64>>(), 8);
        assert_eq!(
            core::mem::size_of::<SyncCell<*mut u8>>(),
            core::mem::size_of::<*mut u8>()
        );
        let cell = SyncCell::new(0u64);
        // SAFETY: single-threaded fixture; no references to the stored value exist.
        unsafe {
            cell.get().write(42);
            assert_eq!(cell.get().read(), 42);
        }
    }
    #[test]
    fn send_sync_auto_traits() {
        assert_send::<SyncCell<u64>>();
        assert_sync::<SyncCell<u64>>();
        assert_send::<SyncCell<Cell<u32>>>();
        assert_sync::<SyncCell<Cell<u32>>>();
        assert_sync::<SyncCell<*mut u8>>();
        assert_sync::<SyncCell<Rc<u32>>>();

        <SyncCell<*mut u8> as NotSend<_>>::assert_not_send();
        <SyncCell<Rc<u32>> as NotSend<_>>::assert_not_send();
    }
}
