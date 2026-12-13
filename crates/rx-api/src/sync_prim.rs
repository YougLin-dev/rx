#[cfg(loom)]
pub(crate) trait OnLastStrongDrop {
    fn on_last_strong_drop(&self);
}

#[cfg(not(loom))]
pub(crate) use std::sync::{
    Arc, Mutex, MutexGuard, Weak,
    atomic::{AtomicBool, AtomicU8, Ordering},
};

#[cfg(not(loom))]
pub(crate) fn release_if_last<T>(arc: Arc<T>) -> Option<T> {
    Arc::into_inner(arc)
}

#[cfg(loom)]
pub(crate) use loom::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicU8, Ordering},
};

/// Safe `loom`-tracked strong/weak reference pair mirroring `std::sync::Arc` / `std::sync::Weak`
/// refcount semantics (since `loom 0.7` omits `loom::sync::Weak`).
#[cfg(loom)]
mod loom_rc {
    use core::ops::Deref;
    use loom::sync::Arc as LoomArc;
    use loom::sync::atomic::{AtomicUsize, Ordering, fence};

    use super::OnLastStrongDrop;

    struct Inner<T: OnLastStrongDrop> {
        strong: AtomicUsize,
        value: T,
    }

    pub(crate) struct Arc<T: OnLastStrongDrop> {
        inner: LoomArc<Inner<T>>,
        released: bool,
    }

    pub(crate) struct Weak<T: OnLastStrongDrop> {
        inner: LoomArc<Inner<T>>,
    }

    pub(crate) struct LastStrongHandle<T: OnLastStrongDrop> {
        inner: LoomArc<Inner<T>>,
    }

    impl<T: OnLastStrongDrop> Deref for LastStrongHandle<T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            &self.inner.value
        }
    }

    impl<T: OnLastStrongDrop> Arc<T> {
        pub(crate) fn new(value: T) -> Self {
            Self {
                inner: LoomArc::new(Inner {
                    strong: AtomicUsize::new(1),
                    value,
                }),
                released: false,
            }
        }

        pub(crate) fn clone(this: &Self) -> Self {
            this.inner.strong.fetch_add(1, Ordering::Relaxed);
            Self {
                inner: LoomArc::clone(&this.inner),
                released: false,
            }
        }

        pub(crate) fn downgrade(this: &Self) -> Weak<T> {
            Weak {
                inner: LoomArc::clone(&this.inner),
            }
        }
    }

    pub(crate) fn release_if_last<T: OnLastStrongDrop>(
        mut arc: Arc<T>,
    ) -> Option<LastStrongHandle<T>> {
        arc.released = true;
        if arc.inner.strong.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            Some(LastStrongHandle {
                inner: LoomArc::clone(&arc.inner),
            })
        } else {
            None
        }
    }

    impl<T: OnLastStrongDrop> Clone for Arc<T> {
        fn clone(&self) -> Self {
            Self::clone(self)
        }
    }

    impl<T: OnLastStrongDrop> Clone for Weak<T> {
        fn clone(&self) -> Self {
            Self {
                inner: LoomArc::clone(&self.inner),
            }
        }
    }

    impl<T: OnLastStrongDrop> Deref for Arc<T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            &self.inner.value
        }
    }

    impl<T: OnLastStrongDrop> Drop for Arc<T> {
        fn drop(&mut self) {
            if !self.released && self.inner.strong.fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                self.inner.value.on_last_strong_drop();
            }
        }
    }

    impl<T: OnLastStrongDrop> Weak<T> {
        pub(crate) fn upgrade(&self) -> Option<Arc<T>> {
            let mut cur = self.inner.strong.load(Ordering::Relaxed);
            loop {
                if cur == 0 {
                    return None;
                }
                match self.inner.strong.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        return Some(Arc {
                            inner: LoomArc::clone(&self.inner),
                            released: false,
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
    }
}

#[cfg(loom)]
pub(crate) use loom_rc::{Arc, Weak, release_if_last};

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}
