use core::future::Future;
use core::pin::Pin;
use futures_core::Stream;

/// Conditional `Send` supertrait: requires `Send` on native targets and is relaxed on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// Conditional `Send` supertrait: relaxed on `wasm32` where JS/WASM host handles are `!Send`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Conditional `Sync` supertrait: requires `Sync` on native targets and is relaxed on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}

/// Conditional `Sync` supertrait: relaxed on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

/// Handwritten boxed future alias avoiding `async-trait` while staying WASM-compatible.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Handwritten boxed future alias avoiding `async-trait` while staying WASM-compatible.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Handwritten boxed stream alias avoiding `async-trait` while staying WASM-compatible.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

/// Handwritten boxed stream alias avoiding `async-trait` while staying WASM-compatible.
#[cfg(target_arch = "wasm32")]
pub type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + 'a>>;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{BoxFuture, BoxStream, MaybeSend, MaybeSync};

    trait DummyContract: MaybeSend + MaybeSync {}

    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn native_aliases_and_contracts_are_send_sync() {
        assert_send::<BoxFuture<'static, ()>>();
        assert_send::<BoxStream<'static, ()>>();
        assert_send_sync::<std::sync::Arc<dyn DummyContract>>();
    }
}
