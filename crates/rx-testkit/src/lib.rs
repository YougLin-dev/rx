pub mod clock;
pub mod sink;
pub mod store;

pub use clock::ManualClock;
pub use sink::RecordingSink;
pub use store::MemorySessionStore;

/// Explicit test-only no-op [`rx_api::MutationCleanup`] guard for in-memory `FsHost` doubles
/// that do not stage real temporary files on disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopMutationCleanup;

impl rx_api::MutationCleanup for NoopMutationCleanup {
    fn disarm(&mut self) {}
}
