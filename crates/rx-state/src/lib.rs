#![no_std]
extern crate alloc;

pub mod fold;
pub mod quiesce;

pub use fold::{AdmittedBatch, FoldError, LogEvent, PureFoldState, SeqFold};
pub use quiesce::{QuiesceDecision, QuiesceMachine};
