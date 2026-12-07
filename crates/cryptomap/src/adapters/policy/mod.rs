//! Versioned policy-consumer wire contract.
//!
//! This module defines owned DTOs only. It does not evaluate policy or depend
//! on the Cryptopolicy crate. Snapshot projection is implemented separately.

mod contract;

pub use contract::*;
